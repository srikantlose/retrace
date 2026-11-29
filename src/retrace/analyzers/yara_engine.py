"""Minimal pure-Python YARA subset, used when ``yara-python`` is not installed.

Supported:
* ``meta:`` string / int / bool values
* ``strings:`` text strings (``nocase``, ``wide``, ``ascii``, ``fullword``), hex strings with ``??`` wildcards
  and ``[n-m]`` jumps, and regular expressions (``/.../`` with ``i`` / ``s`` flags or ``nocase``)
* ``condition:`` boolean ``and`` / ``or`` / ``not`` / parentheses over ``$id``, ``any|all|N of them``,
  ``any|all|N of ($a, $b*)``, ``true`` / ``false``, and ``filesize`` comparisons (``<, <=, >, >=, ==``) with KB/MB

Bundled rules stay within this subset so results are identical with either engine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

RULE_RE = re.compile(r"rule\s+(?P<name>\w+)\s*(?::\s*(?P<tags>[\w\s]+?))?\s*\{(?P<body>.*?)\n\}", re.S)
SECTION_RE = re.compile(r"^\s*(meta|strings|condition)\s*:\s*$", re.M)
META_RE = re.compile(r"^\s*(\w+)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|\d+|true|false)\s*$", re.M)
STRING_RE = re.compile(r"^\s*(\$\w*)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|\{[^}]*\}|/(?:[^/\\]|\\.)+/[is]*)\s*(.*)$", re.M)


@dataclass
class StringDef:
    ident: str
    patterns: list[re.Pattern[bytes]]


@dataclass
class Rule:
    name: str
    tags: list[str]
    meta: dict[str, object]
    strings: list[StringDef]
    condition: str


@dataclass
class Match:
    rule: str
    tags: list[str]
    meta: dict[str, object]
    strings: list[tuple[int, str, bytes]] = field(default_factory=list)  # (offset, identifier, data)


def _unescape(s: str) -> bytes:
    return s.encode("utf-8").decode("unicode_escape").encode("latin-1")


def _hex_to_regex(hexstr: str) -> bytes:
    tokens = re.findall(r"\?\?|[0-9A-Fa-f]{2}|\[\d*-?\d*\]|\(|\)|\|", hexstr)
    out = b""
    for t in tokens:
        if t == "??":
            out += b"."
        elif t.startswith("["):
            lo, _, hi = t[1:-1].partition("-")
            out += b".{%s,%s}" % (lo.encode() or b"0", hi.encode()) if "-" in t else b".{%s}" % lo.encode()
        elif t in "()|":
            out += t.encode()
        else:
            out += re.escape(bytes.fromhex(t))
    return out


def _compile_string(value: str, mods: str) -> list[re.Pattern[bytes]]:
    mods_set = set(mods.split())
    flags = re.S
    if value.startswith("{"):
        return [re.compile(_hex_to_regex(value[1:-1]), flags)]
    if value.startswith("/"):
        body, _, rflags = value[1:].rpartition("/")
        if "i" in rflags or "nocase" in mods_set:
            flags |= re.I
        return [re.compile(body.encode("latin-1"), flags)]
    raw = _unescape(value[1:-1])
    if "nocase" in mods_set:
        flags |= re.I
    variants = []
    if "wide" in mods_set:
        variants.append(raw.decode("latin-1").encode("utf-16-le"))
        if "ascii" in mods_set:
            variants.append(raw)
    else:
        variants.append(raw)
    pats = []
    for v in variants:
        p = re.escape(v)
        if "fullword" in mods_set:
            p = rb"(?<![A-Za-z0-9_])" + p + rb"(?![A-Za-z0-9_])"
        pats.append(re.compile(p, flags))
    return pats


def parse_rules(text: str) -> list[Rule]:
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    rules = []
    for m in RULE_RE.finditer(text):
        body = m["body"]
        sections: dict[str, str] = {}
        marks = list(SECTION_RE.finditer(body))
        for i, sm in enumerate(marks):
            end = marks[i + 1].start() if i + 1 < len(marks) else len(body)
            sections[sm.group(1)] = body[sm.end():end]
        meta: dict[str, object] = {}
        for mm in META_RE.finditer(sections.get("meta", "")):
            key, val = mm.group(1), mm.group(2)
            meta[key] = val[1:-1] if val.startswith('"') else (val == "true" if val in {"true", "false"} else int(val))
        strings = [StringDef(sm.group(1), _compile_string(sm.group(2), sm.group(3)))
                   for sm in STRING_RE.finditer(sections.get("strings", ""))]
        rules.append(Rule(m["name"], (m["tags"] or "").split(), meta, strings,
                          " ".join(sections.get("condition", "true").split())))
    return rules


class _Cond:
    """Recursive-descent evaluator for the supported condition grammar."""

    TOKEN = re.compile(r"\s*(\(|\)|,|\$\w*\*?|\d+(?:KB|MB)?|[A-Za-z_]\w*|<=|>=|==|!=|<|>)")

    def __init__(self, expr: str, hits: dict[str, bool], filesize: int):
        self.toks = [t for t in self.TOKEN.findall(expr)]
        self.i = 0
        self.hits = hits
        self.filesize = filesize

    def peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self, expected: str | None = None) -> str:
        tok = self.peek()
        if tok is None or (expected and tok != expected):
            raise SyntaxError(f"expected {expected!r}, got {tok!r}")
        self.i += 1
        return tok

    def parse(self) -> bool:
        val = self.or_()
        if self.peek() is not None:
            raise SyntaxError(f"unexpected token {self.peek()!r}")
        return val

    def or_(self) -> bool:
        val = self.and_()
        while self.peek() == "or":
            self.take()
            rhs = self.and_()
            val = val or rhs
        return val

    def and_(self) -> bool:
        val = self.not_()
        while self.peek() == "and":
            self.take()
            rhs = self.not_()
            val = val and rhs
        return val

    def not_(self) -> bool:
        if self.peek() == "not":
            self.take()
            return not self.not_()
        return self.atom()

    def _set(self) -> list[str]:
        if self.peek() == "them":
            self.take()
            return list(self.hits)
        self.take("(")
        names = []
        while True:
            tok = self.take()
            if tok.endswith("*"):
                names += [k for k in self.hits if k.startswith(tok[:-1])]
            else:
                names.append(tok)
            if self.peek() == ",":
                self.take()
                continue
            self.take(")")
            return names

    @staticmethod
    def _size(tok: str) -> int:
        if tok.endswith("KB"):
            return int(tok[:-2]) * 1024
        if tok.endswith("MB"):
            return int(tok[:-2]) * 1024 * 1024
        return int(tok)

    def atom(self) -> bool:
        tok = self.take()
        if tok == "(":
            val = self.or_()
            self.take(")")
            return val
        if tok in {"true", "false"}:
            return tok == "true"
        if tok == "filesize":
            op, rhs = self.take(), self._size(self.take())
            return {"<": self.filesize < rhs, "<=": self.filesize <= rhs, ">": self.filesize > rhs,
                    ">=": self.filesize >= rhs, "==": self.filesize == rhs, "!=": self.filesize != rhs}[op]
        if tok.startswith("$"):
            return self.hits.get(tok, False)
        if tok in {"any", "all"} or tok.isdigit():
            self.take("of")
            names = self._set()
            n = sum(1 for k in names if self.hits.get(k))
            if tok == "any":
                return n >= 1
            if tok == "all":
                return n == len(names) and n > 0
            return n >= int(tok)
        raise SyntaxError(f"unsupported token {tok!r}")


class FallbackRules:
    def __init__(self, rules: list[Rule]):
        self.rules = rules

    @classmethod
    def from_dir(cls, folder: Path) -> FallbackRules:
        rules: list[Rule] = []
        for f in sorted(folder.glob("*.yar")):
            rules += parse_rules(f.read_text(encoding="utf-8"))
        return cls(rules)

    def match(self, data: bytes) -> list[Match]:
        results = []
        for rule in self.rules:
            hits: dict[str, bool] = {}
            found: list[tuple[int, str, bytes]] = []
            for sd in rule.strings:
                hit = False
                for pat in sd.patterns:
                    for m in pat.finditer(data):
                        hit = True
                        found.append((m.start(), sd.ident, m.group(0)[:64]))
                        if len(found) > 50:
                            break
                hits[sd.ident] = hit
            try:
                ok = _Cond(rule.condition, hits, len(data)).parse()
            except SyntaxError:
                ok = False
            if ok:
                results.append(Match(rule.name, rule.tags, rule.meta, sorted(found)[:20]))
        return results
