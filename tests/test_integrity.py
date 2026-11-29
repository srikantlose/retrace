import os
import stat

from sqlmodel import select

from retrace.core import custody
from retrace.core.case import create_case, evidence_path, ingest_path, verify_case
from retrace.core.models import CustodyEntry, Evidence


def test_acquisition_hashes_copy_and_detects_tampering(workspace, session, tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("contact 203.0.113.99 via hxxp://bad[.]example/x\n", encoding="utf-8")
    case = create_case(session, "Integrity test", actor="tester")
    [ev] = ingest_path(session, case, src, actor="tester")
    copy = evidence_path(ev)
    assert copy.exists() and not os.access(copy, os.W_OK)  # working copy is read-only

    results, chain_ok = verify_case(session, case, actor="tester")
    assert chain_ok and all(r.ok for r in results)

    os.chmod(copy, stat.S_IWRITE | stat.S_IREAD)
    copy.write_text("tampered", encoding="utf-8")
    results, _ = verify_case(session, case, actor="tester")
    assert [r.status for r in results] == ["HASH MISMATCH"]


def test_duplicate_acquisition_is_deduplicated(workspace, session, tmp_path):
    f = tmp_path / "same.txt"
    f.write_text("same bytes", encoding="utf-8")
    case = create_case(session, "Dedup test", actor="tester")
    ingest_path(session, case, f, actor="tester")
    assert ingest_path(session, case, f, actor="tester") == []
    assert len(list(session.exec(select(Evidence).where(Evidence.case_id == case.id)))) == 1


def test_custody_chain_detects_edits(workspace, session, tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("x", encoding="utf-8")
    case = create_case(session, "Chain test", actor="tester")
    ingest_path(session, case, f, actor="tester")
    assert custody.verify_chain(session, case.id) == (True, None)
    entry = session.exec(select(CustodyEntry).where(CustodyEntry.case_id == case.id).order_by(CustodyEntry.id)).first()
    entry.actor = "someone-else"  # rewrite history
    session.add(entry)
    session.flush()
    ok, broken = custody.verify_chain(session, case.id)
    assert not ok and broken == entry.id


def test_delete_case_with_derived_evidence(workspace, session, tmp_path):
    from retrace.core.case import case_dir, delete_case
    from retrace.demo.generators.email import write_phish

    eml = tmp_path / "phish.eml"
    write_phish(eml)
    case = create_case(session, "Delete test", actor="tester")
    ingest_path(session, case, eml, actor="tester")
    evs = list(session.exec(select(Evidence).where(Evidence.case_id == case.id)))
    assert any(e.parent_id for e in evs)  # the attachment was extracted as child evidence
    delete_case(session, case.id)
    session.flush()
    assert not list(session.exec(select(Evidence).where(Evidence.case_id == "delete-test")))
    assert not case_dir("delete-test").exists()
