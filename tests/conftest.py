import os

import pytest


@pytest.fixture(scope="session")
def workspace(tmp_path_factory):
    home = tmp_path_factory.mktemp("retrace-home")
    old = os.environ.get("RETRACE_HOME")
    os.environ["RETRACE_HOME"] = str(home)
    yield home
    if old is None:
        os.environ.pop("RETRACE_HOME", None)
    else:
        os.environ["RETRACE_HOME"] = old


@pytest.fixture(scope="session")
def demo_case(workspace):
    """The full synthetic scenario, ingested and analysed once for the whole test session."""
    from retrace.cli import build_demo

    return build_demo(reset=True)


@pytest.fixture()
def session(workspace):
    from retrace.core.db import session_scope

    with session_scope() as s:
        yield s


@pytest.fixture()
def findings(demo_case, session):
    from sqlmodel import select

    from retrace.core.models import Finding

    return list(session.exec(select(Finding).where(Finding.case_id == demo_case)))


def by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]
