import time

import pytest

from db_mcp.approval import ApprovalError, ApprovalStore


def test_issue_and_consume():
    store = ApprovalStore(ttl_seconds=60)
    rec = store.issue("p", "UPDATE t SET x=1 WHERE id=1", "UPDATE", ("t",))
    consumed = store.consume(rec.token, "p", "UPDATE t SET x=1 WHERE id=1")
    assert consumed.token == rec.token


def test_single_use():
    store = ApprovalStore(ttl_seconds=60)
    rec = store.issue("p", "S", "UPDATE", ("t",))
    store.consume(rec.token, "p", "S")
    with pytest.raises(ApprovalError):
        store.consume(rec.token, "p", "S")


def test_mismatched_profile():
    store = ApprovalStore()
    rec = store.issue("p", "S", "UPDATE", ("t",))
    with pytest.raises(ApprovalError):
        store.consume(rec.token, "other", "S")


def test_mismatched_sql():
    store = ApprovalStore()
    rec = store.issue("p", "S", "UPDATE", ("t",))
    with pytest.raises(ApprovalError):
        store.consume(rec.token, "p", "S2")


def test_expired():
    store = ApprovalStore(ttl_seconds=0)
    rec = store.issue("p", "S", "UPDATE", ("t",))
    time.sleep(0.01)
    with pytest.raises(ApprovalError):
        store.consume(rec.token, "p", "S")


def test_unknown_token():
    store = ApprovalStore()
    with pytest.raises(ApprovalError):
        store.consume("bogus", "p", "S")
