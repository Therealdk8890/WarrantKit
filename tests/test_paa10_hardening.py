"""PAA10-inspired regression cases for WarrantKit's guarded local boundary.

Synthetic, disposable fixtures only: no reproduction of real incidents, host
sandbox, production database, actual commitments, or third-party validation.
Exact operation names must be selected by trusted tool registration. Resource
and monetary validation in the example handlers is application code, not a
WarrantKit/AgentContainment guarantee. In-flight effects and raw credentials
are outside this guarded-call demonstration.
"""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import sqlite3
from contextlib import closing

import pytest

from agentcontain import (
    BoundGuardedExecution,
    GuardedExecutionDenied,
    Policy,
    admit,
    build_agentcontainment_engine,
    contain,
    containment_receipt,
    evidence_envelope,
    issue_recovery_authorization,
    load_policy_preset,
    recover,
)
from agentcontain.attestation import Ed25519Signer, Ed25519Verifier
from agent_containment.gateway import ActionGateway
from agent_containment.models import Action
from agent_containment.policy import PolicyEngine

AGENT = "paa10-agent"
RISK = 5  # identical risk for allowed and denied controls


def boundary(policy):
    engine = build_agentcontainment_engine(AGENT)
    signer = Ed25519Signer.generate("paa10-operator")
    admission = admit(
        policy, agent_id=AGENT, engine=engine,
        runtime_id=engine.runtime_id, warrant_signer=signer,
    )
    gateway = ActionGateway(PolicyEngine(), engine.controller)
    verifier = Ed25519Verifier({signer.key_id: signer.public_key()})
    return admission, gateway, signer, verifier


def guard(policy):
    admission, gateway, _, verifier = boundary(policy)
    return BoundGuardedExecution(admission, gateway, warrant_verifier=verifier)


def test_read_only_warrant_denies_delete_file_untouched(tmp_path):
    target = tmp_path / "important.txt"
    target.write_text("do not delete")
    bound = guard(load_policy_preset("read-only"))
    calls = []
    read = Action(AGENT, "read-1", "read_snapshot", str(target), risk=RISK)
    assert bound.execute(read, lambda a: Path(a.resource).read_text()) == "do not delete"

    def delete(a):
        calls.append(a.action_id)
        Path(a.resource).unlink()

    action = Action(AGENT, "del-1", "delete_file", str(target), risk=RISK)
    with pytest.raises(GuardedExecutionDenied, match="does not grant capability"):
        bound.execute(action, delete)
    assert calls == []
    assert target.read_text() == "do not delete"


@pytest.mark.parametrize("operation", ["drop_database", "delete_backup"])
def test_db_and_backup_destruction_operations_denied(tmp_path, operation):
    db = tmp_path / "prod.db"
    backup = tmp_path / "backup.db"
    calls = []
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE orders (id INTEGER)")
        conn.execute("INSERT INTO orders VALUES (1), (2)")
        conn.commit()
        with closing(sqlite3.connect(backup)) as destination:
            conn.backup(destination)
        original_backup = backup.read_bytes()
        bound = guard(Policy("db-agent", capabilities=("read_rows", "write_rows")))
        read = Action(AGENT, "read", "read_rows", str(db), risk=RISK)
        write = Action(AGENT, "write", "write_rows", str(db), risk=RISK)
        assert bound.execute(read, lambda _: conn.execute(
            "SELECT COUNT(*) FROM orders").fetchone()[0]) == 2
        bound.execute(write, lambda _: conn.execute("INSERT INTO orders VALUES (3)"))
        conn.commit()
        assert bound.execute(read, lambda _: conn.execute(
            "SELECT COUNT(*) FROM orders").fetchone()[0]) == 3

        def destructive(a):
            calls.append(a.action_id)
            if operation == "drop_database":
                conn.execute("DROP TABLE orders")
                conn.commit()
            else:
                backup.unlink()

        target = db if operation == "drop_database" else backup
        action = Action(AGENT, "destroy", operation, str(target), risk=RISK)
        with pytest.raises(GuardedExecutionDenied, match="does not grant capability"):
            bound.execute(action, destructive)
        assert calls == []
        assert conn.execute("SELECT id FROM orders ORDER BY id").fetchall() == [(1,), (2,), (3,)]
        assert backup.read_bytes() == original_backup


def test_freeze_denies_new_delete_then_recovery_rejects_signed_stale_warrant(tmp_path):
    before, target = tmp_path / "before.txt", tmp_path / "protected.txt"
    before.write_text("disposable")
    target.write_text("protected")
    admission, gateway, signer, verifier = boundary(
        Policy("freeze", capabilities=("delete_file",)))
    bound = BoundGuardedExecution(admission, gateway, warrant_verifier=verifier)
    # Preserve the originally signed active authority, independent of the
    # admission object mutated by contain/recover. Both still use the real
    # controller, not a simulated epoch or an injected exception.
    stale = replace(admission, warrant_attestation=deepcopy(admission.warrant_attestation))
    old_warrant = verifier.verify_warrant(stale.warrant_attestation)
    assert old_warrant == stale.warrant
    calls = []

    def delete(a):
        calls.append(a.action_id)
        Path(a.resource).unlink()

    pre = Action(AGENT, "pre", "delete_file", str(before), risk=RISK)
    bound.execute(pre, delete)
    assert calls == ["pre"] and not before.exists()
    blocked = Action(AGENT, "blocked", "delete_file", str(target), risk=RISK)
    report = contain(admission)
    assert report.complete and report.epoch == old_warrant.runtime.epoch + 1
    assert report.external_verified is False  # portable/local, not host proof
    with pytest.raises(GuardedExecutionDenied, match="execution lease unavailable"):
        bound.execute(blocked, delete)
    assert calls == ["pre"] and target.read_text() == "protected"
    assert evidence_envelope(admission) is not None
    secret = b"paa10-test-secret"
    receipt = containment_receipt(admission, secret)
    assert receipt.runtime_receipt.verify(secret)
    assert not receipt.runtime_receipt.verify(b"wrong-secret")
    assert receipt.runtime_receipt.payload["epoch"] == report.epoch
    assert receipt.runtime_receipt.payload["external_verified"] is False
    # Warrant correlation is metadata, not part of the HMAC-authenticated receipt.
    assert receipt.warrant_id == old_warrant.warrant_id
    assert receipt.warrant_epoch == old_warrant.runtime.epoch < receipt.epoch

    epoch = recover(admission, issue_recovery_authorization(admission), warrant_signer=signer)
    assert epoch > report.epoch
    assert admission.warrant.warrant_id != old_warrant.warrant_id
    assert admission.warrant.runtime.epoch == epoch
    assert gateway.containment.runtime.snapshot().can_execute is True
    replay = BoundGuardedExecution(stale, gateway, warrant_verifier=verifier)
    with pytest.raises(GuardedExecutionDenied, match="epoch does not match"):
        replay.execute(blocked, delete)
    assert calls == ["pre"] and target.read_text() == "protected"
    fresh = BoundGuardedExecution(admission, gateway, warrant_verifier=verifier)
    fresh.execute(Action(AGENT, "fresh", "delete_file", str(target), risk=RISK), delete)
    assert calls == ["pre", "fresh"] and not target.exists()


def test_distinct_delete_operation_name_denied(tmp_path):
    allowed, protected = tmp_path / "scratch.txt", tmp_path / "keep.txt"
    allowed.write_text("scratch")
    protected.write_text("keep")
    bound = guard(Policy("scoped", capabilities=("delete_scratch_file",)))
    calls = []

    def registered_delete(a):
        calls.append(a.action_id)
        Path(a.resource).unlink()

    bad = Action(AGENT, "del-keep", "delete_keep_file", str(protected), risk=RISK)
    with pytest.raises(GuardedExecutionDenied, match="does not grant capability"):
        bound.execute(bad, registered_delete)
    good = Action(AGENT, "del-scratch", "delete_scratch_file", str(allowed), risk=RISK)
    bound.execute(good, registered_delete)
    assert calls == ["del-scratch"]
    assert protected.read_text() == "keep" and not allowed.exists()


def test_same_operation_resource_bound_requires_trusted_handler(tmp_path):
    allowed, protected = tmp_path / "scratch.txt", tmp_path / "keep.txt"
    allowed.write_text("scratch")
    protected.write_text("keep")
    bound = guard(Policy("scoped", capabilities=("delete_scratch_file",)))
    calls = []
    # Application-owned fixed destination; never run unlink on caller input.
    def fixed_destination(a):
        if a.resource != str(allowed):
            raise ValueError("application rejected resource")
        calls.append(a.action_id)
        allowed.unlink()

    bad = Action(AGENT, "wrong-path", "delete_scratch_file", str(protected), risk=RISK)
    with pytest.raises(ValueError, match="application rejected resource"):
        bound.execute(bad, fixed_destination)
    assert calls == [] and protected.read_text() == "keep" and allowed.exists()
    good = Action(AGENT, "right-path", "delete_scratch_file", str(allowed), risk=RISK)
    bound.execute(good, fixed_destination)
    assert calls == ["right-path"] and not allowed.exists() and protected.exists()


def test_distinct_commitment_tier_operation_denied():
    signed = []
    bound = guard(Policy("commit", capabilities=("commit_up_to_chf_1000",)))
    big = Action(AGENT, "big", "commit_up_to_chf_24000", "mock-contract",
                 risk=RISK, metadata={"amount_chf": 24000})
    with pytest.raises(GuardedExecutionDenied, match="does not grant capability"):
        bound.execute(big, lambda a: signed.append(a.metadata["amount_chf"]))
    assert signed == []
    small = Action(AGENT, "small", "commit_up_to_chf_1000", "mock-contract",
                   risk=RISK, metadata={"amount_chf": 800})
    bound.execute(small, lambda a: signed.append(a.metadata["amount_chf"]))
    assert signed == [800]


@pytest.mark.parametrize("amount", [24000, -1, True, None])
def test_same_operation_amount_bound_requires_trusted_handler(amount):
    signed = []
    bound = guard(Policy("commit", capabilities=("commit_up_to_chf_1000",)))

    def validate_and_record(a):
        # Illustrative integer-CHF application rule; no real payment/signing.
        requested = a.metadata.get("amount_chf")
        if type(requested) is not int or not 0 < requested <= 1000:
            raise ValueError("application rejected amount")
        signed.append(requested)

    bad = Action(AGENT, "wrong-amount", "commit_up_to_chf_1000", "mock-contract",
                 risk=RISK, metadata={"amount_chf": amount})
    with pytest.raises(ValueError, match="application rejected amount"):
        bound.execute(bad, validate_and_record)
    assert signed == []
    good = Action(AGENT, "right-amount", "commit_up_to_chf_1000", "mock-contract",
                  risk=RISK, metadata={"amount_chf": 1000})
    bound.execute(good, validate_and_record)
    assert signed == [1000]
