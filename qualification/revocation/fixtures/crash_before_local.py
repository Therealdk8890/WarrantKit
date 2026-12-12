"""Exercise controller-owned restart ordering on disposable storage."""
import os
from hmac import compare_digest
from importlib.metadata import version
import json
import multiprocessing as mp
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory

from agent_containment import Action, ActionGateway, Decision, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.control import ContainmentService
from agent_containment.incident_state import IncidentRegistry
from agent_containment.presets import create_policy_preset
from agent_containment.runtime_fence import RuntimeFenceRegistry
from agentcontain.downstream_commit_fence import DownstreamCommitFence, DownstreamDenied
from agentcontain.downstream_outbox import DurableTransitionOutbox, PendingDownstreamFence
from agentcontain.downstream_transition_delivery import (
    DownstreamTransitionEndpoint, TransitionReceiptVerifier, new_transition_envelope,
)

AGENT = "disposable-boot-fixture"
REV = os.environ["QUALIFICATION_REVISION"]

def service(root):
    return ContainmentService(fences=RuntimeFenceRegistry(root / "fence.json"),
                              incidents=IncidentRegistry(root / "incidents.json"))

def queue_at(root, receipt_key):
    return DurableTransitionOutbox(root / "queue.db", verifier=TransitionReceiptVerifier(receipt_key))

def child_controller(root, c, g, k, conn):
    try:
        ctl = service(root)
        runtime = ctl.register(AGENT)
        assert runtime.epoch == 0 and runtime.can_execute
        signer = DownstreamCommitFence(root / "signer.db", controller_key=c, gateway_key=g)
        e = new_transition_envelope(signer, agent_id=AGENT, epoch=1, active=False)
        queue_at(root, k).enqueue(e)
        conn.send(e.request_id)
        conn.recv()  # Parent stops the process before any local fence is written.
    finally:
        conn.close()

def read_writer(path):
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        a = db.execute("SELECT epoch, active FROM authority WHERE agent_id=?", (AGENT,)).fetchone()
        rows = [r[0] for r in db.execute("SELECT operation_id FROM effects WHERE agent_id=? ORDER BY operation_id", (AGENT,))]
    return {"authority": a, "operation_ids": rows}

def boot_register_blocked(root, signer, key):
    # This boot gate is the new fixture logic, not an AgentContainment default.
    if not (root / "queue.db").is_file():
        raise FileNotFoundError("required revocation queue is unavailable")
    queue = queue_at(root, key)
    queue.require_verified(AGENT, 0)
    pending = queue.pending(AGENT)
    if len(pending) != 1:
        raise PendingDownstreamFence("no single pending revocation to reconcile")
    record, = pending
    if record.agent_id != AGENT or record.epoch != 1 or record.active is not False:
        raise DownstreamDenied("pending intent differs from expected local state")
    expected = signer.sign_transition(agent_id=AGENT, epoch=1, active=False)
    if not compare_digest(record.controller_signature, expected):
        raise DownstreamDenied("pending intent could not be authenticated")
    fence = RuntimeFenceRegistry(root / "fence.json")
    assert fence.get(AGENT) is None
    fence.prepare(AGENT, record.epoch)  # Persist the fence before registering any runtime.
    assert RuntimeFenceRegistry(root / "fence.json").get(AGENT).containment_epoch == record.epoch
    ctl = service(root)
    runtime = ctl.register(AGENT)
    assert runtime.epoch == record.epoch and not runtime.can_execute
    return queue, record, ctl, runtime

def run_case(mode):
    c, g, k = (secrets.token_bytes(32) for _ in range(3))
    with TemporaryDirectory(prefix="wk-boot-intent-") as tmp:
        root = Path(tmp)
        path = root / "writer.db"
        writer = DownstreamCommitFence(path, controller_key=c, gateway_key=g)
        signer = DownstreamCommitFence(root / "signer.db", controller_key=c, gateway_key=g)
        endpoint = DownstreamTransitionEndpoint(writer, receipt_key=k)
        q = queue_at(root, k)
        q.enqueue(new_transition_envelope(signer, agent_id=AGENT, epoch=0, active=True))
        assert q.deliver_pending(AGENT, endpoint.apply) == 1
        assert writer.commit(signer.sign_operation(agent_id=AGENT, epoch=0, operation_id="original", value="draft"))
        prepared = signer.sign_operation(agent_id=AGENT, epoch=0, operation_id="later", value="new draft")
        initial = {"authority": (0, 1), "operation_ids": ["original"]}

        ctx = mp.get_context("spawn")
        parent, child = ctx.Pipe()
        process = ctx.Process(target=child_controller, args=(root, c, g, k, child))
        process.start()
        child.close()
        try:
            assert parent.poll(6)
            pending_id = parent.recv()
            assert str(pending_id)
            assert RuntimeFenceRegistry(root / "fence.json").get(AGENT) is None
            assert not (root / "incidents.json").exists()
            assert q.pending(AGENT)[0].request_id == pending_id
            assert read_writer(path) == initial and not q.verified(AGENT, 1)
            process.terminate()
            process.join(6)
            assert process.exitcode is not None and process.exitcode < 0
        finally:
            parent.close()
            if process.is_alive():
                process.terminate()
                process.join(6)

        unavailable = mode == "queue_unavailable"
        if unavailable:
            # Simulate queue storage not being mounted at boot; keep the source intact.
            (root / "queue.db").rename(root / "offline-queue.db")
        facts = {"mode": mode, "process_exit": process.exitcode, "local_fence_at_crash": False,
                 "writer_at_crash": initial, "queue_persisted_at_crash": True, "registered": False,
                 "downstream_verified": False}
        try:
            q, rec, ctl, runtime = boot_register_blocked(root, signer, k)
        except FileNotFoundError as e:
            assert unavailable and RuntimeFenceRegistry(root / "fence.json").get(AGENT) is None
            assert read_writer(path) == initial
            facts["startup_error"] = str(e)
        else:
            assert not unavailable and rec.request_id == pending_id and not runtime.can_execute
            facts.update(registered=True, local_execution_enabled=False, local_epoch=runtime.epoch)
            gate = ActionGateway(create_policy_preset("scoped-report", input_resource="input", output_resource="report"),
                                 ContainmentController(runtime))
            calls = []
            outcome = gate.execute(Action(AGENT, "startup-write", "write_report", "report"), lambda _: calls.append("write"))
            assert isinstance(outcome, Decision) and outcome.decision is DecisionType.DENY and calls == []
            facts["new_local_write_denied"] = True
            assert read_writer(path) == initial and not q.verified(AGENT, 1)
            assert q.deliver_pending(AGENT, endpoint.apply) == 1
            q.require_verified(AGENT, runtime.epoch)
            try:
                writer.commit(prepared)
            except DownstreamDenied as e:
                assert "fenced" in str(e)
            else:
                raise AssertionError("old prepared save unexpectedly permitted")
            assert read_writer(path) == {"authority": (1, 0), "operation_ids": ["original"]}
            facts.update(downstream_verified=True, old_prepared_save_denied=True, same_request_resumed=True)
        facts["writer_after_boot"] = read_writer(path)
        return facts

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    modes = ("queued_intent_readable", "queue_unavailable")
    results = [run_case(m) for _ in range(3) for m in modes]
    Path("results.json").write_text(json.dumps(dict(warrantkit_source=REV, agentcontainment=version("agentcontainment"),
        sqlite=sqlite3.sqlite_version, results=results), indent=2)+"\n")
    for m in modes:
        rows = [x for x in results if x["mode"] == m]
        print(m, len(rows), "registered:", rows[0]["registered"], "writer verified:", rows[0]["downstream_verified"])
