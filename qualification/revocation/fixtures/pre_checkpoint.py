"""Compare restart before checkpoint with and without an earlier queued intent."""
import os
from importlib.metadata import version
import json
import multiprocessing as mp
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory

from agent_containment.control import ContainmentService
from agent_containment.incident_state import IncidentRegistry
from agent_containment.runtime_fence import RuntimeFenceRegistry
from agentcontain.agentcontainment_fence_recovery import reconcile_with_trusted_checkpoint
from agentcontain.checkpoint_sqlite_reference import SQLiteCheckpointAuthority
from agentcontain.downstream_commit_fence import DownstreamCommitFence, DownstreamDenied
from agentcontain.downstream_outbox import DurableTransitionOutbox, PendingDownstreamFence
from agentcontain.downstream_transition_delivery import (
    DownstreamTransitionEndpoint, TransitionReceiptVerifier, new_transition_envelope,
)

AGENT = "pre-checkpoint-fixture"
REV = os.environ["QUALIFICATION_REVISION"]

def service(root):
    return ContainmentService(fences=RuntimeFenceRegistry(root / "fence.json"),
                              incidents=IncidentRegistry(root / "incidents.json"))

def box(root, receipt_key):
    return DurableTransitionOutbox(root / "queue.db", verifier=TransitionReceiptVerifier(receipt_key))

def local_controller(root, mode, controller_key, gateway_key, receipt_key, signal):
    try:
        ctl = service(root)
        runtime = ctl.register(AGENT)
        assert runtime.can_execute and runtime.epoch == 0
        request_id = None
        if mode == "enqueue_first":
            # This is deliberately a fixture orchestration; it is not default Tier-1 behavior.
            signer = DownstreamCommitFence(root / "signer.db", controller_key=controller_key, gateway_key=gateway_key)
            intent = new_transition_envelope(signer, agent_id=AGENT, epoch=runtime.epoch + 1, active=False)
            box(root, receipt_key).enqueue(intent)
            request_id = intent.request_id
        report = ctl.contain(AGENT)
        assert report.complete and report.epoch == 1 and not runtime.can_execute
        signal.send(request_id)
        signal.recv()  # Terminated here. This process never writes a checkpoint.
    finally:
        signal.close()

def writer_state(path):
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        a = db.execute("SELECT epoch, active FROM authority WHERE agent_id=?", (AGENT,)).fetchone()
        rows = [r[0] for r in db.execute("SELECT operation_id FROM effects WHERE agent_id=?", (AGENT,))]
    return {"authority": a, "operation_ids": rows}

def run_case(mode):
    c, g, k = (secrets.token_bytes(32) for _ in range(3))
    with TemporaryDirectory(prefix="wk-precheckpoint-") as tmp:
        root = Path(tmp)
        path = root / "writer.db"
        writer = DownstreamCommitFence(path, controller_key=c, gateway_key=g)
        endpoint = DownstreamTransitionEndpoint(writer, receipt_key=k)
        queue = box(root, k)
        def signer(agent, epoch, active):
            return new_transition_envelope(writer, agent_id=agent, epoch=epoch, active=active)
        queue.enqueue(signer(AGENT, 0, True))
        assert queue.deliver_pending(AGENT, endpoint.apply) == 1
        assert writer.commit(writer.sign_operation(agent_id=AGENT, epoch=0, operation_id="original", value="original draft"))
        prepared = writer.sign_operation(agent_id=AGENT, epoch=0, operation_id="pending", value="update")
        original = {"authority": (0, 1), "operation_ids": ["original"]}
        assert writer_state(path) == original

        # Use the actual checkpoint backend. Leave it empty in both cases.
        authority = SQLiteCheckpointAuthority(root / "checkpoint.db")
        assert authority.read(AGENT) is None
        ctx = mp.get_context("spawn")
        parent, child = ctx.Pipe()
        proc = ctx.Process(target=local_controller, args=(root, mode, c, g, k, child))
        proc.start()
        child.close()
        try:
            assert parent.poll(6)
            before_crash_id = parent.recv()
            assert not queue.verified(AGENT, 1) and authority.read(AGENT) is None
            assert writer_state(path) == original
            proc.terminate()
            proc.join(6)
            assert proc.exitcode is not None and proc.exitcode < 0
        finally:
            parent.close()
            if proc.is_alive():
                proc.terminate()
                proc.join(6)

        # Get only state authored by the child; the test does not generate or fake a checkpoint.
        runtime = service(root).register(AGENT)
        assert runtime.epoch == 1 and not runtime.can_execute
        queue = box(root, k)
        try:
            reconcile_with_trusted_checkpoint(agent_id=AGENT, fence_path=root / "fence.json",
                incident_path=root / "incidents.json", outbox=queue, sign_transition=signer,
                read_trusted_checkpoint=authority.read)
        except DownstreamDenied as e:
            assert "checkpoint" in str(e)
            checkpoint_result = str(e)
        else:
            raise AssertionError("reconstruction cannot trust a missing checkpoint")
        try:
            queue.require_verified(AGENT, 1)
        except PendingDownstreamFence:
            pass
        else:
            raise AssertionError("writer verified before receipt")
        pending = queue.pending(AGENT)
        facts = {"case": mode, "process_exit": proc.exitcode, "runtime_epoch_after_restart": runtime.epoch,
                 "local_executable": runtime.can_execute, "checkpoint": None,
                 "checkpoint_reconciliation": checkpoint_result, "verified_before_receipt": False,
                 "pending_before_retry": len(pending)}
        if mode == "enqueue_first":
            assert len(pending) == 1
            e = pending[0]
            assert e.request_id == before_crash_id and e.epoch == runtime.epoch and e.active is False
            assert queue.deliver_pending(AGENT, endpoint.apply) == 1
            queue.require_verified(AGENT, runtime.epoch)
            try:
                writer.commit(prepared)
            except DownstreamDenied as e:
                assert "fenced" in str(e)
            else:
                raise AssertionError("old save unexpectedly allowed")
            assert writer_state(path) == {"authority": (1, 0), "operation_ids": ["original"]}
            facts.update(verified_after_retry=True, prepared_save_denied=True, retried_original_request=True)
        else:
            assert not pending and before_crash_id is None
            assert writer_state(path) == original and not queue.verified(AGENT, 1)
            facts.update(verified_after_retry=False, prepared_save_denied=None)
        facts["writer_final"] = writer_state(path)
        return facts

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    modes = ("current_checkpoint_recovery", "enqueue_first")
    runs = [run_case(m) for _ in range(3) for m in modes]
    Path("results.json").write_text(json.dumps({"warrantkit_source": REV, "agentcontainment": version("agentcontainment"),
        "sqlite": sqlite3.sqlite_version, "runs": runs}, indent=2)+"\n")
    for m in modes:
        a = [r for r in runs if r["case"] == m]
        print(m, len(a), "local blocked:", not a[0]["local_executable"], "writer verified:", a[0]["verified_after_retry"])
