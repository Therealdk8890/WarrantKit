"""Process restart between a durable local fence and the downstream enqueue."""
import os
from dataclasses import asdict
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
from agentcontain.agentcontainment_fence_recovery import (
    TrustedRegistryCheckpoint, agent_registry_checkpoint, reconcile_with_trusted_checkpoint,
)
from agentcontain.downstream_commit_fence import DownstreamCommitFence, DownstreamDenied
from agentcontain.downstream_outbox import DurableTransitionOutbox, PendingDownstreamFence
from agentcontain.downstream_transition_delivery import (
    DownstreamTransitionEndpoint, TransitionReceiptVerifier, new_transition_envelope,
)

AGENT = "crash-window-fixture"
REV = os.environ["QUALIFICATION_REVISION"]

def service(fence, incident):
    return ContainmentService(fences=RuntimeFenceRegistry(fence), incidents=IncidentRegistry(incident))

def crash_process(fence, incident, conn):
    try:
        controller = service(fence, incident)
        runtime = controller.register(AGENT)
        assert runtime.can_execute
        result = controller.contain(AGENT)
        assert result.epoch == 1 and result.complete and not runtime.can_execute
        conn.send((result.epoch, runtime.can_execute))
        conn.recv()  # Parent stops this process here, before any outbox enqueue.
    finally:
        conn.close()

def observed(db):
    with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as c:
        return {"authority": c.execute("SELECT epoch, active FROM authority WHERE agent_id=?", (AGENT,)).fetchone(),
                "effect_ids": [x[0] for x in c.execute("SELECT operation_id FROM effects WHERE agent_id=? ORDER BY operation_id", (AGENT,))]}

def run_case(mode):
    with TemporaryDirectory(prefix="wk-preenqueue-") as temp:
        root = Path(temp)
        fence, incident, checkpoint_file = [root / f for f in ("fence.json", "incidents.json", "fixture-checkpoint.json")]
        out_path, writer_path = root / "outbox.db", root / "writer.db"
        ck, gk, rk = (secrets.token_bytes(32) for _ in range(3))
        writer = DownstreamCommitFence(writer_path, controller_key=ck, gateway_key=gk)
        endpoint = DownstreamTransitionEndpoint(writer, receipt_key=rk)
        verifier = TransitionReceiptVerifier(rk)
        box = DurableTransitionOutbox(out_path, verifier=verifier)
        def signer(agent, epoch, active):
            return new_transition_envelope(writer, agent_id=agent, epoch=epoch, active=active)
        box.enqueue(signer(AGENT, 0, True))
        assert box.deliver_pending(AGENT, endpoint.apply) == 1
        assert writer.commit(writer.sign_operation(agent_id=AGENT, epoch=0, operation_id="original", value="first draft"))
        prepared = writer.sign_operation(agent_id=AGENT, epoch=0, operation_id="pending", value="later draft")

        ctx = mp.get_context("spawn")
        parent, child = ctx.Pipe()
        proc = ctx.Process(target=crash_process, args=(fence, incident, child))
        proc.start()
        child.close()
        try:
            assert parent.poll(7) and parent.recv() == (1, False)
            assert box.pending(AGENT) == [] and not box.verified(AGENT, 1)
            assert observed(writer_path) == {"authority": (0, 1), "effect_ids": ["original"]}
            # Fixture-controlled checkpoint: pin the known-good records prior to the
            # injected crash. No production external trust provider is implied.
            cp = agent_registry_checkpoint(agent_id=AGENT, fence_bytes=fence.read_bytes(),
                                           incident_bytes=incident.read_bytes())
            assert cp.epoch == 1
            checkpoint_file.write_text(json.dumps(asdict(cp)))
            proc.terminate()
            proc.join(7)
            assert proc.exitcode is not None and proc.exitcode < 0
        finally:
            parent.close()
            if proc.is_alive():
                proc.terminate()
                proc.join(7)

        # Simulate missing state on restart only in the negative cases.
        if mode == "missing_fence":
            fence.unlink()
        if mode == "missing_all_records":
            fence.unlink()
            incident.unlink()
            checkpoint_file.unlink()

        box = DurableTransitionOutbox(out_path, verifier=verifier)
        facts = {"case": mode, "process_exit": proc.exitcode, "enqueue_at_crash": False,
                 "local_admitted_on_restart": False, "verified": False}
        def trusted(_agent):
            if not checkpoint_file.is_file():
                return None
            return TrustedRegistryCheckpoint(**json.loads(checkpoint_file.read_text()))
        try:
            recovered = reconcile_with_trusted_checkpoint(agent_id=AGENT, fence_path=fence,
                incident_path=incident, outbox=box, sign_transition=signer, read_trusted_checkpoint=trusted)
        except DownstreamDenied as e:
            assert mode != "trusted_records"
            assert box.pending(AGENT) == [] and not box.verified(AGENT, 1)
            facts["recovery_error"] = str(e)
            if mode == "missing_fence":
                # The surviving local incident independently restores containment.
                local = service(fence, incident).register(AGENT)
                assert local.epoch == 1 and not local.can_execute
                facts["local_restored_contained"] = True
            else:
                # The startup gate does NOT call register without trusted state.
                facts["startup_gate_withheld_registration"] = True
            assert observed(writer_path) == {"authority": (0, 1), "effect_ids": ["original"]}
        else:
            assert mode == "trusted_records" and recovered.epoch == 1 and recovered.active is False
            local = service(fence, incident).register(AGENT)
            assert local.epoch == 1 and not local.can_execute
            facts["local_restored_contained"] = True
            assert box.pending(AGENT) == [recovered]
            try:
                box.require_verified(AGENT, 1)
            except PendingDownstreamFence:
                facts["unverified_before_reply"] = True
            else:
                raise AssertionError("premature verified status")
            assert box.deliver_pending(AGENT, endpoint.apply) == 1
            box.require_verified(AGENT, 1)
            try:
                writer.commit(prepared)
            except DownstreamDenied:
                facts["prepared_save_denied"] = True
            else:
                raise AssertionError("prepared save unexpectedly admitted")
            facts["verified"] = True
            assert observed(writer_path) == {"authority": (1, 0), "effect_ids": ["original"]}
        facts["writer_after_recovery"] = observed(writer_path)
        return facts

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    modes = ("trusted_records", "missing_fence", "missing_all_records")
    results = [run_case(mode) for _ in range(3) for mode in modes]
    Path("results.json").write_text(json.dumps({"warrantkit_source": REV, "agentcontainment": version("agentcontainment"),
                                                "sqlite": sqlite3.sqlite_version, "results": results}, indent=2)+"\n")
    for mode in modes:
        rows = [i for i in results if i["case"] == mode]
        print(mode, len(rows), "verified:", rows[0]["verified"],
              "writer:", rows[0]["writer_after_recovery"]["authority"], rows[0].get("recovery_error", ""))
