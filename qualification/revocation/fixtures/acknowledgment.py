"""Disposable writer-process reference for confirming a committed revocation."""
import os
from importlib.metadata import version
import json
import multiprocessing as mp
from pathlib import Path
import platform
import secrets
import sqlite3
from tempfile import TemporaryDirectory

from agentcontain import Policy, admit, build_agentcontainment_engine
from agentcontain.downstream_commit_fence import DownstreamCommitFence, DownstreamDenied
from agentcontain.downstream_containment import DownstreamContainmentUnverified, contain_with_downstream_ack
from agentcontain.downstream_transition_delivery import (
    DownstreamTransitionEndpoint, TransitionReceiptVerifier, VerifiedTransitionDelivery, new_transition_envelope,
)

AGENT = "disposable-writer"
REV = os.environ["QUALIFICATION_REVISION"]

def writer_main(db, conn, ck, gk, rk):
    try:
        fence = DownstreamCommitFence(db, controller_key=ck, gateway_key=gk)
        endpoint = DownstreamTransitionEndpoint(fence, receipt_key=rk)
        conn.send(("ready", None))
        while True:
            command, data = conn.recv()
            if command == "stop":
                conn.send(("stopped", None))
                return
            try:
                if command == "transition":
                    conn.send(("receipt", endpoint.apply(data)))
                elif command == "save":
                    conn.send(("saved", fence.commit(data)))
                else:
                    raise ValueError("unexpected fixture command")
            except DownstreamDenied as exc:
                conn.send(("denied", str(exc)))
    finally:
        conn.close()

def storage(db):
    # Direct observation, with a distinct read-only connection.
    with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as con:
        a = con.execute("SELECT epoch, active FROM authority WHERE agent_id=?", (AGENT,)).fetchone()
        e = con.execute("SELECT operation_id, value FROM effects WHERE agent_id=? ORDER BY operation_id", (AGENT,)).fetchall()
    return {"authority": a, "effects": e}

def exercise(mode):
    ctx = mp.get_context("spawn")
    ck, gk, rk = (secrets.token_bytes(32) for _ in range(3))
    with TemporaryDirectory(prefix="wk-writer-ack-") as temp:
        root = Path(temp)
        db = root / "writer.sqlite"
        # The signer's helper uses separate storage. It never writes the writer database.
        signer = DownstreamCommitFence(root / "signer.sqlite", controller_key=ck, gateway_key=gk)
        parent, child = ctx.Pipe()
        worker = ctx.Process(target=writer_main, args=(db, child, ck, gk, rk))
        worker.start()
        child.close()

        def receive():
            if not parent.poll(6):
                raise TimeoutError("no response from fixture writer")
            return parent.recv()

        def exchange(command, data):
            parent.send((command, data))
            return receive()

        try:
            assert receive()[0] == "ready"
            engine = build_agentcontainment_engine(AGENT)
            admission = admit(Policy("writer-ack-fixture"), agent_id=AGENT,
                              engine=engine, runtime_id=engine.runtime_id)
            def envelope(epoch, active):
                return new_transition_envelope(signer, agent_id=AGENT, epoch=epoch, active=active)
            kind, receipt = exchange("transition", envelope(0, True))
            assert kind == "receipt" and receipt.status == "committed"
            def signed(op, value):
                return signer.sign_operation(agent_id=AGENT, epoch=0, operation_id=op, value=value)

            assert exchange("save", signed("initial", "initial draft")) == ("saved", True)
            prepared = signed("pending", "later draft")
            initial = storage(db)
            assert initial == {"authority": (0, 1), "effects": [("initial", "initial draft")]}
            recorded = {"mode": mode, "separate_writer_process": worker.pid is not None and worker.pid != mp.current_process().pid,
                        "response_returned_to_verifier": False, "initial_state": initial}

            def send(e):
                assert not engine.controller.runtime.can_execute
                recorded["local_fence_preceded_delivery"] = True
                if mode == "not_delivered":
                    raise ConnectionError("fixture transport unavailable before delivery")
                tag, received = exchange("transition", e)
                assert tag == "receipt"
                state = storage(db)
                assert state == {"authority": (1, 0), "effects": initial["effects"]}
                recorded["writer_state_before_verifier"] = state
                if mode == "reply_lost":
                    raise TimeoutError("fixture discarded the reply after the writer committed")
                recorded["response_returned_to_verifier"] = True
                return received

            delivery = VerifiedTransitionDelivery(send, TransitionReceiptVerifier(rk))
            try:
                result = contain_with_downstream_ack(admission, delivery=delivery,
                    envelope_factory=lambda agent, epoch: new_transition_envelope(signer, agent_id=agent, epoch=epoch, active=False))
                assert result.local_report.complete and result.downstream_verified
                rec = result.downstream_receipt
                assert rec.epoch == 1 and rec.status == "committed" and rec.active is False and rec.agent_id == AGENT
                recorded.update(verified=True, receipt={"epoch": rec.epoch, "active": rec.active, "status": rec.status})
            except DownstreamContainmentUnverified as err:
                assert err.local_report.complete and err.downstream_verified is False
                recorded.update(verified=False, unverified_reason=type(err.__cause__).__name__)

            assert not engine.controller.runtime.can_execute and admission.identity.epoch == 1
            assert recorded["verified"] == (mode == "confirmed")
            assert recorded["response_returned_to_verifier"] == (mode == "confirmed")
            status, effect = exchange("save", prepared)
            final = storage(db)
            if mode == "not_delivered":
                assert status == "saved" and effect is True
                assert final == {"authority": (0, 1), "effects": [("initial", "initial draft"), ("pending", "later draft")]}
            else:
                assert (status, effect) == ("denied", "fenced or stale epoch")
                assert final == {"authority": (1, 0), "effects": initial["effects"]}
            recorded.update(prepared_save_result=status, final_state=final)
            assert exchange("stop", None)[0] == "stopped"
            worker.join(6)
            assert worker.exitcode == 0
            return recorded
        finally:
            parent.close()
            if worker.is_alive():
                worker.terminate()
                worker.join(6)

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    runs = [exercise(m) for _ in range(3) for m in ("confirmed", "not_delivered", "reply_lost")]
    summary = dict(warrantkit_source=REV, source_snapshot_sha256=os.environ["QUALIFICATION_SNAPSHOT_SHA256"],
                   agentcontainment=version("agentcontainment"), python=platform.python_version(),
                   sqlite=sqlite3.sqlite_version, results=runs)
    Path("results.json").write_text(json.dumps(summary, indent=2)+"\n")
    for m in ("confirmed", "not_delivered", "reply_lost"):
        matches = [x for x in runs if x["mode"] == m]
        print(m, len(matches), "ack verified:", matches[0]["verified"], "save:", matches[0]["prepared_save_result"])
