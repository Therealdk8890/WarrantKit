"""Restart the delivery worker while a persisted transition awaits acknowledgment."""
from importlib.metadata import version
import json
import multiprocessing as mp
from pathlib import Path
import platform
import secrets
import sqlite3
from tempfile import TemporaryDirectory

from acknowledgment import AGENT, REV, storage, writer_main
from agentcontain import Policy, admit, build_agentcontainment_engine, contain
from agentcontain.downstream_commit_fence import DownstreamCommitFence
from agentcontain.downstream_outbox import DurableTransitionOutbox, PendingDownstreamFence
from agentcontain.downstream_transition_delivery import TransitionReceiptVerifier, new_transition_envelope

def receive(conn):
    if not conn.poll(6):
        raise TimeoutError("fixture process failed to answer")
    return conn.recv()

def deliver(outbox_path, conn, key):
    try:
        outbox = DurableTransitionOutbox(outbox_path, verifier=TransitionReceiptVerifier(key))
        def send(envelope):
            conn.send(("deliver", envelope))
            label, receipt = receive(conn)
            assert label == "receipt"
            return receipt
        count = outbox.deliver_pending(AGENT, send)
        outbox.require_verified(AGENT, 1)
        conn.send(("verified", count))
    finally:
        conn.close()

def exercise(mode):
    context = mp.get_context("spawn")
    ck, gk, rk = (secrets.token_bytes(32) for _ in range(3))
    with TemporaryDirectory(prefix="wk-retry-") as temp:
        root = Path(temp)
        db, queue = root / "writer.sqlite", root / "outbox.sqlite"
        helper = DownstreamCommitFence(root / "signer.sqlite", controller_key=ck, gateway_key=gk)
        children = []
        links = []
        def launch(target, *args):
            p, c = context.Pipe()
            args = (args[0], c, *args[1:])
            proc = context.Process(target=target, args=args)
            proc.start()
            c.close()
            children.append(proc)
            links.append(p)
            return proc, p
        def wait_exit(proc):
            proc.join(6)
            assert proc.exitcode == 0
        def call(conn, label, value):
            conn.send((label, value))
            return receive(conn)

        try:
            worker0, w0 = launch(writer_main, db, ck, gk, rk)
            assert receive(w0)[0] == "ready"
            def envelope(epoch, active):
                return new_transition_envelope(helper, agent_id=AGENT, epoch=epoch, active=active)
            def open_queue():
                return DurableTransitionOutbox(queue, verifier=TransitionReceiptVerifier(rk))
            def initialize(e):
                label, receipt = call(w0, "transition", e)
                assert label == "receipt"
                return receipt
            open_queue().enqueue(envelope(0, True))
            assert open_queue().deliver_pending(AGENT, initialize) == 1
            open_queue().require_verified(AGENT, 0)
            initial_save = helper.sign_operation(agent_id=AGENT, epoch=0, operation_id="initial", value="original")
            prepared = helper.sign_operation(agent_id=AGENT, epoch=0, operation_id="pending", value="later")
            assert call(w0, "save", initial_save) == ("saved", True)
            engine = build_agentcontainment_engine(AGENT)
            admission = admit(Policy("restart-fixture"), agent_id=AGENT, engine=engine, runtime_id=engine.runtime_id)
            assert contain(admission).complete and admission.identity.epoch == 1
            queued = envelope(1, False)
            open_queue().enqueue(queued)

            dispatcher0, d0 = launch(deliver, queue, rk)
            assert receive(d0) == ("deliver", queued)
            if mode == "reply_lost":
                label, first_receipt = call(w0, "transition", queued)
                assert label == "receipt" and first_receipt.status == "committed"
            else:
                assert mode == "delivery_lost"
                first_receipt = None
            dispatcher0.terminate()
            dispatcher0.join(6)
            assert dispatcher0.exitcode is not None and dispatcher0.exitcode < 0
            assert open_queue().pending(AGENT) == [queued]
            try:
                open_queue().require_verified(AGENT, 1)
            except PendingDownstreamFence:
                pass
            else:
                raise AssertionError("a pending record cannot count as verified")
            effects = [("initial", "original")]
            before = storage(db)
            assert before == {"authority": (1, 0) if first_receipt else (0, 1), "effects": effects}
            assert call(w0, "stop", None)[0] == "stopped"
            wait_exit(worker0)

            worker1, w1 = launch(writer_main, db, ck, gk, rk)
            assert receive(w1)[0] == "ready"
            assert storage(db) == before
            dispatcher1, d1 = launch(deliver, queue, rk)
            assert receive(d1) == ("deliver", queued)
            tag, receipt = call(w1, "transition", queued)
            assert tag == "receipt"
            if first_receipt is not None:
                assert receipt == first_receipt
            assert storage(db) == {"authority": (1, 0), "effects": effects}
            d1.send(("receipt", receipt))
            assert receive(d1) == ("verified", 1)
            wait_exit(dispatcher1)

            dispatcher2, d2 = launch(deliver, queue, rk)
            assert receive(d2) == ("verified", 0)
            wait_exit(dispatcher2)
            assert open_queue().pending(AGENT) == []
            assert call(w1, "save", prepared) == ("denied", "fenced or stale epoch")
            after = storage(db)
            assert after == {"authority": (1, 0), "effects": effects}
            assert call(w1, "stop", None)[0] == "stopped"
            wait_exit(worker1)
            return dict(case=mode, before_restart=before, after_retry=after,
                        dispatcher_abrupt_exit=dispatcher0.exitcode, writer_reopened_same_db=True,
                        same_request_retried=True, same_receipt=(receipt == first_receipt) if first_receipt else None,
                        verified_before_retry=False, verified_after_retry=True,
                        extra_sends_after_second_restart=0, original_prepared_save_denied=True)
        finally:
            for link in links:
                link.close()
            for child in children:
                if child.is_alive():
                    child.terminate()
                    child.join(6)

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    results = [exercise(mode) for _ in range(3) for mode in ("delivery_lost", "reply_lost")]
    report = {"source": REV, "agentcontainment": version("agentcontainment"),
              "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
              "platform": platform.platform(), "results": results}
    Path("results.json").write_text(json.dumps(report, indent=2)+"\n")
    print("6/6 passed: 3 missing deliveries, 3 lost replies; one verified revocation per retry")
