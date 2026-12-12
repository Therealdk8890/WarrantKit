"""Observe one ordinary paused write at a trusted transactional boundary."""
import os
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event

from agent_containment import Action, ActionGateway, Decision, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.presets import create_policy_preset
from agent_containment.runtime import Runtime
from downstream_commit_fence import DownstreamCommitFence, DownstreamDenied

AGENT = "disposable-report"
PIN = os.environ["QUALIFICATION_REVISION"]

def read_storage(path):
    # Separate read-only connection, not interpretation of the writer's response.
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as connection:
        authority = list(connection.execute("SELECT epoch, active FROM authority WHERE agent_id = ?", (AGENT,)))
        rows = list(connection.execute("SELECT operation_id, value FROM effects WHERE agent_id = ? ORDER BY operation_id", (AGENT,)))
    return {"authority": authority, "rows": rows}

def run_case(order):
    zero = [("initial", "original draft")]
    one = zero + [("pending", "new draft")]
    with TemporaryDirectory(prefix="ac-commit-proof-") as temp:
        path = Path(temp) / "draft.sqlite"
        writer = DownstreamCommitFence(path, controller_key=secrets.token_bytes(32), gateway_key=secrets.token_bytes(32))
        runtime = Runtime(AGENT)
        ctl = ContainmentController(runtime)
        gateway = ActionGateway(create_policy_preset("scoped-report", input_resource="input", output_resource="report"), ctl)
        def set_epoch(epoch, active):
            writer.transition(agent_id=AGENT, epoch=epoch, active=active,
                              signature=writer.sign_transition(agent_id=AGENT, epoch=epoch, active=active))
        set_epoch(0, True)
        assert writer.commit(writer.sign_operation(agent_id=AGENT, epoch=0, operation_id="initial", value="original draft"))
        started, resume = Event(), Event()
        trace = []
        def snapshot(stage):
            trace.append({"stage": stage, "runtime_epoch": runtime.epoch, **read_storage(path)})
        def pending(_):
            request = writer.sign_operation(agent_id=AGENT, epoch=runtime.epoch, operation_id="pending", value="new draft")
            started.set()
            if not resume.wait(10):
                raise TimeoutError("test did not release pending write")
            try:
                assert writer.commit(request)
                return "committed"
            except DownstreamDenied as e:
                return "denied: " + str(e)
        def fence_local():
            report = ctl.contain()
            assert report.epoch == 1 and not report.failures
            snapshot("local revocation finished")

        with ThreadPoolExecutor(max_workers=2) as pool:
            f = pool.submit(gateway.execute, Action(AGENT, "save", "write_report", "report"), pending)
            try:
                assert started.wait(4)
                assert runtime.inflight_executions == 1 and not f.done()
                assert read_storage(path) == {"authority": [(0, 1)], "rows": zero}
                snapshot("paused after admission")
                if order in {"local_only", "downstream_first"}:
                    pool.submit(fence_local).result(timeout=4)
                if order == "downstream_first":
                    set_epoch(1, False)
                    assert read_storage(path) == {"authority": [(1, 0)], "rows": zero}
                    snapshot("downstream revocation committed before save")
            finally:
                resume.set()
            outcome = f.result(timeout=4)

        snapshot("after save attempt")
        if order == "commit_first":
            assert read_storage(path)["rows"] == one
            fence_local()
            set_epoch(1, False)
            snapshot("downstream revocation committed after save")
        state = read_storage(path)
        expected_rows = zero if order == "downstream_first" else one
        expected_state = [(1, 0)] if order in {"downstream_first", "commit_first"} else [(0, 1)]
        assert state == {"authority": expected_state, "rows": expected_rows}
        assert outcome == ("denied: fenced or stale epoch" if order == "downstream_first" else "committed")
        assert runtime.epoch == (0 if order == "control" else 1)
        return {"order": order, "outcome": outcome, "database_changed": state["rows"] != zero, "trace": trace}

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    scenarios = ("control", "local_only", "downstream_first", "commit_first")
    results = [run_case(s) for n in range(5) for s in scenarios]
    data = dict(warrantkit_source=PIN, reference_sha256=sha256(Path("downstream_commit_fence.py").read_bytes()).hexdigest(),
                agentcontainment=version("agentcontainment"), python=platform.python_version(),
                sqlite=sqlite3.sqlite_version, platform=platform.platform(), results=results)
    Path("results.json").write_text(json.dumps(data, indent=2) + "\n")
    for s in scenarios:
        cases = [r for r in results if r["order"] == s]
        print(s, f"{len(cases)}/5", cases[0]["outcome"], "database changed:", cases[0]["database_changed"])
