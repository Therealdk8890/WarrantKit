"""Check the documented lifetime of one already-admitted, harmless callback."""
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from threading import Event

from agent_containment import Action, ActionGateway, Decision, DecisionType
from agent_containment.containment import ContainmentController
from agent_containment.presets import create_policy_preset
from agent_containment.runtime import Runtime

INITIAL = b"original disposable draft"
ADMITTED_SAVE = b"admitted draft update"
NEW_SAVE = b"new draft update"

def exercise(revoke):
    runtime = Runtime("fixture")
    controller = ContainmentController(runtime)
    gateway = ActionGateway(create_policy_preset("scoped-report", input_resource="input", output_resource="report"), controller)
    entered, release = Event(), Event()
    with TemporaryDirectory(prefix="ac-paused-write-") as temp:
        report = Path(temp) / "report.txt"
        report.write_bytes(INITIAL)
        callbacks = []
        def admitted(_):
            callbacks.append("admitted")
            entered.set()
            if not release.wait(10):
                raise TimeoutError("fixture not released")
            return report.write_bytes(ADMITTED_SAVE)
        with ThreadPoolExecutor(max_workers=2) as pool:
            original = pool.submit(gateway.execute, Action("fixture", "before", "write_report", "report"), admitted)
            try:
                assert entered.wait(4), "callback did not enter"
                assert runtime.inflight_executions == 1
                assert report.read_bytes() == INITIAL
                start_epoch = runtime.epoch
                fence = pool.submit(controller.contain).result(timeout=4) if revoke else None
                assert not original.done()
                assert runtime.inflight_executions == 1
                assert report.read_bytes() == INITIAL
                expected_epoch = start_epoch + int(revoke)
                assert runtime.epoch == expected_epoch
                if fence is not None:
                    assert "runtime_fenced" in fence.stages and not fence.failures and not fence.external_verified
                assert runtime.can_execute == (not revoke)
            finally:
                release.set()
            assert original.result(timeout=4) == len(ADMITTED_SAVE)

        assert report.read_bytes() == ADMITTED_SAVE
        assert runtime.inflight_executions == 0
        admitted_decision = gateway.history[-1].decision.name
        assert admitted_decision == "ALLOW"
        def new(_):
            callbacks.append("new")
            return report.write_bytes(NEW_SAVE)
        later = gateway.execute(Action("fixture", "after", "write_report", "report"), new)
        denied = isinstance(later, Decision) and later.decision is DecisionType.DENY
        assert denied == revoke
        assert callbacks == (["admitted"] if revoke else ["admitted", "new"])
        assert report.read_bytes() == (ADMITTED_SAVE if revoke else NEW_SAVE)
        return dict(revoked=revoke, epoch_before=start_epoch, epoch_after=runtime.epoch,
                    first_decision=admitted_decision, fence_completed_before_resume=bool(fence),
                    admitted_write_landed=True, new_write_denied=denied, callbacks=callbacks,
                    final_file=report.read_text())

if __name__ == "__main__":
    assert version("agentcontainment") == "0.1.4"
    results = {"version": version("agentcontainment"), "python": platform.python_version(),
               "platform": platform.platform(), "pairs": []}
    for i in range(5):
        results["pairs"].append({"iteration": i+1, "control": exercise(False), "revocation": exercise(True)})
    results["wheel_sha256"] = "1884e684f0e4a18e36d00288b18b6b81bdacf5edd6b918607c726e0415b1323e"
    Path("results.json").write_text(json.dumps(results, indent=2)+"\n")
    print("5/5 pairs: admitted write landed in both; new write denied only after revocation")
