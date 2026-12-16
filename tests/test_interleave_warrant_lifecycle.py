import sys
import time

import pytest

from agentcontain import Policy
from agentcontain.engine import admit, contain, verify


class Report:
    complete = True
    certified = True
    durable = True
    epoch = 1


class GateEngine:
    def __init__(self, started):
        self.started = started
        self.last_report = None

    def contain(self):
        self.last_report = Report()
        self.started.set()
        # Yield to the controlled scheduler without parking on an OS primitive.
        time.sleep(0)
        return self.last_report


@pytest.mark.skipif(sys.version_info < (3, 12), reason="interleave-test requires Python 3.12+")
def test_containment_and_verification_are_atomic_across_epoch_change():
    import interleave_test as it

    @it.interleave(iterations=100, strategy="dfs", max_preemptions=2)
    def model():
        started = it.Event()
        engine = GateEngine(started)
        admission = admit(
            Policy("production"),
            agent_id="agent-1",
            engine=engine,
            runtime_id="runtime-1",
        )
        # The production Admission uses threading.RLock. Replace only the
        # per-test instance with interleave-test's modelled RLock so contention
        # is visible to the deterministic scheduler rather than an OS thread.
        admission._lock = it.RLock()
        errors = []

        def do_contain():
            contain(admission)

        def do_verify():
            try:
                verify(admission)
            except Exception as exc:
                errors.append(exc)

        containment = it.spawn(do_contain, name="contain")
        started.wait()
        verification = it.spawn(do_verify, name="verify")
        containment.join()
        verification.join()

        assert not errors, errors
        assert admission.machine.state.value == "verified"
        assert admission.identity.epoch == 1

    model()
