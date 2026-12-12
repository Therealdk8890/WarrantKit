# WarrantKit + AgentContainment revocation qualification

From the root of a clean Git checkout on Linux (or WSL), with Git, Bash,
tar, sha256sum and Python 3.12 with pip/venv:

    bash qualification/revocation/run-suite.sh

The command tests the WarrantKit source from the current committed revision
(not the WarrantKit PyPI release), with the published AgentContainment 0.1.4
wheel. It verifies the wheel's SHA-256, installs it in a fresh environment,
and records the Git commit and tree IDs, snapshot hash, Python version and OS.
There is no network requirement during the scenarios; set `AC_WHEEL` to an
already downloaded copy to avoid downloading the wheel. Set `PYTHON_BIN` if
your Python 3.12 executable is not `python3`.

An optional first argument names a new evidence directory. If omitted, the
command prints the path to a temporary evidence directory it leaves in place.

The suite writes a JSON summary, per-group JSON and command logs. Each group
runs in a fresh directory with synthetic data. An unexplained failure, timeout,
or incomplete result count makes the suite exit nonzero. An expected denial or
an explicitly unverified writer outcome may pass a *test* without implying
the writer was revoked.

| Group | Scenario executions | What is checked |
|---|---:|---|
| In-flight callback | 10 | Five paired controls: revocation denies new callbacks, not ones already admitted. |
| Commit-time fence | 20 | A writer checks authority and saves in one transaction; transaction order decides the result. |
| Writer acknowledgment | 9 | Valid receipt, missing delivery, and lost reply stay distinct. |
| Restart after enqueue | 6 | Same request is retried and verified, without a second change. |
| Crash before enqueue | 9 | Checkpoint-backed recovery versus missing state. |
| Crash before checkpoint | 6 | Existing recovery versus the queue-first prototype. |
| Crash before local fence | 6 | Prototype startup fences before admission, or withholds registration if storage is unavailable. |

This opt-in suite complements the existing unit tests with process and state
observations. It does not run the model demo, require a network target, need
privileges, or collect secrets. It verifies internal reference behavior on
disposable SQLite/files only. The queue-first and guarded-startup orchestration
are prototypes, not deployed defaults. This does not establish remote trust,
kernel enforcement, multi-controller coordination, or independent validation.
