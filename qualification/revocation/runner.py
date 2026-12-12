"""Only executes bundled fixed-purpose tests; does not discover other code."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

GROUPS = (
    ("inflight", "paused_write.py", "pairs", 5, 2),
    ("commit-fence", "commit_probe.py", "results", 20, 1),
    ("writer-ack", "acknowledgment.py", "results", 9, 1),
    ("retry-after-enqueue", "restart_probe.py", "results", 6, 1),
    ("crash-before-enqueue", "pre_enqueue.py", "results", 9, 1),
    ("crash-before-checkpoint", "pre_checkpoint.py", "runs", 6, 1),
    ("crash-before-local-fence", "crash_before_local.py", "results", 6, 1),
)

def main():
    source, output = (Path(p).resolve() for p in sys.argv[1:3])
    revision, tree, snapshot_digest = sys.argv[3:]
    output.mkdir(parents=True, exist_ok=False)
    fixtures = Path(__file__).parent / "fixtures"
    record = {"run_at_utc": datetime.now(timezone.utc).isoformat(),
              "python": platform.python_version(), "platform": platform.platform(),
              "agentcontainment": "0.1.4",
              "wheel_sha256": "1884e684f0e4a18e36d00288b18b6b81bdacf5edd6b918607c726e0415b1323e",
              "warrantkit_source": revision, "warrantkit_tree": tree,
              "source_snapshot_sha256": snapshot_digest, "groups": []}
    with TemporaryDirectory(prefix="revocation-qualification-") as d:
        root = Path(d)
        for name, filename, key, count, multiplier in GROUPS:
            run = root / name
            run.mkdir()
            for file in fixtures.glob("*.py"):
                shutil.copyfile(file, run / file.name)
            if name == "commit-fence":
                shutil.copyfile(source / "agentcontain/downstream_commit_fence.py",
                                run / "downstream_commit_fence.py")
            env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
            env.update(PYTHONPATH=str(source), QUALIFICATION_REVISION=revision,
                       QUALIFICATION_SNAPSHOT_SHA256=snapshot_digest)
            info = {"name": name, "status": "error", "expected_executions": count * multiplier}
            try:
                result = subprocess.run([sys.executable, "-B", filename], cwd=run, env=env,
                                        text=True, capture_output=True, timeout=45)
                (output / f"{name}.log").write_text(result.stdout + result.stderr)
                if result.returncode:
                    raise RuntimeError(f"exit {result.returncode}")
                evidence = run / "results.json"
                data = json.loads(evidence.read_text())
                if len(data[key]) != count:
                    raise RuntimeError("unexpected result count")
                shutil.copyfile(evidence, output / f"{name}.json")
                info.update(status="passed", verified_executions=count * multiplier)
            except subprocess.TimeoutExpired as e:
                (output / f"{name}.log").write_bytes((e.stdout or b"") + (e.stderr or b""))
                info["error"] = str(e)
            except (RuntimeError, OSError, ValueError, KeyError) as e:
                info["error"] = str(e)
            print(f"{name}: {info['status']}", flush=True)
            record["groups"].append(info)
    record["passed_groups"] = sum(i["status"] == "passed" for i in record["groups"])
    record["verified_executions"] = sum(i.get("verified_executions", 0) for i in record["groups"])
    (output / "summary.json").write_text(json.dumps(record, indent=2) + "\n")
    print(f"{record['passed_groups']}/{len(GROUPS)} groups passed, {record['verified_executions']} scenario executions")
    return 0 if record["passed_groups"] == len(GROUPS) else 1

if __name__ == "__main__":
    raise SystemExit(main())
