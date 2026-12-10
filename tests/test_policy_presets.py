import json
from pathlib import Path
import subprocess
import sys

import pytest

from agentcontain import Policy, list_policy_presets, load_policy_preset
from agentcontain.cli import main


ROOT = Path(__file__).resolve().parents[1]


def test_presets_offer_exact_explicit_capabilities():
    assert list_policy_presets() == ("read-only", "draft-report")
    assert load_policy_preset("read-only") == Policy(
        "preset:read-only", capabilities=("read_snapshot",),
    )
    assert load_policy_preset("draft-report") == Policy(
        "preset:draft-report", capabilities=("read_snapshot", "write_draft_report"),
    )
    assert load_policy_preset("draft-report").digest != load_policy_preset("read-only").digest
    # Both are ordinary Policy instances; neither configures an egress provider.
    assert all(load_policy_preset(name).allowed_egress == () for name in list_policy_presets())


def test_unknown_preset_has_no_fallback():
    with pytest.raises(ValueError, match="unknown policy preset"):
        load_policy_preset("unrecognized")


def test_cli_lists_and_previews_exact_policy(capsys):
    assert main(["presets"]) == 0
    assert capsys.readouterr().out.splitlines() == list(list_policy_presets())
    assert main(["presets", "draft-report"]) == 0
    assert json.loads(capsys.readouterr().out) == json.loads(load_policy_preset("draft-report").canonical())


def test_cli_rejects_unknown_preset(capsys):
    with pytest.raises(SystemExit) as error:
        main(["presets", "unrecognized"])
    assert error.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    ("name", "status", "created"),
    [("read-only", "denied", False), ("draft-report", "allowed", True)],
)
def test_runnable_preset_has_expected_disposable_side_effect(name, status, created):
    result = subprocess.run(
        [sys.executable, str(ROOT / "examples/policy_presets/run_preset.py"), name],
        capture_output=True, text=True, check=True,
    )
    assert result.stdout.splitlines() == [
        "Snapshot: 2 checks passed",
        f"Report write: {status}",
        f"Report created: {created}",
    ]
