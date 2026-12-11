#!/usr/bin/env python3
"""Run an explicit policy preset against one disposable local report."""
from __future__ import annotations

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_containment.gateway import ActionGateway
from agent_containment.models import Action
from agent_containment.policy import PolicyEngine
from agentcontain import (
    BoundGuardedExecution,
    GuardedExecutionDenied,
    admit,
    build_agentcontainment_engine,
    list_policy_presets,
    load_policy_preset,
)
from agentcontain.attestation import Ed25519Signer, Ed25519Verifier


def run_preset(name: str) -> dict[str, str | None]:
    """Use only app-owned tools, data, signer and destination in a temp folder."""
    agent_id = "preset-demo"
    policy = load_policy_preset(name)
    engine = build_agentcontainment_engine(agent_id)
    signer = Ed25519Signer.generate("preset-demo-key")
    admission = admit(
        policy, agent_id=agent_id, engine=engine,
        runtime_id=engine.runtime_id, warrant_signer=signer,
    )
    boundary = BoundGuardedExecution(
        admission, ActionGateway(PolicyEngine(), engine.controller),
        warrant_verifier=Ed25519Verifier({signer.key_id: signer.public_key()}),
    )
    with TemporaryDirectory(prefix="warrantkit-preset-") as directory:
        output = Path(directory) / "report.txt"
        snapshot = boundary.execute(
            Action(agent_id, "snapshot-1", "read_snapshot", "demo-snapshot", risk=1),
            lambda _action: "2 checks passed",
        )
        try:
            boundary.execute(
                Action(agent_id, "draft-1", "write_draft_report", "demo-report", risk=1),
                lambda _action: output.write_text(snapshot + "\n", encoding="utf-8"),
            )
            status = "allowed"
        except GuardedExecutionDenied:
            status = "denied"
        return {
            "snapshot": snapshot,
            "write": status,
            "report": output.read_text(encoding="utf-8") if output.exists() else None,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preset", choices=list_policy_presets())
    result = run_preset(parser.parse_args().preset)
    print("Snapshot:", result["snapshot"])
    print("Report write:", result["write"])
    print("Report created:", result["report"] is not None)
