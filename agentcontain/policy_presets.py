"""Opt-in capability presets for application-owned guarded tools.

Names identify operation IDs, not a filesystem, network, or process policy.
The application binds each operation to a narrow trusted executor.
"""
from .policy import Policy

_PRESETS = {
    "read-only": ("read_snapshot",),
    "draft-report": ("read_snapshot", "write_draft_report"),
}


def list_policy_presets() -> tuple[str, ...]:
    """Return the supported CLI/API preset names in display order."""
    return tuple(_PRESETS)


def load_policy_preset(name: str) -> Policy:
    """Build a v1 policy with only the selected preset's explicit capabilities.

    This does not admit an agent, issue a Warrant, or enable enforcement.
    """
    try:
        capabilities = _PRESETS[name]
    except KeyError:
        raise ValueError(
            f"unknown policy preset {name!r}; choose from {', '.join(_PRESETS)}"
        ) from None
    return Policy(policy_id=f"preset:{name}", version=1, capabilities=capabilities)
