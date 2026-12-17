"""Public WarrantKit imports, shared with the original agentcontain package."""

import agentcontain as _api

__all__ = _api.__all__


def __getattr__(name: str):
    # Delegate lazily so a plain import never requires the attestation extra.
    if name in __all__:
        return getattr(_api, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
