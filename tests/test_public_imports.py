"""Both package names must expose the same types and lifecycle functions."""

import pytest

import agentcontain
import warrantkit


def test_public_api_identity():
    assert warrantkit.__all__ == agentcontain.__all__
    for name in agentcontain.__all__:
        assert name in dir(warrantkit)
        assert getattr(warrantkit, name) is getattr(agentcontain, name)


def test_implementation_details_remain_private():
    with pytest.raises(AttributeError):
        getattr(warrantkit, "_ATTESTATION_EXPORTS")
