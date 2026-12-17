"""AgentContainment service adapter and execution authority contracts."""
from __future__ import annotations

from typing import Protocol


class ContainmentResult(Protocol):
    """Minimum result contract needed by the platform."""

    complete: bool


class ReceiptCapableResult(ContainmentResult, Protocol):
    """Containment result that can produce an authenticated receipt."""

    def to_receipt(
        self,
        secret: bytes,
        *,
        execution_id: str,
        policy_id: str,
    ): ...


class EnforcementEngine(Protocol):
    """Contract consumed by the platform adapter."""

    last_report: ReceiptCapableResult | None

    def contain(self) -> ContainmentResult: ...


class CredentialAuthority:
    """Runtime-scoped facade over the controller-owned credential leases.

    Credential issuance and modeled credential use are execution authority, so
    the platform must not expose the raw store while the runtime is contained
    or halted. Existing leases remain queryable for revocation/audit checks.
    """

    def __init__(self, controller) -> None:
        self._controller = controller

    @property
    def _store(self):
        store = getattr(self._controller, "credentials", None)
        if store is None:
            raise RuntimeError("runtime has no credential lease store")
        return store

    @property
    def _active(self) -> bool:
        state = getattr(getattr(self._controller, "runtime", None), "state", None)
        return getattr(state, "value", state) == "active"

    def issue(self, credential_id: str):
        if not self._active:
            raise RuntimeError("credential issuance requires an active runtime")
        return self._store.issue(credential_id)

    def valid(self, lease) -> bool:
        return self._store.valid(lease)

    def execute_if_valid(self, lease, executor):
        if not self._active:
            return None
        return self._store.execute_if_valid(lease, executor)

    def revoke(self, credential_id: str) -> None:
        self._store.revoke(credential_id)


class AgentContainmentRuntimeAdapter:
    """Platform adapter over the controller-owned AgentContainment service.

    The runtime service remains authoritative for containment, recovery
    authorization, durable incident state, and external enforcement. This
    adapter only exposes those operations to the platform lifecycle.
    """

    def __init__(self, agent_id: str, controller, service) -> None:
        self.agent_id = agent_id
        self.controller = controller
        self.service = service
        self.service.register(agent_id, containment=controller)
        self._credential_authority = CredentialAuthority(controller)

    @property
    def runtime_id(self) -> str:
        return self.controller.runtime.runtime_id

    @property
    def authority_revocation_evidence_record(self):
        """Return runtime-produced authority revocation evidence for the last containment."""
        report = self.controller.last_report
        export = getattr(report, "authority_revocation_evidence_record", None)
        if export is None:
            raise RuntimeError("runtime engine does not expose authority revocation evidence")
        return export(self.runtime_id)

    @property
    def credential_store(self):
        """Reference credential lease store owned by the runtime controller.

        Credential leases are revoked as part of authoritative containment.
        This exposes the existing AgentContainment reference-model boundary to
        WarrantKit without making WarrantKit the credential provider.
        """
        return self._credential_authority

    @property
    def last_report(self):
        return self.controller.last_report

    def contain(self):
        return self.service.contain(self.agent_id)

    def halt(self) -> None:
        self.controller.halt()

    def issue_recovery_authorization(self):
        return self.service.issue_recovery_authorization(self.agent_id)

    def recover(self, authorization) -> int:
        return self.service.recover(self.agent_id, authorization)

    def reconcile_containment(self):
        return self.service.reconcile_containment(self.agent_id)

    def recontain_enforcers(self):
        return self.controller.recontain_enforcers()


def build_agentcontainment_engine(
    agent_id: str,
    *,
    cgroup_path: str | None = None,
) -> EnforcementEngine:
    """Construct the pinned AgentContainment controller.

    If cgroup_path is supplied, use the real cgroup-v2 enforcement provider.
    The adapter never guesses or broadens the host trust boundary.
    """
    try:
        from agent_containment.containment import ContainmentController
        from agent_containment.cgroup_enforcer import CgroupV2Enforcer
        from agent_containment.control import ContainmentService
        from agent_containment.credentials import CredentialStore
        from agent_containment.runtime import Runtime
    except ImportError as exc:
        raise RuntimeError(
            "AgentContainment is not installed; initialize the pinned submodule "
            "and install its Python package before using the runtime adapter"
        ) from exc

    runtime = Runtime(agent_id)
    # Credential leases are part of the runtime authority boundary. They must
    # be attached to the same controller that performs containment so a fence
    # revokes previously issued credential authority atomically with the
    # containment transition.
    credentials = CredentialStore(runtime=runtime)
    if cgroup_path is None:
        controller = ContainmentController(runtime, credentials=credentials)
    else:
        enforcer = CgroupV2Enforcer({agent_id: cgroup_path})
        controller = ContainmentController(
            runtime,
            credentials=credentials,
            enforcers=[enforcer],
        )
    return AgentContainmentRuntimeAdapter(
        agent_id,
        controller,
        ContainmentService(),
    )
