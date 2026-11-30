"""Read actual AgentContainment durable fence and incident registries.

Controller-owned file paths and integrity are trust assumptions. These JSON
registries use fsync + atomic rename, not cryptographic authentication.
The caller MUST enforce exclusive controller ownership and file permissions.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from .downstream_commit_fence import DownstreamDenied
from .downstream_outbox import DurableTransitionOutbox
from .downstream_reconciliation import DurableFenceRecord, reconcile_missing_fence
from .downstream_transition_delivery import TransitionEnvelope


def reconcile_agentcontainment_registries(
    *, agent_id: str, fence_path: str | Path, incident_path: str | Path,
    outbox: DurableTransitionOutbox,
    sign_transition: Callable[[str, int, bool], TransitionEnvelope],
) -> TransitionEnvelope:
    """Reconstruct a missing downstream fence from two persisted registries.

    The fence registry is prepared before containment and survives missing
    incident records. An incident must match this fence, or be a well-formed
    recovered incident strictly superseded by this newer fence. If absent,
    the durable fence is still authoritative containment intent, NOT evidence
    that external enforcers succeeded.

    This does not authenticate arbitrary on-disk JSON against tampering.
    """
    # Imported lazily: the pinned production AgentContainment submodule may
    # predate the newer durable fence/incident registry APIs.
    from agent_containment.incident_state import IncidentRegistry, IncidentState
    from agent_containment.runtime_fence import RuntimeFenceRegistry

    fence_file = Path(fence_path)
    incident_file = Path(incident_path)
    if not fence_file.is_file():
        raise DownstreamDenied("durable runtime fence registry is unavailable")
    fences = RuntimeFenceRegistry(fence_file)
    if not fences.persistence_available:
        raise DownstreamDenied("durable runtime fence registry is unavailable")
    fence = fences.get(agent_id)
    if (fence is None or fence.agent_id != agent_id
            or type(fence.containment_epoch) is not int
            or fence.containment_epoch < 1):
        raise DownstreamDenied("no valid durable containment fence")
    if incident_file.is_file():
        incidents = IncidentRegistry(incident_file)
        record = incidents.latest_for_agent(agent_id)
        if record is not None:
            valid_epoch = type(record.containment_epoch) is int and record.containment_epoch >= 0
            same_fence = (valid_epoch
                          and record.state in (IncidentState.CONTAINED, IncidentState.PROOF_DEGRADED)
                          and record.containment_epoch == fence.containment_epoch)
            # A later containment can persist its fence and crash before writing
            # its incident. The previous recovered incident then remains latest.
            # Never accept same-epoch recovery or malformed recovery epochs.
            superseded_recovery = (
                valid_epoch and record.state is IncidentState.RECOVERED
                and type(record.recovery_epoch) is int
                and record.recovery_epoch == record.containment_epoch + 1
                and fence.containment_epoch > record.recovery_epoch
            )
            if not (same_fence or superseded_recovery):
                raise DownstreamDenied("incident record conflicts with durable fence")
    authoritative = DurableFenceRecord(
        agent_id=agent_id, epoch=fence.containment_epoch,
        state="contained", can_execute=False,
        record_id=f"runtime-fence:{agent_id}:{fence.containment_epoch}",
    )
    return reconcile_missing_fence(
        agent_id=agent_id, outbox=outbox,
        read_authoritative_record=lambda _agent: authoritative,
        verify_authoritative_record=lambda candidate: candidate == authoritative,
        sign_transition=sign_transition,
    )


def pinned_registry_snapshot_verifier(
    *, expected_fence_sha256: str, expected_incident_sha256: str | None,
) -> Callable[[Path, Path, bytes, bytes | None], bool]:
    """Compare captured bytes to digests supplied by a trusted external source.

    Digest strings MUST come from an independently protected checkpoint,
    never from the same mutable registry directory. This checks equality,
    not checkpoint authenticity or freshness.
    """
    import hashlib
    import hmac

    def valid_digest(value: object) -> bool:
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(ch in "0123456789abcdef" for ch in value)
        )

    if not valid_digest(expected_fence_sha256):
        raise ValueError("invalid expected fence SHA-256 digest")
    if expected_incident_sha256 is not None and not valid_digest(expected_incident_sha256):
        raise ValueError("invalid expected incident SHA-256 digest")

    def verify(
        _fence_path: Path, _incident_path: Path,
        fence_bytes: bytes, incident_bytes: bytes | None,
    ) -> bool:
        if (incident_bytes is None) != (expected_incident_sha256 is None):
            return False
        if not hmac.compare_digest(
            hashlib.sha256(fence_bytes).hexdigest(), expected_fence_sha256
        ):
            return False
        return (
            incident_bytes is None
            or hmac.compare_digest(
                hashlib.sha256(incident_bytes).hexdigest(), expected_incident_sha256
            )
        )

    return verify


def reconcile_authenticated_agentcontainment_registries(
    *, agent_id: str, fence_path: str | Path, incident_path: str | Path,
    outbox: DurableTransitionOutbox,
    sign_transition: Callable[[str, int, bool], TransitionEnvelope],
    verify_registry_snapshot: Callable[[Path, Path, bytes, bytes | None], bool],
    minimum_trusted_epoch: int | None = None,
) -> TransitionEnvelope:
    """Authenticate captured bytes, then parse exactly those bytes.

    The verifier receives original file identities AND the exact bytes used
    for reconciliation. It must bind these to an independently protected
    checkpoint; merely returning True is not authentication.
    """
    import tempfile

    fence_file, incident_file = Path(fence_path), Path(incident_path)
    if not fence_file.is_file():
        raise DownstreamDenied("durable runtime fence registry is unavailable")
    fence_bytes = fence_file.read_bytes()
    incident_bytes = incident_file.read_bytes() if incident_file.is_file() else None
    if verify_registry_snapshot(
        fence_file, incident_file, fence_bytes, incident_bytes
    ) is not True:
        raise DownstreamDenied("controller registry snapshot not authenticated")

    if minimum_trusted_epoch is not None:
        if type(minimum_trusted_epoch) is not int or minimum_trusted_epoch < 1:
            raise DownstreamDenied("invalid trusted minimum containment epoch")
        # Read the captured snapshot, not the mutable original. The registry
        # parser below will validate its shape before any outbox enqueue.
        import json
        try:
            snapshot = json.loads(fence_bytes)
            records = snapshot["records"]
            if not isinstance(records, list):
                raise ValueError("invalid records")
            matching = [
                record["containment_epoch"] for record in records
                if isinstance(record, dict) and record.get("agent_id") == agent_id
            ]
            if len(matching) != 1 or type(matching[0]) is not int:
                raise ValueError("invalid agent epoch")
        except (ValueError, TypeError, KeyError, IndexError):
            raise DownstreamDenied("invalid captured controller fence epoch") from None
        if matching[0] < minimum_trusted_epoch:
            raise DownstreamDenied("controller fence epoch below trusted minimum")

    # The registry parsers only accept paths. Feed them private, immutable
    # captured copies rather than reopening the original mutable paths.
    with tempfile.TemporaryDirectory(prefix="warrantkit-fence-snapshot-") as directory:
        snapshot_dir = Path(directory)
        fence_snapshot = snapshot_dir / "fences.json"
        incident_snapshot = snapshot_dir / "incidents.json"
        fence_snapshot.write_bytes(fence_bytes)
        if incident_bytes is not None:
            incident_snapshot.write_bytes(incident_bytes)
        return reconcile_agentcontainment_registries(
            agent_id=agent_id, fence_path=fence_snapshot,
            incident_path=incident_snapshot, outbox=outbox,
            sign_transition=sign_transition,
        )


def require_verified_against_agentcontainment_fence(
    *, agent_id: str, epoch: int, fence_path: str | Path,
    outbox: DurableTransitionOutbox,
) -> None:
    """Cross-check downstream receipt against actual persisted runtime fence.

    A missing or malformed controller-owned fence fails closed. This is an
    independent-file rollback check, not cryptographic registry attestation.
    """
    from agent_containment.runtime_fence import RuntimeFenceRegistry

    fence_file = Path(fence_path)
    if not fence_file.is_file():
        raise DownstreamDenied("durable runtime fence registry is unavailable")

    def read_epoch(requested_agent: str) -> int:
        registry = RuntimeFenceRegistry(fence_file)
        record = registry.get(requested_agent)
        if record is None or type(record.containment_epoch) is not int:
            raise DownstreamDenied("independent runtime fence is missing or invalid")
        return record.containment_epoch

    outbox.require_verified_against_authority(agent_id, epoch, read_epoch)


# A checkpoint must be retrieved from an independently authenticated,
# rollback-resistant authority. This module intentionally does not implement
# a local-file checkpoint store: one would share the registry's rollback risk.
from dataclasses import dataclass


@dataclass(frozen=True)
class TrustedRegistryCheckpoint:
    """Externally authenticated, freshness-protected snapshot pin.

    The provider MUST authenticate agent identity, checkpoint provenance and
    freshness, and enforce monotonic progression across crashes/restores.
    Legacy registry-bytes-v1 pins exact whole-file bytes; agent-records-v1
    pins domain-separated, canonical projections of just this agent's records.
    This value is not a self-authenticating token.
    """
    agent_id: str
    epoch: int
    fence_sha256: str
    incident_sha256: str | None
    # Existing four-field checkpoints keep their exact whole-file semantics.
    digest_scope: str = "registry-bytes-v1"


def agent_registry_checkpoint(
    *, agent_id: str, fence_bytes: bytes, incident_bytes: bytes | None,
) -> TrustedRegistryCheckpoint:
    """Build a per-agent projection on the independently trusted writer side.

    This is not authentication: the producer must authenticate the captured
    registries and independently persist/freshen the resulting checkpoint.
    Other agents' writes do not change this agent's commitment. All incident
    records for the agent remain bound in their original relative order.
    """
    import hashlib
    import json

    if not isinstance(agent_id, str) or not agent_id:
        raise DownstreamDenied("invalid checkpoint agent identity")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate registry key")
            result[key] = value
        return result

    def reject_constant(_value):
        raise ValueError("non-finite registry value")

    def project(data, kind):
        if data is None:
            return [], None
        try:
            document = json.loads(data, object_pairs_hook=unique_object,
                                  parse_constant=reject_constant)
            if (not isinstance(document, dict)
                    or type(document.get("version")) is not int or document["version"] != 1
                    or set(document) != {"version", "records"}
                    or not isinstance(document["records"], list)
                    or any(not isinstance(r, dict) for r in document["records"])):
                raise ValueError("invalid registry envelope")
            records = [r for r in document["records"] if r.get("agent_id") == agent_id]
            if not records:
                return [], None
            canonical = json.dumps(
                {"version": 1, "agent_id": agent_id, "records": records},
                sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")
        except (ValueError, TypeError, UnicodeError) as exc:
            raise DownstreamDenied("invalid registry projection") from exc
        domain = ("warrantkit/checkpoint/agent-" + kind + "/v1\0").encode("ascii")
        return records, hashlib.sha256(domain + canonical).hexdigest()

    fences, fence_digest = project(fence_bytes, "fence")
    _, incident_digest = project(incident_bytes, "incidents")
    if (len(fences) != 1 or fence_digest is None
            or set(fences[0]) != {"agent_id", "containment_epoch"}
            or type(fences[0].get("containment_epoch")) is not int
            or fences[0]["containment_epoch"] < 0):
        raise DownstreamDenied("invalid agent fence projection")
    return TrustedRegistryCheckpoint(
        agent_id, fences[0]["containment_epoch"], fence_digest, incident_digest,
        digest_scope="agent-records-v1",
    )


def reconcile_with_trusted_checkpoint(
    *, agent_id: str, fence_path: str | Path, incident_path: str | Path,
    outbox: DurableTransitionOutbox,
    sign_transition: Callable[[str, int, bool], TransitionEnvelope],
    read_trusted_checkpoint: Callable[[str], TrustedRegistryCheckpoint],
) -> TransitionEnvelope:
    """Recover only from the exact snapshot pinned by external authority.

    The caller supplies a protected monotonic checkpoint service, not a
    checkpoint read from the mutable registry/outbox filesystem. A missing,
    stale, malformed, or mismatched checkpoint fails before enqueue. This
    adapter cannot establish that the provider is genuinely independent.
    """
    checkpoint = read_trusted_checkpoint(agent_id)
    if (not isinstance(checkpoint, TrustedRegistryCheckpoint)
            or checkpoint.agent_id != agent_id
            or type(checkpoint.epoch) is not int or checkpoint.epoch < 1
            or checkpoint.digest_scope not in ("registry-bytes-v1", "agent-records-v1")):
        raise DownstreamDenied("invalid independent registry checkpoint")
    verifier = pinned_registry_snapshot_verifier(
        expected_fence_sha256=checkpoint.fence_sha256,
        expected_incident_sha256=checkpoint.incident_sha256,
    )
    def verify_exact_checkpoint(
        original_fence: Path, original_incident: Path,
        fence_bytes: bytes, incident_bytes: bytes | None,
    ) -> bool:
        import json
        if checkpoint.digest_scope == "agent-records-v1":
            try:
                return agent_registry_checkpoint(
                    agent_id=agent_id, fence_bytes=fence_bytes, incident_bytes=incident_bytes,
                ) == checkpoint
            except DownstreamDenied:
                return False
        if not verifier(original_fence, original_incident, fence_bytes, incident_bytes):
            return False
        try:
            snapshot = json.loads(fence_bytes)
            records = snapshot["records"]
            if not isinstance(records, list):
                return False
            matching = [record for record in records if isinstance(record, dict)
                        and record.get("agent_id") == agent_id]
            return (len(matching) == 1
                    and type(matching[0].get("containment_epoch")) is int
                    and matching[0]["containment_epoch"] == checkpoint.epoch)
        except (ValueError, TypeError, KeyError):
            return False

    return reconcile_authenticated_agentcontainment_registries(
        agent_id=agent_id, fence_path=fence_path, incident_path=incident_path,
        outbox=outbox, sign_transition=sign_transition,
        verify_registry_snapshot=verify_exact_checkpoint,
        minimum_trusted_epoch=checkpoint.epoch,
    )


class MonotonicCheckpointStore:
    """Reference trusted-side checkpoint CAS state machine.

    This is intentionally storage-agnostic: the caller MUST execute read,
    validation and write atomically in an independently protected durable
    transaction. An in-process dict or local controller database is NOT a
    production rollback-resistant checkpoint authority.
    """

    @staticmethod
    def validate_advance(
        previous: TrustedRegistryCheckpoint | None,
        proposed: TrustedRegistryCheckpoint,
    ) -> bool:
        """Return False for an idempotent replay; reject rollback or conflict.

        A provider must commit the accepted proposal durably and atomically
        with its monotonic compare-and-swap before acknowledging success.
        """
        if (not isinstance(proposed, TrustedRegistryCheckpoint)
                or not isinstance(proposed.agent_id, str) or not proposed.agent_id
                or type(proposed.epoch) is not int or proposed.epoch < 0
                or proposed.digest_scope not in ("registry-bytes-v1", "agent-records-v1")):
            raise DownstreamDenied("invalid checkpoint proposal")
        # Validate both digests, including optional incident presence.
        pinned_registry_snapshot_verifier(
            expected_fence_sha256=proposed.fence_sha256,
            expected_incident_sha256=proposed.incident_sha256,
        )
        if previous is None:
            if proposed.epoch != 0:
                raise DownstreamDenied("checkpoint history must begin at epoch zero")
            return True
        if (not isinstance(previous, TrustedRegistryCheckpoint)
                or previous.agent_id != proposed.agent_id):
            raise DownstreamDenied("checkpoint identity mismatch")
        if previous.digest_scope != proposed.digest_scope:
            raise DownstreamDenied("checkpoint digest scope mismatch")
        if (type(previous.epoch) is not int or previous.epoch < 0):
            raise DownstreamDenied("invalid previous checkpoint epoch")
        try:
            pinned_registry_snapshot_verifier(
                expected_fence_sha256=previous.fence_sha256,
                expected_incident_sha256=previous.incident_sha256,
            )
        except ValueError as exc:
            raise DownstreamDenied("invalid previous checkpoint digest") from exc
        if proposed.epoch == previous.epoch:
            if proposed != previous:
                raise DownstreamDenied("conflicting same-epoch checkpoint")
            return False
        if proposed.epoch != previous.epoch + 1:
            raise DownstreamDenied("noncontiguous checkpoint epoch")
        return True
