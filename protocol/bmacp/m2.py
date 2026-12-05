"""Auditable M2 authenticated-output receiver and formal benchmark pipeline.

The formal path is load-only: keys are prepared by the runner before timing.  The
receiver performs one ordered validation pipeline and exposes non-overlapping
stage timings.  It never provisions a key or manufactures an observation.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from bmacp.formal import ENCODING_VERSION, PROTOCOL_VERSION, SUITE_ID
from bmacp.signature import ECDSASignatureManager, PreparedECDSASigner


PAYLOAD_FIELDS = (
    "schemaVersion", "protocolVersion", "verdict", "confidence",
    "evidenceReferences", "rationale", "taskArtifactHash",
    "artifactManifestRoot", "analysisStatus", "blockingEvidence",
    "safeSupport", "outputSchemaVersion",
)
ENVELOPE_FIELDS = (
    "schemaVersion", "protocolVersion", "suiteID", "encodingVersion",
    "chainID", "protocolInstanceID", "taskID", "roundID",
    "snapshotDigest", "agentDID", "verificationMethodID",
    "admissionEpoch", "outputSchemaVersion", "outputDigest",
    "agentDeclaredTimeNs", "signature",
)
SNAPSHOT_FIELDS = (
    "schemaVersion", "protocolVersion", "chainID", "protocolInstanceID",
    "roundID", "policyID", "snapshotVersion", "createdBlock",
    "createdAtNs", "members", "snapshotDigest",
)
TASK_FIELDS = (
    "schemaVersion", "protocolVersion", "chainID", "protocolInstanceID",
    "taskID", "roundID", "snapshotDigest", "k", "deadlineNs",
    "taskArtifactHash", "artifactManifestRoot",
)
MEMBER_FIELDS = (
    "agentDID", "verificationMethodID", "admissionEpoch",
    "publicKeySec1", "status",
)
REJECTION_STAGES = (
    "SCHEMA_VERSION", "CANONICAL_ENCODING", "PROTOCOL_VERSION",
    "SUITE_ENCODING_VERSION", "CHAIN_ID", "PROTOCOL_INSTANCE_ID",
    "TASK_ID", "ROUND_ID", "SNAPSHOT_DIGEST", "DID_ELIGIBILITY",
    "VERIFICATION_METHOD", "ADMISSION_EPOCH", "OUTPUT_SCHEMA_RESOURCES",
    "PAYLOAD_DIGEST", "ENVELOPE_DIGEST", "STRICT_SIGNATURE",
    "DUPLICATE_EQUIVOCATION", "DEADLINE_ELIGIBILITY",
    "COORDINATOR_RECEIPT",
)

# These limits are part of the formal 2026.08-v1 attack boundary.  The A2
# matrix uses 4097 bytes and depth four as the first rejected boundary cases.
MAX_PAYLOAD_CANONICAL_BYTES = 4096
MAX_PAYLOAD_NESTING_DEPTH = 3


class M2ValidationError(ValueError):
    def __init__(self, stage: str, message: str) -> None:
        super().__init__(message)
        self.stage = stage


def _pairs_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise M2ValidationError("CANONICAL_ENCODING", f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_nonfinite(token: str) -> None:
    raise M2ValidationError("CANONICAL_ENCODING", f"non-finite JSON number: {token}")


def _strict_json(raw: bytes | str) -> Any:
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    except UnicodeDecodeError as exc:
        raise M2ValidationError("CANONICAL_ENCODING", "JSON is not UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_pairs_without_duplicates,
            parse_constant=_reject_nonfinite,
        )
    except M2ValidationError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise M2ValidationError("CANONICAL_ENCODING", f"invalid JSON: {exc}") from exc


def _materialize(value: Mapping[str, Any] | bytes | str, label: str) -> dict[str, Any]:
    if isinstance(value, (bytes, str)):
        decoded = _strict_json(value)
    elif isinstance(value, Mapping):
        decoded = dict(value)
    else:
        raise M2ValidationError("CANONICAL_ENCODING", f"{label} must be an object or JSON bytes")
    if not isinstance(decoded, dict):
        raise M2ValidationError("CANONICAL_ENCODING", f"{label} must decode to an object")
    _ensure_finite(decoded)
    return decoded


def _ensure_finite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise M2ValidationError("CANONICAL_ENCODING", "non-finite JSON number")
    if isinstance(value, Mapping):
        for item in value.values():
            _ensure_finite(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _ensure_finite(item)


def _depth(value: Any) -> int:
    if isinstance(value, Mapping):
        return 1 + max((_depth(item) for item in value.values()), default=0)
    if isinstance(value, (list, tuple)):
        return 1 + max((_depth(item) for item in value), default=0)
    return 0


def _canonical(value: Mapping[str, Any], fields: tuple[str, ...]) -> bytes:
    if set(value) != set(fields):
        unknown = sorted(set(value) - set(fields))
        missing = sorted(set(fields) - set(value))
        raise M2ValidationError(
            "CANONICAL_ENCODING",
            f"field mismatch unknown={unknown} missing={missing}",
        )
    try:
        return json.dumps(
            {key: value[key] for key in fields},
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise M2ValidationError("CANONICAL_ENCODING", str(exc)) from exc


def _digest(
    domain: str,
    value: Mapping[str, Any],
    fields: tuple[str, ...],
    omit: str | None = None,
) -> str:
    copied = dict(value)
    used = tuple(field for field in fields if field != omit)
    if omit is not None:
        copied.pop(omit, None)
    return "0x" + hashlib.sha256(
        domain.encode("ascii") + b"\x00" + _canonical(copied, used)
    ).hexdigest()


def _validate_payload_versions(payload: Mapping[str, Any]) -> None:
    if payload.get("schemaVersion") != "StructuredAgentOutput/2026.08-v1":
        raise M2ValidationError("SCHEMA_VERSION", "payload schemaVersion mismatch")
    if payload.get("outputSchemaVersion") != "StructuredAgentOutput/2026.08-v1":
        raise M2ValidationError("SCHEMA_VERSION", "payload outputSchemaVersion mismatch")
    if payload.get("protocolVersion") != PROTOCOL_VERSION:
        raise M2ValidationError("PROTOCOL_VERSION", "payload protocolVersion mismatch")


def _validate_envelope_versions(envelope: Mapping[str, Any]) -> None:
    if envelope.get("schemaVersion") != "AuthenticatedOutput/2026.08-v1":
        raise M2ValidationError("SCHEMA_VERSION", "envelope schemaVersion mismatch")
    if envelope.get("outputSchemaVersion") != "StructuredAgentOutput/2026.08-v1":
        raise M2ValidationError("SCHEMA_VERSION", "envelope outputSchemaVersion mismatch")
    if envelope.get("protocolVersion") != PROTOCOL_VERSION:
        raise M2ValidationError("PROTOCOL_VERSION", "envelope protocolVersion mismatch")
    if envelope.get("suiteID") != SUITE_ID or envelope.get("encodingVersion") != ENCODING_VERSION:
        raise M2ValidationError("SUITE_ENCODING_VERSION", "suiteID/encodingVersion mismatch")


def _validate_payload_resources(payload: Mapping[str, Any], canonical: bytes) -> None:
    if len(canonical) > MAX_PAYLOAD_CANONICAL_BYTES:
        raise M2ValidationError(
            "OUTPUT_SCHEMA_RESOURCES",
            f"payload canonical bytes {len(canonical)} exceed {MAX_PAYLOAD_CANONICAL_BYTES}",
        )
    if _depth(payload) > MAX_PAYLOAD_NESTING_DEPTH:
        raise M2ValidationError(
            "OUTPUT_SCHEMA_RESOURCES",
            f"payload nesting depth {_depth(payload)} exceeds {MAX_PAYLOAD_NESTING_DEPTH}",
        )


def structured_output_digest(payload: Mapping[str, Any]) -> str:
    _validate_payload_versions(payload)
    canonical = _canonical(payload, PAYLOAD_FIELDS)
    _validate_payload_resources(payload, canonical)
    return "0x" + hashlib.sha256(
        b"ANCHOR/M2/PAYLOAD/2026.08/v1\x00" + canonical
    ).hexdigest()


def envelope_digest(envelope: Mapping[str, Any]) -> str:
    _validate_envelope_versions(envelope)
    return _digest(
        "ANCHOR/M2/ENVELOPE/2026.08/v1",
        envelope,
        ENVELOPE_FIELDS,
        "signature",
    )


def sign_authenticated_output(
    envelope: Mapping[str, Any],
    signer: PreparedECDSASigner,
    manager: ECDSASignatureManager,
) -> dict[str, Any]:
    value = dict(envelope)
    value["signature"] = {}
    _validate_envelope_versions(value)
    _canonical(value, ENVELOPE_FIELDS)
    value["signature"] = manager.sign_preloaded(signer, envelope_digest(value))
    _canonical(value, ENVELOPE_FIELDS)
    return value


def _validate_member(member: Mapping[str, Any]) -> dict[str, Any]:
    if set(member) != set(MEMBER_FIELDS):
        raise ValueError("membership member field mismatch")
    if member.get("status") not in {"ACTIVE", "SUSPENDED", "REVOKED", "EXPIRED"}:
        raise ValueError("membership member status mismatch")
    if not isinstance(member.get("admissionEpoch"), int) or isinstance(member.get("admissionEpoch"), bool):
        raise ValueError("membership admissionEpoch must be int")
    return dict(member)


def build_membership_snapshot(
    base: Mapping[str, Any], members: list[Mapping[str, Any]]
) -> dict[str, Any]:
    frozen = sorted(
        (_validate_member(dict(member)) for member in members),
        key=lambda member: member["agentDID"].encode("utf-8"),
    )
    if len({member["agentDID"] for member in frozen}) != len(frozen):
        raise ValueError("duplicate member")
    value = {
        **base,
        "schemaVersion": "MembershipSnapshot/2026.08-v1",
        "protocolVersion": PROTOCOL_VERSION,
        "members": frozen,
        "snapshotDigest": "0x" + "0" * 64,
    }
    value["snapshotDigest"] = _digest(
        "ANCHOR/M2/SNAPSHOT/2026.08/v1",
        value,
        SNAPSHOT_FIELDS,
        "snapshotDigest",
    )
    return value


def validate_membership_snapshot(value: Mapping[str, Any]) -> dict[str, Any]:
    snapshot = dict(value)
    _canonical(snapshot, SNAPSHOT_FIELDS)
    if snapshot.get("schemaVersion") != "MembershipSnapshot/2026.08-v1":
        raise ValueError("snapshot schemaVersion mismatch")
    if snapshot.get("protocolVersion") != PROTOCOL_VERSION:
        raise ValueError("snapshot protocolVersion mismatch")
    members = [_validate_member(member) for member in snapshot["members"]]
    if members != sorted(members, key=lambda member: member["agentDID"].encode("utf-8")):
        raise ValueError("snapshot order")
    if len({member["agentDID"] for member in members}) != len(members):
        raise ValueError("duplicate member")
    expected = _digest(
        "ANCHOR/M2/SNAPSHOT/2026.08/v1",
        snapshot,
        SNAPSHOT_FIELDS,
        "snapshotDigest",
    )
    if snapshot["snapshotDigest"] != expected:
        raise ValueError("snapshot digest")
    return snapshot


def validate_task_release(value: Mapping[str, Any]) -> dict[str, Any]:
    task = dict(value)
    _canonical(task, TASK_FIELDS)
    if task.get("schemaVersion") != "TaskRelease/2026.08-v1":
        raise ValueError("task schemaVersion mismatch")
    if task.get("protocolVersion") != PROTOCOL_VERSION:
        raise ValueError("task protocolVersion mismatch")
    if not isinstance(task.get("k"), int) or isinstance(task.get("k"), bool) or task["k"] < 1:
        raise ValueError("task k must be positive int")
    if not isinstance(task.get("deadlineNs"), int) or isinstance(task.get("deadlineNs"), bool):
        raise ValueError("task deadlineNs must be int")
    return task


@dataclass(frozen=True)
class AcceptanceResult:
    status: str
    rejection_stage: str | None
    accepted_into_st: bool
    message_digest: str | None
    receipt: dict[str, Any] | None
    error: str | None = None
    authenticated_output: dict[str, Any] | None = None


class M2Receiver202608V1:
    def __init__(
        self,
        *,
        coordinator_id: str,
        snapshot: Mapping[str, Any],
        task_release: Mapping[str, Any],
        state_path: str | Path | None = None,
    ) -> None:
        self.coordinator_id = coordinator_id
        self.snapshot = validate_membership_snapshot(snapshot)
        self.task = validate_task_release(task_release)
        if self.task["snapshotDigest"] != self.snapshot["snapshotDigest"]:
            raise ValueError("task/snapshot digest mismatch")
        for field in ("chainID", "protocolInstanceID", "roundID"):
            if self.task[field] != self.snapshot[field]:
                raise ValueError(f"task/snapshot {field} mismatch")
        self.members = {member["agentDID"]: member for member in self.snapshot["members"]}
        self.state_path = Path(state_path) if state_path else None
        self.first_valid: dict[str, dict[str, Any]] = {}
        self.telemetry: list[dict[str, Any]] = []
        self.receipt_sequence = 0
        if self.state_path and self.state_path.exists():
            self._load()

    def _load(self) -> None:
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        if state.get("schemaVersion") == "M2ReceiverState/next":
            state = {
                "schemaVersion": "M2ReceiverState/2026.08-v1",
                "protocolVersion": PROTOCOL_VERSION,
                "snapshotDigest": self.snapshot["snapshotDigest"],
                "roundID": self.task["roundID"],
                "lastReceiptSequence": state.get("lastReceiptSequence", 0),
                "firstValid": state.get("firstValid", {}),
                "telemetry": state.get("telemetry", []),
            }
        if (
            state.get("schemaVersion") != "M2ReceiverState/2026.08-v1"
            or state.get("protocolVersion") != PROTOCOL_VERSION
            or state.get("snapshotDigest") != self.snapshot["snapshotDigest"]
            or state.get("roundID") != self.task["roundID"]
        ):
            raise ValueError("receiver state context/version mismatch")
        self.receipt_sequence = int(state["lastReceiptSequence"])
        self.first_valid = dict(state["firstValid"])
        self.telemetry = list(state["telemetry"])

    def _persist(self) -> None:
        if not self.state_path:
            return
        value = {
            "schemaVersion": "M2ReceiverState/2026.08-v1",
            "protocolVersion": PROTOCOL_VERSION,
            "snapshotDigest": self.snapshot["snapshotDigest"],
            "roundID": self.task["roundID"],
            "lastReceiptSequence": self.receipt_sequence,
            "firstValid": self.first_valid,
            "telemetry": self.telemetry,
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_name(f".{self.state_path.name}.{os.getpid()}.tmp")
        temporary.write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, self.state_path)

    @staticmethod
    def _reject(
        status: str,
        stage: str,
        error: str,
        digest: str | None = None,
        envelope: dict[str, Any] | None = None,
    ) -> AcceptanceResult:
        return AcceptanceResult(status, stage, False, digest, None, error, envelope)

    def _pipeline(
        self,
        payload_input: Mapping[str, Any] | bytes | str,
        envelope_input: Mapping[str, Any] | bytes | str,
        *,
        accepted_at_ns: int,
        signer: PreparedECDSASigner | None = None,
        manager: ECDSASignatureManager | None = None,
    ) -> tuple[AcceptanceResult, dict[str, int]]:
        times = {
            "parse_ns": 0,
            "payload_canonical_ns": 0,
            "payload_hash_ns": 0,
            "envelope_canonical_ns": 0,
            "envelope_hash_ns": 0,
            "sign_ns": 0,
            "verify_ns": 0,
            "snapshot_lookup_ns": 0,
            "state_transition_ns": 0,
            "acceptance_total_ns": 0,
        }
        total_start = time.perf_counter_ns()
        payload: dict[str, Any] | None = None
        envelope: dict[str, Any] | None = None
        message_digest: str | None = None
        try:
            stage_start = time.perf_counter_ns()
            payload = _materialize(payload_input, "payload")
            envelope = _materialize(envelope_input, "envelope")
            times["parse_ns"] = time.perf_counter_ns() - stage_start

            stage_start = time.perf_counter_ns()
            _validate_payload_versions(payload)
            payload_canonical = _canonical(payload, PAYLOAD_FIELDS)
            _validate_payload_resources(payload, payload_canonical)
            times["payload_canonical_ns"] = time.perf_counter_ns() - stage_start

            stage_start = time.perf_counter_ns()
            payload_digest = "0x" + hashlib.sha256(
                b"ANCHOR/M2/PAYLOAD/2026.08/v1\x00" + payload_canonical
            ).hexdigest()
            times["payload_hash_ns"] = time.perf_counter_ns() - stage_start

            stage_start = time.perf_counter_ns()
            if signer is not None:
                envelope["signature"] = {}
            _validate_envelope_versions(envelope)
            _canonical(envelope, ENVELOPE_FIELDS)
            times["envelope_canonical_ns"] = time.perf_counter_ns() - stage_start

            stage_start = time.perf_counter_ns()
            message_digest = envelope_digest(envelope)
            times["envelope_hash_ns"] = time.perf_counter_ns() - stage_start

            if signer is not None:
                if manager is None:
                    raise M2ValidationError("STRICT_SIGNATURE", "signature manager missing")
                stage_start = time.perf_counter_ns()
                envelope["signature"] = manager.sign_preloaded(signer, message_digest)
                times["sign_ns"] = time.perf_counter_ns() - stage_start

            context_checks = (
                ("chainID", self.task["chainID"], "CHAIN_ID"),
                ("protocolInstanceID", self.task["protocolInstanceID"], "PROTOCOL_INSTANCE_ID"),
                ("taskID", self.task["taskID"], "TASK_ID"),
                ("roundID", self.task["roundID"], "ROUND_ID"),
                ("snapshotDigest", self.task["snapshotDigest"], "SNAPSHOT_DIGEST"),
            )
            for field, expected, stage in context_checks:
                if envelope.get(field) != expected:
                    raise M2ValidationError(stage, f"{field} mismatch")

            stage_start = time.perf_counter_ns()
            member = self.members.get(envelope.get("agentDID"))
            times["snapshot_lookup_ns"] = time.perf_counter_ns() - stage_start
            if not member or member.get("status") != "ACTIVE":
                raise M2ValidationError("DID_ELIGIBILITY", "DID not active")
            if envelope.get("verificationMethodID") != member.get("verificationMethodID"):
                raise M2ValidationError("VERIFICATION_METHOD", "verification method mismatch")
            if envelope.get("admissionEpoch") != member.get("admissionEpoch"):
                raise M2ValidationError("ADMISSION_EPOCH", "admission epoch mismatch")
            if envelope.get("outputDigest") != payload_digest:
                raise M2ValidationError("PAYLOAD_DIGEST", "payload digest mismatch")

            stage_start = time.perf_counter_ns()
            verified = ECDSASignatureManager().verify(
                member["publicKeySec1"], message_digest, envelope.get("signature", {})
            )
            times["verify_ns"] = time.perf_counter_ns() - stage_start
            if not verified:
                raise M2ValidationError(
                    "STRICT_SIGNATURE", "signature invalid, high-S, malformed, or wrong key"
                )

            stage_start = time.perf_counter_ns()
            did = envelope["agentDID"]
            if did in self.first_valid:
                old = self.first_valid[did]
                result = AcceptanceResult(
                    "EXACT_DUPLICATE" if old["messageDigest"] == message_digest else "EQUIVOCATION",
                    "DUPLICATE_EQUIVOCATION",
                    False,
                    message_digest,
                    old.get("receipt") if old["messageDigest"] == message_digest else None,
                    None,
                    dict(envelope),
                )
            elif accepted_at_ns > self.task["deadlineNs"]:
                self.telemetry.append(
                    {"agentDID": did, "status": "LATE_VALID", "messageDigest": message_digest}
                )
                self._persist()
                result = AcceptanceResult(
                    "LATE_VALID", "DEADLINE_ELIGIBILITY", False,
                    message_digest, None, None, dict(envelope)
                )
            else:
                self.receipt_sequence += 1
                receipt = {
                    "schemaVersion": "AcceptanceReceipt/2026.08-v1",
                    "protocolVersion": PROTOCOL_VERSION,
                    "coordinatorID": self.coordinator_id,
                    "messageDigest": message_digest,
                    "acceptedAtNs": accepted_at_ns,
                    "receiptSequence": self.receipt_sequence,
                    "acceptanceStatus": "FIRST_VALID",
                    "roundID": envelope["roundID"],
                    "agentDID": did,
                }
                self.first_valid[did] = {
                    "messageDigest": message_digest,
                    "outputDigest": payload_digest,
                    "payload": dict(payload),
                    "envelope": dict(envelope),
                    "receipt": receipt,
                }
                self._persist()
                result = AcceptanceResult(
                    "FIRST_VALID", None, True, message_digest,
                    receipt, None, dict(envelope)
                )
            times["state_transition_ns"] = time.perf_counter_ns() - stage_start
        except M2ValidationError as exc:
            result = self._reject(
                "REJECTED", exc.stage, str(exc), message_digest, envelope
            )
        except Exception as exc:  # fail closed; unexpected failures are canonical/schema failures
            result = self._reject(
                "REJECTED", "CANONICAL_ENCODING", f"{type(exc).__name__}: {exc}",
                message_digest, envelope,
            )
        times["acceptance_total_ns"] = time.perf_counter_ns() - total_start
        return result, times

    def receive(
        self,
        payload: Mapping[str, Any] | bytes | str,
        envelope: Mapping[str, Any] | bytes | str,
        *,
        accepted_at_ns: int,
    ) -> AcceptanceResult:
        result, _ = self._pipeline(
            payload, envelope, accepted_at_ns=accepted_at_ns
        )
        return result

    def benchmark_receive(
        self,
        payload: Mapping[str, Any] | bytes | str,
        envelope: Mapping[str, Any] | bytes | str,
        *,
        accepted_at_ns: int,
        signer: PreparedECDSASigner | None = None,
        manager: ECDSASignatureManager | None = None,
    ) -> tuple[AcceptanceResult, dict[str, int]]:
        return self._pipeline(
            payload,
            envelope,
            accepted_at_ns=accepted_at_ns,
            signer=signer,
            manager=manager,
        )


def benchmark_acceptance_once(
    receiver: M2Receiver202608V1,
    payload: Mapping[str, Any] | bytes | str,
    envelope: Mapping[str, Any] | bytes | str,
    accepted_at_ns: int,
    *,
    signer: PreparedECDSASigner | None = None,
    manager: ECDSASignatureManager | None = None,
) -> tuple[AcceptanceResult, dict[str, int]]:
    return receiver.benchmark_receive(
        payload,
        envelope,
        accepted_at_ns=accepted_at_ns,
        signer=signer,
        manager=manager,
    )


__all__ = [
    "AcceptanceResult", "M2Receiver202608V1", "REJECTION_STAGES",
    "MAX_PAYLOAD_CANONICAL_BYTES", "MAX_PAYLOAD_NESTING_DEPTH",
    "benchmark_acceptance_once", "build_membership_snapshot",
    "envelope_digest", "sign_authenticated_output",
    "structured_output_digest", "validate_membership_snapshot",
    "validate_task_release",
]
