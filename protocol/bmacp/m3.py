"""Stable M3 evidence set, round closure, inclusion proofs, and standalone audit."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from bmacp.aggregation import aggregate, aggregation_policy_id
from bmacp.formal import (
    AGGREGATION_VERSION,
    EVIDENCE_ENCODING_VERSION,
    PROTOCOL_VERSION,
)
from bmacp.m2 import (
    envelope_digest,
    structured_output_digest,
    validate_membership_snapshot,
    validate_task_release,
)
from bmacp.signature import ECDSASignatureManager


EVIDENCE_FIELDS = (
    "schemaVersion", "protocolVersion", "authenticatedOutput",
    "structuredPayload", "coordinatorID", "messageDigest",
    "coordinatorAcceptanceTimeNs", "receiptSequence",
    "artifactManifestRoot", "evidenceEncodingVersion",
)
ROUND_FIELDS = (
    "schemaVersion", "protocolVersion", "protocolInstanceID", "taskID",
    "roundID", "snapshotDigest", "k", "deadlineNs", "status",
    "evidenceSetSize", "verdict", "evidenceRoot", "aggregationVersion",
    "aggregationPolicyID", "evidenceEncodingVersion",
    "artifactManifestRoot", "finalizedAtNs", "requestID", "idempotencyKey",
)
LEAF_DOMAIN = b"ANCHOR/M3/LEAF/2026.08/v1\x00"
NODE_DOMAIN = b"ANCHOR/M3/NODE/2026.08/v1"
ROOT_DOMAIN = b"ANCHOR/M3/ROOT/2026.08/v1"
EMPTY_DOMAIN = b"ANCHOR/M3/EMPTY/2026.08/v1"
PROOF_VERSION = "anchor-m3-proof-2026.08-v1"


def _canonical_evidence(evidence: Mapping[str, Any]) -> dict[str, Any]:
    if set(evidence) != set(EVIDENCE_FIELDS):
        raise ValueError("EvidenceObject field mismatch")
    value = {name: evidence[name] for name in EVIDENCE_FIELDS}
    if value["schemaVersion"] != "EvidenceObject/2026.08-v1":
        raise ValueError("EvidenceObject schemaVersion mismatch")
    if value["protocolVersion"] != PROTOCOL_VERSION:
        raise ValueError("EvidenceObject protocolVersion mismatch")
    if value["evidenceEncodingVersion"] != EVIDENCE_ENCODING_VERSION:
        raise ValueError("EvidenceObject evidenceEncodingVersion mismatch")
    if not isinstance(value["coordinatorAcceptanceTimeNs"], int) or isinstance(
        value["coordinatorAcceptanceTimeNs"], bool
    ):
        raise ValueError("coordinatorAcceptanceTimeNs must be int")
    if (
        not isinstance(value["receiptSequence"], int)
        or isinstance(value["receiptSequence"], bool)
        or value["receiptSequence"] < 1
    ):
        raise ValueError("receiptSequence must be positive int")
    json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=False,
        allow_nan=False,
    )
    return value


def _canonical_record(record: Mapping[str, Any]) -> dict[str, Any]:
    if set(record) != set(ROUND_FIELDS):
        raise ValueError("RoundRecord field mismatch")
    value = {name: record[name] for name in ROUND_FIELDS}
    if value["schemaVersion"] != "RoundRecord/2026.08-v1":
        raise ValueError("RoundRecord schemaVersion mismatch")
    if value["protocolVersion"] != PROTOCOL_VERSION:
        raise ValueError("RoundRecord protocolVersion mismatch")
    if value["status"] not in {"COMPLETED", "VOID"}:
        raise ValueError("RoundRecord terminal status mismatch")
    json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return value


def evidence_leaf_hash(evidence: Mapping[str, Any]) -> str:
    value = _canonical_evidence(evidence)
    raw = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return "0x" + hashlib.sha256(LEAF_DOMAIN + raw).hexdigest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_DOMAIN + left + right).digest()


@dataclass(frozen=True)
class EvidenceSet202608V1:
    entries: tuple[dict[str, Any], ...]

    @classmethod
    def freeze(
        cls, entries: Sequence[Mapping[str, Any]]
    ) -> "EvidenceSet202608V1":
        values = [_canonical_evidence(evidence) for evidence in entries]
        values.sort(
            key=lambda evidence: (
                str(evidence["authenticatedOutput"]["agentDID"]).encode("utf-8"),
                bytes.fromhex(evidence["authenticatedOutput"]["outputDigest"][2:]),
            )
        )
        dids = [evidence["authenticatedOutput"]["agentDID"] for evidence in values]
        if len(dids) != len(set(dids)):
            raise ValueError("one first-valid EvidenceObject per DID")
        sequences = [evidence["receiptSequence"] for evidence in values]
        if len(sequences) != len(set(sequences)):
            raise ValueError("receiptSequence must be unique")
        return cls(tuple(values))

    def leaf_hashes(self) -> tuple[str, ...]:
        return tuple(evidence_leaf_hash(evidence) for evidence in self.entries)

    def levels(self) -> tuple[tuple[bytes, ...], ...]:
        current = tuple(bytes.fromhex(value[2:]) for value in self.leaf_hashes())
        if not current:
            return ((hashlib.sha256(EMPTY_DOMAIN + (0).to_bytes(8, "big")).digest(),),)
        levels = [current]
        while len(current) > 1:
            if len(current) % 2:
                current += current[-1:]
            current = tuple(
                _node(current[index], current[index + 1])
                for index in range(0, len(current), 2)
            )
            levels.append(current)
        return tuple(levels)

    def root(self) -> str:
        return "0x" + hashlib.sha256(
            ROOT_DOMAIN
            + len(self.entries).to_bytes(8, "big")
            + self.levels()[-1][0]
        ).hexdigest()

    def proof(self, index: int) -> dict[str, Any]:
        if not 0 <= index < len(self.entries):
            raise IndexError(index)
        siblings: list[dict[str, str]] = []
        position = index
        for level in self.levels()[:-1]:
            padded = level + level[-1:] if len(level) % 2 else level
            sibling = position - 1 if position % 2 else position + 1
            siblings.append(
                {
                    "side": "LEFT" if position % 2 else "RIGHT",
                    "hash": "0x" + padded[sibling].hex(),
                }
            )
            position //= 2
        return {
            "proofVersion": PROOF_VERSION,
            "treeSize": len(self.entries),
            "leafIndex": index,
            "leafHash": self.leaf_hashes()[index],
            "siblings": siblings,
            "root": self.root(),
        }

    @staticmethod
    def verify_proof(proof: Mapping[str, Any]) -> bool:
        try:
            tree_size = int(proof["treeSize"])
            leaf_index = int(proof["leafIndex"])
            if proof["proofVersion"] != PROOF_VERSION or tree_size < 1:
                return False
            if not 0 <= leaf_index < tree_size:
                return False
            current = bytes.fromhex(str(proof["leafHash"])[2:])
            for item in proof["siblings"]:
                sibling = bytes.fromhex(str(item["hash"])[2:])
                if item["side"] == "LEFT":
                    current = _node(sibling, current)
                elif item["side"] == "RIGHT":
                    current = _node(current, sibling)
                else:
                    return False
            expected = "0x" + hashlib.sha256(
                ROOT_DOMAIN + tree_size.to_bytes(8, "big") + current
            ).hexdigest()
            return proof["root"] == expected
        except (KeyError, TypeError, ValueError, OverflowError):
            return False


def _aggregation_items(
    evidence: Sequence[Mapping[str, Any]], task: Mapping[str, Any]
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for item in evidence:
        payload = item["structuredPayload"]
        envelope = item["authenticatedOutput"]
        items.append(
            {
                **payload,
                "agentDID": envelope["agentDID"],
                "receiptSequence": item["receiptSequence"],
                "acceptedAtNs": item["coordinatorAcceptanceTimeNs"],
                "eligible": True,
                "m2Valid": True,
                "taskArtifactHash": task["taskArtifactHash"],
                "artifactManifestRoot": item["artifactManifestRoot"],
            }
        )
    return items


def close_round(
    *,
    task: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
    policy: Mapping[str, Any],
    closed_at_ns: int,
    request_id: str,
    idempotency_key: str,
) -> dict[str, Any]:
    frozen_task = validate_task_release(task)
    if closed_at_ns < int(frozen_task["deadlineNs"]):
        raise ValueError("full window cannot close early")
    frozen = EvidenceSet202608V1.freeze(evidence)
    completed = len(frozen.entries) >= int(frozen_task["k"])
    verdict = None
    if completed:
        verdict = aggregate(
            _aggregation_items(frozen.entries, frozen_task),
            policy,
            task_artifact_hash=frozen_task["taskArtifactHash"],
            artifact_manifest_root=frozen_task["artifactManifestRoot"],
            deadline_ns=frozen_task["deadlineNs"],
        )["verdict"]
    return {
        "schemaVersion": "RoundRecord/2026.08-v1",
        "protocolVersion": PROTOCOL_VERSION,
        "protocolInstanceID": frozen_task["protocolInstanceID"],
        "taskID": frozen_task["taskID"],
        "roundID": frozen_task["roundID"],
        "snapshotDigest": frozen_task["snapshotDigest"],
        "k": frozen_task["k"],
        "deadlineNs": frozen_task["deadlineNs"],
        "status": "COMPLETED" if completed else "VOID",
        "evidenceSetSize": len(frozen.entries),
        "verdict": verdict,
        "evidenceRoot": frozen.root(),
        "aggregationVersion": AGGREGATION_VERSION,
        "aggregationPolicyID": aggregation_policy_id(policy),
        "evidenceEncodingVersion": EVIDENCE_ENCODING_VERSION,
        "artifactManifestRoot": frozen_task["artifactManifestRoot"],
        "finalizedAtNs": closed_at_ns,
        "requestID": request_id,
        "idempotencyKey": idempotency_key,
    }


def audit_round(
    record: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
    policy: Mapping[str, Any],
    task_or_artifact_hash: Mapping[str, Any] | str,
    snapshot: Mapping[str, Any] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Rebuild the M3 record and optionally revalidate full M2 attribution.

    Formal paper runners must pass the complete TaskRelease and
    MembershipSnapshot.  A hexadecimal string fourth argument is retained only
    for historical callers; that compatibility mode performs the same narrow
    root/size/status audit implemented before the formal hardening patch.
    """

    errors: list[str] = []
    try:
        frozen_record = _canonical_record(record)
        frozen = EvidenceSet202608V1.freeze(evidence)
        policy_id = aggregation_policy_id(policy)
    except Exception as exc:
        return False, (f"SCHEMA:{exc}",)

    task: dict[str, Any] | None = None
    frozen_snapshot: dict[str, Any] | None = None
    compatibility_mode = not isinstance(task_or_artifact_hash, Mapping)

    if compatibility_mode:
        candidate = str(task_or_artifact_hash)
        normalized = candidate[2:] if candidate.startswith("0x") else candidate
        if len(normalized) != 64 or any(
            character not in "0123456789abcdefABCDEF" for character in normalized
        ):
            errors.append("TASK_ARTIFACT_HASH")
    else:
        try:
            task = validate_task_release(task_or_artifact_hash)
            if snapshot is None:
                errors.append("SNAPSHOT_MISSING")
            else:
                frozen_snapshot = validate_membership_snapshot(snapshot)
        except Exception as exc:
            errors.append(f"CONTEXT_SCHEMA:{exc}")

    if frozen_record["aggregationVersion"] != AGGREGATION_VERSION:
        errors.append("AGGREGATION_VERSION")
    if frozen_record["aggregationPolicyID"] != policy_id:
        errors.append("POLICY_ID")
    if frozen_record["evidenceEncodingVersion"] != EVIDENCE_ENCODING_VERSION:
        errors.append("EVIDENCE_ENCODING_VERSION")
    if frozen_record["evidenceRoot"] != frozen.root():
        errors.append("EVIDENCE_ROOT")
    if frozen_record["evidenceSetSize"] != len(frozen.entries):
        errors.append("TREE_SIZE")

    if task is not None:
        context_fields = (
            "protocolInstanceID", "taskID", "roundID", "snapshotDigest",
            "k", "deadlineNs", "artifactManifestRoot",
        )
        for field in context_fields:
            if frozen_record[field] != task[field]:
                errors.append(f"TASK_CONTEXT:{field}")
        if frozen_record["finalizedAtNs"] < task["deadlineNs"]:
            errors.append("EARLY_FINALIZATION")

    members: dict[str, Mapping[str, Any]] = {}
    if frozen_snapshot is not None:
        members = {member["agentDID"]: member for member in frozen_snapshot["members"]}
        if frozen_snapshot["snapshotDigest"] != frozen_record["snapshotDigest"]:
            errors.append("SNAPSHOT")
        if task is not None:
            for field in ("chainID", "protocolInstanceID", "roundID"):
                if frozen_snapshot[field] != task[field]:
                    errors.append(f"SNAPSHOT_CONTEXT:{field}")

    # Historical compatibility mode intentionally stops at the legacy
    # root/size/status contract.  Formal mode continues with complete M2 checks.
    if not compatibility_mode:
        for item in frozen.entries:
            envelope = item["authenticatedOutput"]
            payload = item["structuredPayload"]
            did = envelope.get("agentDID")
            if task is not None:
                for field in (
                    "chainID", "protocolInstanceID", "taskID",
                    "roundID", "snapshotDigest",
                ):
                    if envelope.get(field) != task[field]:
                        errors.append(f"ENVELOPE_CONTEXT:{did}:{field}")
                if payload.get("taskArtifactHash") != task["taskArtifactHash"]:
                    errors.append(f"TASK_ARTIFACT:{did}")
                if payload.get("artifactManifestRoot") != task["artifactManifestRoot"]:
                    errors.append(f"PAYLOAD_ARTIFACT_ROOT:{did}")
                if item.get("artifactManifestRoot") != task["artifactManifestRoot"]:
                    errors.append(f"EVIDENCE_ARTIFACT_ROOT:{did}")
                if item["coordinatorAcceptanceTimeNs"] > task["deadlineNs"]:
                    errors.append(f"LATE:{did}")
            try:
                payload_digest = structured_output_digest(payload)
                message_digest = envelope_digest(envelope)
            except Exception as exc:
                errors.append(f"M2_SCHEMA:{did}:{exc}")
                continue
            if payload_digest != envelope.get("outputDigest"):
                errors.append(f"OUTPUT_DIGEST:{did}")
            if message_digest != item.get("messageDigest"):
                errors.append(f"MESSAGE_DIGEST:{did}")
            if frozen_snapshot is not None:
                member = members.get(str(did))
                if member is None or member.get("status") != "ACTIVE":
                    errors.append(f"MEMBERSHIP:{did}")
                else:
                    if envelope.get("verificationMethodID") != member.get("verificationMethodID"):
                        errors.append(f"METHOD:{did}")
                    if envelope.get("admissionEpoch") != member.get("admissionEpoch"):
                        errors.append(f"EPOCH:{did}")
                    if not ECDSASignatureManager().verify(
                        member["publicKeySec1"], message_digest, envelope.get("signature", {})
                    ):
                        errors.append(f"SIGNATURE:{did}")

    completed = len(frozen.entries) >= int(frozen_record["k"])
    if completed != (frozen_record["status"] == "COMPLETED"):
        errors.append("STATUS")
    if completed:
        if compatibility_mode:
            if frozen_record.get("verdict") is None:
                errors.append("COMPLETED_VERDICT")
        elif task is not None:
            expected_verdict = aggregate(
                _aggregation_items(frozen.entries, task),
                policy,
                task_artifact_hash=task["taskArtifactHash"],
                artifact_manifest_root=task["artifactManifestRoot"],
                deadline_ns=task["deadlineNs"],
            )["verdict"]
            if frozen_record.get("verdict") != expected_verdict:
                errors.append("VERDICT")
    elif frozen_record.get("verdict") is not None:
        errors.append("VOID_VERDICT")

    return not errors, tuple(errors)


__all__ = [
    "EvidenceSet202608V1", "audit_round", "close_round",
    "evidence_leaf_hash", "PROOF_VERSION",
]
