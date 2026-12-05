"""Frozen ANCHOR 2026.08-v1 primitives.

This module is deliberately side-effect free.  It defines the canonical JSON,
domain-separated commitments, benchmark tree, score rule, and M1 statement
mapping used by formal preflight and independent auditors.
"""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


PROTOCOL_VERSION = "anchor-protocol-2026.08-v1"
ENCODING_VERSION = "anchor-canonical-json-2026.08-v1"
SUITE_ID = "anchor-sha256-secp256k1-groth16-bn254-v1"
HASH_SUITE_ID = "sha256-v1"
EVIDENCE_ENCODING_VERSION = "anchor-evidence-2026.08-v1"
AGGREGATION_VERSION = "anchor.smart-contract-audit.safety-conservative.v1"
SCORE_ENCODING = "anchor-f1-micro-v1"
TREE_POLICY = "BINARY_DUPLICATE_LAST_V1"
UINT64_MAX = (1 << 64) - 1

MODEL_FIELDS = (
    "schemaVersion", "snapshotKind", "providerID", "requestedModelID",
    "returnedModelID", "providerRevisionStatus", "providerRevision",
    "apiVersion", "endpointClass", "reasoningMode", "temperature", "topP",
    "maxOutputTokens", "seedSupport", "seed", "systemPromptHash",
    "taskPromptTemplateHash", "toolPolicyHash", "outputSchemaHash",
    "requestConfigurationHash", "clientLibraryName", "clientLibraryVersion",
    "createdAtUtc", "provenanceNote",
)
BENCHMARK_FIELDS = (
    "schemaVersion", "benchmarkID", "benchmarkVersion", "benchmarkPurpose",
    "sourceRevision", "license", "groundTruthProvenance", "splitDefinition",
    "exclusionRules", "treePolicy", "entryCount", "entries",
)
BENCHMARK_ENTRY_FIELDS = (
    "logicalPath", "role", "mediaType", "byteLength", "sha256",
)
BENCHMARK_ROLES = frozenset({
    "CONTRACT_SOURCE", "GROUND_TRUTH", "INPUT_SCHEMA", "LABEL_SCHEMA",
    "TASK_METADATA", "EXCLUSION_RULES", "AUXILIARY_REQUIRED",
})
STATEMENT_FIELDS = (
    "schemaVersion", "protocolVersion", "protocolDomain", "chainID", "DID",
    "messageKeyHash", "modelCommitment", "benchmarkRoot", "evaluatorVersion",
    "threshold", "policyID", "admissionEpoch", "scoreEncoding",
)


class FormalValidationError(ValueError):
    """A stable protocol object failed strict validation."""


def _validate_value(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < 0 or value > UINT64_MAX:
            raise FormalValidationError(f"{path}: integer outside uint64")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise FormalValidationError(f"{path}: non-finite number forbidden")
        raise FormalValidationError(f"{path}: floating point forbidden")
    if isinstance(value, str):
        if value != unicodedata.normalize("NFC", value):
            raise FormalValidationError(f"{path}: non-NFC text forbidden")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_value(item, f"{path}[{index}]")
        return
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise FormalValidationError(f"{path}: non-string key")
        for key, item in value.items():
            if key != unicodedata.normalize("NFC", key):
                raise FormalValidationError(f"{path}: non-NFC key")
            _validate_value(item, f"{path}.{key}")
        return
    raise FormalValidationError(f"{path}: unsupported {type(value).__name__}")


def canonical_bytes(value: Mapping[str, Any], field_order: Sequence[str]) -> bytes:
    if not isinstance(value, Mapping):
        raise FormalValidationError("top-level object required")
    supplied = set(value)
    expected = set(field_order)
    if supplied != expected:
        unknown = sorted(supplied - expected)
        missing = sorted(expected - supplied)
        raise FormalValidationError(f"field mismatch; unknown={unknown}; missing={missing}")
    _validate_value(value)
    ordered = {name: value[name] for name in field_order}
    return json.dumps(ordered, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def strict_json_loads(payload: bytes | str) -> Any:
    if isinstance(payload, bytes):
        if payload.startswith(b"\xef\xbb\xbf"):
            raise FormalValidationError("UTF-8 BOM forbidden")
        text = payload.decode("utf-8")
    else:
        text = payload
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise FormalValidationError(f"duplicate key: {key}")
            result[key] = value
        return result
    value = json.loads(text, object_pairs_hook=pairs, parse_constant=lambda x: (_ for _ in ()).throw(FormalValidationError(f"non-finite: {x}")))
    _validate_value(value)
    return value


def bytes32(value: str, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != 66 or not value.startswith("0x") or value.lower() != value:
        raise FormalValidationError(f"{field}: canonical lowercase bytes32 required")
    try:
        return bytes.fromhex(value[2:])
    except ValueError as exc:
        raise FormalValidationError(f"{field}: invalid hex") from exc


def domain_commitment(domain: str, payload: bytes) -> str:
    return "0x" + hashlib.sha256(domain.encode("ascii") + b"\x00" + payload).hexdigest()


def validate_model_snapshot(manifest: Mapping[str, Any]) -> dict[str, Any]:
    payload = canonical_bytes(manifest, MODEL_FIELDS)
    value = strict_json_loads(payload)
    if value["schemaVersion"] != "ModelEvaluationSnapshotManifest/2026.08-v1":
        raise FormalValidationError("wrong model snapshot schemaVersion")
    if value["snapshotKind"] not in {"API_PROVIDER_DECLARED", "LOCAL_ARTIFACT_VERIFIABLE"}:
        raise FormalValidationError("unknown snapshotKind")
    if value["snapshotKind"] == "API_PROVIDER_DECLARED":
        if value["providerRevisionStatus"] == "NOT_EXPOSED_BY_PROVIDER" and value["providerRevision"] is not None:
            raise FormalValidationError("providerRevision must be null when not exposed")
    for name in ("systemPromptHash", "taskPromptTemplateHash", "toolPolicyHash", "outputSchemaHash", "requestConfigurationHash"):
        bytes32(value[name], name)
    return value


def model_commitment(manifest: Mapping[str, Any]) -> str:
    value = validate_model_snapshot(manifest)
    return domain_commitment("ANCHOR/M1/MODEL-SNAPSHOT/v1", canonical_bytes(value, MODEL_FIELDS))


def verify_model_opening(manifest: Mapping[str, Any], commitment: str) -> bool:
    bytes32(commitment, "modelCommitment")
    return model_commitment(manifest) == commitment


def validate_benchmark_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    canonical_bytes(manifest, BENCHMARK_FIELDS)
    value = dict(manifest)
    if value["schemaVersion"] != "BenchmarkManifest/2026.08-v1":
        raise FormalValidationError("wrong benchmark schemaVersion")
    if value["treePolicy"] != TREE_POLICY:
        raise FormalValidationError("unsupported benchmark tree policy")
    if value["entryCount"] != len(value["entries"]):
        raise FormalValidationError("entryCount mismatch")
    logical_paths: set[str] = set()
    normalized_entries: list[dict[str, Any]] = []
    for index, entry in enumerate(value["entries"]):
        canonical_bytes(entry, BENCHMARK_ENTRY_FIELDS)
        item = dict(entry)
        path = item["logicalPath"]
        if not path or path.startswith(("/", "\\")) or ":" in path or ".." in Path(path).parts or "\\" in path:
            raise FormalValidationError(f"entries[{index}]: relative POSIX logicalPath required")
        if path in logical_paths:
            raise FormalValidationError(f"duplicate logicalPath: {path}")
        logical_paths.add(path)
        if item["role"] not in BENCHMARK_ROLES:
            raise FormalValidationError(f"unknown benchmark role: {item['role']}")
        if item["byteLength"] < 0:
            raise FormalValidationError("negative byteLength")
        bytes32(item["sha256"], "entry.sha256")
        normalized_entries.append(item)
    value["entries"] = normalized_entries
    return value


def benchmark_leaf(entry: Mapping[str, Any]) -> bytes:
    return hashlib.sha256(b"ANCHOR/M1/BENCHMARK/LEAF/v1\x00" + canonical_bytes(entry, BENCHMARK_ENTRY_FIELDS)).digest()


def benchmark_root(manifest: Mapping[str, Any]) -> str:
    value = validate_benchmark_manifest(manifest)
    ordered = sorted(value["entries"], key=lambda item: item["logicalPath"].encode("utf-8"))
    leaves = [benchmark_leaf(item) for item in ordered]
    if not leaves:
        tree_root = hashlib.sha256(b"ANCHOR/M1/BENCHMARK/EMPTY/v1").digest()
    else:
        while len(leaves) > 1:
            if len(leaves) % 2:
                leaves.append(leaves[-1])
            leaves = [hashlib.sha256(b"ANCHOR/M1/BENCHMARK/NODE/v1" + leaves[i] + leaves[i + 1]).digest() for i in range(0, len(leaves), 2)]
        tree_root = leaves[0]
    return "0x" + hashlib.sha256(b"ANCHOR/M1/BENCHMARK/ROOT/v1" + int(value["entryCount"]).to_bytes(8, "big") + tree_root).hexdigest()


def compute_score_micro(tp: int, fp: int, fn: int) -> int:
    values = (tp, fp, fn)
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in values):
        raise FormalValidationError("TP/FP/FN must be non-negative integers")
    denominator = 2 * tp + fp + fn
    # Extracted legacy rule: bmacp.benchmarks.capability_scoring returned zero.
    return (1_000_000 * 2 * tp) // denominator if denominator > 0 else 0


def statement_digest(statement: Mapping[str, Any]) -> str:
    canonical_bytes(statement, STATEMENT_FIELDS)
    if statement["schemaVersion"] != "AdmissionStatement/2026.08-v1" or statement["protocolVersion"] != PROTOCOL_VERSION:
        raise FormalValidationError("wrong stable statement version")
    if statement["scoreEncoding"] != SCORE_ENCODING:
        raise FormalValidationError("wrong scoreEncoding")
    for name in ("messageKeyHash", "modelCommitment", "benchmarkRoot", "evaluatorVersion", "policyID"):
        bytes32(statement[name], name)
    if not 0 <= statement["threshold"] <= 1_000_000:
        raise FormalValidationError("threshold out of range")
    return domain_commitment("ANCHOR/M1/STATEMENT/v1", canonical_bytes(statement, STATEMENT_FIELDS))


def digest_u64_limbs(value: str) -> tuple[int, int, int, int]:
    raw = bytes32(value, "digest")
    return tuple(int.from_bytes(raw[index:index + 8], "big") for index in range(0, 32, 8))  # type: ignore[return-value]


def manifest_hash(value: Mapping[str, Any], fields: Sequence[str]) -> str:
    return "0x" + hashlib.sha256(canonical_bytes(value, fields)).hexdigest()


def evaluator_version(manifest: Mapping[str, Any]) -> str:
    return domain_commitment("ANCHOR/M1/EVALUATOR/v1", canonical_bytes(manifest, tuple(manifest.keys())))


def policy_id(manifest: Mapping[str, Any]) -> str:
    return domain_commitment("ANCHOR/M1/POLICY/v1", canonical_bytes(manifest, tuple(manifest.keys())))


_NEXT_SCHEMA_MIGRATIONS = {
    "AdmissionStatement/next": "AdmissionStatement/2026.08-v1",
    "MembershipSnapshot/next": "MembershipSnapshot/2026.08-v1",
    "TaskRelease/next": "TaskRelease/2026.08-v1",
    "StructuredAgentOutput/next": "StructuredAgentOutput/2026.08-v1",
    "AuthenticatedOutput/next": "AuthenticatedOutput/2026.08-v1",
    "AcceptanceReceipt/next": "AcceptanceReceipt/2026.08-v1",
    "EvidenceObject/next": "EvidenceObject/2026.08-v1",
    "RoundRecord/next": "RoundRecord/2026.08-v1",
}


def migrate_next_to_stable(value: Mapping[str, Any]) -> dict[str, Any]:
    """Explicit development migration; formal decoders never call this implicitly."""
    if value.get("protocolVersion") != "next":
        raise FormalValidationError("explicit migration accepts only protocolVersion=next; legacy v1/v2 need named adapters")
    schema = value.get("schemaVersion")
    if schema not in _NEXT_SCHEMA_MIGRATIONS:
        raise FormalValidationError(f"unsupported next schema: {schema}")
    migrated = dict(value)
    migrated["schemaVersion"] = _NEXT_SCHEMA_MIGRATIONS[str(schema)]
    migrated["protocolVersion"] = PROTOCOL_VERSION
    if migrated.get("encodingVersion") == "anchor-canonical-json-next": migrated["encodingVersion"] = ENCODING_VERSION
    if migrated.get("suiteID") == "ECDSA-secp256k1-SHA256-lowS": migrated["suiteID"] = SUITE_ID
    if migrated.get("outputSchemaVersion") == "StructuredAgentOutput/next": migrated["outputSchemaVersion"] = "StructuredAgentOutput/2026.08-v1"
    if migrated.get("evidenceEncodingVersion") == "EvidenceObject/next": migrated["evidenceEncodingVersion"] = EVIDENCE_ENCODING_VERSION
    if migrated.get("scoreEncoding") == "unsigned-millionths-floor-v1": migrated["scoreEncoding"] = SCORE_ENCODING
    return migrated


__all__ = [name for name in globals() if name.isupper()] + [
    "FormalValidationError", "benchmark_root", "canonical_bytes",
    "compute_score_micro", "digest_u64_limbs", "domain_commitment",
    "evaluator_version", "manifest_hash", "model_commitment", "policy_id",
    "migrate_next_to_stable", "statement_digest", "strict_json_loads", "validate_benchmark_manifest",
    "validate_model_snapshot", "verify_model_opening",
]
