"""Witness and public-signal mapping for frozen ANCHOR M1 2026.08-v1.

This module implements the restricted capability-attestation relation used by
ANCHOR V10.  The circuit does not prove arbitrary LLM inference.  It proves
that a private, fixed-width benchmark result vector:

1. matches the governance-approved benchmark commitment;
2. yields the committed prediction artifact;
3. deterministically derives TP/FP/FN and the fixed-point micro-F1 score; and
4. satisfies the policy threshold.

The public Groth16 interface remains 33 field elements.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping, Sequence

from bmacp.formal import (
    SCORE_ENCODING,
    bytes32,
    compute_score_micro,
    digest_u64_limbs,
)


MAX_BENCHMARK_RECORDS = 256
BENCHMARK_ROOT_DOMAIN = b"M1BRv001"
PREDICTION_COMMITMENT_DOMAIN = b"M1PRv001"
SCORE_COMMITMENT_DOMAIN = b"M1SCv001"
EVALUATION_TRANSCRIPT_DOMAIN = b"M1TRv001"


STATEMENT_SCHEMA_VERSION = "AdmissionStatement/2026.08-v1"
PROTOCOL_VERSION = "anchor-protocol-2026.08-v1"
STATEMENT_DOMAIN = b"ANCHOR/M1/STATEMENT/v1"


def _safe_text(value: str, *, field: str) -> str:
    text = str(value)
    if not text or len(text.encode("utf-8")) > 192:
        raise ValueError(f"{field} is empty or too long")
    allowed = set("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-./:_")
    if any(character not in allowed for character in text):
        raise ValueError(f"{field} contains non-canonical characters")
    return text


def _hex32(value: Any, *, field: str) -> str:
    raw = bytes32(str(value), field)
    return "0x" + raw.hex()


def canonical_statement_bytes(statement: Mapping[str, Any]) -> bytes:
    if statement.get("schemaVersion") != STATEMENT_SCHEMA_VERSION:
        raise ValueError("wrong statement schemaVersion")
    if statement.get("protocolVersion") != PROTOCOL_VERSION:
        raise ValueError("wrong protocolVersion")
    if statement.get("scoreEncoding") != SCORE_ENCODING:
        raise ValueError("wrong scoreEncoding")
    chain_id = int(statement["chainID"])
    threshold = int(statement["threshold"])
    epoch = int(statement["admissionEpoch"])
    if not 0 <= chain_id < (1 << 32):
        raise ValueError("chainID must fit uint32")
    if not 0 <= threshold <= 1_000_000:
        raise ValueError("threshold outside frozen range")
    if not 0 <= epoch < (1 << 64):
        raise ValueError("admissionEpoch must fit uint64")
    protocol_domain = _safe_text(statement["protocolDomain"], field="protocolDomain")
    did = _safe_text(statement["DID"], field="DID")
    canonical = (
        '{"schemaVersion":"AdmissionStatement/2026.08-v1",'
        '"protocolVersion":"anchor-protocol-2026.08-v1",'
        f'"protocolDomain":"{protocol_domain}",'
        f'"chainID":{chain_id},'
        f'"DID":"{did}",'
        f'"messageKeyHash":"{_hex32(statement["messageKeyHash"], field="messageKeyHash")}",'
        f'"modelCommitment":"{_hex32(statement["modelCommitment"], field="modelCommitment")}",'
        f'"benchmarkRoot":"{_hex32(statement["benchmarkRoot"], field="benchmarkRoot")}",'
        f'"evaluatorVersion":"{_hex32(statement["evaluatorVersion"], field="evaluatorVersion")}",'
        f'"threshold":{threshold},'
        f'"policyID":"{_hex32(statement["policyID"], field="policyID")}",'
        f'"admissionEpoch":{epoch},'
        '"scoreEncoding":"anchor-f1-micro-v1"}'
    )
    return canonical.encode("utf-8")


def statement_digest_2026_08_v1(statement: Mapping[str, Any]) -> str:
    preimage = STATEMENT_DOMAIN + b"\x00" + canonical_statement_bytes(statement)
    return "0x" + hashlib.sha256(preimage).hexdigest()

PUBLIC_GROUPS = (
    "statementDigest",
    "modelCommitment",
    "benchmarkRoot",
    "evaluatorVersion",
    "policyID",
    "scoreEncodingHash",
    "scoreCommitment",
    "evaluationTranscriptDigest",
)
PUBLIC_SIGNAL_ORDER = tuple(
    f"{group}_{index}" for group in PUBLIC_GROUPS for index in range(4)
) + ("threshold",)


def _bits(data: bytes) -> list[int]:
    return [(value >> shift) & 1 for value in data for shift in range(7, -1, -1)]


def _u32_bits(value: int) -> list[int]:
    if not 0 <= value < (1 << 32):
        raise ValueError("uint32 required")
    return _bits(value.to_bytes(4, "big"))


def _pack_bits(bits: Sequence[int], *, field: str) -> bytes:
    values = [int(bit) for bit in bits]
    if len(values) % 8:
        raise ValueError(f"{field} bit length must be byte aligned")
    if any(bit not in (0, 1) for bit in values):
        raise ValueError(f"{field} must contain only 0/1 values")
    output = bytearray()
    for offset in range(0, len(values), 8):
        value = 0
        for bit in values[offset : offset + 8]:
            value = (value << 1) | bit
        output.append(value)
    return bytes(output)


def _normalize_vector(values: Sequence[int | bool], *, field: str) -> list[int]:
    result = [int(value) for value in values]
    if len(result) > MAX_BENCHMARK_RECORDS:
        raise ValueError(
            f"{field} has {len(result)} entries; circuit maximum is "
            f"{MAX_BENCHMARK_RECORDS}"
        )
    if any(value not in (0, 1) for value in result):
        raise ValueError(f"{field} must contain only 0/1 values")
    return result + [0] * (MAX_BENCHMARK_RECORDS - len(result))


def score_encoding_hash() -> str:
    return "0x" + hashlib.sha256(SCORE_ENCODING.encode("utf-8")).hexdigest()


def benchmark_root(
    *,
    benchmark_manifest_digest: str,
    active_record_bits: Sequence[int | bool],
    ground_truth_bits: Sequence[int | bool],
) -> str:
    active = _normalize_vector(active_record_bits, field="active_record_bits")
    ground = _normalize_vector(ground_truth_bits, field="ground_truth_bits")
    if any(label and not active[index] for index, label in enumerate(ground)):
        raise ValueError("ground_truth_bits must be zero for inactive slots")
    record_count = sum(active)
    if record_count == 0:
        raise ValueError("benchmark must contain at least one active record")
    preimage = (
        BENCHMARK_ROOT_DOMAIN
        + bytes32(benchmark_manifest_digest, "benchmarkManifestDigest")
        + record_count.to_bytes(4, "big")
        + _pack_bits(active, field="active_record_bits")
        + _pack_bits(ground, field="ground_truth_bits")
    )
    return "0x" + hashlib.sha256(preimage).hexdigest()


def prediction_artifact_hash(
    *,
    benchmark_root_hex: str,
    active_record_bits: Sequence[int | bool],
    prediction_bits: Sequence[int | bool],
) -> str:
    active = _normalize_vector(active_record_bits, field="active_record_bits")
    predictions = _normalize_vector(prediction_bits, field="prediction_bits")
    if any(label and not active[index] for index, label in enumerate(predictions)):
        raise ValueError("prediction_bits must be zero for inactive slots")
    preimage = (
        PREDICTION_COMMITMENT_DOMAIN
        + bytes32(benchmark_root_hex, "benchmarkRoot")
        + _pack_bits(active, field="active_record_bits")
        + _pack_bits(predictions, field="prediction_bits")
    )
    return "0x" + hashlib.sha256(preimage).hexdigest()


def score_commitment(score_micro: int, blinding: bytes) -> str:
    if len(blinding) != 16:
        raise ValueError("score blinding must be exactly 16 bytes")
    if not 0 <= score_micro <= 1_000_000:
        raise ValueError("scoreMicro outside frozen range")
    preimage = SCORE_COMMITMENT_DOMAIN + score_micro.to_bytes(4, "big") + blinding
    return "0x" + hashlib.sha256(preimage).hexdigest()


def derive_confusion_counts(
    *,
    active_record_bits: Sequence[int | bool],
    ground_truth_bits: Sequence[int | bool],
    prediction_bits: Sequence[int | bool],
) -> tuple[int, int, int]:
    active = _normalize_vector(active_record_bits, field="active_record_bits")
    ground = _normalize_vector(ground_truth_bits, field="ground_truth_bits")
    predictions = _normalize_vector(prediction_bits, field="prediction_bits")
    tp = fp = fn = 0
    for index in range(MAX_BENCHMARK_RECORDS):
        if not active[index]:
            if ground[index] or predictions[index]:
                raise ValueError("inactive slots must have zero labels")
            continue
        truth = ground[index]
        predicted = predictions[index]
        tp += truth * predicted
        fp += (1 - truth) * predicted
        fn += truth * (1 - predicted)
    return tp, fp, fn


def evaluation_transcript_digest(
    *,
    statement_digest_hex: str,
    model_commitment: str,
    benchmark_root_hex: str,
    evaluator_version: str,
    policy_id: str,
    prediction_artifact_hash_hex: str,
    tp: int,
    fp: int,
    fn: int,
    score_micro: int,
) -> str:
    fields = (
        statement_digest_hex,
        model_commitment,
        benchmark_root_hex,
        evaluator_version,
        policy_id,
        score_encoding_hash(),
        prediction_artifact_hash_hex,
    )
    preimage = EVALUATION_TRANSCRIPT_DOMAIN
    preimage += b"".join(bytes32(value, "transcript bytes32") for value in fields)
    preimage += b"".join(
        int(value).to_bytes(4, "big") for value in (tp, fp, fn, score_micro)
    )
    return "0x" + hashlib.sha256(preimage).hexdigest()


def build_witness(
    statement: Mapping[str, Any],
    *,
    benchmark_manifest_digest: str,
    active_record_bits: Sequence[int | bool],
    ground_truth_bits: Sequence[int | bool],
    prediction_bits: Sequence[int | bool],
    blinding: bytes,
) -> dict[str, Any]:
    """Build the exact witness consumed by capability.circom.

    TP/FP/FN are intentionally not accepted as inputs.  They are derived from
    the aligned private vectors exactly as the circuit derives them.
    """

    active = _normalize_vector(active_record_bits, field="active_record_bits")
    ground = _normalize_vector(ground_truth_bits, field="ground_truth_bits")
    predictions = _normalize_vector(prediction_bits, field="prediction_bits")

    computed_benchmark_root = benchmark_root(
        benchmark_manifest_digest=benchmark_manifest_digest,
        active_record_bits=active,
        ground_truth_bits=ground,
    )
    declared_benchmark_root = str(statement["benchmarkRoot"]).lower()
    if computed_benchmark_root.lower() != declared_benchmark_root:
        raise ValueError(
            "statement benchmarkRoot does not match the committed benchmark vector"
        )

    prediction_hash = prediction_artifact_hash(
        benchmark_root_hex=computed_benchmark_root,
        active_record_bits=active,
        prediction_bits=predictions,
    )
    tp, fp, fn = derive_confusion_counts(
        active_record_bits=active,
        ground_truth_bits=ground,
        prediction_bits=predictions,
    )
    score = compute_score_micro(tp, fp, fn)
    threshold = int(statement["threshold"])
    if not 0 <= threshold <= 1_000_000:
        raise ValueError("threshold outside frozen range")
    if score < threshold:
        raise ValueError("scoreMicro is below threshold")

    digest = statement_digest_2026_08_v1(statement)
    commitment = score_commitment(score, blinding)
    transcript = evaluation_transcript_digest(
        statement_digest_hex=digest,
        model_commitment=statement["modelCommitment"],
        benchmark_root_hex=computed_benchmark_root,
        evaluator_version=statement["evaluatorVersion"],
        policy_id=statement["policyID"],
        prediction_artifact_hash_hex=prediction_hash,
        tp=tp,
        fp=fp,
        fn=fn,
        score_micro=score,
    )

    digests = {
        "statementDigest": digest,
        "modelCommitment": statement["modelCommitment"],
        "benchmarkRoot": computed_benchmark_root,
        "evaluatorVersion": statement["evaluatorVersion"],
        "policyID": statement["policyID"],
        "scoreEncodingHash": score_encoding_hash(),
        "scoreCommitment": commitment,
        "evaluationTranscriptDigest": transcript,
    }
    witness: dict[str, Any] = {
        "threshold": threshold,
        "score_micro": score,
        "benchmark_manifest_digest_bits": _bits(
            bytes32(benchmark_manifest_digest, "benchmarkManifestDigest")
        ),
        "active_record_bits": active,
        "ground_truth_bits": ground,
        "prediction_bits": predictions,
        "score_blinding_bits": _bits(blinding),
    }
    for group, value in digests.items():
        witness[f"{group}_bits"] = _bits(bytes32(value, group))
        for index, limb in enumerate(digest_u64_limbs(value)):
            witness[f"{group}_{index}"] = limb

    witness["publicSignals"] = [str(witness[name]) for name in PUBLIC_SIGNAL_ORDER]
    witness["statementDigestHex"] = digest
    witness["benchmarkManifestDigestHex"] = benchmark_manifest_digest
    witness["benchmarkRootHex"] = computed_benchmark_root
    witness["predictionArtifactHashHex"] = prediction_hash
    witness["scoreCommitmentHex"] = commitment
    witness["evaluationTranscriptDigestHex"] = transcript
    witness["recordCount"] = sum(active)
    witness["tp"] = tp
    witness["fp"] = fp
    witness["fn"] = fn
    witness["scoreMicro"] = score
    return witness


CIRCUIT_INPUT_ARRAY_LENGTHS = {
    **{group: 4 for group in PUBLIC_GROUPS},
    **{f"{group}_bits": 256 for group in PUBLIC_GROUPS},
    "benchmark_manifest_digest_bits": 256,
    "active_record_bits": MAX_BENCHMARK_RECORDS,
    "ground_truth_bits": MAX_BENCHMARK_RECORDS,
    "prediction_bits": MAX_BENCHMARK_RECORDS,
    "score_blinding_bits": 128,
}
CIRCUIT_INPUT_SCALARS = ("threshold", "score_micro")
CIRCUIT_INPUT_KEYS = tuple(CIRCUIT_INPUT_ARRAY_LENGTHS) + CIRCUIT_INPUT_SCALARS


def circuit_input_from_witness(witness: Mapping[str, Any]) -> dict[str, Any]:
    """Return only the exact JSON object accepted by the compiled Circom WASM.

    The historical witness object also contains flattened public-signal names and
    audit metadata.  Those fields are intentionally excluded here because
    circom_runtime treats unknown top-level keys as input signals and fails.
    """

    circuit_input: dict[str, Any] = {}
    for group in PUBLIC_GROUPS:
        # Circom field inputs that exceed JavaScript's exact-integer range must
        # be serialized as canonical decimal strings.  JSON numeric literals
        # above 2^53-1 are rounded by Node.js before circom_runtime sees them,
        # which breaks the BindDigest(bits, publicLimb) constraints.
        circuit_input[group] = [
            str(int(witness[f"{group}_{index}"])) for index in range(4)
        ]
        circuit_input[f"{group}_bits"] = [
            int(value) for value in witness[f"{group}_bits"]
        ]

    circuit_input["threshold"] = int(witness["threshold"])
    circuit_input["benchmark_manifest_digest_bits"] = [
        int(value) for value in witness["benchmark_manifest_digest_bits"]
    ]
    circuit_input["active_record_bits"] = [
        int(value) for value in witness["active_record_bits"]
    ]
    circuit_input["ground_truth_bits"] = [
        int(value) for value in witness["ground_truth_bits"]
    ]
    circuit_input["prediction_bits"] = [
        int(value) for value in witness["prediction_bits"]
    ]
    circuit_input["score_blinding_bits"] = [
        int(value) for value in witness["score_blinding_bits"]
    ]
    circuit_input["score_micro"] = int(witness["score_micro"])

    validate_circuit_input(circuit_input)
    return circuit_input


def public_signals_from_circuit_input(
    circuit_input: Mapping[str, Any],
) -> list[str]:
    validate_circuit_input(circuit_input)
    values: list[str] = []
    for group in PUBLIC_GROUPS:
        values.extend(str(int(value)) for value in circuit_input[group])
    values.append(str(int(circuit_input["threshold"])))
    if len(values) != 33:
        raise ValueError(f"expected 33 public signals, got {len(values)}")
    return values


def validate_circuit_input(circuit_input: Mapping[str, Any]) -> None:
    """Validate shape, JS-safe serialization, and all digest bit/limb bindings."""

    actual = set(circuit_input)
    expected = set(CIRCUIT_INPUT_KEYS)
    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    if missing or unexpected:
        raise ValueError(
            "circuit input key mismatch: "
            f"missing={missing}, unexpected={unexpected}"
        )

    for group in PUBLIC_GROUPS:
        limbs = circuit_input[group]
        if not isinstance(limbs, list) or len(limbs) != 4:
            raise ValueError(f"{group} must be an array of length 4")

        normalized_limbs: list[int] = []
        for index, item in enumerate(limbs):
            # Decimal strings are mandatory even when a particular limb happens
            # to be <= 2^53-1; a uniform rule prevents accidental regressions.
            if not isinstance(item, str):
                raise ValueError(
                    f"{group}[{index}] must be a decimal string, "
                    f"got {type(item).__name__}"
                )
            if not item or not item.isdecimal():
                raise ValueError(
                    f"{group}[{index}] must be a canonical unsigned decimal string"
                )
            if len(item) > 1 and item.startswith("0"):
                raise ValueError(
                    f"{group}[{index}] must not contain leading zeros"
                )
            value = int(item)
            if not 0 <= value < (1 << 64):
                raise ValueError(f"{group}[{index}] is outside uint64")
            normalized_limbs.append(value)

        bits_name = f"{group}_bits"
        bits = circuit_input[bits_name]
        if not isinstance(bits, list) or len(bits) != 256:
            raise ValueError(f"{bits_name} must be an array of length 256")
        bit_values = [int(value) for value in bits]
        if any(value not in (0, 1) for value in bit_values):
            raise ValueError(f"{bits_name} must contain only 0/1")

        # DigestLimbs in the frozen circuit consumes each 64-bit MSB-first
        # segment and reverses it into Bits2Num's little-endian input.  The
        # resulting limb is therefore the big-endian integer of that segment.
        derived_limbs: list[int] = []
        for limb_index in range(4):
            value = 0
            for bit in bit_values[limb_index * 64 : (limb_index + 1) * 64]:
                value = (value << 1) | bit
            derived_limbs.append(value)

        if derived_limbs != normalized_limbs:
            raise ValueError(
                f"{group} bit/limb mismatch: "
                f"derived={derived_limbs}, supplied={normalized_limbs}"
            )

    for name, length in CIRCUIT_INPUT_ARRAY_LENGTHS.items():
        values = circuit_input[name]
        if not isinstance(values, list) or len(values) != length:
            raise ValueError(
                f"{name} must be an array of length {length}"
            )
        if name not in PUBLIC_GROUPS:
            for item in values:
                int(item)

    for name in CIRCUIT_INPUT_SCALARS:
        if isinstance(circuit_input[name], (list, dict)):
            raise ValueError(f"{name} must be scalar")
        int(circuit_input[name])
