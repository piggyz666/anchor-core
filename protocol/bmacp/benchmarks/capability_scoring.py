import hashlib
import json
import secrets
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from bmacp.session import canonical_json, sha256_hex


DEFAULT_AGENT_ID = "anchor_bmacp_agent"
METRIC_VERSION = "bmacp_capability_f1_integer_floor"
TRANSCRIPT_BIT_LENGTH = 1152
AGENT_BINDING_BIT_LENGTH = 776


def _strip_0x(value: str) -> str:
    return value[2:] if value.startswith("0x") else value


def _sha256_bytes(data: bytes) -> str:
    return "0x" + hashlib.sha256(data).hexdigest()


def _require_hex_bytes(value: str, byte_len: int, field_name: str) -> bytes:
    raw = _strip_0x(str(value))
    if len(raw) != byte_len * 2:
        raise ValueError(
            f"{field_name} must be {byte_len} bytes hex, got {len(raw) // 2}."
        )
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not valid hex.") from exc


def bytes_to_bits_be(data: bytes) -> list[int]:
    bits: list[int] = []
    for value in data:
        bits.extend((value >> shift) & 1 for shift in range(7, -1, -1))
    return bits


def int_to_bits_be(value: int, width: int) -> list[int]:
    if value < 0 or value >= (1 << width):
        raise ValueError(f"value {value} does not fit in {width} bits.")
    return [(value >> shift) & 1 for shift in range(width - 1, -1, -1)]


def bits_to_bytes_be(bits: Iterable[int]) -> bytes:
    values = list(bits)
    if len(values) % 8 != 0:
        raise ValueError("Bit length must be byte aligned.")
    output = bytearray()
    for offset in range(0, len(values), 8):
        byte = 0
        for bit in values[offset : offset + 8]:
            if bit not in (0, 1):
                raise ValueError("Bits must be 0 or 1.")
            byte = (byte << 1) | bit
        output.append(byte)
    return bytes(output)


def digest_to_u64_limbs(digest_hex: str) -> list[int]:
    digest = _require_hex_bytes(digest_hex, 32, "digest")
    return [
        int.from_bytes(digest[offset : offset + 8], byteorder="big")
        for offset in range(0, 32, 8)
    ]


def read_jsonl(path: str | Path) -> list[dict]:
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"Benchmark file not found: {source}")
    records: list[dict] = []
    for line_number, line in enumerate(
        source.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        text = line.strip()
        if not text:
            continue
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid JSONL record at {source}:{line_number}"
            ) from exc
        if not isinstance(value, dict):
            raise ValueError(
                f"JSONL record at {source}:{line_number} must be an object."
            )
        records.append(value)
    return records


def file_sha256(path: str | Path) -> str:
    source = Path(path)
    digest = hashlib.sha256()
    with source.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "0x" + digest.hexdigest()


def metric_script_hash() -> str:
    return file_sha256(Path(__file__))


def vulnerability_pairs(records: Iterable[dict]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for item in records:
        contract_id = item.get("contract_id")
        vulnerability_type = item.get("vulnerability_type")
        if contract_id is None or vulnerability_type is None:
            raise ValueError(
                "Benchmark records require contract_id and vulnerability_type."
            )
        pairs.add((str(contract_id), str(vulnerability_type)))
    return pairs


def _round_metric(value: float) -> float:
    return round(float(value), 10)


def compute_score_scaled(tp: int, fp: int, fn: int) -> int:
    tp = int(tp)
    fp = int(fp)
    fn = int(fn)
    if min(tp, fp, fn) < 0:
        raise ValueError("tp, fp, and fn must be non-negative integers.")
    denominator = 2 * tp + fp + fn
    return (20000 * tp) // denominator if denominator > 0 else 0


def capability_threshold_accepts(score_scaled: int, tau_gate: int) -> bool:
    return int(score_scaled) >= int(tau_gate)


def compute_confusion_metrics(
    ground_truth_pairs: set[tuple[str, str]],
    prediction_pairs: set[tuple[str, str]],
) -> dict:
    true_positive = len(prediction_pairs & ground_truth_pairs)
    false_positive = len(prediction_pairs - ground_truth_pairs)
    false_negative = len(ground_truth_pairs - prediction_pairs)

    precision_denominator = true_positive + false_positive
    recall_denominator = true_positive + false_negative
    precision = (
        true_positive / precision_denominator
        if precision_denominator > 0
        else 0.0
    )
    recall = true_positive / recall_denominator if recall_denominator > 0 else 0.0
    score_denominator = 2 * true_positive + false_positive + false_negative
    f1 = (
        (2 * true_positive) / score_denominator
        if score_denominator > 0
        else 0.0
    )
    scaled_score = compute_score_scaled(
        true_positive,
        false_positive,
        false_negative,
    )

    return {
        "tp": true_positive,
        "fp": false_positive,
        "fn": false_negative,
        "precision": _round_metric(precision),
        "recall": _round_metric(recall),
        "f1": _round_metric(f1),
        "scaled_score": scaled_score,
        "score_denominator": score_denominator,
        "score_remainder": (
            20000 * true_positive - scaled_score * score_denominator
            if score_denominator > 0
            else 0
        ),
    }


def score_benchmark(
    benchmark_id: str,
    ground_truth_path: str | Path,
    predictions_path: str | Path,
    agent_id: str = DEFAULT_AGENT_ID,
) -> dict:
    ground_truth_file = Path(ground_truth_path)
    predictions_file = Path(predictions_path)
    ground_truth_records = read_jsonl(ground_truth_file)
    prediction_records = read_jsonl(predictions_file)

    ground_truth_pairs = vulnerability_pairs(ground_truth_records)
    prediction_pairs = vulnerability_pairs(prediction_records)
    metrics = compute_confusion_metrics(ground_truth_pairs, prediction_pairs)

    result = {
        "benchmark_id": benchmark_id,
        "agent_id": agent_id,
        "num_contracts": len({
            str(item.get("contract_id"))
            for item in ground_truth_records + prediction_records
            if item.get("contract_id") is not None
        }),
        "num_ground_truth_pairs": len(ground_truth_pairs),
        "num_prediction_pairs": len(prediction_pairs),
        "tp": metrics["tp"],
        "fp": metrics["fp"],
        "fn": metrics["fn"],
        "precision": metrics["precision"],
        "recall": metrics["recall"],
        "f1": metrics["f1"],
        "scaled_score": metrics["scaled_score"],
        "score_denominator": metrics["score_denominator"],
        "score_remainder": metrics["score_remainder"],
        "ground_truth_hash": file_sha256(ground_truth_file),
        "prediction_hash": file_sha256(predictions_file),
        "metric_script_hash": metric_script_hash(),
        "metric_version": METRIC_VERSION,
        "ground_truth_count": len(ground_truth_pairs),
        "prediction_count": len(prediction_pairs),
    }
    result["benchmark_id_hash"] = _sha256_bytes(benchmark_id.encode("utf-8"))
    legacy_digest_payload = {
        "benchmark_id": result["benchmark_id"],
        "agent_id": result["agent_id"],
        "tp": result["tp"],
        "fp": result["fp"],
        "fn": result["fn"],
        "precision": result["precision"],
        "recall": result["recall"],
        "f1": result["f1"],
        "scaled_score": result["scaled_score"],
        "ground_truth_hash": result["ground_truth_hash"],
        "prediction_hash": result["prediction_hash"],
        "metric_script_hash": result["metric_script_hash"],
        "metric_version": result["metric_version"],
    }
    result["legacy_evaluation_digest"] = sha256_hex(
        canonical_json(legacy_digest_payload)
    )
    transcript = build_canonical_evaluation_transcript(result)
    result["evaluation_transcript"] = transcript
    result["evaluation_digest"] = compute_evaluation_digest(transcript)
    result["evaluation_digest_limbs"] = digest_to_u64_limbs(
        result["evaluation_digest"]
    )
    return result


def build_canonical_evaluation_transcript(score: dict) -> dict:
    benchmark_id = str(score["benchmark_id"])
    benchmark_id_hash = score.get("benchmark_id_hash") or _sha256_bytes(
        benchmark_id.encode("utf-8")
    )
    transcript = {
        "benchmark_id_hash": benchmark_id_hash,
        "ground_truth_hash": score["ground_truth_hash"],
        "prediction_hash": score["prediction_hash"],
        "metric_script_hash": score["metric_script_hash"],
        "tp": int(score["tp"]),
        "fp": int(score["fp"]),
        "fn": int(score["fn"]),
        "score_scaled": int(score["scaled_score"]),
        "bit_length": TRANSCRIPT_BIT_LENGTH,
        "encoding": (
            "sha256 hashes as 256-bit big-endian bit strings; "
            "tp/fp/fn/score_scaled as 32-bit unsigned big-endian integers"
        ),
    }
    return transcript


def encode_transcript_bits(transcript: dict) -> list[int]:
    bits: list[int] = []
    for field in (
        "benchmark_id_hash",
        "ground_truth_hash",
        "prediction_hash",
        "metric_script_hash",
    ):
        bits.extend(bytes_to_bits_be(_require_hex_bytes(transcript[field], 32, field)))
    for field in ("tp", "fp", "fn", "score_scaled"):
        bits.extend(int_to_bits_be(int(transcript[field]), 32))
    if len(bits) != TRANSCRIPT_BIT_LENGTH:
        raise ValueError(
            f"Canonical evaluation transcript must be {TRANSCRIPT_BIT_LENGTH} bits."
        )
    return bits


def compute_evaluation_digest(transcript: dict) -> str:
    return _sha256_bytes(bits_to_bytes_be(encode_transcript_bits(transcript)))


def compute_did_hash(did: str) -> str:
    return _sha256_bytes(str(did).encode("utf-8"))


def public_key_to_uncompressed_bytes(public_key: dict | bytes | str) -> bytes:
    if isinstance(public_key, bytes):
        if len(public_key) != 65 or public_key[0] != 4:
            raise ValueError("Uncompressed secp256k1 public key must be 65 bytes.")
        return public_key
    if isinstance(public_key, str):
        raw = _strip_0x(public_key)
        if len(raw) == 130:
            data = bytes.fromhex(raw)
            if data[0] != 4:
                raise ValueError("Uncompressed public key hex must start with 04.")
            return data
        raise ValueError("Public key hex must encode 65 uncompressed bytes.")
    x = int(_strip_0x(str(public_key["x"])), 16)
    y = int(_strip_0x(str(public_key["y"])), 16)
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def encode_public_key_bits(public_key: dict | bytes | str) -> list[int]:
    return bytes_to_bits_be(public_key_to_uncompressed_bytes(public_key))


def compute_agent_binding(
    public_key: dict | bytes | str,
    did: str,
) -> dict[str, Any]:
    public_key_bytes = public_key_to_uncompressed_bytes(public_key)
    did_hash = compute_did_hash(did)
    did_hash_bytes = _require_hex_bytes(did_hash, 32, "did_hash")
    cm_agent = _sha256_bytes(public_key_bytes + did_hash_bytes)
    return {
        "did": did,
        "did_hash": did_hash,
        "public_key_bytes": "0x" + public_key_bytes.hex(),
        "public_key_hash": _sha256_bytes(public_key_bytes),
        "pk_i_bits": bytes_to_bits_be(public_key_bytes),
        "did_hash_bits": bytes_to_bits_be(did_hash_bytes),
        "cm_agent": cm_agent,
        "cm_agent_limbs": digest_to_u64_limbs(cm_agent),
    }


def fresh_blinding_bits(width: int = 128) -> list[int]:
    if width < 128 or width % 8:
        raise ValueError("blinding width must be a byte-aligned value of at least 128 bits")
    return bytes_to_bits_be(secrets.token_bytes(width // 8))


def build_full_witness_input(
    score: dict,
    tau_gate: int,
    did: str,
    public_key: dict | bytes | str,
    r_blind_bits: list[int] | None = None,
    cm_f1: dict[str, Any] | None = None,
) -> dict[str, Any]:
    transcript = build_canonical_evaluation_transcript(score)
    evaluation_digest = compute_evaluation_digest(transcript)
    if score.get("evaluation_digest") and score["evaluation_digest"] != evaluation_digest:
        raise ValueError("score evaluation_digest does not match canonical transcript.")

    agent_binding = compute_agent_binding(public_key, did)
    blinding_bits = r_blind_bits or fresh_blinding_bits()
    if len(blinding_bits) != 128 or any(bit not in (0, 1) for bit in blinding_bits):
        raise ValueError("r_blind_bits must contain exactly 128 bits.")

    witness: dict[str, Any] = {
        "score_scaled": str(int(score["scaled_score"])),
        "tau_gate": str(int(tau_gate)),
        "r_blind_bits": [str(int(bit)) for bit in blinding_bits],
        "benchmark_id_hash_bits": [
            str(bit)
            for bit in bytes_to_bits_be(
                _require_hex_bytes(transcript["benchmark_id_hash"], 32, "benchmark_id_hash")
            )
        ],
        "ground_truth_hash_bits": [
            str(bit)
            for bit in bytes_to_bits_be(
                _require_hex_bytes(transcript["ground_truth_hash"], 32, "ground_truth_hash")
            )
        ],
        "prediction_hash_bits": [
            str(bit)
            for bit in bytes_to_bits_be(
                _require_hex_bytes(transcript["prediction_hash"], 32, "prediction_hash")
            )
        ],
        "metric_script_hash_bits": [
            str(bit)
            for bit in bytes_to_bits_be(
                _require_hex_bytes(transcript["metric_script_hash"], 32, "metric_script_hash")
            )
        ],
        "tp_bits": [str(bit) for bit in int_to_bits_be(int(score["tp"]), 32)],
        "fp_bits": [str(bit) for bit in int_to_bits_be(int(score["fp"]), 32)],
        "fn_bits": [str(bit) for bit in int_to_bits_be(int(score["fn"]), 32)],
        "pk_i_bits": [str(bit) for bit in agent_binding["pk_i_bits"]],
        "did_hash_bits": [str(bit) for bit in agent_binding["did_hash_bits"]],
    }
    for index, limb in enumerate(digest_to_u64_limbs(evaluation_digest)):
        witness[f"eval_digest_{index}"] = str(limb)
    for index, limb in enumerate(agent_binding["cm_agent_limbs"]):
        witness[f"cm_agent_{index}"] = str(limb)
    if cm_f1 is not None:
        witness["cm_f1_x"] = str(int(cm_f1["x"]))
        witness["cm_f1_y"] = str(int(cm_f1["y"]))

    return {
        "witness": witness,
        "transcript": transcript,
        "evaluation_digest": evaluation_digest,
        "evaluation_digest_limbs": digest_to_u64_limbs(evaluation_digest),
        "agent_binding": agent_binding,
        "r_blind_bits": blinding_bits,
        "cm_f1": cm_f1,
    }


# ---------------------------------------------------------------------------
# ANCHOR M1 2026.08-v1 formal benchmark-vector pipeline
# ---------------------------------------------------------------------------

M1_MAX_BENCHMARK_RECORDS = 256
M1_BENCHMARK_ROOT_DOMAIN = b"M1BRv001"
M1_PREDICTION_COMMITMENT_DOMAIN = b"M1PRv001"
M1_SCORE_SCALE = 1_000_000


def _canonical_record_key(record: Mapping[str, Any]) -> tuple[str, str]:
    contract_id = str(record.get("contract_id", "")).strip()
    vulnerability_type = str(record.get("vulnerability_type", "")).strip()
    if not contract_id or not vulnerability_type:
        raise ValueError(
            "formal benchmark records require contract_id and vulnerability_type"
        )
    return contract_id, vulnerability_type


def _formal_label(record: Mapping[str, Any]) -> int:
    for field in ("label", "ground_truth", "is_vulnerable"):
        if field in record:
            value = record[field]
            if isinstance(value, bool):
                return int(value)
            try:
                integer = int(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{field} must be 0/1") from exc
            if integer in (0, 1):
                return integer
            raise ValueError(f"{field} must be 0/1")
    raise ValueError(
        "formal benchmark manifest requires an explicit binary label field "
        "(label, ground_truth, or is_vulnerable)"
    )


def canonical_benchmark_manifest(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Normalize the governance-approved benchmark universe.

    The manifest, unlike the legacy positive-only ground-truth file, must list
    the complete candidate universe with an explicit 0/1 label.  This is what
    allows false positives and false negatives to be derived inside the circuit.
    """

    normalized: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for record in records:
        key = _canonical_record_key(record)
        if key in seen:
            raise ValueError(f"duplicate formal benchmark record: {key!r}")
        seen.add(key)
        normalized.append(
            {
                "contract_id": key[0],
                "vulnerability_type": key[1],
                "label": _formal_label(record),
            }
        )
    normalized.sort(key=lambda item: (item["contract_id"], item["vulnerability_type"]))
    if not normalized:
        raise ValueError("formal benchmark manifest is empty")
    if len(normalized) > M1_MAX_BENCHMARK_RECORDS:
        raise ValueError(
            f"formal benchmark contains {len(normalized)} records; circuit maximum is "
            f"{M1_MAX_BENCHMARK_RECORDS}"
        )
    return normalized


def canonical_benchmark_manifest_bytes(
    records: Sequence[Mapping[str, Any]],
) -> bytes:
    normalized = canonical_benchmark_manifest(records)
    return b"".join(
        (
            json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        for record in normalized
    )


def formal_benchmark_manifest_digest(
    records: Sequence[Mapping[str, Any]],
) -> str:
    return _sha256_bytes(canonical_benchmark_manifest_bytes(records))


def _pack_fixed_bitmap(bits: Sequence[int], *, field: str) -> bytes:
    values = [int(value) for value in bits]
    if len(values) != M1_MAX_BENCHMARK_RECORDS:
        raise ValueError(
            f"{field} must contain exactly {M1_MAX_BENCHMARK_RECORDS} bits"
        )
    return bits_to_bytes_be(values)


def formal_benchmark_root(
    *,
    manifest_digest: str,
    active_record_bits: Sequence[int],
    ground_truth_bits: Sequence[int],
) -> str:
    active = [int(value) for value in active_record_bits]
    ground = [int(value) for value in ground_truth_bits]
    if len(active) != M1_MAX_BENCHMARK_RECORDS or len(ground) != M1_MAX_BENCHMARK_RECORDS:
        raise ValueError("formal benchmark vectors have the wrong width")
    if any(value not in (0, 1) for value in active + ground):
        raise ValueError("formal benchmark vectors must be binary")
    if any(ground[index] and not active[index] for index in range(len(active))):
        raise ValueError("inactive formal benchmark slots must have zero labels")
    record_count = sum(active)
    if record_count == 0:
        raise ValueError("formal benchmark contains no active records")
    preimage = (
        M1_BENCHMARK_ROOT_DOMAIN
        + _require_hex_bytes(manifest_digest, 32, "manifest_digest")
        + record_count.to_bytes(4, "big")
        + _pack_fixed_bitmap(active, field="active_record_bits")
        + _pack_fixed_bitmap(ground, field="ground_truth_bits")
    )
    return _sha256_bytes(preimage)


def formal_prediction_artifact_hash(
    *,
    benchmark_root: str,
    active_record_bits: Sequence[int],
    prediction_bits: Sequence[int],
) -> str:
    active = [int(value) for value in active_record_bits]
    predictions = [int(value) for value in prediction_bits]
    if len(active) != M1_MAX_BENCHMARK_RECORDS or len(predictions) != M1_MAX_BENCHMARK_RECORDS:
        raise ValueError("formal prediction vectors have the wrong width")
    if any(value not in (0, 1) for value in active + predictions):
        raise ValueError("formal prediction vectors must be binary")
    if any(predictions[index] and not active[index] for index in range(len(active))):
        raise ValueError("inactive formal benchmark slots must have zero predictions")
    preimage = (
        M1_PREDICTION_COMMITMENT_DOMAIN
        + _require_hex_bytes(benchmark_root, 32, "benchmark_root")
        + _pack_fixed_bitmap(active, field="active_record_bits")
        + _pack_fixed_bitmap(predictions, field="prediction_bits")
    )
    return _sha256_bytes(preimage)


def compute_score_micro(tp: int, fp: int, fn: int) -> int:
    tp = int(tp)
    fp = int(fp)
    fn = int(fn)
    if min(tp, fp, fn) < 0:
        raise ValueError("tp, fp, and fn must be non-negative integers")
    denominator = 2 * tp + fp + fn
    return (2 * M1_SCORE_SCALE * tp) // denominator if denominator else 0


def build_formal_m1_record_vector(
    benchmark_manifest_records: Sequence[Mapping[str, Any]],
    prediction_records: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build aligned, fixed-width private vectors for the M1 circuit.

    Prediction input may be either:
      * explicit: every row carries prediction/label/is_vulnerable = 0 or 1; or
      * sparse-positive: a listed (contract_id, vulnerability_type) means 1 and
        every omitted manifest row means 0.

    Any prediction outside the governance-approved manifest is rejected instead
    of being silently discarded.
    """

    manifest = canonical_benchmark_manifest(benchmark_manifest_records)
    key_to_index = {
        (item["contract_id"], item["vulnerability_type"]): index
        for index, item in enumerate(manifest)
    }
    explicit_mode = any(
        any(field in record for field in ("prediction", "label", "is_vulnerable"))
        for record in prediction_records
    )
    prediction_map: dict[tuple[str, str], int] = {}
    for record in prediction_records:
        key = _canonical_record_key(record)
        if key not in key_to_index:
            raise ValueError(
                "prediction references a pair outside the governance-approved "
                f"benchmark manifest: {key!r}"
            )
        if key in prediction_map:
            raise ValueError(f"duplicate prediction record: {key!r}")
        if explicit_mode:
            value = None
            for field in ("prediction", "label", "is_vulnerable"):
                if field in record:
                    value = int(record[field])
                    break
            if value not in (0, 1):
                raise ValueError("explicit prediction value must be 0/1")
            prediction_map[key] = int(value)
        else:
            prediction_map[key] = 1

    active = [0] * M1_MAX_BENCHMARK_RECORDS
    ground = [0] * M1_MAX_BENCHMARK_RECORDS
    predictions = [0] * M1_MAX_BENCHMARK_RECORDS
    for index, item in enumerate(manifest):
        key = (item["contract_id"], item["vulnerability_type"])
        active[index] = 1
        ground[index] = int(item["label"])
        predictions[index] = prediction_map.get(key, 0)

    tp = sum(g * p for g, p in zip(ground, predictions))
    fp = sum((a - g) * p for a, g, p in zip(active, ground, predictions))
    fn = sum(g * (a - p) for a, g, p in zip(active, ground, predictions))
    score_micro = compute_score_micro(tp, fp, fn)
    manifest_digest = formal_benchmark_manifest_digest(manifest)
    benchmark_root = formal_benchmark_root(
        manifest_digest=manifest_digest,
        active_record_bits=active,
        ground_truth_bits=ground,
    )
    prediction_hash = formal_prediction_artifact_hash(
        benchmark_root=benchmark_root,
        active_record_bits=active,
        prediction_bits=predictions,
    )
    return {
        "schemaVersion": "M1CapabilityRecordVector/2026.08-v1",
        "recordCount": len(manifest),
        "manifest": manifest,
        "benchmarkManifestDigest": manifest_digest,
        "benchmarkRoot": benchmark_root,
        "predictionArtifactHash": prediction_hash,
        "activeRecordBits": active,
        "groundTruthBits": ground,
        "predictionBits": predictions,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "scoreMicro": score_micro,
        "scoreEncoding": "anchor-f1-micro-v1",
    }


def load_formal_m1_record_vector(
    benchmark_manifest_path: str | Path,
    predictions_path: str | Path,
) -> dict[str, Any]:
    return build_formal_m1_record_vector(
        read_jsonl(benchmark_manifest_path),
        read_jsonl(predictions_path),
    )
