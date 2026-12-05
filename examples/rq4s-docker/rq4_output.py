"""Pure output helpers copied verbatim from the frozen RQ4-S v2 runner.

The fixed local Agent output enters the same schema validation and structured
projection as the original runner. No runner, provider, or chain code is loaded.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping


MAX_FINDINGS = 8


VULN_CLASSES = {
    "REENTRANCY",
    "ACCESS_CONTROL",
    "ARITHMETIC",
    "STATE_LOGIC",
    "DELEGATECALL",
    "STORAGE",
    "SIGNATURE_REPLAY",
    "DOS_AVAILABILITY",
    "LOW_LEVEL_CALL",
    "ORACLE_ECONOMIC",
    "OTHER",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_validate_raw(value: Any, *, alias: str, line_count: int) -> tuple[bool, str]:
    if not isinstance(value, dict):
        return False, "root_not_object"
    if set(value) != {"overall_verdict", "confidence_bp", "findings"}:
        return False, "top_level_keys_mismatch"
    verdict = value.get("overall_verdict")
    if verdict not in {"SAFE", "VULNERABLE"}:
        return False, "invalid_overall_verdict"
    confidence = value.get("confidence_bp")
    if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 10000:
        return False, "invalid_confidence_bp"
    findings = value.get("findings")
    if not isinstance(findings, list):
        return False, "findings_not_list"
    if len(findings) > MAX_FINDINGS:
        return False, "too_many_findings"
    if verdict == "SAFE" and findings:
        return False, "safe_must_have_empty_findings"
    if verdict == "VULNERABLE" and not findings:
        return False, "vulnerable_requires_finding"
    required = {
        "vulnerability_class", "contract_identifier", "function_signature",
        "start_line", "end_line", "evidence_summary", "confidence_bp",
    }
    for idx, finding in enumerate(findings):
        if not isinstance(finding, dict) or set(finding) != required:
            return False, f"finding_{idx}_keys_mismatch"
        if finding["vulnerability_class"] not in VULN_CLASSES:
            return False, f"finding_{idx}_invalid_class"
        if finding["contract_identifier"] != alias:
            return False, f"finding_{idx}_wrong_contract_identifier"
        if not isinstance(finding["function_signature"], str) or not finding["function_signature"].strip():
            return False, f"finding_{idx}_empty_function_signature"
        for key in ("start_line", "end_line"):
            v = finding[key]
            if isinstance(v, bool) or not isinstance(v, int):
                return False, f"finding_{idx}_{key}_not_int"
        if not (1 <= finding["start_line"] <= finding["end_line"] <= line_count):
            return False, f"finding_{idx}_line_range_invalid"
        if not isinstance(finding["evidence_summary"], str) or not finding["evidence_summary"].strip():
            return False, f"finding_{idx}_empty_evidence"
        c = finding["confidence_bp"]
        if isinstance(c, bool) or not isinstance(c, int) or not 0 <= c <= 10000:
            return False, f"finding_{idx}_invalid_confidence"
    return True, "ok"


def canonical_function_identifier(source: str, model_signature: str) -> str:
    sig = re.sub(r"\s+", " ", str(model_signature).strip())
    low = sig.lower()
    if "fallback" in low or re.fullmatch(r"function\s*\(.*", low):
        if re.search(r"\bfunction\s*\(\s*\)", source) or re.search(r"\bfallback\s*\(", source):
            return "fallback"
    if "receive" in low and re.search(r"\breceive\s*\(", source):
        return "receive"
    if "constructor" in low and re.search(r"\bconstructor\s*\(", source):
        return "constructor"
    cleaned = re.sub(r"^function\s+", "", sig, flags=re.IGNORECASE)
    match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", cleaned)
    if not match:
        match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\b", cleaned)
    if match:
        name = match.group(1)
        if re.search(rf"\bfunction\s+{re.escape(name)}\s*\(", source):
            return name
    return "GLOBAL"


def project_raw_to_m2_payload(
    raw: Mapping[str, Any], *, raw_text: str, alias: str, source: str,
    task: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_hash = "0x" + sha256_bytes(raw_text.encode("utf-8"))
    confidence_bp = int(raw["confidence_bp"])
    claims: list[dict[str, Any]] = []
    refs: list[str] = []
    for finding in raw.get("findings", []):
        cls = str(finding["vulnerability_class"])
        function_id = canonical_function_identifier(source, str(finding["function_signature"]))
        start = int(finding["start_line"])
        end = int(finding["end_line"])
        summary = str(finding["evidence_summary"])
        evidence_hash = "0x" + sha256_bytes(summary.encode("utf-8"))
        claim_key = f"{cls}|{alias}|{function_id}"
        claims.append({
            "claimKey": claim_key,
            "vulnerabilityClass": cls,
            "contractIdentifier": alias,
            "functionIdentifier": function_id,
            "startLine": start,
            "endLine": end,
            "evidenceHash": evidence_hash,
        })
        refs.append(f"{alias}.sol:L{start}-L{end}:{function_id}:{cls}")
    payload = {
        "schemaVersion": "StructuredAgentOutput/2026.08-v1",
        "protocolVersion": "anchor-protocol-2026.08-v1",
        "verdict": str(raw["overall_verdict"]),
        "confidence": confidence_bp * 100,
        "evidenceReferences": refs,
        "rationale": f"rawProviderOutputSha256={raw_hash}",
        "taskArtifactHash": task["taskArtifactHash"],
        "artifactManifestRoot": task["artifactManifestRoot"],
        "analysisStatus": "COMPLETE",
        "blockingEvidence": claims,
        "safeSupport": (
            {"schemaVersion": "SafeSupport/RQ4-CEA-v2", "rawProviderOutputSha256": raw_hash}
            if str(raw["overall_verdict"]) == "SAFE" else None
        ),
        "outputSchemaVersion": "StructuredAgentOutput/2026.08-v1",
    }
    return payload, {"rawProviderOutputSha256": raw_hash, "claims": claims}
