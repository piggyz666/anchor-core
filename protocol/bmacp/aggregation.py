"""Deterministic safety-conservative production aggregation."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any, Mapping, Sequence

from bmacp.formal import (
    AGGREGATION_VERSION, EVIDENCE_ENCODING_VERSION, PROTOCOL_VERSION,
    domain_commitment,
)


POLICY_FIELDS = (
    "schemaVersion", "aggregationVersion", "protocolVersion",
    "evidenceEncodingVersion", "k", "qSafe", "vulnerabilityClassAllowlist",
    "duplicatePolicy", "equivocationPolicy", "confidencePolicy",
)
CLAIM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class AggregationError(ValueError):
    pass


def aggregation_policy_id(policy: Mapping[str, Any]) -> str:
    if set(policy) != set(POLICY_FIELDS):
        raise AggregationError("aggregation policy field mismatch")
    if policy["aggregationVersion"] != AGGREGATION_VERSION or policy["protocolVersion"] != PROTOCOL_VERSION:
        raise AggregationError("aggregation/protocol version mismatch")
    if policy["evidenceEncodingVersion"] != EVIDENCE_ENCODING_VERSION:
        raise AggregationError("evidence encoding mismatch")
    if policy["qSafe"] != policy["k"] or policy["k"] < 1:
        raise AggregationError("v1 requires qSafe == k >= 1")
    raw=json.dumps({name:policy[name] for name in POLICY_FIELDS},ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
    return domain_commitment("ANCHOR/M3/AGGREGATION-POLICY/v1",raw)


def _hash_content(hex_text: Any, expected: Any) -> bool:
    try:
        if not isinstance(hex_text,str) or not isinstance(expected,str) or not expected.startswith("0x") or len(expected)!=66: return False
        return "0x"+hashlib.sha256(bytes.fromhex(hex_text.removeprefix("0x"))).hexdigest()==expected
    except ValueError: return False


def _valid_path(value: Any) -> bool:
    if not isinstance(value,str) or not value or "\\" in value or value.startswith("/") or ":" in value: return False
    return ".." not in PurePosixPath(value).parts


def _blocking_valid(e: Mapping[str,Any], *, task_hash:str, root:str, allow:set[str]) -> bool:
    required={"schemaVersion","vulnerabilityClass","sourcePath","startLine","endLine","claimID","contentHash","contentHex","taskArtifactHash","artifactManifestRoot"}
    if set(e)!=required or e.get("schemaVersion")!="BlockingVulnerabilityEvidence/2026.08-v1": return False
    if e.get("vulnerabilityClass") not in allow or not _valid_path(e.get("sourcePath")): return False
    start,end=e.get("startLine"),e.get("endLine")
    if isinstance(start,bool) or isinstance(end,bool) or not isinstance(start,int) or not isinstance(end,int) or start<1 or end<start: return False
    if not isinstance(e.get("claimID"),str) or not CLAIM_RE.fullmatch(e["claimID"]): return False
    return e.get("taskArtifactHash")==task_hash and e.get("artifactManifestRoot")==root and _hash_content(e.get("contentHex"),e.get("contentHash"))


def _safe_valid(s: Mapping[str,Any], *, task_hash:str, root:str) -> bool:
    required={"schemaVersion","taskArtifactHash","artifactManifestRoot","coverageArtifactHash","coverageArtifactHex"}
    return set(s)==required and s.get("schemaVersion")=="SafeSupport/2026.08-v1" and s.get("taskArtifactHash")==task_hash and s.get("artifactManifestRoot")==root and _hash_content(s.get("coverageArtifactHex"),s.get("coverageArtifactHash"))


def aggregate(
    evidence_set: Sequence[Mapping[str,Any]], policy: Mapping[str,Any], *,
    task_artifact_hash: str, artifact_manifest_root: str, deadline_ns: int,
) -> dict[str,Any]:
    policy_id=aggregation_policy_id(policy)
    allow=set(policy["vulnerabilityClassAllowlist"])
    # first-valid is represented by the minimum immutable receiptSequence, not delivery order.
    first:dict[str,Mapping[str,Any]]={}; duplicates=0
    for item in evidence_set:
        did=item.get("agentDID")
        if not isinstance(did,str): continue
        old=first.get(did)
        if old is None or int(item.get("receiptSequence",2**64-1))<int(old.get("receiptSequence",2**64-1)):
            if old is not None: duplicates+=1
            first[did]=item
        else: duplicates+=1
    blocking:list[str]=[]; safe:list[str]=[]; rejected:dict[str,str]={}
    for did,item in sorted(first.items()):
        eligible=item.get("eligible") is True and item.get("m2Valid") is True and isinstance(item.get("acceptedAtNs"),int) and item["acceptedAtNs"]<=deadline_ns
        context=item.get("taskArtifactHash")==task_artifact_hash and item.get("artifactManifestRoot")==artifact_manifest_root
        if not eligible or not context:
            rejected[did]="INELIGIBLE_INVALID_LATE_OR_WRONG_CONTEXT"; continue
        verdict=item.get("verdict")
        valid_blocks=[e for e in item.get("blockingEvidence",[]) if isinstance(e,Mapping) and _blocking_valid(e,task_hash=task_artifact_hash,root=artifact_manifest_root,allow=allow)]
        if verdict=="VULNERABLE" and valid_blocks:
            blocking.append(did); continue
        support=item.get("safeSupport")
        if verdict=="SAFE" and item.get("analysisStatus")=="COMPLETE" and isinstance(support,Mapping) and _safe_valid(support,task_hash=task_artifact_hash,root=artifact_manifest_root):
            safe.append(did); continue
        rejected[did]="NO_VALID_BLOCKING_OR_SAFE_SUPPORT"
    if blocking: verdict="VULNERABLE"; rule="VALID_BLOCKING_EVIDENCE"
    elif len(safe)>=int(policy["qSafe"]): verdict="SAFE"; rule="QSAFE_COMPLETE_SUPPORT"
    else: verdict="REVIEW_REQUIRED"; rule="CONSERVATIVE_FALLBACK"
    return {"schemaVersion":"AggregationDecision/2026.08-v1","aggregationVersion":AGGREGATION_VERSION,"policyID":policy_id,"verdict":verdict,"decisionTrace":{"rule":rule,"validBlockingAgentDIDs":blocking,"validSafeAgentDIDs":safe,"rejectedAgentReasons":rejected,"deduplicatedCount":duplicates,"confidenceUsed":False}}


class SafetyConservativeAggregator:
    version=AGGREGATION_VERSION
    def __init__(self,policy:Mapping[str,Any],*,task_artifact_hash:str,artifact_manifest_root:str,deadline_ns:int)->None:
        self.policy=dict(policy); self.task_artifact_hash=task_artifact_hash; self.artifact_manifest_root=artifact_manifest_root; self.deadline_ns=deadline_ns
    def aggregate(self,evidence_set:Any)->str:
        entries=evidence_set.entries if hasattr(evidence_set,"entries") else evidence_set
        adapted=[]
        for e in entries:
            payload=e.get("structuredPayload",e); envelope=e.get("authenticatedOutput",e)
            adapted.append({**payload,"agentDID":envelope.get("agentDID"),"receiptSequence":e.get("receiptSequence"),"acceptedAtNs":e.get("coordinatorAcceptanceTimeNs"),"eligible":True,"m2Valid":True})
        return aggregate(adapted,self.policy,task_artifact_hash=self.task_artifact_hash,artifact_manifest_root=self.artifact_manifest_root,deadline_ns=self.deadline_ns)["verdict"]


__all__=["AggregationError","SafetyConservativeAggregator","aggregate","aggregation_policy_id"]
