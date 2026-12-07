"""Check the shipped allowlist and hashes before installing dependencies."""

import csv
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    ".github/workflows/reproduce-linux.yml",
    "ci/check-compose.sh",
    "ci/reproduce-linux.sh",
    "docs/reproduce-linux.md",
    "benchmarks/acquisition.md",
    "docs/fisco-devnet.md",
    "examples/fisco/pom.xml",
    "examples/fisco/src/main/java/DeployFromAbi.java",
    "examples/fisco/compile_local_verifier.cjs",
    ".gitattributes",
    ".gitignore",
    "requirements-analysis.txt",
    "docs/reproduction-scope.md",
    "examples/rq4s-docker/.dockerignore",
    "examples/rq4s-docker/Dockerfile",
    "examples/rq4s-docker/compose.yaml",
    "examples/rq4s-docker/fixture.json",
    "examples/rq4s-docker/agent.py",
    "examples/rq4s-docker/coordinator.py",
    "examples/rq4s-docker/round_io.py",
    "examples/rq4s-docker/rq4_output.py",
    "examples/m1_synthetic_input.py",
    "examples/check_m1_witness.cjs",
    "examples/check_m1_proof.cjs",
    "examples/plan_fisco_deploy.py",
    "replay/table13.py",
    "replay/timing_tables.py",
    "replay/rq3_supplement.py",
    "replay/rq2_fit_gate.py",
    "benchmarks/check_prepared_inputs.py",
    "README.md", "INDEX.md", "LICENSING.md", "LICENSE", "requirements.txt", "package.json",
    "package-lock.json",
    "examples/check_package.py", "examples/check_core.py", "examples/quorum.synthetic.json",
    "examples/compile_contracts.cjs",
    "contracts/AgentRegistry.sol", "contracts/CapabilityAdmission.sol",
    "contracts/RoundRecordAnchor.sol",
    "external_zkp/capability/capability.circom",
    "external_zkp/capability/input.schema.json",
    "external_zkp/capability/public_signals.schema.json",
    "protocol/bmacp/aggregation.py", "protocol/bmacp/formal.py",
    "protocol/bmacp/m1.py", "protocol/bmacp/m2.py",
    "protocol/bmacp/m3.py", "protocol/bmacp/otc_empirical.py",
    "protocol/bmacp/protocol_versions.py", "protocol/bmacp/session.py",
    "protocol/bmacp/signature.py", "protocol/bmacp/benchmarks/capability_scoring.py",
    "benchmarks/contract-catalog.csv",
    "benchmarks/README.md",
    "benchmarks/formal-inputs-review.md",
    "data/agent-telemetry/README.md",
    "data/agent-telemetry/DATA_LICENSE.md",
    "data/agent-telemetry/rq2_request_timings.csv",
    "data/agent-telemetry/rq4_agent_timings.csv",
    "data/agent-telemetry/rq4_round_metrics.csv",
    "data/agent-telemetry/evidence/rq4s_round_01_redacted.json",
    "data/agent-telemetry/evidence/verification-scope.txt",
    "examples/check_telemetry.py",
    "benchmarks/sources/openzeppelin/contracts/access/Ownable.sol",
    "benchmarks/sources/openzeppelin/contracts/access/Ownable2Step.sol",
    "benchmarks/sources/openzeppelin/contracts/token/ERC1155/extensions/ERC1155Burnable.sol",
    "benchmarks/sources/openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol",
    "benchmarks/sources/openzeppelin/contracts/token/ERC20/extensions/ERC20Pausable.sol",
    "benchmarks/sources/openzeppelin/contracts/token/ERC721/extensions/ERC721Burnable.sol",
    "benchmarks/sources/openzeppelin/contracts/token/ERC721/extensions/ERC721Pausable.sol",
    "benchmarks/sources/openzeppelin/contracts/utils/Context.sol",
    "benchmarks/sources/openzeppelin/contracts/utils/introspection/ERC165.sol",
    "benchmarks/sources/openzeppelin/contracts/utils/Multicall.sol",
    "benchmarks/sources/openzeppelin/contracts/utils/Nonces.sol",
    "benchmarks/sources/openzeppelin/contracts/utils/Pausable.sol",
    "benchmarks/sources/openzeppelin/LICENSE",
}


def check_catalog():
    with (ROOT / "benchmarks/contract-catalog.csv").open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    ids = {(r["corpus"], r["input_id"]) for r in rows}
    files = {r["bundled_file"]: r for r in rows if r["source_status"] == "bundled_upstream_original"}
    expected = {p[len("benchmarks/"):] for p in FILES if p.startswith("benchmarks/sources/") and p.endswith(".sol")}
    if (len(rows), len(ids), len(files)) != (92, 92, 12) or set(files) != expected:
        raise SystemExit("Contract catalog coverage differs")
    formal = {
        (r["corpus"], r["input_id"]): r for r in rows
        if r["use_status"] in {"sent_in_final_rq2", "used_in_formal_rq4s"}
    }
    formal_ids = (
        {("final-rq2", f"contract_{n:03d}") for n in (3, 10, 12, 23, 40)}
        | {("rq4-s-formal", f"RQ4C_{n:02d}") for n in range(1, 11)}
    )
    review = (ROOT / "benchmarks/formal-inputs-review.md").read_text(encoding="utf-8")
    reviewed = re.findall(r"(?m)^\| `(contract_\d{3}|RQ4C_\d{2})` \|", review)
    if set(formal) != formal_ids or sorted(reviewed) != sorted(key[1] for key in formal_ids):
        raise SystemExit("Formal input review coverage differs")
    for row in formal.values():
        if (row["source_status"] != "index_only" or row["bundled_file"]
                or not re.fullmatch(r"[0-9a-f]{64}", row["archived_input_sha256"])):
            raise SystemExit("Formal input delivery or digest differs")
    for rel, row in files.items():
        payload = (ROOT / "benchmarks" / rel).read_bytes()
        if row["bundled_license"] != "MIT" or hashlib.sha256(payload).hexdigest() != row["bundled_original_sha256"]:
            raise SystemExit("Bundled contract digest or license mismatch")
    print("BENCHMARK_CATALOG_OK=92 entries; 12 bundled originals")


def main():
    all_entries = tuple(ROOT.rglob("*"))
    if any(x.is_symlink() or x.name == ".git" for x in all_entries):
        raise SystemExit("Unexpected symlink or Git history")
    actual = {p.relative_to(ROOT).as_posix() for p in all_entries if p.is_file()}
    if actual != FILES | {"SHA256SUMS"}:
        raise SystemExit("Package files differ from the allowlist")
    checked = set()
    for line in (ROOT / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, sep, file = line.partition("  ")
        if not sep or not re.fullmatch("[0-9a-f]{64}", digest) or file not in FILES or file in checked:
            raise SystemExit("Invalid manifest entry")
        if hashlib.sha256((ROOT / file).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"Checksum mismatch: {file}")
        checked.add(file)
    if checked != FILES:
        raise SystemExit("Missing checksum entries")
    check_catalog()
    print(f"PACKAGE_OK={len(checked)} checksums")


if __name__ == "__main__":
    main()
