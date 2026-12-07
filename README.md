# ANCHOR Core

ANCHOR coordinates agents through capability admission (M1), authenticated
messages (M2), auditable round records (M3), and an empirical deadline selector
(OTC). This repository contains the core implementation, three protocol contracts,
and synthetic full-window examples that run without a model API or blockchain.

[Linux quick start](docs/reproduce-linux.md) · [Run the checks](#run-the-synthetic-checks) · [Timing Tables 11 and 17](#recompute-timing-tables-11-and-17) · [Table 13 replay](#replay-table-13-offline) · [M1 proof](#verify-the-m1-synthetic-example) · [Docker](#run-eight-agents-with-docker-compose) · [Artifact scope](docs/reproduction-scope.md) · [Licensing](LICENSING.md)

## Reviewer quick start

On Ubuntu, choose **Code → Download ZIP**, extract it, and open a terminal in
the source directory. For the published-data checks, use Python 3.13:

```bash
bash ci/reproduce-linux.sh core
```

**Timing and policy results.** This recomputes Tables 11 and 17 and the
Table 13 point estimates from the public timing data. Look for
`TIMING_TABLES_REFERENCE_OK` and `TABLE13_REPLAY_OK`. See how an
[RQ4-S archived round](data/agent-telemetry/evidence/verification-scope.txt)
maps to the public CSV rows.

**Eight-Agent demo.** With Docker Compose, run `bash ci/check-compose.sh`.
Expect `RQ4S_COMPOSE_OK` for one fixed-input round with eight distinct
Agent containers.

**M1 proof.** Follow the [proof quick start](docs/reproduce-linux.md#generate-and-verify-a-new-m1-proof)
to use the separately released, checksum-verified proving key. The script
generates and verifies a new proof on synthetic inputs.

These paths replay archived measurements or run local checks. The original
live model and blockchain experiments are outside this quick start.

## Run the synthetic checks

In GitHub, choose **Code → Download ZIP**, then extract it and open a terminal
in the directory containing this README. Use a short extraction path on Windows.
The package check verifies the downloaded file set and hashes before installing
dependencies. The synthetic check runs four quorum cases and exercises M1
integer scoring, M2 roster construction, M3 empty-evidence handling, and OTC
deadline selection on synthetic inputs.

With Python 3.13, run in PowerShell:

```powershell
python -I -B examples/check_package.py
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -I -B examples/check_core.py
```

On Linux, use the [Bash quick start](docs/reproduce-linux.md) for the
checks, replay, and optional proof. Dependency installation may access a
package registry; both check scripts run offline. Expected lines:

```text
BENCHMARK_CATALOG_OK=92 entries; 12 bundled originals
PACKAGE_OK=81 checksums
SYNTHETIC_QUORUM_OK=4 cases
ANCHOR_CORE_OK=M1 score; M2 roster; M3 empty evidence; OTC synthetic deadline
```

## Compile the source (optional)

With Node.js/npm, Circom 2.2.3 and Solidity 0.8.19, run the following from the
same folder to compile without submitting a transaction. The npm lockfile pins
the resolved toolchain, including `circomlib` and the Solidity compiler.

```powershell
npm ci --ignore-scripts --no-audit --no-fund
New-Item -ItemType Directory -Path build
circom external_zkp/capability/capability.circom --r1cs -o build
node examples/compile_contracts.cjs build
```

The Solidity check uses the project's Istanbul optimizer settings
and enables IR compilation for the admission contract. Expect
`SOLIDITY_COMPILE_OK=3 source contracts; no transactions`.

Check package integrity before installing dependencies or creating local outputs.

## Recompute timing Tables 11 and 17

From the repository root, after verifying the source archive:

```text
python -I -B replay/timing_tables.py --output-dir reproduced/timing-tables --check
```

Use `python3.13` on Linux. The script needs only Python and the three
published timing CSVs. It writes `table11.csv` (single-Agent latency and
quorum completion) and `table17.csv` (measured RQ4-S timings).
`--check` verifies that the recomputed values match the manuscript at its
printed precision. It does not rerun model calls or submit a transaction.

## Replay Table 13 offline

The replay reads the licensed RQ2 timing projection and writes both the
original four-candidate comparison and the revised 100-candidate comparison
(`3, 6, …, 300` seconds). Run from the repository root with the Python
environment above. Use new output paths on repeat runs.

```powershell
New-Item -ItemType Directory -Force reproduced
.\.venv\Scripts\python.exe -I -B replay/table13.py --output-dir reproduced/table13
.\.venv\Scripts\python.exe -I -B replay/rq3_supplement.py --output reproduced/rq3_supplement.json
```

Expected:

```text
TABLE13_REPLAY_OK=6 original rows; 6 revised rows; 600 grid candidate rows
GRID100_FIXED_DEADLINES_S=3,3,39,45,75,81
RQ3_SUPPLEMENT_OK=6 same-range rows; 6 window rows; 36 VOID-cap rows; 10000 paired cluster draws
```

The two Table 13 CSVs contain point estimates. The separate JSON recomputes
the same-range training-only Fixed comparison, window checks, paired
intervals and VOID-cap results; its intervals are not the original submission's
Adaptive-minus-Oracle intervals. See [definitions](docs/reproduction-scope.md#table-13-definitions).

The public replay uses the archived timing inputs to recompute Table 13 under
the empirical policy specified in the study. It takes that policy as an input.
The earlier model-selection step is outside the replay scope; its exact
criteria are not available in the archive. The fitting diagnostic below is a
separate analysis.

For the optional latency fits and full-sample bootstrap diagnostic:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-analysis.txt
.\.venv\Scripts\python.exe -I -B replay/rq2_fit_gate.py --replicates 20 --output reproduced/rq2_fit_smoke.json
```

Expect `RQ2_FIT_DIAGNOSTIC_OK=5 providers; 5 families; 20 bootstrap draws per provider`.
Omit `--replicates` to use 2,000 draws per provider. The 20-draw invocation
is a smoke test, not an inferential result.

## Run eight Agents with Docker Compose

On Linux, `bash ci/check-compose.sh` runs the same fixed-input round as the
[Ubuntu CI smoke job](.github/workflows/reproduce-linux.yml).

From the repository root, with Docker running:

```powershell
docker compose -f examples/rq4s-docker/compose.yaml config --quiet
docker compose -f examples/rq4s-docker/compose.yaml build coordinator
docker compose -f examples/rq4s-docker/compose.yaml up --no-build --abort-on-container-exit --exit-code-from coordinator coordinator
docker compose -f examples/rq4s-docker/compose.yaml down
```

The coordinator's `round_result` reports `"verdict":"PASS"`,
`"successful_agents":8` and `"distinct_container_hostnames":8`. The build
can use a public Python base image. The round itself uses only an internal
network and fixed local inputs; it needs no model key or chain account.

## Verify the M1 synthetic example

Install the Node dependencies from [the compile step](#compile-the-source-optional).
Generate a fresh output directory and exercise the original M1 relation:

```powershell
New-Item -ItemType Directory -Path build/m1
circom external_zkp/capability/capability.circom --r1cs --wasm -o build/m1
python -I -B examples/m1_synthetic_input.py build/m1/fixtures
node examples/check_m1_witness.cjs build/m1 build/m1/fixtures
```

Expect `M1_FIXTURE_OK=4 synthetic records; 33 public signals` and
`M1_WITNESS_OK=valid witness generated; modified score rejected`.
These steps use the packaged circuit and synthetic scores. To generate and
verify a new Groth16 proof without rerunning setup, use the original final
proving key as a [separate download](https://github.com/piggyz666/anchor-core/releases/tag/m1-parameters).
Put the downloaded `anchor-m1-groth16.zkey` next to the extracted source
directory. The release's checksum file is also a separate download. The
proving key is a proof-system artifact, separate from model
credentials and Agent signing keys.

On Windows, set the path and check SHA-256 before running the proof example
(see the [Linux proof commands](docs/reproduce-linux.md#generate-and-verify-a-new-m1-proof)
for Bash):

```powershell
$env:ANCHOR_TEST_ZKEY = (Resolve-Path '..\anchor-m1-groth16.zkey').Path
$expected = '7693ebd7c1a0ea585409e5f25752ad37cffe114839b1c1716a74ba7440114476'
if ((Get-FileHash -LiteralPath $env:ANCHOR_TEST_ZKEY -Algorithm SHA256).Hash -ne $expected) {
    throw 'M1 proving key checksum mismatch'
}
node examples/check_m1_proof.cjs build/m1/fixtures $env:ANCHOR_TEST_ZKEY
```

Expected: `M1_GROTH16_OK=proof verified; changed public threshold rejected`.
The proof uses the synthetic fixture and checks the original M1 relation.
It does not verify where LLM predictions came from. Verifying a historical
proof is a separate check that requires the archived proof, its matching
public signals and the original verification key. Generated files stay local.

## Prepare a local FISCO BCOS deployment

FISCO BCOS is a separate, user-provisioned development dependency. This
repository provides the ANCHOR contracts, deployment helper, and devnet guide;
it does not bundle a chain node, original network configuration, or account
credentials. No chain is needed for the offline table or Compose checks.

```powershell
node examples/compile_contracts.cjs build/fisco --bytecode
python -I -B examples/plan_fisco_deploy.py build/fisco build/fisco-plan.json
```

Expect `FISCO_DEPLOY_PLAN_OK=3 ABI and bytecode pairs; no transactions`.
Then follow the [devnet deployment guide](docs/fisco-devnet.md) to deploy
the registry and round recorder to your own FISCO BCOS EVM group and check
the receipt and runtime code. CapabilityAdmission additionally needs a
locally provisioned matching M1 verifier. Bring your own development
chain, account and SDK configuration.

The round recorder is a research artifact for controlled development groups.
Its `submit` method does not authorize the caller at the contract layer.
Restrict submission to the designated writer with chain-level access controls;
do not use the unmodified recorder on a chain where arbitrary accounts can write.

## Agent timing telemetry

The [timing data and field guide](data/agent-telemetry/README.md) describe
1,000 RQ2 request slots and 160 Agent slots over 20 RQ4-S rounds. After the
package check, run `python -I -B examples/check_telemetry.py` to validate the
counts and cross-check round and Agent records offline. These timing
projections are released under [CC BY 4.0](data/agent-telemetry/DATA_LICENSE.md).
The data license applies only to the three timing CSVs.

## Benchmark inputs and redistribution

The [contract catalog](benchmarks/contract-catalog.csv) lists 92 entries and
includes 12 OpenZeppelin originals under their upstream MIT notice.
The [source acquisition guide](benchmarks/acquisition.md) lists fixed file
links where available and marks project-level references separately. The
[formal input review](benchmarks/formal-inputs-review.md) records the decision
for each of the following 15 experimental inputs:

- **Final RQ2 (5):** the archived inputs and their pinned upstream originals
  were matched. No applicable redistribution grant was identified for the five
  prepared inputs, so the catalog retains their IDs, source references, and hashes.
- **RQ4-S (10):** each exact blinded file matches the saved run digests. Three
  have matches in SmartBugs Curated, whose contract entries retain their
  individual original licenses; those licenses have not been established here.
  The other seven lack an independently verified upstream match. The catalog
  retains case IDs, hashes, and the reasons each file is excluded.

Use `archived_input_sha256` to verify an independently obtained copy of an
experimental input. The digest does not recover the file, and an upstream
original is not necessarily byte-identical to the prepared input. The download
supports the core checks, synthetic demonstrations, telemetry readback and
offline policy replay. Rerunning the original live campaigns requires the
independently obtained inputs and the original execution setup.

ANCHOR-authored material uses the [MIT License](LICENSE), with copyright
attributed to **ANCHOR 项目作者**. Third-party materials retain their
[original terms](LICENSING.md).
