# Reproduce ANCHOR on Linux

Use a fresh source ZIP (GitHub **Code → Download ZIP**), Python 3.13, and
Bash on Ubuntu x86-64. Open a terminal in the extracted repository root.
The package check runs before dependencies or outputs are created; it expects
a source archive without a `.git` directory. From a clone, use
`git archive HEAD | tar -x -C <empty-directory>` and run the checks there.
For repeat runs use a fresh extraction. Installation can contact package
registries; the checks do not call a model API or connect to a blockchain.

## Run the offline checks and replay

```bash
python3.13 --version
bash ci/reproduce-linux.sh core
```

This checks the package, core example and published telemetry, recomputes
Tables 11 and 17, replays both Table 13 grids and the RQ3 supplement, and
smoke-tests the optional latency diagnostic with 20 draws per provider.
Expected markers include:

```text
PACKAGE_OK=81 checksums
ANCHOR_CORE_OK=
TABLE11_REPLAY_OK=5 providers; valid-response and quorum percentiles
TABLE17_REPLAY_OK=8 metrics; 160 Agent records; 20 round records
TIMING_TABLES_REFERENCE_OK=Table 11 and Table 17 match at printed precision
TABLE13_REPLAY_OK=6 original rows; 6 revised rows; 600 grid candidate rows
GRID100_FIXED_DEADLINES_S=3,3,39,45,75,81
RQ3_SUPPLEMENT_OK=6 same-range rows; 6 window rows; 36 VOID-cap rows; 10000 paired cluster draws
RQ2_FIT_DIAGNOSTIC_OK=5 providers; 5 families; 20 bootstrap draws per provider
```

Tables and diagnostic output are under `reproduced/` (Tables 11 and 17
are in `reproduced/timing-tables/`). The latency
diagnostic smoke run is not an inferential result or a rerun of the historical
model-selection step. See [replay definitions](reproduction-scope.md#table-13-definitions).

## Compile M1 and the FISCO BCOS contracts

The source checks also need Node.js 24 with npm and Circom 2.2.3. On Ubuntu
x86-64, download the pinned Circom binary into a temporary tool directory:

```bash
tools_dir="$(mktemp -d)"
curl -fsSL -o "$tools_dir/circom" \
  https://github.com/iden3/circom/releases/download/v2.2.3/circom-linux-amd64
printf '%s  %s\n' \
  85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3 \
  "$tools_dir/circom" | sha256sum -c - && chmod 0755 "$tools_dir/circom"
export PATH="$tools_dir:$PATH"
```

Proceed after the checksum reports `OK`. Then choose either the witness-only
check below or the full proof check in the next section, in a fresh source
directory:

```bash
bash ci/reproduce-linux.sh m1
```

Expect `M1_FIXTURE_OK=4 synthetic records; 33 public signals`,
`M1_WITNESS_OK=valid witness generated; modified score rejected`, and
`FISCO_DEPLOY_PLAN_OK=3 ABI and bytecode pairs; no transactions`. The
script builds the Solidity contracts and prints `M1_PROOF_SKIPPED`
when no separate proving key is supplied. A live devnet is a separate step;
see the [FISCO guide](fisco-devnet.md).

## Generate and verify a new M1 proof

Use the separate [original final Groth16 proving key](https://github.com/piggyz666/anchor-core/releases/tag/m1-parameters):
`anchor-m1-groth16.zkey` (177,241,886 bytes). It matches the packaged M1
circuit. GitHub Release carries the binary and its checksum file; the source
ZIP contains neither attachment. The Linux runner also pins the expected
digest independently of the downloaded checksum file.

Download both files next to the extracted source directory:

```bash
curl -fsSL -o ../anchor-m1-groth16.zkey \
  https://github.com/piggyz666/anchor-core/releases/download/m1-parameters/anchor-m1-groth16.zkey
curl -fsSL -o ../anchor-m1-groth16.sha256 \
  https://github.com/piggyz666/anchor-core/releases/download/m1-parameters/anchor-m1-groth16.sha256
```

From a fresh extraction (with the tools on `PATH` as above), run:

```bash
(cd .. && sha256sum -c anchor-m1-groth16.sha256) &&
  bash ci/reproduce-linux.sh m1 ../anchor-m1-groth16.zkey
```

Expect `M1_GROTH16_OK=proof verified; changed public threshold rejected`.
The script rechecks the proving key before use, compiles the circuit, builds
the synthetic witness, derives the original public verification key, and
verifies a newly generated proof. It checks the compiled circuit and the
derived verification key against their original SHA-256 digests. Files
including `proof.json` and `public.json` are in `build/m1/fixtures/`.
No trusted setup, model API key, or Agent signing key is needed for this check.

## Run the fixed-input eight-Agent demo

With Docker Engine and the Docker Compose plugin running:

```bash
bash ci/check-compose.sh
```

The script builds the existing demo image with a fresh cache-free build, runs
one round using the local fixture, and checks for eight distinct Agent
containers. It cleans up only its own Compose project and demo image. The
build can fetch the base image; the round uses an internal network and
does not call an LLM API or deploy to a blockchain.

```text
RQ4S_COMPOSE_OK=1 fixed-input round; 8/8 Agents; 8 distinct containers
```

## Continuous integration

The [Ubuntu workflow](../.github/workflows/reproduce-linux.yml) runs the
archive/replay checks, witness/contract checks, and the fixed-input Compose
round as separate jobs. They need no separate proving key or FISCO node.
The workflow can
also be run manually with
**verify_released_m1** enabled; that path downloads
and checks the asset digest before generating a proof.
