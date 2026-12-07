# Licensing and release scope

## ANCHOR-authored files

The [MIT License](LICENSE) covers the ANCHOR-authored source, documentation, and
synthetic examples included in this candidate. The copyright notice is
**Copyright (c) 2026 ANCHOR 项目作者**. The three Solidity contracts retain
their existing MIT SPDX headers. The license does not extend to external
dependencies, upstream materials, or artifacts outside this package.

## Bundled third-party benchmark sources

The files under [benchmarks/sources/openzeppelin/](benchmarks/sources/openzeppelin/)
retain their original [upstream MIT notice](benchmarks/sources/openzeppelin/LICENSE)
and copyright attribution. The root ANCHOR notice does not replace it.
The remaining benchmark entries are references; the candidate does not grant
permission to redistribute their upstream source or prepared inputs.
See the [file-level review](benchmarks/formal-inputs-review.md) for the formal
cases. In particular, a curated source match does not apply the curator's
repository license to a contract that retains its original license.

## Agent telemetry

The three CSV projections in [data/agent-telemetry/](data/agent-telemetry/)
are licensed under [CC BY 4.0](data/agent-telemetry/DATA_LICENSE.md), separately
from the software MIT license. This notice applies to the three named CSVs.
The [RQ4-S archive excerpt](data/agent-telemetry/evidence/verification-scope.txt)
is provided separately as verification evidence; it is not an additional
CSV covered by that data license notice.

## Upstream dependencies

The package contains no vendored dependency source or binary. The install
commands fetch dependencies separately; their original licensing terms apply.

| Dependency | Use | Upstream notice |
| --- | --- | --- |
| NumPy 2.4.2 | Empirical deadline selector | [BSD 3-Clause and bundled component notices](https://github.com/numpy/numpy/blob/v2.4.2/LICENSE.txt) |
| cryptography 50.0.0 | M2 signature operations | [Apache-2.0 or BSD-3-Clause](https://github.com/pyca/cryptography/blob/50.0.0/LICENSE) |
| circomlib 2.0.5 | Circuit compilation | [Upstream package license declaration](https://github.com/iden3/circomlib/blob/master/package.json) |
| solc 0.8.19 | Offline Solidity compilation | [Upstream compiler package](https://www.npmjs.com/package/solc/v/0.8.19) |
| snarkjs 0.7.6 | Optional local witness/proof checking tool | [GPL-3.0 upstream project](https://github.com/iden3/snarkjs/blob/v0.7.6/COPYING) |
| SciPy 1.17.1 | Optional latency fit and diagnostic | [Upstream license](https://github.com/scipy/scipy/blob/v1.17.1/LICENSE.txt) |
| FISCO BCOS Java SDK 3.6.0 | Optional development-group deploy helper | [Apache-2.0 upstream license](https://github.com/FISCO-BCOS/java-sdk/blob/v3.6.0/LICENSE) |

These optional tools are installed separately. The Docker smoke example
uses the upstream Python base image; the image is not redistributed by this repository.

The generated Groth16 verifier is excluded because it embeds verification-key
parameters. If a future package distributes that verifier, upstream GPL code,
or a combined build, review that package separately under the applicable terms
and retain the required notices. These build tools and benchmark references are separate from the ANCHOR-authored material.
