# Source and redistribution review for the formal contract inputs

This review covers the five inputs dispatched in final RQ2 and the ten cases
run in RQ4-S. Use `corpus` and `input_id` to find each row in the
[contract catalog](contract-catalog.csv). Its `archived_input_sha256` column
identifies the exact prepared or blinded file used in the experiment. No new
formal input payload is distributed in this candidate.

## Final RQ2 — five inputs

For each case, the archived prepared bytes match the formal run inventory
and the catalog digest. The archived original matches the file blob and path
in the [pinned replication snapshot](https://github.com/fsalzano/Empirical-Analysis-of-Vulnerability-Detection-Tools-for-Solidity-Smart-Contracts/tree/da079440bf2cf4fd803c864ef29aeea8a3da50c3).
The snapshot tree has no license or notice file, and neither the matched
original nor the prepared file carries an SPDX declaration or other license
notice identified in this review. The five prepared files are not identical
to the corresponding originals. The direct upstream paths are withheld
because they contain deployment identifiers.

| Input ID | Source family | Archived original vs. pinned source | Delivery |
| --- | --- | --- | --- |
| `contract_003` | SmartBugs Results | Git blob matches after CRLF-to-LF normalization | Index and digest; no verified redistribution grant |
| `contract_010` | ZEUS | Git blob matches byte-for-byte | Index and digest; no verified redistribution grant |
| `contract_012` | SmartBugs Results | Git blob matches after CRLF-to-LF normalization | Index and digest; no verified redistribution grant |
| `contract_023` | SmartBugs Results | Git blob matches after CRLF-to-LF normalization | Index and digest; no verified redistribution grant |
| `contract_040` | SmartBugs Results | Git blob matches after CRLF-to-LF normalization | Index and digest; no verified redistribution grant |

## RQ4-S — ten cases

Each blinded file in the formal runtime package matches the catalog, the
runtime manifest, and the source digest recorded in both formal runs of that
case. Three cases match an archived SmartBugs Curated candidate after
removing comments and insignificant whitespace for comparison; the archived
candidate files also match their blobs at SmartBugs Curated commit
`230e649123477eff332742a59a1c7cc6dc286cab`. This is not a byte-identical
match to the original and does not establish the original rights.
The [upstream README](https://raw.githubusercontent.com/smartbugs/smartbugs-curated/230e649123477eff332742a59a1c7cc6dc286cab/README.md)
specifies that the contracts retain their original licenses, so the
repository's Apache-2.0 license cannot be applied to them by default.

| Case ID | Independent source evidence | Delivery |
| --- | --- | --- |
| `RQ4C_01` | No upstream match established | Index and digest; original source and rights unconfirmed |
| `RQ4C_02` | Pinned curated-code match; original attribution points to a documentation section, not a pinned file | Index and digest; original license unconfirmed |
| `RQ4C_03` | No upstream match established | Index and digest; original source and rights unconfirmed |
| `RQ4C_04` | No upstream match established | Index and digest; original source and rights unconfirmed |
| `RQ4C_05` | No upstream match established | Index and digest; original source and rights unconfirmed |
| `RQ4C_06` | No upstream match established | Index and digest; original source and rights unconfirmed |
| `RQ4C_07` | Pinned curated-code match; original attribution points to the ConsenSys benchmark repository without a file or revision | Index and digest; per-file origin and license unconfirmed |
| `RQ4C_08` | No upstream match established | Index and digest; original source and rights unconfirmed |
| `RQ4C_09` | Pinned curated-code match; original attribution points to a documentation section, not a pinned file | Index and digest; original license unconfirmed |
| `RQ4C_10` | No upstream match established | Index and digest; original source and rights unconfirmed |

The indices let readers verify independently acquired bytes; they do not
provide the formal inputs or enable a rerun of the original model experiments
from this package alone. The separate [synthetic checks](../README.md#run-the-synthetic-checks)
exercise the core implementation without these inputs.
