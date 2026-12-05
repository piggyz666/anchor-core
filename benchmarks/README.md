# Smart-contract benchmark catalog

The [contract catalog](contract-catalog.csv) lists each candidate by corpus and
opaque ID. It records which candidates entered the formal runs and distinguishes
bundled upstream originals from source references and hash-only entries. The
[ANCHOR implementation contracts](../contracts/) are separate.
Start with the [source acquisition guide](acquisition.md) for the pinned
file links, project snapshots and exact-input verification instructions.

| Corpus | Entries | Source availability |
| --- | ---: | --- |
| Historical OTC40 | 40 | 12 pinned OpenZeppelin originals are bundled; 28 entries point to a pinned upstream project snapshot. |
| Final RQ2 | 40 | 5 dispatched candidates and 35 not dispatched in this campaign; prepared input digests are listed. |
| RQ4-S | 12 | 10 formal cases and 2 calibration cases; blinded runtime input digests are listed. |

## Bundled originals

The [OpenZeppelin originals](sources/openzeppelin/contracts/) retain their
upstream paths and [MIT license notice](sources/openzeppelin/LICENSE). Each
file's SHA-256 is recorded in the catalog. These are upstream source files;
the separately listed archived-input digest refers to the version prepared for
the model. The source subset is provided for inspection; it is not a standalone
OpenZeppelin build.

## Referenced inputs

See the [file-level review of the 15 formal inputs](formal-inputs-review.md)
for the evidence and release decision for each case. The
[catalog](contract-catalog.csv) supplies the SHA-256 of the exact experimental
input under `archived_input_sha256`. This is not the checksum of an upstream
original.

The historical SmartBugs-Curated and DeFiVulnLabs entries give the project and
frozen snapshot, not file bundles. The five dispatched RQ2 inputs have verified
upstream matches but no confirmed redistribution grant. RQ4-S runtime digests
were verified for ten formal cases; three have curated source matches that
do not establish the original redistribution rights. These inputs remain
outside the bundle.

A digest verifies a file obtained independently; it cannot recover missing
input bytes. This catalog does not contain timing traces, labels, model output
or the inputs needed to rerun the original end-to-end experiments.

To validate an independently obtained prepared-input directory, use filenames
`<input_id>.sol` without reformatting the files and run:

```text
python -I -B benchmarks/check_prepared_inputs.py --scope rq2 --input-dir <prepared-rq2-dir>
python -I -B benchmarks/check_prepared_inputs.py --scope rq4-s --input-dir <blinded-rq4s-dir>
```

Complete directories report `matched=5/5` or `matched=10/10`.
The checker reports missing or mismatched IDs and returns a nonzero exit code.
It neither retrieves nor redistributes any source files.
