# Phase 1 reference checks

No C2SP vector files or Go executable were found in the searched offline
locations. On 15 November 2026 the official C2SP examples and the
transparency-dev reference tests were read online. Their selected data are now
saved in `tests/vectors/c2sp.json`, so these checks run without network access.
The exact saved vector-file digest is in `results/phase1/c2sp.json`.

## What was actually compared

| Check | External source | Actual comparison |
|---|---|---|
| Signed note | [C2SP signed-note, Example](https://github.com/C2SP/C2SP/blob/main/signed-note.md#example) | Parse the published verifier key, recompute its key ID and verify the published Ed25519 signature over the exact text. |
| Cosignature message | [C2SP tlog-cosignature, Ed25519 example](https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md#ed25519) | Compare the complete serialized signature input, including LF endings and decimal timestamp, byte for byte. |
| Timestamp envelope | [transparency-dev/formats TestCoSigV1Timestamp/works](https://github.com/transparency-dev/formats/blob/main/note/note_cosigv1_test.go) | Decode the published signature blob, skip its four-byte key ID, and recover the expected timestamp from the eight-byte big-endian prefix. |
| Reference code review | [transparency-dev/formats note_cosigv1.go](https://github.com/transparency-dev/formats/blob/main/note/note_cosigv1.go) | Review `formatEd25519CosignatureV1`, `verifyEd25519CosigV1` and `keyHashEd25519` against our message formatting, envelope and type-0x04 key-ID calculation. This is source review, not execution of that implementation. |

Fresh local Ed25519 keys also exercise sign/verify/cosign/verify round trips,
wrong keys, modified checkpoint text, changed signatures, changed timestamps,
changed key IDs, duplicate signatures and malformed encodings. The separate
process run verifies actual log and witness signatures with their saved public keys.

## Limits of the comparison

The cosignature timestamp vector does not provide its message and public key;
it cannot establish cryptographic verification of that external signature.
The Go implementation was **not executed**. Full independent cosignature
interoperability is **not measured**. Local round trips and source review are
not reported as an independent full conformance test.

Our checkpoint profile is the specification's three-line SHA-256 profile with
no extension lines. Parsers explicitly reject extensions rather than dropping
them. Signature algorithms are limited to log Ed25519 (0x01) and timestamped
witness Ed25519 (0x04). Signed notes can contain unknown signatures; verification
still requires the configured name and key ID, and a matching trusted signature
must verify. At least sixteen signature lines are supported. Timestamp inputs
are restricted to nonnegative signed-64-bit values as an application bound.

To reproduce the saved reference checks with a new result path:

```sh
.venv/bin/python -m tests.test_checkpoint --result var/c2sp-recheck.json
```
