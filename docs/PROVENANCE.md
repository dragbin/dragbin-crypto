# Source provenance and independent successor

## Current repository

This repository is source-derived. It must not be described as a clean-room
implementation. Current ML-KEM source headers and commit `4caa300` identify a
TypeScript port of Anton Tutoveanu's `crystals-kyber-javascript`, adapted to
FIPS 203. Earlier history includes Ajitomi Daisuke's `crystals-kyber-js`.
Retain both MIT notices; rewriting a port or changing repositories does not
erase its lineage.

The local ML-KEM vector tests use five records obtained through the upstream
test corpus. They are not evidence that this checkout passed the complete
CCTV corpus or 10,000 reference cases, and do not constitute NIST validation.
Upstream benchmark and side-channel results must not be attributed to this port.

## Vendored Argon2

On 2026-10-29, the complete `hash-wasm` 4.12.0
`dist/argon2.umd.min.js` byte sequence was found unchanged inside
`src/wasm/argon2.wasm.js`. The comparison used the installed package in the
local web application's `node_modules`, including its version metadata.

| Artifact | SHA-256 |
| --- | --- |
| Upstream UMD bundle | `dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094` |
| Local wrapped bundle | `1a895e6d7669a9e936f24bb0579c81816e0633f4e774bf5483f274d44e1c9c66` |

Run `node scripts/extract-wasm.js --check` to verify the committed wrapped
bundle. To verify or reproduce the wrapper against a separately installed,
exact-pinned `hash-wasm@4.12.0`, pass its directory as documented by that script.
It rejects other versions and upstream bytes before writing.

This establishes a byte match to a distributed bundle, not a reproducible
build from the original C source or the historical download's origin. A
future dependency update must record release/archive integrity, build tools,
transitive source notices, new hashes, and independent KDF results.

`hash-wasm` is MIT licensed by Dani Biró. Its Argon2 C source credits Go's
crypto implementation; its BLAKE2b source credits Samuel Neves and offers
CC0, OpenSSL, or Apache-2.0 terms. Notices are retained in
`THIRD_PARTY_LICENSES`. Bundled code still needs security maintenance.

## New project boundary

The user explicitly selected newly written DragBin APIs over maintained crypto
libraries, rather than a new implementation of ML-KEM primitives.

The sibling experimental project `dragbin-crypto-next` starts with new source
and uses attributed maintained providers. Its implementer received a functional
brief and public provider documentation, not this repository's implementation.
The existing audit team has seen legacy source and is not an isolated primitive
implementation team. The successor records its own sources and dependencies.

Accurate description: **new DragBin integration using attributed cryptographic
libraries, developed without supplying legacy implementation source to its
implementer**. This is a process record, not a legal clean-room certification,
a claim of independently authored cryptographic primitives, or a guarantee
about an AI model's training exposure. No new cryptographic algorithm is claimed.

If independently authored primitives become a requirement, use a separately
reviewed public-standard specification, implementation personnel isolated from
legacy/upstream source, source-access declarations, reviewable commit history,
official vectors, differential tests, and external cryptographic review. A fork
alone supplies none of that evidence. Obtain specialist review before making
legal provenance claims.

## Primary references

- [FIPS 203 and published errata](https://csrc.nist.gov/pubs/fips/203/final)
- [Anton Tutoveanu's implementation](https://github.com/antontutoveanu/crystals-kyber-javascript)
- [Ajitomi Daisuke's implementation](https://github.com/dajiaji/crystals-kyber-js)
- [hash-wasm](https://github.com/Daninet/hash-wasm)
- [Asahi Linux's separation policy and limits](https://asahilinux.org/copyright/)

Migration is a separate acceptance gate. A source-independent successor is not
automatically wire-compatible with this library or the deployed cloud product.
