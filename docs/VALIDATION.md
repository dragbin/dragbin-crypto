# Validation record and release boundaries

Date: 2026-10-29. Local Node: 22.22.1. This is an engineering validation
record, not an independent cryptographic audit, FIPS validation, or proof
that the deployed cloud-storage product is secure.

## Confirmed task scope

The user confirmed that this task covers cryptography-library code review,
unit tests, and local encryption/decryption. The new project must compose
maintained cryptographic libraries behind newly written DragBin APIs.
Cloud-product E2E testing, staging accounts, and desktop/mobile product flows
are excluded. No staging access is required to finish this scoped validation.
Local browser checks below exercise library behavior only.

## Confirmed fixes

- Previously, deleting all chunks and changing the version to `1.0` made a
  format 1.1 file decrypt as empty. Default decryption now requires 1.1;
  unknown/missing versions fail. Legacy reads require explicit trusted policy.
- ML-KEM encapsulation rejects non-canonical public-key coefficients and
  invalid seed lengths. Decapsulation checks the hash stored with the secret
  key while retaining implicit rejection for correctly sized bad ciphertext.
- Metadata must be valid UTF-8 and the expected object shape. KEM ciphertext
  size and minimum GCM tag lengths are checked.
- Password rotation tests now use a different password and verify rejection
  of the old password against the new envelope. Copies of an old envelope
  remain decryptable with the old password; rotation does not revoke copies.
- Independent Argon2id/HKDF expected outputs and Node/OpenSSL SHA3/SHAKE
  comparisons replace sole reliance on self-consistent round trips. Timing
  thresholds were removed from correctness tests.

## Checks

Baseline before this work: 40 tests in 7 suites passed. Initial expanded unit and
integration suite: 99 tests in 9 suites passed; final counts below include
subsequent independent-provider comparisons. Five upstream ML-KEM vector
records are exercised, plus deterministic key generation/encapsulation and
bidirectional decapsulation comparisons against `@noble/post-quantum` 0.7.1,
including implicit rejection. This is not the complete official validation corpus.

| Command | Boundary |
| --- | --- |
| `npm test` | Source unit, primitive-vector, malformed-input and integration regressions |
| `npm run test:types` | Library and test TypeScript checks |
| `npm run build` | Clean generated output; no stale compiled source from older implementations |
| `npm run test:package` | Packed artifact consumed from a temporary directory through ESM, CommonJS and TypeScript |
| `npm run test:browser` | Real-browser encryption through a local HTTP ciphertext-storage harness |
| `npm run test:browser:all` | Same harness in Chromium, Firefox, and WebKit |
| `node scripts/extract-wasm.js --check` | Exact pinned vendored bundle hash |

Browser harness checks byte-preserving upload/download, reload with stored
envelope, password rotation, wrong credentials, tampering/truncation, and
Node/browser interoperability. It is **not the deployed DragBin application**.
CI is configured separately for supported Node versions and Chromium,
Firefox, and WebKit. A configured job is not a recorded successful remote run.
Final local execution results are recorded below.

## Migration and compatibility

This is a breaking default-behavior change. Do not publish it as an unnoticed
patch or automatically deploy it to existing clients. Keep the package version
unchanged until release ownership and consumer migration are agreed.

For an independently known legacy record only:

```ts
const plaintext = await decryptFile(data, password, wrappedKey, salt, iv, {
  allowLegacy: true,
});
```

Never derive this flag from attacker-controlled bytes or use it as a fallback
after a strict decrypt fails. A valid legacy empty file is indistinguishable
from a file whose chunks were all stripped. Legacy order/completeness cannot
be recovered through parser validation alone.

Preserve existing keys, ciphertext, and metadata. Inventory formats using
trusted application records, collect fixtures from every actual client, and
test their readers before enabling new writes. Migration must decrypt on the
client, encrypt to a distinct new object, decrypt that new object and compare
bytes, then atomically update the trusted record. Keep the old object until
verification and rollback retention complete. Never overwrite the only copy.
An authenticated historical content digest can detect legacy alteration;
without one, migration cannot certify that legacy content was never modified.

Legacy KDF behavior is intentionally preserved: the 16-byte salt is converted
to hexadecimal text and hash-wasm consumes its UTF-8 bytes. Switching to raw
salt bytes would make existing key envelopes unreadable. New KDF behavior
requires an explicitly different envelope version.

## Application boundary (outside this task)

Read-only inspection of the local `dragbin-full/dragbin-front` checkout found
`src/utils/crypto.js` importing `kyber-crystals`, and shared-file download
using its own chunk decoder. Its dependency manifest does not identify this
package as its encryption provider. Therefore this library's results cannot
be transferred to that client's encryption or sharing flows. Kyber and
standardized ML-KEM must not be assumed wire-compatible.

Any future production-integration acceptance would require a dedicated staging account and supported
client matrix: account/key creation, upload/download, restart/login on a second
device, sharing and revocation behavior, recovery, password changes, interrupted
uploads, corruption, deleted/truncated/reordered objects, access control, and
rollback/substitution attempts. Validate that server requests, logs, and stored
objects exclude plaintext and private keys. Browser harness tests alone do not
cover these deployed-product properties.

## Remaining security limits

- This API buffers whole files; memory is proportional to file size.
- Format 1.1 authenticates chunk index and completion, not application file
  identity or revision. Whole valid-object substitution and rollback require
  separately authenticated application metadata to detect.
- Header padding and arbitrary extra JSON fields are not authenticated.
- JavaScript timing behavior, authenticated public-key distribution, recovery,
  browser isolation, and compromise of served client code are not proven here.
- No independent specialist audit has been completed. The new experimental
  project has its own format and provider provenance; it is not an automatic
  production replacement or a retroactive clean-room claim about this source.

## Experimental successor evidence

A separate local repository exists at `../dragbin-crypto-next`, initialized on
`main` with no copied Git history or configured remote. It uses maintained,
exact-pinned upstream primitives and newly authored integration code. It is
private and experimental, not production approved.

Its initial verification passed 17 Node tests and eight assertions in each of
Chrome, Firefox, and WebKit. Independent Python PQClean/OpenSSL/Argon2 providers
verified interoperability in both directions. Its dependency audit reported no
known advisories at the time of the check. Independent agent review found no
actionable code/test/documentation defects; this is not a specialist security audit.

The new buffered format has a 32 MiB plaintext cap, authenticates its complete
header, and requires a final authenticated record. It has no legacy fallback or
migration implementation. See that project's `README.md`, `FORMAT.md`, and
`SOURCES.md` for exact bytes and a narrowly stated source-independence process.

The successor now has a single `npm run verify` command and CI for Node 22/24
plus Chromium, Firefox, and WebKit. Browser selection defaults to Playwright's
pinned binaries; an explicit `CHROMIUM_CHANNEL=chrome` enables local Chrome.
The completed implementation pass reran legacy `npm run verify` successfully
(105 tests, type checks, packed consumers) and successor `npm run verify`
successfully (17 tests and 24 browser assertions using local Chrome, Firefox,
and WebKit). Remote CI has not run because nothing has been pushed.

## Earlier full local run

After toolchain updates, this command completed successfully without publishing:

```sh
PLAYWRIGHT_BROWSERS_PATH=/private/tmp/dragbin-playwright-browsers npm run prepublishOnly
```

- 105/105 source tests across 10 suites, including six Noble differential cases.
- Library/test TypeScript validation and fresh packed-artifact ESM, CommonJS,
  and NodeNext consumer checks passed.
- 6/6 local storage browser scenarios passed across Chrome, Firefox 146.0.1,
  and WebKit 26.0.
- Repeated clean builds produced byte-identical JavaScript and source maps.
- `npm audit --json` exited successfully with zero reported advisories across
  runtime and development dependencies. This is a point-in-time registry result,
  not evidence that undiscovered vulnerabilities are absent.
- Vendored WASM checksum and source-wrapper reproduction checks passed;
  `git diff --check` was clean.

Tool versions: Node 22.22.1, Vitest 5.0.5, Rollup 4.66.0, Playwright 1.58.2,
and development-only Noble 0.7.1. Node minimum is 22.12.0. No npm runtime
packages were added to the legacy library. Old affected development dependencies
were upgraded or removed; the final dependency scan is clean.

The source/build/browser/code-review results cover the confirmed library scope.
They do not establish cloud-product behavior, which the user excluded from this task.
No remote repository was created, package published, production deployment made,
or user data migrated during this work. Existing unrelated working-tree edits
were preserved. Cloud E2E is outside this task; no staging URL or account is pending.

## Follow-up library review

On 2026-10-29, a fresh review inspected both existing implementations and retained
their runtime code, wire formats, KDF behavior, and prior uncommitted work. No
additional runtime defect was substantiated. The follow-up added fixed historical
compatibility coverage and corrected three documentation issues: an unsupported
deployed-product claim in the package description, the NTT root-of-unity
explanation, and the successor's stale default-browser instruction.

The new `test/historical-compatibility.test.ts` consumes immutable public test
fixtures produced from archived source at these exact commits:

- Format 1.0: `082409378778fd3bdbce2965395fc1253988ca51`.
- Format 1.1: `232e52413647d51ad27021a5ec1db87a39e4c70d`.

The 12 regressions recover the original wrapped private keys, two-chunk plaintext,
and empty files, reject wrong passwords, and require explicit trusted policy for
both format 1.0 objects. Artifact hashes, public-test-secret warnings, and the
offline reproduction recipe live in `test/fixtures/historical/README.md`.
`node test/fixtures/reproduce-historical.mjs --check` reproduced every artifact
and manifest byte exactly. These fixtures were generated now from historical
source snapshots; they are not samples collected from deployed clients.

Follow-up results with Node 22.22.1:

| Check | Result |
| --- | --- |
| Legacy `npm run verify` | 117 tests across 11 suites, types, clean build, packed ESM/CommonJS/NodeNext consumers passed |
| Legacy local browser suite | 6 scenarios passed across Chrome, Firefox, and WebKit |
| Successor Node build/tests | 17 tests passed |
| Successor local browser suite | 8 assertions in each engine; 24 passed |
| Successor independent-provider check | JavaScript outputs decrypted by Python PQClean, OpenSSL-backed cryptography, and argon2-cffi |
| Successor additional boundary checks | Maximum 33,607,289-byte ciphertext with 2,049 records, and accepted Argon2 policies with 2, 3, and 4 lanes passed |
| Legacy vendored bundle | Pinned hash-wasm wrapper checksum passed |

Local browser runs used
`PLAYWRIGHT_BROWSERS_PATH=/private/tmp/dragbin-playwright-browsers`; the successor
also used `CHROMIUM_CHANNEL=chrome`. The initial successor browser launch failed
because its default Playwright Chromium binary was absent. Using the provisioned
Chrome, Firefox 146.0.1, and WebKit 26.0 completed the checks without downloads.

Current reviewers had access to both projects. The successor's original-author
source-access statement remains a historical process record; this follow-up did
not alter its cryptographic runtime. Attribution remains with the upstream
providers. These results do not constitute a specialist cryptographic audit,
legal clean-room certification, or deployed-client compatibility approval.
