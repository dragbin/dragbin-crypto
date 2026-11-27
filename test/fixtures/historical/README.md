# Historical source compatibility fixtures

**All keys and passwords here are public test secrets.** The fixture generator
uses deterministic randomness, which is unsafe for protecting real data. Never
reuse these keys, passwords, salts, IVs, or the generator's random-number recipe.

These immutable encrypted objects were generated on 2026-10-29 by executing
archived historical library source, rather than the working tree's writer:

| Format | Exact producer commit |
| --- | --- |
| 1.0 | `082409378778fd3bdbce2965395fc1253988ca51` |
| 1.1 | `232e52413647d51ad27021a5ec1db87a39e4c70d` |

Each directory contains one password-protected private key, its expected public
and private key bytes, a 1,025-byte plaintext spanning two chunks, its encrypted
file, and an encrypted empty file. `manifest.json` records the password, producer
commit, SHA-256 of the exported source archive, and each artifact's byte length
and SHA-256. The expected plaintext is byte `i = (i * 31 + 7) & 255` for indices
0 through 1,024. Files are intentionally small; their 10 KiB headers are required
by both historical formats.

## Offline reproduction

From the repository root, with its installed development dependencies:

```sh
node test/fixtures/reproduce-historical.mjs --check
```

The script exports each exact commit's `src/` using `git archive` into a temporary
directory. It transpiles those archived TypeScript files with the installed
TypeScript package, copies the archived JavaScript/WASM wrapper unchanged, and
calls that version's `generateKeyPair`, `encryptPrivateKey`, and `encryptFile`.
It neither checks out another revision nor imports the working tree's library
source. No dependencies are downloaded. Historical readers also sanity-check
their own outputs before the script compares every generated artifact and
manifest byte against the committed fixtures.

To deliberately regenerate fixtures, use `--write`; routine tests never do this.
Initial generation used Node 22.22.1 and TypeScript 5.9.3. The script prints the
actual local tooling versions on each execution.

The test-only `getRandomValues` replacement starts its invocation counter at zero
for each producer. A request concatenates SHA-256 blocks of the UTF-8 string
`DragBin public historical fixture v1\0COMMIT\0INVOCATION\0BLOCK`, where `\0` is
a NUL byte and counters are decimal integers starting at zero. It truncates the
stream to the requested byte length. Calls run in order: key generation,
private-key encryption, nonempty-file encryption, empty-file encryption. The
password is `PUBLIC TEST ONLY: historical DragBin pāssword🔐`.

## What these fixtures establish

The current reader must recover these exact historical private keys and
plaintext bytes, reject incorrect passwords, accept format 1.1 by default, and
require explicitly selected legacy policy for both format 1.0 objects. Legacy
policy is chosen from the test's trusted producer configuration, never from the
untrusted file header.

These objects were generated now from identified historical snapshots; they
were not collected from deployed clients or old installed releases. The tests
establish compatibility with these two source snapshots and selected inputs.
They do not establish compatibility with every client, certify historical
content integrity, or provide a cryptographic audit. In particular, format 1.0
does not authenticate chunk order or completeness: its empty file has no chunk
authentication tag, and explicit opt-in does not repair that format limitation.
