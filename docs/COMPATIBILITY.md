# File format compatibility

Streaming and buffered writers both emit format 1.1. This change does not add a
suite, change key derivation, or reinterpret any serialized field. Existing
format 1.1 files remain readable, and stream-written files are readable by the
existing buffered format 1.1 decoder.

- Keep format identifiers and authenticated byte layouts stable. An incompatible
  change requires an explicit new version and migration plan.
- Retain format 1.1 decoding when adding future formats. Unknown versions fail;
  decoders must never guess a fallback format.
- Format 1.0 requires trusted, explicit `allowLegacy: true`. Never select that
  option from an untrusted header. Its records do not authenticate ordering or
  completeness; use only for known legacy data/migration.
- Preserve frozen fixtures under `test/fixtures/historical` byte for byte. Their
  manifests pin the producer commit and artifact hashes. A new writer/reader
  must pass these fixtures and buffered/stream interoperability tests.
- Streaming decoding bounds ciphertext records to 1040 bytes, matching the
  historical writers' 1024-byte plaintext capacity. The buffered decoder keeps
  its historical acceptance of larger records; use it for noncanonical files
  written by external tools, subject to available memory.

## Completion and application storage

Buffered decryption returns only after all records authenticate. Streaming
decryption releases authenticated chunks incrementally and can still fail later
on truncation, trailing data, a bad final tag, or a source I/O error. Stage output
in a temporary destination and commit it only after `pipeTo` resolves. On error
or cancellation, discard staged output. Early authenticated bytes must not
trigger irreversible application actions.

This is a codec compatibility policy, not a claim that the deployed DragBin
application has been migrated or tested. No ShieldFive code or vectors were
copied; existing DragBin format helpers and historical fixtures are reused.
