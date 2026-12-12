# KERI CESR attachment reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-19
- Sources: `src/keri/core/eventing.ts`, `src/keri/core/utils.ts`, `test/core/eventing.test.ts`
- Binary fields: `raw_hex` is the lowercase hexadecimal UTF-8 encoding of the exact message bytes;
  `raw` is the same bytes as text and the two are cross-checked on load. Each case also records the
  `event` and `attachments` halves separately, and the Rust test asserts they reassemble.

Generate and verify from the repository root:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/attachment.mjs --write   # regenerate
node tools/reference-vectors/attachment.mjs --check   # verify determinism
```

## Contents

`cases` records seven complete messages — a serialized event followed by its CESR attachment
stream:

- `pinned_controller_signature` and `pinned_seal_event` are the two the pinned
  `test/core/eventing.test.ts` asserts verbatim, using the seed, event, and signature that test
  uses.
- `pipelined` prefixes the stream with an attached-material quadlet count (`-VAX`).
- `two_signatures` shows the controller counter tracking the signature count.
- `seal_last` uses the transferable last-establishment group (`-HAB`), which names only the
  identifier.
- `seal_event_at_sequence_one` seals against a non-zero position.
- `seal_event_pipelined` combines a seal with pipelining.

`seal_sources` records the two standalone serializers from `utils.ts`: `serializeACDCAttachment`,
a seal-source **triple** (`-IAB`, identifier + sequence + digest, unframed), and
`serializeIssExnAttachment`, a seal-source **couple** (`-GAB`, sequence + digest, pipelined). The
reference bakes the framing choice into the two function names; Rust makes it an argument, so the
other two combinations are expressible too.

## Reference defects recorded as safe Rust divergences

- **The witness and receipt paths cannot be reached.** Both guard with
  `!(verfer.code in NonTransDex)`, but `in` tests property *keys* (names like `Ed25519N`), not the
  code values `B`, `1AAA`, `1AAC`, `1AAI`. The fixture records `"B" in NonTransDex` as `false`, so
  any signature carrying a verifier, which a `Signer` always attaches, is rejected as transferable:
  all three attempts throw, **including the one with a genuinely non-transferable key**. Both paths
  also write `ControllerIdxSigs` instead of the witness or receipt-couple counter, so a peer would
  misparse anything that got through. Both group kinds are verified against keripy instead; see
  `fixtures/attachment-keripy/`.
- **Seal sequence numbers are read as decimal.** The seal's `s` field is parsed with `parseInt`,
  but KERI sequence numbers are hexadecimal: hex `a` (ten) becomes `NaN` and encodes **identically
  to zero**, and hex `10` (sixteen) encodes as ten, so the seal silently references the wrong
  event. Rust's seal takes a typed sequence number.
- **An unknown seal tag is silently dropped.** Anything but the two known tags falls through, so a
  misspelled tag yields a message with no seal; the fixture records attachments starting at `-AAB`
  with no `-FAB` group. Rust's seal is an enum.

Rust tests consume the checked-in fixture and require neither Node nor network access.
