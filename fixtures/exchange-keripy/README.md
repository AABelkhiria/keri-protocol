# Exchange message reading reference vectors (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-11-11
- Sources: `src/keri/peer/exchanging.py` (`exchange`, `Exchanger.processEvent`, `cloneMessage`),
  `src/keri/core/parsing.py` (`Parser`), `src/keri/core/serdering.py` (`SerderKERI`),
  `src/keri/core/coring.py` (`Pather`)
- Binary fields: `stream_hex` is the lowercase hexadecimal UTF-8 encoding of the exact stream bytes;
  `stream` is the same bytes as text. Every signature, prefix and SAID is canonical unpadded
  URL-safe Base64 as keripy prints it.

## Why keripy

`fixtures/exchange/v1.json` pins how an `exn` is built, against signify-ts, which never reads one:
KERIA does that for it. keripy's `Exchanger` is what receives exchange messages, so it is the
reference for `ExchangeMessage::from_serialized` and `ExchangeMessage::embedded`.

## Generation

keripy is pinned by commit in `tools/reference-vectors/pyproject.toml` and locked, with hashes, in
`uv.lock` beside it. From the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/exchange_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/exchange_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH=/opt/homebrew/lib` (or your libsodium location) if pysodium cannot find
libsodium on its own.

## Contents

Deterministic inputs: the sender is a keripy habitat made from the salt `0123456789abcdef` in a
temporary keystore, with one key and a threshold of one; the recipient, schema, registry and prior
identifiers are fixed text; every datetime is `2021-01-01T00:00:00.000000+00:00`. Ed25519 signing
is deterministic, so `--check` needs nothing more. `material` records the sender's inception and
interaction events, a credential and an issuance event, which the cases embed.

`cases` records six signed messages. Each was built with `exchange`, signed by the sender with a
transferable signature group (`-F`), followed by the transposed attachments `exchange` returned,
and fed through `Parser` into an `Exchanger` over the sender's own database. Then `cloneMessage`
split it again.

- `inputs`: what `exchange` was called with, each embed as its message and its attachments.
- `event`, `said`, `signature_attachments`, `transposed_attachments`, `stream`: what went on the wire.
- `fields`: the message's fields as keripy's `Serder` reads them.
- `stored_paths`: each pathed material group as the parser handed it over and the exchanger stored
  it, path first.
- `cloned`: `cloneMessage`'s result, the attachments per embed label.
- `embedded`: each embedded message re-serialized from the `e` block, with those attachments.
- `reference_logged`: false for `attributes_are_a_said`. keripy's `Serder` accepts an `a` field
  holding a SAID, and its `Exchanger` then refuses the message without an ESSR attachment whose
  digest that SAID is. The case pins the reading; the refusal belongs to whoever processes it.

The cases cover a message with no embeds, one naming a prior message with route modifiers, one
embed with a controller signature, a credential grant with three embeds (`-I` on the credential,
pipelined `-G` on the issuance, a pipelined signature on the anchor), and two embeds of which only
one has attachments.

`pathed_cases` records five hand-built sets of pathed material behind one valid, signed message.
keripy logs all five; `reference_cloned` is what `cloneMessage` then returns, and `rust_outcome` is
what the Rust reader does with the same groups.

| Case | keripy | Rust |
|---|---|---|
| `path_outside_the_embeds` | ignores the group | ignores it |
| `path_is_the_embeds_block` | ignores the group | ignores it |
| `label_addressed_twice` | the later group replaces the earlier | the same |
| `label_not_embedded` | returns attachments for an embed the message does not carry | `UnknownEmbedLabel` |
| `path_below_an_embed` | returns a nested dictionary where callers expect bytes | `NestedEmbedPath` |

The last two are refused because nothing can use them: the attachments authorise a message that is
not there, or address a field inside one that no parser reads attachments for.

One keripy behaviour is recorded here rather than as a case: `Pather.startswith` compares path
text, so `-ex-icp` counts as lying under `-e`, and `cloneMessage` then reports attachments for an
embed `icp` that the path never named. The Rust reader compares path components.

`rejected_cases` records four messages `SerderKERI` refuses: a SAID that does not match, a missing
`rp` field, an extra field, and fields out of order. `reference_error_cause` is the failure keripy
wrapped. keripy `1.2.14` accepts an `exn` that lacks only `rp`; this fixture follows `1.3.6`, which
does not.

Rust tests consume the checked-in fixture and require neither Python nor network access.
