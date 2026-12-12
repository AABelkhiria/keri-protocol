# KERI witness and receipt attachment reference vectors (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-08-19
- Sources: `src/keri/core/eventing.py` (`messagize`), `src/keri/core/coring.py` (`NonTransDex`)
- Binary fields: `raw_hex` is the lowercase hexadecimal UTF-8 encoding of the exact message bytes;
  `raw` is the same bytes as text and the two are cross-checked on load. Each case also records the
  `event` and `attachments` halves separately, and the Rust test asserts they reassemble.

## Why keripy and not signify-ts

signify-ts cannot emit witness indexed-signature groups or non-transferable receipt couples: its
guards translate Python's `code not in NonTransDex` into a JavaScript `in`, which tests property
*keys*, so every signature carrying a verifier is rejected, and both paths write the controller
counter anyway. `fixtures/attachment/README.md` records all three attempts throwing. keripy's codex
`__iter__` yields the code values (`B`, `1AAA`, `1AAC`, `1AAI`), so its guard works: the witness
group is introduced by `-B` (`WitnessIdxSigs`), the receipt group by `-C`
(`NonTransReceiptCouples`), and a transferable key is rejected with a `ValueError`.

## Generation

keripy is pinned in `tools/reference-vectors/pyproject.toml` and locked in `uv.lock` beside it.
From the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/attachment_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/attachment_keripy.py --check   # verify determinism
```

If pysodium cannot find libsodium, set `DYLD_LIBRARY_PATH=/opt/homebrew/lib` or your equivalent.

## Contents

Deterministic inputs: the event and controller signature are the pinned pair from
`fixtures/attachment/v1.json`; the two witness signers are non-transferable Ed25519 (`B` prefixes)
from the seed byte sequences `0..31` and `32..63` (recorded as `witness_seeds_hex`). Ed25519
signing is deterministic, so `--check` needs nothing more.

`cases` records nine complete messages:

- `witness_only` and `two_witnesses` show the witness counter (`-BAB`, `-BAC`) tracking the count.
- `controller_and_witness` shows a controller group followed by a witness group.
- `witness_pipelined` and `receipt_pipelined` prefix the stream with an attached-material quadlet
  count (`-VAX`, `-VAi`).
- `receipt_couple` and `two_receipt_couples` show the receipt counter (`-CAB`, `-CAC`) and the
  verfer+signature couples.
- `controller_witness_receipt` pins the group order when all three kinds are present:
  controller, then witness, then receipt couples.
- `seal_event_controller_and_witness` pins a sealed controller group followed by a witness group.

`rejected_cases` records keripy refusing a transferable key in either path (`ValueError`,
"Attempt to use tranferable prefix=…" — the upstream misspelling is verbatim) and an unsigned
message.

`reference_facts` records `"B" in NonTransDex` evaluating `true` in Python — the same expression
whose JavaScript translation is pinned `false` in `fixtures/attachment/v1.json` — plus the
codex values and the two counter codes.

Rust tests consume the checked-in fixture and require neither Python nor network access.
