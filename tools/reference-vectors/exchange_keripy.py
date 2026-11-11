"""Generates and checks exchange-message reading vectors from the pinned keripy.

``fixtures/exchange/v1.json`` pins how an ``exn`` is *built*, against signify-ts. This fixture pins
how one is *read*: every case is a signed ``exn`` built with keripy's ``exchange``, parsed by
keripy's ``Parser`` into a real ``Exchanger``, and then split back into its embedded messages with
``cloneMessage``. keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file; run from
the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/exchange_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import json
import pathlib
import sys

from keri import kering
from keri.app import habbing
from keri.core import coring, eventing, parsing, serdering, signing
from keri.core.coring import Pather
from keri.core.counting import Codens, Counter
from keri.peer import exchanging
from keri.vc import proving

from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-11-11"

SALT = b"0123456789abcdef"
DATETIME = "2021-01-01T00:00:00.000000+00:00"
RECIPIENT = "EAKUR-LmLHWMwXTLWQ1QjxHrihBmwwrV2tYaSG7hOrWj"
SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
REGISTRY = "EGK216v1yguLfex4YRFnG7k1sXRjh3OKY7QqzdKsx7df"
PRIOR = "EIflL4H4134zYoRM6ls6Q086RLC_BhfNFh5uk-WxvhsL"


def counter(name, count):
    """Encodes one KERI v1 counter by its code name."""
    return Counter(getattr(Codens, name), count=count, gvrsn=kering.Vrsn_1_0).qb64b


def pathed_group(path, material):
    """Wraps ``material`` in a pathed-material group addressed to ``path``."""
    body = Pather(path=path).qb64b + bytes(material)
    return bytes(counter("PathedMaterialGroup", len(body) // 4) + body)


def attachments_of(message, serder):
    return bytes(message)[len(serder.raw):]


def nested(value):
    """Renders ``cloneMessage``'s nested dictionary of bytes as text."""
    if isinstance(value, dict):
        return {label: nested(inner) for label, inner in value.items()}
    return bytes(value).decode()


class Party:
    """One keripy habitat with an ``Exchanger`` over its own database."""

    def __init__(self, hby):
        self.hby = hby
        self.hab = hby.makeHab(name="sender", isith="1", icount=1, transferable=True)
        self.exc = exchanging.Exchanger(hby=hby, handlers=[])

    def sign(self, serder):
        """Returns the sender's transferable signature group over ``serder``."""
        return attachments_of(self.hab.endorse(serder=serder, last=False, pipelined=False), serder)

    def ingest(self, stream):
        parsing.Parser().parse(ims=bytearray(stream), exc=self.exc)

    def clone(self, said):
        serder, pathed = exchanging.cloneMessage(self.hby, said)
        if serder is None:
            raise AssertionError(f"keripy did not log exchange message {said}")
        return pathed

    def stored_paths(self, said):
        return list(self.hby.db.epath.get(keys=(said,)))


def embed_record(serder, attachment):
    return {"event": serder.raw.decode(), "attachment": bytes(attachment).decode()}


def case(party, name, *, route, payload=None, diger=None, prior=None, modifiers=None, embeds=None, logged=True):
    """Builds, signs, ingests and clones one exchange message.

    ``logged`` is false for a message keripy's ``Serder`` accepts and its ``Exchanger`` then refuses.
    """
    embeds = embeds or {}
    streams = {label: bytes(serder.raw) + bytes(attachment) for label, (serder, attachment) in embeds.items()}
    exn, end = exchanging.exchange(route=route, payload=payload or {}, diger=diger, sender=party.hab.pre,
                                   recipient=RECIPIENT, date=DATETIME, dig=prior, modifiers=modifiers,
                                   embeds=streams)
    signature = party.sign(exn)
    stream = bytes(exn.raw) + signature + bytes(end)
    party.ingest(stream)
    if logged:
        pathed = party.clone(exn.said)
    elif party.hby.db.exns.get(keys=(exn.said,)) is not None:
        raise AssertionError(f"keripy unexpectedly logged {name}")
    else:
        pathed = {}
    ked = exn.ked
    return {
        "name": name,
        "reference_logged": logged,
        "inputs": {
            "route": route,
            "sender": party.hab.pre,
            "recipient": RECIPIENT,
            "datetime": DATETIME,
            "prior": prior,
            "payload": payload,
            "payload_said": diger.qb64 if diger is not None else None,
            "modifiers": modifiers,
            "embeds": [{"label": label, **embed_record(serder, attachment)}
                       for label, (serder, attachment) in embeds.items()],
        },
        "event": exn.raw.decode(),
        "said": exn.said,
        "signature_attachments": signature.decode(),
        "transposed_attachments": bytes(end).decode(),
        "stream": stream.decode(),
        "stream_hex": stream.hex(),
        "fields": {
            "sender": ked["i"],
            "recipient": ked["rp"],
            "prior": ked["p"],
            "datetime": ked["dt"],
            "route": ked["r"],
            "modifiers": ked["q"],
            "attributes": ked["a"],
            "embeds": ked["e"],
        },
        "stored_paths": party.stored_paths(exn.said),
        "cloned": nested(pathed),
        "embedded": [
            {
                "label": label,
                "event": serdering.SerderKERI(sad=ked["e"][label], verify=False).raw.decode()
                if ked["e"][label]["v"].startswith("KERI")
                else serdering.SerderACDC(sad=ked["e"][label], verify=False).raw.decode(),
                "attachment": nested(pathed.get(label, b"")),
            }
            for label in ked["e"] if label != "d"
        ],
    }


def pathed_case(party, name, exn, signature, groups, rust_outcome):
    """Records what ``cloneMessage`` makes of hand-built pathed groups behind a valid message."""
    stream = bytes(exn.raw) + signature + b"".join(groups)
    party.ingest(stream)
    try:
        cloned = nested(party.clone(exn.said))
        error = None
    except Exception as failure:  # noqa: BLE001 - the error class is the datum being recorded
        cloned = None
        error = type(failure).__name__
    return {
        "name": name,
        "event": exn.raw.decode(),
        "pathed_groups": [group.decode() for group in groups],
        "stream": stream.decode(),
        "stored_paths": party.stored_paths(exn.said),
        "reference_cloned": cloned,
        "reference_error_category": error,
        "rust_outcome": rust_outcome,
    }


def rejected_case(name, raw, rust_error_category):
    try:
        serdering.SerderKERI(raw=raw)
    except Exception as error:  # noqa: BLE001 - the error class is the datum being recorded
        return {
            "name": name,
            "event": raw.decode(),
            "reference_error_category": type(error).__name__,
            "reference_error_cause": str(error.__cause__),
            "rust_error_category": rust_error_category,
        }
    raise AssertionError(f"reference unexpectedly accepted rejected case {name}")


def dump(ked):
    """Serializes ``ked`` with a correct size and whatever SAID it already carries."""
    raw = json.dumps(ked, separators=(",", ":"), ensure_ascii=False).encode()
    version = coring.versify(version=coring.Version, kind=coring.Kinds.json, size=len(raw))
    return json.dumps({**ked, "v": version}, separators=(",", ":"), ensure_ascii=False).encode()


def main():
    with habbing.openHby(name="exchange", salt=signing.Salter(raw=SALT).qb64, temp=True) as hby:
        party = Party(hby)
        hab = party.hab

        # The sender's own inception with its controller signature, as a multisig proposal embeds it.
        icp = hab.kever.serder
        icp_message = hab.makeOwnInception()
        icp_attachment = attachments_of(icp_message, icp)

        # An anchoring interaction, pipelined, as a log replay writes it.
        anchor = dict(i=REGISTRY, s="0", d=REGISTRY)
        ixn_message = hab.interact(data=[anchor])
        ixn = serdering.SerderKERI(raw=bytes(ixn_message))
        ixn_signature = attachments_of(ixn_message, ixn)
        ixn_attachment = bytes(counter("AttachmentGroup", len(ixn_signature) // 4)) + ixn_signature

        # A credential and its issuance event, attached the way an IPEX grant carries them.
        acdc = proving.credential(schema=SCHEMA, issuer=hab.pre, recipient=RECIPIENT, status=REGISTRY,
                                  data={"dt": DATETIME, "LEI": "254900OPPU84GM83MG36"})
        acdc_attachment = bytes(counter("SealSourceTriples", 1) + coring.Prefixer(qb64=REGISTRY).qb64b
                                + coring.Seqner(sn=0).qb64b + coring.Saider(qb64=acdc.said).qb64b)
        iss = eventing.interact(pre=hab.pre, dig=ixn.said, sn=2, data=[dict(i=acdc.said, s="0", d=acdc.said)])
        seal_couple = bytes(counter("SealSourceCouples", 1) + coring.Seqner(sn=1).qb64b
                            + coring.Saider(qb64=ixn.said).qb64b)
        iss_attachment = bytes(counter("AttachmentGroup", len(seal_couple) // 4)) + seal_couple

        payload_diger = coring.Diger(ser=b'{"m":"a payload kept elsewhere"}', code=coring.MtrDex.Blake3_256)

        cases = [
            case(party, "no_embeds", route="/ipex/apply", payload={"m": "", "s": SCHEMA}),
            case(party, "prior_and_modifiers", route="/ipex/offer", payload={"m": "offered"}, prior=PRIOR,
                 modifiers={"pre": hab.pre, "sn": "1"}),
            case(party, "attributes_are_a_said", route="/ipex/agree", diger=payload_diger, logged=False),
            case(party, "one_embed_with_signature", route="/multisig/icp",
                 payload={"gid": hab.pre, "smids": [hab.pre], "rmids": [hab.pre]},
                 embeds={"icp": (icp, icp_attachment)}),
            case(party, "grant_with_three_embeds", route="/ipex/grant", payload={"m": ""},
                 embeds={"acdc": (acdc, acdc_attachment), "iss": (iss, iss_attachment),
                         "anc": (ixn, ixn_attachment)}),
            case(party, "one_embed_of_two_has_attachments", route="/multisig/ixn", payload={"gid": hab.pre},
                 embeds={"icp": (icp, b""), "ixn": (ixn, ixn_signature)}),
        ]

        # Hand-built pathed groups behind one valid message, to pin keripy's reading of each.
        exn, end = exchanging.exchange(route="/multisig/icp", payload={"gid": hab.pre}, sender=hab.pre,
                                       recipient=RECIPIENT, date=DATETIME,
                                       embeds={"icp": bytes(icp.raw) + icp_attachment})
        signature = party.sign(exn)
        second = bytes(counter("ControllerIdxSigs", 0))
        pathed_cases = [
            pathed_case(party, "path_outside_the_embeds", exn, signature,
                        [bytes(end), pathed_group(["a", "gid"], icp_attachment)], "ignored"),
            pathed_case(party, "path_is_the_embeds_block", exn, signature,
                        [pathed_group(["e"], icp_attachment)], "ignored"),
            pathed_case(party, "label_not_embedded", exn, signature,
                        [bytes(end), pathed_group(["e", "rot"], icp_attachment)], "UnknownEmbedLabel"),
            pathed_case(party, "path_below_an_embed", exn, signature,
                        [pathed_group(["e", "icp", "a"], icp_attachment)], "NestedEmbedPath"),
            pathed_case(party, "label_addressed_twice", exn, signature,
                        [bytes(end), pathed_group(["e", "icp"], second)], "last group wins"),
        ]

        ked = dict(exn.ked)
        tampered = dict(ked, r="/multisig/rot")
        without_recipient = {label: value for label, value in ked.items() if label != "rp"}
        _, without_recipient = coring.Saider.saidify(sad=dict(without_recipient, d=""))
        extra = dict(ked, x="")
        _, extra = coring.Saider.saidify(sad=dict(extra, d=""))
        reordered = {label: ked[label] for label in ("v", "t", "d", "i", "rp", "p", "r", "dt", "q", "a", "e")}
        _, reordered = coring.Saider.saidify(sad=dict(reordered, d=""))
        rejected = [
            rejected_case("said_does_not_match", dump(tampered), "Said"),
            rejected_case("recipient_field_missing", dump(without_recipient), "UnexpectedFieldLayout"),
            rejected_case("extra_field", dump(extra), "UnexpectedFieldLayout"),
            rejected_case("fields_out_of_order", dump(reordered), "UnexpectedFieldLayout"),
        ]

        fixture = {
            "schema_version": 1,
            "upstream": "https://github.com/WebOfTrust/keripy.git",
            "reference_sha": REFERENCE_SHA,
            "reference_version": REFERENCE_VERSION,
            "generated_on": GENERATED_ON,
            "sources": ["src/keri/peer/exchanging.py", "src/keri/core/parsing.py", "src/keri/core/serdering.py",
                        "src/keri/core/coring.py"],
            "material": {
                "salt": SALT.decode(),
                "sender": hab.pre,
                "recipient": RECIPIENT,
                "datetime": DATETIME,
                "inception": icp.raw.decode(),
                "interaction": ixn.raw.decode(),
                "credential": acdc.raw.decode(),
                "issuance": iss.raw.decode(),
            },
            "cases": cases,
            "pathed_cases": pathed_cases,
            "rejected_cases": rejected,
        }

    output = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "exchange-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("exchange-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
