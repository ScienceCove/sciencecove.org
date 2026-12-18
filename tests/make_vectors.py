"""Write tests/vectors.json: test cases, with the results science-cove-python gives for them.

The browser verifier (site/verify/) must give exactly the same results; tests/index.html
checks that. Run from this repo, with a checkout of science-cove-python next to it:

    uv run --project ../science-cove-python python tests/make_vectors.py ../science-cove-python

Needs no network: the ORCID bios and Bitcoin headers are fixed inputs.
"""

import base64
import json
import sys
from datetime import timedelta
from pathlib import Path

PYTHON_REPO = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(PYTHON_REPO / "tests"))

from conftest import _unconfirmed  # noqa: E402  (the test helper that removes confirmations)
from test_sshsig import CASES as SSHSIG_CASES  # noqa: E402

import httpx  # noqa: E402

import scicove.cli  # noqa: E402
from scicove import orcid as orcid_module  # noqa: E402
from scicove import sshsig  # noqa: E402
from scicove.cove import parse_cove  # noqa: E402
from scicove.errors import ScienceCoveError  # noqa: E402
from scicove.keys import fingerprint  # noqa: E402
from scicove.records import file_sha256  # noqa: E402
from scicove.signing import signature_public_key  # noqa: E402
from scicove.timestamps import Block  # noqa: E402
from scicove.find import Pair  # noqa: E402
from scicove.orcid import UNREADABLE, listed_keys  # noqa: E402
from scicove.verify import Bio, needs, verify  # noqa: E402

VECTORS = PYTHON_REPO / "tests" / "vectors"
WORKS = VECTORS / "works"
ORCID = "0000-0002-1825-0097"
PAPER, REVIEW = WORKS / "paper.txt", WORKS / "review.txt"
PAPER_COVE = (WORKS / f"paper.txt.{ORCID}.cove").read_bytes()
REVIEW_COVE = (WORKS / f"review.txt.{ORCID}.cove").read_bytes()
KEY_STATEMENT = next((VECTORS / "keys").glob("*/key-statement.cove")).read_bytes()
RECORDED = json.loads((VECTORS / "blocks.json").read_text())
SOURCES = ("mempool.space", "blockstream.info")


def block(height: int, recorded_as: int | None = None) -> Block:
    """The recorded header for ``recorded_as`` (default ``height``), labelled ``height``."""
    b = RECORDED[str(recorded_as or height)]
    return Block.check(height, b["hash"], bytes.fromhex(b["header"]), SOURCES)


def key_of(cove: bytes) -> str:
    return fingerprint(signature_public_key(parse_cove(cove).signature))


BIO = Bio({key_of(PAPER_COVE): None, key_of(REVIEW_COVE): None}, "Josiah Carberry")
CASES: list[dict[str, object]] = []


def case(
    name: str,
    work: str,
    cove: bytes,
    bio: Bio | None = BIO,
    blocks: dict[int, Block | None] | None = None,
) -> None:
    """Record a case. ``blocks`` defaults to every block the proof names, as recorded."""
    if blocks is None:
        blocks = {height: block(height) for height in needs(cove).blocks}
    report = verify(work, cove, bio, blocks)
    CASES.append(
        {
            "name": name,
            "work_sha256": work,
            "cove": base64.b64encode(cove).decode(),
            "bio": None
            if bio is None
            else {"keys": dict(bio.keys), "name": bio.name, "problem": bio.problem},
            "blocks": {
                str(h): None
                if b is None
                else {"height": b.height, "hash": b.hash, "header": b.header.serialize().hex()}
                for h, b in blocks.items()
            },
            "expected": {
                "result": str(report.result),
                "checks": [
                    {
                        "name": c.name,
                        "outcome": str(c.outcome),
                        "summary": c.summary,
                        "details": list(c.details),
                    }
                    for c in report.checks
                ],
            },
            # What the CLI's one-line summary says about the signer.
            "by": None
            if report.orcid is None
            else scicove.cli._by(
                scicove.cli._Checked(Pair(Path("work"), Path("cove"), work), report, bio, False)
            ),
        }
    )


paper, review = file_sha256(PAPER), file_sha256(REVIEW)
parsed = parse_cove(PAPER_COVE)
heights = needs(PAPER_COVE).blocks
first_time = verify(paper, PAPER_COVE, BIO, {h: block(h) for h in heights}).block.time  # type: ignore[union-attr]


def replaced_at(delta: timedelta) -> Bio:
    when = (first_time + delta).strftime("%Y-%m-%dT%H:%M:%SZ")
    return Bio({key_of(PAPER_COVE): when}, "Josiah Carberry")


case("valid", paper, PAPER_COVE)
case("post-quantum reply", review, REVIEW_COVE)
case("a different file", review, PAPER_COVE)
case("not timestamped yet", paper, parsed.statement + parsed.signature)
case("pending", paper, _unconfirmed(PAPER_COVE))
case("key not in the bio", paper, PAPER_COVE, Bio({}, "Josiah Carberry"))
case("bio without a name", paper, PAPER_COVE, Bio(BIO.keys, None))
case("ORCID unreachable", paper, PAPER_COVE, None)
case(
    "ORCID record deactivated",
    paper,
    PAPER_COVE,
    Bio({}, problem=f"ORCID record {ORCID} is deactivated"),
)
case("pending, key active", paper, _unconfirmed(PAPER_COVE), BIO)
case(
    "pending, key replaced",
    paper,
    _unconfirmed(PAPER_COVE),
    Bio({key_of(PAPER_COVE): "2026-12-01T00:00:00Z"}, "Josiah Carberry"),
)
case("name pretending to be someone", paper, PAPER_COVE, Bio(BIO.keys, 'Ada" 0000-0001-5000-0007 "Ada'))
case("name with a backslash before a quote", paper, PAPER_COVE, Bio(BIO.keys, 'Ada\\" 0000-0001-5000-0007 "Ada'))
case("name with lookalike quotes", paper, PAPER_COVE, Bio(BIO.keys, "Ada\uff02 and \u201cGrace\u201d"))
case("very long name", paper, PAPER_COVE, Bio(BIO.keys, "Josiah \U0001d4d2" * 30))
case("blocks not fetched", paper, PAPER_COVE, blocks={h: None for h in heights})
case("key replaced a day later", paper, PAPER_COVE, replaced_at(timedelta(days=1)))
case("key replaced an hour later", paper, PAPER_COVE, replaced_at(timedelta(hours=1)))
case("key replaced a day before", paper, PAPER_COVE, replaced_at(timedelta(days=-1)))
case("replaced time not a real time", paper, PAPER_COVE, Bio({key_of(PAPER_COVE): "2026-13-01T00:00:00Z"}))
case("key mentioned outside a key line", paper, PAPER_COVE, Bio({key_of(PAPER_COVE): UNREADABLE}, "Josiah Carberry"))
case("key mentioned outside a key line, pending", paper, _unconfirmed(PAPER_COVE), Bio({key_of(PAPER_COVE): UNREADABLE}, "Josiah Carberry"))
if len(heights) > 1:
    later = {h: (None if h == heights[0] else block(h)) for h in heights}
    later_time = block(heights[1]).time
    when = (later_time - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    case(
        "an earlier block not fetched",
        paper,
        PAPER_COVE,
        Bio({key_of(PAPER_COVE): when}, "Josiah Carberry"),
        later,
    )
others = [int(h) for h in RECORDED if int(h) not in heights]
case("the wrong block", paper, PAPER_COVE, blocks={heights[0]: block(heights[0], others[0])})
tampered = parsed.statement.replace(paper.encode(), review.encode())
case("record changed after signing", review, tampered + parsed.signature)
review_proof = parse_cove(REVIEW_COVE).proof
assert review_proof is not None
armored = base64.b64encode(review_proof)
proof_block = (
    b"-----BEGIN OPENTIMESTAMPS PROOF-----\n"
    + b"".join(armored[i : i + 70] + b"\n" for i in range(0, len(armored), 70))
    + b"-----END OPENTIMESTAMPS PROOF-----\n"
)
case("a proof of something else", paper, parsed.statement + parsed.signature + proof_block)
case("junk", paper, b"junk")
case("Windows line endings", paper, PAPER_COVE.replace(b"\n", b"\r\n"))
case("a stray carriage return", paper, PAPER_COVE.replace(b"\n", b"\r", 1))
case("a key statement, not a work record", paper, KEY_STATEMENT)
signature_lines = parsed.signature.split(b"\n")
body = b"".join(signature_lines[1:-2])
rewrapped = (
    b"-----BEGIN SSH SIGNATURE-----\n"
    + b"".join(body[i : i + 64] + b"\n" for i in range(0, len(body), 64))
    + b"-----END SSH SIGNATURE-----\n"
)
case("signature wrapped at 64 columns", paper, parsed.statement + rewrapped)
case("empty", paper, b"")

# Hints: lines after a record's core fields (records.py). The test key's signature covers the
# record without them, so the signature fails; the file check must still show each hint, and
# every malformed or misplaced one must make the record invalid with the same message.
unsigned = parsed.signature  # signs parsed.statement, not these
review_parsed = parse_cove(REVIEW_COVE)
HINTED = {
    "hints: known, malformed and unknown": parsed.statement
    + b"content-doi: 10.5281/zenodo.123\nin-reply-to-doi: Not a DOI\nzz-future: x  y ~\n",
    "hints: a reply with its DOI": review_parsed.statement
    + b"in-reply-to-doi: 10.64898/2026.12.12.773582\n",
    "hints: uppercase in a known DOI": parsed.statement + b"content-doi: 10.5281/Zenodo.1\n",
    "hints: DOIs with encoded characters": parsed.statement
    + b"content-doi: 10.26321/%c3%a1.guti%c3%a9rrez.zarza.02.2018.03\nin-reply-to-doi: 10.1/a%25b%20c\n",
    "hint: DOI with uppercase hex": parsed.statement + b"content-doi: 10.1/%C3%A1\n",
    "hint: DOI encoding ASCII": parsed.statement + b"content-doi: 10.1/%41\n",
    "hint: DOI with half a character": parsed.statement + b"content-doi: 10.1/%c3\n",
    "hint: DOI with an overlong encoding": parsed.statement + b"content-doi: 10.1/%c0%af\n",
    "hint: DOI with a surrogate": parsed.statement + b"content-doi: 10.1/%ed%a0%80\n",
    "hint: uppercase name": parsed.statement + b"Title: x\n",
    "hint: trailing space": parsed.statement + b"title: x \n",
    "hint: no space after the colon": parsed.statement + b"title:x\n",
    "hint: empty value": parsed.statement + b"title: \n",
    "hint: name with a double hyphen": parsed.statement + b"ti--tle: x\n",
    "hint: second of two malformed": parsed.statement + b"a: x\nB: x\n",
    "hints: in any order": parsed.statement + b"zz-future: x\ncontent-doi: 10.5281/zenodo.123\n",
    "hints: repeated": parsed.statement + b"a: x\na: y\n",
    "hints: repeated, not next to each other": parsed.statement + b"a: x\nb: x\na: y\n",
    "hint: a core field after a hint": parsed.statement + f"a: x\nin-reply-to-sha256: {paper}\n".encode(),
    "hint: a core field repeated": review_parsed.statement + f"in-reply-to-sha256: {paper}\n".encode(),
    "hint: a malformed core field": parsed.statement + b"in-reply-to-sha256: x\n",
    "record version 2": parsed.statement.replace(b"record: 1", b"record: 2"),
    "record version 01": parsed.statement.replace(b"record: 1", b"record: 01"),
}
for name, statement in HINTED.items():
    work = review if b"in-reply-to-sha256" in statement.split(b"\n")[3] else paper
    case(name, work, statement + (review_parsed.signature if work == review else unsigned))

signatures = []
for c in SSHSIG_CASES:
    try:
        expected: object = sshsig.verify(c.data, c.signature, c.namespace, c.public_key)
    except ScienceCoveError as e:
        expected = f"error: {e}"
    signatures.append(
        {
            "name": c.name,
            "data": base64.b64encode(c.data).decode(),
            "signature": base64.b64encode(c.signature).decode(),
            "namespace": c.namespace,
            "public_key": c.public_key,
            "expected": expected,
        }
    )

# Bio key lists, as listed_keys reads them.
K1, K2 = "SHA256:" + "A" * 43, "SHA256:" + "B" * 43
T1, T2, T3 = "2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z", "2026-09-01T00:00:00Z"
BIOS = [
    "",
    f"Science Cove keys (newest first):\n{K1} adopted {T1}, active\n",
    f"{K2} adopted {T2}, active\n{K1} adopted {T1}, replaced {T2}\n",
    f"{K1} adopted {T1}, active\n{K1} adopted {T1}, replaced {T3}\n",  # new list above old
    f"{K1} adopted {T1}, replaced {T3}\n{K1} adopted {T1}, active\n",
    f"{K1} adopted {T1}, replaced {T3}\n{K1} adopted {T1}, replaced {T2}\n",
    f"{K1} adopted {T1}, replaced {T2}\n{K1} adopted {T1}, replaced {T3}\n",
    f"{K1} adopted 2026-1-1T00:00:00Z, active\n{K2} adopted {T1}, replaced soon\n",
    f"My keys: {K1} adopted {T1}, active. Old: {K2} adopted {T1}, replaced {T2}.",
    f"{K1} adopted {T1},  active\nsha256:{'a' * 43} adopted {T1}, active\n",
    # Copying can change the spacing (both verifiers must agree):
    f"{K1}\u00a0adopted {T1},\nreplaced {T2}\r\n{K2}\tadopted {T2},active",
    f"{K1}\u3000adopted {T1},   active\n{K2}\u200badopted {T2}, active",
    f"{K1[:30]}\n{K1[30:]} adopted {T1}, repl\naced 2026-06-01\nT00:00:00Z",  # wrapped anywhere
    f"{K1} adopted {T1}, Active\n{K2.lower()} adopted {T1}, active",  # other changes aren't
    # A key mentioned outside a well-formed line is unreadable, never active:
    f"{K1} adopted {T1}, replacd {T2}\n{K1} adopted {T1}, active\n{K2} adopted {T1}, active",
    f"{K1} adopted {T1}, active\nsha256:{K1[7:]} revoked\nMy old key {K2} adopted {T1}, active",
    f"{K1} adopted {T1}, replaced 2026-06-01\n{K1} adopted {T1}, active",
    f"{K1}\ufeffadopted {T1},\x85active\n{K2}\x1cadopted {T1},\u2028active",  # JS or Python only
]
key_lists = [{"bio": bio, "expected": listed_keys(bio)} for bio in BIOS]


# ORCID's replies to /person, and what the CLI makes of each (_bio): a Bio, or None.
def orcid_reply(status: int, body: object = None, location: str | None = None) -> dict[str, object]:
    text = body if isinstance(body, str) else json.dumps(body) if body is not None else ""
    headers = {"location": location} if location else {}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text=text, headers=headers)

    real = httpx.Client

    class Mocked(real):  # type: ignore[misc, valid-type]
        def __init__(self, *args: object, **kwargs: object) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)  # type: ignore[arg-type]

    orcid_module.httpx.Client = Mocked  # type: ignore[misc]
    try:
        bio = scicove.cli._bio(ORCID)
    finally:
        orcid_module.httpx.Client = real  # type: ignore[misc]
    return {
        "status": status,
        "body": text,
        # The browser follows a redirect; it sees where it ended up.
        "redirected_to": location,
        "expected": None
        if bio is None
        else {"keys": dict(bio.keys), "name": bio.name, "problem": bio.problem},
    }


PERSON = {
    "name": {"given-names": {"value": "Josiah"}, "family-name": {"value": "Carberry"}},
    "biography": {"content": BIOS[2]},
}
orcid_replies = [
    orcid_reply(200, PERSON),
    orcid_reply(200, {**PERSON, "name": {**PERSON["name"], "credit-name": {"value": "J. C."}}}),
    orcid_reply(200, {"name": None, "biography": None}),
    orcid_reply(200, {}),
    orcid_reply(200, "not json"),
    orcid_reply(404, {"error-code": 9016}),
    orcid_reply(404, {"error-code": 9041}),
    orcid_reply(404, "not json"),
    orcid_reply(301, "", "https://pub.orcid.org/v3.0/0000-0003-3188-6273/person"),
    orcid_reply(301, "", "https://pub.orcid.org/v3.0/somewhere"),
    orcid_reply(409, {"error-code": 9044}),
    orcid_reply(409, {"error-code": 9018}),
    orcid_reply(409, {"error-code": 1}),
    orcid_reply(500, ""),
    orcid_reply(503, {"error-code": 9044}),
]

out = Path(__file__).with_name("vectors.json")
out.write_text(
    json.dumps(
        {
            "verify": CASES,
            "sshsig": signatures,
            "key_lists": key_lists,
            "orcid_replies": orcid_replies,
        },
        indent=1,
    )
    + "\n"
)
print(
    f"wrote {len(CASES)} verify, {len(signatures)} signature, {len(key_lists)} key list and "
    f"{len(orcid_replies)} ORCID reply cases to {out}"
)

# The sample works, to try the page by hand. Signed with a test-only key that isn't in any
# ORCID bio, so the page says "invalid: not listed" for the key and checks everything else.
samples = Path(__file__).with_name("works")
samples.mkdir(exist_ok=True)
for path in (PAPER, REVIEW, *WORKS.glob("*.cove")):
    (samples / path.name).write_bytes(path.read_bytes())
print(f"copied the sample works to {samples}")
