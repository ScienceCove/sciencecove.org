# sciencecove.org

The website for Science Cove: verifiable authorship and timestamps for research files.

The site is the static files in `site/`, deployed to GitHub Pages by
`.github/workflows/pages.yml` on every push to `main`.

Preview locally:

```
python3 -m http.server -d site
```

then open http://localhost:8000.

## The verifier

`site/verify/` checks `.cove` files in the browser, as `sci-cove verify` does: a port of
`cove.py`, `records.py`, `sshsig.py`, `timestamps.py` and `verify.py` from
science-cove-python, in plain JavaScript modules with no dependencies or build step.
Post-quantum signatures need a browser with ML-DSA in WebCrypto (Chrome and Edge 155 or
later, so far); others report "couldn't check".

Visitors drop or choose files, or paste links, in any order: works, `.cove` files, or a
Zenodo record (its DOI or link). The page tells them apart by content and pairs each `.cove`
file with the work whose SHA-256 it signs, or else with the work it's named for (which then
fails the file check, as in the CLI). For a link, it looks for the missing half next to it:
the work a `.cove` file is named for, or the `.cove` files beside a work in the same Zenodo
record or GitHub folder. Anything still missing is asked for on that file's row; a `.cove`
file can still be checked without its work. `app.js` is the form, `sources.js` the sorting,
pairing and downloads (no page elements, so the tests use it), `verify.js` the checks.

Chosen files are never uploaded. The page reads only the signer's ORCID record
(`pub.orcid.org`), Bitcoin block headers (`mempool.space`, `blockstream.info`), the links a
visitor gives it, and the listings of the Zenodo record (Zenodo's API) or GitHub folder
(GitHub's API, about 60 requests an hour per visitor) a link is in. arXiv abstract pages and
DOIs are read as the PDF; Zenodo and GitHub file pages as their download links.

The page's address can bring files to check:

- `/?zenodo=10.5281/zenodo.<id>#verify` checks that record at once.
- `/?link=<URL>&link=<URL>#verify` fills in the links, which wait for Verify, so a link
  can't make a visitor's browser download from anywhere by itself.

After a check of files that all came from links, the results start with such a link.

## The object viewer

`/objects/<sha256>` shows a file kept in Software Heritage, but only once its SHA-256 matches.
There is no page there: GitHub Pages answers with `404.html`, which loads
`site/object-viewer.js`. To try it locally, use a server that does the same; `python3 -m
http.server` doesn't.

Software Heritage currently puts a bot check (Anubis) in front of requests from browsers,
so the viewer's own download fails and visitors use its fallback: download the file from
Software Heritage, then choose it. The page checks the hash and shows the PDF only if it
matches.

## Tests

`tests/vectors.json` holds test cases and the results science-cove-python gives for them.
Regenerate it whenever the Python verifier changes, with science-cove-python checked out
next to this repo:

```
uv run --project ../science-cove-python python tests/make_vectors.py ../science-cove-python
```

Then serve the repo root and open `tests/` in a browser; it must say "ALL PASSED". In a
browser without ML-DSA in WebCrypto (Firefox and Safari, so far), the post-quantum cases
show as skipped: run them in Chrome or Edge as well. How the page behaves without ML-DSA is
tested in every browser, by simulating it.

```
python3 -m http.server
```

and open http://localhost:8000/tests/. `tests/works/` has sample files to try on the page at
http://localhost:8000/site/, by choosing them or pasting their links.
