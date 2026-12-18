// Runs tests/vectors.json through the browser verifier and compares every result with
// science-cove-python's. Open tests/index.html from a local server at the repo root.

import { CantCheckError, fromBase64, fromHex, toHex } from "../site/verify/bytes.js";
import { checkBlock, ripemd160 } from "../site/verify/ots.js";
import { verify as verifySignature } from "../site/verify/sshsig.js";
import { summary } from "../site/verify/app.js";
import {
  InputError,
  classify,
  coveCandidates,
  coveName,
  downloadUrl,
  fileName,
  githubFolder,
  pair,
  readFile,
  readResponse,
  siblingUrl,
  zenodoRecord,
  zenodoRecordOfFile,
} from "../site/verify/sources.js";
import { bioFromResponse, listedKeys } from "../site/verify/fetch.js";
import { byline, verify } from "../site/verify/verify.js";

const SOURCES = ["mempool.space", "blockstream.info"];
const results = [];
// ok: true, false, or SKIP for a case this browser can't run.
const SKIP = "skip";
const record = (group, name, ok, detail = "") => results.push({ group, name, ok, detail });
const NO_ML_DSA = "skipped: this browser has no ML-DSA; recent Chrome and Edge run these";

/** Whether this browser checks ML-DSA: the valid hybrid signature, checked for real. */
async function hasMlDsa(signatureVectors) {
  const c = signatureVectors.find((v) => v.name === "mldsa44-ed25519: valid");
  try {
    await verifySignature(fromBase64(c.data), fromBase64(c.signature), c.namespace, c.public_key);
    return true;
  } catch (e) {
    if (e instanceof CantCheckError) return false;
    throw e;
  }
}

/** A verify vector's ORCID bio and blocks, as verify() takes them. */
async function inputs(c) {
  const bio = c.bio && {
    keys: new Map(Object.entries(c.bio.keys)),
    name: c.bio.name,
    problem: c.bio.problem,
  };
  const blocks = new Map();
  for (const [height, b] of Object.entries(c.blocks)) {
    blocks.set(Number(height), b && (await checkBlock(b.height, b.hash, fromHex(b.header), SOURCES)));
  }
  return { bio, blocks };
}

async function verifyCases(cases, mlDsa) {
  for (const c of cases) {
    const { bio, blocks } = await inputs(c);
    const report = await verify(c.work_sha256, fromBase64(c.cove), bio, blocks);
    const actual = { result: report.result, checks: report.checks };
    const signature = report.checks.find((check) => check.name === "signature");
    if (!mlDsa && signature.outcome === "couldn't check" && signature.summary.includes("ML-DSA")) {
      record("verify", c.name, SKIP, NO_ML_DSA);
      record("byline", c.name, SKIP, NO_ML_DSA);
      continue;
    }
    const ok = JSON.stringify(actual) === JSON.stringify(c.expected);
    record("verify", c.name, ok, ok ? "" : diff(c.expected, actual));
    const by = report.orcid ? await byline(report, bio) : null;
    record("byline", c.name, by === c.by, `python: ${c.by}\nbrowser: ${by}`);
  }
}

function diff(expected, actual) {
  const lines = [];
  if (expected.result !== actual.result) lines.push(`result: ${expected.result} ≠ ${actual.result}`);
  expected.checks.forEach((e, i) => {
    const a = actual.checks[i] ?? {};
    for (const field of ["outcome", "summary", "details"]) {
      if (JSON.stringify(e[field]) !== JSON.stringify(a[field])) {
        lines.push(`${e.name} ${field}:\n  python:  ${JSON.stringify(e[field])}\n  browser: ${JSON.stringify(a[field])}`);
      }
    }
  });
  return lines.join("\n");
}

async function signatureCases(cases, mlDsa) {
  for (const c of cases) {
    let actual;
    try {
      actual = await verifySignature(
        fromBase64(c.data),
        fromBase64(c.signature),
        c.namespace,
        c.public_key,
      );
    } catch (e) {
      if (!mlDsa && e instanceof CantCheckError) {
        record("signature", c.name, SKIP, NO_ML_DSA);
        continue;
      }
      actual = `error: ${e.message}`;
    }
    const ok = actual === c.expected;
    record("signature", c.name, ok, ok ? "" : `python: ${c.expected}, browser: ${actual}`);
  }
}

const plain = (bio) => bio && { keys: Object.fromEntries(bio.keys), name: bio.name, problem: bio.problem };

function keyListCases(cases) {
  cases.forEach((c, i) => {
    const actual = JSON.stringify(Object.fromEntries(listedKeys(c.bio)));
    const expected = JSON.stringify(c.expected);
    record("key list", `bio ${i}`, actual === expected, `python: ${expected}\nbrowser: ${actual}`);
  });
}

function orcidReplyCases(cases) {
  for (const c of cases) {
    const bio = bioFromResponse("0000-0002-1825-0097", c.status, c.body, c.redirected_to);
    const actual = JSON.stringify(plain(bio));
    const expected = JSON.stringify(c.expected);
    record("ORCID reply", `${c.status} ${c.body.slice(0, 24)}`, actual === expected, `python: ${expected}\nbrowser: ${actual}`);
  }
}

// Not from Python: the page's own rewriting of download links.
function downloadUrlCases() {
  const cases = {
    "https://zenodo.org/records/123/files/paper.pdf?download=1":
      "https://zenodo.org/api/records/123/files/paper.pdf/content",
    "https://zenodo.org/record/123/files/a%20b.pdf":
      "https://zenodo.org/api/records/123/files/a%20b.pdf/content",
    "https://zenodo.org/api/records/123/files/paper.pdf/content":
      "https://zenodo.org/api/records/123/files/paper.pdf/content",
    "https://github.com/o/r/blob/main/dir/f.pdf": "https://raw.githubusercontent.com/o/r/main/dir/f.pdf",
    "https://github.com/o/r/raw/v1/f.pdf.0000-0002-1825-0097.cove":
      "https://raw.githubusercontent.com/o/r/v1/f.pdf.0000-0002-1825-0097.cove",
    "https://arxiv.org/pdf/2101.09378v1": "https://arxiv.org/pdf/2101.09378v1",
    "https://arxiv.org/abs/2101.09378v1": "https://arxiv.org/pdf/2101.09378v1",
    "https://arxiv.org/pdf/2101.09378.pdf": "https://arxiv.org/pdf/2101.09378",
    "https://arxiv.org/abs/hep-th/9901001": "https://arxiv.org/pdf/hep-th/9901001",
    "10.48550/arXiv.2101.09378": "https://arxiv.org/pdf/2101.09378",
    "https://doi.org/10.48550/arXiv.2101.09378": "https://arxiv.org/pdf/2101.09378",
    "zenodo.org/records/123/files/paper.pdf": "https://zenodo.org/api/records/123/files/paper.pdf/content",
    "example.org/x.pdf": "https://example.org/x.pdf",
    "  https://example.org/x  ": "https://example.org/x",
    "ftp://example.org/x": "error",
    "javascript:alert(1)": "error",
    "not a url": "error",
    "not-a-link": "error",
  };
  for (const [input, expected] of Object.entries(cases)) {
    let actual;
    try {
      actual = downloadUrl(input);
    } catch {
      actual = "error";
    }
    record("download URL", input.trim(), actual === expected, `expected ${expected}, got ${actual}`);
  }
}

/**
 * Not from Python: browsers without ML-DSA (Firefox and Safari in 2026), or with a broken one.
 * Like test_without_ml_dsa_still_finds_invalid in science-cove-python: a hybrid signature is
 * still invalid wherever its Ed25519 half or format shows it, and "couldn't check" only where
 * the ML-DSA half would decide. Never valid, and never an error that stops the page.
 */
async function withoutMlDsaCases(signatureVectors, verifyVectors) {
  const subtle = crypto.subtle;
  const { importKey, verify: subtleVerify } = subtle;
  const isMlDsa = (algorithm) => (algorithm?.name ?? algorithm) === "ML-DSA-44";
  const browsers = {
    "no ML-DSA": () => {
      subtle.importKey = (format, key, algorithm, ...rest) =>
        isMlDsa(algorithm)
          ? Promise.reject(new DOMException("Unrecognized name", "NotSupportedError"))
          : importKey.call(subtle, format, key, algorithm, ...rest);
    },
    "no raw-public format": () => {
      subtle.importKey = (format, ...rest) =>
        format === "raw-public"
          ? Promise.reject(new TypeError("not a valid enum value of type KeyFormat"))
          : importKey.call(subtle, format, ...rest);
    },
    "ML-DSA verify throws": () => {
      subtle.verify = (algorithm, ...rest) =>
        isMlDsa(algorithm)
          ? Promise.reject(new DOMException("context not supported", "NotSupportedError"))
          : subtleVerify.call(subtle, algorithm, ...rest);
    },
  };
  const hybrid = signatureVectors.filter((c) => c.public_key.startsWith("ssh-mldsa44-ed25519"));
  const cove = verifyVectors.find((c) => c.name === "post-quantum reply");
  for (const [browser, install] of Object.entries(browsers)) {
    install();
    try {
      for (const c of hybrid) {
        const expected = c.expected || c.name.endsWith("ML-DSA half changed") ? "couldn't check" : false;
        let actual;
        try {
          actual = await verifySignature(fromBase64(c.data), fromBase64(c.signature), c.namespace, c.public_key);
        } catch (e) {
          actual = e instanceof CantCheckError ? "couldn't check" : `error: ${e.message}`;
        }
        record(`${browser}`, c.name, actual === expected, `expected ${expected}, got ${actual}`);
      }
      let actual;
      try {
        const report = await verify(cove.work_sha256, fromBase64(cove.cove), null, new Map());
        const signature = report.checks.find((c) => c.name === "signature");
        actual = `${report.result} / ${signature.outcome}: ${signature.summary}`;
      } catch (e) {
        actual = `error: ${e.message}`;
      }
      const ok = actual.startsWith("couldn't check / couldn't check: ") && actual.includes("recent Chrome or Edge");
      record(`${browser}`, "post-quantum .cove file", ok, actual);
    } finally {
      subtle.importKey = importKey;
      subtle.verify = subtleVerify;
    }
  }
}

function summaryCases() {
  const reports = (...results) => results.map((result) => ({ result }));
  const cases = [
    [reports("valid"), "Checked 1 .cove file: 1 valid."],
    [reports("invalid"), "Checked 1 .cove file: 0 valid, 1 invalid."],
    [reports("valid", "couldn't check", "pending", "valid"), "Checked 4 .cove files: 2 valid, 1 pending, 1 couldn't check."],
  ];
  for (const [given, expected] of cases) {
    const actual = summary(given);
    record("status line", expected, actual === expected, actual);
  }
}

/** Not from Python: the page's limits on what it reads, as the CLI's 1 MB for .cove files. */
async function sizeLimitCases() {
  const attempt = async (read) => {
    try {
      return `read ${(await read()).length} bytes`;
    } catch (e) {
      return e instanceof InputError ? `refused: ${e.message}` : `error: ${e.message}`;
    }
  };
  const stream = (sizes, pulled) =>
    new Response(
      new ReadableStream({
        pull(controller) {
          const size = sizes.shift();
          if (size === undefined) return controller.close();
          pulled.push(size);
          controller.enqueue(new Uint8Array(size));
        },
      }),
    );
  // A server that doesn't say its length: stopped once past the limit, not read to the end.
  const pulled = [];
  let actual = await attempt(() => readResponse(stream([600, 600, 600, 600], pulled), 1000, "too large"));
  record("size limit", "download with no length, over the limit", actual === "refused: too large" && pulled.length === 2, `${actual}; pulled ${pulled.length} pieces`);
  actual = await attempt(() => readResponse(stream([400, 400], []), 1000, "too large"));
  record("size limit", "download with no length, under the limit", actual === "read 800 bytes", actual);
  const announced = new Response(new Uint8Array(10), { headers: { "content-length": "5000" } });
  actual = await attempt(() => readResponse(announced, 1000, "too large"));
  record("size limit", "download that says it's over the limit", actual === "refused: too large", actual);
  // A chosen file: refused by its size, before any of it is read.
  let read = false;
  const file = (size) => ({ size, arrayBuffer: async () => ((read = true), new ArrayBuffer(size)) });
  actual = await attempt(() => readFile(file(5_000_000_000), 1000, "too large"));
  record("size limit", "chosen file over the limit", actual === "refused: too large" && !read, `${actual}; read: ${read}`);
  actual = await attempt(() => readFile(file(1000), 1000, "too large"));
  record("size limit", "chosen file at the limit", actual === "read 1000 bytes", actual);
}

/** Not from Python: how the page sorts and pairs what it's given, and where it looks. */
async function sourceCases(verifyVectors) {
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const check = (name, actual, expected) =>
    record("sources", name, same(actual, expected), `expected ${JSON.stringify(expected)}\ngot      ${JSON.stringify(actual)}`);

  // Sorting: a .cove file by its contents, whatever it's called; anything else is a work.
  const valid = verifyVectors.find((c) => c.name === "valid");
  const cove = fromBase64(valid.cove);
  const asCove = await classify("renamed.txt", cove);
  check("a .cove file under another name is still a .cove file", [asCove.kind, asCove.contentSha256], ["cove", valid.work_sha256]);
  const asWork = await classify("paper.pdf", new TextEncoder().encode("hello\n"));
  check("other bytes are a work, with their SHA-256", asWork, {
    kind: "work",
    sha256: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
  });
  const broken = await classify("x.cove", new TextEncoder().encode("not a cove\n"));
  check("a file named .cove that isn't one", broken.kind, "bad-cove");

  // Pairing by SHA-256, not name; .cove files without their work are grouped last.
  const w = (name, sha256) => ({ kind: "work", name, sha256 });
  const c = (name, contentSha256) => ({ kind: "cove", name, contentSha256 });
  const groups = pair([
    c("a.pdf.1.cove", "aa"), w("a (1).pdf", "aa"), c("b.pdf.2.cove", "bb"), w("a.pdf", "aa"), w("c.pdf", "cc"),
    c("a.pdf.3.cove", "aa"), c("b.pdf.4.cove", "bb"),
  ]);
  check(
    "pairing",
    groups.map((g) => [g.sha256, g.work?.name ?? null, g.coves.map((x) => x.name)]),
    [
      ["aa", "a (1).pdf", ["a.pdf.1.cove", "a.pdf.3.cove"]],
      ["cc", "c.pdf", []],
      ["bb", null, ["b.pdf.2.cove", "b.pdf.4.cove"]],
    ],
  );
  // A .cove file next to a changed copy of the file it's named for goes with that copy (and
  // fails the file check), as in `sci-cove verify`; a matching hash wins over a name.
  const orcid = "0000-0002-1825-0097";
  const byName = pair([w("p.pdf", "new"), c(`p.pdf.${orcid}.cove`, "old"), w("q.pdf", "qq"), c(`p.pdf.${orcid}.cove`, "qq")]);
  check(
    "pairing by name when no hash matches",
    byName.map((g) => [g.sha256, g.work?.name ?? null, g.coves.map((x) => x.contentSha256)]),
    [["new", "p.pdf", ["old"]], ["qq", "q.pdf", ["qq"]]],
  );
  check("arXiv file name", fileName("https://arxiv.org/pdf/2101.09378v1"), "arXiv 2101.09378v1.pdf");

  check("cove name", coveName("paper.v2.pdf.0000-0002-1825-0097.cove"), { work: "paper.v2.pdf", orcid: "0000-0002-1825-0097" });
  check("cove name without an ORCID iD", coveName("paper.pdf.cove"), null);

  // Where the page looks for the other half.
  const zenodoCove = "https://zenodo.org/api/records/12/files/paper.pdf.0000-0002-1825-0097.cove/content";
  check("file name from a Zenodo link", fileName(zenodoCove), "paper.pdf.0000-0002-1825-0097.cove");
  check("file name, decoded", fileName("https://example.org/a/my%20paper.pdf?x=1"), "my paper.pdf");
  check("the work next to a Zenodo .cove", siblingUrl(zenodoCove, "my paper.pdf"), "https://zenodo.org/api/records/12/files/my%20paper.pdf/content");
  check("the work next to another .cove", siblingUrl("https://example.org/a/p.pdf.0000-0002-1825-0097.cove?dl=1", "p.pdf"), "https://example.org/a/p.pdf");
  check("record of a Zenodo file", zenodoRecordOfFile(zenodoCove), { host: "zenodo.org", id: "12" });
  check("record of a non-Zenodo file", zenodoRecordOfFile("https://example.org/api/records/12/files/x/content"), null);
  check(
    "GitHub folder of a raw file",
    githubFolder("https://raw.githubusercontent.com/o/r/main/papers/p.pdf"),
    "https://api.github.com/repos/o/r/contents/papers?ref=main",
  );
  check(
    "GitHub folder, refs/heads link",
    githubFolder("https://raw.githubusercontent.com/o/r/refs/heads/dev/x/p.pdf"),
    "https://api.github.com/repos/o/r/contents/x?ref=refs%2Fheads%2Fdev",
  );
  check("GitHub folder of a file at the top", githubFolder("https://raw.githubusercontent.com/o/r/main/p.pdf"), "https://api.github.com/repos/o/r/contents/?ref=main");
  const files = [
    { name: "p.pdf", size: 9 },
    { name: "p.pdf.0000-0002-1825-0097.cove", size: 9 },
    { name: "q.pdf.0000-0002-1825-0097.cove", size: 9 },
  ];
  check("cove candidates named for the work", coveCandidates(files, "p.pdf").map((f) => f.name), ["p.pdf.0000-0002-1825-0097.cove"]);
  check(
    "cove candidates for a renamed work: every .cove",
    coveCandidates(files, "p (1).pdf").map((f) => f.name),
    ["p.pdf.0000-0002-1825-0097.cove", "q.pdf.0000-0002-1825-0097.cove"],
  );

  // Zenodo records, by DOI or link; file links are files, not records.
  const records = {
    "10.5281/zenodo.123": { host: "zenodo.org", id: "123" },
    "https://doi.org/10.5281/zenodo.123": { host: "zenodo.org", id: "123" },
    "doi:10.5281/zenodo.123": { host: "zenodo.org", id: "123" },
    "10.5072/zenodo.45": { host: "sandbox.zenodo.org", id: "45" },
    "https://zenodo.org/records/123": { host: "zenodo.org", id: "123" },
    "https://zenodo.org/record/123/": { host: "zenodo.org", id: "123" },
    "https://www.zenodo.org/api/records/123": { host: "zenodo.org", id: "123" },
    "https://zenodo.org/doi/10.5281/zenodo.123": { host: "zenodo.org", id: "123" },
    "https://sandbox.zenodo.org/records/45": { host: "sandbox.zenodo.org", id: "45" },
    "zenodo.org/records/123": { host: "zenodo.org", id: "123" },
    "https://zenodo.org/records/123/files/p.pdf": null,
    "https://example.org/records/123": null,
    "10.48550/arXiv.2508.05621": null,
    "123": null,
  };
  for (const [input, expected] of Object.entries(records)) check(`Zenodo record: ${input}`, zenodoRecord(input), expected);
}

/** Not from Python: a .cove file checked without its work, which only the page allows. */
async function withoutWorkCases(verifyVectors) {
  const valid = verifyVectors.find((c) => c.name === "valid");
  const { bio, blocks } = await inputs(valid);
  const report = await verify(null, fromBase64(valid.cove), bio, blocks);
  const outcomes = report.checks.map((c) => `${c.name} ${c.outcome}`);
  const expected = ["file not checked", "signature pass", "key pass", "timestamp pass"];
  const ok = JSON.stringify(outcomes) === JSON.stringify(expected) && report.result === "couldn't check";
  record("without the work", "other checks run; the result is couldn't check", ok, `${report.result}: ${outcomes.join(", ")}`);
  const by = await byline(report, bio);
  record("without the work", "byline only claims", by.startsWith("claims to be by"), by);
}

function ripemdCases() {
  const vectors = {
    "": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
    abc: "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
    "message digest": "5d0689ef49d2fae572b881b123a85ffa21595f36",
    ["a".repeat(1000)]: "aa69deee9a8922e92f8105e007f76110f381e9cf",
  };
  for (const [input, expected] of Object.entries(vectors)) {
    const actual = toHex(ripemd160(new TextEncoder().encode(input)));
    record("ripemd160", JSON.stringify(input.slice(0, 20)), actual === expected, actual);
  }
}

const vectors = await (await fetch("vectors.json")).json();
const mlDsa = await hasMlDsa(vectors.sshsig);
await verifyCases(vectors.verify, mlDsa);
await signatureCases(vectors.sshsig, mlDsa);
await withoutMlDsaCases(vectors.sshsig, vectors.verify);
await sizeLimitCases();
summaryCases();
await sourceCases(vectors.verify);
await withoutWorkCases(vectors.verify);
ripemdCases();
keyListCases(vectors.key_lists);
orcidReplyCases(vectors.orcid_replies);
downloadUrlCases();

const failed = results.filter((r) => r.ok === false);
const skipped = results.filter((r) => r.ok === SKIP);
const passed = results.length - failed.length - skipped.length;
const label = (r) => (r.ok === SKIP ? "SKIP" : r.ok ? "PASS" : "FAIL");
const out = document.getElementById("out");
out.textContent =
  `${passed} passed, ${failed.length} failed, ${skipped.length} skipped` +
  (skipped.length ? ` (${NO_ML_DSA.replace("skipped: ", "")})` : "") +
  "\n\n" +
  results
    .map((r) => `${label(r)}  [${r.group}] ${r.name}${r.ok === true ? "" : `\n${r.detail}`}`)
    .join("\n");
document.title = failed.length
  ? `FAILED ${failed.length}`
  : `ALL PASSED${skipped.length ? ` (${skipped.length} skipped)` : ""}`;
window.testResults = { passed, failed, skipped };
