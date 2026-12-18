// Where the files to check come from: chosen files and links, read within size limits, sorted
// into works and .cove files, and paired by SHA-256. Also where to look for a missing half
// next to a link (the same Zenodo record or GitHub folder). No page elements here, so the
// tests can use all of it; app.js shows the list and runs the checks.

import { FormatError, sha256, toHex } from "./bytes.js";
import { parseCove, parseRecord } from "./cove.js";

// A file is read whole into memory to hash it, so larger ones could crash the tab.
export const MAX_WORK_BYTES = 512 * 1024 * 1024;
export const MAX_COVE_BYTES = 1024 * 1024; // as science-cove-python; a post-quantum one is ~9 KB
export const WORK_TOO_LARGE = (name) =>
  `${name} is too large to check here (over ${MAX_WORK_BYTES / 2 ** 20} MB); use sci-cove verify.`;
const MAX_LOOKED_AT = 20; // .cove files fetched when looking next to a work

export class InputError extends Error {}

const ORCID_ID = "[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]";
const COVE_NAME = new RegExp(`^(.+)\\.(${ORCID_ID})\\.cove$`);

export const isCoveName = (name) => /\.cove$/i.test(name);

/** For a .cove file's usual name, paper.pdf.<ORCID>.cove: { work: "paper.pdf", orcid }. */
export function coveName(name) {
  const match = COVE_NAME.exec(name);
  return match ? { work: match[1], orcid: match[2] } : null;
}

/**
 * What a file is: { kind: "cove", orcid, contentSha256, bytes } for a .cove file for a work,
 * { kind: "bad-cove", message } for a file named .cove that isn't one, else
 * { kind: "work", sha256 }. A work's bytes aren't kept: only its hash is needed.
 */
export async function classify(name, bytes) {
  const namedCove = isCoveName(name);
  if (bytes.length <= MAX_COVE_BYTES) {
    try {
      const record = parseRecord(parseCove(bytes).statement);
      return { kind: "cove", orcid: record.orcid, contentSha256: record.contentSha256, bytes };
    } catch (e) {
      if (!(e instanceof FormatError)) throw e;
      if (namedCove) return { kind: "bad-cove", message: e.message };
    }
  } else if (namedCove) {
    return { kind: "bad-cove", message: "too large to be a .cove file" };
  }
  return { kind: "work", sha256: toHex(await sha256(bytes)) };
}

/**
 * Each .cove file with the work it signs: the work with the SHA-256 it signs, so a renamed
 * download (paper (1).pdf) still pairs; else the work it's named for, which then fails the
 * file check, as `sci-cove verify` does for a .cove file next to a changed copy. `items` have
 * kind "work" (sha256) or "cove" (contentSha256); others are ignored. Returns
 * [{ sha256, work, coves }]: works in the order given, then .cove files whose work isn't
 * there, grouped by the SHA-256 they sign (work null).
 */
export function pair(items) {
  const groups = new Map();
  const group = (sha256) => {
    if (!groups.has(sha256)) groups.set(sha256, { sha256, work: null, coves: [] });
    return groups.get(sha256);
  };
  const byName = new Map();
  for (const item of items) {
    if (item.kind !== "work") continue;
    group(item.sha256).work ??= item;
    if (!byName.has(item.name)) byName.set(item.name, groups.get(item.sha256));
  }
  for (const item of items) {
    if (item.kind !== "cove") continue;
    const signed = groups.get(item.contentSha256);
    (signed?.work ? signed : (byName.get(coveName(item.name)?.work) ?? group(item.contentSha256))).coves.push(item);
  }
  return [...groups.values()];
}

/**
 * A URL the page can download from. Zenodo's and GitHub's usual file links don't let other
 * web pages read them, so they become the equivalent links that do.
 */
export function downloadUrl(text) {
  const given = text.trim();
  const arxivDoi = /^(?:https?:\/\/(?:dx\.)?doi\.org\/|doi:)?10\.48550\/arXiv\.(.+)$/i.exec(given);
  if (arxivDoi) return `https://arxiv.org/pdf/${arxivDoi[1]}`;
  const url = asUrl(given);
  if (!url) throw new InputError(`"${given}" isn't a link.`);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new InputError(`"${given}" isn't a web address (http or https).`);
  }
  if (url.protocol === "http:" && location.protocol === "https:") {
    throw new InputError(`Browsers don't let this page download http:// addresses; use https://.`);
  }
  const zenodo = /^\/records?\/(\d+)\/files\/([^/]+?)(?:\/content)?$/.exec(url.pathname);
  const host = zenodoHost(url);
  if (host && zenodo) return zenodoFileUrl({ host, id: zenodo[1] }, zenodo[2]);
  const arxiv = /^\/(?:abs|pdf)\/(.+?)(?:\.pdf)?$/.exec(url.pathname);
  if (isArxiv(url.href) && arxiv) return `https://arxiv.org/pdf/${arxiv[1]}`; // the PDF, not its page
  const github = /^\/([^/]+)\/([^/]+)\/(?:blob|raw)\/(.+)$/.exec(url.pathname);
  if (url.hostname === "github.com" && github) {
    return `https://raw.githubusercontent.com/${github[1]}/${github[2]}/${github[3]}`;
  }
  return url.href;
}

/**
 * `text` as a URL, or null. A link without its https:// (zenodo.org/records/1) gets one, as
 * a browser's address bar would.
 */
function asUrl(text) {
  for (const candidate of [text, `https://${text}`]) {
    try {
      const url = new URL(candidate);
      if (candidate === text || /^[\w-]+(?:\.[\w-]+)+(?:[/?#]|$)/.test(text)) return url;
    } catch {
      // not this one
    }
  }
  return null;
}

/** A file's name from its download URL (for Zenodo, the name before /content). */
export function fileName(href) {
  const url = new URL(href);
  const parts = url.pathname.split("/").filter(Boolean);
  let name = parts.at(-1) ?? url.hostname;
  if (name === "content" && parts.at(-3) === "files") name = parts.at(-2);
  if (isArxiv(href) && parts[0] === "pdf") name = `arXiv ${parts.slice(1).join("/")}.pdf`;
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

/** The URL of the file named `name` in the same place as `href` (same folder or record). */
export function siblingUrl(href, name) {
  const url = new URL(href);
  const zenodo = /^(\/api\/records\/\d+\/files\/)[^/]+(\/content)$/.exec(url.pathname);
  url.pathname = zenodo
    ? zenodo[1] + encodeURIComponent(name) + zenodo[2]
    : url.pathname.replace(/[^/]*$/, encodeURIComponent(name));
  url.search = "";
  url.hash = "";
  return url.href;
}

// Each Zenodo host, by the DOI prefix of its records.
const ZENODO_HOSTS = { 5281: "zenodo.org", 5072: "sandbox.zenodo.org" };
const ZENODO_DOI = `10\\.(${Object.keys(ZENODO_HOSTS).join("|")})\\/zenodo\\.(\\d+)`;
const zenodoHost = (url) => {
  const host = url.hostname.replace(/^www\./, "");
  return Object.values(ZENODO_HOSTS).includes(host) ? host : null;
};
/** The download URL of a file in a Zenodo record; `name` already URL-encoded. */
const zenodoFileUrl = (record, name) => `https://${record.host}/api/records/${record.id}/files/${name}/content`;

/**
 * The Zenodo record named by a DOI (10.5281/zenodo.N, or 10.5072/zenodo.N on the sandbox),
 * a doi.org link or a record link: { host, id }. Null for anything else, file links included.
 */
export function zenodoRecord(text) {
  const doi = new RegExp(`^(?:https?://(?:dx\\.)?doi\\.org/|doi:)?${ZENODO_DOI}/?$`, "i").exec(text.trim());
  if (doi) return { host: ZENODO_HOSTS[doi[1]], id: doi[2] };
  const url = asUrl(text.trim());
  const host = url && zenodoHost(url);
  if (!host) return null;
  const recordPath = /^\/(?:api\/)?records?\/(\d+)\/?$/.exec(url.pathname);
  if (recordPath) return { host, id: recordPath[1] };
  const doiPath = new RegExp(`^/doi/${ZENODO_DOI}/?$`).exec(url.pathname);
  return doiPath ? { host, id: doiPath[2] } : null;
}

/** The Zenodo record a file download URL (as downloadUrl() gives it) is in, or null. */
export function zenodoRecordOfFile(href) {
  const url = new URL(href);
  const match = /^\/api\/records\/(\d+)\/files\//.exec(url.pathname);
  const host = zenodoHost(url);
  return match && host ? { host, id: match[1] } : null;
}

/**
 * GitHub's API address for the folder a raw.githubusercontent.com file is in, or null.
 * Branch names with a slash only work in the refs/heads/<branch> form GitHub now links to.
 */
export function githubFolder(href) {
  const url = new URL(href);
  if (url.hostname !== "raw.githubusercontent.com") return null;
  const parts = url.pathname.split("/").filter(Boolean);
  const refParts = parts[2] === "refs" && ["heads", "tags"].includes(parts[3]) ? 3 : 1;
  if (parts.length < 3 + refParts) return null; // owner, repo, ref, file
  const [owner, repo] = parts;
  const ref = parts.slice(2, 2 + refParts).join("/");
  const folder = parts.slice(2 + refParts, -1).join("/");
  return `https://api.github.com/repos/${owner}/${repo}/contents/${folder}?ref=${encodeURIComponent(ref)}`;
}

export const isArxiv = (href) => /^(?:www\.|export\.)?arxiv\.org$/.test(new URL(href).hostname);

/** Download `href`, at most `limit` bytes; InputError, worded for `label`, if it can't. */
export async function download(href, label, limit, tooLarge) {
  let response;
  try {
    response = await fetch(href, { credentials: "omit" });
  } catch {
    throw new InputError(
      `Couldn't download ${label}. The site may not allow other web pages to read its ` +
        "files: download it yourself and choose the file instead.",
    );
  }
  if (!response.ok) throw new InputError(`Couldn't download ${label}: HTTP ${response.status}.`);
  return readResponse(response, limit, tooLarge);
}

/**
 * A response's body, read in pieces so that one over `limit` bytes is stopped as soon as it
 * passes it, whether or not the server said its length. Throws InputError(`tooLarge`).
 */
export async function readResponse(response, limit, tooLarge) {
  if (Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel();
    throw new InputError(tooLarge);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let received = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.length;
    if (received > limit) {
      await reader.cancel();
      throw new InputError(tooLarge);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

/** A chosen file's bytes, checked against `limit` before any are read. */
export async function readFile(file, limit, tooLarge) {
  if (file.size > limit) throw new InputError(tooLarge);
  return new Uint8Array(await file.arrayBuffer());
}

async function getJson(href, what) {
  let response;
  try {
    response = await fetch(href, { credentials: "omit", headers: { Accept: "application/json" } });
  } catch {
    throw new InputError(`Couldn't reach ${what}.`);
  }
  if (response.status === 404) throw new InputError(`There's no ${what}.`);
  if (!response.ok) throw new InputError(`Couldn't read ${what}: HTTP ${response.status}.`);
  try {
    return await response.json();
  } catch {
    throw new InputError(`Couldn't read ${what}.`);
  }
}

/**
 * `make()`'s promise, kept in `cache` under `key` so that it's made once however often it's
 * asked for, unless it fails (then the next ask tries again).
 */
export function once(cache, key, make) {
  if (!cache.has(key)) {
    const made = make();
    made.catch(() => cache.delete(key));
    cache.set(key, made);
  }
  return cache.get(key);
}

const listings = new Map(); // Zenodo record and GitHub folder listings, by API URL

/** The files in a Zenodo record: [{ name, size, url }]. Throws InputError. */
export function zenodoFiles(record) {
  return once(listings, `https://${record.host}/api/records/${record.id}`, () => listZenodo(record));
}

async function listZenodo(record) {
  const what = `Zenodo record ${record.id}${record.host === "zenodo.org" ? "" : ` on ${record.host}`}`;
  const json = await getJson(`https://${record.host}/api/records/${record.id}`, what);
  const entries = Array.isArray(json?.files) ? json.files : [];
  return entries
    .filter((f) => typeof f?.key === "string")
    .map((f) => ({
      name: f.key,
      size: Number(f.size) || 0,
      url: zenodoFileUrl(record, encodeURIComponent(f.key)),
    }));
}

/** The files next to `href` that it's worth looking at: [{ name, size, url }], or []. */
export async function filesNextTo(href) {
  const record = zenodoRecordOfFile(href);
  if (record) return zenodoFiles(record);
  const folder = githubFolder(href);
  if (!folder) return [];
  return once(listings, folder, async () => {
    const json = await getJson(folder, "the GitHub folder");
    return (Array.isArray(json) ? json : [])
      .filter((f) => f?.type === "file" && typeof f.download_url === "string")
      .map((f) => ({ name: f.name, size: Number(f.size) || 0, url: f.download_url }));
  });
}

/**
 * Which of `files` (from filesNextTo) might be .cove files for the work named `workName`:
 * those named for it, else (as it may have been renamed) any .cove files, up to a limit.
 */
export function coveCandidates(files, workName) {
  const coves = files.filter((f) => isCoveName(f.name) && f.size <= MAX_COVE_BYTES);
  const named = coves.filter((f) => coveName(f.name)?.work === workName);
  return (named.length ? named : coves).slice(0, MAX_LOOKED_AT);
}
