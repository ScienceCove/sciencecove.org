// What verify() needs from outside: the signer's ORCID record and Bitcoin block headers.
// Follows fetch_person in orcid.py and fetch_blocks in timestamps.py (science-cove-python),
// and the CLI's handling of their errors. Plain GET requests only.

import { FormatError, fromHex } from "./bytes.js";
import { parseOrcid } from "./cove.js";
import { checkBlock, host } from "./ots.js";

const ORCID_API = "https://pub.orcid.org/v3.0";
export const EXPLORERS = ["https://mempool.space/api", "https://blockstream.info/api"];
const TIMEOUT = 10_000; // milliseconds

const TIME = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z";
// A key line with all whitespace removed, as copying can change spaces anywhere in it, even
// inside the fingerprint or a time. Same as _BIO_KEY and listed_keys in orcid.py.
const BIO_KEY = new RegExp(
  `(SHA256:[A-Za-z0-9+/]{43})adopted(${TIME}),(?:active|replaced(${TIME}))`,
  "g",
);
// JavaScript's \s plus what Python's \s adds (U+001C-U+001F, U+0085): the same characters
// as _WHITESPACE in orcid.py, so the two verifiers always agree.
const WHITESPACE = /[\s\x1c-\x1f\x85]+/g;

// What listedKeys gives a key the bio also mentions outside a well-formed key line, e.g. in a
// mistyped "replaced" line: never active, and its replaced time unknown. Same as UNREADABLE in
// orcid.py: a fixed value, never text from the bio.
export const UNREADABLE = "unreadable";

/**
 * The keys in a bio's Science Cove key list: fingerprint -> replaced time (null if active,
 * UNREADABLE if unclear). Other text in the bio is ignored, and so is whitespace.
 * A key listed more than once gets its most restrictive entry: replaced beats active, and the
 * earliest replaced time wins, so a replaced key never looks active.
 * A key counts as active only if every mention of it is part of a well-formed key line; any
 * other mention makes it UNREADABLE. Follows listed_keys in orcid.py.
 */
export function listedKeys(bio) {
  const text = bio.replace(WHITESPACE, "");
  const keys = new Map();
  const lines = []; // where the well-formed key lines are in text: [start, end)
  for (const match of text.matchAll(BIO_KEY)) {
    lines.push([match.index, match.index + match[0].length]);
    const [, key, , replaced = null] = match;
    const before = keys.has(key) ? keys.get(key) : undefined; // undefined: not listed yet
    if (before === undefined || (replaced !== null && (before === null || replaced < before))) {
      keys.set(key, replaced);
    }
  }
  for (const key of keys.keys()) {
    const body = key.slice("SHA256:".length); // so "sha256:<body> revoked" is caught too
    for (let at = text.indexOf(body); at !== -1; at = text.indexOf(body, at + body.length)) {
      if (!lines.some(([start, end]) => start <= at && at < end)) keys.set(key, UNREADABLE);
    }
  }
  return keys;
}

const dig = (data, ...keys) => {
  for (const key of keys) {
    if (data === null || typeof data !== "object" || Array.isArray(data)) return null;
    data = data[key] ?? null;
  }
  return data;
};

const ORCID_IN_URL = /[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9Xx]/;

/**
 * What the signer's ORCID record says: { keys, name, problem }. Null if ORCID couldn't be
 * reached, or has locked the record for now. A record that doesn't exist, was merged into
 * another or was deactivated lists no keys, and `problem` says why.
 */
export async function fetchBio(orcid) {
  orcid = parseOrcid(orcid); // never put unchecked text in the URL
  let response, body;
  try {
    response = await fetch(`${ORCID_API}/${orcid}/person`, {
      headers: { Accept: "application/json" },
      credentials: "omit",
      signal: AbortSignal.timeout(TIMEOUT),
    });
    body = await response.text();
  } catch {
    return null;
  }
  // The browser follows a merged record's redirect to its primary record, so a redirect
  // means merged; the primary's keys are not this iD's.
  const redirectedTo = response.redirected ? response.url : null;
  return bioFromResponse(orcid, response.status, body, redirectedTo);
}

/** fetchBio's answer for ORCID's reply. As _get in orcid.py and _bio in the CLI. */
export function bioFromResponse(orcid, status, body, redirectedTo = null) {
  const noKeys = (problem) => ({ keys: new Map(), name: null, problem });
  let json;
  try {
    json = JSON.parse(body);
  } catch {
    json = undefined;
  }
  const errorCode = json === undefined ? null : dig(json, "error-code");
  if (redirectedTo !== null) {
    const primary = ORCID_IN_URL.exec(redirectedTo);
    const into = primary ? `into ${primary[0]}; use that iD` : "into another record";
    return noKeys(`ORCID iD ${orcid} was merged ${into}`);
  }
  if (status === 404) {
    if (errorCode === 9041) return person({}); // the record has no public biography
    return noKeys(`there is no ORCID record for ${orcid}`);
  }
  if (status === 409) {
    if (errorCode === 9018) return null; // locked by ORCID, usually lifted later
    return noKeys(`ORCID record ${orcid} is ${errorCode === 9044 ? "deactivated" : "unavailable"}`);
  }
  if (status !== 200 || json === undefined) return null;
  return person(json);
}

function person(json) {
  const [given, family, credit] = ["given-names", "family-name", "credit-name"].map((field) =>
    dig(json, "name", field, "value"),
  );
  const name = credit || [given, family].filter(Boolean).join(" ") || null;
  const bio = dig(json, "biography", "content");
  return { keys: listedKeys(typeof bio === "string" ? bio : ""), name, problem: null };
}

async function getText(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

/**
 * Block `height`, if every explorer gives the same valid header; null if they can't be reached,
 * don't agree yet, or agree on an invalid header (as the CLI: then it can't be checked).
 */
export async function fetchBlock(height) {
  const answers = new Set();
  for (const explorer of EXPLORERS) {
    try {
      const blockHash = await getText(`${explorer}/block-height/${height}`);
      const header = await getText(`${explorer}/block/${encodeURIComponent(blockHash)}/header`);
      answers.add(JSON.stringify([blockHash, header]));
    } catch {
      return null;
    }
  }
  if (answers.size !== 1) return null; // e.g. one lags, or a fresh block was replaced
  const [blockHash, header] = JSON.parse([...answers][0]);
  try {
    return await checkBlock(height, blockHash, fromHex(header), EXPLORERS.map(host));
  } catch (e) {
    if (e instanceof FormatError) return null;
    throw e;
  }
}
