// Checking one signer's .cove file for a work (spec "Verify"). A port of verify.py in
// science-cove-python, with the same checks, outcomes and wording.
//
// No network access here: needs() says what to fetch (the signer's ORCID bio and the Bitcoin
// blocks the proof names), and the caller passes the results to verify(). See fetch.js.

import { CantCheckError, FormatError } from "./bytes.js";
import { KNOWN_HINTS, NewerRecordError, parseCove, parseRecord, timestampedData } from "./cove.js";
import {
  TimestampError,
  bitcoinBlocks,
  confirmations,
  hashMatches,
  pendingCalendars,
  readProof,
} from "./ots.js";
import { fingerprint, signaturePublicKey, verify as verifySignature } from "./sshsig.js";
import { UNREADABLE } from "./fetch.js";

export const WORK_NAMESPACE = "work@sciencecove.org";
const UNCERTAINTY = 2 * 60 * 60 * 1000; // how far a block's time may be from the real time

export const Outcome = {
  PASS: "pass",
  FAIL: "fail",
  PENDING: "pending",
  UNCERTAIN: "uncertain",
  UNKNOWN: "couldn't check",
  SKIPPED: "not checked",
};

const check = (name, outcome, summary, details = []) => ({ name, outcome, summary, details });

/** The result for a list of checks: valid, invalid, pending, uncertain or couldn't check. */
export function result(checks) {
  const outcomes = new Set(checks.map((c) => c.outcome));
  if (outcomes.has(Outcome.FAIL)) return "invalid";
  if (outcomes.has(Outcome.UNKNOWN) || outcomes.has(Outcome.SKIPPED)) return "couldn't check";
  if (outcomes.has(Outcome.PENDING)) return "pending";
  if (outcomes.has(Outcome.UNCERTAIN)) return "uncertain";
  return "valid";
}

/** What verify() needs for `cove` (bytes): { orcid, blocks }; nothing if it can't be read. */
export async function needs(cove) {
  try {
    const parsed = parseCove(cove);
    const { orcid } = parseRecord(parsed.statement);
    const blocks = parsed.proof ? bitcoinBlocks(await readProof(parsed.proof)) : [];
    return { orcid, blocks };
  } catch (e) {
    if (e instanceof FormatError || e instanceof CantCheckError) return { orcid: null, blocks: [] };
    throw e;
  }
}

/**
 * Check `cove` (bytes) for the work whose SHA-256 is `contentSha256` (hex), or null if the work
 * wasn't given: then the other checks still run, and the file check says "not checked".
 * `bio`: { keys: Map(fingerprint -> replaced time or null), name, problem } or null if ORCID
 * couldn't be read; `problem` says why a record lists no keys, e.g. it was deactivated. `blocks`: Map(height -> block from checkBlock(), or null if it couldn't be fetched).
 * Returns { orcid, record, checks, publicKey, block, result }.
 */
export async function verify(contentSha256, cove, bio, blocks) {
  let parsed, record;
  try {
    parsed = parseCove(cove);
    record = parseRecord(parsed.statement);
  } catch (e) {
    if (!(e instanceof FormatError)) throw e;
    const newer = e instanceof NewerRecordError; // not invalid: a newer verifier may read it
    const checks = [
      newer
        ? check("file", Outcome.UNKNOWN, `Couldn't read the record: ${e.message}.`)
        : check("file", Outcome.FAIL, `Not a valid .cove file for a work: ${e.message}.`),
      ...["signature", "key", "timestamp"].map((n) => check(n, Outcome.SKIPPED, "Not checked.")),
    ];
    return { orcid: null, record: null, checks, publicKey: null, block: null, result: result(checks), newer };
  }

  const [signatureCheck, publicKey] = await checkSignature(parsed);
  const keyFingerprint = publicKey ? await fingerprint(publicKey) : null;
  const listed = checkKey(record.orcid, keyFingerprint, bio);
  const replaced = bio && keyFingerprint ? (bio.keys.get(keyFingerprint) ?? null) : null;
  const [stamp, block] = await checkTimestamp(parsed, blocks, replaced, listed.outcome === Outcome.PASS);
  const checks = [checkFile(contentSha256, record), signatureCheck, listed, stamp];
  return { orcid: record.orcid, record, checks, publicKey, block, result: result(checks), newer: false };
}

/** A hint as the file check's evidence: what the signer says, never checked. */
function describeHint(name, value) {
  const rule = KNOWN_HINTS.get(name);
  if (rule === undefined) {
    return `Unrecognised hint ${name}: ${value} (ignored; a newer sci-cove may know it).`;
  }
  if (!rule.accepts(value)) {
    return `The signer gives ${name} ${value}, which isn't a valid ${rule.kind} (ignored).`;
  }
  return `The signer says ${name}: ${value} (not checked).`;
}

function checkFile(contentSha256, record) {
  const details = record.inReplyToSha256
    ? [`Replies to the file with SHA-256 ${short(record.inReplyToSha256)}`]
    : [];
  details.push(...record.hints.map(([name, value]) => describeHint(name, value)));
  if (contentSha256 === null) {
    // Browser only: the CLI always has the work. Not in the shared test vectors.
    const summary = `Not checked: the file it signs (SHA-256 ${short(record.contentSha256)}) wasn't given.`;
    return check("file", Outcome.SKIPPED, summary, details);
  }
  if (contentSha256 !== record.contentSha256) {
    const summary =
      `The file (SHA-256 ${short(contentSha256)}) isn't the one signed ` +
      `(${short(record.contentSha256)}).`;
    return check("file", Outcome.FAIL, summary, details);
  }
  return check("file", Outcome.PASS, `The file matches the record (SHA-256 ${short(contentSha256)}).`, details);
}

async function checkSignature(cove) {
  let publicKey;
  try {
    publicKey = await signaturePublicKey(cove.signature);
  } catch (e) {
    if (!(e instanceof FormatError)) throw e;
    return [check("signature", Outcome.FAIL, `The signature can't be read: ${e.message}.`), null];
  }
  const keyType = publicKey.split(" ")[0];
  let details = [];
  if (keyType.startsWith("sk-")) {
    details = ["Made on a security key, such as a YubiKey, which was touched."];
  }
  if (keyType === "ssh-mldsa44-ed25519") {
    details = ["Post-quantum: its ML-DSA-44 and Ed25519 parts both verify."];
  }
  let valid;
  try {
    valid = await verifySignature(cove.statement, cove.signature, WORK_NAMESPACE, publicKey);
  } catch (e) {
    if (!(e instanceof CantCheckError)) throw e;
    return [check("signature", Outcome.UNKNOWN, `Couldn't check the signature: ${e.message}.`), publicKey];
  }
  if (!valid) {
    const summary = "The signature is invalid: the record was changed or signed with another key.";
    return [check("signature", Outcome.FAIL, summary), publicKey];
  }
  const summary = `Valid signature by ${keyType} key ${short(await fingerprint(publicKey))}`;
  return [check("signature", Outcome.PASS, summary, details), publicKey];
}

function checkKey(orcid, keyFingerprint, bio) {
  if (keyFingerprint === null) {
    return check("key", Outcome.SKIPPED, "Not checked: the signature's key can't be read.");
  }
  if (bio === null) return check("key", Outcome.UNKNOWN, `Couldn't read the ORCID record of ${orcid}.`);
  const who = signer(orcid, bio.name);
  if (!bio.keys.has(keyFingerprint)) {
    if (bio.problem) return check("key", Outcome.FAIL, `Not listed: ${bio.problem}.`);
    return check("key", Outcome.FAIL, `Not listed in the ORCID bio of ${who}.`);
  }
  const replaced = bio.keys.get(keyFingerprint);
  if (replaced === UNREADABLE) {
    const summary =
      `The ORCID bio of ${who} also mentions this key outside a well-formed key line, ` +
      "so whether and when it was replaced can't be read.";
    return check("key", Outcome.UNKNOWN, summary);
  }
  const state = replaced ? `replaced ${replaced}` : "active";
  return check("key", Outcome.PASS, `Listed as ${state} in the ORCID bio of ${who}.`);
}

/** The check, and the earliest block that checked out. `known`: whether `replaced` came from the bio. */
async function checkTimestamp(cove, blocks, replaced, known) {
  if (cove.proof === null) return [check("timestamp", Outcome.PENDING, "Not timestamped yet."), null];
  let calendars, found;
  try {
    const proof = await readProof(cove.proof);
    if (!(await hashMatches(proof, timestampedData(cove)))) {
      const summary = "The timestamp proof is for something else, not this record and signature.";
      return [check("timestamp", Outcome.FAIL, summary), null];
    }
    calendars = pendingCalendars(proof);
    found = confirmations(proof, blocks);
  } catch (e) {
    if (e instanceof CantCheckError) {
      return [check("timestamp", Outcome.UNKNOWN, `Couldn't check the timestamp: ${e.message}.`), null];
    }
    if (!(e instanceof TimestampError)) throw e;
    return [check("timestamp", Outcome.FAIL, `The timestamp proof is invalid: ${e.message}.`), null];
  }

  if (found.length === 0) {
    const summary = "Pending. Not confirmed yet, usually takes a few hours.";
    const details = calendars.length ? [`Waiting on calendars: ${calendars.join(", ")}.`] : [];
    return [check("timestamp", Outcome.PENDING, summary, details), null];
  }
  const details = found.map(
    (c) =>
      `Block ${c.height} via ${c.calendars.join(", ") || "an unnamed calendar"}` +
      (c.block ? `; header from ${c.block.sources.join(" and ")}.` : ": not fetched."),
  );
  const checked = found.filter((c) => c.block !== null).map((c) => c.block);
  if (checked.length === 0) {
    const summary = "Couldn't check the timestamp: its confirmation couldn't be fetched.";
    return [check("timestamp", Outcome.UNKNOWN, summary, details), null];
  }

  const first = checked.reduce((a, b) => (b.time < a.time ? b : a));
  const when = `Timestamped at ${formatTime(first.time)} (± 2 h)`;
  if (!known) return [check("timestamp", Outcome.PASS, `${when}.`, details), first];
  if (replaced === null) {
    return [check("timestamp", Outcome.PASS, `${when}, while the key was active.`, details), first];
  }
  const end = parseTime(replaced);
  if (end === null) {
    const summary = `Couldn't compare with the key's replaced time '${replaced}'.`;
    return [check("timestamp", Outcome.UNKNOWN, summary, details), first];
  }
  if (first.time < end - UNCERTAINTY) {
    const summary = `${when}, before the key was replaced at ${formatTime(end)}.`;
    return [check("timestamp", Outcome.PASS, summary, details), first];
  }
  if (found.some((c) => c.block === null && c.height < first.height)) {
    // An earlier block, not fetched, might show it was stamped in time.
    const summary = `${when}; an earlier block couldn't be fetched to compare with ${formatTime(end)}.`;
    return [check("timestamp", Outcome.UNKNOWN, summary, details), first];
  }
  if (first.time > end + UNCERTAINTY) {
    const summary = `${when}, after the key was replaced at ${formatTime(end)}: it doesn't count.`;
    return [check("timestamp", Outcome.FAIL, summary, details), first];
  }
  const summary = `${when}, within 2 hours of the key's replacement at ${formatTime(end)}: too close to tell.`;
  return [check("timestamp", Outcome.UNCERTAIN, summary, details), first];
}

const LOOKALIKE_QUOTES = /[\u201c\u201d\u201e\u201f\u2033\u02dd\u05f4\uff02]/g;
const MAX_NAME = 100; // characters; a longer name could push the iD out of view

/**
 * An ORCID iD with its record's name: the iD first, as it's the identity; the name quoted, as
 * anyone can type anything there, e.g. someone else's name and iD. Quotes in the name (and
 * lookalikes) are escaped, so it can't seem to end early. As signer() in verify.py.
 */
export function signer(orcid, name) {
  if (!name) return orcid;
  const chars = [...name]; // code points, as Python counts them
  if (chars.length > MAX_NAME) name = chars.slice(0, MAX_NAME).join("") + "…";
  const quoted = name.replace(LOOKALIKE_QUOTES, '"').replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `${orcid} "${quoted}"`;
}

/**
 * "signed by" only once the file, the signature and the ORCID bio all check out, and the key
 * was in use then: timestamped in time, or still active while the timestamp is pending.
 * Until then the record only claims a signer, and anyone can claim anyone. As _by in the CLI.
 */
export async function byline(report, bio) {
  const who = signer(report.orcid, bio ? bio.name : null);
  const outcomes = Object.fromEntries(report.checks.map((c) => [c.name, c.outcome]));
  const key = report.publicKey;
  const active = Boolean(bio && key && bio.keys.get(await fingerprint(key)) === null);
  const confirmed =
    ["file", "signature", "key"].every((n) => outcomes[n] === Outcome.PASS) &&
    (outcomes.timestamp === Outcome.PASS || (outcomes.timestamp === Outcome.PENDING && active));
  return `${confirmed ? "signed by" : "claims to be by"} ${who}`;
}

/** A hash or fingerprint's first 12 characters, enough to recognise it. */
export const short = (value) => value.replace(/^SHA256:/, "").slice(0, 12) + "…";

const pad = (n) => String(n).padStart(2, "0");
export function formatTime(moment) {
  const d = new Date(moment);
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`
  );
}

/** A bio time (2026-11-23T18:00:00Z) in milliseconds, or null if it isn't a real time. */
function parseTime(text) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/.exec(text);
  if (!m) return null;
  const [year, month, day, hour, minute, second] = m.slice(1).map(Number);
  const time = Date.UTC(year, month - 1, day, hour, minute, second);
  const d = new Date(time);
  const exact =
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day &&
    d.getUTCHours() === hour &&
    d.getUTCMinutes() === minute &&
    d.getUTCSeconds() === second;
  return exact ? time : null;
}
