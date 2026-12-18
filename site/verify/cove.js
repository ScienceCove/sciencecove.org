// .cove files and work records, read strictly.
// Ports of cove.py, records.py and parse_orcid in orcid.py (science-cove-python).

import { FormatError, ascii, fromBase64, latin1, toBase64 } from "./bytes.js";

export class InvalidCoveError extends FormatError {}

const WIDTH = 70;
const block = (label) =>
  `(-----BEGIN ${label}-----\\n(?:[A-Za-z0-9+/=]+\\n)+-----END ${label}-----\\n)`;
const COVE = new RegExp(
  "^((?:(?!-----)[\\x20-\\x7e]+\\n)+)" + // statement: printable ASCII lines
    block("SSH SIGNATURE") +
    block("OPENTIMESTAMPS PROOF") +
    "?$",
);

/**
 * Read a .cove file. Returns { statement, signature, proof }: the statement and the armored
 * signature as bytes exactly as signed, and the proof's decoded bytes (null until stamped).
 * Windows line endings (CRLF), e.g. from Git on Windows, are read as LF, as parse_cove in
 * cove.py does: what was signed and stamped had LF.
 */
export function parseCove(data) {
  const text = latin1(data).replaceAll("\r\n", "\n");
  if (text.includes("\r")) {
    throw new InvalidCoveError("file has a carriage return (CR) that isn't part of a line ending");
  }
  const match = COVE.exec(text);
  if (match === null) throw new InvalidCoveError("not a Science Cove .cove file");
  const [, statement, signature, proof] = match;
  const sshsig = dearmor("SSH SIGNATURE", signature);
  if (latin1(sshsig.subarray(0, 6)) !== "SSHSIG") {
    throw new InvalidCoveError("the signature block isn't an SSH signature");
  }
  return {
    statement: ascii(statement),
    signature: ascii(signature),
    proof: proof ? dearmor("OPENTIMESTAMPS PROOF", proof) : null,
  };
}

/** What the proof stamps: the file before its proof, i.e. the statement and signature. */
export const timestampedData = (cove) => {
  const out = new Uint8Array(cove.statement.length + cove.signature.length);
  out.set(cove.statement);
  out.set(cove.signature, cove.statement.length);
  return out;
};

function armor(label, data) {
  const text = toBase64(data);
  const lines = [];
  for (let i = 0; i < text.length; i += WIDTH) lines.push(text.slice(i, i + WIDTH));
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----\n`].join("\n");
}

/** The data in an armored block, which must be exactly as armor() writes it. */
function dearmor(label, blockText) {
  const body = blockText.split("\n").slice(1, -2).join("");
  let data = null;
  try {
    data = fromBase64(body);
  } catch {
    data = null;
  }
  if (!data || data.length === 0 || armor(label, data) !== blockText) {
    throw new InvalidCoveError(
      `the ${label.toLowerCase()} isn't base64 with padding, 70 characters a line`,
    );
  }
  return data;
}

export class InvalidRecordError extends FormatError {}

/** A record of a newer version than this code reads: unreadable here, not invalid. */
export class NewerRecordError extends InvalidRecordError {}

export const CONTENT_DOI = "content-doi"; // the DOI of the work this file is a version of
export const IN_REPLY_TO_DOI = "in-reply-to-doi"; // the DOI of the work this replies to
// The core fields' names, which a hint can't take.
const CORE = ["sciencecove-record", "orcid", "content-sha256", "in-reply-to-sha256"];

const RECORD =
  /^sciencecove-record: 1\norcid: ([0-9X-]+)\ncontent-sha256: ([0-9a-f]{64})\n(?:in-reply-to-sha256: ([0-9a-f]{64})\n)?((?:[^\n]*\n)*)$/;
// A hint line: a lowercase name, and a value of printable ASCII with no space at either end.
const HINT = /^([a-z0-9]+(?:-[a-z0-9]+)*): ([!-~](?:[ -~]*[!-~])?)$/;
const VERSION = /^sciencecove-record: ([1-9][0-9]*)\n/; // 01 is malformed, not newer
// A DOI as records write it: ASCII letters in lowercase, other printable ASCII as it is, except
// a "%" as %25, a space as %20, and each byte of a non-ASCII character's UTF-8 as %xx in
// lowercase hex ("á" is %c3%a1). As _DOI in records.py.
const DOI = /^10\.[0-9]+(?:\.[0-9]+)*\/(?:[!-$&-@[-~]|%25|%20|%[89a-f][0-9a-f])+$/;
const UTF8 = new TextDecoder("utf-8", { fatal: true });

function isDoi(value) {
  if (!DOI.test(value)) return false;
  const bytes = [];
  for (let i = 0; i < value.length; i++) {
    if (value[i] === "%") {
      bytes.push(parseInt(value.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(value.charCodeAt(i));
    }
  }
  try {
    UTF8.decode(new Uint8Array(bytes)); // the non-ASCII bytes must be valid UTF-8
  } catch {
    return false;
  }
  return true;
}

/** What a known hint's value must be: `kind` names it in messages ("isn't a valid DOI"). */
const DOI_VALUE = Object.freeze({ kind: "DOI", accepts: isDoi });
// Each known hint and what its value must be. A value it doesn't accept is shown as malformed,
// never trusted; unknown hints can't be judged, so they never are. As KNOWN_HINTS in records.py.
export const KNOWN_HINTS = new Map([
  [CONTENT_DOI, DOI_VALUE],
  [IN_REPLY_TO_DOI, DOI_VALUE],
]);

/**
 * Read a work record: { orcid, contentSha256, inReplyToSha256 (or null), hints }, where hints
 * is [[name, value], …] in the record's order. Unknown hints are kept, in any order; a malformed,
 * misplaced or repeated one makes the record invalid. As parse_record in records.py.
 */
export function parseRecord(data) {
  const text = latin1(data);
  if (text.includes("\r")) {
    throw new InvalidRecordError("record has Windows line endings (CRLF); it must use LF only");
  }
  const version = VERSION.exec(text);
  if (version && version[1] !== "1") {
    throw new NewerRecordError(
      `it's a version ${version[1]} record; this verifier reads version 1, and ` +
        "a newer one may read it",
    );
  }
  const match = RECORD.exec(text);
  if (match === null) throw new InvalidRecordError("not a Science Cove work record (version 1)");
  const orcid = match[1];
  let canonical;
  try {
    canonical = parseOrcid(orcid) === orcid;
  } catch {
    canonical = false;
  }
  if (!canonical) throw new InvalidRecordError(`record's orcid '${orcid}' isn't a valid ORCID iD`);
  const inReplyToSha256 = match[3] ?? null;
  const hints = parseHints(match[4], inReplyToSha256 ? 4 : 3);
  return { orcid, contentSha256: match[2], inReplyToSha256, hints };
}

/** The hint lines, which start on line `first` (from 0) of the record. */
function parseHints(text, first) {
  const hints = [];
  text
    .split("\n")
    .slice(0, -1)
    .forEach((line, i) => {
      const hint = HINT.exec(line);
      if (hint === null) {
        throw new InvalidRecordError(`line ${first + i + 1} isn't a well-formed hint`);
      }
      const [, name, value] = hint;
      if (CORE.includes(name)) throw new InvalidRecordError(`${name} is malformed, repeated or out of place`);
      if (hints.some(([seen]) => seen === name)) throw new InvalidRecordError(`hint ${name} is repeated`);
      hints.push([name, value]);
    });
  return hints;
}

/** A record's hint by name, or null. */
export const hint = (record, name) => record.hints.find(([n]) => n === name)?.[1] ?? null;

const ORCID = /^(?:https:\/\/orcid\.org\/)?([0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9Xx])$/;

/** The bare iD (0000-0002-1825-0097) from an iD or an orcid.org URL. */
export function parseOrcid(text) {
  const match = ORCID.exec(text.trim());
  if (match === null) throw new FormatError(`not an ORCID iD: '${text}'`);
  const orcid = match[1].toUpperCase();
  if (checkDigit(orcid.replaceAll("-", "").slice(0, 15)) !== orcid.at(-1)) {
    throw new FormatError(`ORCID iD ${orcid} has the wrong check digit (typo?)`);
  }
  return orcid;
}

/** ISO 7064 MOD 11-2, as ORCID specifies. */
function checkDigit(base) {
  let total = 0;
  for (const digit of base) total = (total + Number(digit)) * 2;
  const result = (12 - (total % 11)) % 11;
  return result === 10 ? "X" : String(result);
}
