// OpenTimestamps proofs and Bitcoin block headers.
// Follows python-opentimestamps (what timestamps.py in science-cove-python uses) for reading
// proofs, and python-bitcoinlib's CheckBlockHeader for headers.

import { CantCheckError, FormatError, ascii, concat, equal, sha1, sha256, toHex } from "./bytes.js";

export class TimestampError extends FormatError {}

const HEADER_MAGIC = concat(
  Uint8Array.of(0),
  ascii("OpenTimestamps"),
  Uint8Array.of(0, 0),
  ascii("Proof"),
  Uint8Array.of(0, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94),
);
const MAX_LENGTH = 4096; // longest message or op result
const MAX_PAYLOAD = 8192;
const MAX_URI = 1000;
const URI_CHARS = /^[A-Za-z0-9\-._/:]*$/;
const MAX_HEIGHT = 2n ** 32n - 1n;
const RECURSION_LIMIT = 256;

const PENDING = "83dfe30d2ef90c8e";
const BITCOIN = "0588960d73d71901";
const LITECOIN = "06869a0d73d71b45";
const ETHEREUM = "30fe8087b5c7ead7";

class Context {
  constructor(data) {
    this.data = data;
    this.pos = 0;
  }
  bytes(length) {
    if (this.pos + length > this.data.length) throw new TimestampError("truncated");
    this.pos += length;
    return this.data.subarray(this.pos - length, this.pos);
  }
  uint8() {
    return this.bytes(1)[0];
  }
  varuint() {
    let value = 0n;
    for (let i = 0; i < 9; i++) {
      const b = this.uint8();
      value |= BigInt(b & 0x7f) << BigInt(7 * i);
      if (!(b & 0x80)) return value;
    }
    throw new TimestampError("varuint exceeds 9 bytes");
  }
  varbytes(max, min = 0) {
    const length = this.varuint();
    if (length > BigInt(max)) throw new TimestampError("varbytes max length exceeded");
    if (length < BigInt(min)) throw new TimestampError("varbytes min length not met");
    return this.bytes(Number(length));
  }
  end() {
    if (this.pos !== this.data.length) throw new TimestampError("trailing data");
  }
}

// Ops by tag: [name, has an argument, max message length, digest length for file hashes]
const OPS = {
  0xf0: ["append", true],
  0xf1: ["prepend", true],
  0xf2: ["reverse", false],
  0xf3: ["hexlify", false, MAX_LENGTH / 2],
  0x02: ["sha1", false, MAX_LENGTH, 20],
  0x03: ["ripemd160", false, MAX_LENGTH, 20],
  0x08: ["sha256", false, MAX_LENGTH, 32],
  0x67: ["keccak256", false],
};

function readOp(ctx, tag) {
  const spec = OPS[tag];
  if (!spec) throw new TimestampError(`unknown operation tag 0x${tag.toString(16)}`);
  const [name, takesArg, maxMsg = MAX_LENGTH] = spec;
  const arg = takesArg ? ctx.varbytes(MAX_LENGTH, 1) : null;
  return { name, arg, maxMsg, key: `${tag}:${arg ? toHex(arg) : ""}` };
}

async function apply(op, msg) {
  if (msg.length > op.maxMsg) throw new TimestampError(`message too long for ${op.name}`);
  let result;
  switch (op.name) {
    case "append":
      result = concat(msg, op.arg);
      break;
    case "prepend":
      result = concat(op.arg, msg);
      break;
    case "reverse":
      result = msg.slice().reverse();
      break;
    case "hexlify":
      result = ascii(toHex(msg));
      break;
    case "sha1":
      result = await sha1(msg);
      break;
    case "ripemd160":
      result = ripemd160(msg);
      break;
    case "sha256":
      result = await sha256(msg);
      break;
    default: // keccak256: only in old Ethereum proofs, which Science Cove never makes
      throw new CantCheckError(`this page can't compute ${op.name} yet`);
  }
  if (result.length > MAX_LENGTH) throw new TimestampError(`result too long for ${op.name}`);
  return result;
}

function readAttestation(ctx) {
  const tag = toHex(ctx.bytes(8));
  const payload = ctx.varbytes(MAX_PAYLOAD);
  const inner = new Context(payload);
  let attestation;
  if (tag === PENDING) {
    const uri = inner.varbytes(MAX_URI);
    const text = String.fromCharCode(...uri);
    if (!URI_CHARS.test(text)) throw new TimestampError("invalid calendar URI");
    attestation = { kind: "pending", uri: text, key: `p:${text}` };
  } else if ([BITCOIN, LITECOIN, ETHEREUM].includes(tag)) {
    const height = inner.varuint();
    if (height > MAX_HEIGHT) throw new TimestampError("block height too large");
    const kind = tag === BITCOIN ? "bitcoin" : "other";
    attestation = { kind, height: Number(height), key: `${tag}:${height}` };
  } else {
    return { kind: "unknown", key: `${tag}:${toHex(payload)}` };
  }
  inner.end();
  return attestation;
}

async function readTimestamp(ctx, msg, depth) {
  if (depth === 0) throw new TimestampError("proof is nested too deeply");
  const node = { msg, attestations: new Map(), ops: new Map() };
  const tagOrAttestation = async (tag) => {
    if (tag === 0x00) {
      const attestation = readAttestation(ctx);
      node.attestations.set(attestation.key, attestation);
      return;
    }
    const op = readOp(ctx, tag);
    if (node.ops.has(op.key)) throw new TimestampError(`op ${op.name} repeated`);
    const result = await apply(op, msg);
    node.ops.set(op.key, await readTimestamp(ctx, result, depth - 1));
  };
  let tag = ctx.uint8();
  while (tag === 0xff) {
    await tagOrAttestation(ctx.uint8());
    tag = ctx.uint8();
  }
  await tagOrAttestation(tag);
  return node;
}

/** Read a detached proof (.ots bytes): { fileDigest, timestamp }. */
export async function readProof(proof) {
  try {
    const ctx = new Context(proof);
    if (!equal(ctx.bytes(HEADER_MAGIC.length), HEADER_MAGIC)) {
      throw new TimestampError("bad magic bytes");
    }
    if (ctx.uint8() !== 1) throw new TimestampError("unsupported version");
    const tag = ctx.uint8();
    const spec = OPS[tag];
    if (!spec || spec[3] === undefined) throw new TimestampError("unknown file hash operation");
    const fileDigest = ctx.bytes(spec[3]).slice();
    const timestamp = await readTimestamp(ctx, fileDigest, RECURSION_LIMIT);
    ctx.end();
    return { fileDigest, timestamp };
  } catch (e) {
    if (e instanceof TimestampError) {
      throw new TimestampError(`not an OpenTimestamps proof (${e.message})`);
    }
    throw e;
  }
}

/** Every (msg, attestation) in the tree under `node`. */
function* allAttestations(node) {
  for (const attestation of node.attestations.values()) yield [node.msg, attestation];
  for (const child of node.ops.values()) yield* allAttestations(child);
}

/** Every pending attestation, with the node it belongs to. */
function* pending(node) {
  for (const attestation of node.attestations.values()) {
    if (attestation.kind === "pending") yield [node, attestation];
  }
  for (const child of node.ops.values()) yield* pending(child);
}

function bitcoinHeights(node) {
  const heights = new Set();
  for (const [, a] of allAttestations(node)) if (a.kind === "bitcoin") heights.add(a.height);
  return [...heights].sort((a, b) => a - b);
}

/** Whether the proof is for exactly `data`. */
export async function hashMatches(proof, data) {
  return equal(proof.fileDigest, await sha256(data));
}

/** The Bitcoin block heights the proof names, lowest first; unchecked until confirmations(). */
export const bitcoinBlocks = (proof) => bitcoinHeights(proof.timestamp);

/** The calendars (hostnames) that promised to put the proof into Bitcoin. */
export function pendingCalendars(proof) {
  const hosts = new Set();
  for (const [, a] of pending(proof.timestamp)) hosts.add(host(a.uri));
  return [...hosts].sort();
}

/**
 * Each block the proof names (lowest first) as { height, calendars, block }, checked against
 * `blocks` (height -> block or null): the proof must lead to the block's merkle root.
 */
export function confirmations(proof, blocks) {
  const calendars = new Map();
  for (const [node, a] of pending(proof.timestamp)) {
    for (const height of bitcoinHeights(node)) {
      if (!calendars.has(height)) calendars.set(height, new Set());
      calendars.get(height).add(host(a.uri));
    }
  }
  for (const [digest, a] of allAttestations(proof.timestamp)) {
    if (a.kind !== "bitcoin") continue;
    const block = blocks.get(a.height);
    if (!block) continue; // can't check this block right now
    if (digest.length !== 32 || !equal(digest, block.merkleRoot)) {
      throw new TimestampError(`the proof doesn't match Bitcoin block ${a.height}`);
    }
  }
  return bitcoinHeights(proof.timestamp).map((height) => ({
    height,
    calendars: [...(calendars.get(height) ?? [])].sort(),
    block: blocks.get(height) ?? null,
  }));
}

export function host(url) {
  try {
    return new URL(url).hostname || url;
  } catch {
    return url;
  }
}

const POW_LIMIT = (1n << 224n) - 1n; // Bitcoin mainnet

function littleEndian(bytes) {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]);
  return value;
}

/** Bitcoin's compact target encoding, as python-bitcoinlib decodes it. */
function fromCompact(bits) {
  const size = (bits >>> 24) & 0xff;
  const mantissa = BigInt(bits & 0xffffff);
  return size <= 3 ? mantissa >> BigInt(8 * (3 - size)) : mantissa << BigInt(8 * (size - 3));
}

/**
 * A block from its raw header, if the header hashes to `blockHash` and meets the difficulty
 * target it states (the target isn't compared with the real chain's). Throws if not.
 */
export async function checkBlock(height, blockHash, header, sources) {
  const invalid = (why) => new TimestampError(`Bitcoin block ${height}'s header is invalid (${why})`);
  if (header.length !== 80) throw invalid("not 80 bytes");
  const hash = await sha256(await sha256(header));
  if (toHex(hash.slice().reverse()) !== blockHash) throw invalid("header doesn't hash to its block");
  const word = (offset) => Number(littleEndian(header.subarray(offset, offset + 4)));
  const target = fromCompact(word(72));
  if (!(target > 0n && target <= POW_LIMIT)) throw invalid("nBits below minimum work");
  if (littleEndian(hash) > target) throw invalid("hash doesn't match nBits");
  return {
    height,
    hash: blockHash,
    time: new Date(word(68) * 1000),
    sources: [...sources],
    merkleRoot: header.slice(36, 68),
  };
}

// RIPEMD-160, which some old proofs use. Test vectors: "" -> 9c1185a5..., "abc" -> 8eb208f7...
const RL = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5,
  2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4,
  13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RR = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8,
  12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15,
  0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const SL = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15,
  9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14,
  15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const SR = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12,
  7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14,
  6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

function f(j, x, y, z) {
  if (j < 16) return x ^ y ^ z;
  if (j < 32) return (x & y) | (~x & z);
  if (j < 48) return (x | ~y) ^ z;
  if (j < 64) return (x & z) | (y & ~z);
  return x ^ (y | ~z);
}

const rotl = (x, n) => (x << n) | (x >>> (32 - n));

export function ripemd160(message) {
  const length = message.length;
  const padded = new Uint8Array((((length + 8) >> 6) + 1) * 64);
  padded.set(message);
  padded[length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (length * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(length / 0x20000000), true);
  let h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  for (let offset = 0; offset < padded.length; offset += 64) {
    const x = Array.from({ length: 16 }, (_, i) => view.getUint32(offset + 4 * i, true));
    let [al, bl, cl, dl, el] = h;
    let [ar, br, cr, dr, er] = h;
    for (let j = 0; j < 80; j++) {
      let t = (rotl((al + f(j, bl, cl, dl) + x[RL[j]] + KL[j >> 4]) | 0, SL[j]) + el) | 0;
      [al, el, dl, cl, bl] = [el, dl, rotl(cl, 10), bl, t];
      t = (rotl((ar + f(79 - j, br, cr, dr) + x[RR[j]] + KR[j >> 4]) | 0, SR[j]) + er) | 0;
      [ar, er, dr, cr, br] = [er, dr, rotl(cr, 10), br, t];
    }
    h = [
      (h[1] + cl + dr) | 0,
      (h[2] + dl + er) | 0,
      (h[3] + el + ar) | 0,
      (h[4] + al + br) | 0,
      (h[0] + bl + cr) | 0,
    ];
  }
  const out = new Uint8Array(20);
  const outView = new DataView(out.buffer);
  h.forEach((word, i) => outView.setUint32(4 * i, word >>> 0, true));
  return out;
}
