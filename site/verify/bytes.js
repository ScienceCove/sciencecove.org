// Byte helpers shared by the verifier modules.

/** Raised for malformed data; the Python code raises ValueError in the same places. */
export class FormatError extends Error {}

/** Raised when this browser can't do a check, e.g. it has no ML-DSA. Never "invalid". */
export class CantCheckError extends Error {}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function equal(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export const ascii = (text) => Uint8Array.from(text, (c) => c.charCodeAt(0));

/** Bytes as a string, one character per byte, so string offsets are byte offsets. */
export function latin1(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return text;
}

export const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export function fromHex(text) {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(text)) throw new FormatError("not hexadecimal");
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

/** Strict base64, like Python's b64decode(validate=True): padding required, no other characters. */
export function fromBase64(text) {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) {
    throw new FormatError("not valid base64");
  }
  return ascii(atob(text));
}

export const toBase64 = (bytes) => btoa(latin1(bytes));

async function digest(name, data) {
  return new Uint8Array(await crypto.subtle.digest(name, data));
}
export const sha1 = (data) => digest("SHA-1", data);
export const sha256 = (data) => digest("SHA-256", data);
export const sha512 = (data) => digest("SHA-512", data);

/** SSH wire-format fields; FormatError if the data runs out (as sshsig.py's _Reader). */
export class Reader {
  constructor(data) {
    this.data = data;
    this.pos = 0;
  }
  take(size) {
    if (this.pos + size > this.data.length) throw new FormatError("truncated");
    this.pos += size;
    return this.data.subarray(this.pos - size, this.pos);
  }
  u32() {
    const b = this.take(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  }
  string() {
    return this.take(this.u32());
  }
  end() {
    if (this.pos !== this.data.length) throw new FormatError("trailing data");
  }
}

export function u32be(value) {
  return Uint8Array.of(value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255);
}

/** An SSH string: a 4-byte big-endian length, then the bytes. */
export const sshString = (data) => concat(u32be(data.length), data);
