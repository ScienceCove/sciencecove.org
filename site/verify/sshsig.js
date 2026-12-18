// SSH signatures (OpenSSH's SSHSIG format), checked with the browser's WebCrypto.
// Ports of sshsig.py, signature_public_key in signing.py and fingerprint in keys.py.
// As strict as sshsig.py: hash sha512 only, version 1 only, and a security key's
// signature must say the key was touched.

import {
  CantCheckError,
  FormatError,
  Reader,
  ascii,
  concat,
  equal,
  fromBase64,
  latin1,
  sha256,
  sha512,
  sshString,
  toBase64,
  u32be,
} from "./bytes.js";

export const KEY_TYPES = ["ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-mldsa44-ed25519"];

export class InvalidKeyError extends FormatError {}

const MAGIC = ascii("SSHSIG");
const HASH = ascii("sha512");
const USER_PRESENCE = 0x01; // a security key's flag: the key was touched
// The composite ML-DSA-44 and Ed25519 scheme (draft-ietf-lamps-pq-composite-sigs).
const COMPOSITE_PREFIX = ascii("CompositeAlgorithmSignatures2025");
const COMPOSITE_LABEL = ascii("COMPSIG-MLDSA44-Ed25519-SHA512");
const MLDSA44_PUBLIC_KEY = 1312;
const MLDSA44_SIGNATURE = 2420;

/** The SHA256:... fingerprint of an OpenSSH public key line ("type base64"). */
export async function fingerprint(publicKey) {
  const fields = publicKey.split(/\s+/).filter(Boolean);
  if (fields.length < 2 || !KEY_TYPES.includes(fields[0])) {
    throw new InvalidKeyError(`expected one of ${KEY_TYPES.join(", ")} public keys`);
  }
  let blob;
  try {
    blob = fromBase64(fields[1]);
    if (blob.length < 4) throw new FormatError("short");
  } catch {
    throw new InvalidKeyError("public key is not valid base64");
  }
  const length = new Reader(blob).u32();
  if (latin1(blob.subarray(4, 4 + length)) !== fields[0]) {
    throw new InvalidKeyError("public key type doesn't match its contents");
  }
  return "SHA256:" + toBase64(await sha256(blob)).replace(/=+$/, "");
}

/** The signer's public key ("type base64") in an armored SSHSIG signature, unchecked. */
export async function signaturePublicKey(signature) {
  let publicKey;
  try {
    const text = asciiText(signature);
    const body = text.split("-----")[2];
    if (body === undefined) throw new FormatError("no body");
    const blob = fromBase64(body.split(/\s+/).join(""));
    if (latin1(blob.subarray(0, 6)) !== "SSHSIG") throw new FormatError("not SSHSIG");
    const key = sshStringAt(blob, 10); // after the magic and the version number
    const keyType = asciiText(sshStringAt(key, 0));
    publicKey = `${keyType} ${toBase64(key)}`;
  } catch {
    throw new FormatError("not an SSH signature");
  }
  await fingerprint(publicKey); // an accepted type; InvalidKeyError if not
  return publicKey;
}

function sshStringAt(data, offset) {
  if (offset + 4 > data.length) throw new FormatError("truncated");
  const length = new Reader(data.subarray(offset, offset + 4)).u32();
  if (offset + 4 + length > data.length) throw new FormatError("truncated");
  return data.subarray(offset + 4, offset + 4 + length);
}

function asciiText(bytes) {
  if (bytes.some((b) => b > 0x7f)) throw new FormatError("not ASCII");
  return latin1(bytes);
}

/**
 * Whether `signature` (armored bytes) is valid over `data` in `namespace`, made by `publicKey`.
 * Throws CantCheckError if this browser can't check the key type.
 */
export async function verify(data, signature, namespace, publicKey) {
  await fingerprint(publicKey);
  const keyBlob = fromBase64(publicKey.split(/\s+/)[1]);
  try {
    const blob = new Reader(dearmor(signature));
    if (!equal(blob.take(MAGIC.length), MAGIC) || blob.u32() !== 1) return false;
    const signer = blob.string();
    const signedNamespace = blob.string();
    blob.string(); // reserved: not signed, and to be ignored, says PROTOCOL.sshsig
    if (!equal(signer, keyBlob) || latin1(signedNamespace) !== namespace) return false;
    if (!equal(blob.string(), HASH)) return false;
    const rawSignature = blob.string();
    blob.end();
    const signed = concat(
      MAGIC,
      ...[ascii(namespace), new Uint8Array(), HASH, await sha512(data)].map(sshString),
    );
    return await verifyKey(keyBlob, rawSignature, signed);
  } catch (e) {
    if (e instanceof FormatError) return false; // malformed
    throw e;
  }
}

async function verifyKey(keyBlob, signature, signed) {
  const key = new Reader(keyBlob);
  const sig = new Reader(signature);
  const keyType = latin1(key.string());
  if (latin1(sig.string()) !== keyType) return false;
  let publicKey, raw, message;
  if (keyType === "ssh-ed25519") {
    publicKey = key.string();
    raw = sig.string();
    message = signed;
  } else if (keyType === "sk-ssh-ed25519@openssh.com") {
    publicKey = key.string();
    const application = key.string();
    raw = sig.string();
    const flags = sig.take(1);
    const counter = sig.u32();
    if (!(flags[0] & USER_PRESENCE)) return false;
    message = concat(await sha256(application), flags, u32be(counter), await sha256(signed));
  } else if (keyType === "ssh-mldsa44-ed25519") {
    const composite = key.string();
    const both = sig.string();
    if (composite.length !== MLDSA44_PUBLIC_KEY + 32 || both.length !== MLDSA44_SIGNATURE + 64) {
      return false;
    }
    key.end();
    sig.end();
    message = concat(COMPOSITE_PREFIX, COMPOSITE_LABEL, Uint8Array.of(0), await sha512(signed));
    // Both halves must verify. Ed25519 first: if it fails, the signature is invalid even in a
    // browser that can't check ML-DSA.
    const ed25519Valid = await ed25519Verify(
      composite.subarray(MLDSA44_PUBLIC_KEY),
      both.subarray(MLDSA44_SIGNATURE),
      message,
    );
    if (!ed25519Valid) return false;
    return mldsa44Verify(
      composite.subarray(0, MLDSA44_PUBLIC_KEY),
      both.subarray(0, MLDSA44_SIGNATURE),
      message,
    );
  } else {
    return false;
  }
  key.end();
  sig.end();
  if (raw.length !== 64 || publicKey.length !== 32) return false;
  return ed25519Verify(publicKey, raw, message);
}

async function ed25519Verify(publicKey, signature, message) {
  let key;
  try {
    key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
  } catch (e) {
    if (e.name === "NotSupportedError") {
      throw new CantCheckError("this browser can't check Ed25519 signatures; update it");
    }
    return false; // not a valid public key
  }
  try {
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, message);
  } catch (e) {
    // Never expected; "couldn't check" rather than stop checking every other file.
    throw new CantCheckError(`this browser failed to check an Ed25519 signature (${e.name})`);
  }
}

// WebCrypto has ML-DSA only in some browsers so far ("Modern Algorithms in WebCrypto"),
// e.g. recent Chrome and Edge.
const NO_MLDSA =
  "this browser can't check post-quantum (ML-DSA) signatures yet. " +
  "Use a recent Chrome or Edge, or sci-cove verify";

async function mldsa44Verify(publicKey, signature, message) {
  let key;
  try {
    key = await crypto.subtle.importKey("raw-public", publicKey, { name: "ML-DSA-44" }, false, [
      "verify",
    ]);
  } catch (e) {
    if (e.name === "DataError") return false; // supported, but not a valid key
    throw new CantCheckError(NO_MLDSA);
  }
  try {
    return await crypto.subtle.verify(
      { name: "ML-DSA-44", context: COMPOSITE_LABEL },
      key,
      signature,
      message,
    );
  } catch {
    throw new CantCheckError(NO_MLDSA); // e.g. ML-DSA without contexts
  }
}

/** The SSHSIG blob in an armored signature (bytes). */
function dearmor(signature) {
  const parts = asciiText(signature).split("-----");
  if (
    parts.length !== 5 ||
    parts[0] ||
    parts[1] !== "BEGIN SSH SIGNATURE" ||
    parts[3] !== "END SSH SIGNATURE"
  ) {
    throw new FormatError("not an armored SSH signature");
  }
  if (parts[4].trim()) throw new FormatError("text after the signature");
  return fromBase64(parts[2].split(/\s+/).join(""));
}
