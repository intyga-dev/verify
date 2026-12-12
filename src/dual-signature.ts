// ADR 032 / DIV §4.4.2a: the INTYGA hybrid witness `ES256+ML-DSA-65`. Two standard primitives over
// one tagged message, both of which MUST verify. node:crypto only — the same zero-dependency surface
// as the rest of this package (ML-DSA needs Node ≥ 24.8; on an older runtime key import throws and
// every dual witness is refused, never skipped).
//
// Byte contract (normative, identical in every port):
//   M         = ASCII("INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65") ‖ 0x00 ‖ UTF-8(signed payload)
//   publicKey = P-256 SPKI (91 bytes, uncompressed point) ‖ ML-DSA-65 SPKI (1974 bytes) = 2065 bytes
//   signature = ECDSA r ‖ s (IEEE P1363, 64 bytes) ‖ ML-DSA-65 signature (3309 bytes) = 3373 bytes
// The ES256 half is ECDSA P-256 / SHA-256 over M; the ML-DSA half is pure ML-DSA-65 with an EMPTY
// context over M. DER is never accepted inside the dual layout.

import crypto from "node:crypto"

/** The `sigAlg` label of a dual witness. Recognised: verified as dual or refused, never as ES256. */
export const DUAL_SIG_ALG = "ES256+ML-DSA-65"
/** The DEWP anchor algorithm label for a pure ML-DSA-65 anchor signature. */
export const ML_DSA_65 = "ML-DSA-65"

/** Domain tag; the trailing 0x00 is appended by `dualSignatureMessage` and never occurs in JCS. */
export const DUAL_SIG_TAG = "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65"

export const P256_SPKI_PREFIX_HEX = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
export const ML_DSA_65_SPKI_PREFIX_HEX = "308207b2300b0609608648016503040312038207a100"
export const P256_SPKI_LENGTH = 91
export const ML_DSA_65_SPKI_LENGTH = 1974
export const DUAL_PUBLIC_KEY_LENGTH = P256_SPKI_LENGTH + ML_DSA_65_SPKI_LENGTH // 2065
export const ML_DSA_65_SIGNATURE_LENGTH = 3309
export const DUAL_SIGNATURE_LENGTH = 64 + ML_DSA_65_SIGNATURE_LENGTH // 3373

const P256_PREFIX = Buffer.from(P256_SPKI_PREFIX_HEX, "hex")
const ML_DSA_PREFIX = Buffer.from(ML_DSA_65_SPKI_PREFIX_HEX, "hex")

// RFC 4648 §4 base64, standard alphabet, padded — the only spelling ADR 032 defines for the dual
// key and signature. A lenient decoder (Buffer.from) would also take base64url and stray characters.
const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

function strictBase64(value: string): Buffer | null {
  if (typeof value !== "string" || !STRICT_BASE64.test(value)) return null
  const bytes = Buffer.from(value, "base64")
  // Canonical only: non-zero trailing bits in the last quantum decode to the same bytes, so the
  // re-encoding must reproduce the input exactly.
  return bytes.toString("base64") === value ? bytes : null
}

let mlDsaSupport: boolean | undefined
/**
 * Whether this runtime implements ML-DSA-65 (Node ≥ 24.8). A runtime without it must report a dual
 * witness as UNSUPPORTED — never verified, never silently skipped, and never "invalid".
 */
export function mlDsaSupported(): boolean {
  if (mlDsaSupport === undefined) {
    try {
      // Any 1952 bytes are a well-formed ML-DSA-65 public key (rho ‖ packed t1), so this probes the
      // implementation, not the key.
      const probe = Buffer.concat([ML_DSA_PREFIX, Buffer.alloc(ML_DSA_65_SPKI_LENGTH - ML_DSA_PREFIX.length)])
      mlDsaSupport =
        crypto.createPublicKey({ key: probe, format: "der", type: "spki" }).asymmetricKeyType === "ml-dsa-65"
    } catch {
      mlDsaSupport = false
    }
  }
  return mlDsaSupport
}

/** The reason a runtime without ML-DSA gives for a dual witness or an ML-DSA-65 anchor. */
export const ML_DSA_UNSUPPORTED_REASON =
  "ES256+ML-DSA-65 is unsupported: this runtime has no ML-DSA-65 implementation (Node 24.8 or later is required)"

/** M = tag ‖ 0x00 ‖ UTF-8(payload). */
export function dualSignatureMessage(payload: string): Buffer {
  return Buffer.concat([Buffer.from(DUAL_SIG_TAG, "ascii"), Buffer.from([0]), Buffer.from(payload, "utf8")])
}

/** The two components of a decoded dual key, both still as SPKI DER. */
export interface DualPublicKeyParts {
  p256Spki: Buffer
  mlDsaSpki: Buffer
}

/**
 * Split a decoded 2065-byte dual key after checking the length, both fixed prefixes byte for byte and
 * that the P-256 point is on the curve (key import rejects an off-curve point). Null on any deviation.
 */
export function parseDualPublicKeyBytes(bytes: Buffer): DualPublicKeyParts | null {
  if (bytes.length !== DUAL_PUBLIC_KEY_LENGTH) return null
  const p256Spki = bytes.subarray(0, P256_SPKI_LENGTH)
  const mlDsaSpki = bytes.subarray(P256_SPKI_LENGTH)
  if (!p256Spki.subarray(0, P256_PREFIX.length).equals(P256_PREFIX)) return null
  if (!mlDsaSpki.subarray(0, ML_DSA_PREFIX.length).equals(ML_DSA_PREFIX)) return null
  // 0x04 = uncompressed point (the prefix ends in the BIT STRING header, so this is the point byte).
  if (p256Spki[P256_PREFIX.length] !== 0x04) return null
  return { p256Spki, mlDsaSpki }
}

/** Parse a base64 dual key (strict standard alphabet, padded). Null when it is not one. */
export function parseDualPublicKey(publicKeyB64: string): DualPublicKeyParts | null {
  const bytes = strictBase64(publicKeyB64)
  return bytes ? parseDualPublicKeyBytes(bytes) : null
}

/** True when `publicKeyB64` is a well-formed dual key by layout (prefixes and length). */
export function isDualPublicKey(publicKeyB64: string): boolean {
  return parseDualPublicKey(publicKeyB64) !== null
}

/** Import both halves, pinned to P-256 and ML-DSA-65. Throws on anything else (off-curve included). */
function importDualKey(parts: DualPublicKeyParts): { ec: crypto.KeyObject; mlDsa: crypto.KeyObject } {
  const ec = crypto.createPublicKey({ key: parts.p256Spki, format: "der", type: "spki" })
  if (ec.asymmetricKeyType !== "ec" || ec.asymmetricKeyDetails?.namedCurve !== "prime256v1")
    throw new Error("dual key's first component is not P-256")
  const mlDsa = crypto.createPublicKey({ key: parts.mlDsaSpki, format: "der", type: "spki" })
  if (mlDsa.asymmetricKeyType !== "ml-dsa-65") throw new Error("dual key's second component is not ML-DSA-65")
  return { ec, mlDsa }
}

/**
 * The P-256 component of a dual key as `p256:<x>:<y>` (base64url coordinates), or null. Used ONLY
 * for distinct-key counting (quorum, DIV §4.4.6), where a dual key and its P-256 component are the
 * same key. Never a trust decision.
 */
export function dualKeyP256Point(publicKeyB64: string): { x: string; y: string } | null {
  const parts = parseDualPublicKey(publicKeyB64)
  if (!parts) return null
  try {
    const jwk = importDualKey(parts).ec.export({ format: "jwk" })
    return jwk.x && jwk.y ? { x: jwk.x, y: jwk.y } : null
  } catch {
    return null
  }
}

/**
 * Verify an `ES256+ML-DSA-65` dual signature over `payload` (the canonical payload, or a DEWP leaf's
 * `signedPayload`) under a TRUSTED dual key. Both halves must verify; any other outcome is false.
 * Never throws.
 */
export function verifyDualSignature(publicKeyB64: string, payload: string, signatureB64: string): boolean {
  try {
    if (typeof payload !== "string") return false
    const parts = parseDualPublicKey(publicKeyB64)
    if (!parts) return false
    const signature = strictBase64(signatureB64)
    if (!signature || signature.length !== DUAL_SIGNATURE_LENGTH) return false
    const { ec, mlDsa } = importDualKey(parts)
    const message = dualSignatureMessage(payload)
    const ecOk = crypto.verify(
      "sha256",
      message,
      { key: ec, dsaEncoding: "ieee-p1363" },
      signature.subarray(0, 64),
    )
    const mlDsaOk = crypto.verify(null, message, mlDsa, signature.subarray(64))
    return ecOk && mlDsaOk
  } catch {
    return false
  }
}

/**
 * Produce a dual signature (helper for producers and tests; a relying party never needs it). The P-256
 * private key MUST be one generated for this pair and never used for a plain ES256 witness (ADR 032).
 */
export function signDual(
  payload: string,
  ecPrivateKey: crypto.KeyObject,
  mlDsaPrivateKey: crypto.KeyObject,
): string {
  const message = dualSignatureMessage(payload)
  const ec = crypto.sign("sha256", message, { key: ecPrivateKey, dsaEncoding: "ieee-p1363" })
  const mlDsa = crypto.sign(null, message, mlDsaPrivateKey)
  return Buffer.concat([ec, mlDsa]).toString("base64")
}

/** Encode a dual public key from its two KeyObjects (P-256, ML-DSA-65). */
export function encodeDualPublicKey(ecPublicKey: crypto.KeyObject, mlDsaPublicKey: crypto.KeyObject): string {
  const bytes = Buffer.concat([
    ecPublicKey.export({ format: "der", type: "spki" }),
    mlDsaPublicKey.export({ format: "der", type: "spki" }),
  ])
  if (!parseDualPublicKeyBytes(bytes)) throw new Error("keys do not form an ES256+ML-DSA-65 dual key")
  return bytes.toString("base64")
}

/**
 * A P-256 key as an exact, uncompressed SPKI and nothing else. Node's DER import tolerates TRAILING
 * bytes, which would let a 2065-byte dual key import as its P-256 component — and a trusted dual key
 * must never verify a plain ES256 witness (ADR 032 key identity). Every SPKI-to-ES256 import in this
 * package goes through here.
 */
export function exactSpkiKey(der: Buffer): crypto.KeyObject {
  // Outer SEQUENCE length must account for every byte.
  if (der.length < 2 || der[0] !== 0x30) throw new Error("not a DER SEQUENCE")
  let len: number
  let header: number
  const first = der[1] as number
  if (first < 0x80) {
    len = first
    header = 2
  } else {
    const n = first & 0x7f
    if (n < 1 || n > 3 || der.length < 2 + n) throw new Error("unsupported DER length")
    len = 0
    for (let i = 0; i < n; i++) len = len * 256 + (der[2 + i] as number)
    header = 2 + n
  }
  if (header + len !== der.length) throw new Error("trailing or missing bytes after the SPKI")
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" })
}
