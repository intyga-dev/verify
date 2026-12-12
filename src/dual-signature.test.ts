// ADR 032 dual-signature primitives. The shared behaviour is pinned by the `postQuantum` section of
// verifier-parity-vectors.json; these cover the byte-level rules a vector states only implicitly.
import assert from "node:assert/strict"
import crypto from "node:crypto"
import { test } from "node:test"
import {
  DUAL_PUBLIC_KEY_LENGTH,
  DUAL_SIGNATURE_LENGTH,
  dualKeyP256Point,
  dualSignatureMessage,
  encodeDualPublicKey,
  exactSpkiKey,
  isDualPublicKey,
  mlDsaSupported,
  signDual,
  verifyDualSignature,
} from "./dual-signature.ts"
import { signingKeyAliasIdentity, verifyEcdsaP256 } from "./index.ts"
import {
  anchorDigest,
  signAnchor,
  verifyAnchorQuorum,
  verifyAnchorSignature,
  type AnchorInput,
} from "./ledger-anchor.ts"

const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })
const ml = crypto.generateKeyPairSync("ml-dsa-65")
const dualKey = encodeDualPublicKey(ec.publicKey, ml.publicKey)
const p256Spki = ec.publicKey.export({ format: "der", type: "spki" }).toString("base64")

test("this runtime implements ML-DSA-65", () => {
  assert.equal(mlDsaSupported(), true)
})

test("the dual message is tag ‖ 0x00 ‖ payload, and both halves must verify", () => {
  const m = dualSignatureMessage("{}")
  assert.equal(m.toString("latin1"), "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65\u0000{}")
  const sig = signDual("{}", ec.privateKey, ml.privateKey)
  assert.equal(Buffer.from(sig, "base64").length, DUAL_SIGNATURE_LENGTH)
  assert.equal(Buffer.from(dualKey, "base64").length, DUAL_PUBLIC_KEY_LENGTH)
  assert.equal(verifyDualSignature(dualKey, "{}", sig), true)
  assert.equal(verifyDualSignature(dualKey, "{ }", sig), false)
  // Neither half verifies as a standalone signature over the payload.
  const bytes = Buffer.from(sig, "base64")
  assert.equal(verifyEcdsaP256(p256Spki, "{}", bytes.subarray(0, 64).toString("base64")), false)
  assert.equal(crypto.verify(null, Buffer.from("{}"), ml.publicKey, bytes.subarray(64)), false)
})

test("only canonical padded standard base64 is accepted for the key and the signature", () => {
  const sig = signDual("x", ec.privateKey, ml.privateKey)
  assert.equal(verifyDualSignature(dualKey, "x", `${sig}\n`), false)
  assert.equal(verifyDualSignature(dualKey, "x", sig.replace(/=+$/, "")), false)
  // 3373 bytes leave one byte in the last quantum: "xx==" with non-zero trailing bits decodes alike.
  const last = sig.slice(-4)
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  const bumped = `${last[0]}${alphabet[(alphabet.indexOf(last[1] as string) + 1) % 64]}==`
  const nonCanonical = `${sig.slice(0, -4)}${bumped}`
  if (Buffer.from(nonCanonical, "base64").equals(Buffer.from(sig, "base64")))
    assert.equal(verifyDualSignature(dualKey, "x", nonCanonical), false)
  assert.equal(isDualPublicKey(dualKey), true)
  assert.equal(isDualPublicKey(Buffer.from(dualKey, "base64").toString("base64url")), false)
  assert.equal(isDualPublicKey(p256Spki), false)
})

test("an off-curve P-256 component refuses the dual key", () => {
  const bytes = Buffer.from(dualKey, "base64")
  bytes[90] = (bytes[90] as number) ^ 0x01 // last byte of y
  const offCurve = bytes.toString("base64")
  assert.equal(isDualPublicKey(offCurve), true, "layout alone still matches")
  assert.equal(dualKeyP256Point(offCurve), null)
  assert.equal(verifyDualSignature(offCurve, "x", signDual("x", ec.privateKey, ml.privateKey)), false)
})

test("a dual key never imports as its P-256 component for ES256", () => {
  assert.throws(() => exactSpkiKey(Buffer.from(dualKey, "base64")))
  assert.equal(exactSpkiKey(Buffer.from(p256Spki, "base64")).asymmetricKeyType, "ec")
  const es = crypto
    .sign("sha256", Buffer.from("x"), { key: ec.privateKey, dsaEncoding: "ieee-p1363" })
    .toString("base64")
  assert.equal(verifyEcdsaP256(p256Spki, "x", es), true)
  assert.equal(verifyEcdsaP256(dualKey, "x", es), false)
})

test("a dual key and its P-256 component share one alias identity", () => {
  assert.equal(signingKeyAliasIdentity(dualKey), signingKeyAliasIdentity(p256Spki))
  const other = encodeDualPublicKey(ec.publicKey, crypto.generateKeyPairSync("ml-dsa-65").publicKey)
  assert.equal(signingKeyAliasIdentity(other), signingKeyAliasIdentity(dualKey))
})

test("ML-DSA-65 anchors: pure, empty context, over the raw digest; key type pinned", () => {
  const a: AnchorInput = {
    dailyRoot: "a".repeat(64),
    timestamp: "2026-12-07T00:00:00.000Z",
    issuer: "https://anchor.example",
    algorithm: "ML-DSA-65",
    seqStart: "1",
    seqEnd: "1",
    chainHash: "b".repeat(64),
  }
  const signature = signAnchor(a, ml.privateKey)
  assert.ok(crypto.verify(null, anchorDigest(a), ml.publicKey, Buffer.from(signature, "base64")))
  const anchor = { ...a, keyId: "k", signature }
  assert.equal(verifyAnchorSignature(anchor, ml.publicKey), true)
  assert.equal(verifyAnchorSignature(anchor, ec.publicKey), false)
  assert.throws(() => signAnchor(a, ec.privateKey))
  const policy = { requiredAnchors: 1, trustedIssuers: [a.issuer], quorum: "N_OF_M" as const }
  const resolve = () => ml.publicKey
  assert.equal(verifyAnchorQuorum([anchor], a.dailyRoot, policy, resolve).ok, true)
  assert.equal(
    verifyAnchorQuorum(
      [anchor],
      a.dailyRoot,
      { ...policy, requiredAlgorithms: ["ML-DSA-65", "ML-DSA-65"] },
      resolve,
    ).ok,
    true,
    "duplicates are allowed",
  )
  assert.equal(
    verifyAnchorQuorum([anchor], a.dailyRoot, { ...policy, requiredAlgorithms: [] }, resolve).ok,
    true,
  )
  const unmet = verifyAnchorQuorum(
    [anchor],
    a.dailyRoot,
    { ...policy, requiredAlgorithms: ["ES256", "Ed25519"] },
    resolve,
  )
  assert.equal(unmet.ok, false)
  assert.equal(unmet.reason, "no counted anchor carries required algorithm(s) ES256, Ed25519")
  const malformed = verifyAnchorQuorum(
    [anchor],
    a.dailyRoot,
    { ...policy, requiredAlgorithms: "ML-DSA-65" as never },
    resolve,
  )
  assert.equal(malformed.ok, false)
})
