// ADR 032: the `postQuantum` section of verifier-parity-vectors.json. Self-contained (its own keys),
// like `enrolledDevice`, so generate-post-quantum-vectors.ts can regenerate it alone without rotating
// any other section's keys or signatures. ML-DSA signing is randomized: the committed bytes are
// verify-only fixtures, generated once. No private key is ever written into the file.
//
// Harness contract (every port):
//  - Key table: `spkiB64` is what a key id maps to everywhere (approver keys, enrolled device keys,
//    signer trust, anchor keys). For a dual key it is the 2065-byte dual encoding (base64), and the
//    entry also carries `p256SpkiB64` and `mlDsaSpkiB64` for reference. `pq-alice-dual-p256` is the
//    SAME P-256 key as the dual key's first component, as a standalone SPKI. Anchor keys are SPKI of
//    their algorithm (ML-DSA-65: 1974 bytes).
//  - `approvals`, `delegation`, `agentAuthority`: run exactly like the `enrolledDevice` section.
//  - `bundles`: run like `bundles` (verifyBundle with `trustedRoot`, `anchorPolicy` = case `policy`,
//    anchors resolved by `keyId` through this section's key table), plus two options:
//    `signerKeyIds` ({ did: [keyId] } → signaturePolicy.trustedSigners, mapped through spkiB64) and
//    `requireSignatures`.
import crypto from "node:crypto"
import {
  canonicalAgentAuthorityPayload,
  canonicalDelegationPayload,
  canonicalIntentPayload,
  canonicalOfflineIntentPayload,
  DUAL_SIG_ALG,
  dualSignatureMessage,
  encodeDualPublicKey,
  POST_QUANTUM_MALFORMED_REASON,
  POST_QUANTUM_ORDINARY_ONLY_REASON,
  POST_QUANTUM_WITH_HARDWARE_REASON,
  selfCertifyingDid,
  signDual,
  stableStringify,
  verificationCode,
  type ApprovalReceipt,
} from "../index.js"
import { anchorDigest, signAnchor, type AnchorInput, type SignedAnchor } from "../ledger-anchor.js"
import { BUNDLE_KIND, type ProofBundle } from "../ledger-bundle.js"
import { chainHash } from "../ledger-chain.js"
import { type AuditLeaf, leafHash } from "../ledger-leaf.js"
import { hashLeaf, merkleRoot } from "../ledger-merkle.js"

interface Pair {
  publicKey: crypto.KeyObject
  privateKey: crypto.KeyObject
}
interface DualPair {
  ec: Pair
  mlDsa: Pair
  publicB64: string
}
const ec = (): Pair => crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })
const dual = (): DualPair => {
  const ecPair = ec()
  const mlDsa = crypto.generateKeyPairSync("ml-dsa-65")
  return { ec: ecPair, mlDsa, publicB64: encodeDualPublicKey(ecPair.publicKey, mlDsa.publicKey) }
}
const spki = (p: Pair): string => p.publicKey.export({ format: "der", type: "spki" }).toString("base64")
const signEs256 = (p: Pair, payload: string): string =>
  crypto.sign("sha256", Buffer.from(payload), { key: p.privateKey, dsaEncoding: "der" }).toString("base64")
const signDualPair = (d: DualPair, payload: string): string =>
  signDual(payload, d.ec.privateKey, d.mlDsa.privateKey)
function cose(p: Pair): string {
  const jwk = p.publicKey.export({ format: "jwk" }) as { x: string; y: string }
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from([0x22, 0x58, 0x20]),
    Buffer.from(jwk.y, "base64url"),
  ]).toString("base64")
}
/** Flip one bit of a base64 value at byte `index`. */
function flip(b64: string, index: number): string {
  const bytes = Buffer.from(b64, "base64")
  bytes[index] = (bytes[index] as number) ^ 0x01
  return bytes.toString("base64")
}

const TARGET = "prod-treasury"
const ACTION = "payments.wire"
const PARAMS = { amount: 1000000, currency: "EUR" }
const DISPLAY = "Wire EUR 1,000,000"
const NONCE = "pq-approval-nonce"
const AS_OF = "2026-12-07T12:00:00.000Z"
const EXPIRES = "2027-12-07T12:00:00.000Z"
const REQUESTER = { did: "did:intyga:agent:treasury", attestation: null }
const ALICE = "did:intyga:alice"
const BOB = "did:intyga:bob"
const CAROL = "did:intyga:carol"
const RP = "app.example.com"
const ORIGIN = "https://app.example.com"
const WEAKER = "signed requirement is weaker than the relying party's policy"
const NOT_PQ =
  "did not sign with an ES256+ML-DSA-65 witness, but the signed policy requires a post-quantum witness"

type Requirement = Record<string, unknown>
const baseRequirement = (extra: Requirement = {}): Requirement => ({
  requiredApprovals: 1,
  requireHardwareKey: false,
  allowedAaguids: [],
  requesterCannotApprove: false,
  signerClass: "human",
  ...extra,
})

/** Splice a requirement the builders refuse into canonical bytes (see enrolled-device-vectors.ts). */
function withRequirementField(canonical: string, value: unknown, extra: Requirement = {}): string {
  const parsed = JSON.parse(canonical) as { requirement: Requirement }
  parsed.requirement = { ...parsed.requirement, ...extra, requirePostQuantum: value }
  return stableStringify(parsed)
}

function intent(requirement: Requirement): string {
  return canonicalIntentPayload({
    target: TARGET,
    actionType: ACTION,
    display: DISPLAY,
    params: PARAMS,
    requester: REQUESTER,
    requirement: requirement as never,
    nonce: NONCE,
    expiresAt: EXPIRES,
  })
}

interface Witness {
  signerDid: string
  signerPublicKey: string
  signature: string
  sigAlg: string
  authenticatorData?: string
  clientDataJSON?: string
}
const dualWitness = (canonical: string, did: string, d: DualPair): Witness => ({
  signerDid: did,
  signerPublicKey: d.publicB64,
  signature: signDualPair(d, canonical),
  sigAlg: DUAL_SIG_ALG,
})
const es256Witness = (canonical: string, did: string, p: Pair): Witness => ({
  signerDid: did,
  signerPublicKey: spki(p),
  signature: signEs256(p, canonical),
  sigAlg: "ES256",
})
function receipt(canonical: string, witnesses: Witness[]): ApprovalReceipt {
  return {
    canonicalPayload: canonical,
    target: TARGET,
    actionType: ACTION,
    actionDescription: DISPLAY,
    params: PARAMS,
    requester: REQUESTER,
    signatures: witnesses,
    verificationCode: verificationCode(canonical),
  }
}
function webauthnWitness(canonical: string, did: string, signer: Pair): Witness {
  const client = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: Buffer.from(canonical).toString("base64url"),
      origin: ORIGIN,
      crossOrigin: false,
    }),
  )
  const auth = Buffer.concat([
    crypto.createHash("sha256").update(RP).digest(),
    Buffer.from([0x05, 0, 0, 0, 1]),
  ])
  const signature = crypto.sign(
    "sha256",
    Buffer.concat([auth, crypto.createHash("sha256").update(client).digest()]),
    { key: signer.privateKey, dsaEncoding: "der" },
  )
  return {
    signerDid: did,
    signerPublicKey: cose(signer),
    signature: signature.toString("base64url"),
    sigAlg: "WEBAUTHN",
    authenticatorData: auth.toString("base64url"),
    clientDataJSON: client.toString("base64url"),
  }
}

export function buildPostQuantumVectors() {
  const alice = dual(),
    bob = dual(),
    aliceEs256 = ec(),
    passkey = ec(),
    anchorMlDsa = crypto.generateKeyPairSync("ml-dsa-65"),
    anchorMlDsa44 = crypto.generateKeyPairSync("ml-dsa-44"),
    anchorEs256 = ec()
  const aliceP256 = spki(alice.ec)
  const aliceMlDsaSpki = spki(alice.mlDsa)
  const ANCHOR_PQ_ISSUER = "https://anchor-pq.example"
  const ANCHOR_EC_ISSUER = "https://anchor-ec.example"
  const ANCHOR_PQ44_ISSUER = "https://anchor-pq44.example"

  // Malformed trusted keys: one deviation each, otherwise alice's dual key.
  const aliceBytes = Buffer.from(alice.publicB64, "base64")
  const badP256Prefix = Buffer.from(aliceBytes)
  badP256Prefix[10] = (badP256Prefix[10] as number) ^ 0x01 // inside the id-ecPublicKey OID
  const badMlDsaPrefix = Buffer.from(aliceBytes)
  badMlDsaPrefix[91 + 16] = 0x11 // OID arc .18 (ML-DSA-65) → .17 (ML-DSA-44)
  const longKey = Buffer.concat([aliceBytes, Buffer.from([0])])

  const keys = [
    {
      id: "pq-alice-dual",
      did: ALICE,
      spkiB64: alice.publicB64,
      p256SpkiB64: aliceP256,
      mlDsaSpkiB64: aliceMlDsaSpki,
    },
    { id: "pq-alice-dual-p256", did: ALICE, spkiB64: aliceP256 },
    { id: "pq-alice-es256", did: ALICE, spkiB64: spki(aliceEs256) },
    { id: "pq-alice-passkey", did: ALICE, spkiB64: spki(passkey), coseB64: cose(passkey) },
    {
      id: "pq-bob-dual",
      did: BOB,
      spkiB64: bob.publicB64,
      p256SpkiB64: spki(bob.ec),
      mlDsaSpkiB64: spki(bob.mlDsa),
    },
    { id: "pq-alice-dual-bad-p256-prefix", did: ALICE, spkiB64: badP256Prefix.toString("base64") },
    { id: "pq-alice-dual-bad-mldsa-prefix", did: ALICE, spkiB64: badMlDsaPrefix.toString("base64") },
    { id: "pq-alice-dual-wrong-length", did: ALICE, spkiB64: longKey.toString("base64") },
    { id: "pq-anchor-mldsa65", issuer: ANCHOR_PQ_ISSUER, spkiB64: spki(anchorMlDsa) },
    { id: "pq-anchor-es256", issuer: ANCHOR_EC_ISSUER, spkiB64: spki(anchorEs256) },
    { id: "pq-anchor-mldsa44", issuer: ANCHOR_PQ44_ISSUER, spkiB64: spki(anchorMlDsa44) },
  ]

  const plain = intent(baseRequirement())
  const pq = intent(baseRequirement({ requirePostQuantum: true }))
  const pqDevice = intent(baseRequirement({ requirePostQuantum: true, requireEnrolledDevice: true }))
  const deviceOnly = intent(baseRequirement({ requireEnrolledDevice: true }))
  const quorum = intent(baseRequirement({ requiredApprovals: 2 }))

  const good = dualWitness(plain, ALICE, alice)
  const goodSig = Buffer.from(good.signature, "base64")
  const ecHalf = goodSig.subarray(0, 64).toString("base64")
  const mlDsaHalf = goodSig.subarray(64).toString("base64")
  // A DER ECDSA over M in place of the P1363 half: valid ECDSA, wrong layout.
  const derOverM = crypto.sign("sha256", dualSignatureMessage(plain), {
    key: alice.ec.privateKey,
    dsaEncoding: "der",
  })
  const derInside = Buffer.concat([derOverM, goodSig.subarray(64)]).toString("base64")
  // Plain ES256 over the payload by the dual key's P-256 component (a producer misusing the pair).
  const componentEs256 = { ...es256Witness(plain, ALICE, alice.ec) }
  const selfDid = selfCertifyingDid(alice.publicB64)

  const keyMode = { approverKeyIds: ["pq-alice-dual"] }
  const approvals = {
    expected: {
      approverKeyIds: ["pq-alice-dual"],
      target: TARGET,
      actionType: ACTION,
      params: PARAMS,
      nonce: NONCE,
    },
    options: { asOf: AS_OF },
    cases: [
      {
        name: "pq-dual-approval-accepted",
        receipt: receipt(plain, [good]),
        ok: true,
        signers: [alice.publicB64],
      },
      {
        name: "pq-dual-approval-did-mode-accepted",
        receipt: receipt(plain, [good]),
        expected: { approverDids: { [ALICE]: ["pq-alice-dual"] } },
        ok: true,
        signers: [ALICE],
      },
      {
        // did:intyga:key: + base64url(SHA-256(the 2065 bytes)); no resolver keys.
        name: "pq-dual-self-certifying-did-accepted",
        receipt: receipt(plain, [{ ...good, signerDid: selfDid }]),
        expected: { approverDids: { [selfDid]: [] } },
        ok: true,
        signers: [selfDid],
      },
      {
        name: "pq-dual-tampered-es256-half-refused",
        receipt: receipt(plain, [{ ...good, signature: flip(good.signature, 10) }]),
        ok: false,
        reasonIncludes: "dual signature does not verify",
      },
      {
        name: "pq-dual-tampered-mldsa-half-refused",
        receipt: receipt(plain, [{ ...good, signature: flip(good.signature, 64 + 100) }]),
        ok: false,
        reasonIncludes: "dual signature does not verify",
      },
      {
        // The ES256 half alone, labelled ES256, under the trusted dual key: a dual key is never an
        // ES256 key (and the half signs M, not the payload).
        name: "pq-es256-half-as-es256-under-dual-key-refused",
        receipt: receipt(plain, [{ ...good, sigAlg: "ES256", signature: ecHalf }]),
        ok: false,
      },
      {
        name: "pq-es256-half-as-es256-under-p256-component-refused",
        receipt: receipt(plain, [
          { ...good, sigAlg: "ES256", signature: ecHalf, signerPublicKey: aliceP256 },
        ]),
        expected: { approverKeyIds: ["pq-alice-dual-p256"] },
        ok: false,
      },
      {
        name: "pq-mldsa-half-alone-as-dual-refused",
        receipt: receipt(plain, [{ ...good, signature: mlDsaHalf }]),
        ok: false,
      },
      {
        name: "pq-mldsa-half-alone-as-es256-refused",
        receipt: receipt(plain, [{ ...good, sigAlg: "ES256", signature: mlDsaHalf }]),
        ok: false,
      },
      {
        name: "pq-dual-der-ecdsa-inside-layout-refused",
        receipt: receipt(plain, [{ ...good, signature: derInside }]),
        ok: false,
      },
      {
        name: "pq-dual-signature-wrong-total-length-refused",
        receipt: receipt(plain, [
          { ...good, signature: Buffer.concat([goodSig, Buffer.from([0])]).toString("base64") },
        ]),
        ok: false,
      },
      {
        // Strict standard-alphabet, padded base64 (ADR 032): a base64url spelling is refused.
        name: "pq-dual-signature-base64url-refused",
        receipt: receipt(plain, [{ ...good, signature: goodSig.toString("base64url") }]),
        ok: false,
      },
      {
        name: "pq-dual-key-wrong-p256-prefix-refused",
        receipt: receipt(plain, [good]),
        expected: { approverKeyIds: ["pq-alice-dual-bad-p256-prefix"] },
        ok: false,
      },
      {
        name: "pq-dual-key-wrong-mldsa-prefix-refused",
        receipt: receipt(plain, [good]),
        expected: { approverKeyIds: ["pq-alice-dual-bad-mldsa-prefix"] },
        ok: false,
      },
      {
        name: "pq-dual-key-wrong-length-refused",
        receipt: receipt(plain, [good]),
        expected: { approverKeyIds: ["pq-alice-dual-wrong-length"] },
        ok: false,
      },
      {
        // Trust names only the P-256 component: a dual witness needs the whole dual key.
        name: "pq-dual-witness-under-p256-only-trust-refused",
        receipt: receipt(plain, [good]),
        expected: { approverKeyIds: ["pq-alice-dual-p256"] },
        ok: false,
      },
      {
        // Trust names the dual key: a plain ES256 witness by its P-256 component does not count.
        name: "pq-es256-component-witness-under-dual-trust-refused",
        receipt: receipt(plain, [componentEs256]),
        ok: false,
      },
      {
        name: "pq-es256-component-witness-under-p256-trust-accepted",
        receipt: receipt(plain, [componentEs256]),
        expected: { approverKeyIds: ["pq-alice-dual-p256"] },
        ok: true,
        signers: [aliceP256],
      },
      {
        // Unknown-label ES256 fallback stays for unrecognised values: the label is not the dual one.
        name: "pq-dual-label-case-variant-falls-back-to-es256-and-refuses",
        receipt: receipt(plain, [{ ...good, sigAlg: "es256+ml-dsa-65" }]),
        ok: false,
      },
      {
        name: "pq-two-dual-signers-meet-2-of-n",
        receipt: receipt(quorum, [dualWitness(quorum, ALICE, alice), dualWitness(quorum, BOB, bob)]),
        expected: { approverDids: { [ALICE]: ["pq-alice-dual"], [BOB]: ["pq-bob-dual"] } },
        ok: true,
        signers: [ALICE, BOB],
      },
      {
        // DIV §4.4.6: a dual key and its P-256 component are ONE key for distinct-key counting.
        name: "pq-dual-and-own-p256-component-cannot-fill-2-of-n",
        receipt: receipt(quorum, [dualWitness(quorum, ALICE, alice), es256Witness(quorum, CAROL, alice.ec)]),
        expected: { approverDids: { [ALICE]: ["pq-alice-dual"], [CAROL]: ["pq-alice-dual-p256"] } },
        ok: false,
        reasonIncludes: "two approver identities sharing one key count once (DIV §4.4.6)",
      },
      {
        name: "pq-require-pq-satisfied-by-dual",
        receipt: receipt(pq, [dualWitness(pq, ALICE, alice)]),
        expected: keyMode,
        ok: true,
        signers: [alice.publicB64],
      },
      {
        name: "pq-require-pq-unsatisfied-by-es256",
        receipt: receipt(pq, [es256Witness(pq, ALICE, aliceEs256)]),
        expected: { approverKeyIds: ["pq-alice-es256"] },
        ok: false,
        reasonIncludes: NOT_PQ,
      },
      {
        name: "pq-require-pq-unsatisfied-by-webauthn",
        receipt: receipt(pq, [webauthnWitness(pq, ALICE, passkey)]),
        approverKeyEncoding: "cose",
        expected: { approverKeyIds: ["pq-alice-passkey"] },
        options: { asOf: AS_OF, expectedOrigin: ORIGIN, expectedRpId: RP },
        ok: false,
        reasonIncludes: NOT_PQ,
      },
      {
        name: "pq-require-pq-with-hardware-key-refused",
        receipt: receipt(withRequirementField(plain, true, { requireHardwareKey: true }), [good]),
        ok: false,
        reason: POST_QUANTUM_WITH_HARDWARE_REASON,
      },
      {
        name: "pq-require-pq-with-aaguid-allowlist-refused",
        receipt: receipt(
          withRequirementField(plain, true, { allowedAaguids: ["00112233-4455-6677-8899-aabbccddeeff"] }),
          [good],
        ),
        ok: false,
        reason: POST_QUANTUM_WITH_HARDWARE_REASON,
      },
      {
        name: "pq-require-pq-false-value-refused",
        receipt: receipt(withRequirementField(plain, false), [good]),
        ok: false,
        reason: POST_QUANTUM_MALFORMED_REASON,
      },
      {
        name: "pq-require-pq-null-value-refused",
        receipt: receipt(withRequirementField(plain, null), [good]),
        ok: false,
        reason: POST_QUANTUM_MALFORMED_REASON,
      },
      {
        name: "pq-require-pq-offline-intent-refused",
        receipt: (() => {
          const offline = withRequirementField(
            canonicalOfflineIntentPayload({
              target: TARGET,
              actionType: ACTION,
              display: DISPLAY,
              params: PARAMS,
              requester: REQUESTER,
              requirement: baseRequirement() as never,
              nonce: NONCE,
              challengedAt: AS_OF,
              expiresAt: "2026-12-07T12:30:00.000Z",
            }),
            true,
          )
          return receipt(offline, [dualWitness(offline, ALICE, alice)])
        })(),
        options: { asOf: "2026-12-07T12:01:00.000Z", allowOffline: true },
        ok: false,
        reason: POST_QUANTUM_ORDINARY_ONLY_REASON,
      },
      {
        name: "pq-require-pq-and-enrolled-device-dual-enrolled-accepted",
        receipt: receipt(pqDevice, [dualWitness(pqDevice, ALICE, alice)]),
        expected: { ...keyMode, enrolledDeviceKeyIds: ["pq-alice-dual"] },
        ok: true,
        signers: [alice.publicB64],
      },
      {
        // The enrolled list names only the P-256 component: exact identity, no aliasing here.
        name: "pq-require-pq-and-enrolled-device-component-enrolled-refused",
        receipt: receipt(pqDevice, [dualWitness(pqDevice, ALICE, alice)]),
        expected: { ...keyMode, enrolledDeviceKeyIds: ["pq-alice-dual-p256"] },
        ok: false,
        reasonIncludes: "did not sign with an enrolled approver device key",
      },
      {
        name: "pq-require-pq-and-enrolled-device-es256-enrolled-refused",
        receipt: receipt(pqDevice, [es256Witness(pqDevice, ALICE, aliceEs256)]),
        expected: { approverKeyIds: ["pq-alice-es256"], enrolledDeviceKeyIds: ["pq-alice-es256"] },
        ok: false,
        reasonIncludes: NOT_PQ,
      },
      {
        name: "pq-enrolled-device-dual-witness-under-enrolled-dual-key-accepted",
        receipt: receipt(deviceOnly, [dualWitness(deviceOnly, ALICE, alice)]),
        expected: { ...keyMode, enrolledDeviceKeyIds: ["pq-alice-dual"] },
        ok: true,
        signers: [alice.publicB64],
      },
      {
        name: "pq-floor-downgrade-refused",
        receipt: receipt(plain, [good]),
        expected: { ...keyMode, requirement: { requiredApprovals: 1, requirePostQuantum: true } },
        ok: false,
        reason: `${WEAKER}: it does not require a post-quantum witness (DIV §5 step 3d)`,
      },
      {
        name: "pq-floor-equal-accepted",
        receipt: receipt(pq, [dualWitness(pq, ALICE, alice)]),
        expected: { ...keyMode, requirement: { requiredApprovals: 1, requirePostQuantum: true } },
        ok: true,
        signers: [alice.publicB64],
      },
      {
        name: "pq-floor-malformed-refused",
        receipt: receipt(pq, [dualWitness(pq, ALICE, alice)]),
        expected: { ...keyMode, requirement: { requiredApprovals: 1, requirePostQuantum: "yes" } },
        ok: false,
        reasonIncludes: "expected.requirement is malformed",
      },
    ],
  }

  // Seal kinds: the field is refused; a dual witness itself is fine there.
  const delegationInput = {
    tenantId: "11111111-1111-4111-8111-111111111111",
    target: TARGET,
    actionType: ACTION,
    display: DISPLAY,
    params: PARAMS,
    requester: REQUESTER,
    requirement: baseRequirement({ requiredApprovals: 2 }) as never,
    delegatedTo: [ALICE, BOB],
    delegatedQuorum: 1,
    nonce: "pq-delegation-nonce",
    sealedAt: AS_OF,
    expiresAt: "2026-12-08T12:00:00.000Z",
  }
  const sealReceipt = (canonical: string, extra: Partial<ApprovalReceipt> = {}): ApprovalReceipt => ({
    canonicalPayload: canonical,
    actionDescription: DISPLAY,
    params: PARAMS,
    requester: REQUESTER,
    signatures: [dualWitness(canonical, ALICE, alice), dualWitness(canonical, BOB, bob)],
    verificationCode: verificationCode(canonical),
    ...extra,
  })
  const delegationOk = canonicalDelegationPayload(delegationInput)
  const delegationPq = withRequirementField(delegationOk, true)
  const authorityInput = {
    target: TARGET,
    actionPatterns: ["payments."],
    display: "Payments scope",
    agent: { did: "did:intyga:agent:treasury" },
    requester: { did: "did:intyga:admin", attestation: null },
    requirement: baseRequirement({ requiredApprovals: 2 }) as never,
    nonce: "pq-authority-nonce",
    sealedAt: AS_OF,
    expiresAt: EXPIRES,
  }
  const authorityPq = withRequirementField(canonicalAgentAuthorityPayload(authorityInput), true)
  const sealAnchor = { approverDids: { [ALICE]: ["pq-alice-dual"], [BOB]: ["pq-bob-dual"] } }

  // ── DEWP: a dual-signed leaf in a one-event proof bundle, and ML-DSA-65 anchors ─────────────────
  const signedPayload = pq
  const dualLeaf: AuditLeaf = {
    seq: "1",
    tenantSeq: "1",
    createdAt: AS_OF,
    event: "AUTHZ_APPROVED",
    outcome: "SUCCESS",
    detail: "post-quantum parity event",
    metadata: { parity: true },
    signerDid: ALICE,
    signerPublicKey: alice.publicB64,
    signedPayload,
    signature: signDualPair(alice, signedPayload),
    sigAlg: DUAL_SIG_ALG,
    isBillable: false,
    tenantId: "tenant-pq",
    actorNodeId: null,
    subjectNodeId: null,
    edgeId: null,
    challengeId: null,
  }
  const proofBundle = (leaf: AuditLeaf) => {
    const lh = leafHash(leaf)
    const blockRoot = merkleRoot([lh])
    const root = merkleRoot([hashLeaf(blockRoot)])
    const bundle: ProofBundle = {
      protocol: "DEWP",
      kind: BUNDLE_KIND,
      version: "1.0",
      profile: "trust.intyga.audit.v1",
      exportedAt: AS_OF,
      event: {
        seq: leaf.seq,
        createdAt: leaf.createdAt,
        type: leaf.event,
        outcome: leaf.outcome,
        detail: leaf.detail,
        actorDid: null,
        subjectDid: null,
        signerDid: leaf.signerDid,
        signature: leaf.signature,
        sigAlg: leaf.sigAlg,
        canonical: leaf,
      },
      proof: {
        seq: leaf.seq,
        leaf: lh,
        blockIndex: "0",
        blockRoot,
        blockProof: [],
        leafIndex: 0,
        blockLeafCount: 1,
        checkpointId: "cp-pq",
        checkpointRoot: root,
        checkpointProof: [],
        checkpointLeafIndex: 0,
        checkpointLeafCount: 1,
        anchorRef: "parity",
        anchored: true,
      },
    } as ProofBundle
    return { bundle, root }
  }
  const dualPb = proofBundle(dualLeaf)
  const tamperedPb = proofBundle({ ...dualLeaf, signature: flip(dualLeaf.signature as string, 64 + 7) })
  const componentLeaf: AuditLeaf = {
    ...dualLeaf,
    signerPublicKey: aliceP256,
    signature: signEs256(alice.ec, signedPayload),
    sigAlg: "ES256",
  }
  const componentPb = proofBundle(componentLeaf)

  const position = (root: string) => {
    const fields = { prevChainHash: "", root, seqStart: "1", seqEnd: "1", entryCount: 1, anchoredAt: AS_OF }
    return { seqStart: "1", seqEnd: "1", chainHash: chainHash(fields) }
  }
  const anchorFor = (
    root: string,
    issuer: string,
    algorithm: AnchorInput["algorithm"],
    keyId: string,
    key: crypto.KeyObject,
  ): SignedAnchor => {
    const base: AnchorInput = { dailyRoot: root, timestamp: AS_OF, issuer, algorithm, ...position(root) }
    return { ...base, keyId, signature: signAnchor(base, key) }
  }
  const r = dualPb.root
  const mlDsaAnchor = anchorFor(r, ANCHOR_PQ_ISSUER, "ML-DSA-65", "pq-anchor-mldsa65", anchorMlDsa.privateKey)
  const ecAnchor = anchorFor(r, ANCHOR_EC_ISSUER, "ES256", "pq-anchor-es256", anchorEs256.privateKey)
  const tamperedMlDsaAnchor = { ...mlDsaAnchor, signature: flip(mlDsaAnchor.signature, 200) }
  // An ML-DSA-65 label over an ES256 signature by the ES256 key, offered under the ML-DSA issuer's key id.
  const mislabelled = (() => {
    const base: AnchorInput = {
      dailyRoot: r,
      timestamp: AS_OF,
      issuer: ANCHOR_EC_ISSUER,
      algorithm: "ML-DSA-65",
      ...position(r),
    }
    return {
      ...base,
      keyId: "pq-anchor-es256",
      signature: signAnchor({ ...base, algorithm: "ES256" }, anchorEs256.privateKey),
    }
  })()
  // ML-DSA-44 key signing under the ML-DSA-65 label: the key type must match the label exactly.
  const mlDsa44Anchor = (() => {
    const base: AnchorInput = {
      dailyRoot: r,
      timestamp: AS_OF,
      issuer: ANCHOR_PQ44_ISSUER,
      algorithm: "ML-DSA-65",
      ...position(r),
    }
    const digest = anchorDigest(base)
    return {
      ...base,
      keyId: "pq-anchor-mldsa44",
      signature: crypto.sign(null, digest, anchorMlDsa44.privateKey).toString("base64"),
    }
  })()
  const pqOnly = { requiredAnchors: 1, trustedIssuers: [ANCHOR_PQ_ISSUER], quorum: "N_OF_M" }
  const both = { requiredAnchors: 2, trustedIssuers: [ANCHOR_PQ_ISSUER, ANCHOR_EC_ISSUER], quorum: "N_OF_M" }
  const signerTrust = (keyId: string) => ({ signerKeyIds: { [ALICE]: [keyId] }, requireSignatures: true })

  const bundles = {
    cases: [
      {
        name: "pq-dewp-dual-leaf-embedded-key-verified",
        bundle: { ...dualPb.bundle, anchors: [mlDsaAnchor] },
        policy: pqOnly,
        options: { trustedRoot: r },
        ok: true,
        properties: { signatureVerified: true, anchorVerified: true },
        verificationLevel: "FULLY_VERIFIED",
      },
      {
        name: "pq-dewp-dual-leaf-caller-trusted-verified",
        bundle: dualPb.bundle,
        options: { trustedRoot: r, ...signerTrust("pq-alice-dual") },
        ok: true,
        properties: { signatureVerified: true },
      },
      {
        name: "pq-dewp-dual-leaf-tampered-signature-refused",
        bundle: tamperedPb.bundle,
        options: { trustedRoot: tamperedPb.root, ...signerTrust("pq-alice-dual") },
        ok: false,
        properties: { signatureVerified: false },
      },
      {
        name: "pq-dewp-dual-leaf-under-p256-component-trust-refused",
        bundle: dualPb.bundle,
        options: { trustedRoot: r, ...signerTrust("pq-alice-dual-p256") },
        ok: false,
        properties: { signatureVerified: false },
      },
      {
        name: "pq-dewp-es256-component-leaf-under-dual-trust-refused",
        bundle: componentPb.bundle,
        options: { trustedRoot: componentPb.root, ...signerTrust("pq-alice-dual") },
        ok: false,
        properties: { signatureVerified: false },
      },
      {
        name: "pq-anchor-mldsa65-valid",
        bundle: { ...dualPb.bundle, anchors: [mlDsaAnchor] },
        policy: pqOnly,
        options: { trustedRoot: r },
        ok: true,
        properties: { anchorVerified: true },
      },
      {
        name: "pq-anchor-mldsa65-tampered-refused",
        bundle: { ...dualPb.bundle, anchors: [tamperedMlDsaAnchor] },
        policy: pqOnly,
        options: { trustedRoot: r },
        ok: false,
        properties: { anchorVerified: false },
      },
      {
        name: "pq-anchor-mldsa65-label-over-es256-signature-refused",
        bundle: { ...dualPb.bundle, anchors: [mislabelled] },
        policy: { requiredAnchors: 1, trustedIssuers: [ANCHOR_EC_ISSUER], quorum: "N_OF_M" },
        options: { trustedRoot: r },
        ok: false,
        properties: { anchorVerified: false },
      },
      {
        name: "pq-anchor-mldsa44-key-under-mldsa65-label-refused",
        bundle: { ...dualPb.bundle, anchors: [mlDsa44Anchor] },
        policy: { requiredAnchors: 1, trustedIssuers: [ANCHOR_PQ44_ISSUER], quorum: "N_OF_M" },
        options: { trustedRoot: r },
        ok: false,
        properties: { anchorVerified: false },
      },
      {
        name: "pq-anchor-required-algorithms-satisfied",
        bundle: { ...dualPb.bundle, anchors: [ecAnchor, mlDsaAnchor] },
        policy: { ...both, requiredAlgorithms: ["ML-DSA-65"] },
        options: { trustedRoot: r },
        ok: true,
        properties: { anchorVerified: true },
      },
      {
        name: "pq-anchor-required-algorithms-both-satisfied",
        bundle: { ...dualPb.bundle, anchors: [ecAnchor, mlDsaAnchor] },
        policy: { ...both, requiredAlgorithms: ["ES256", "ML-DSA-65"] },
        options: { trustedRoot: r },
        ok: true,
        properties: { anchorVerified: true },
      },
      {
        // Quorum of one met by ES256, but no COUNTED anchor carries ML-DSA-65.
        name: "pq-anchor-required-algorithms-unsatisfied",
        bundle: { ...dualPb.bundle, anchors: [ecAnchor] },
        policy: { ...both, requiredAnchors: 1, requiredAlgorithms: ["ML-DSA-65"] },
        options: { trustedRoot: r },
        ok: false,
        properties: { anchorVerified: false },
      },
      {
        // A tampered ML-DSA-65 anchor is present but does not count, so it cannot satisfy the list.
        name: "pq-anchor-required-algorithms-uncounted-anchor-does-not-satisfy",
        bundle: { ...dualPb.bundle, anchors: [ecAnchor, tamperedMlDsaAnchor] },
        policy: { ...both, requiredAnchors: 1, requiredAlgorithms: ["ML-DSA-65"] },
        options: { trustedRoot: r },
        ok: false,
        properties: { anchorVerified: false },
      },
      {
        name: "pq-anchor-required-algorithms-unknown-algorithm-refused",
        bundle: { ...dualPb.bundle, anchors: [ecAnchor, mlDsaAnchor] },
        policy: { ...both, requiredAlgorithms: ["ML-DSA-65", "SLH-DSA-SHA2-128s"] },
        options: { trustedRoot: r },
        ok: false,
        properties: { anchorVerified: false },
      },
    ],
  }

  return {
    note: "ADR 032 hybrid post-quantum witnesses (ES256+ML-DSA-65), requirePostQuantum, ML-DSA-65 anchors and requiredAlgorithms. Own keys; a dual key's spkiB64 is the 2065-byte dual encoding (p256SpkiB64/mlDsaSpkiB64 are reference copies of its two components). approvals/delegation/agentAuthority run like the enrolledDevice section. bundles run like `bundles` with policy = case policy, anchors resolved by keyId through this section's keys, plus options.signerKeyIds ({did: [keyId]} -> signaturePolicy.trustedSigners via spkiB64) and options.requireSignatures. ML-DSA signatures are randomized; these bytes are fixed fixtures.",
    keys,
    approvals,
    delegation: {
      expected: {
        ...sealAnchor,
        tenantId: delegationInput.tenantId,
        target: TARGET,
        actionType: ACTION,
        params: PARAMS,
      },
      options: { asOf: "2026-12-07T12:01:00.000Z" },
      cases: [
        {
          name: "pq-delegation-sealed-by-dual-witnesses-accepted",
          receipt: sealReceipt(delegationOk),
          ok: true,
          signers: [ALICE, BOB],
        },
        {
          name: "pq-require-pq-in-delegation-refused",
          receipt: sealReceipt(delegationPq),
          ok: false,
          reason: POST_QUANTUM_ORDINARY_ONLY_REASON,
        },
      ],
    },
    agentAuthority: {
      expected: { ...sealAnchor, target: TARGET, agentDid: "did:intyga:agent:treasury" },
      options: { asOf: "2026-12-07T12:01:00.000Z" },
      cases: [
        {
          name: "pq-require-pq-in-agent-authority-refused",
          receipt: {
            ...sealReceipt(authorityPq),
            actionDescription: "Payments scope",
            params: {},
            requester: { did: "did:intyga:admin", attestation: null },
          },
          ok: false,
          reason: POST_QUANTUM_ORDINARY_ONLY_REASON,
        },
      ],
    },
    bundles,
  }
}
