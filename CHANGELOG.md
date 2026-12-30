# Changelog

All notable changes to `@intyga/verify` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [2.6.1]

- README: build the expected `params` from what you are about to run, never from `receipt.params`, which is an
  unsigned echo (DIV §4.4.1). A new test pins that editing the echo cannot carry a swapped action. No
  change to verification.
- README: where the console exports the trust-anchor file, with a direct link.

## [2.6.0]

- DEWP 1.3.0 **late confirmation** (§4.7.4, specification edition 1.6.0): a trusted, bound `confirmed`
  statement sampled after the effective deadline is now reported as `lateConfirmation`
  (per nonce) and `lateConfirmed` (the nonces). The statement's own
  check is still `stale` and the nonce's status is unchanged: the finding never confirms, never
  extends the window and never permits another execution. Under the policy that requires confirmation
  it does not satisfy the policy, and it does not fail a nonce an in-window statement confirmed.
- Pinned by five new `executionEvidence` cases and the `lateConfirmed` finding in
  `verifier-parity-vectors.json`. Every existing case keeps its status, checks and acceptance result.

## [2.5.0]

- DIV 1.4.0 / DEWP 1.2.0 hybrid post-quantum witnesses (ADR 032, specification edition 1.5.0),
  pinned by the shared `postQuantum` section of `verifier-parity-vectors.json` and two new
  `intentPayloads` in `canonical-vectors.json`. Every existing receipt, leaf and vector verifies
  exactly as before.
  - `sigAlg` `ES256+ML-DSA-65` (DIV §4.4.2a): a 2065-byte dual key (P-256 SPKI ‖ ML-DSA-65 SPKI) and
    a 3373-byte signature (P1363 ECDSA ‖ pure ML-DSA-65 with an empty context), both halves over
    `"INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65"` ‖ 0x00 ‖ payload and both required. The label is
    case-sensitive and verified as dual or refused, never retried as ES256. New exports:
    `DUAL_SIG_ALG`, `DUAL_SIG_TAG`, `dualSignatureMessage`, `encodeDualPublicKey`,
    `isDualPublicKey`, `parseDualPublicKey`, `verifyDualSignature`, `signDual`, `mlDsaSupported`,
    `ML_DSA_UNSUPPORTED_REASON` and the length/prefix constants.
  - `requirement.requirePostQuantum` (literal `true`, ordinary intents only, never with a hardware
    requirement; DIV §5 step 3f after 3e and before the 3d floor). Under it only a verified
    `ES256+ML-DSA-65` witness counts. `RequirementFloor` accepts `requirePostQuantum`. Refusal texts
    `POST_QUANTUM_MALFORMED_REASON`, `POST_QUANTUM_ORDINARY_ONLY_REASON`,
    `POST_QUANTUM_WITH_HARDWARE_REASON`. The approval-rule helpers carry and compare the field like
    `requireEnrolledDevice`.
  - Key identity (DIV §4.4.6): a trusted dual key never verifies a plain ES256 witness by its P-256
    half; quorum and duplicate checks treat a dual key and its P-256 component as one key
    (`signingKeyAliasIdentity`); enrolled-device matching stays exact.
  - DEWP: `ES256+ML-DSA-65` leaves verify from `signedPayload` under the embedded or a
    caller-trusted key; `ML-DSA-65` anchors (pure, empty context, raw 32-byte digest, exact 1974-byte
    SPKI, 3309-byte signature; `ANCHOR_ALGORITHMS`); the anchor policy's `requiredAlgorithms` (each
    listed algorithm needs at least one counted anchor; an unknown entry refuses).
- Exact-SPKI tightening: every ES256 key import now refuses an SPKI with trailing bytes, which
  `node:crypto` tolerated. An ES256 key that carried trailing bytes no longer verifies.
- ML-DSA-65 comes from `node:crypto` on Node 24.8 or later. On an older runtime every dual witness,
  `ML-DSA-65` anchor and `ML-DSA-65` `requiredAlgorithms` entry is refused with a stated reason, and a
  dual DEWP leaf is `not_checked` with that reason — never skipped, never counted. `engines` is
  unchanged.
- Compatibility: verifiers before 2.5.0 refuse dual witnesses, and report dual DEWP leaves as
  `not_checked` (which fails `requireSignatures`). Upgrade before relying on receipts or bundles that
  carry them.

## [2.4.0]

- Malformed witnesses are a refusal, never an exception (audit A-04, 6 Nov 2026). `signatures` that
  is not an array, an element that is `null`, not an object or an array, a missing, empty or
  non-string `signature`, or a non-string `signerDid` / `signerPublicKey` / `sigAlg` /
  `authenticatorData` / `clientDataJSON` now returns `{ ok: false, reason: "receipt carries a
  malformed witness…" }` (`delegation …` / `authority …` on those paths) from every entry point
  before any witness is counted; a valid witness beside a malformed one refuses the whole artifact.
  `signatures: [null]` previously threw `TypeError`.
- Three shared `tenant-binding-vectors.json` cases pin behaviour across all five ports:
  `tenant-v2-authority-expires-before-sealed-subsecond`,
  `tenant-v2-authority-chain-child-outlives-parent-subsecond` and
  `tenant-v2-intent-malformed-witness-beside-valid` / `…-empty-signature-beside-valid`.

## [2.3.0]

- DIV 1.3.0 enrolled approver devices (§4.3.2, ADR 027). The signed requirement may carry
  `requireEnrolledDevice: true` (ordinary intents only, serialized only when true, never with a
  hardware requirement). `verifyApprovalReceipt` refuses a malformed, misplaced or hardware-combined
  value (§5 step 3e), takes a new `expected.enrolledDeviceKeys` (the RP's own enrolled device keys;
  required under the field), and counts only an ES256 witness under one of those keys (step 7).
  `RequirementFloor.requireEnrolledDevice` refuses a signed requirement without it (step 3d).
  `verifyDelegation` and `verifyAgentAuthority` refuse the field. Every existing payload and receipt
  keeps its exact bytes and verdict.
- `approval-policy`: `lostApprovalConstraints` treats `requireEnrolledDevice` like
  `requireHardwareKey`; `ruleStrictness` is unchanged.
- `verifier-parity-vectors.json` gains a self-contained `enrolledDevice` section (own keys,
  regenerated alone by `generate-enrolled-device-vectors.ts`).

## [2.2.0]

- `verifier-parity-vectors.json` gains a `webauthnWitness` section that pins `verifyWebAuthnWitness`
  (and its new Python, Go, Rust and Java counterparts) case by case, including DER-only signatures.
- `verifyApprovalReceipt` and `verifyPlatformReceipt` refuse an omitted or empty `expected.nonce`
  up front ("expected.nonce is required — it must be the challenge YOU issued (DIV §5 step 10)"),
  immediately before the nonce comparison, as every port now does. Previously a payload signed over
  an empty nonce verified against an empty expectation. Verdict change for that input only.
- `verifier-parity-vectors.json` gains a `delegation` section (seal verification) and cases for an
  empty expected nonce, a v2 receipt without an expected tenant, missing agent context, an empty key
  allowlist, a DID-mode anchor without a resolver, a sub-second-over-cap offline window, a missing
  `parentReceiptHash` and a platform verifier handed an ordinary intent. API names inside reasons are
  rewritten per language through the new `api-name-hints.json`.
- Signed identity extensions are refused explicitly, in one fixed position shared by all five
  verifiers (after the quorum minimum, before the signer class): a malformed
  `requester.credentialIssuerDid` ("signed requester.credentialIssuerDid must be a non-empty DID"), a
  malformed `excludedSignerDids` ("signed requirement.excludedSignerDids must be an array of valid
  DIDs") and, new, a repeated DID ("signed requirement.excludedSignerDids must not contain
  duplicates"). Previously a duplicate and a malformed issuer surfaced only as a byte mismatch or an
  uncanonicalizable expectation. Verdicts are unchanged; canonical bytes are unchanged.
- `verifier-parity-vectors.json` cases may carry `reason`, the exact refusal text every port must
  produce; new cases pin the identity-extension order and the shared-key alias refusal text.
- A DID-mode resolver that throws while resolving an EXCLUDED identity's keys now refuses the
  verification instead of contributing no keys; returning no keys is unchanged.
- `requireExecutionConfirmed` now fails closed when a covered evidence bundle contains any
  `COMMITMENT_ONLY` entry; inclusion-only verification remains unchanged and reports redaction.

## [2.1.0]

- **DEWP 1.1 §4.7 execution evidence.** `verifyEvidenceBundle` reports `execution` — a check per
  Evidence Record and an Execution Status per approval nonce (`confirmed`, `contradicted`,
  `unconfirmed`, `pending`, `not_reported`) — under caller-supplied `evidencePolicy`, with
  `requireExecutionConfirmed`, `executionNow` and `evidenceSkewSeconds`. `verifyBundle` reports a
  single proof's statement check. New exports: `parseExecutionEvidenceStatement`,
  `canonicalExecutionEvidenceStatement`, `evaluateExecutionEvidence`, `parseSignedPayload` and friends.
- **Trust separation:** once any trust is supplied, `verifyAuditSignature` checks an Evidence Record
  only against evidence-source trust (third argument) and never against approver trust, and the
  reverse. With no trust at all the embedded-key check is unchanged.
- `verifyApprovalReceipt` refuses a `dewp-execution-evidence` statement with its own reason.
- **Pre-publication review of §4.7** (DEWP 1.1 was unpublished, so these are in-place changes):
  a statement binds to any Dispatch Record whose `payloadSha256` matches, so an early record with
  another hash cannot unbind a trusted `contradicted` and is reported as a dispatch conflict
  (`byNonce[n].dispatchConflict`, `dispatchConflicts`); the evidence window is bounded by
  `maxEvidenceWindowSeconds` (default 86 400) — `byNonce[n].effectiveDeadline` / `windowCapped`;
  every Approval Record's nonce is reported, so a silent approval is `not_reported`; a trusted
  `contradicted` sampled after the deadline is a `lateContradiction` / `lateContradicted` alert;
  statements carry `sampledAt` (the window is evaluated on it) and a per-source gapless `sequence`,
  and `execution.sources` reports each source's `first`/`last`/`gaps`/`divergent`;
  `ExecutionEvidencePolicy` keys may be `{ key, notBefore?, notAfter? }`, placed in time by the
  record's anchored time (the counted anchors' earliest external witness over its checkpoint), never
  by the statement's own timestamps; `DEFAULT_EVIDENCE_SKEW_SECONDS` is 30 (clock error only);
  `requireExecutionConfirmed` also fails on a conflict, a gap, a divergence, a late contradiction or
  an untrusted contradiction (`byNonce[n].untrustedContradiction` / `untrustedContradicted`: a
  contradiction under a provisioned key that established no trust). Checks carry `source` and
  `sequence`. The seven-member draft statement is now malformed. A record's anchored time comes only
  from its own checkpoint and the range its anchors were held to, and a bundle listing one root twice
  with differing fields is refused; a key entry with an unknown member or a non-string bound verifies
  but never trusts; `verifyAuditSignature` takes the anchored time as a fourth argument, and the
  evidence-bundle and single-proof verifiers run the signature check after the anchor quorum so
  `signatures.checks` and `execution.checks` agree on a bounded key; non-finite or negative skew and
  window options fall back to the defaults.
- Envelope `"1.0"` and the `trust.intyga.audit.v1` profile are unchanged: 1.1.0 verifiers still verify
  the commitment and content of every new leaf.
- Keep bound, late contradictions signed by caller-provisioned keys as untrusted-contradiction
  findings when key trust is not established. Requiring confirmed execution rejects them even
  alongside a trusted confirmation; execution status and trust are unchanged.

## [2.0.0]

- Bind delegation verification to the independently expected requester; a workload cannot reuse
  another workload's otherwise valid delegation.

- **Breaking: tenant-bound DIV v2 receipts.** All five payload kinds bind an independently
  supplied, nonempty tenant identifier. A tenant expectation refuses v1; omitting it permits
  historical v1 verification only. Upgrade before the gateway begins issuing v2 receipts.
- Reconstruct v2 signing bytes without a JSON parse/serialize round trip. Shared vectors pin
  fractional parameters, requester mismatches, legacy-kind refusal and tenant-bound authority chains.
- Count quorum by distinct public-key value as well as identity, including equivalent supported
  key encodings. Delegated-agent receipt digests use UTF-16 witness ordering in every port.

## [1.2.0]

- Export `parseRfc3339Ms`, the strict DIV §6.2 RFC 3339 parser the verifier already uses, so the SDK
  checks trust-bundle timestamps with the same grammar instead of `Date.parse`.

## [1.1.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  new `@intyga/sdk` CLI options and the `require-approval` Action update.

## [1.0.0]

- Packaging: disable source maps in the workspace build and clean old output before compiling,
  matching the standalone build and the tarball's build-output-only contract.

- Verify profile-carried WebAuthn audit signatures with caller-trusted signer keys, origin and RP ID.
  Report explicit per-event signature status and key trust; add strict signature acceptance for
  single and bulk evidence. Audit signature checks do not replace full approval-receipt verification.

- **DIV/DEWP 1.0 pre-release correction (2026-09-27 review L15-L19, I7, I8):** signed timestamps
  are parsed under one strict RFC 3339 grammar (four-digit year, uppercase `T`/`Z`, seconds, a 1-9
  digit fraction, `Z` or `±hh:mm`, a date that exists, no leap second) instead of bare `Date.parse`,
  which accepted date-only and zone-less values and rolled 30 February into March. `stableStringify`
  refuses a string with an unpaired surrogate (`NonCanonicalValue`) instead of escaping it (DIV §4.1).
  A WebAuthn `topOrigin` differing from `origin` is refused like `crossOrigin: true`.
  `verifyPlatformReceipt` requires user verification even when `requireUserVerification: false` is
  passed (DIV §5c.3). A key mapped to two DIDs counts once toward a quorum (DIV §4.4.6). A malformed
  trust anchor (`approvers: {}`) refuses instead of throwing; `agentReceiptDigest` projects an absent
  witness field to `null` and the chain verifiers refuse rather than throw. RSA-PSS anchors require a
  32-byte salt and a 2048-bit modulus, and `signAnchor` now signs with a 32-byte salt (**breaking**
  for RSA-PSS anchors signed with the maximum salt). Divergence evidence is held to the quorum's
  seq-range and witness-time rules, and a Rekor entry establishes divergence only under pinned
  submitter keys. Pinned in all five languages by the `verifierInputHardening` parity vectors; no canonical bytes change for valid input.
- **DIV 1.0 pre-release correction (H1):** add `expected.requirement` (`RequirementFloor`:
  `requiredApprovals`, optional `requesterCannotApprove` / `requireHardwareKey`) to
  `verifyApprovalReceipt`, `verifyDelegation`, `verifyAgentAuthority` and the `agentAuthorityChain`
  links, and export `WEAKER_REQUIREMENT_REASON`. The signed `requirement` is authored by the signers,
  so one approver (possibly the requester) could self-compose a 1-of-1 receipt for a 3-of-3 four-eyes
  action and it verified. A weaker signed requirement is now refused before any signature is counted
  when the caller supplies its own rule (DIV §5 step 3d), on approval, offline, delegation and
  agent-authority verification; the reason starts "signed requirement is weaker than the relying
  party's policy". Omitting the floor keeps the previous behaviour, which proves only the quorum the
  signers stated. No signed byte changes; shared parity vectors pin it in all five languages.
- **DEWP evidence verification (1.0 pre-release correction, Sep 2026):** an entry that carries a
  canonical preimage reads `tenantSeq` only from it (`null` ⇒ no counter) and fails when its
  redaction record's counter disagrees; a tenant-bound entry fails in a bundle that declares no (or
  another) tenant; a preimage under an unknown profile fails the bundle; a repeated leaf or `seq`, or
  leaf counts inconsistent with each other or the checkpoint's `entryCount`, fail; a checkpoint with
  no `chainHash`/`anchoredAt` is never anchored. New `trustedCheckpoints` (evidence) and
  `trustedCheckpoint` (single proof) options take caller-held roots-file records: a contradicting
  bundle checkpoint fails and anchors are held to the record; a single proof counts a Rekor/TSA anchor
  only against one. `isWellFormedAnchor` requires `algorithm` ∈ ES256/Ed25519/RSA-PSS. Pinned in all
  five languages by the `dewpEvidenceHardening` parity vectors.
- **DIV 1.0 pre-release correction (PK-11):** under a signed `requireHardwareKey`, a WEBAUTHN witness
  whose signed authenticatorData carries the Backup Eligible or Backup State flag no longer counts
  toward the quorum (DIV §4.4.5 rule 6) — a relying party now catches an issuer that let a synced
  passkey sign a hardware-pinned action. No signed byte changes; shared parity vectors pin it in all
  five languages.
- Add `verifyWebAuthnWitness(witness, expectation)`: the DIV §4.4.5 checks on ONE WebAuthn assertion
  (payload binding, origin, RP ID, UP/UV, crossOrigin, signature under a caller-supplied COSE or SPKI
  P-256 key) without a receipt around it — for re-verifying a single stored witness. It is the same
  implementation every receipt verifier runs, not a copy, and it enforces no quorum, window or policy.
- **Breaking (DEWP 1.0 pre-release correction):** the anchored preimage is now
  `[dailyRoot, timestamp, issuer, algorithm, seqStart, seqEnd, chainHash]`; anchors lacking the
  position fields never verify. External witness times (Rekor `integratedTime`, TSA `genTime`) must
  fall within `maxAnchorLagSeconds` (default 86400) after — or 300 s before — the checkpoint's claimed
  time; anchors must match the checkpoint's seq range, chain hash and `anchoredAt`; evidence-bundle
  chain hashes are recomputed; verdicts expose per-issuer witness times; an optional pinned Rekor
  submitter key is enforced. A supplied root is reported as `rootSource: "caller-supplied"` (was
  `"independent"`).
- A non-empty `allowedAaguids` is refused exactly like `requireHardwareKey`: bare-key witnesses do not
  count and offline proofs are rejected (DIV §4.3.2/§5a.3).

- Add optional OpenSSL 3 RFC 3161 verification with issuer-specific certificate pins, offline CRL policy, shared cross-language vectors and quorum/divergence integration.

- Enforce DIV §5 identity trust for multi-approver quorums; preserve DIV §4.4.2 ES256
  compatibility for absent/null/unknown witness labels, while refusing AUTO_APPROVED witnesses.
- Validate DEWP protocol, version and declared hash/serialization/Merkle algorithms before
  accepting proof or evidence bundles. Legacy numeric revisions 1/2 remain supported without
  a protocol declaration. Shared cross-language fixtures cover these contracts.

- Packaging: the published type entry is `dist/index.d.ts` (and `dist/approval-policy.d.ts` for
  the subpath) instead of the raw `src/*.ts`. Pointing `types` at source made every consumer compile
  this package under THEIR `tsconfig`: on `lib` below ES2022 that produced TS2550 on `Object.hasOwn`
  and `Array.at` from inside the package, unfixable from the consumer side because `skipLibCheck`
  only skips `.d.ts` files. `engines.node` is `>=18`, and a Node-18-targeted `lib` is exactly the
  case that broke.
- Packaging: the tarball is `dist` only — no `src`, no tests, no vectors, no source maps (24 files,
  82.6 kB, down from 62 and 245 kB). The source shipped alongside the build could not verify it:
  no `tsconfig.json` ships, so nobody could rebuild `dist` from it and compare, which made it an
  audit artifact that bound nothing. The source, the vectors and a CI run of the full suite are in
  the public repository, tagged at each released version; what binds a released tarball to that tag
  is the passkey-signed approval receipt over its sha256, not a copy of the source. No runtime or
  canonical-byte change.
- **Wire format: DIV v1 agent intents now sign `action`, `agent`, `session`, `nbf`, and `exp` instead of ordinary `expiresAt`; `div-agent-authority` requires `parentReceiptHash` (null for a root).** Older §5b seals lacking that key cannot verify under this pre-release profile and must be re-sealed. All canonical producers, five verifier ports and vectors must move together; the ordinary HUMAN/SERVICE intent keeps `expiresAt`.

- The shared approval-policy resolver supports internal tenant policy version 3: one `*` baseline, exact case-sensitive
  action IDs, at most one rule per ID, and an explicit unknown-action choice. This changes no
  canonical receipt bytes or historical verification.

- Add the dependency-free `@intyga/verify/approval-policy` subpath for shared approval-rule
  conflict checks. A higher-ranked rule cannot discard another matching constraint in strict mode.
  This adds no fields to canonical receipt payloads and does not change historical signatures.

- **Wire format: the DIV Intent Payload gained a REQUIRED `evidence` field, and it must be `null`.**
  `div-intent-verification` and `div-offline-intent` now carry `"evidence":null` in the signed bytes
  (DIV §4.3.4); `div-delegation`, `div-agent-authority` and `div-platform-intent` deliberately do
  not. `null` is signed and load-bearing, exactly as `requester.attestation`'s null is: it is the
  payload's explicit statement that the authorization was not conditioned on any external fact.
  Verification refuses a payload whose `evidence` key is absent, and refuses any non-`null` value
  rather than treating it as unconditioned — the same fail-closed-on-unknown rule as the
  `signerClass` registry, and checked before Local Payload Reconstruction so an unsupported payload
  shape does not surface as a parameter mismatch. Absent and `null` are distinguished explicitly;
  collapsing them would make the check a no-op. All golden vectors were regenerated.

- Align cross-language receipt and audit verification: platform receipts, agent-authority seals,
  self-certifying DID trust, single/multi-event bundles, embedded ES256 signatures, tenant sequence
  checks, checkpoint continuity, anchor quorum and Rekor. Shared executable fixtures cover valid
  artifacts and refusals; no wire format changes.
- Refuse unknown witness signature algorithms. Require identity-bound trust when the signed
  `requesterCannotApprove` rule is set; key-only trust cannot enforce requester identity.
- **`verifyRootsChain` range-checks the FIRST entry.** The non-integer and self-inverted seq-range
  checks were gated on having a predecessor, so the first entry was never range-checked — and a
  single-entry `roots.jsonl` (a new tenant, or the first day after a truncation) is exactly where
  the first entry is the only one. Such a file verified clean here while Go and Rust refused it.
  Only the overlap check is relational now. New `single-entry-inverted-seq-range` and
  `single-entry-non-integer-seq-range` parity vectors pin it in all five ports.
- Decide the `requesterCannotApprove` + key-set-anchor refusal BEFORE the witness loop. It sat
  inside the loop, after a witness had matched, so a receipt where nothing matched reported "quorum
  not met" instead of naming the trust-anchor shape. Verdict unchanged; reason now matches the
  other four ports and DIV §5 step 3b.

- Recheck cached delegation expiry when verifying an approval, using the same evaluation clock,
  skew allowance and explicit forensic override as a fresh verification.
- A configured DEWP anchor quorum now gates the single-proof `ok` verdict, including when anchor
  material is missing. Both proof and evidence bundles refuse a configured policy without its
  required key resolver.
- Reject sparse JavaScript arrays instead of signing or accepting bytes for a different array.
  Canonical bytes for valid JSON are unchanged across the language ports.
- **`verifyEvidenceBundle` no longer reports false ANCHOR DIVERGENCE on a multi-day export.** The
  caller's flat `anchors` list was offered as divergence evidence to every checkpoint root in the
  bundle, so a genuine anchor for one day read as a conflicting anchor for another — a fatal verdict
  on sound evidence. Caller anchors are now attributed to a checkpoint first, and `anchors` also
  accepts the keyed form `{ [checkpointIdOrRoot]: SignedAnchor[] }` for an exact per-checkpoint
  verdict. The flat form still works and still declares divergence for an anchor over a root the
  bundle does not claim.
- **Refuse a forward-dated offline proof or delegation (DIV §5a.3 rule 3, §5a.6 step 1).** The
  window caps bounded a proof's WIDTH but never its POSITION, so a quorum-signed proof dated years
  ahead with a compliant 60-minute (or 72-hour) window verified today and kept verifying until that
  date. The check is unconditional — the audit/`allowExpired` override re-examines a proof that was
  valid and has lapsed, and does not reach one dated in the future.
- **Refuse a signed `requirement.requiredApprovals` below 1 (DIV §4.3.2).** §5 step 7's "at least
  `requiredApprovals`" is satisfied vacuously by 0, so the minimum is now enforced explicitly
  instead of by an undocumented floor.


Initial public release.

- Offline approval-receipt verification (ES256 and WebAuthn) against a caller-supplied trust
  anchor — no INTYGA secret, no network. `AUTO_APPROVED` receipts are refused by default.
- DIV canonical payload builders and verification codes, pinned by shared cross-language golden
  vectors.
- DEWP ledger verification: inclusion proofs with mandatory bounds checks, §5.2 anchor signatures,
  §5.3 anchor-quorum evaluation, §5.4 checkpoint continuity chain, and evidence bundles.
- Zero runtime dependencies (Node ≥ 18, `node:crypto` only).
