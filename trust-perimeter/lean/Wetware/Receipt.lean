/-
  Wetware Trust Perimeter: Canonical Envelope and Receipt Binding
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  Aligned with live wetware.doverintel.com (`schema_version: "wetware.output.v1"`,
  products `"local-engine"`, `"drift-sentinel-feed"`, `"clean-room-eval-pack"`,
  strict `privacy_attestation` zero counters, and `receipt_sha256` + Ed25519 signature).

  Proves:
  1. Deterministic RFC 8785 / sorted-keys-utf8-compact-json serialization of receipt headers.
  2. Constructive INJECTIVITY of the canonical receipt preimage (via verified left-inverse
     decoder), ruling out framing/concatenation ambiguity attacks.
  3. Tamper-evidence: mutating payload, schema_version, policy_hash, product/deliveryMode,
     timestamp_utc, or key_id strictly breaks verification under parameterized collision-
     resistance and signature-authenticity hypotheses (ZERO custom axioms).
-/

import Wetware.Model
import Wetware.Canonical

namespace Wetware

/--
  Live privacy attestation counters matching `wetware.doverintel.com`.
  `piiFieldsIngested` and `biometricInputs` MUST be strictly 0.
-/
structure PrivacyAttestation where
  piiFieldsIngested  : Nat
  biometricInputs    : Nat
  networkEgressBytes : Nat
  deriving DecidableEq, Repr

def PrivacyAttestation.isZeroPiiNonBiometric (pa : PrivacyAttestation) : Bool :=
  (pa.piiFieldsIngested == 0) && (pa.biometricInputs == 0)

/--
  Signed receipt metadata bound over every Wetware delivery envelope.
  Canonical JSON field order follows RFC 8785 / UTF-8 code-point alphabetical order:
  `key_id`, `policy_hash`, `product`, `receipt_sha256`, `schema_version`, `timestamp_utc`.
-/
structure ReceiptHeader where
  keyId         : String
  policyHash    : String
  product       : DeliveryMode
  receiptSha256 : String
  schemaVersion : String
  timestampUtc  : String
  deriving DecidableEq, Repr

/-- Complete signed delivery envelope crossing the Wetware trust perimeter. -/
structure SignedEnvelope where
  payload            : SanitizedRecord
  privacyAttestation : PrivacyAttestation
  receipt            : ReceiptHeader
  signature          : String
  deriving DecidableEq, Repr

/-- Domain-separated RFC 8785 canonical JSON preimage for Ed25519 receipt signing. -/
def canonicalReceiptChars (rc : ReceiptHeader) : List Char :=
  '{' ::
    (encodeStrField "key_id" rc.keyId ++ ',' ::
     (encodeStrField "policy_hash" rc.policyHash ++ ',' ::
      (encodeStrField "product" rc.product.tag ++ ',' ::
       (encodeStrField "receipt_sha256" rc.receiptSha256 ++ ',' ::
        (encodeStrField "schema_version" rc.schemaVersion ++ ',' ::
         (encodeStrField "timestamp_utc" rc.timestampUtc ++ ['}']))))))

def canonicalReceiptJson (rc : ReceiptHeader) : String :=
  String.ofList (canonicalReceiptChars rc)

/-- Explicit left-inverse parser for `canonicalReceiptChars`. -/
def decodeCanonicalReceiptChars (input : List Char) : Option (ReceiptHeader × List Char) := do
  let r0 ← expectLiteral ['{'] input
  let (kid, r1) ← decodeStrField "key_id" r0
  let r2 ← expectLiteral [','] r1
  let (phash, r3) ← decodeStrField "policy_hash" r2
  let r4 ← expectLiteral [','] r3
  let (prodStr, r5) ← decodeStrField "product" r4
  let prod ← DeliveryMode.fromTag prodStr
  let r6 ← expectLiteral [','] r5
  let (rsha, r7) ← decodeStrField "receipt_sha256" r6
  let r8 ← expectLiteral [','] r7
  let (sver, r9) ← decodeStrField "schema_version" r8
  let r10 ← expectLiteral [','] r9
  let (ts, r11) ← decodeStrField "timestamp_utc" r10
  let r12 ← expectLiteral ['}'] r11
  pure (ReceiptHeader.mk kid phash prod rsha sver ts, r12)

theorem decodeCanonicalReceiptChars_roundtrip (rc : ReceiptHeader) (rest : List Char) :
    decodeCanonicalReceiptChars (canonicalReceiptChars rc ++ rest) = some (rc, rest) := by
  cases rc with
  | mk kid phash prod rsha sver ts =>
    unfold canonicalReceiptChars decodeCanonicalReceiptChars
    simp only [List.cons_append, List.append_assoc, List.nil_append]
    change (do
      let r0 ← expectLiteral ['{'] ('{' :: (encodeStrField "key_id" kid ++ (',' :: (encodeStrField "policy_hash" phash ++ (',' :: (encodeStrField "product" prod.tag ++ (',' :: (encodeStrField "receipt_sha256" rsha ++ (',' :: (encodeStrField "schema_version" sver ++ (',' :: (encodeStrField "timestamp_utc" ts ++ '}' :: rest))))))))))))
      let (kid', r1) ← decodeStrField "key_id" r0
      let r2 ← expectLiteral [','] r1
      let (phash', r3) ← decodeStrField "policy_hash" r2
      let r4 ← expectLiteral [','] r3
      let (prodStr, r5) ← decodeStrField "product" r4
      let prod' ← DeliveryMode.fromTag prodStr
      let r6 ← expectLiteral [','] r5
      let (rsha', r7) ← decodeStrField "receipt_sha256" r6
      let r8 ← expectLiteral [','] r7
      let (sver', r9) ← decodeStrField "schema_version" r8
      let r10 ← expectLiteral [','] r9
      let (ts', r11) ← decodeStrField "timestamp_utc" r10
      let r12 ← expectLiteral ['}'] r11
      pure (ReceiptHeader.mk kid' phash' prod' rsha' sver' ts', r12))
      = some (ReceiptHeader.mk kid phash prod rsha sver ts, rest)
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte, bind, Option.bind]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte]
    rw [decodeStrField_encode]
    simp only [DeliveryMode.fromTag_tag, expectLiteral, beq_self_eq_true, ↓reduceIte]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte, pure]

/--
  THEOREM 3a (CANONICAL RECEIPT DETERMINISM):
  Equal receipt headers produce identical canonical signing preimages.
-/
theorem canonicalReceiptJson_deterministic (r₁ r₂ : ReceiptHeader) (h : r₁ = r₂) :
    canonicalReceiptJson r₁ = canonicalReceiptJson r₂ := by
  rw [h]

/--
  Theorem 3b: Canonical receipt injectivity.
  If two receipt headers produce the same canonical signing preimage string,
  then EVERY bound field (keyId, policyHash, product, receiptSha256, schemaVersion,
  timestampUtc) is strictly equal.
-/
theorem canonicalReceiptJson_injective (r₁ r₂ : ReceiptHeader)
    (h : canonicalReceiptJson r₁ = canonicalReceiptJson r₂) :
    r₁ = r₂ := by
  unfold canonicalReceiptJson at h
  have hChars : canonicalReceiptChars r₁ = canonicalReceiptChars r₂ := by
    have hList := congrArg String.toList h
    simpa [String.toList_ofList] using hList
  have hDec := congrArg (fun cs => decodeCanonicalReceiptChars (cs ++ [])) hChars
  rw [decodeCanonicalReceiptChars_roundtrip, decodeCanonicalReceiptChars_roundtrip] at hDec
  injection hDec with hPair
  exact (Prod.mk.inj hPair).1

/--
  Parameterized offline receipt verifier.
  Takes cryptographic hash function `hashFn` and asymmetric signature verifier `verifySig`
  explicitly as parameters (NO custom axioms!).
-/
def verifyEnvelope
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey : String)
    (expectedSchema : String)
    (expectedPolicyHash : String)
    (env : SignedEnvelope) : Bool :=
  env.privacyAttestation.isZeroPiiNonBiometric &&
  (env.receipt.schemaVersion == expectedSchema) &&
  (env.receipt.policyHash == expectedPolicyHash) &&
  (env.receipt.receiptSha256 == hashFn (canonicalSanitizedJson env.payload)) &&
  (env.payload.schemaVersion == env.receipt.schemaVersion) &&
  (env.payload.deliveryMode == env.receipt.product) &&
  verifySig pinnedPubKey (canonicalReceiptJson env.receipt) env.signature

/--
  THEOREM 3c (VERIFICATION SOUNDNESS):
  A passing offline verification binds zero-PII/non-biometric privacy attestation,
  payload digest, schema version, product mode, policy hash, and Ed25519 signature.
-/
theorem verifyEnvelope_sound
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (env : SignedEnvelope)
    (hOk : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env = true) :
    env.privacyAttestation.piiFieldsIngested = 0 ∧
    env.privacyAttestation.biometricInputs = 0 ∧
    env.receipt.schemaVersion = expectedSchema ∧
    env.receipt.policyHash = expectedPolicyHash ∧
    env.receipt.receiptSha256 = hashFn (canonicalSanitizedJson env.payload) ∧
    env.payload.schemaVersion = expectedSchema ∧
    env.payload.deliveryMode = env.receipt.product ∧
    verifySig pinnedPubKey (canonicalReceiptJson env.receipt) env.signature = true := by
  unfold verifyEnvelope PrivacyAttestation.isZeroPiiNonBiometric at hOk
  simp only [Bool.and_eq_true, beq_iff_eq] at hOk
  rcases hOk with ⟨⟨⟨⟨⟨⟨⟨hPii, hBio⟩, h1⟩, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩
  exact ⟨hPii, hBio, h1, h2, h3, h4.trans h1, h5, h6⟩

/--
  THEOREM 3d (PAYLOAD TAMPER-EVIDENCE):
  Under a collision-free hash function `hashFn` (hypothesis, not axiom), substituting any
  payload with a distinct canonical representation strictly fails offline verification
  against the original receipt.
-/
theorem payload_tamper_rejected
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (env : SignedEnvelope)
    (tamperedPayload : SanitizedRecord)
    (hValid : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env = true)
    (hCollisionFree : ∀ a b, hashFn a = hashFn b → a = b)
    (hDiff : canonicalSanitizedJson tamperedPayload ≠ canonicalSanitizedJson env.payload) :
    verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
      { env with payload := tamperedPayload } = false := by
  have ⟨_, _, _, _, hDigest, _, _, _⟩ := verifyEnvelope_sound _ _ _ _ _ env hValid
  cases hRes : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
      { env with payload := tamperedPayload }
  · rfl
  · have ⟨_, _, _, _, hTamperedDigest, _, _, _⟩ :=
      verifyEnvelope_sound _ _ _ _ _ { env with payload := tamperedPayload } hRes
    have hHashEq :
        hashFn (canonicalSanitizedJson tamperedPayload) =
        hashFn (canonicalSanitizedJson env.payload) :=
      hTamperedDigest.symm.trans hDigest
    exact False.elim (hDiff (hCollisionFree _ _ hHashEq))

/--
  THEOREM 3e (RECEIPT METADATA / DOWNGRADE TAMPER-EVIDENCE):
  Under unforgeability (a valid signature under `pinnedPubKey` only verifies for the
  exact canonical preimage originally signed), tampering with ANY field of `ReceiptHeader`
  strictly fails verification.
-/
theorem receipt_header_tamper_rejected
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (signedHeader tamperedHeader : ReceiptHeader)
    (payload : SanitizedRecord)
    (pa : PrivacyAttestation)
    (sig : String)
    (hUnforgeable : ∀ msg, verifySig pinnedPubKey msg sig = true → msg = canonicalReceiptJson signedHeader)
    (hTampered : tamperedHeader ≠ signedHeader) :
    verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
      { payload := payload, privacyAttestation := pa, receipt := tamperedHeader, signature := sig } = false := by
  cases hRes : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
      { payload := payload, privacyAttestation := pa, receipt := tamperedHeader, signature := sig }
  · rfl
  · have ⟨_, _, _, _, _, _, _, hSig⟩ :=
      verifyEnvelope_sound _ _ _ _ _
        { payload := payload, privacyAttestation := pa, receipt := tamperedHeader, signature := sig } hRes
    have hMsgEq : canonicalReceiptJson tamperedHeader = canonicalReceiptJson signedHeader :=
      hUnforgeable _ hSig
    exact False.elim (hTampered (canonicalReceiptJson_injective _ _ hMsgEq))

/--
  THEOREM 3f (SCHEMA, POLICY & PRIVACY ATTESTATION BINDING REJECTION):
  Any envelope whose schema version, policy hash, or zero-PII/non-biometric attestation
  violates the pinned policy is unconditionally rejected.
-/
theorem schema_mismatch_rejected
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (env : SignedEnvelope)
    (hMismatch : env.receipt.schemaVersion ≠ expectedSchema) :
    verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env = false := by
  cases hRes : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env
  · rfl
  · have ⟨_, _, hEq, _, _, _, _, _⟩ := verifyEnvelope_sound _ _ _ _ _ env hRes
    exact False.elim (hMismatch hEq)

theorem policy_mismatch_rejected
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (env : SignedEnvelope)
    (hMismatch : env.receipt.policyHash ≠ expectedPolicyHash) :
    verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env = false := by
  cases hRes : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env
  · rfl
  · have ⟨_, _, _, hEq, _, _, _, _⟩ := verifyEnvelope_sound _ _ _ _ _ env hRes
    exact False.elim (hMismatch hEq)

theorem nonzero_privacy_attestation_rejected
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (env : SignedEnvelope)
    (hViol : env.privacyAttestation.piiFieldsIngested ≠ 0 ∨ env.privacyAttestation.biometricInputs ≠ 0) :
    verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env = false := by
  cases hRes : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash env
  · rfl
  · have ⟨hPii, hBio, _, _, _, _, _, _⟩ := verifyEnvelope_sound _ _ _ _ _ env hRes
    cases hViol with
    | inl h => exact False.elim (h hPii)
    | inr h => exact False.elim (h hBio)

end Wetware
