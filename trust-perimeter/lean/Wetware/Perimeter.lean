/-
  Wetware Trust Perimeter: End-to-End Composed Boundary Theorem
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  Composes gate soundness, non-interference, and canonical receipt binding
  for any deterministic engine function.
-/

import Wetware.Model
import Wetware.Scanner
import Wetware.Gate
import Wetware.NonInterference
import Wetware.Canonical
import Wetware.Receipt

namespace Wetware

/--
  End-to-end perimeter theorem for a gated input and verified signed envelope:
  1. The sanitized payload satisfies MIME, EU AI Act Art. 5(1)(f), and zero-PII checks.
  2. Mutating out-of-schema `auxiliaryFields` leaves sanitized output, canonical JSON,
     and deterministic engine output unchanged.
  3. The receipt binds privacy attestation counters, payload digest, schema version,
     product mode, and policy hash; payload tampering fails verification under a
     collision-free hash.
-/
theorem trust_perimeter_end_to_end
    {Report : Type}
    (hashFn : String → String)
    (verifySig : String → String → String → Bool)
    (engine : String → Report)
    (pinnedPubKey expectedSchema expectedPolicyHash : String)
    (raw : RawInputRecord)
    (aux' : List (String × String))
    (s : SanitizedRecord)
    (pa : PrivacyAttestation)
    (receipt : ReceiptHeader)
    (sig : String)
    (hGate : runGate expectedSchema raw = .accept s)
    (hEnv : verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
              { payload := s, privacyAttestation := pa, receipt := receipt, signature := sig } = true)
    (hCollisionFree : ∀ a b, hashFn a = hashFn b → a = b) :
    GateInvariant expectedSchema s ∧
    (engine (canonicalSanitizedJson (sanitize { raw with auxiliaryFields := aux' })) =
      engine (canonicalSanitizedJson s)) ∧
    (pa.piiFieldsIngested = 0 ∧
      pa.biometricInputs = 0 ∧
      receipt.receiptSha256 = hashFn (canonicalSanitizedJson s) ∧
      receipt.schemaVersion = expectedSchema ∧
      receipt.policyHash = expectedPolicyHash) ∧
    (∀ tampered : SanitizedRecord,
      canonicalSanitizedJson tampered ≠ canonicalSanitizedJson s →
      verifyEnvelope hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
        { payload := tampered, privacyAttestation := pa, receipt := receipt, signature := sig } = false) := by
  have ⟨_, hInv⟩ := gate_accept_sound expectedSchema raw s hGate
  have hNonInt := gated_blackbox_auxiliary_noninterference expectedSchema engine raw aux' s hGate
  have ⟨hPii, hBio, hSch, hPol, hDig, _, _, _⟩ :=
    verifyEnvelope_sound hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
      { payload := s, privacyAttestation := pa, receipt := receipt, signature := sig } hEnv
  refine ⟨hInv, hNonInt.2, ⟨hPii, hBio, hDig, hSch, hPol⟩, ?_⟩
  intro tampered hDiff
  exact payload_tamper_rejected hashFn verifySig pinnedPubKey expectedSchema expectedPolicyHash
    { payload := s, privacyAttestation := pa, receipt := receipt, signature := sig }
    tampered hEnv hCollisionFree hDiff

end Wetware
