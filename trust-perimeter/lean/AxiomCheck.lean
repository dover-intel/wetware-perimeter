/-
  Wetware Trust Perimeter: Kernel Axiom Check
  Run with: lake env lean AxiomCheck.lean
  Confirms ZERO `sorryAx` and ZERO custom axioms across all exported theorems.
-/

import Wetware

#print axioms Wetware.MimeKind.isAllowed_sound
#print axioms Wetware.UseContext.isAllowed_sound
#print axioms Wetware.allowed_disjoint_banned
#print axioms Wetware.gate_accept_sound
#print axioms Wetware.gate_rejects_biometric_mime
#print axioms Wetware.gate_rejects_art51f_context
#print axioms Wetware.gate_rejects_banned_pii_key
#print axioms Wetware.gate_rejects_pii_text
#print axioms Wetware.sanitize_noninterference
#print axioms Wetware.canonical_payload_noninterference
#print axioms Wetware.auxiliary_fields_zero_effect_gate
#print axioms Wetware.non_allowlisted_metadata_noninterference
#print axioms Wetware.metadata_swap_noninterference
#print axioms Wetware.blackbox_engine_noninterference
#print axioms Wetware.gated_blackbox_auxiliary_noninterference
#print axioms Wetware.canonicalReceiptJson_deterministic
#print axioms Wetware.canonicalReceiptJson_injective
#print axioms Wetware.verifyEnvelope_sound
#print axioms Wetware.payload_tamper_rejected
#print axioms Wetware.receipt_header_tamper_rejected
#print axioms Wetware.schema_mismatch_rejected
#print axioms Wetware.policy_mismatch_rejected
#print axioms Wetware.nonzero_privacy_attestation_rejected
#print axioms Wetware.trust_perimeter_end_to_end
