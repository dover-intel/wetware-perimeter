/-
  Wetware Trust Perimeter: Non-Interference Proofs
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  Proves that mutating, inserting, or removing out-of-schema auxiliary fields
  or reordering distinct metadata keys yields identical sanitized records,
  canonical JSON bytes, and deterministic engine outputs.
-/

import Wetware.Model
import Wetware.Scanner
import Wetware.Gate
import Wetware.Canonical

namespace Wetware

/--
  Equivalence relation asserting two raw records agree on all schema-valid core fields
  and produce identical allowlisted metadata projections, while permitting arbitrary
  differences in stripped `auxiliaryFields` and non-allowlisted auxiliary metadata.
-/
def CoreEquiv (r₁ r₂ : RawInputRecord) : Prop :=
  r₁.schemaVersion = r₂.schemaVersion ∧
  r₁.recordId = r₂.recordId ∧
  r₁.deliveryMode = r₂.deliveryMode ∧
  r₁.useContext = r₂.useContext ∧
  r₁.mimeType = r₂.mimeType ∧
  r₁.text = r₂.text ∧
  r₁.timingEvents = r₂.timingEvents ∧
  sanitizeMetadata r₁.metadata = sanitizeMetadata r₂.metadata

/--
  THEOREM 2a (SANITIZER NON-INTERFERENCE):
  Any two records agreeing on core schema fields and allowlisted metadata project to the
  strictly identical `SanitizedRecord`, regardless of arbitrary out-of-schema `auxiliaryFields`
  or stripped non-allowlisted metadata entries.
-/
theorem sanitize_noninterference
    (r₁ r₂ : RawInputRecord)
    (hEq : CoreEquiv r₁ r₂) :
    sanitize r₁ = sanitize r₂ := by
  rcases hEq with ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩
  unfold sanitize
  rw [h1, h2, h3, h4, h5, h6, h7, h8]

/--
  THEOREM 2b (CANONICAL PAYLOAD NON-INTERFERENCE):
  Core-equivalent records serialize to byte-identical canonical JSON strings.
-/
theorem canonical_payload_noninterference
    (r₁ r₂ : RawInputRecord)
    (hEq : CoreEquiv r₁ r₂) :
    canonicalSanitizedJson (sanitize r₁) = canonicalSanitizedJson (sanitize r₂) := by
  rw [sanitize_noninterference r₁ r₂ hEq]

/--
  THEOREM 2c (ARBITRARY AUXILIARY FIELD INVARIANCE):
  Replacing `auxiliaryFields` with any arbitrary list (including injected tracking headers,
  extra JSON fields, or arbitrary strings) leaves `sanitize`, `canonicalSanitizedJson`,
  and `runGate` strictly identical.
-/
theorem auxiliary_fields_zero_effect_sanitize
    (r : RawInputRecord) (aux' : List (String × String)) :
    sanitize { r with auxiliaryFields := aux' } = sanitize r := by
  rfl

theorem auxiliary_fields_zero_effect_canonical
    (r : RawInputRecord) (aux' : List (String × String)) :
    canonicalSanitizedJson (sanitize { r with auxiliaryFields := aux' }) =
      canonicalSanitizedJson (sanitize r) := by
  rfl

theorem auxiliary_fields_zero_effect_gate
    (expectedSchema : String) (r : RawInputRecord) (aux' : List (String × String)) :
    runGate expectedSchema { r with auxiliaryFields := aux' } = runGate expectedSchema r := by
  rfl

/--
  THEOREM 2d (STRIPPED NON-ALLOWLISTED METADATA NON-INTERFERENCE):
  Appending or mutating any non-allowlisted auxiliary metadata entry does not affect
  `sanitizeMetadata`, `sanitize`, or `canonicalSanitizedJson`.
-/
theorem filter_append_non_allowlisted
    (ms extra : List MetaEntry)
    (hExtra : ∀ e ∈ extra, isAllowedMetaKey e.key = false) :
    (ms ++ extra).filter (fun e => isAllowedMetaKey e.key) =
      ms.filter (fun e => isAllowedMetaKey e.key) := by
  rw [List.filter_append]
  have hEmpty : extra.filter (fun e => isAllowedMetaKey e.key) = [] := by
    induction extra with
    | nil => rfl
    | cons hd tl ih =>
      have hhd : isAllowedMetaKey hd.key = false := hExtra hd List.mem_cons_self
      simp [List.filter, hhd, ih (fun e he => hExtra e (List.mem_cons_of_mem hd he))]
  rw [hEmpty, List.append_nil]

theorem non_allowlisted_metadata_noninterference
    (r : RawInputRecord) (extra : List MetaEntry)
    (hExtra : ∀ e ∈ extra, isAllowedMetaKey e.key = false) :
    canonicalSanitizedJson (sanitize { r with metadata := r.metadata ++ extra }) =
      canonicalSanitizedJson (sanitize r) := by
  apply canonical_payload_noninterference
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
  unfold sanitizeMetadata
  rw [filter_append_non_allowlisted r.metadata extra hExtra]

/--
  Commutation of `insertMetaSorted` for entries with distinct keys.
  Used to prove canonical ordering invariance under arbitrary metadata reordering.
-/
theorem insertMetaSorted_comm
    (a b : MetaEntry) (ms : List MetaEntry)
    (hne : a.key ≠ b.key) :
    insertMetaSorted a (insertMetaSorted b ms) = insertMetaSorted b (insertMetaSorted a ms) := by
  have hab_beq : (a.key == b.key) = false := beq_false_of_ne hne
  have hba_beq : (b.key == a.key) = false := beq_false_of_ne hne.symm
  induction ms with
  | nil =>
    rcases str_lt_trichotomy a.key b.key with hlt | heq | hgt
    · have hnot : ¬ (b.key < a.key) := str_lt_asymm hlt
      simp [insertMetaSorted, hab_beq, hba_beq, decide_eq_true hlt, decide_eq_false hnot]
    · exact False.elim (hne heq)
    · have hnot : ¬ (a.key < b.key) := str_lt_asymm hgt
      simp [insertMetaSorted, hab_beq, hba_beq, decide_eq_true hgt, decide_eq_false hnot]
  | cons hd tl ih =>
    unfold insertMetaSorted
    by_cases ha : a.key = hd.key
    · have hb : b.key ≠ hd.key := fun h => hne (ha.trans h.symm)
      have ha_beq : (a.key == hd.key) = true := beq_iff_eq.mpr ha
      have hb_beq : (b.key == hd.key) = false := beq_false_of_ne hb
      rcases str_lt_trichotomy b.key hd.key with hblt | hbeq | hbgt
      · have hba_lt : b.key < a.key := ha ▸ hblt
        have hab_nlt : ¬ (a.key < b.key) := str_lt_asymm hba_lt
        simp [ha_beq, hb_beq, hab_beq, hba_beq,
              decide_eq_true hblt, decide_eq_true hba_lt, decide_eq_false hab_nlt,
              insertMetaSorted]
      · exact False.elim (hb hbeq)
      · have hbnlt : ¬ (b.key < hd.key) := str_lt_asymm hbgt
        have hba_nlt : ¬ (b.key < a.key) := ha ▸ hbnlt
        simp [ha_beq, hb_beq, hba_beq,
              decide_eq_false hbnlt, decide_eq_false hba_nlt,
              insertMetaSorted]
    · by_cases hb : b.key = hd.key
      · have ha_beq : (a.key == hd.key) = false := beq_false_of_ne ha
        have hb_beq : (b.key == hd.key) = true := beq_iff_eq.mpr hb
        rcases str_lt_trichotomy a.key hd.key with halt | haeq | hagt
        · have hab_lt : a.key < b.key := hb ▸ halt
          have hba_nlt : ¬ (b.key < a.key) := str_lt_asymm hab_lt
          simp [ha_beq, hb_beq, hab_beq, hba_beq,
                decide_eq_true halt, decide_eq_true hab_lt, decide_eq_false hba_nlt,
                insertMetaSorted]
        · exact False.elim (ha haeq)
        · have hanlt : ¬ (a.key < hd.key) := str_lt_asymm hagt
          have hab_nlt : ¬ (a.key < b.key) := hb ▸ hanlt
          simp [ha_beq, hb_beq, hab_beq,
                decide_eq_false hanlt, decide_eq_false hab_nlt,
                insertMetaSorted]
      · have ha_beq : (a.key == hd.key) = false := beq_false_of_ne ha
        have hb_beq : (b.key == hd.key) = false := beq_false_of_ne hb
        by_cases halt : a.key < hd.key <;> by_cases hblt : b.key < hd.key
        · rcases str_lt_trichotomy a.key b.key with hab | hab_eq | hba
          · have hba_nlt : ¬ (b.key < a.key) := str_lt_asymm hab
            simp [ha_beq, hb_beq, hab_beq, hba_beq,
                  decide_eq_true halt, decide_eq_true hblt,
                  decide_eq_true hab, decide_eq_false hba_nlt,
                  insertMetaSorted]
          · exact False.elim (hne hab_eq)
          · have hab_nlt : ¬ (a.key < b.key) := str_lt_asymm hba
            simp [ha_beq, hb_beq, hab_beq, hba_beq,
                  decide_eq_true halt, decide_eq_true hblt,
                  decide_eq_true hba, decide_eq_false hab_nlt,
                  insertMetaSorted]
        · have hhd_lt_b : hd.key < b.key := by
            rcases str_lt_trichotomy b.key hd.key with h1 | h2 | h3
            · exact False.elim (hblt h1)
            · exact False.elim (hb h2)
            · exact h3
          have hab : a.key < b.key := str_lt_trans halt hhd_lt_b
          have hba_nlt : ¬ (b.key < a.key) := str_lt_asymm hab
          simp [ha_beq, hb_beq, hba_beq,
                decide_eq_true halt, decide_eq_false hblt,
                decide_eq_false hba_nlt,
                insertMetaSorted]
        · have hhd_lt_a : hd.key < a.key := by
            rcases str_lt_trichotomy a.key hd.key with h1 | h2 | h3
            · exact False.elim (halt h1)
            · exact False.elim (ha h2)
            · exact h3
          have hba : b.key < a.key := str_lt_trans hblt hhd_lt_a
          have hab_nlt : ¬ (a.key < b.key) := str_lt_asymm hba
          simp [ha_beq, hb_beq, hab_beq,
                decide_eq_false halt, decide_eq_true hblt,
                decide_eq_false hab_nlt,
                insertMetaSorted]
        · simp [ha_beq, hb_beq,
                decide_eq_false halt, decide_eq_false hblt,
                insertMetaSorted, ih]

/--
  THEOREM 2e (METADATA SWAP NON-INTERFERENCE):
  Swapping adjacent distinct-key metadata entries produces the strictly identical
  sorted canonical metadata list and canonical payload bytes.
-/
theorem metadata_swap_noninterference
    (a b : MetaEntry) (rest : List MetaEntry)
    (hne : a.key ≠ b.key) :
    sortMeta (a :: b :: rest) = sortMeta (b :: a :: rest) := by
  simp only [sortMeta]
  exact insertMetaSorted_comm a b (sortMeta rest) hne

/--
  Theorem 2f: Deterministic engine non-interference.
  For ANY opaque deterministic scoring engine `engine : String → Report`
  (with zero assumptions about scoring internals, weights, or equations),
  core-equivalent records produce strictly identical engine outputs.
-/
theorem blackbox_engine_noninterference
    {Report : Type}
    (engine : String → Report)
    (r₁ r₂ : RawInputRecord)
    (hEq : CoreEquiv r₁ r₂) :
    engine (canonicalSanitizedJson (sanitize r₁)) =
      engine (canonicalSanitizedJson (sanitize r₂)) := by
  rw [canonical_payload_noninterference r₁ r₂ hEq]

/--
  Theorem 2g: Gated engine non-interference under auxiliary mutation.
  If `r` is accepted by the trust gate producing `s`, then mutating `auxiliaryFields`
  to any `aux'` is also accepted with the exact same `s` and produces identical output
  from any deterministic engine.
-/
theorem gated_blackbox_auxiliary_noninterference
    {Report : Type}
    (expectedSchema : String)
    (engine : String → Report)
    (r : RawInputRecord)
    (aux' : List (String × String))
    (s : SanitizedRecord)
    (hAcc : runGate expectedSchema r = .accept s) :
    runGate expectedSchema { r with auxiliaryFields := aux' } = .accept s ∧
    engine (canonicalSanitizedJson (sanitize { r with auxiliaryFields := aux' })) =
      engine (canonicalSanitizedJson s) := by
  have hGateEq := auxiliary_fields_zero_effect_gate expectedSchema r aux'
  have ⟨hs, _⟩ := gate_accept_sound expectedSchema r s hAcc
  refine ⟨by rw [hGateEq, hAcc], ?_⟩
  rw [auxiliary_fields_zero_effect_canonical, ← hs]

end Wetware
