/-
  Wetware Trust Perimeter: Pre-Flight Gate
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  Proves Gate Soundness and Rejection Completeness for every prohibited class:
  - Biometric / audiovisual MIME types
  - EU AI Act Article 5(1)(f) workplace / HR / employee / student / education contexts
  - Banned PII field names and PII / biometric / excluded-context content
-/

import Wetware.Model
import Wetware.Scanner

namespace Wetware

/-- Helper strict total order lemmas for `String` using Lean 4 core `Std` ordering. -/
theorem str_lt_trichotomy (a b : String) : a < b ∨ a = b ∨ b < a := by
  cases h : compare a b
  · exact Or.inl (Std.compare_eq_lt.mp h)
  · exact Or.inr (Or.inl (eq_of_beq (Std.compare_eq_eq.mp h)))
  · exact Or.inr (Or.inr (Std.compare_eq_gt.mp h))

theorem str_lt_asymm {a b : String} (h : a < b) : ¬ (b < a) := by
  intro hba
  have h1 : compare a b = .lt := Std.compare_eq_lt.mpr h
  have h2 : compare a b = .gt := Std.compare_eq_gt.mpr hba
  rw [h1] at h2
  cases h2

theorem str_lt_trans {a b c : String} (h1 : a < b) (h2 : b < c) : a < c :=
  Std.lt_trans h1 h2

/-- Total lexicographic ordering on metadata keys (by underlying string order). -/
def metaKeyLe (a b : MetaEntry) : Bool :=
  decide (a.key ≤ b.key)

/-- Insert a metadata entry into a key-sorted list (updating duplicate keys deterministically). -/
def insertMetaSorted (e : MetaEntry) : List MetaEntry → List MetaEntry
  | [] => [e]
  | h :: t =>
    if e.key == h.key then
      e :: t
    else if decide (e.key < h.key) then
      e :: h :: t
    else
      h :: insertMetaSorted e t

/-- Canonical metadata sorting by key with deterministic duplicate collapse. -/
def sortMeta : List MetaEntry → List MetaEntry
  | [] => []
  | h :: t => insertMetaSorted h (sortMeta t)

/-- Filter metadata to strictly allowlisted non-personal keys, then canonically sort by key. -/
def sanitizeMetadata (ms : List MetaEntry) : List MetaEntry :=
  sortMeta (ms.filter (fun e => isAllowedMetaKey e.key))

/--
  Deterministic projection from raw input record to `SanitizedRecord`.
  - Structurally strips all out-of-schema `auxiliaryFields`.
  - Strips any non-allowlisted metadata entries.
  - Canonically sorts retained metadata by key.
-/
def sanitize (r : RawInputRecord) : SanitizedRecord :=
  { schemaVersion := r.schemaVersion
  , recordId      := r.recordId
  , deliveryMode  := r.deliveryMode
  , useContext    := r.useContext
  , mimeType      := r.mimeType
  , text          := r.text
  , timingEvents  := r.timingEvents
  , metadata      := sanitizeMetadata r.metadata
  }

/-- Predicate stating a metadata list is strictly sorted by key (no duplicate keys). -/
def StrictlySortedByKey : List MetaEntry → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => a.key < b.key ∧ StrictlySortedByKey (b :: rest)

theorem insertMetaSorted_mem (e x : MetaEntry) (ms : List MetaEntry)
    (h : x ∈ insertMetaSorted e ms) : x = e ∨ x ∈ ms := by
  induction ms with
  | nil =>
    simp [insertMetaSorted] at h
    exact Or.inl h
  | cons hd tl ih =>
    unfold insertMetaSorted at h
    split at h
    · simp at h
      cases h with
      | inl hx => exact Or.inl hx
      | inr hx => exact Or.inr (List.mem_cons_of_mem hd hx)
    · split at h
      · simp at h
        cases h with
        | inl hx => exact Or.inl hx
        | inr hx => exact Or.inr (List.mem_cons.mpr hx)
      · simp at h
        cases h with
        | inl hx => exact Or.inr (hx ▸ List.mem_cons_self)
        | inr hx =>
          cases ih hx with
          | inl hxe => exact Or.inl hxe
          | inr hxt => exact Or.inr (List.mem_cons_of_mem hd hxt)

theorem sortMeta_mem (x : MetaEntry) (ms : List MetaEntry)
    (h : x ∈ sortMeta ms) : x ∈ ms := by
  induction ms with
  | nil => simp [sortMeta] at h
  | cons hd tl ih =>
    simp only [sortMeta] at h
    cases insertMetaSorted_mem hd x (sortMeta tl) h with
    | inl hx => exact hx ▸ List.mem_cons_self
    | inr hx => exact List.mem_cons_of_mem hd (ih hx)

theorem insertMetaSorted_strictlySorted (e : MetaEntry) (ms : List MetaEntry)
    (hSorted : StrictlySortedByKey ms) :
    StrictlySortedByKey (insertMetaSorted e ms) := by
  induction ms with
  | nil =>
    simp [insertMetaSorted, StrictlySortedByKey]
  | cons hd tl ih =>
    unfold insertMetaSorted
    split
    · -- e.key == hd.key
      rename_i heq
      have hkeq : e.key = hd.key := eq_of_beq heq
      cases tl with
      | nil => simp [StrictlySortedByKey]
      | cons hd2 tl2 =>
        simp only [StrictlySortedByKey] at hSorted ⊢
        exact ⟨hkeq ▸ hSorted.1, hSorted.2⟩
    · rename_i hne
      split
      · -- e.key < hd.key
        rename_i hlt
        simp only [StrictlySortedByKey]
        exact ⟨of_decide_eq_true hlt, hSorted⟩
      · -- ¬ (e.key < hd.key) ∧ e.key ≠ hd.key => hd.key < e.key
        rename_i hnotlt
        have hkne : e.key ≠ hd.key := fun h => hne (beq_iff_eq.mpr h)
        have hnotlt' : ¬ (e.key < hd.key) := fun h => hnotlt (decide_eq_true h)
        have hhd_lt_e : hd.key < e.key := by
          rcases str_lt_trichotomy e.key hd.key with h1 | h2 | h3
          · exact False.elim (hnotlt' h1)
          · exact False.elim (hkne h2)
          · exact h3
        cases tl with
        | nil =>
          simp [insertMetaSorted, StrictlySortedByKey, hhd_lt_e]
        | cons hd2 tl2 =>
          simp only [StrictlySortedByKey] at hSorted
          have ihTail := ih hSorted.2
          unfold insertMetaSorted at ihTail ⊢
          split
          · rename_i heq2
            have hk2 : e.key = hd2.key := eq_of_beq heq2
            simp only [heq2, ↓reduceIte] at ihTail
            exact ⟨hk2 ▸ hSorted.1, ihTail⟩
          · rename_i hne2
            split
            · rename_i hlt2
              simp only [hne2, hlt2, ↓reduceIte] at ihTail
              exact ⟨hhd_lt_e, ihTail⟩
            · rename_i hnotlt2
              simp only [hne2, hnotlt2] at ihTail
              exact ⟨hSorted.1, ihTail⟩

theorem sortMeta_strictlySorted (ms : List MetaEntry) :
    StrictlySortedByKey (sortMeta ms) := by
  induction ms with
  | nil => simp [sortMeta, StrictlySortedByKey]
  | cons hd tl ih => exact insertMetaSorted_strictlySorted hd (sortMeta tl) ih

/-- Explicit rejection codes produced by the Wetware pre-flight gate. -/
inductive GateRejectReason where
  | invalidSchemaVersion
  | biometricOrMediaMime
  | excludedUseArt51f
  | disallowedUseContext
  | bannedPiiField
  | piiContentDetected
  | biometricContentDetected
  | excludedContextInContent
  deriving DecidableEq, Repr

/-- Output of executing the Wetware pre-flight trust gate. -/
inductive GateResult where
  | accept (payload : SanitizedRecord)
  | reject (reason : GateRejectReason)
  deriving DecidableEq, Repr

/--
  Executable pre-flight trust gate.
  Inspects schema version, MIME modality, EU AI Act Art. 5(1)(f) context, metadata keys/values,
  and text content. Completely ignores out-of-schema `auxiliaryFields` (which are stripped).
-/
def runGate (expectedSchema : String) (r : RawInputRecord) : GateResult :=
  if r.schemaVersion != expectedSchema then
    .reject .invalidSchemaVersion
  else if !r.mimeType.isAllowed then
    .reject .biometricOrMediaMime
  else if r.useContext.isArt51fExcluded then
    .reject .excludedUseArt51f
  else if !r.useContext.isAllowed then
    .reject .disallowedUseContext
  else if r.metadata.any (fun e => isBannedPiiKey e.key) then
    .reject .bannedPiiField
  else if !isTextPiiFreeBool r.text || r.metadata.any (fun e => !isTextPiiFreeBool e.value) then
    .reject .piiContentDetected
  else if hasBiometricIndicator r.text || r.metadata.any (fun e => hasBiometricIndicator e.value) then
    .reject .biometricContentDetected
  else if hasArt51fIndicator r.text || r.metadata.any (fun e => hasArt51fIndicator e.value) then
    .reject .excludedContextInContent
  else
    .accept (sanitize r)

/-- Composite perimeter safety invariant guaranteed for every accepted `SanitizedRecord`. -/
structure GateInvariant (expectedSchema : String) (s : SanitizedRecord) : Prop where
  schemaMatches        : s.schemaVersion = expectedSchema
  mimeNonBiometric     : NonBiometricMime s.mimeType
  mimeNotAV            : s.mimeType.isBiometricOrAV = false
  contextNotArt51f     : NotArt51fExcluded s.useContext
  textPiiFree          : TextPiiFree s.text
  textNonBiometric     : TextNonBiometric s.text
  textNotArt51f        : TextNotArt51f s.text
  allMetadataSafe      : ∀ e ∈ s.metadata, MetaEntrySafe e
  metadataCanonSorted  : StrictlySortedByKey s.metadata

/--
  THEOREM 1 (GATE SOUNDNESS):
  Any record accepted by `runGate` strictly satisfies all zero-PII, non-biometric,
  EU AI Act Art. 5(1)(f) non-excluded-use, metadata allowlist, and canonical-ordering invariants.
-/
theorem gate_accept_sound
    (expectedSchema : String)
    (r : RawInputRecord)
    (s : SanitizedRecord)
    (hAcc : runGate expectedSchema r = .accept s) :
    s = sanitize r ∧ GateInvariant expectedSchema s := by
  unfold runGate at hAcc
  split at hAcc; · cases hAcc
  rename_i hSchema
  split at hAcc; · cases hAcc
  rename_i hMime
  split at hAcc; · cases hAcc
  rename_i hArtCtx
  split at hAcc; · cases hAcc
  rename_i hUseCtx
  split at hAcc; · cases hAcc
  rename_i hBannedKey
  split at hAcc; · cases hAcc
  rename_i hPii
  split at hAcc; · cases hAcc
  rename_i hBio
  split at hAcc; · cases hAcc
  rename_i hArtText
  injection hAcc with hs
  subst hs
  refine ⟨rfl, ?_⟩
  have hSchemaEq : r.schemaVersion = expectedSchema := by
    simp [bne_iff_ne] at hSchema
    exact hSchema
  have hMimeTrue : r.mimeType.isAllowed = true := by
    simp at hMime
    exact hMime
  have hUseTrue : r.useContext.isAllowed = true := by
    simp at hUseCtx
    exact hUseCtx
  have hTextPii : isTextPiiFreeBool r.text = true := by
    simp only [Bool.or_eq_true, Bool.not_eq_true', not_or] at hPii
    cases h : isTextPiiFreeBool r.text
    · exact False.elim (hPii.1 h)
    · rfl
  have hMetaPii : ∀ e ∈ r.metadata, isTextPiiFreeBool e.value = true := by
    simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, List.any_eq_true] at hPii
    intro e he
    cases h : isTextPiiFreeBool e.value
    · exact False.elim (hPii.2 ⟨e, he, h⟩)
    · rfl
  have hNoBanned : ∀ e ∈ r.metadata, isBannedPiiKey e.key = false := by
    simp only [List.any_eq_true] at hBannedKey
    intro e he
    cases h : isBannedPiiKey e.key
    · rfl
    · exact False.elim (hBannedKey ⟨e, he, h⟩)
  have hTextBio : hasBiometricIndicator r.text = false := by
    simp only [Bool.or_eq_true, not_or] at hBio
    cases h : hasBiometricIndicator r.text
    · rfl
    · exact False.elim (hBio.1 h)
  have hMetaBio : ∀ e ∈ r.metadata, hasBiometricIndicator e.value = false := by
    simp only [Bool.or_eq_true, not_or, List.any_eq_true] at hBio
    intro e he
    cases h : hasBiometricIndicator e.value
    · rfl
    · exact False.elim (hBio.2 ⟨e, he, h⟩)
  have hTextArt : hasArt51fIndicator r.text = false := by
    simp only [Bool.or_eq_true, not_or] at hArtText
    cases h : hasArt51fIndicator r.text
    · rfl
    · exact False.elim (hArtText.1 h)
  have hMetaArt : ∀ e ∈ r.metadata, hasArt51fIndicator e.value = false := by
    simp only [Bool.or_eq_true, not_or, List.any_eq_true] at hArtText
    intro e he
    cases h : hasArt51fIndicator e.value
    · rfl
    · exact False.elim (hArtText.2 ⟨e, he, h⟩)
  refine
    { schemaMatches := hSchemaEq
    , mimeNonBiometric := MimeKind.isAllowed_sound r.mimeType hMimeTrue
    , mimeNotAV := MimeKind.isAllowed_not_biometric r.mimeType hMimeTrue
    , contextNotArt51f := UseContext.isAllowed_sound r.useContext hUseTrue
    , textPiiFree := isTextPiiFreeBool_sound r.text hTextPii
    , textNonBiometric := hTextBio
    , textNotArt51f := hTextArt
    , allMetadataSafe := ?_
    , metadataCanonSorted := sortMeta_strictlySorted _
    }
  intro e he
  have hInFiltered : e ∈ r.metadata.filter (fun m => isAllowedMetaKey m.key) :=
    sortMeta_mem e _ he
  rw [List.mem_filter] at hInFiltered
  exact
    ⟨ hInFiltered.2
    , hNoBanned e hInFiltered.1
    , isTextPiiFreeBool_sound e.value (hMetaPii e hInFiltered.1)
    , hMetaBio e hInFiltered.1
    , hMetaArt e hInFiltered.1
    ⟩

/-- Rejection completeness: biometric/audiovisual MIME types are never accepted. -/
theorem gate_rejects_biometric_mime
    (expectedSchema : String) (r : RawInputRecord)
    (hBio : r.mimeType.isBiometricOrAV = true) :
    ∀ s, runGate expectedSchema r ≠ .accept s := by
  intro s hAcc
  have ⟨hs, hInv⟩ := gate_accept_sound expectedSchema r s hAcc
  subst hs
  have hFalse : r.mimeType.isBiometricOrAV = false := hInv.mimeNotAV
  rw [hBio] at hFalse
  cases hFalse

/-- Rejection completeness: EU AI Act Art. 5(1)(f) workplace & education contexts are never accepted. -/
theorem gate_rejects_art51f_context
    (expectedSchema : String) (r : RawInputRecord)
    (hExcl : r.useContext.isArt51fExcluded = true) :
    ∀ s, runGate expectedSchema r ≠ .accept s := by
  intro s hAcc
  have ⟨hs, hInv⟩ := gate_accept_sound expectedSchema r s hAcc
  subst hs
  have hNot : r.useContext.isArt51fExcluded = false := hInv.contextNotArt51f.1
  rw [hExcl] at hNot
  cases hNot

/-- Rejection completeness: any banned PII key in metadata prevents acceptance. -/
theorem gate_rejects_banned_pii_key
    (expectedSchema : String) (r : RawInputRecord) (e : MetaEntry)
    (hMem : e ∈ r.metadata) (hBan : isBannedPiiKey e.key = true) :
    ∀ s, runGate expectedSchema r ≠ .accept s := by
  intro s hAcc
  unfold runGate at hAcc
  split at hAcc; · cases hAcc
  split at hAcc; · cases hAcc
  split at hAcc; · cases hAcc
  split at hAcc; · cases hAcc
  have hAny : r.metadata.any (fun m => isBannedPiiKey m.key) = true :=
    List.any_eq_true.mpr ⟨e, hMem, hBan⟩
  simp [hAny] at hAcc

/-- Rejection completeness: any PII indicator in text prevents acceptance. -/
theorem gate_rejects_pii_text
    (expectedSchema : String) (r : RawInputRecord)
    (hPii : isTextPiiFreeBool r.text = false) :
    ∀ s, runGate expectedSchema r ≠ .accept s := by
  intro s hAcc
  have ⟨hs, hInv⟩ := gate_accept_sound expectedSchema r s hAcc
  subst hs
  have hFree : TextPiiFree r.text := hInv.textPiiFree
  unfold TextPiiFree at hFree
  unfold isTextPiiFreeBool at hPii
  rw [hFree.1, hFree.2.1, hFree.2.2] at hPii
  cases hPii

end Wetware
