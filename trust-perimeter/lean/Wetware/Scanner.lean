/-
  Wetware Trust Perimeter: Zero-PII, Non-Biometric, and Art. 5(1)(f) Scanners
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  Provides transparent, total, decidable character-level scanners over strings and metadata
  entries, together with soundness theorems connecting executable Bool checks to semantic
  safety propositions.
-/

import Wetware.Model

namespace Wetware

/-- ASCII lowercase normalization on a single character. -/
def toAsciiLowerChar (c : Char) : Char :=
  if 'A' ≤ c ∧ c ≤ 'Z' then
    Char.ofNat (c.toNat + 32)
  else
    c

/-- ASCII lowercase normalization on a list of characters. -/
def toAsciiLowerChars (cs : List Char) : List Char :=
  cs.map toAsciiLowerChar

/-- Decidable prefix check on character lists. -/
def isPrefixChars : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | p :: ps, h :: hs => (p == h) && isPrefixChars ps hs

/-- Decidable substring check on character lists. -/
def hasSublistChars (needle : List Char) : List Char → Bool
  | [] => needle.isEmpty
  | h :: hs => isPrefixChars needle (h :: hs) || hasSublistChars needle hs

/-- Case-insensitive substring check over ASCII strings. -/
def containsAsciiCI (haystack needle : String) : Bool :=
  hasSublistChars (toAsciiLowerChars needle.toList) (toAsciiLowerChars haystack.toList)

/-- Check if any needle in a list occurs case-insensitively inside `haystack`. -/
def containsAnyCI (haystack : String) (needles : List String) : Bool :=
  needles.any (fun n => containsAsciiCI haystack n)

def isAsciiDigit (c : Char) : Bool :=
  '0' ≤ c && c ≤ '9'

def isNumberSeparator (c : Char) : Bool :=
  c == '-' || c == '.' || c == ' ' || c == '(' || c == ')' || c == '+'

/--
  Scans a character stream for a contiguous run (across standard punctuation separators)
  of at least `threshold` decimal digits (catches phone numbers, 9-digit SSNs, 11-digit CPFs).
-/
def hasDigitRunAux (threshold : Nat) (acc : Nat) : List Char → Bool
  | [] => acc ≥ threshold
  | c :: cs =>
    if isAsciiDigit c then
      let next := acc + 1
      if next ≥ threshold then true else hasDigitRunAux threshold next cs
    else if isNumberSeparator c then
      if acc > 0 then hasDigitRunAux threshold acc cs else hasDigitRunAux threshold 0 cs
    else
      hasDigitRunAux threshold 0 cs

def hasLongDigitRun (s : String) (threshold : Nat := 9) : Bool :=
  hasDigitRunAux threshold 0 s.toList

/-- Scans for email indicators (`@` followed later by `.`, or explicit obfuscation tokens). -/
def hasAtThenDotAux (seenAt : Bool) : List Char → Bool
  | [] => false
  | c :: cs =>
    if seenAt then
      if c == '.' then true
      else if c == ' ' || c == '\n' || c == '\t' then hasAtThenDotAux false cs
      else hasAtThenDotAux true cs
    else
      if c == '@' then hasAtThenDotAux true cs
      else hasAtThenDotAux false cs

def emailObfuscationMarkers : List String :=
  ["mailto:", "[at]", "(at)", "{at}"]

def hasEmailIndicator (s : String) : Bool :=
  hasAtThenDotAux false s.toList || containsAnyCI s emailObfuscationMarkers

/-- Scans for dotted-quad IPv4 patterns (four non-empty digit groups separated by `.`). -/
def hasIpv4Aux (dots : Nat) (inDigits : Bool) : List Char → Bool
  | [] => dots == 3 && inDigits
  | c :: cs =>
    if isAsciiDigit c then
      if dots == 3 then true else hasIpv4Aux dots true cs
    else if c == '.' then
      if inDigits && dots < 3 then hasIpv4Aux (dots + 1) false cs
      else hasIpv4Aux 0 false cs
    else
      hasIpv4Aux 0 false cs

def hasIpv4Indicator (s : String) : Bool :=
  hasIpv4Aux 0 false s.toList

/-- Biometric and audiovisual payload indicators forbidden at the perimeter. -/
def biometricMarkers : List String :=
  [ "audio/"
  , "video/"
  , "data:audio"
  , "data:video"
  , "voiceprint"
  , "face_embedding"
  , "facial_landmark"
  , "biometric"
  , "fingerprint"
  , "retina_scan"
  , "ecg_waveform"
  , "eeg_signal"
  ]

def hasBiometricIndicator (s : String) : Bool :=
  containsAnyCI s biometricMarkers

/-- EU AI Act Art. 5(1)(f) workplace and educational context indicators. -/
def art51fMarkers : List String :=
  [ "workplace"
  , "employee_monitoring"
  , "employee_eval"
  , "hr_review"
  , "human_resources"
  , "performance_review"
  , "student_monitoring"
  , "classroom"
  , "exam_proctor"
  , "school_assessment"
  ]

def hasArt51fIndicator (s : String) : Bool :=
  containsAnyCI s art51fMarkers

/-- Explicitly banned PII and biometric metadata field names. -/
def bannedPiiKeys : List String :=
  [ "email"
  , "email_address"
  , "phone"
  , "phone_number"
  , "mobile"
  , "ssn"
  , "cpf"
  , "cnpj"
  , "ip"
  , "ip_address"
  , "client_ip"
  , "user_id"
  , "person_id"
  , "full_name"
  , "first_name"
  , "last_name"
  , "employee_id"
  , "student_id"
  , "biometric"
  , "voiceprint"
  , "face_id"
  , "audio_url"
  , "video_url"
  ]

/-- Strictly allowlisted non-personal caller metadata keys. -/
def allowedMetaKeys : List String :=
  [ "campaign_bucket"
  , "channel"
  , "cohort_tag"
  , "creative_slot"
  , "domain"
  , "eval_split"
  , "locale"
  , "surface"
  , "window_id"
  ]

def isBannedPiiKey (k : String) : Bool :=
  let kl := String.ofList (toAsciiLowerChars k.toList)
  bannedPiiKeys.contains kl

def isAllowedMetaKey (k : String) : Bool :=
  allowedMetaKeys.contains k

/-- Machine-checked guarantee that the allowlist and banned PII key list are strictly disjoint. -/
theorem allowed_disjoint_banned :
    ∀ k ∈ allowedMetaKeys, isBannedPiiKey k = false := by
  decide

/-- Composite decidable text scanner for PII indicators. -/
def isTextPiiFreeBool (s : String) : Bool :=
  !hasEmailIndicator s && !hasLongDigitRun s 9 && !hasIpv4Indicator s

/-- Semantic PII-free proposition for string content. -/
def TextPiiFree (s : String) : Prop :=
  hasEmailIndicator s = false ∧
  hasLongDigitRun s 9 = false ∧
  hasIpv4Indicator s = false

/-- Semantic non-biometric proposition for string content. -/
def TextNonBiometric (s : String) : Prop :=
  hasBiometricIndicator s = false

/-- Semantic EU AI Act Art. 5(1)(f) clean-content proposition for string content. -/
def TextNotArt51f (s : String) : Prop :=
  hasArt51fIndicator s = false

theorem isTextPiiFreeBool_sound (s : String) (h : isTextPiiFreeBool s = true) :
    TextPiiFree s := by
  unfold isTextPiiFreeBool at h
  unfold TextPiiFree
  cases he : hasEmailIndicator s <;>
  cases hd : hasLongDigitRun s 9 <;>
  cases hi : hasIpv4Indicator s <;>
  simp [he, hd, hi] at h ⊢

/-- Decidable check that a metadata entry is free of PII, biometric, and Art. 5(1)(f) indicators. -/
def isMetaValueCleanBool (e : MetaEntry) : Bool :=
  !isBannedPiiKey e.key &&
  isTextPiiFreeBool e.value &&
  !hasBiometricIndicator e.value &&
  !hasArt51fIndicator e.value

/-- Semantic safety predicate for retained metadata entries in a `SanitizedRecord`. -/
def MetaEntrySafe (e : MetaEntry) : Prop :=
  isAllowedMetaKey e.key = true ∧
  isBannedPiiKey e.key = false ∧
  TextPiiFree e.value ∧
  TextNonBiometric e.value ∧
  TextNotArt51f e.value

theorem isMetaValueCleanBool_allowed_sound
    (e : MetaEntry)
    (hAllow : isAllowedMetaKey e.key = true)
    (hClean : isMetaValueCleanBool e = true) :
    MetaEntrySafe e := by
  unfold isMetaValueCleanBool at hClean
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hClean
  rcases hClean with ⟨⟨⟨hb, hp⟩, hbio⟩, hart⟩
  exact ⟨hAllow, hb, isTextPiiFreeBool_sound e.value hp, hbio, hart⟩

end Wetware
