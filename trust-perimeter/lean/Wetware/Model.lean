/-
  Wetware Trust Perimeter: Boundary Data Model
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  FORMAL BOUNDARY NOTICE:
  This module models ONLY the public zero-PII, non-biometric, and EU AI Act Art. 5(1)(f)
  perimeter boundary. It contains NO proprietary scoring formulas, weights, decay equations,
  or calibration logic.
-/

namespace Wetware

/-- Allowed and disallowed content MIME classifications at the trust perimeter. -/
inductive MimeKind where
  | textPlain
  | applicationJson
  | audio
  | video
  | imageFace
  | biometricSignal
  | other (raw : String)
  deriving DecidableEq, Repr

/-- Only non-biometric text and structured JSON inputs are admitted. -/
def MimeKind.isAllowed : MimeKind → Bool
  | .textPlain => true
  | .applicationJson => true
  | _ => false

/-- Biometric and audiovisual modalities are strictly excluded. -/
def MimeKind.isBiometricOrAV : MimeKind → Bool
  | .audio => true
  | .video => true
  | .imageFace => true
  | .biometricSignal => true
  | _ => false

/-- Canonical MIME string representation. -/
def MimeKind.tag : MimeKind → String
  | .textPlain => "text/plain"
  | .applicationJson => "application/json"
  | .audio => "audio/*"
  | .video => "video/*"
  | .imageFace => "image/face-biometric"
  | .biometricSignal => "application/biometric"
  | .other s => "other:" ++ s

/-- Semantic non-biometric MIME predicate. -/
def NonBiometricMime (m : MimeKind) : Prop :=
  m = .textPlain ∨ m = .applicationJson

theorem MimeKind.isAllowed_sound (m : MimeKind) (h : m.isAllowed = true) :
    NonBiometricMime m := by
  cases m <;> simp [MimeKind.isAllowed, NonBiometricMime] at h ⊢

theorem MimeKind.isAllowed_not_biometric (m : MimeKind) (h : m.isAllowed = true) :
    m.isBiometricOrAV = false := by
  cases m <;> simp [MimeKind.isAllowed, MimeKind.isBiometricOrAV] at h ⊢

theorem MimeKind.tag_injective : ∀ m₁ m₂ : MimeKind, m₁.tag = m₂.tag → m₁ = m₂ := by
  intro m₁ m₂ h
  have hL := congrArg String.toList h
  cases m₁ <;> cases m₂ <;> simp [MimeKind.tag, String.toList_append] at hL ⊢
  exact (String.toList_inj.mp hL)

/-- Declared operational use context, explicitly modeling EU AI Act Art. 5(1)(f) exclusions. -/
inductive UseContext where
  | creativeFatigue
  | messagingSaturation
  | conversationDrift
  | aiEvaluation
  | privateDeployment
  | growthAgencyFeed
  | workplaceHr
  | employeeMonitoring
  | educationInstitution
  | studentAssessment
  | other (raw : String)
  deriving DecidableEq, Repr

/-- EU AI Act Article 5(1)(f) explicitly prohibits emotion/state inference in workplace and education institutions. -/
def UseContext.isArt51fExcluded : UseContext → Bool
  | .workplaceHr => true
  | .employeeMonitoring => true
  | .educationInstitution => true
  | .studentAssessment => true
  | _ => false

/-- Strict allowlist of permitted commercial and evaluation use contexts. -/
def UseContext.isAllowed : UseContext → Bool
  | .creativeFatigue => true
  | .messagingSaturation => true
  | .conversationDrift => true
  | .aiEvaluation => true
  | .privateDeployment => true
  | .growthAgencyFeed => true
  | _ => false

def UseContext.tag : UseContext → String
  | .creativeFatigue => "creative_fatigue"
  | .messagingSaturation => "messaging_saturation"
  | .conversationDrift => "conversation_drift"
  | .aiEvaluation => "ai_evaluation"
  | .privateDeployment => "private_deployment"
  | .growthAgencyFeed => "growth_agency_feed"
  | .workplaceHr => "workplace_hr"
  | .employeeMonitoring => "employee_monitoring"
  | .educationInstitution => "education_institution"
  | .studentAssessment => "student_assessment"
  | .other s => "other:" ++ s

/-- Semantic predicate asserting a use context is permitted and not excluded by EU AI Act Art. 5(1)(f). -/
def NotArt51fExcluded (c : UseContext) : Prop :=
  c.isArt51fExcluded = false ∧ c.isAllowed = true

theorem UseContext.isAllowed_sound (c : UseContext) (h : c.isAllowed = true) :
    NotArt51fExcluded c := by
  cases c <;> simp [UseContext.isAllowed, UseContext.isArt51fExcluded, NotArt51fExcluded] at h ⊢

theorem UseContext.excluded_never_allowed (c : UseContext) (h : c.isArt51fExcluded = true) :
    c.isAllowed = false := by
  cases c <;> simp [UseContext.isAllowed, UseContext.isArt51fExcluded] at h ⊢

theorem UseContext.tag_injective : ∀ c₁ c₂ : UseContext, c₁.tag = c₂.tag → c₁ = c₂ := by
  intro c₁ c₂ h
  have hL := congrArg String.toList h
  cases c₁ <;> cases c₂ <;> simp [UseContext.tag, String.toList_append] at hL ⊢
  exact (String.toList_inj.mp hL)

/-- Public Wetware delivery modes corresponding to live wetware.doverintel.com verification surfaces. -/
inductive DeliveryMode where
  | privateDeployment
  | growthAgencyFeed
  | aiEvaluationPack
  deriving DecidableEq, Repr

def DeliveryMode.tag : DeliveryMode → String
  | .privateDeployment => "local-engine"
  | .growthAgencyFeed => "drift-sentinel-feed"
  | .aiEvaluationPack => "clean-room-eval-pack"

def DeliveryMode.fromTag : String → Option DeliveryMode
  | "local-engine" => some .privateDeployment
  | "drift-sentinel-feed" => some .growthAgencyFeed
  | "clean-room-eval-pack" => some .aiEvaluationPack
  | _ => none

theorem DeliveryMode.fromTag_tag (m : DeliveryMode) :
    DeliveryMode.fromTag m.tag = some m := by
  cases m <;> rfl

theorem DeliveryMode.tag_injective (m₁ m₂ : DeliveryMode) (h : m₁.tag = m₂.tag) :
    m₁ = m₂ := by
  have h1 := congrArg DeliveryMode.fromTag h
  simp [DeliveryMode.fromTag_tag] at h1
  exact h1

/-- Non-identifying relative timing pattern entry (milliseconds offset, optional duration, channel bucket). -/
structure TimingEvent where
  offsetMs   : Nat
  durationMs : Nat
  channelTag : String
  deriving DecidableEq, Repr

/-- Caller non-personal metadata key-value pair. -/
structure MetaEntry where
  key   : String
  value : String
  deriving DecidableEq, Repr

/--
  Raw input record crossing the outer Wetware perimeter.
  `auxiliaryFields` models arbitrary out-of-schema / transport / debug fields that MUST
  be stripped at sanitization time and MUST exert zero influence on downstream scoring.
-/
structure RawInputRecord where
  schemaVersion   : String
  recordId        : String
  deliveryMode    : DeliveryMode
  useContext      : UseContext
  mimeType        : MimeKind
  text            : String
  timingEvents    : List TimingEvent
  metadata        : List MetaEntry
  auxiliaryFields : List (String × String)
  deriving DecidableEq, Repr

/--
  Sanitized record passed to the engine ABI.
  By construction, `SanitizedRecord` cannot carry `auxiliaryFields`.
-/
structure SanitizedRecord where
  schemaVersion : String
  recordId      : String
  deliveryMode  : DeliveryMode
  useContext    : UseContext
  mimeType      : MimeKind
  text          : String
  timingEvents  : List TimingEvent
  metadata      : List MetaEntry
  deriving DecidableEq, Repr

end Wetware
