"""Strict Zero-PII, Zero-Biometric, and EU AI Act Art. 5(1)(f) Clean-Room Gate.

Aligned with live `wetware.doverintel.com` (`verifier.js`), `trust-perimeter/gate/zero_pii_gate.py`,
and EU AI Act Reg. (EU) 2024/1689 Art. 5(1)(f) + LGPD Art. 5, II.

Screens every structured record recursively before admission into any Wetware
Clean-Room Evaluation Pack or public commit-reveal ledger. Rejects:
  1. Non-zero privacy/biometric counters (`pii_fields_ingested`,
     `biometric_inputs`, `biometric_fields_extracted` must be strict int `0`)
  2. Forbidden PII, biometric, secret, and EU AI Act Art. 5(1)(f) field names
  3. Prohibited workplace/HR and education/student context values across all
     20 context keys and in free text
  4. Standard + obfuscated emails, phone numbers, IPv4/IPv6, SSNs, formatted
     and checksum-valid raw CPF/CNPJ, Luhn-valid payment PANs, IBANs,
     social `@handles`, credentials/JWT/API keys/PEM blocks, and disallowed
     audio/video/biometric MIME types

Pure Python stdlib (zero external dependencies) for independent auditability.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

POLICY_VERSION = "wetware-cleanroom-policy-v1"

# Strict zero-counter allowlist keys (must be exact int 0, never bool or non-zero)
ZERO_COUNTER_KEYS: frozenset[str] = frozenset(
    {
        "biometric_inputs",
        "biometric_fields_extracted",
        "pii_fields_ingested",
    }
)

# Strictly false boolean attestation keys when present (aligned with trust-perimeter/gate)
MUST_BE_FALSE_KEYS: frozenset[str] = frozenset(
    {
        "pii_included",
        "media_adapter_enabled",
        "workplace_or_hr_use",
        "education_or_student_use",
        "biometric_or_av_input",
    }
)

# Envelope metadata keys skipped for raw numeric/token value scans (contain hex/b64url)
ENVELOPE_SKIP_VALUE_KEYS: frozenset[str] = frozenset(
    {
        "receipt_sha256",
        "signature",
        "sig",
        "key_id",
        "merkle_root",
        "leaf_hash",
        "sha256",
        "prev_hash",
        "entry_hash",
        "commit_hash",
        "commit_entry_hash",
        "commitment_hash",
        "evidence_sha256",
        "public_source_digest",
        "ledger_merkle_root",
        "payload_sha256",
        "policy_hash",
        "nutrition_card_sha256",
        "canary_merkle_root",
        "full_batch_merkle_root",
    }
)

# Exact regex from live wetware.doverintel.com verifier.js + expanded guard keys
_RE_FORBIDDEN_PII_KEY = re.compile(
    r"(?:^|_)(?:email|e_mail|phone|mobile|telephone|tel|whatsapp|cellphone|"
    r"cpf|cnpj|ssn|rg|nino|tax_id|national_id|passport|driver_license|drivers_license|"
    r"full_name|first_name|last_name|given_name|family_name|surname|"
    r"customer_name|client_name|person_name|contact_name|user_name|username|"
    r"birth_date|birthdate|dob|date_of_birth|address|street_address|home_address|"
    r"mailing_address|postal_address|postal_code|zip_code|"
    r"ip|ip_address|client_ip|remote_ip|source_ip|ipv4|ipv6|mac_address|"
    r"user_id|customer_id|person_id|member_id|account_holder|"
    r"handle|social_handle|twitter_handle|instagram_handle|"
    r"credit_card|card_number|pan|iban|bank_account|"
    r"cookie|session_cookie|device_id|idfa|gaid|imei|fingerprint|"
    r"face|facial|voiceprint|prosody|iris_scan|eye_tracking|gaze_vector|"
    r"heart_rate|hrv|galvanic_skin|eeg|ecg|audio_raw|video_raw|raw_audio|raw_video|"
    r"audio_b64|video_b64|audio_url|video_url|webcam_frame|"
    r"api_key|access_token|refresh_token|auth_token|bearer_token|secret_key|"
    r"client_secret|private_key|signing_key|password|authorization|webhook_secret|"
    r"hmac_secret|tenant_salt|export_salt|ad_account_id|meta_ad_account|"
    r"meta_ad_archive_token)(?:$|_)|biometric|^aws_",
    re.IGNORECASE,
)

_RE_FORBIDDEN_ART5_KEY = re.compile(
    r"(?:^|_)(?:employee_id|employee_name|employee|worker_id|worker_score|staff_id|staff_eval|"
    r"candidate_name|candidate_score|applicant_id|interview_score|"
    r"student_id|pupil_id|learner_id|classroom_id|school_eval|academic_eval|"
    r"performance_review|workplace_eval|workplace_monitoring|emotion_inference)(?:$|_)|"
    r"^(?:hr_|workplace_|employee_|student_|classroom_|pupil_|applicant_|candidate_)",
    re.IGNORECASE,
)

CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "domain",
        "use_case",
        "usecase",
        "context",
        "use_context",
        "vertical",
        "sector",
        "purpose",
        "product_domain",
        "deployment_context",
        "industry",
        "tag",
        "tags",
        "category",
        "policy_context",
        "scope",
        "input_scope",
        "environment",
        "workflow",
        "task_class",
        "surface",
    }
)

PROHIBITED_CONTEXT_VALUES: frozenset[str] = frozenset(
    {
        "workplace",
        "workforce",
        "hr",
        "human_resources",
        "employment",
        "employee",
        "employee_monitoring",
        "workplace_monitoring",
        "workplace_eval",
        "hr_screening",
        "recruiting",
        "recruitment",
        "hiring",
        "education",
        "student",
        "pupil",
        "student_monitoring",
        "classroom",
        "classroom_monitoring",
        "school",
        "school_eval",
        "k12",
        "proctoring",
        "university_proctoring",
        "emotion_inference_workplace",
        "emotion_inference_education",
        "biometric",
        "clinical_diagnosis",
    }
)

ALLOWED_MODALITIES: frozenset[str] = frozenset(
    {"text+timing", "text_and_timing_only", "text_timing", "text"}
)

DISALLOWED_MIME_PREFIXES: tuple[str, ...] = (
    "audio/",
    "video/",
    "biometric/",
    "image/face",
    "application/vnd.biometric",
    "data:audio/",
    "data:video/",
)

_RE_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}\b")
_RE_OBFUSCATED_EMAIL = re.compile(
    r"(?i)\b[a-z0-9._%+\-]+\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|\bat\b)\s*"
    r"[a-z0-9\-]+(?:\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\.)\s*[a-z0-9\-]+)*"
    r"\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\.)\s*"
    r"(?:com|org|net|io|co|ai|dev|gov|edu|uk|de|fr|br|eu|app|info|biz)\b"
)
_RE_SOCIAL_HANDLE = re.compile(r"(?<![A-Za-z0-9._%+\-])@[A-Za-z][A-Za-z0-9_]{2,30}\b")
_RE_ISO_TS = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"
)
_RE_PHONE_E164 = re.compile(r"(?<!\w)\+[1-9]\d{7,14}\b")
_RE_PHONE_FORMATTED = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.\-])?(?:\(\d{2,4}\)[\s.\-]?\d{3,5}[\s.\-]?\d{4}|\d{3}[\s.\-]\d{3}[\s.\-]\d{4})\b"
)
_RE_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
_RE_IPV6_CANDIDATE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"
)
_RE_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}[\-\s](?!00)\d{2}[\-\s](?!0000)\d{4}\b")
_RE_CPF_FORMATTED = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_RE_CNPJ_FORMATTED = re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")
_RE_RAW_11_DIGITS = re.compile(r"(?<!\d)\d{11}(?!\d)")
_RE_RAW_14_DIGITS = re.compile(r"(?<!\d)\d{14}(?!\d)")
_RE_PAN_CANDIDATE = re.compile(r"(?<!\d)(?:\d[\s\-]?){13,19}(?!\d)")
_RE_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
_RE_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{12,}=*\b")
_RE_SECRETS = re.compile(
    r"\b(?:sk_(?:live|test)_[A-Za-z0-9]{12,}|pk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"rk_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|"
    r"sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|EAA[A-Za-z0-9]{20,}|act_\d{6,})\b"
)
_RE_PEM_PRIVATE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_RE_URL_SECRET = re.compile(r"(?i)[?&](?:access_token|api_key|apikey|token|secret)=[^&\s]{8,}")

_RE_BIOMETRIC_TERMS = re.compile(
    r"(?i)\b("
    r"facial\s+recognition|face\s+recognition|face\s+mesh|facial\s+landmark|"
    r"voiceprint|voice\s+biometric|vocal\s+affect|prosody\s+emotion|"
    r"iris\s+scan|retinal\s+scan|fingerprint\s+scan|biometric\s+template|"
    r"eye[\-\s]tracking|gaze\s+tracking|pupil\s+dilation|micro[\-\s]expression|"
    r"heart\s+rate\s+variability|galvanic\s+skin|skin\s+conductance|"
    r"eeg\s+headset|keystroke\s+biometric|webcam\s+emotion"
    r")\b"
)

_RE_EU_AI_ACT_ART5_FREE_TEXT = re.compile(
    r"(?i)\b("
    r"emotion_inference_workplace|emotion_inference_education|"
    r"employee_monitoring|workplace_monitoring|student_monitoring|classroom_monitoring|hr_screening|"
    r"employee\s+(?:monitoring|sentiment|emotion|fatigue|surveillance|tracking|evaluation|morale)|"
    r"worker\s+(?:monitoring|sentiment|emotion|surveillance|tracking|fatigue)|"
    r"workplace\s+(?:emotion|monitoring|surveillance|affect|sentiment)|"
    r"staff\s+(?:monitoring|emotion|sentiment|surveillance)|"
    r"hr\s+(?:screening|interview|assessment|emotion|sentiment|monitoring)|"
    r"human\s+resources\s+(?:screening|monitoring|evaluation)|"
    r"job\s+applicant|candidate\s+(?:interview|screening|emotion|assessment)|"
    r"recruiting\s+(?:interview|screening|emotion)|"
    r"performance\s+review|shift\s+monitoring|call[\-\s]center\s+agent\s+emotion|"
    r"student\s+(?:monitoring|emotion|attention|engagement|sentiment|tracking|proctoring)|"
    r"pupil\s+(?:monitoring|emotion|attention|engagement)|"
    r"classroom\s+(?:monitoring|emotion|attention|surveillance)|"
    r"exam\s+proctoring|academic\s+proctoring|school\s+monitoring|"
    r"university\s+lecture\s+tracking|learner\s+(?:emotion|attention|facial)"
    r")\b"
)


@dataclass(frozen=True)
class ScreenViolation:
    path: str
    code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class ScreenResult:
    passed: bool
    violations: tuple[ScreenViolation, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
        }


def _normalize_key(key: str) -> str:
    return re.sub(r"[\-\s]+", "_", key.strip().lower())


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _cpf_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) != 11 or len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10) % 11
    d1 = 0 if d1 == 10 else d1
    if nums[9] != d1:
        return False
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return nums[10] == d2


def _cnpj_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) != 14 or len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r1 = sum(nums[i] * w1[i] for i in range(12)) % 11
    d1 = 0 if r1 < 2 else 11 - r1
    if nums[12] != d1:
        return False
    w2 = [6] + w1
    r2 = sum(nums[i] * w2[i] for i in range(13)) % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return nums[13] == d2


def _iban_valid(candidate: str) -> bool:
    """Validate ISO 13616 IBAN checksum (mod-97 == 1) to avoid false positives on public AR... ad IDs."""
    s = candidate.strip().upper()
    if len(s) < 15 or len(s) > 34 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    # Exclude non-IBAN Google Ads Transparency public advertiser IDs (prefix AR)
    if s[:2] == "AR":
        return False
    rearranged = s[4:] + s[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return expanded.isdigit() and (int(expanded) % 97 == 1)


def _looks_like_ipv6(token: str) -> bool:
    if token.count(":") < 2:
        return False
    if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", token):
        return False
    try:
        ipaddress.IPv6Address(token)
        return True
    except ValueError:
        return False


def _screen_context_value(value: str, path: str, violations: list[ScreenViolation]) -> None:
    low = value.strip().lower()
    norm = _normalize_key(low)
    if norm in PROHIBITED_CONTEXT_VALUES:
        violations.append(
            ScreenViolation(path, "EU_AI_ACT_ART5_1_F_CONTEXT", f"Prohibited context value '{value}'")
        )
        return
    tokens = [t for t in re.split(r"[\s,/|;._\-]+", low) if t]
    for tok in tokens:
        if tok in PROHIBITED_CONTEXT_VALUES:
            violations.append(
                ScreenViolation(path, "EU_AI_ACT_ART5_1_F_CONTEXT", f"Prohibited context token '{tok}'")
            )
            return


def _screen_string(value: str, path: str, key_norm: str, violations: list[ScreenViolation]) -> None:
    low = value.lower().strip()

    for prefix in DISALLOWED_MIME_PREFIXES:
        if prefix in low:
            violations.append(
                ScreenViolation(path, "BIOMETRIC_OR_MEDIA_MIME", f"Disallowed media/biometric MIME '{prefix}'")
            )
            break

    if key_norm in CONTEXT_KEYS:
        _screen_context_value(value, path, violations)

    if key_norm in {"modality", "input_modality"} and low not in ALLOWED_MODALITIES:
        violations.append(
            ScreenViolation(path, "NON_TEXT_TIMING_MODALITY", f"Unsupported modality '{value}'")
        )

    if key_norm in ENVELOPE_SKIP_VALUE_KEYS:
        return

    scrubbed = _RE_ISO_TS.sub(" ", value)

    if _RE_EMAIL.search(value):
        violations.append(ScreenViolation(path, "PII_EMAIL", "Standard email pattern detected"))
    elif _RE_OBFUSCATED_EMAIL.search(value):
        violations.append(ScreenViolation(path, "PII_EMAIL_OBFUSCATED", "Obfuscated email pattern detected"))

    if _RE_SOCIAL_HANDLE.search(value):
        violations.append(ScreenViolation(path, "PII_SOCIAL_HANDLE", "Social @handle pattern detected"))

    if _RE_PHONE_E164.search(scrubbed) or _RE_PHONE_FORMATTED.search(scrubbed):
        violations.append(ScreenViolation(path, "PII_PHONE", "Phone number pattern detected"))

    if _RE_IPV4.search(scrubbed):
        violations.append(ScreenViolation(path, "PII_IPV4", "IPv4 address detected"))

    for match in _RE_IPV6_CANDIDATE.finditer(scrubbed):
        if _looks_like_ipv6(match.group(0)):
            violations.append(ScreenViolation(path, "PII_IPV6", "IPv6 address detected"))
            break

    if _RE_SSN.search(scrubbed):
        violations.append(ScreenViolation(path, "PII_SSN", "US SSN pattern detected"))

    if _RE_CPF_FORMATTED.search(scrubbed):
        violations.append(ScreenViolation(path, "PII_CPF", "Formatted CPF detected"))
    else:
        for m in _RE_RAW_11_DIGITS.finditer(scrubbed):
            if _cpf_valid(m.group(0)):
                violations.append(ScreenViolation(path, "PII_CPF", "Checksum-valid 11-digit CPF detected"))
                break

    if _RE_CNPJ_FORMATTED.search(scrubbed):
        violations.append(ScreenViolation(path, "PII_CNPJ", "Formatted CNPJ detected"))
    else:
        for m in _RE_RAW_14_DIGITS.finditer(scrubbed):
            if _cnpj_valid(m.group(0)):
                violations.append(ScreenViolation(path, "PII_CNPJ", "Checksum-valid 14-digit CNPJ detected"))
                break

    for m in _RE_PAN_CANDIDATE.finditer(scrubbed):
        digits = re.sub(r"\D", "", m.group(0))
        if _luhn_valid(digits):
            violations.append(ScreenViolation(path, "PII_PAYMENT_PAN", "Luhn-valid payment PAN detected"))
            break

    for m in _RE_IBAN.finditer(value):
        if _iban_valid(m.group(0)):
            violations.append(ScreenViolation(path, "PII_IBAN", "Checksum-valid IBAN bank identifier detected"))
            break

    if (
        _RE_JWT.search(value)
        or _RE_BEARER.search(value)
        or _RE_SECRETS.search(value)
        or _RE_PEM_PRIVATE.search(value)
        or _RE_URL_SECRET.search(value)
    ):
        violations.append(ScreenViolation(path, "CREDENTIAL_LEAK", "Credential or secret token detected"))

    if _RE_BIOMETRIC_TERMS.search(value):
        violations.append(ScreenViolation(path, "BIOMETRIC_MODALITY", "Biometric modality term detected"))

    if _RE_EU_AI_ACT_ART5_FREE_TEXT.search(value):
        violations.append(
            ScreenViolation(path, "EU_AI_ACT_ART5_1_F", "Prohibited workplace/HR or education text detected")
        )


def _walk(node: Any, path: str, key_norm: str, violations: list[ScreenViolation]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            k_str = str(k)
            k_norm = _normalize_key(k_str)
            child_path = f"{path}.{k_str}" if path else k_str

            # Explicit zero-counter allowlist checked BEFORE banned key regex
            if k_norm in ZERO_COUNTER_KEYS:
                if isinstance(v, bool) or not isinstance(v, int) or v != 0:
                    violations.append(
                        ScreenViolation(
                            child_path,
                            "NON_ZERO_PRIVACY_COUNTER",
                            f"Counter '{k_str}' must be strict integer 0, got {v!r}",
                        )
                    )
                continue

            if k_norm in MUST_BE_FALSE_KEYS:
                if v is not False:
                    violations.append(
                        ScreenViolation(
                            child_path,
                            "ATTESTATION_MUST_BE_FALSE",
                            f"Attestation field '{k_str}' must be strict boolean false, got {v!r}",
                        )
                    )
                continue

            if k_norm == "zero_pii_gate_passed":
                if v is not True:
                    violations.append(
                        ScreenViolation(
                            child_path, "ZERO_PII_GATE_FAILED_FLAG", "zero_pii_gate_passed must be true"
                        )
                    )
                continue

            if _RE_FORBIDDEN_PII_KEY.search(k_norm):
                violations.append(
                    ScreenViolation(child_path, "BANNED_PII_FIELD", f"Disallowed PII/biometric/secret key '{k_str}'")
                )
            if _RE_FORBIDDEN_ART5_KEY.search(k_norm):
                violations.append(
                    ScreenViolation(
                        child_path, "EU_AI_ACT_ART5_1_F_FIELD", f"Prohibited Art. 5(1)(f) key '{k_str}'"
                    )
                )

            _walk(v, child_path, k_norm, violations)
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            _walk(item, f"{path}[{idx}]", key_norm, violations)
    elif isinstance(node, str):
        _screen_string(node, path, key_norm, violations)


def screen_record(record: Any) -> ScreenResult:
    """Recursively screen a record for PII, biometrics, secrets, and Art. 5(1)(f) exclusions."""
    violations: list[ScreenViolation] = []
    _walk(record, "", "", violations)
    return ScreenResult(passed=(len(violations) == 0), violations=tuple(violations))


def assert_clean(record: Any) -> None:
    """Raise ValueError if `record` fails any clean-room screening rule."""
    result = screen_record(record)
    if not result.passed:
        summary = "; ".join(f"{v.path}:{v.code}({v.detail})" for v in result.violations[:5])
        raise ValueError(f"Clean-room gate rejected record: {summary}")
