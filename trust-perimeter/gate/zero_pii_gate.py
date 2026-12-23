#!/usr/bin/env python3
"""Wetware zero-PII and non-biometric pre-flight gate.

Screens inputs before any payload enters the
scoring engine or leaves a delivery pipeline:
  - Rejects PII values: emails (incl. obfuscated), phone numbers, IPv4, IPv6, US SSNs,
    Brazilian CPFs/CNPJs (formatted and checksum-validated raw digits), Luhn credit cards,
    social handles, and embedded API/auth secrets.
  - Rejects banned PII, biometric, and credential field names (including camelCase,
    hyphenated, and Unicode/zero-width obfuscated variants).
  - Rejects audio/video/biometric MIME types, data URIs, and biometric markers.
  - Rejects EU AI Act Reg. (EU) 2024/1689 Art. 5(1)(f) excluded workplace, HR,
    employment, recruiting, student, classroom, and educational contexts.
  - Enforces strict integer zero-counters (`pii_fields_ingested == 0`,
    `biometric_inputs == 0`, `biometric_fields_extracted == 0`).
  - Provides deterministic input sanitization (`sanitize_input_record`) stripping
    out-of-schema auxiliary fields and sorting allowlisted metadata keys.

Aligned 100% with live wetware.doverintel.com (`assets/verifier.js`) screening rules.
Zero third-party dependencies (Python 3.10+ stdlib only).

Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Standard exit codes shared across Wetware Trust Perimeter CLIs
EXIT_OK = 0
EXIT_IO_OR_USAGE = 2
EXIT_POLICY_VIOLATION = 4

POLICY_VERSION = "wetware.gate.policy.v1"

# Invisible / zero-width / soft-hyphen characters stripped during adversarial normalization
_INVISIBLE_RE = re.compile(r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Common Cyrillic / Greek confusables mapped to ASCII Latin for adversarial homoglyph checks
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0455": "s",  # Cyrillic ѕ
        "\u0458": "j",  # Cyrillic ј
        "\u0410": "A",
        "\u0415": "E",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0425": "X",
        "\u0406": "I",
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b9": "i",  # Greek ι
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\uff20": "@",  # Fullwidth ＠
        "\uff0e": ".",  # Fullwidth ．
    }
)

# Strictly allowed zero-counter keys (must be exact int 0, never bool False)
ZERO_COUNTER_KEYS = frozenset(
    {
        "biometric_inputs",
        "biometric_fields_extracted",
        "pii_fields_ingested",
    }
)

# Strictly false boolean attestation keys when present
MUST_BE_FALSE_KEYS = frozenset(
    {
        "pii_included",
        "media_adapter_enabled",
        "workplace_or_hr_use",
        "education_or_student_use",
        "biometric_or_av_input",
    }
)

# Strictly true boolean attestation keys when present
MUST_BE_TRUE_KEYS = frozenset(
    {
        "zero_pii_gate_passed",
    }
)

# Cryptographic envelope/digest keys where pure hex/base64 digests should not trigger
# raw numeric heuristics (CPF/CNPJ/phone) while still rejecting obvious PII like emails/JWTs.
CRYPTO_DIGEST_KEYS = frozenset(
    {
        "receipt_sha256",
        "payload_sha256",
        "input_sha256",
        "source_bundle_sha256",
        "source_receipt_sha256",
        "manifest_sha256",
        "file_sha256",
        "policy_hash",
        "merkle_root",
        "nutrition_card_sha256",
        "sha256",
        "prev_hash",
        "entry_hash",
        "commit_hash",
        "commitment_hash",
        "reveal_hash",
        "leaf_hash",
        "anchor_digest",
        "sig",
        "key_id",
        "signature_b64",
        "signature_hex",
        "signature_key_id",
        "public_key",
        "public_key_b64",
        "public_key_hex",
        "ed25519_signature",
        "ed25519_public_key",
        "hmac_sha256",
    }
)

_PURE_CRYPTO_VALUE_RE = re.compile(r"^(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}|[A-Za-z0-9_-]{43,128}={0,2})$")

# Forbidden PII, biometric, and secret field names (aligned with live wetware.doverintel.com verifier.js)
BANNED_PII_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"email|e_mail|email_address|contact_email|user_email|"
    r"phone|phone_number|mobile|telephone|tel|whatsapp|cellphone|"
    r"cpf|cnpj|ssn|social_security|tax_id|national_id|passport|passport_number|rg|driver_license|"
    r"full_name|first_name|last_name|given_name|family_name|surname|"
    r"customer_name|client_name|person_name|contact_name|user_name|username|"
    r"birth_date|birthdate|date_of_birth|dob|"
    r"address|street_address|home_address|mailing_address|postal_address|"
    r"ip|ip_address|client_ip|remote_ip|source_ip|ipv4|ipv6|"
    r"user_id|customer_id|person_id|account_holder|"
    r"handle|social_handle|twitter_handle|instagram_handle|"
    r"credit_card|card_number|pan|iban|bank_account|"
    r"face|facial|face_embedding|facial_embedding|face_encoding|face_landmarks|"
    r"voiceprint|voice_sample|prosody|iris_scan|retina_scan|fingerprint|fingerprint_template|"
    r"audio_raw|raw_audio|video_raw|raw_video|audio_url|video_url|audio_b64|video_b64|"
    r"api_key|access_token|refresh_token|auth_token|bearer_token|secret_key|client_secret|"
    r"private_key|signing_key|password|authorization|webhook_secret|hmac_secret|"
    r"tenant_salt|export_salt|ad_account_id|meta_ad_account|meta_ad_archive_token"
    r")(?:$|_)|biometric|^aws_",
    re.IGNORECASE,
)

# EU AI Act Art. 5(1)(f) excluded field names (aligned with live wetware.doverintel.com verifier.js)
ART51F_EXCLUDED_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"employee_id|employee_name|employee|worker_id|worker_score|staff_id|staff_eval|"
    r"candidate_name|candidate_score|applicant_id|interview_score|"
    r"student_id|pupil_id|learner_id|classroom_id|school_eval|academic_eval|"
    r"performance_review|workplace_eval|workplace_monitoring|emotion_inference"
    r")(?:$|_)|^(?:hr_|workplace_|employee_|student_|classroom_|pupil_|applicant_|candidate_|school_|exam_proctor)",
    re.IGNORECASE,
)

# 21 Context field names checked against EU AI Act Art. 5(1)(f) prohibited context values
CONTEXT_KEYS = frozenset(
    {
        "domain",
        "use_case",
        "usecase",
        "use_context",
        "context",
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

# Prohibited EU AI Act Art. 5(1)(f) context values (exact or token-split on [\s,/|;._-]+)
PROHIBITED_CONTEXT_VALUES = frozenset(
    {
        "workplace",
        "workforce",
        "hr",
        "human_resources",
        "employment",
        "employee",
        "employees",
        "employee_monitoring",
        "employee_eval",
        "workplace_monitoring",
        "workplace_eval",
        "workplace_hr",
        "hr_screening",
        "recruiting",
        "recruitment",
        "hiring",
        "education",
        "educational",
        "education_institution",
        "student",
        "students",
        "student_assessment",
        "pupil",
        "pupils",
        "student_monitoring",
        "classroom",
        "classroom_monitoring",
        "school",
        "school_eval",
        "k12",
        "proctoring",
        "exam_proctoring",
        "university_proctoring",
        "academic_eval",
        "emotion_inference_workplace",
        "emotion_inference_education",
    }
)

_CONTEXT_SPLIT_RE = re.compile(r"[\s,/|;._-]+")

# Prohibited free-text regex across all strings (live verifier.js + adversarial phrases)
PROHIBITED_FREETEXT_ART51F_RE = re.compile(
    r"(?:"
    r"\b(?:emotion_inference_workplace|emotion_inference_education|"
    r"employee_monitoring|workplace_monitoring|workplace_eval|"
    r"student_monitoring|classroom_monitoring|school_eval|"
    r"hr_screening|university_proctoring|exam_proctoring)\b|"
    r"\bemotion\s+(?:inference|recognition|detection|scoring)\s+(?:in|for|at)\s+(?:the\s+)?(?:workplace|classroom|school|university|education|hr)\b|"
    r"\b(?:monitor|monitoring|surveillance|tracking)\s+(?:of\s+)?(?:employees|workers|staff|students|pupils|classrooms?)\b|"
    r"\b(?:workplace|employee|worker|staff|student|pupil|candidate|classroom|school|university|education(?:al)?)\s+"
    r"(?:emotion|affect|mood|fatigue|burnout)\s+(?:recognition|scoring|detection|inference|assessment|tracking|monitoring|analysis)\b|"
    r"\b(?:student|pupil|employee|worker|staff)\s+(?:emotion|affect|mood|fatigue|burnout)\s+"
    r"(?:in|at|for|across)\s+(?:the\s+)?(?:workplace|office|classroom|school|university|campus|education)\b|"
    r"\b(?:hr|human\s+resources)\s+(?:screening|performance\s+review|candidate\s+scoring)\b|"
    r"\b(?:exam|classroom|student|university)\s+proctoring\b"
    r")",
    re.IGNORECASE,
)

# MIME type field names & allowed non-biometric MIME types
MIME_KEYS = frozenset({"mime_type", "content_type", "media_type", "file_mime"})
MODALITY_KEYS = frozenset({"modality", "input_modality"})
ALLOWED_MIME_TYPES = frozenset(
    {
        "text/plain",
        "text/markdown",
        "text/csv",
        "application/json",
        "application/jsonl",
        "application/x-ndjson",
    }
)
ALLOWED_MODALITIES = ALLOWED_MIME_TYPES | frozenset(
    {
        "text",
        "text_only",
        "text_and_timing",
        "text_and_timing_only",
        "structured_text",
        "json",
    }
)

BIOMETRIC_MIME_OR_URI_RE = re.compile(
    r"(?:"
    r"\bdata:(?:audio|video|image/face|application/biometric)[/;,]?|"
    r"\b(?:audio|video)/(?:mpeg|mp3|mp4|m4a|x-m4a|mp4a-latm|wav|x-wav|ogg|webm|flac|x-flac|aac|x-aac|pcm|l16|quicktime|x-msvideo|x-matroska|h264|hevc|3gpp|opus|amr|\*)(?![A-Za-z0-9_+.-])|"
    r"\bimage/(?:face|biometric|iris|retina|fingerprint)(?![A-Za-z0-9_+.-])|"
    r"\bapplication/biometric(?![A-Za-z0-9_+.-])|"
    r"\b(?:voiceprint|face_embedding|facial_embedding|facial_landmarks|iris_scan|retina_scan|fingerprint_template|biometric_template|raw_audio|raw_video)\b"
    r")",
    re.IGNORECASE,
)

# PII & secret value scanners
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![A-Za-z0-9-])"
)
_KNOWN_TLD_RE = r"(?:com|org|net|io|ai|co|edu|gov|br|uk|de|fr|eu|nl|es|it|pt|app|dev|tech|info|biz)"
_OBF_DOT_RE = r"(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\bdot\b)"
OBFUSCATED_EMAIL_RE = re.compile(
    r"(?:"
    # 1. Explicit bracketed [at]/(at)/{at} with obfuscated dot, symmetric spaced dot, or tight dot
    r"\b[A-Za-z0-9._%+-]{1,64}\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*"
    r"[A-Za-z0-9-]+(?:\s*" + _OBF_DOT_RE + r"\s*[A-Za-z]{2,12}|\s+\.\s*[A-Za-z]{2,12}|\.[A-Za-z]{2,12})+\b|"
    # 2. Bare word `at` ONLY when paired with explicit obfuscated dot ([dot]/(dot)/{dot}/dot)
    r"\b[A-Za-z0-9._%+-]{1,64}\s+\bat\b\s+[A-Za-z0-9-]+"
    r"(?:\s*" + _OBF_DOT_RE + r"\s*[A-Za-z]{2,12})+\b|"
    # 3. Literal `@` with obfuscated dot (e.g. alice@example[dot]com, alice @ example dot com)
    r"\b[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9-]+"
    r"(?:\s*" + _OBF_DOT_RE + r"\s*[A-Za-z]{2,12})+\b|"
    # 4. Spaced `@` with tight `.tld`, symmetric ` . tld` (any 2-12 alpha TLD), or `. knownTLD`
    r"\b[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9-]+"
    r"(?:\s+\.\s*[A-Za-z]{2,12}|\.[A-Za-z]{2,12}|\s*\.\s*" + _KNOWN_TLD_RE + r")+\b"
    r")",
    re.IGNORECASE,
)
MAILTO_RE = re.compile(r"\bmailto:[A-Za-z0-9._%+-]+", re.IGNORECASE)

# US SSN: 3-2-4 (hyphen or dot separated) excluding invalid SSA area prefixes 000, 666, 900-999
SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}([-.])(?!00)\d{2}\1(?!0000)\d{4}(?!\d)")
SSN_LABELED_RE = re.compile(r"\b(?:ssn|social[\s_-]*security(?:\s*number)?)\s*[:=#]?\s*\d{3}[\s.-]?\d{2}[\s.-]?\d{4}\b", re.IGNORECASE)

# Formatted Brazilian CPF and CNPJ
CPF_FORMATTED_RE = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
CNPJ_FORMATTED_RE = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")
RAW_11_DIGITS_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")
RAW_14_DIGITS_RE = re.compile(r"(?<!\d)\d{14}(?!\d)")

# Phone patterns (international E.164 incl. EU spaced pairs, US/CA, BR, and labeled phones)
# Avoids matching ISO dates (2026-12-22) or bare short numbers
PHONE_INTL_RE = re.compile(
    r"(?<!\w)\+[1-9]\d{0,2}(?:[\s.-]+(?:\(\d{1,4}\)|\d{1,5})){2,6}(?!\d)|"
    r"(?<!\w)\+[1-9]\d{0,2}\(\d{1,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)"
)
PHONE_US_RE = re.compile(
    r"(?<!\d)(?:(?:\+?1[\s.-]?)?\(\d{3}\)\s*|[2-9]\d{2}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)
PHONE_BR_RE = re.compile(
    r"(?<!\d)(?:\+?55[\s.-]?)?\(?[1-9]\d\)?[\s.-]?9\d{4}[-.\s]\d{4}(?!\d)"
)
PHONE_LABELED_RE = re.compile(
    r"\b(?:phone|tel|telephone|mobile|cell|whatsapp|call\s+me(?:\s+at)?)\s*[:=#]?\s*[\d\s().+-]{8,22}",
    re.IGNORECASE,
)

# IPv4 (strict 4 octets 0-255; never matches 3-part semver like 1.0.0)
IPV4_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
# Candidate IPv6 tokens validated via ipaddress.IPv6Address (zero false positives on timestamps!)
IPV6_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f:]{2,39})(?![A-Za-z0-9:])")

# Credit card candidates validated with Luhn algorithm
CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){13,19}(?!\d)")

# Social @handles (excluding common CSS/programming/doc directives)
HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@([A-Za-z_][A-Za-z0-9_.]{2,30})\b")
_SAFE_AT_TOKENS = frozenset(
    {"media", "keyframes", "import", "charset", "layer", "supports", "property", "font-face", "page"}
)

# Embedded secrets / credentials
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*", re.IGNORECASE)),
    ("STRIPE_OR_API_KEY", re.compile(r"\b(?:sk_live_|sk_test_|pk_live_|pk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9]{10,}\b")),
    ("OPENAI_STYLE_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("META_ACCESS_TOKEN", re.compile(r"\bEAA[A-Za-z0-9]{20,}\b")),
    ("META_AD_ACCOUNT", re.compile(r"\bact_\d{3,}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "URL_QUERY_SECRET",
        re.compile(r"[?&](?:access_token|api_key|apikey|auth_token|token|secret|password|client_secret)=[^&\s]{4,}", re.IGNORECASE),
    ),
)

# Strict allowlisted input schema keys & metadata keys for sanitization (mirrors Lean 4 model)
ALLOWED_INPUT_CORE_KEYS = frozenset(
    {
        "schema_version",
        "record_id",
        "product",
        "input_scope",
        "mime_type",
        "use_context",
        "eu_ai_act_art5_1_f_attestation",
        "privacy_attestation",
        "text",
        "timing_events",
        "events",
        "metadata",
    }
)

ALLOWED_METADATA_KEYS = frozenset(
    {
        "campaign_bucket",
        "channel",
        "cohort_region",
        "cohort_tag",
        "creative_slot",
        "domain",
        "eval_split",
        "format_tag",
        "locale",
        "surface",
        "window_id",
    }
)


@dataclass(frozen=True)
class GateFinding:
    code: str
    path: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "detail": self.detail}


@dataclass
class GateReport:
    passed: bool
    findings: list[GateFinding] = field(default_factory=list)
    sanitized_payload: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "policy_version": POLICY_VERSION,
            "policy_hash": policy_hash(),
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def policy_hash() -> str:
    """Deterministic SHA-256 digest binding the active Wetware gate policy definition."""
    descriptor = {
        "policy_version": POLICY_VERSION,
        "zero_counter_keys": sorted(ZERO_COUNTER_KEYS),
        "must_be_false_keys": sorted(MUST_BE_FALSE_KEYS),
        "must_be_true_keys": sorted(MUST_BE_TRUE_KEYS),
        "context_keys": sorted(CONTEXT_KEYS),
        "prohibited_context_values": sorted(PROHIBITED_CONTEXT_VALUES),
        "allowed_mime_types": sorted(ALLOWED_MIME_TYPES),
        "allowed_metadata_keys": sorted(ALLOWED_METADATA_KEYS),
    }
    raw = json.dumps(descriptor, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _normalize_text(text: str) -> str:
    """Apply NFKC normalization, strip zero-width chars, fold confusables, and decode URL %xx."""
    s = unicodedata.normalize("NFKC", text)
    s = _INVISIBLE_RE.sub("", s)
    s = s.translate(_CONFUSABLE_MAP)
    for _ in range(2):
        if "%" not in s:
            break
        try:
            unquoted = urllib.parse.unquote(s)
            if unquoted == s:
                break
            s = _INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", unquoted)).translate(_CONFUSABLE_MAP)
        except Exception:
            break
    return s


def _normalize_key(key: str) -> str:
    """Normalize an object key to lowercase snake_case after stripping adversarial invisibles."""
    s = _normalize_text(key)
    # Split camelCase / PascalCase boundaries before lowering
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    s = re.sub(r"[\s.-]+", "_", s)
    return s.strip("_").lower()


def is_valid_cpf(digits: str) -> bool:
    """Validate an 11-digit Brazilian CPF using official Receita Federal mod-11 check digits."""
    if len(digits) != 11 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10) % 11
    d1 = 0 if d1 == 10 else d1
    if d1 != nums[9]:
        return False
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return d2 == nums[10]


def is_valid_cnpj(digits: str) -> bool:
    """Validate a 14-digit Brazilian CNPJ using official Receita Federal mod-11 check digits."""
    if len(digits) != 14 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r1 = sum(nums[i] * w1[i] for i in range(12)) % 11
    d1 = 0 if r1 < 2 else 11 - r1
    if d1 != nums[12]:
        return False
    w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r2 = sum(nums[i] * w2[i] for i in range(13)) % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return d2 == nums[13]


def is_valid_luhn(digits: str) -> bool:
    """Validate a 13-19 digit payment card number with the Luhn algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    # Common major payment network IIN prefixes (Visa 4, MC 51-55/2221-2720, Amex 34/37, Discover 6011/65)
    if not (
        digits.startswith("4")
        or digits.startswith(("34", "37", "6011", "65"))
        or (51 <= int(digits[:2]) <= 55)
        or (2221 <= int(digits[:4]) <= 2720)
    ):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _is_valid_ipv6_token(token: str) -> bool:
    if token.count(":") < 2:
        return False
    # Reject bare HH:MM:SS time literals (three short decimal groups without ::)
    if "::" not in token and re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", token):
        return False
    try:
        ipaddress.IPv6Address(token)
        return True
    except ValueError:
        return False


def _screen_context_value(value: str, path: str, findings: list[GateFinding]) -> None:
    norm_raw = _normalize_text(value).strip()
    if not norm_raw:
        return
    # Split camelCase before lowering so e.g. "employeeMonitoring" -> "employee_monitoring"
    norm = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", norm_raw).lower()
    compact = re.sub(r"[\s-]+", "_", norm)
    if norm in PROHIBITED_CONTEXT_VALUES or compact in PROHIBITED_CONTEXT_VALUES:
        findings.append(
            GateFinding(
                "EU_AI_ACT_ART5_1_F_CONTEXT",
                path,
                f"Prohibited workplace/HR/education context value: {value!r}",
            )
        )
        return
    tokens = [t for t in _CONTEXT_SPLIT_RE.split(norm) if t]
    for tok in tokens:
        if tok in PROHIBITED_CONTEXT_VALUES:
            findings.append(
                GateFinding(
                    "EU_AI_ACT_ART5_1_F_CONTEXT",
                    path,
                    f"Prohibited workplace/HR/education context token {tok!r} in {value!r}",
                )
            )
            return
    # Check adjacent bigram tokens (e.g. "human resources", "student assessment")
    for i in range(len(tokens) - 1):
        bigram = f"{tokens[i]}_{tokens[i + 1]}"
        if bigram in PROHIBITED_CONTEXT_VALUES:
            findings.append(
                GateFinding(
                    "EU_AI_ACT_ART5_1_F_CONTEXT",
                    path,
                    f"Prohibited workplace/HR/education context phrase {bigram!r} in {value!r}",
                )
            )
            return


def _screen_mime_value(value: str, path: str, findings: list[GateFinding]) -> None:
    base = _normalize_text(value).split(";", 1)[0].strip().lower()
    if base not in ALLOWED_MIME_TYPES:
        findings.append(
            GateFinding(
                "DISALLOWED_OR_BIOMETRIC_MIME",
                path,
                f"MIME type {value!r} is outside strict text/JSON allowlist",
            )
        )


def _screen_modality_value(value: str, path: str, findings: list[GateFinding]) -> None:
    base = _normalize_text(value).split(";", 1)[0].strip().lower()
    if base not in ALLOWED_MODALITIES:
        findings.append(
            GateFinding(
                "DISALLOWED_OR_BIOMETRIC_MODALITY",
                path,
                f"Modality {value!r} is outside strict non-biometric text/timing allowlist",
            )
        )


def _screen_string_value(
    value: str,
    path: str,
    key_norm: str,
    findings: list[GateFinding],
) -> None:
    norm = _normalize_text(value)
    # Collapse single newlines/tabs between non-space tokens when checking email/phone bypasses
    compact_ws = re.sub(r"[\r\n\t]+", "", norm)
    is_sha_map_entry = path.startswith("sha256sums.") or ".sha256sums." in path
    is_crypto_field = (
        key_norm in CRYPTO_DIGEST_KEYS or key_norm.endswith("_sha256") or is_sha_map_entry
    ) and bool(_PURE_CRYPTO_VALUE_RE.fullmatch(value.strip()))

    # 1. Biometric / audio / video MIME or data URI markers
    if BIOMETRIC_MIME_OR_URI_RE.search(norm):
        findings.append(
            GateFinding(
                "BIOMETRIC_OR_AV_CONTENT",
                path,
                "Audio/video MIME, data URI, or biometric payload marker detected",
            )
        )

    # 2. EU AI Act Art. 5(1)(f) prohibited free-text contexts
    if PROHIBITED_FREETEXT_ART51F_RE.search(norm):
        findings.append(
            GateFinding(
                "EU_AI_ACT_ART5_1_F_TEXT",
                path,
                "EU AI Act Art. 5(1)(f) excluded workplace/HR/education context detected in text",
            )
        )

    # 3. Email addresses (standard, mailto, obfuscated, newline-split)
    if (
        EMAIL_RE.search(norm)
        or EMAIL_RE.search(compact_ws)
        or OBFUSCATED_EMAIL_RE.search(norm)
        or MAILTO_RE.search(norm)
    ):
        findings.append(GateFinding("PII_EMAIL", path, "Email address or obfuscated email detected"))

    # 4. Secrets / API keys / JWTs / PEM private keys
    for code, pat in SECRET_PATTERNS:
        if pat.search(norm):
            findings.append(GateFinding(f"SECRET_{code}", path, f"Embedded credential/token ({code}) detected"))

    # Skip purely numeric / hex-overlap heuristics inside verified cryptographic digest fields
    if is_crypto_field:
        return

    # 5. US SSN
    if SSN_RE.search(norm) or SSN_LABELED_RE.search(norm):
        findings.append(GateFinding("PII_SSN", path, "US SSN pattern detected"))

    # 6. Brazilian CPF & CNPJ (formatted + checksum-validated raw digits)
    if CPF_FORMATTED_RE.search(norm):
        findings.append(GateFinding("PII_CPF", path, "Formatted Brazilian CPF detected"))
    else:
        for m in RAW_11_DIGITS_RE.finditer(norm):
            if is_valid_cpf(m.group(0)):
                findings.append(GateFinding("PII_CPF", path, "Checksum-valid 11-digit Brazilian CPF detected"))
                break

    if CNPJ_FORMATTED_RE.search(norm):
        findings.append(GateFinding("PII_CNPJ", path, "Formatted Brazilian CNPJ detected"))
    else:
        for m in RAW_14_DIGITS_RE.finditer(norm):
            if is_valid_cnpj(m.group(0)):
                findings.append(GateFinding("PII_CNPJ", path, "Checksum-valid 14-digit Brazilian CNPJ detected"))
                break

    # 7. Phone numbers (international E.164 incl. EU spaced pairs, US/CA, BR, labeled)
    intl_phone_hit = any(
        9 <= sum(ch.isdigit() for ch in m.group(0)) <= 15
        for m in PHONE_INTL_RE.finditer(norm)
    )
    if intl_phone_hit or PHONE_US_RE.search(norm) or PHONE_BR_RE.search(norm):
        findings.append(GateFinding("PII_PHONE", path, "Phone number pattern detected"))
    else:
        for m in PHONE_LABELED_RE.finditer(norm):
            digit_count = sum(ch.isdigit() for ch in m.group(0))
            if 8 <= digit_count <= 15:
                findings.append(GateFinding("PII_PHONE", path, "Labeled/obfuscated phone number detected"))
                break

    # 8. IPv4 & IPv6 addresses
    if IPV4_RE.search(norm):
        findings.append(GateFinding("PII_IPV4", path, "IPv4 address detected"))
    for m in IPV6_CANDIDATE_RE.finditer(norm):
        if _is_valid_ipv6_token(m.group(1)):
            findings.append(GateFinding("PII_IPV6", path, "IPv6 address detected"))
            break

    # 9. Luhn-validated payment card numbers
    for m in CARD_CANDIDATE_RE.finditer(norm):
        digits = re.sub(r"\D", "", m.group(0))
        if is_valid_luhn(digits):
            findings.append(GateFinding("PII_CREDIT_CARD", path, "Luhn-valid payment card number detected"))
            break

    # 10. Social media @handles
    for m in HANDLE_RE.finditer(norm):
        if m.group(1).lower() not in _SAFE_AT_TOKENS:
            findings.append(GateFinding("PII_SOCIAL_HANDLE", path, f"Social handle @{m.group(1)} detected"))
            break


def _walk_screen(obj: Any, path: str, key_norm: str, findings: list[GateFinding]) -> None:
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            if not isinstance(raw_key, str):
                findings.append(GateFinding("INVALID_KEY_TYPE", path, f"Non-string key {raw_key!r}"))
                continue
            child_path = f"{path}.{raw_key}" if path else raw_key
            norm_k = _normalize_key(raw_key)

            is_attestation_key = (
                norm_k in ZERO_COUNTER_KEYS
                or norm_k in MUST_BE_FALSE_KEYS
                or norm_k in MUST_BE_TRUE_KEYS
            )

            # A. Banned PII / biometric / secret key names
            if (
                not is_attestation_key
                and norm_k not in CRYPTO_DIGEST_KEYS
                and BANNED_PII_KEY_RE.search(norm_k)
            ):
                findings.append(
                    GateFinding(
                        "BANNED_PII_OR_BIOMETRIC_KEY",
                        child_path,
                        f"Forbidden PII/biometric/secret field name: {raw_key!r}",
                    )
                )

            # B. EU AI Act Art. 5(1)(f) excluded key names
            if not is_attestation_key and ART51F_EXCLUDED_KEY_RE.search(norm_k):
                findings.append(
                    GateFinding(
                        "EU_AI_ACT_ART5_1_F_KEY",
                        child_path,
                        f"EU AI Act Art. 5(1)(f) prohibited workplace/HR/education field name: {raw_key!r}",
                    )
                )

            # B2. Screen object key text itself for smuggled PII/secrets/biometrics/Art.5(1)(f)
            # (prevents smuggling inside open-key maps such as sha256sums, summary, outcome)
            if not is_attestation_key:
                _screen_string_value(raw_key, f"{child_path}<key>", "", findings)

            # C. Strict zero-counter allowlist (strict int 0; bool False is rejected!)
            if norm_k in ZERO_COUNTER_KEYS:
                if isinstance(val, bool) or not isinstance(val, int) or val != 0:
                    findings.append(
                        GateFinding(
                            "NONZERO_PRIVACY_COUNTER",
                            child_path,
                            f"{raw_key!r} must be strict integer 0, got {val!r} ({type(val).__name__})",
                        )
                    )

            # D. Boolean attestation guards
            if norm_k in MUST_BE_FALSE_KEYS and val is not False:
                findings.append(
                    GateFinding(
                        "PRIVACY_ATTESTATION_VIOLATION",
                        child_path,
                        f"{raw_key!r} must be boolean false, got {val!r}",
                    )
                )
            if norm_k in MUST_BE_TRUE_KEYS and val is not True:
                findings.append(
                    GateFinding(
                        "PRIVACY_ATTESTATION_VIOLATION",
                        child_path,
                        f"{raw_key!r} must be boolean true, got {val!r}",
                    )
                )

            # E. MIME & modality strict allowlists
            if norm_k in MIME_KEYS:
                if isinstance(val, str):
                    _screen_mime_value(val, child_path, findings)
                else:
                    findings.append(
                        GateFinding(
                            "DISALLOWED_OR_BIOMETRIC_MIME",
                            child_path,
                            f"MIME field {raw_key!r} must be an allowlisted text/JSON string",
                        )
                    )
            elif norm_k in MODALITY_KEYS:
                if isinstance(val, str):
                    _screen_modality_value(val, child_path, findings)
                else:
                    findings.append(
                        GateFinding(
                            "DISALLOWED_OR_BIOMETRIC_MODALITY",
                            child_path,
                            f"Modality field {raw_key!r} must be an allowlisted text/timing string",
                        )
                    )

            # F. Context keys checked against EU AI Act Art. 5(1)(f) prohibited contexts
            if norm_k in CONTEXT_KEYS:
                if isinstance(val, str):
                    _screen_context_value(val, child_path, findings)
                elif isinstance(val, list):
                    for idx, item in enumerate(val):
                        if isinstance(item, str):
                            _screen_context_value(item, f"{child_path}[{idx}]", findings)

            _walk_screen(val, child_path, norm_k, findings)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_screen(item, f"{path}[{idx}]", key_norm, findings)
    elif isinstance(obj, str):
        _screen_string_value(obj, path, key_norm, findings)


def sanitize_input_record(record: dict[str, Any]) -> dict[str, Any]:
    """Deterministically sanitize a Wetware input record (mirrors Lean 4 `Wetware.sanitize`).

    - Strips all out-of-schema top-level auxiliary fields not in `ALLOWED_INPUT_CORE_KEYS`.
    - Restricts `metadata` to `ALLOWED_METADATA_KEYS` and sorts keys canonically.
    - Guarantees non-interference: arbitrary mutation/presence of stripped auxiliary fields
      yields strictly identical sanitized output.
    """
    if not isinstance(record, dict):
        raise ValueError("Input record must be a JSON object")

    sanitized: dict[str, Any] = {}
    for k in sorted(ALLOWED_INPUT_CORE_KEYS):
        if k not in record:
            continue
        if k == "metadata":
            raw_meta = record["metadata"]
            if isinstance(raw_meta, dict):
                sanitized["metadata"] = {
                    mk: raw_meta[mk]
                    for mk in sorted(raw_meta.keys())
                    if mk in ALLOWED_METADATA_KEYS
                }
        else:
            sanitized[k] = record[k]
    return sanitized


def screen_payload(
    payload: Any,
    *,
    sanitize_input: bool = False,
) -> GateReport:
    """Run the full Zero-PII, Non-Biometric, and EU AI Act Art. 5(1)(f) gate on a payload.

    When `sanitize_input=True`, mirrors `lean/Wetware/Gate.lean` (`runGate`):
      1. Out-of-schema top-level auxiliary fields (outside `ALLOWED_INPUT_CORE_KEYS`) are
         ignored/stripped for non-interference.
      2. All core fields AND the entire raw `metadata` map (including any banned PII or
         Art. 5(1)(f) keys/values) are screened strictly BEFORE benign non-allowlisted
         metadata keys are filtered out.
      3. Only if screening passes with zero findings is the canonically sanitized payload
         returned.
    """
    findings: list[GateFinding] = []
    if sanitize_input and isinstance(payload, dict):
        # Mirror Lean 4 `runGate`: inspect all allowed top-level core fields INCLUDING raw
        # `metadata` before filtering benign non-allowlisted metadata entries.
        core_view = {k: payload[k] for k in sorted(ALLOWED_INPUT_CORE_KEYS) if k in payload}
        _walk_screen(core_view, "", "", findings)
        sanitized = sanitize_input_record(payload) if len(findings) == 0 else None
        return GateReport(
            passed=len(findings) == 0,
            findings=findings,
            sanitized_payload=sanitized,
        )

    _walk_screen(payload, "", "", findings)
    return GateReport(
        passed=len(findings) == 0,
        findings=findings,
        sanitized_payload=payload if len(findings) == 0 else None,
    )


def screen_jsonl_file(path: str | Path, *, sanitize_input: bool = False) -> dict[str, Any]:
    """Screen every JSON record in a JSONL file and return an aggregate audit summary."""
    p = Path(path)
    total = 0
    failed = 0
    failures: list[dict[str, Any]] = []
    with p.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            total += 1
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                failed += 1
                failures.append({"line": line_no, "error": f"Invalid JSON: {exc}"})
                continue
            rep = screen_payload(obj, sanitize_input=sanitize_input)
            if not rep.passed:
                failed += 1
                failures.append({"line": line_no, "findings": [f.to_dict() for f in rep.findings]})
    return {
        "passed": failed == 0 and total > 0,
        "policy_version": POLICY_VERSION,
        "policy_hash": policy_hash(),
        "records_scanned": total,
        "records_passed": total - failed,
        "records_failed": failed,
        "failures": failures,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wetware-gate",
        description="Wetware Zero-PII, Non-Biometric & EU AI Act Art. 5(1)(f) Pre-Flight Gate.",
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Path to JSON or JSONL file to screen (default: '-' for stdin).",
    )
    parser.add_argument(
        "--jsonl",
        action="store_true",
        help="Treat input as newline-delimited JSON (auto-enabled for *.jsonl files).",
    )
    parser.add_argument(
        "--sanitize",
        action="store_true",
        help="Strip out-of-schema auxiliary fields from wetware.input.v1 records before screening.",
    )
    parser.add_argument(
        "--emit-sanitized",
        metavar="OUT_PATH",
        help="Write canonical sanitized JSON to OUT_PATH when screening passes (single JSON mode).",
    )
    parser.add_argument(
        "--policy-hash",
        action="store_true",
        help="Print the deterministic SHA-256 policy hash and exit 0.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.policy_hash:
        print(json.dumps({"policy_version": POLICY_VERSION, "policy_hash": policy_hash()}, indent=2))
        return EXIT_OK

    is_jsonl = args.jsonl or (args.input != "-" and args.input.endswith(".jsonl"))

    try:
        if is_jsonl:
            if args.input == "-":
                total = 0
                failed = 0
                failures = []
                for line_no, raw_line in enumerate(sys.stdin, start=1):
                    s = raw_line.strip()
                    if not s:
                        continue
                    total += 1
                    obj = json.loads(s)
                    rep = screen_payload(obj, sanitize_input=args.sanitize)
                    if not rep.passed:
                        failed += 1
                        failures.append({"line": line_no, "findings": [f.to_dict() for f in rep.findings]})
                summary = {
                    "passed": failed == 0 and total > 0,
                    "policy_version": POLICY_VERSION,
                    "policy_hash": policy_hash(),
                    "records_scanned": total,
                    "records_passed": total - failed,
                    "records_failed": failed,
                    "failures": failures,
                }
            else:
                summary = screen_jsonl_file(args.input, sanitize_input=args.sanitize)
            print(json.dumps(summary, indent=2, sort_keys=True))
            return EXIT_OK if summary["passed"] else EXIT_POLICY_VIOLATION

        raw_text = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
        obj = json.loads(raw_text)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return EXIT_IO_OR_USAGE

    report = screen_payload(obj, sanitize_input=args.sanitize)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    if report.passed and args.emit_sanitized:
        Path(args.emit_sanitized).write_text(
            json.dumps(report.sanitized_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            encoding="utf-8",
        )
    return EXIT_OK if report.passed else EXIT_POLICY_VIOLATION


if __name__ == "__main__":
    raise SystemExit(main())
