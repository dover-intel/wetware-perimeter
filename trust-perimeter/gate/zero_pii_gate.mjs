#!/usr/bin/env node
/**
 * Wetware Trust Perimeter — Zero-Dependency Node.js Zero-PII & Non-Biometric Gate
 *
 * Parity implementation of `zero_pii_gate.py` aligned with live `wetware.doverintel.com`.
 * Zero external dependencies (Node.js 18+ built-ins only).
 *
 * Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.
 */

import fs from "node:fs";
import net from "node:net";
import crypto from "node:crypto";

export const EXIT_OK = 0;
export const EXIT_IO_OR_USAGE = 2;
export const EXIT_POLICY_VIOLATION = 4;
export const POLICY_VERSION = "wetware.gate.policy.v1";

const INVISIBLE_RE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

const CONFUSABLES = {
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
  "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
  "\u0425": "X", "\u0406": "I",
  "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03b9": "i",
  "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
  "\uff20": "@", "\uff0e": ".",
};

const ZERO_COUNTER_KEYS = new Set(["biometric_inputs", "biometric_fields_extracted", "pii_fields_ingested"]);
const MUST_BE_FALSE_KEYS = new Set(["pii_included", "media_adapter_enabled", "workplace_or_hr_use", "education_or_student_use", "biometric_or_av_input"]);
const MUST_BE_TRUE_KEYS = new Set(["zero_pii_gate_passed"]);
const CRYPTO_DIGEST_KEYS = new Set([
  "receipt_sha256", "payload_sha256", "input_sha256", "source_bundle_sha256",
  "source_receipt_sha256", "manifest_sha256", "file_sha256", "policy_hash", "merkle_root",
  "nutrition_card_sha256", "sha256", "prev_hash", "entry_hash", "commit_hash",
  "commitment_hash", "reveal_hash", "leaf_hash", "anchor_digest",
  "sig", "key_id", "signature_b64", "signature_hex", "signature_key_id",
  "public_key", "public_key_b64", "public_key_hex", "ed25519_signature",
  "ed25519_public_key", "hmac_sha256",
]);
const PURE_CRYPTO_VALUE_RE = /^(?:[0-9a-fA-F]{16}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}|[A-Za-z0-9_-]{43,128}={0,2})$/;

const BANNED_PII_KEY_RE = /(?:^|_)(?:email|e_mail|email_address|contact_email|user_email|phone|phone_number|mobile|telephone|tel|whatsapp|cellphone|cpf|cnpj|ssn|social_security|tax_id|national_id|passport|passport_number|rg|driver_license|full_name|first_name|last_name|given_name|family_name|surname|customer_name|client_name|person_name|contact_name|user_name|username|birth_date|birthdate|date_of_birth|dob|address|street_address|home_address|mailing_address|postal_address|ip|ip_address|client_ip|remote_ip|source_ip|ipv4|ipv6|user_id|customer_id|person_id|account_holder|handle|social_handle|twitter_handle|instagram_handle|credit_card|card_number|pan|iban|bank_account|face|facial|face_embedding|facial_embedding|face_encoding|face_landmarks|voiceprint|voice_sample|prosody|iris_scan|retina_scan|fingerprint|fingerprint_template|audio_raw|raw_audio|video_raw|raw_video|audio_url|video_url|audio_b64|video_b64|api_key|access_token|refresh_token|auth_token|bearer_token|secret_key|client_secret|private_key|signing_key|password|authorization|webhook_secret|hmac_secret|tenant_salt|export_salt|ad_account_id|meta_ad_account|meta_ad_archive_token)(?:$|_)|biometric|^aws_/i;

const ART51F_EXCLUDED_KEY_RE = /(?:^|_)(?:employee_id|employee_name|employee|worker_id|worker_score|staff_id|staff_eval|candidate_name|candidate_score|applicant_id|interview_score|student_id|pupil_id|learner_id|classroom_id|school_eval|academic_eval|performance_review|workplace_eval|workplace_monitoring|emotion_inference)(?:$|_)|^(?:hr_|workplace_|employee_|student_|classroom_|pupil_|applicant_|candidate_|school_|exam_proctor)/i;

const CONTEXT_KEYS = new Set([
  "domain", "use_case", "usecase", "use_context", "context", "vertical", "sector",
  "purpose", "product_domain", "deployment_context", "industry", "tag", "tags",
  "category", "policy_context", "scope", "input_scope", "environment", "workflow",
  "task_class", "surface",
]);

const PROHIBITED_CONTEXT_VALUES = new Set([
  "workplace", "workforce", "hr", "human_resources", "employment", "employee", "employees",
  "employee_monitoring", "employee_eval", "workplace_monitoring", "workplace_eval", "workplace_hr",
  "hr_screening", "recruiting", "recruitment", "hiring", "education", "educational",
  "education_institution", "student", "students", "student_assessment", "pupil", "pupils",
  "student_monitoring", "classroom", "classroom_monitoring", "school", "school_eval", "k12",
  "proctoring", "exam_proctoring", "university_proctoring", "academic_eval",
  "emotion_inference_workplace", "emotion_inference_education",
]);

const PROHIBITED_FREETEXT_ART51F_RE = /(?:\b(?:emotion_inference_workplace|emotion_inference_education|employee_monitoring|workplace_monitoring|workplace_eval|student_monitoring|classroom_monitoring|school_eval|hr_screening|university_proctoring|exam_proctoring)\b|\bemotion\s+(?:inference|recognition|detection|scoring)\s+(?:in|for|at)\s+(?:the\s+)?(?:workplace|classroom|school|university|education|hr)\b|\b(?:monitor|monitoring|surveillance|tracking)\s+(?:of\s+)?(?:employees|workers|staff|students|pupils|classrooms?)\b|\b(?:workplace|employee|worker|staff|student|pupil|candidate|classroom|school|university|education(?:al)?)\s+(?:emotion|affect|mood|fatigue|burnout)\s+(?:recognition|scoring|detection|inference|assessment|tracking|monitoring|analysis)\b|\b(?:student|pupil|employee|worker|staff)\s+(?:emotion|affect|mood|fatigue|burnout)\s+(?:in|at|for|across)\s+(?:the\s+)?(?:workplace|office|classroom|school|university|campus|education)\b|\b(?:hr|human\s+resources)\s+(?:screening|performance\s+review|candidate\s+scoring)\b|\b(?:exam|classroom|student|university)\s+proctoring\b)/i;

const MIME_KEYS = new Set(["mime_type", "content_type", "media_type", "file_mime"]);
const MODALITY_KEYS = new Set(["modality", "input_modality"]);
const ALLOWED_MIME_TYPES = new Set([
  "text/plain", "text/markdown", "text/csv",
  "application/json", "application/jsonl", "application/x-ndjson",
]);
const ALLOWED_MODALITIES = new Set([
  ...ALLOWED_MIME_TYPES,
  "text", "text_only", "text_and_timing", "text_and_timing_only", "structured_text", "json",
]);

const BIOMETRIC_MIME_OR_URI_RE = /(?:\bdata:(?:audio|video|image\/face|application\/biometric)[\/;,]?|\b(?:audio|video)\/(?:mpeg|mp3|mp4|m4a|x-m4a|mp4a-latm|wav|x-wav|ogg|webm|flac|x-flac|aac|x-aac|pcm|l16|quicktime|x-msvideo|x-matroska|h264|hevc|3gpp|opus|amr|\*)(?![A-Za-z0-9_+.-])|\bimage\/(?:face|biometric|iris|retina|fingerprint)(?![A-Za-z0-9_+.-])|\bapplication\/biometric(?![A-Za-z0-9_+.-])|\b(?:voiceprint|face_embedding|facial_embedding|facial_landmarks|iris_scan|retina_scan|fingerprint_template|biometric_template|raw_audio|raw_video)\b)/i;

const EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![A-Za-z0-9-])/;
const OBFUSCATED_EMAIL_RE = /(?:\b[A-Za-z0-9._%+-]{1,64}\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*[A-Za-z0-9-]+(?:\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\bdot\b)\s*[A-Za-z]{2,12}|\s+\.\s*[A-Za-z]{2,12}|\.[A-Za-z]{2,12})+\b|\b[A-Za-z0-9._%+-]{1,64}\s+\bat\b\s+[A-Za-z0-9-]+(?:\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\bdot\b)\s*[A-Za-z]{2,12})+\b|\b[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9-]+(?:\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\bdot\b)\s*[A-Za-z]{2,12})+\b|\b[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9-]+(?:\s+\.\s*[A-Za-z]{2,12}|\.[A-Za-z]{2,12}|\s*\.\s*(?:com|org|net|io|ai|co|edu|gov|br|uk|de|fr|eu|nl|es|it|pt|app|dev|tech|info|biz))+\b)/i;
const MAILTO_RE = /\bmailto:[A-Za-z0-9._%+-]+/i;
const SSN_RE = /(?<!\d)(?!000|666|9\d\d)\d{3}([-.])(?!00)\d{2}\1(?!0000)\d{4}(?!\d)/;
const SSN_LABELED_RE = /\b(?:ssn|social[\s_-]*security(?:\s*number)?)\s*[:=#]?\s*\d{3}[\s.-]?\d{2}[\s.-]?\d{4}\b/i;
const CPF_FORMATTED_RE = /(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)/;
const CNPJ_FORMATTED_RE = /(?<!\d)\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}(?!\d)/;
const RAW_11_DIGITS_RE = /(?<!\d)\d{11}(?!\d)/g;
const RAW_14_DIGITS_RE = /(?<!\d)\d{14}(?!\d)/g;
const PHONE_INTL_RE = /(?<!\w)\+[1-9]\d{0,2}(?:[\s.-]+(?:\(\d{1,4}\)|\d{1,5})){2,6}(?!\d)|(?<!\w)\+[1-9]\d{0,2}\(\d{1,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)/g;
const PHONE_US_RE = /(?<!\d)(?:(?:\+?1[\s.-]?)?\(\d{3}\)\s*|[2-9]\d{2}[-.\s])\d{3}[-.\s]\d{4}(?!\d)/;
const PHONE_BR_RE = /(?<!\d)(?:\+?55[\s.-]?)?\(?[1-9]\d\)?[\s.-]?9\d{4}[-.\s]\d{4}(?!\d)/;
const PHONE_LABELED_RE = /\b(?:phone|tel|telephone|mobile|cell|whatsapp|call\s+me(?:\s+at)?)\s*[:=#]?\s*[\d\s().+-]{8,22}/gi;
const IPV4_RE = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/;
const IPV6_CANDIDATE_RE = /(?<![A-Za-z0-9:])([0-9A-Fa-f:]{2,39})(?![A-Za-z0-9:])/g;
const CARD_CANDIDATE_RE = /(?<!\d)(?:\d[\s-]?){13,19}(?!\d)/g;
const HANDLE_RE = /(?<![A-Za-z0-9._%+-])@([A-Za-z_][A-Za-z0-9_.]{2,30})\b/g;
const SAFE_AT_TOKENS = new Set(["media", "keyframes", "import", "charset", "layer", "supports", "property", "font-face", "page"]);

const SECRET_PATTERNS = [
  ["JWT_TOKEN", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/],
  ["BEARER_TOKEN", /\bBearer\s+[A-Za-z0-9._~+\/-]{12,}=*/i],
  ["STRIPE_OR_API_KEY", /\b(?:sk_live_|sk_test_|pk_live_|pk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9]{10,}\b/],
  ["OPENAI_STYLE_KEY", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/],
  ["GITHUB_TOKEN", /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/],
  ["AWS_ACCESS_KEY", /\bAKIA[0-9A-Z]{16}\b/],
  ["GOOGLE_API_KEY", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["META_ACCESS_TOKEN", /\bEAA[A-Za-z0-9]{20,}\b/],
  ["META_AD_ACCOUNT", /\bact_\d{3,}\b/],
  ["PEM_PRIVATE_KEY", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
  ["URL_QUERY_SECRET", /[?&](?:access_token|api_key|apikey|auth_token|token|secret|password|client_secret)=[^&\s]{4,}/i],
];

const ALLOWED_INPUT_CORE_KEYS = [
  "eu_ai_act_art5_1_f_attestation", "events", "input_scope", "metadata", "mime_type",
  "privacy_attestation", "product", "record_id", "schema_version", "text", "timing_events", "use_context",
];
const ALLOWED_METADATA_KEYS = new Set([
  "campaign_bucket", "channel", "cohort_region", "cohort_tag", "creative_slot",
  "domain", "eval_split", "format_tag", "locale", "surface", "window_id",
]);

function safeUrlDecode(str) {
  return str.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq.replace(/%([0-9A-Fa-f]{2})/g, (m, hex) => {
        const code = parseInt(hex, 16);
        return code < 128 ? String.fromCharCode(code) : m;
      });
    }
  });
}

function normalizeText(text) {
  let s = text.normalize("NFKC").replace(INVISIBLE_RE, "");
  s = [...s].map((ch) => CONFUSABLES[ch] ?? ch).join("");
  for (let i = 0; i < 2; i++) {
    if (!s.includes("%")) break;
    const dec = safeUrlDecode(s);
    if (dec === s) break;
    s = [...dec.normalize("NFKC").replace(INVISIBLE_RE, "")].map((ch) => CONFUSABLES[ch] ?? ch).join("");
  }
  return s;
}

function normalizeKey(key) {
  return normalizeText(key)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[\s.-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

export function isValidCpf(digits) {
  if (!/^\d{11}$/.test(digits) || new Set(digits).size === 1) return false;
  const nums = [...digits].map(Number);
  let s1 = 0;
  for (let i = 0; i < 9; i++) s1 += nums[i] * (10 - i);
  let d1 = (s1 * 10) % 11;
  if (d1 === 10) d1 = 0;
  if (d1 !== nums[9]) return false;
  let s2 = 0;
  for (let i = 0; i < 10; i++) s2 += nums[i] * (11 - i);
  let d2 = (s2 * 10) % 11;
  if (d2 === 10) d2 = 0;
  return d2 === nums[10];
}

export function isValidCnpj(digits) {
  if (!/^\d{14}$/.test(digits) || new Set(digits).size === 1) return false;
  const nums = [...digits].map(Number);
  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const r1 = w1.reduce((acc, w, i) => acc + nums[i] * w, 0) % 11;
  const d1 = r1 < 2 ? 0 : 11 - r1;
  if (d1 !== nums[12]) return false;
  const w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const r2 = w2.reduce((acc, w, i) => acc + nums[i] * w, 0) % 11;
  const d2 = r2 < 2 ? 0 : 11 - r2;
  return d2 === nums[13];
}

export function isValidLuhn(digits) {
  if (!/^\d{13,19}$/.test(digits) || new Set(digits).size === 1) return false;
  const p2 = Number(digits.slice(0, 2));
  const p4 = Number(digits.slice(0, 4));
  const okPrefix =
    digits.startsWith("4") ||
    digits.startsWith("34") ||
    digits.startsWith("37") ||
    digits.startsWith("6011") ||
    digits.startsWith("65") ||
    (p2 >= 51 && p2 <= 55) ||
    (p4 >= 2221 && p4 <= 2720);
  if (!okPrefix) return false;
  let total = 0;
  for (let i = 0; i < digits.length; i++) {
    let n = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    total += n;
  }
  return total % 10 === 0;
}

function isValidIpv6Token(token) {
  if ((token.match(/:/g) || []).length < 2) return false;
  if (!token.includes("::") && /^\d{1,2}:\d{2}:\d{2}$/.test(token)) return false;
  return net.isIPv6(token);
}

export function policyHash() {
  const descriptor = {
    allowed_metadata_keys: [...ALLOWED_METADATA_KEYS].sort(),
    allowed_mime_types: [...ALLOWED_MIME_TYPES].sort(),
    context_keys: [...CONTEXT_KEYS].sort(),
    must_be_false_keys: [...MUST_BE_FALSE_KEYS].sort(),
    must_be_true_keys: [...MUST_BE_TRUE_KEYS].sort(),
    policy_version: POLICY_VERSION,
    prohibited_context_values: [...PROHIBITED_CONTEXT_VALUES].sort(),
    zero_counter_keys: [...ZERO_COUNTER_KEYS].sort(),
  };
  return crypto.createHash("sha256").update(JSON.stringify(descriptor)).digest("hex");
}

function screenContextValue(value, path, findings) {
  const normRaw = normalizeText(value).trim();
  if (!normRaw) return;
  const norm = normRaw.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  const compact = norm.replace(/[\s-]+/g, "_");
  if (PROHIBITED_CONTEXT_VALUES.has(norm) || PROHIBITED_CONTEXT_VALUES.has(compact)) {
    findings.push({ code: "EU_AI_ACT_ART5_1_F_CONTEXT", path, detail: `Prohibited context value: ${value}` });
    return;
  }
  const tokens = norm.split(/[\s,/|;._-]+/).filter(Boolean);
  for (const tok of tokens) {
    if (PROHIBITED_CONTEXT_VALUES.has(tok)) {
      findings.push({ code: "EU_AI_ACT_ART5_1_F_CONTEXT", path, detail: `Prohibited context token ${tok} in ${value}` });
      return;
    }
  }
  for (let i = 0; i < tokens.length - 1; i++) {
    const bigram = `${tokens[i]}_${tokens[i + 1]}`;
    if (PROHIBITED_CONTEXT_VALUES.has(bigram)) {
      findings.push({ code: "EU_AI_ACT_ART5_1_F_CONTEXT", path, detail: `Prohibited context phrase ${bigram} in ${value}` });
      return;
    }
  }
}

function screenString(value, path, keyNorm, findings) {
  const norm = normalizeText(value);
  const compactWs = norm.replace(/[\r\n\t]+/g, "");
  const isShaMapEntry = path.startsWith("sha256sums.") || path.includes(".sha256sums.");
  const isCrypto =
    (CRYPTO_DIGEST_KEYS.has(keyNorm) || keyNorm.endsWith("_sha256") || isShaMapEntry) &&
    PURE_CRYPTO_VALUE_RE.test(value.trim());

  if (BIOMETRIC_MIME_OR_URI_RE.test(norm)) {
    findings.push({ code: "BIOMETRIC_OR_AV_CONTENT", path, detail: "Audio/video MIME, data URI, or biometric marker detected" });
  }
  if (PROHIBITED_FREETEXT_ART51F_RE.test(norm)) {
    findings.push({ code: "EU_AI_ACT_ART5_1_F_TEXT", path, detail: "EU AI Act Art. 5(1)(f) excluded context detected in text" });
  }
  if (EMAIL_RE.test(norm) || EMAIL_RE.test(compactWs) || OBFUSCATED_EMAIL_RE.test(norm) || MAILTO_RE.test(norm)) {
    findings.push({ code: "PII_EMAIL", path, detail: "Email address or obfuscated email detected" });
  }
  for (const [code, pat] of SECRET_PATTERNS) {
    if (pat.test(norm)) {
      findings.push({ code: `SECRET_${code}`, path, detail: `Embedded credential/token (${code}) detected` });
    }
  }
  if (isCrypto) return;

  if (SSN_RE.test(norm) || SSN_LABELED_RE.test(norm)) {
    findings.push({ code: "PII_SSN", path, detail: "US SSN pattern detected" });
  }
  if (CPF_FORMATTED_RE.test(norm)) {
    findings.push({ code: "PII_CPF", path, detail: "Formatted Brazilian CPF detected" });
  } else {
    for (const m of norm.matchAll(RAW_11_DIGITS_RE)) {
      if (isValidCpf(m[0])) {
        findings.push({ code: "PII_CPF", path, detail: "Checksum-valid 11-digit Brazilian CPF detected" });
        break;
      }
    }
  }
  if (CNPJ_FORMATTED_RE.test(norm)) {
    findings.push({ code: "PII_CNPJ", path, detail: "Formatted Brazilian CNPJ detected" });
  } else {
    for (const m of norm.matchAll(RAW_14_DIGITS_RE)) {
      if (isValidCnpj(m[0])) {
        findings.push({ code: "PII_CNPJ", path, detail: "Checksum-valid 14-digit Brazilian CNPJ detected" });
        break;
      }
    }
  }
  let intlPhoneHit = false;
  for (const m of norm.matchAll(PHONE_INTL_RE)) {
    const digits = (m[0].match(/\d/g) || []).length;
    if (digits >= 9 && digits <= 15) {
      intlPhoneHit = true;
      break;
    }
  }
  if (intlPhoneHit || PHONE_US_RE.test(norm) || PHONE_BR_RE.test(norm)) {
    findings.push({ code: "PII_PHONE", path, detail: "Phone number pattern detected" });
  } else {
    for (const m of norm.matchAll(PHONE_LABELED_RE)) {
      const digits = (m[0].match(/\d/g) || []).length;
      if (digits >= 8 && digits <= 15) {
        findings.push({ code: "PII_PHONE", path, detail: "Labeled/obfuscated phone number detected" });
        break;
      }
    }
  }
  if (IPV4_RE.test(norm)) {
    findings.push({ code: "PII_IPV4", path, detail: "IPv4 address detected" });
  }
  for (const m of norm.matchAll(IPV6_CANDIDATE_RE)) {
    if (isValidIpv6Token(m[1])) {
      findings.push({ code: "PII_IPV6", path, detail: "IPv6 address detected" });
      break;
    }
  }
  for (const m of norm.matchAll(CARD_CANDIDATE_RE)) {
    if (isValidLuhn(m[0].replace(/\D/g, ""))) {
      findings.push({ code: "PII_CREDIT_CARD", path, detail: "Luhn-valid payment card number detected" });
      break;
    }
  }
  for (const m of norm.matchAll(HANDLE_RE)) {
    if (!SAFE_AT_TOKENS.has(m[1].toLowerCase())) {
      findings.push({ code: "PII_SOCIAL_HANDLE", path, detail: `Social handle @${m[1]} detected` });
      break;
    }
  }
}

function walkScreen(obj, path, keyNorm, findings) {
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => walkScreen(item, `${path}[${idx}]`, keyNorm, findings));
    return;
  }
  if (obj && typeof obj === "object") {
    for (const [rawKey, val] of Object.entries(obj)) {
      const childPath = path ? `${path}.${rawKey}` : rawKey;
      const normK = normalizeKey(rawKey);
      const isAttestationKey =
        ZERO_COUNTER_KEYS.has(normK) || MUST_BE_FALSE_KEYS.has(normK) || MUST_BE_TRUE_KEYS.has(normK);
      if (!isAttestationKey && !CRYPTO_DIGEST_KEYS.has(normK) && BANNED_PII_KEY_RE.test(normK)) {
        findings.push({ code: "BANNED_PII_OR_BIOMETRIC_KEY", path: childPath, detail: `Forbidden key: ${rawKey}` });
      }
      if (!isAttestationKey && ART51F_EXCLUDED_KEY_RE.test(normK)) {
        findings.push({ code: "EU_AI_ACT_ART5_1_F_KEY", path: childPath, detail: `EU AI Act Art. 5(1)(f) prohibited key: ${rawKey}` });
      }
      if (!isAttestationKey) {
        screenString(rawKey, `${childPath}<key>`, "", findings);
      }
      if (ZERO_COUNTER_KEYS.has(normK)) {
        if (typeof val !== "number" || !Number.isInteger(val) || val !== 0) {
          findings.push({ code: "NONZERO_PRIVACY_COUNTER", path: childPath, detail: `${rawKey} must be integer 0` });
        }
      }
      if (MUST_BE_FALSE_KEYS.has(normK) && val !== false) {
        findings.push({ code: "PRIVACY_ATTESTATION_VIOLATION", path: childPath, detail: `${rawKey} must be false` });
      }
      if (MUST_BE_TRUE_KEYS.has(normK) && val !== true) {
        findings.push({ code: "PRIVACY_ATTESTATION_VIOLATION", path: childPath, detail: `${rawKey} must be true` });
      }
      if (MIME_KEYS.has(normK)) {
        const base = typeof val === "string" ? normalizeText(val).split(";")[0].trim().toLowerCase() : "";
        if (!ALLOWED_MIME_TYPES.has(base)) {
          findings.push({ code: "DISALLOWED_OR_BIOMETRIC_MIME", path: childPath, detail: `Disallowed MIME: ${val}` });
        }
      } else if (MODALITY_KEYS.has(normK)) {
        const base = typeof val === "string" ? normalizeText(val).split(";")[0].trim().toLowerCase() : "";
        if (!ALLOWED_MODALITIES.has(base)) {
          findings.push({ code: "DISALLOWED_OR_BIOMETRIC_MODALITY", path: childPath, detail: `Disallowed modality: ${val}` });
        }
      }
      if (CONTEXT_KEYS.has(normK)) {
        if (typeof val === "string") screenContextValue(val, childPath, findings);
        else if (Array.isArray(val)) {
          val.forEach((item, idx) => {
            if (typeof item === "string") screenContextValue(item, `${childPath}[${idx}]`, findings);
          });
        }
      }
      walkScreen(val, childPath, normK, findings);
    }
    return;
  }
  if (typeof obj === "string") {
    screenString(obj, path, keyNorm, findings);
  }
}

export function sanitizeInputRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new Error("Input record must be a JSON object");
  }
  const out = {};
  for (const k of ALLOWED_INPUT_CORE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(record, k)) continue;
    if (k === "metadata" && record.metadata && typeof record.metadata === "object" && !Array.isArray(record.metadata)) {
      const m = {};
      for (const mk of Object.keys(record.metadata).sort()) {
        if (ALLOWED_METADATA_KEYS.has(mk)) m[mk] = record.metadata[mk];
      }
      out.metadata = m;
    } else {
      out[k] = record[k];
    }
  }
  return out;
}

export function screenPayload(payload, { sanitizeInput = false } = {}) {
  const findings = [];
  if (sanitizeInput && payload && typeof payload === "object" && !Array.isArray(payload)) {
    const coreView = {};
    for (const k of ALLOWED_INPUT_CORE_KEYS) {
      if (Object.prototype.hasOwnProperty.call(payload, k)) coreView[k] = payload[k];
    }
    walkScreen(coreView, "", "", findings);
    return {
      passed: findings.length === 0,
      policy_version: POLICY_VERSION,
      policy_hash: policyHash(),
      finding_count: findings.length,
      findings,
    };
  }
  walkScreen(payload, "", "", findings);
  return {
    passed: findings.length === 0,
    policy_version: POLICY_VERSION,
    policy_hash: policyHash(),
    finding_count: findings.length,
    findings,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const sanitizeInput = args.includes("--sanitize");
  const fileArg = args.find((a) => !a.startsWith("-")) || "-";
  try {
    const raw = fileArg === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(fileArg, "utf8");
    const obj = JSON.parse(raw);
    const report = screenPayload(obj, { sanitizeInput });
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    process.exit(report.passed ? EXIT_OK : EXIT_POLICY_VIOLATION);
  } catch (err) {
    process.stderr.write(JSON.stringify({ passed: false, error: String(err) }, null, 2) + "\n");
    process.exit(EXIT_IO_OR_USAGE);
  }
}
