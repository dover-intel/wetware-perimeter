# Wetware Clean-Room Dataset Nutrition Card (`v0.1`)

## Provenance & Cryptographic Integrity

| Field | Value |
| --- | --- |
| Run ID | `wetware-eval-v0.1-commercial` |
| Generated (UTC) | `2026-12-22T23:15:00Z` |
| Record Schema | `wetware.eval_record.v1` |
| Input Scope | `anonymized_commercial_eval` |
| Modality | `text_and_timing_only` |
| Clean-Room Policy | `wetware-cleanroom-policy-v1` |
| Deterministic Seed | `202601` |
| Key ID | `efce565974872099` (`ed25519`) |
| Full Batch Merkle Root | `a01a8b24cf28d2bc70182ad2b8979d615c7651cc12f162910deb1d2809f31b41` |
| Public Canary Merkle Root | `7374958787a390208e84757c9388c7d6c74bf97efb7f1b577b9d546f8672de2e` |

## Privacy & EU AI Act Art. 5(1)(f) Compliance

- **Zero-PII Gate Pass Rate:** `100.0%` (750/750 records passed)
- **PII Fields Ingested:** `0`
- **Biometric Inputs:** `0` (strict text + timing only)
- **EU AI Act Art. 5(1)(f) Exclusions:** `0` workplace/HR/employee or education/student monitoring records
- **Origin:** Synthetic clean-room commercial/support/marketing corpora across `12` verticals

## Commercial vs. Public Canary Separation

- **Full Commercial Pack:** `750` multi-step records (`7661` total sequence steps) across `3` domains
- **Public Canary Slice:** `15` records (`2.0%` of batch), stratified across all domains and regimes
- **Commercial Rows Withheld:** `735` records
- **Cryptographic Inclusion Proof:** Every canary row ships a SHA-256 Merkle audit path linking directly to the full batch Merkle root above without disclosing withheld commercial rows.

## Domain & Regime Balance

| Domain | Records | Share | Total Steps | Steps (min/med/max) | Median Delta s (p50 / p95) |
| --- | ---: | ---: | ---: | --- | --- |
| `creative_fatigue` | 250 | 33.33% | 2721 | 9 / 11.0 / 13 | 69161.0s / 128840.0s |
| `messaging_saturation` | 250 | 33.33% | 2510 | 8 / 10.0 / 12 | 84342.0s / 385037.95s |
| `conversation_drift` | 250 | 33.33% | 2430 | 8 / 10.0 / 10 | 13.0s / 36.0s |

### `creative_fatigue` Regime Distribution

- Domain Merkle Root: `27dae08760ad75bd29325f6c68966fd6ff17be452ccfd9dc043365519c2e314c`
- `acute_burnout`: 62 (24.8%)
- `fresh_control`: 63 (25.2%)
- `gradual_wearout`: 63 (25.2%)
- `recovery_refresh`: 62 (24.8%)

### `messaging_saturation` Regime Distribution

- Domain Merkle Root: `cb950cb16d8a5b5f5de8a26babea3d0237a23f79bdcb528aeab6f3ec6ad83ac3`
- `channel_overlap_surge`: 63 (25.2%)
- `healthy_cadence`: 63 (25.2%)
- `thematic_saturation`: 62 (24.8%)
- `throttled_cooldown`: 62 (24.8%)

### `conversation_drift` Regime Distribution

- Domain Merkle Root: `7800a2178a401f980fabb9688add6c7217af41bae70917fc0224b44d03ccb65d`
- `register_tone_shift`: 62 (24.8%)
- `repetition_collapse`: 62 (24.8%)
- `semantic_drift`: 63 (25.2%)
- `stable_resolution`: 63 (25.2%)

## Commercial Vertical Distribution

| Vertical | Records |
| --- | ---: |
| `audio_publishing` | 63 |
| `budget_fintech_tools` | 62 |
| `coldchain_logistics` | 62 |
| `cookware_pantry` | 63 |
| `dev_observability` | 63 |
| `home_espresso_gear` | 62 |
| `indie_audio_keys` | 62 |
| `outdoor_apparel` | 63 |
| `pet_nutrition` | 62 |
| `smart_home_climate` | 62 |
| `specialty_coffee` | 63 |
| `urban_ebikes` | 63 |

## Proprietary & Formal Boundary Notice

- Proprietary scoring formulas disclosed: `False`
- Formal boundary proofs cover zero-PII/non-biometric screening, non-interference, and receipt canonicalization; proprietary scoring models remain closed black-box engines.
