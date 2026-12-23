# Commit-Reveal Ledger Specification

`ledger.py` and `scoring.py` verify that predictions were committed before outcome windows closed and score revealed outcomes offline.

## Protocol

1. Before `window_close_utc`, commit `SHA-256(canonical_json(salted_prediction))` to an append-only, hash-chained, Ed25519-signed `ledger.jsonl` and export `anchor_digest.json`.
2. After `window_close_utc`, reveal the prediction preimage (label, probability, lead-time call, 32-byte nonce) and public outcome evidence.
3. Verify hash links, signatures, preimage digests, timestamps, and recompute precision, recall, F1, Brier score, Brier Skill Score, and lead-time gain.

All entries must pass `trust-perimeter/gate/zero_pii_gate.py` (`pii_fields_ingested == 0`, `biometric_inputs == 0`, no EU AI Act Art. 5(1)(f) workplace or education contexts).

## Public Source Scope

- `bigquery-public-data.google_ads_transparency_center.creative_stats` covers EEA (30) and Turkey only (no UK or US), contains no ad-copy text, and lags impression buckets by 90 days. Scorecards from this table measure EEA creative survival and cadence turnover, not private CTR or ROAS.
- Multi-turn benchmark ledgers lock turn-`k` calls before evaluating downstream turns `k+1..N` with deterministic graders.

## Verification Commands

```bash
python3 proofs-verifier/commit-reveal/ledger.py verify-chain --ledger ledger.jsonl --public-key public_key.pem
python3 proofs-verifier/commit-reveal/ledger.py tamper-check --ledger ledger.jsonl --public-key public_key.pem
python3 proofs-verifier/commit-reveal/scoring.py --ledger ledger.jsonl --public-key public_key.pem
```
