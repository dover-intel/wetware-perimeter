# trust-perimeter

Schemas, zero-PII pre-flight gate, offline Ed25519 receipt verifier, and Lean 4 boundary proofs for `wetware.input.v1`, `wetware.output.v1`, and `wetware.receipt.v1`.

## Layout

- `schemas/`: JSON schemas for input records, wrapped and flat delivery envelopes, and detached receipts.
- `gate/`: Python (`zero_pii_gate.py`) and Node.js (`zero_pii_gate.mjs`) zero-PII, non-biometric, and EU AI Act Art. 5(1)(f) scanners with identical `policy_hash`.
- `verifier-cli/`: Offline RFC 8785 JCS and `sorted-compact` canonicalizer, SHA-256 checker, and Ed25519 signer and verifier (`wetware_verify.py`).
- `lean/`: Lean 4.37.1 boundary proofs (`Wetware.lean`) and axiom check (`AxiomCheck.lean`).

## Commands

```bash
python3 gate/zero_pii_gate.py payload.json
node gate/zero_pii_gate.mjs payload.json
python3 verifier-cli/wetware_verify.py verify envelope.json --public-key pinned.pub.pem
(cd lean && lake build && lake env lean AxiomCheck.lean)
```

## Verifier Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Verified |
| `2` | Usage, I/O, malformed JSON, duplicate key, or bad key format |
| `3` | Envelope structure, schema version, product, or policy-hash mismatch |
| `4` | Zero-PII, biometric, or EU AI Act Art. 5(1)(f) violation |
| `5` | Canonical SHA-256 digest mismatch |
| `6` | Ed25519 signature or pinned key mismatch |
