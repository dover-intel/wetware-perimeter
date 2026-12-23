# Canary Format Sample

Synthetic 15-row canary slice signed with a non-production demo key (`key_id: efce565974872099`) for offline format testing only.

```bash
(cd proofs-verifier/samples/canary-format-sample && sha256sum -c SHA256SUMS.txt)
python3 proofs-verifier/merkle/verify_batch.py proofs-verifier/samples/canary-format-sample
python3 trust-perimeter/verifier-cli/wetware_verify.py verify proofs-verifier/samples/canary-format-sample/MANIFEST.json --public-key proofs-verifier/samples/canary-format-sample/public_key.pem --canonicalization jcs
python3 trust-perimeter/verifier-cli/wetware_verify.py verify proofs-verifier/samples/canary-format-sample/MANIFEST.json --public-key proofs-verifier/samples/canary-format-sample/public_key.pem --canonicalization sorted-compact
for f in proofs-verifier/samples/canary-format-sample/*.json proofs-verifier/samples/canary-format-sample/*.jsonl; do python3 trust-perimeter/gate/zero_pii_gate.py "$f"; done
```
