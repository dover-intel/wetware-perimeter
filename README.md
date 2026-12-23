# wetware-perimeter

Verification tools, schemas, Lean 4 boundary proofs, and container isolation configs for Wetware (Dover Intel).

This repository covers input screening, receipt signing, container isolation, and offline proof checks. The Wetware scoring engine is closed-source and stays outside this repository.

## Contents

| Path | Scope |
| --- | --- |
| `trust-perimeter/` | JSON schemas, Python and Node zero-PII gate, Ed25519 receipt verifier, Lean 4 boundary proofs |
| `containment/` | Engine ABI spec, hermetic OCI and WASI runner, release manifest verifier, 20-vector conformance suite |
| `proofs-verifier/` | Merkle and canary verifier, commit-reveal ledger verifier, Upworthy date filter, format sample |

## Lean 4 Scope

The Lean 4 modules in `trust-perimeter/lean/` prove three properties:
1. Accepted inputs pass non-biometric MIME, EU AI Act Art. 5(1)(f), and zero-PII checks.
2. Stripped out-of-schema fields and metadata key order do not change canonical output bytes.
3. Canonical JSON serialization has a left-inverse parser and binds payload digest, schema version, and policy hash.

The Lean 4 modules do not cover scoring formulas, model weights, or predictive accuracy.

## Verification

```bash
(cd trust-perimeter/lean && lake build && lake env lean AxiomCheck.lean)
python3 -m unittest trust-perimeter/gate/test_gate.py trust-perimeter/verifier-cli/test_verifier.py -v
(cd containment && python3 -m unittest discover -s release-signing/tests -v && python3 -m unittest discover -s runner/tests -v && python3 -m unittest discover -s conformance/tests -v)
python3 -m unittest discover -s proofs-verifier/merkle/tests -v
python3 -m unittest discover -s proofs-verifier/commit-reveal/tests -v
python3 -m unittest discover -s proofs-verifier/upworthy-filter/tests -v
python3 proofs-verifier/merkle/verify_batch.py proofs-verifier/samples/canary-format-sample
```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
