# Engine ABI (`wetware.engine_abi/v1`)

Transport, envelope, isolation, and offline license contract between the host runner and a compiled `local-engine` binary or `wasm32-wasip2` module.

## Transports

1. Pipe mode (default for OCI and local runs): the host writes one canonical UTF-8 JSON request (max 16 MiB) to `stdin` and closes EOF. The engine writes one `wetware.output.v1` envelope to `stdout`. On error, the engine writes non-PII JSON diagnostics to `stderr` and echoes zero input text.
2. Mount mode (required for WASI): the host mounts `/work/in` (or `/in`) read-only with `input.json` and optional `license.json`, and mounts `/work/out` (or `/out`) writable for `output.json`. Invocation flags: `--in-file <path> --out-file <path>` plus optional `--license-file`, `--sign-key`, and `--envelope-mode flat|wrapped`.

Sockets, listening ports, IPC channels, and host paths outside these bindings are forbidden.

## Request (`wetware.engine_abi/v1`)

```json
{
  "abi_version": "wetware.engine_abi/v1",
  "run_id": "run-20261222-0001",
  "timestamp_utc": "2026-12-22T00:00:00Z",
  "input": {
    "schema_version": "wetware.input.v1",
    "record_id": "rec-20261222-0001",
    "product": "local-engine",
    "input_scope": "text_and_timing_only",
    "mime_type": "text/plain",
    "use_context": "creative_fatigue",
    "eu_ai_act_art5_1_f_attestation": {
      "workplace_or_hr_use": false,
      "education_or_student_use": false,
      "biometric_or_av_input": false
    },
    "events": [
      {
        "step_index": 0,
        "offset_ms": 0,
        "role": "creative_variant",
        "text": "Modular acoustic desk panels reduce open-room echo during focused work.",
        "frequency_cap": 1.0
      }
    ],
    "metadata": {
      "domain": "creative_fatigue",
      "format_tag": "static",
      "eval_split": "conformance"
    }
  }
}
```

- `run_id` and `timestamp_utc` come from the caller for repeatable output.
- `input` must pass `trust-perimeter/schemas/wetware-input-record.schema.json`.
- `input.metadata` allows only allowlisted non-personal keys and does not affect scored output.
- Duplicate JSON keys, `NaN`, `Infinity`, PII, non-text MIME types, biometric fields, and EU AI Act Art. 5(1)(f) workplace, HR, or education contexts must fail closed.

## Output (`wetware.output.v1`)

Output must pass `trust-perimeter/schemas/wetware-delivery-envelope.schema.json` with `product: "local-engine"`, `input_scope: "text_and_timing_only"`, `privacy_attestation: {"biometric_inputs": 0, "network_egress_bytes": 0, "pii_fields_ingested": 0}`, and `status` in `["NOMINAL", "DRIFT_DETECTED", "VERIFIED", "DEGRADED", "REJECTED"]`.

Numeric indices in `outcome` stay finite in `[0, 1]` rounded to 4 decimals with boundary integers encoded as `0` or `1` so RFC 8785 JCS and `sorted-keys-utf8-compact-json` produce identical SHA-256 digests.

Flat envelopes add `receipt_sha256` and `signature: {"alg": "ed25519", "key_id": "<16-hex>", "sig": "<86-char-b64url>"}`. Wrapped envelopes contain only `payload`, `receipt_sha256`, and `signature`.

## Host Isolation Controls

| Control | OCI / Docker | WASI |
| --- | --- | --- |
| Integrity | Pre-launch Ed25519 `RELEASE_MANIFEST.json` and SHA-256 check | Same pre-launch check on `.wasm` |
| Network | `--network=none`, `--ipc=none`, `seccomp.json` `EPERM` on socket syscalls | `-S inherit-network=n`, `-S allow-ip-name-lookup=n`, zero `wasi:sockets` |
| Filesystem | `--read-only`, `16m` `noexec` `/tmp`, explicit `/work/in:ro` and `/work/out:rw` | Preopened `/in` and `/out` only |
| Privileges | `--cap-drop=ALL`, `no-new-privileges:true`, `--user=65534:65534` | Unprivileged sandbox |
| Env | `LC_ALL=C`, `TZ=UTC`, `PYTHONHASHSEED=0`, `WETWARE_DETERMINISTIC=1`, `WETWARE_ENABLE_MEDIA_ADAPTER=0` | No `--inherit-env`; same allowlist |
| Bounds | `--pids-limit=64`, `--memory=256m`, `--cpus=1`, 30s timeout | `256m`, `-W threads=n`, `-W nan-canonicalization=y`, 30s timeout |

Submitting identical canonical input 100 times must yield 100 byte-identical outputs.

## Offline License (`wetware.license.v1`)

Offline licenses use flat signed JSON verified against a pinned Ed25519 public key with zero network calls:
`allowed_products`, `entitlement_id`, `expires_at_utc` (`null` for perpetual licenses), `issued_at_utc`, `licensee_hash`, `receipt_id`, `receipt_sha256`, `schema_version`, `signature`, `sku_id`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Valid `wetware.output.v1` envelope written |
| `10` | Input parse, schema, or ABI version error |
| `11` | Zero-PII or non-biometric violation |
| `12` | EU AI Act Art. 5(1)(f) excluded-use violation |
| `13` | Offline license verification failure |
| `20` | Internal engine error |
