#!/usr/bin/env python3
"""Verifiable Public Empirical Scorecard computed solely from verified Commit-Reveal pairs.

Computes precision, recall, F1, accuracy, Brier score, Brier Skill Score (BSS)
against climatology baseline, and lead-time gain (hours ahead of lagging
threshold alerts) across overall, per-domain, and per-source slices.

Emits a signed `wetware.output.v1` `SCORECARD.json` (`product: "drift-sentinel-feed"`,
`cohort_region: "EU_UK_PUBLIC_ARCHIVE"`) and human-readable `SCORECARD.md`.
Reveals 0% of underlying scoring formulas or internal model weights.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

COMMIT_REVEAL_DIR = Path(__file__).resolve().parent
MERKLE_DIR = COMMIT_REVEAL_DIR.parent / "merkle"
if str(MERKLE_DIR) not in sys.path:
    sys.path.insert(0, str(MERKLE_DIR))
if str(COMMIT_REVEAL_DIR) not in sys.path:
    sys.path.insert(0, str(COMMIT_REVEAL_DIR))

from canonical import sanitize_canonical_numbers
from crypto import sign_flat_envelope
from ledger import parse_utc, read_ledger, verify_ledger_entries
from schemas import DEFAULT_PRIVACY_ATTESTATION, OUTPUT_RECEIPT_SCHEMA_VERSION


def compute_slice_metrics(pairs: list[tuple[dict[str, Any], dict[str, Any]]]) -> dict[str, Any]:
    """Compute exact classification, Brier calibration, and lead-time metrics on (commit, reveal) pairs."""
    n = len(pairs)
    if n == 0:
        return {
            "count": 0,
            "tp": 0,
            "fp": 0,
            "tn": 0,
            "fn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "accuracy": 0.0,
            "brier_score": 0.0,
            "baseline_brier_climatology": 0.0,
            "brier_skill_score": 0.0,
            "lead_time_gain_hours": {"sample_count": 0, "mean": 0.0, "median": 0.0, "min": 0.0, "max": 0.0},
        }

    tp = fp = tn = fn = 0
    brier_terms: list[float] = []
    outcomes_bin: list[float] = []
    lead_gains: list[float] = []

    for commit, reveal in pairs:
        pred = reveal["revealed_prediction"]
        obs = reveal["observed_outcome"]

        y_hat = bool(pred["predicted_label"])
        p_hat = float(pred["predicted_probability"])
        y_true = bool(obs["observed_label"])

        if y_hat and y_true:
            tp += 1
        elif y_hat and not y_true:
            fp += 1
        elif not y_hat and not y_true:
            tn += 1
        else:
            fn += 1

        y_num = 1.0 if y_true else 0.0
        outcomes_bin.append(y_num)
        brier_terms.append((p_hat - y_num) ** 2)

        # Lead-time gain: hours earlier Wetware committed a true positive alert
        # before the lagging baseline KPI threshold alert fired.
        if y_hat and y_true and obs.get("baseline_alert_utc"):
            commit_dt = parse_utc(commit["timestamp_utc"])
            baseline_dt = parse_utc(obs["baseline_alert_utc"])
            gain_hours = (baseline_dt - commit_dt).total_seconds() / 3600.0
            lead_gains.append(round(gain_hours, 2))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / n
    brier = sum(brier_terms) / n
    base_rate = sum(outcomes_bin) / n
    brier_clim = sum((base_rate - y) ** 2 for y in outcomes_bin) / n
    bss = (1.0 - (brier / brier_clim)) if brier_clim > 0 else 0.0

    if lead_gains:
        lt_stats = {
            "sample_count": len(lead_gains),
            "mean": round(statistics.mean(lead_gains), 2),
            "median": round(statistics.median(lead_gains), 2),
            "min": round(min(lead_gains), 2),
            "max": round(max(lead_gains), 2),
        }
    else:
        lt_stats = {"sample_count": 0, "mean": 0.0, "median": 0.0, "min": 0.0, "max": 0.0}

    return {
        "count": n,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "brier_score": round(brier, 4),
        "baseline_brier_climatology": round(brier_clim, 4),
        "brier_skill_score": round(bss, 4),
        "lead_time_gain_hours": lt_stats,
    }


def score_verified_ledger(
    *,
    ledger_path: Path,
    public_key_source: bytes | str | Path,
    private_key_source: bytes | str | Path | None = None,
    run_id: str = "wetware-track-record-v0.1-demo",
    timestamp_utc: str = "2026-12-22T23:20:00Z",
) -> dict[str, Any]:
    """Verify a commit-reveal ledger and generate the verifiable empirical scorecard."""
    entries = read_ledger(ledger_path)
    verification = verify_ledger_entries(entries, public_key_source)
    if not verification["verified"]:
        raise ValueError(f"Ledger failed verification; refusing to score: {verification['errors']}")

    commits_by_id: dict[str, dict[str, Any]] = {}
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for e in entries:
        if e["entry_type"] == "commit":
            commits_by_id[e["prediction_id"]] = e
        elif e["entry_type"] == "reveal":
            pairs.append((commits_by_id[e["prediction_id"]], e))

    by_domain: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    by_adapter: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    for c, r in pairs:
        by_domain[c["domain"]].append((c, r))
        by_adapter[c["source_adapter"]].append((c, r))

    overall = compute_slice_metrics(pairs)
    domain_metrics = {dom: compute_slice_metrics(ps) for dom, ps in sorted(by_domain.items())}
    adapter_metrics = {src: compute_slice_metrics(ps) for src, ps in sorted(by_adapter.items())}

    # Aligns with live wetware.doverintel.com `drift-sentinel-feed` receipt structure
    scorecard_payload: dict[str, Any] = {
        "schema_version": OUTPUT_RECEIPT_SCHEMA_VERSION,
        "product": "drift-sentinel-feed",
        "run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "cohort_region": "EU_UK_PUBLIC_ARCHIVE",
        "privacy_attestation": dict(DEFAULT_PRIVACY_ATTESTATION),
        "record_count": len(pairs),
        "status": "VERIFIED",
        "outcome": {
            "ledger_verified": True,
            "ledger_entry_count": verification["entry_count"],
            "committed_predictions": verification["commit_count"],
            "revealed_and_scored": len(pairs),
            "entry_hash": verification["entry_hash"],
            "merkle_root": verification["merkle_root"],
            "key_id": verification["key_id"],
            "proprietary_formula_disclosed": False,
            "overall_metrics": overall,
            "by_domain": domain_metrics,
            "by_source_adapter": adapter_metrics,
        },
    }

    scorecard_payload = sanitize_canonical_numbers(scorecard_payload)
    if private_key_source is not None:
        return sign_flat_envelope(scorecard_payload, private_key_source)
    return scorecard_payload


def render_scorecard_markdown(scorecard: dict[str, Any]) -> str:
    """Render concise human-readable Markdown empirical track-record report."""
    out = scorecard["outcome"]
    ov = out["overall_metrics"]
    lt = ov["lead_time_gain_hours"]

    lines = [
        "# Wetware Commit-Reveal Scorecard",
        "",
        "Each scored prediction was committed as a salted SHA-256 hash before its outcome window closed and linked into an Ed25519-signed hash chain.",
        "",
        "## Ledger Proof",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Run ID | `{scorecard['run_id']}` |",
        f"| Cohort Region | `{scorecard['cohort_region']}` |",
        f"| Verified Ledger Entries | `{out['ledger_entry_count']}` (`{out['committed_predictions']}` commits + `{out['revealed_and_scored']}` reveals) |",
        f"| Ledger Merkle Root | `{out['merkle_root']}` |",
        f"| Tip Entry Hash | `{out['entry_hash']}` |",
        f"| Key ID | `{out['key_id']}` (`ed25519`) |",
        f"| Receipt SHA-256 | `{scorecard.get('receipt_sha256', 'unsigned')}` |",
        "",
        "## Overall Empirical Performance",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Scored Predictions | {ov['count']} (TP={ov['tp']}, FP={ov['fp']}, TN={ov['tn']}, FN={ov['fn']}) |",
        f"| Precision | {ov['precision']:.4f} |",
        f"| Recall | {ov['recall']:.4f} |",
        f"| F1 Score | {ov['f1']:.4f} |",
        f"| Accuracy | {ov['accuracy']:.4f} |",
        f"| Brier Score (lower is better) | {ov['brier_score']:.4f} |",
        f"| Climatology Baseline Brier | {ov['baseline_brier_climatology']:.4f} |",
        f"| Brier Skill Score (BSS) | {ov['brier_skill_score']:.4f} |",
        f"| Lead-Time Gain vs Lagging Alert (mean / median) | {lt['mean']}h / {lt['median']}h (min {lt['min']}h, max {lt['max']}h; n={lt['sample_count']}) |",
        "",
        "## Breakdown by Wetware Domain",
        "",
        "| Domain | N | TP/FP/TN/FN | Precision | Recall | Brier | BSS | Mean Lead-Time Gain |",
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for dom, m in out["by_domain"].items():
        dlt = m["lead_time_gain_hours"]
        lines.append(
            f"| `{dom}` | {m['count']} | {m['tp']}/{m['fp']}/{m['tn']}/{m['fn']} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | {m['brier_score']:.4f} | "
            f"{m['brier_skill_score']:.4f} | {dlt['mean']}h |"
        )

    lines.extend(
        [
            "",
            "## Breakdown by Public Non-Personal Source Adapter",
            "",
            "| Public Source Adapter | N | Precision | Recall | Brier | Mean Lead-Time Gain |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for src, m in out["by_source_adapter"].items():
        slt = m["lead_time_gain_hours"]
        lines.append(
            f"| `{src}` | {m['count']} | {m['precision']:.4f} | {m['recall']:.4f} | "
            f"{m['brier_score']:.4f} | {slt['mean']}h |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score verified Wetware Commit-Reveal Ledger")
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--private-key", type=Path, default=None, help="Optional Ed25519 key to sign SCORECARD.json")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    args = parser.parse_args(argv)

    card = score_verified_ledger(
        ledger_path=args.ledger,
        public_key_source=args.public_key,
        private_key_source=args.private_key,
    )
    rendered_json = json.dumps(card, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered_json, encoding="utf-8")
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(render_scorecard_markdown(card), encoding="utf-8")
    print(rendered_json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
