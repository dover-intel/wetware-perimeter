# Upworthy Research Archive Filter

Clean-room filter for headline A/B extracts from the Upworthy Research Archive (CC-BY-4.0).

Attribution: Matias, J. N., Munger, K., Aubin Le Quere, M., & Ebersole, C. (2021). *The Upworthy Research Archive, a time series of 32,487 experiments in U.S. media.* Scientific Data, 8(1), 195. https://doi.org/10.1038/s41597-021-00934-7

Rules:
- Drop every row with `created_at` from `2013-06-25` through `2014-01-11` (inclusive, 2024 randomization erratum).
- Treat output as 2013 to 2015 U.S. editorial headline data, not live commercial ad data.
- Screen every retained row with the zero-PII gate before signing `MANIFEST.json`.

```bash
python3 proofs-verifier/upworthy-filter/upworthy_filter.py --input /path/to/upworthy_extract.csv --output-dir ./out/upworthy-baseline
python3 trust-perimeter/verifier-cli/wetware_verify.py verify ./out/upworthy-baseline/MANIFEST.json --public-key ./out/upworthy-baseline/public_key.pem
```
