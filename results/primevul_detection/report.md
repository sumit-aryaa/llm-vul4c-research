# Detection on PrimeVul (held-out test split)

Generated 2026-12-27 01:32 UTC.

355 vulnerable/fixed function pairs; each model is asked about both versions with the same prompt as on Vul4C. Pairs that share a CVE or identical code with a Vul4C case are removed (counts in `manifest.json`). PrimeVul's labels are automatic, so a small share of them is wrong.

## Detection

| model | samples | valid_output_rate | accuracy | precision | recall | f1 | false_positive_rate | pair_accuracy | cwe_exact | cwe_family |
|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b-hf | 710 | 99.6% | 49.4% | 49.7% | 90.7% | 64.2% | 91.8% | 1.1% | 3.7% | 13.7% |
| qwen2.5-coder-1.5b-lora | 710 | 100.0% | 50.0% | - | 0.0% | - | 0.0% | 0.0% | - | - |

## 95% confidence intervals

| model | metric | interval | counts |
|---|---|---|---|
| qwen2.5-coder-1.5b-hf | valid_output_rate | 99.6% (98.8-99.9%) | 707/710 |
| qwen2.5-coder-1.5b-lora | valid_output_rate | 100.0% (99.5-100.0%) | 710/710 |
| qwen2.5-coder-1.5b-hf | accuracy | 49.4% (45.8-53.1%) | 351/710 |
| qwen2.5-coder-1.5b-lora | accuracy | 50.0% (46.3-53.7%) | 355/710 |
| qwen2.5-coder-1.5b-hf | recall | 90.7% (87.2-93.3%) | 322/355 |
| qwen2.5-coder-1.5b-lora | recall | 0.0% (0.0-1.1%) | 0/355 |
| qwen2.5-coder-1.5b-hf | false_positive_rate | 91.8% (88.5-94.2%) | 326/355 |
| qwen2.5-coder-1.5b-lora | false_positive_rate | 0.0% (0.0-1.1%) | 0/355 |
| qwen2.5-coder-1.5b-hf | pair_accuracy | 1.1% (0.4-2.9%) | 4/355 |
| qwen2.5-coder-1.5b-lora | pair_accuracy | 0.0% (0.0-1.1%) | 0/355 |
