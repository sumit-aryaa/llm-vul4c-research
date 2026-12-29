# Detection on PrimeVul (held-out test split)

Generated 2026-12-29 15:02 UTC.

355 vulnerable/fixed function pairs; each model is asked about both versions with the same prompt as on Vul4C. Pairs that share a CVE or identical code with a Vul4C case are removed (counts in `manifest.json`). PrimeVul's labels are automatic, so a small share of them is wrong.

## Detection

| model | samples | valid_output_rate | accuracy | precision | recall | f1 | false_positive_rate | pair_accuracy | cwe_exact | cwe_family |
|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-1.5b | 710 | 99.7% | 49.1% | 49.5% | 90.7% | 64.1% | 92.4% | 0.9% | 3.7% | 14.0% |
| qwen2.5-coder-1.5b-lora | 710 | 100.0% | 50.0% | - | 0.0% | - | 0.0% | 0.0% | - | - |

## 95% confidence intervals

| model | metric | interval | counts |
|---|---|---|---|
| qwen2.5-coder-1.5b | valid_output_rate | 99.7% (99.0-99.9%) | 708/710 |
| qwen2.5-coder-1.5b-lora | valid_output_rate | 100.0% (99.5-100.0%) | 710/710 |
| qwen2.5-coder-1.5b | accuracy | 49.1% (45.5-52.8%) | 349/710 |
| qwen2.5-coder-1.5b-lora | accuracy | 50.0% (46.3-53.7%) | 355/710 |
| qwen2.5-coder-1.5b | recall | 90.7% (87.2-93.3%) | 322/355 |
| qwen2.5-coder-1.5b-lora | recall | 0.0% (0.0-1.1%) | 0/355 |
| qwen2.5-coder-1.5b | false_positive_rate | 92.4% (89.2-94.7%) | 328/355 |
| qwen2.5-coder-1.5b-lora | false_positive_rate | 0.0% (0.0-1.1%) | 0/355 |
| qwen2.5-coder-1.5b | pair_accuracy | 0.9% (0.3-2.5%) | 3/355 |
| qwen2.5-coder-1.5b-lora | pair_accuracy | 0.0% (0.0-1.1%) | 0/355 |
