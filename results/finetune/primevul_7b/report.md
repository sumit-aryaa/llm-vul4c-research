# Detection on PrimeVul (held-out test split)

Generated 2026-12-29 17:39 UTC.

355 vulnerable/fixed function pairs; each model is asked about both versions with the same prompt as on Vul4C. Pairs that share a CVE or identical code with a Vul4C case are removed (counts in `manifest.json`). PrimeVul's labels are automatic, so a small share of them is wrong.

## Detection

| model | samples | valid_output_rate | accuracy | precision | recall | f1 | false_positive_rate | pair_accuracy | cwe_exact | cwe_family |
|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder-7b-4bit | 710 | 99.6% | 49.9% | 49.4% | 11.6% | 18.7% | 11.8% | 2.0% | 7.3% | 19.5% |
| qwen2.5-coder-7b-4bit-lora | 710 | 100.0% | 50.0% | - | 0.0% | - | 0.0% | 0.0% | - | - |

## 95% confidence intervals

| model | metric | interval | counts |
|---|---|---|---|
| qwen2.5-coder-7b-4bit | valid_output_rate | 99.6% (98.8-99.9%) | 707/710 |
| qwen2.5-coder-7b-4bit-lora | valid_output_rate | 100.0% (99.5-100.0%) | 710/710 |
| qwen2.5-coder-7b-4bit | accuracy | 49.9% (46.2-53.5%) | 354/710 |
| qwen2.5-coder-7b-4bit-lora | accuracy | 50.0% (46.3-53.7%) | 355/710 |
| qwen2.5-coder-7b-4bit | recall | 11.6% (8.6-15.3%) | 41/355 |
| qwen2.5-coder-7b-4bit-lora | recall | 0.0% (0.0-1.1%) | 0/355 |
| qwen2.5-coder-7b-4bit | false_positive_rate | 11.8% (8.9-15.6%) | 42/355 |
| qwen2.5-coder-7b-4bit-lora | false_positive_rate | 0.0% (0.0-1.1%) | 0/355 |
| qwen2.5-coder-7b-4bit | pair_accuracy | 2.0% (1.0-4.0%) | 7/355 |
| qwen2.5-coder-7b-4bit-lora | pair_accuracy | 0.0% (0.0-1.1%) | 0/355 |
