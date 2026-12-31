# Why 33 cases fail calibration

Status on 28 Dec 2026, from the stored logs in `results/finetune_1.5b_base_vs_lora/calibration.jsonl` and native rebuilds outside Docker. **Update 29 Dec: the Docker check below passed for all five cases (`results/calibration_check/`), so they are usable with the repaired recipes.** **Update 30 Dec: seven of the ten recovered cases calibrate in Docker, so the usable set is 110.** The Qwen models were re-tested on it (`results/finetune_repaired/`). The older result folders use 103 cases.

## Summary

The 33 failures are not all benchmark faults, so do not report "33 of 136 Vul4C cases are broken".

| Group | Cases | Cause |
|---|---|---|
| Recipe or tool fault in Vul4C | 8 | Exploit name wrong (openjpeg, 5), sanitizer flags lost (bento4, 2; also the openjpeg 5), exploit not copied (libming CVE-2018-8964) |
| Our setup | 2 | Crash message not in our pattern list (libtiff CVE-2006-2025), no display in the container (ngiflib CVE-2018-10717) |
| Exploit side, not settled | 3 | libzip CVE-2017-14107, libtiff CVE-2017-7602, binutils CVE-2017-9040 |
| Human fix does not apply | 5 | See the table below |
| Human fix does not compile | 6 | See the table below |
| Human fix applied, crash or timeout remains | 9 | See the table below |

## Exploit side: the vulnerable build does not crash (13)

"Reproduced" means: rebuilt here with the fault repaired, the exploit gives a sanitizer error and the human fix removes it. The compiler was GCC 13, not the image's compiler.

| Case | Cause | Evidence |
|---|---|---|
| openjpeg CVE-2016-7445, CVE-2017-12982, CVE-2017-14039, CVE-2017-14041, CVE-2017-14151 | The recipe uses `../VUL4C/exploit`; the file is shipped as `exploit.ppm/.bmp/.tif/.pgx`. The log says "Unknown input file format". The sanitizer flags are lost too. | Reproduced, all 5 |
| bento4 CVE-2017-14639, CVE-2017-14646 | `vul4c compile` runs each line in a new shell, so `export CFLAGS=...` never reaches `cmake`. The build has no AddressSanitizer. | Reproduced, both. Without the flags the same input exits normally. |
| ngiflib CVE-2018-10717 | The viewer needs a display ("Error opening terminal: unknown"). The fixed viewer then loops until stopped. | Reproduced with SDL's dummy driver: no crash with the fix within the time limit |
| libtiff CVE-2006-2025 | The exploit works, but prints `AddressSanitizer CHECK failed`, which our crash patterns miss. This is also the expected output in the case's README. | Stored log |
| libming CVE-2018-8964 | Checkout copies only files named `exploit*`; the inputs are in `libming_poc/`. | Stored log ("can't seem to read the file"). Not rebuilt: it does not compile here. |
| libzip CVE-2017-14107 | Process "Killed". The README expects a failed 827 GB allocation. Probably a memory-limit or overcommit effect. | Not tested |
| libtiff CVE-2017-7602 | Timeout on the vulnerable build. The README expects a signed-overflow report. | Not tested |
| binutils CVE-2017-9040 | Same missed message as CVE-2006-2025, **and** the benchmark's fixed file does not compile. | Stored log |

## Fix side: the exploit works, the human fix does not pass (20)

| Case | What happens |
|---|---|
| audiofile CVE-2017-6830, CVE-2017-6834, CVE-2017-6836; binutils CVE-2017-9043 | A hunk of the benchmark's fix does not match the checkout |
| elfutils CVE-2017-7608 | Our file lookup finds no `linux-core-attach.c` in the checkout |
| binutils CVE-2017-15024, CVE-2017-9042; graphicsmagick CVE-2017-14649; jasper CVE-2016-9389, CVE-2016-9557; libjpeg CVE-2017-15232 | The fixed file does not compile in the checkout. Where the log shows it, the file uses names defined elsewhere (`JERR_BAD_PARAM`, `jas_ulong`, `number_expected`). |
| jasper CVE-2016-9398 | The assertion is gone, but an older undefined-shift report remains and counts as a crash |
| libtiff CVE-2017-7598 | The division by zero is gone, but the program then stops on a different assertion |
| jasper CVE-2016-8887, CVE-2016-9560; binutils CVE-2017-9038; graphicsmagick CVE-2017-14103; zziplib CVE-2017-5974 | Still crashes with the fix. Cause not yet known. |
| libming CVE-2016-9827; libtiff CVE-2016-10272 | Timeout with the fix. Cause not yet known. |

### Rule for crashes at a different place (decided 31 Dec 2026, before any DeepSeek run)

**Any crash on the exploit input counts as a failure, wherever it happens.** An input that still crashes the program is not safely handled, and the rule is the same for the human fix and for every model. The cost is known: jasper CVE-2016-9398, libtiff CVE-2017-7598 and openjpeg CVE-2017-14151 stay out, because another error remains after the human fix.

Effect on the stored 110-case results: for the four PC-2 models, 353 repairs still crash. The stored log gives a readable location for 148 of them. In 138 the location is the same; in the other 10 it moved by one to six lines within the same file with the same error type, so it is the same bug in shifted code. None of these 148 would change under a location-based rule. The other 205 logs do not contain a readable location, so they were not checked.

From now on the crash type and location are saved with each result (`logs.crash`), so another rule can be scored later without running Docker again.

## Effect on existing results

- The lost flags also affect six **usable** cases: bento4 CVE-2017-14638, CVE-2017-14640, CVE-2017-14642, CVE-2017-14643, jasper CVE-2017-6850 and libjpeg CVE-2018-19664. They crash without the sanitizer, but a patch that leaves silent memory damage could pass. Two model patches pass there, both for CVE-2017-14642 (7B and LoRA). Rebuilt here with AddressSanitizer, both still stop the exploit.
- No stored model result marked `no_crash` contains a sanitizer stack trace, so we found no success caused by the missed message.
- imageworsener CVE-2017-8326 is usable, but both of its runs end in "Killed". Check it by hand.

## What the Vul4C paper says

The benchmark section describes running the exploits on the rebuilt vulnerable programs. We found no statement that they were also run on the human-fixed programs. The tool has a `vul4c validate` command that does both, so ask the authors before claiming that they did not.

## Docker check (five cases)

`config/calibration_check.json` uses `scripts/repair_exploit_recipes.py` and two more crash patterns. It runs only the sanity models: no GPU, no API key. The old configs do not use the repaired recipes, so their results stay as they are.

```bash
git pull
python3 pipeline/run_experiment.py --config config/calibration_check.json --benchmark-root /path/to/Vul4C-Benchmark --stage all
```

Result (29 Dec 2026, `vul4c/vul4c:4.0`): all five calibrate. Oracle blocks the exploit in 5 of 5, identity in 0 of 5. For libming CVE-2018-8964 this also confirms the choice of input file (`decompileDELETE`).

The other five cases (30 Dec, `results/finetune_repaired/*/calibration.jsonl`):

| Case | Docker result |
|---|---|
| openjpeg CVE-2016-7445, bento4 CVE-2017-14639 | Calibrate |
| openjpeg CVE-2017-12982 | The vulnerable run is "Killed" after 16 s. The exploit asks for 406 GB, so a higher memory limit would not help |
| openjpeg CVE-2017-14039 | The exploit now crashes the vulnerable build, but our lookup finds two files named `j2k.c` and does not apply the fix. This is our fault, not the benchmark's (fixed, see below) |
| openjpeg CVE-2017-14151 | With the fix, a different error remains (signed overflow in `t1.c:2042`) and counts as a crash. The native rebuild used AddressSanitizer only, so it did not show this |

The six older cases that had lost their sanitizer flags were also re-tested. No model result on them changed.

### Two corrections to re-check (30 Dec, not run in Docker yet)

- **Same file name in several folders:** the runner now takes the one file whose content equals the benchmark's original, and still refuses if none or several match. For CVE-2017-14039 that is `src/lib/openjp2/j2k.c`.
- **Huge allocations:** openjpeg CVE-2017-12982 (406 GB) and libzip CVE-2017-14107 (827 GB) should end in "AddressSanitizer failed to allocate". In our container they are killed first. The recipe now sets AddressSanitizer's own limit (4 GB), and "hard rss limit exhausted" counts as a crash. Tested outside Docker with a small program only.

```bash
python3 pipeline/run_experiment.py --config config/calibration_check.json --benchmark-root /path/to/Vul4C-Benchmark --stage all --cases openjpeg/CVE-2017-14039 openjpeg/CVE-2017-12982 libzip/CVE-2017-14107
```

If all three calibrate, the usable set is 113. The Qwen models must then be re-tested on these three.
