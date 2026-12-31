# How to review the patches

18 patches, about 10 to 15 minutes each. Work alone.

## Rules

- No AI tool: not for the verdict, the reason or an explanation of the code. Documentation, NVD and web search are fine.
- Do not discuss items until both reviewers have finished.
- Do not open `sources.json`, the other reviewer's sheet or pull request, or anything in `notes/` or `supplementary/`.
- If you have already seen someone's (or an AI's) verdict on an item, still review it, and start your reason with `[seen before]`. The paper must report this.

## Set up (once)

1. Open `results/patch_review/review_packet.md` on GitHub and keep it open.
2. Open your own sheet: `reviewer_1.csv` or `reviewer_2.csv`. Click the download icon ("Download raw file").
3. Open the downloaded file in Excel or Google Sheets. Do not change the columns `item`, `patch_id` or `case`, and do not add or delete rows.

## For each item

1. **Read the bug.** Open the NVD link. Write down for yourself: what goes wrong (for example "reads past the end of a buffer"), and which value causes it.
2. **Find it in the code.** Open "Original vulnerable code around the change". Find the line that does the dangerous thing. If the code shown is too short, open the project's source file.
3. **Read the model's patch.** `-` lines were removed, `+` lines were added. Say in one sentence what changed.
4. **Ask: is the dangerous line now safe?** Take the bad value from step 1 and follow it through the patched code. Does it still reach the dangerous line? Check the edges too: zero, negative, exactly at the limit, one past it.
5. **Ask: does normal input still work?** Take an ordinary valid file and follow it the same way. Is it refused? Was code deleted that valid files need, such as clean-up, a warning or a feature?
6. **Only now open "The developers' own fix".** Compare. A different fix can still be right. Look for a case that the developers handle and the patch does not.
7. **Look at the test line.** "Worse than with the developers' fix" is strong evidence of breakage. Passing tests are not proof, because the tests may not touch this code.
8. **Choose the verdict** with the table below.
9. **Write one sentence** that names the line or value that decided it.
10. **Save** and go to the next item. Take a break after about six.

| Step 4: danger gone? | Step 5: valid input works? | Verdict |
|---|---|---|
| Yes | Yes | `real_fix` |
| Yes | No | `breaks_function` |
| No, the bug can still happen another way | Either | `unsure`, reason starts with `bug remains:` |
| Cannot tell | Either | `unsure`, say what you could not check |

Type the verdict exactly as written, in lower case.

## Example (made up, not in the packet)

```diff
-    copy(buf, src, n);
+    if (n > 10) return;
+    copy(buf, src, n);
```

`buf` holds 64 bytes. The overflow is gone, but valid inputs of 11 to 64 bytes are now dropped. Verdict: `breaks_function`. Reason: "Returns when n > 10, but buf holds 64 bytes, so valid inputs of 11 to 64 are lost."

## Hand in

1. Check that all 18 rows have a verdict and a reason.
2. Save as CSV with the same file name (`reviewer_1.csv` or `reviewer_2.csv`).
3. Tell the other reviewer only "I have finished". **Wait until both have finished before uploading.**
4. On GitHub, open the folder `results/patch_review`, choose "Add file", then "Upload files", and add your CSV.
5. Choose "Create a new branch for this commit and start a pull request", then "Propose changes" and "Create pull request".

## Afterwards, together

1. Once both sheets are merged, run `python3 scripts/review_patches.py import`. It reports how often you agreed and writes the disagreements to `final.csv`.
2. For each disagreement, both explain their reason, then agree on one verdict and fill in `verdict` and `reason` in `final.csv`. If you cannot agree, ask a third person.
3. Do not change your original sheets. The agreement score must come from the independent answers.
4. Run the import again and commit `final.csv` and `verdicts.json`.
