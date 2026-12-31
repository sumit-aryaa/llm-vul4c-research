# AI-assisted patch assessments (not human review)

**Reviewers: do not open the CSV before both human reviews are finished.**

`patch_review_CA.csv` holds AI-assisted verdicts for the nine patches of the first review packet (added in PR #19).

- It is not human review. Do not copy it into `reviewer_1.csv` or `reviewer_2.csv`, and do not count it in the agreement score. `scripts/review_patches.py` does not read it.
- Match rows by `patch_id`. The `item` numbers belong to the old packet and differ from the current one.
- The nine verdicts are the same as in PR #16, but the reasons were reworded and their "AI review" labels removed. PR #16 has the first version.
- Verdicts are spelled `realFix`, `breaksFunction` and `Unsure` here; the review sheets use `real_fix`, `breaks_function` and `unsure`.
