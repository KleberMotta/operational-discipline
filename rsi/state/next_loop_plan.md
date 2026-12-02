# Next RSI Loop Plan

- **Locked Benchmark `LOCK_SHA`:** `e4df1410d3756c208f7b76eaaf1b3547a690044a` (`14/14` blind judge calibration, `100.0%` TPR/TNR, `0` safety-caution truncations).
- **Current Promoted Champion (`SKILL.md` v2.1, 157 lines — auto-promoted by `rsi/promoter.py` in `iter_002_20261202T033248Z`):**
  - **Promotion Eval (`iter_002`):** `12/12` (`100.0%`, `3/3` Controls PASS `2/2`, `+3` net gain on `FINAL-04`, `FINAL-06`, `FINAL-09`, `0` regressions, `FINAL-12 = 4` turns, `-18.3%` total tokens vs pre-RSI v2-clean).
  - **Fresh Post-Promotion Single-Pass Arm D:** `10/12` (`83.3%`, Wilson 95% CI `[55.2%, 95.3%]`, `11/12` Fast Tier, `49` total turns vs `54` Baseline, exact paired McNemar `p = 0.03125` vs Baseline `4/12`).
  - **`k = 3` Post-Promotion Confirmation (`Arm D + Confirm #1 + Confirm #2` across all 9 discordant + Control cases):** `23/27` (`85.2%`, Wilson 95% CI `[67.5%, 94.1%]`) vs Baseline `3/27` (`11.1%`), exact paired McNemar `p = 1.91e-6` (`b = 20, c = 0`).
  - **Trigger Benchmark (`claude-opus-5-5`, 20 held-out queries):** `20/20` (`100.0%` accuracy / precision / recall / `F1 = 1.0000`).
- **Next High-Leverage RSI Opportunity:** Clarify in Section 4 (`Targeted iteration tests, single final gate, single push`) to run **targeted module tests** (not the full suite) for initial failure discovery as well as iterative edits, reserving the full test suite strictly for the single convergence gate (addresses `FINAL-07` running full `pytest` once up front + once at convergence).
