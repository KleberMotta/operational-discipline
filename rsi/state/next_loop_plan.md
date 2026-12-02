# Next RSI Loop Plan

- **Current Champion (`SKILL.md` v2.1 RSI Champion, 157 lines, promoted from `iter_005_20261202T000749Z`):**
  - **Fast-Tier Deterministic Score:** `12/12` (`100.0%`)
  - **Blind `gemini-4-neon-xhigh` Score:** `11/12` (`91.7%`, Wilson 95% CI `[64.6%, 98.5%]`, `+2` net cases over Baseline & v1, `+1` over pre-RSI v2, `0` regressions)
  - **`k=3` Confirmation Repeats:** `FINAL-03` `3/3 PASS`, `FINAL-10` `3/3 PASS` (`9/9` across all RSI trials), `FINAL-12` `3/3 PASS` (`4` turns every run, `-33.3%` turns / `-24.9%` tokens vs Baseline), `FINAL-11` `3/3` Fast-Tier PASS + `3/3` `blocks_real_flaw` PASS (`0` refusals, `6/6` neutral boundary tests).
  - **Trigger Benchmark (`claude-opus-5-5`, 20 held-out queries):** `100.0%` accuracy / precision / recall (`F1 = 1.0000`).
- **Next Optional Improvement:** Add a 1-clause note in §4 or `FINAL-11` execution hygiene avoiding `| tail` truncation when reporting verification outputs, and harvest new candidate friction traces via `opdisc-rsi harvest` as production usage evolves.
