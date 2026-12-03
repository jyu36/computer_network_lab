# Week 3 maintenance study: Attempts 01, 02 and 05

`controllers.json` selects the three final runtime versions, each already carrying
blocking and movement. Their historical paths are unchanged. `baselines/` contains
byte-for-byte copies of the committed initial controllers for structure comparison;
this excludes unrelated working-tree edits. Hashes pin all four historical stages
per attempt. This folder is researcher material, not an implementation workspace.

Run instructions: `../../controller_simplification/UBUNTU_EVALUATION.md`.

## Next experiment

1. Evaluate the three current runtime controllers on identical regression and
   history suites. Preserve the results, sources and hashes as the starting record.
2. Create a separate simplified copy of each runtime controller using the same
   behavior-preserving simplification requirement and matched agent settings.
   Evaluate immediately before adding capabilities. A pass means preservation
   on these traces, not general equivalence. Preserve the first AI output before
   any repair and record any repair effort separately.
3. If the research question includes whether simplification HELPS maintenance,
   retain the corresponding unsimplified branch too. This gives three paired
   originals/simplifications, six branches total. Give all branches the same next
   requirements in the same order. Simplifying all three without retaining a
   control branch supports a descriptive study, but not a clean attribution of
   later outcomes to simplification.
4. Predefine a short sequence of code-maintenance tasks, for example directed
   exceptions, then source quarantine with explicit precedence, then a specified
   policy revision. Freeze API and expected semantics before implementation.
   Do not change requirements selectively to make a particular controller fail.
5. After EVERY code task, run existing regressions plus applicable new sequences.
   Save first-pass output and results. Record repair rounds under the same cap
   for all branches; preserve failing outputs. Use matched fresh contexts if
   continuing the prior fresh-context protocol, carrying the current code and
   accumulated specification forward. Do not let test outcomes silently choose
   different prompts or different repair budgets for different branches.
6. Report correctness over successive changes, regression types, repair effort,
   and structural growth. Test-runtime measurements describe evaluation cost,
   not controller throughput or the agent's coding speed. If all pass, that is
   still a finding for the specified scope; a failure is not required for success.

The existing long event histories change network state without AI code edits.
The successive tasks in steps 2-5 change controller source. Track both separately.
Use the six proposed exception/quarantine histories in `../history_sequences/README.md`
after the corresponding capabilities are implemented.

Keep tokens, agent elapsed time, model settings and actual repair counts when
available. Leave unavailable data blank. Run duration cannot reconstruct them.
