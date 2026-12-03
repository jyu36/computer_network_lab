# Evaluate Week 3 Attempts 01, 02 and 05 on Ubuntu

The wrapper evaluates the accumulated blocking + movement + runtime versions:

- `week_three/PASS_attempt_01/runtime/controller.py`
- `week_three/PASS_attempt_02/runtime/controller.py`
- `week_three/PASS_attempt_05/runtime/controller.py`

Selection and hashes live in `network_validation/maintenance_evaluation/controllers.json`.
The earlier Ryu/Attempt 01 simplification comparison is a separate experiment.
The wrapper verifies input hashes,
records code metrics before/after the feature task, runs each controller
sequentially, and saves CSV/JSON reports, terminal logs and packet/flow evidence.
It stops on execution or evidence errors. Assertion failures are recorded and
the next controller is still evaluated. No controller code is changed.

## Run

First upload the current Mac changes using the Git workflow, then in Ubuntu:

```bash
cd ~/sdn-project/computer_network_lab
git pull --ff-only
source ~/sdn-project/.venv/bin/activate
python3 controller_simplification/evaluate_maintenance.py --static-only
python3 controller_simplification/evaluate_maintenance.py \
  --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager"
```

Run the wrapper as your ordinary user: it requests sudo for network experiments.
Exit manual Mininet and stop manual Ryu first. If stale Mininet state remains
and no other experiment is running, use `sudo mn -c` before starting.

Default: the existing nine regression cases and six history cases, one small
three-host topology, three controllers, one repetition: 45 case executions.
Each case gets a fresh network/controller; actions within a history share state.
The history observations alone impose at least 12.6 minutes of one-second waits
across three controllers, plus warmup, capture, setup and other tests. This is a
pilot that preserves assertions, not a claim of a fast complete evaluation.

A shorter initial run is `--mode regression` (27 case executions). Later use
`--mode history` (18) for the new histories. These create separate reports.
Default `--mode both` combines both in one report. To plan without Linux, add
`--plan`. To run only code metrics, use `--static-only`.

After the initial small run, repeat the same command with
`--configuration single_switch_3_hosts --configuration two_switches_4_hosts`.
For less noisy test-duration comparisons, add `--repetitions 3` only after the
first run is healthy; this triples work. Keep the VM resources and background
load stable. Do not run multiple wrapper copies on the same VM.

## Reports

The command prints a unique output directory under
`controller_simplification/results/maintenance_TIMESTAMP/`. It is ignored by Git.
Copy this directory back to the Mac to preserve evidence and inspect it.

| File | Contents |
|---|---|
| `report.txt` | Compact comparison for reading in the terminal |
| `comparison.csv` / `comparison.json` | One row per controller: structure, correctness counts, completeness, timing and table-check totals |
| `cases.csv` | One row per topology/case/repetition, including failures and stage timing |
| `trajectory.csv` | Structural counts at baseline, blocking, movement and runtime for each attempt |
| `structure.csv` | Code metrics, available even without network execution |
| `functions.csv` | Function names, paths, start/end line numbers and spans before/after features |
| `plan.json` | Selected controllers, hashes, fixtures, suites and intended case count |
| `launches.json` | Actual runner exits, wall time and evidence errors |
| `CONTROLLER/SUITE_REPETITION/` | Terminal log and original runner evidence |

To inspect a run, substitute its printed directory:

```bash
cat controller_simplification/results/maintenance_TIMESTAMP/report.txt
```

Do not type `maintenance_TIMESTAMP` literally; copy the directory printed by
your run. `evaluation_status` is PASS only when all planned cases for that
controller are recorded as passing. A partial batch is not an all-pass result.

## What the measurements mean

- `physical_lines`: entire source file, including blanks, comments and docstrings.
- `nonblank_noncomment_lines`: excludes blank lines and lines starting with `#`;
  includes docstrings and inline comments. It is not executable-statement count.
- `baseline_*`: frozen generated baseline before the blocking -> movement -> runtime trajectory.
  `delta_*`: feature output minus that exact baseline.
- Function count includes methods and nested functions; class count includes all
  classes. `if_statements` includes each `elif` as an AST `If`. Ternary expressions
  are counted separately. Loops count `for`/`async for`/`while`, not comprehensions.
- `exception_handlers` counts except clauses; `boolean_operators` counts `and`/`or`
  connectors. These are descriptive counts, not a cyclomatic complexity metric.
- `longest_function_lines` and `functions.csv` measure definition-to-end spans,
  including docstrings/comments/blanks inside a function. Counts do not establish
  that fewer functions, shorter files or fewer conditions are better designs.
- `launch_wall_seconds`: total elapsed time for all runner processes for that
  controller. Includes harness setup, captures, waiting, snapshots and cleanup.
  Compare only the same suites/topologies/repetitions; failed cases may finish
  early. This is not packet latency, controller throughput or AI writing time.
- `median_case_seconds`: median total duration across the selected cases and
  repetitions. For performance comparisons use matching case IDs in `cases.csv`,
  rather than treating different cases as repetitions of one measurement.
- `startup_seconds`, `scenario_seconds`, `cleanup_seconds`: totals across cases;
  the same fields in `cases.csv` give individual timings. Scenario time includes
  capture and inspection overhead as well as the actual test actions.
- PASS/FAIL/ERROR/NOT_RUN stay distinct. `tables_inconclusive` records supported
  packet tests whose forwarding-table analysis could not resolve every branch;
  PASS does not make these table checks verified.

A useful finding is not merely "all passed". Report which histories and policy
interactions were exercised, whether any stage regressed, how code grew, and
where test time went. If all three pass these traces, that bounds the evidence:
no demonstrated correctness difference on this evaluation. It does not establish
equal maintainability or that refactoring helped. Additional matched code-edit
steps and first-pass/repair measurements are needed for those conclusions.

Actual AI elapsed time, token usage and repair counts cannot be reconstructed
from test runtime. Record them separately during future maintenance tasks; do
not fill unavailable values with zero.

The baseline copies are pinned to the committed Week 3 sources. An unrelated
working-tree edit to Attempt 01's initial baseline is excluded; its runtime
controller remains the evaluated version. `trajectory.csv` records structure
across four saved stages, but only the final runtime controllers are executed
by this command. Do not apply the runtime suite to earlier stages lacking it.

For future simplified outputs, create a separate controller manifest with distinct
labels, paths and hashes, then pass `--manifest PATH`. Do not overwrite the
current manifest or the three historical controllers. The current reports remain
a record of the three existing runtime controllers.
