# NetPlumber snapshot adapter trial

The controllers are unchanged. This trial adds a snapshot exporter to the existing harness, a restricted translator, an offline NetPlumber runner, and negative controls. It uses the external FaVe checkout built on Ubuntu; it does not vendor or replace the verifier.

## Status

The user demonstrated that the Ubuntu engine passes 107 built-in checks, the supplied loop example, and a small block/unblock example after two documented local fixes (C++17 build flag and array-word-width padding mask). The user then ran all seven actual-engine adapter controls and original Attempt 01 on a three-host Mininet network: six block/unblock snapshots, 36 endpoint checks, all PASS. This validates that initial trial, not the full scenario collection. The new scenario-runner integration has local tests; its Ubuntu results are **not yet validated**.

## Recommended GitHub workflow and first real controller run

On Ubuntu, update the existing project checkout, then run the starter:

```bash
cd ~/sdn-project/computer_network_lab
git pull --ff-only
bash network_validation/run_netplumber_scenarios.sh
```

This runs the existing nine development cases plus the six history cases, using original Attempt 01 and the three-host configuration. Each case starts a fresh controller/network; actions inside a case retain state. The script first runs the adapter/scenario checks, including seven actual-engine controls. All must pass with zero skips.

The runner's `--oracle netplumber` mode executes the existing policy/movement/runtime scenario functions and original history JSON. It captures after learning, caching traffic, policy replacement, host movement, invalid request rejection and observations. Observations still send the original scenario traffic to exercise reactive behavior, but packet captures/counts and the old concrete table interpreter do not supply forwarding verdicts. Each selected snapshot is checked across all directed endpoint MAC pairs by the external engine, and its report is linked into the existing per-case `result.json` and summary.

The complete run preserves API status/rejection assertions, synchronization acknowledgments and learning-readiness checks. These are separately identified in the report and are not described as data-plane proofs. For base cases, cached counter increments, actual ARP/ICMP replies, and controller Packet-Out flooding are explicitly unverified; the case cannot receive a complete PASS while these required properties remain unverified. Supported reachability checks still appear in its report.

Use `bash network_validation/run_netplumber_trial.sh` only for the smaller original six-checkpoint smoke experiment. That script does not run the fifteen existing cases.

The six selected states are allowed, blocked with cached rules, unblocked before new learning, unblocked after learning, reblocked, and cleared after learning. Initial/final lifecycle snapshots remain as evidence but are not included in the selected verification set. The unblocked-before-learning state may legitimately be inconclusive because the controller has to rebuild a cached path.

Full scenario results use a new directory per run under `~/verifier-trial/scenarios.*`; the exact path is printed and saved in `~/verifier-trial/last-scenario-run.txt`. The default controller is `controller_refactoring/inputs/attempt_01.py`. A different feature-complete controller can be passed as the script's first argument, and another existing configuration as its second argument. Each case has `netplumber-verification/report.json`, raw paths, a console log and summarized verdicts. Do not expand to the full eight-controller study until the controls and first integration are understood.

For one specific existing history, use the normal runner directly:

```bash
sudo /usr/bin/python3 network_validation/run_network_tests.py \
  --controller controller_refactoring/inputs/attempt_01.py \
  --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
  --oracle netplumber --fave-root "$HOME/verifier-trial/fave-project" \
  --include-history-cases --case-id history_policy_replacement \
  --configuration single_switch_3_hosts --verbose
```

An immediate policy/movement snapshot can have unresolved allowed paths because cached rules are absent. Such snapshots remain INCONCLUSIVE even if a later observation populates those paths. Nothing silently warms all endpoints before capturing a policy update: doing so could hide stale-rule bugs or change the original history. Case FAIL takes precedence over inconclusiveness when a definite violation exists; engine errors remain ERROR.

### Diagnose inconclusive or interrupted runs without rerunning

```bash
/usr/bin/python3 network_validation/summarize_netplumber_run.py \
  "$HOME/verifier-trial/scenarios.YOUR_RUN"
```

This reads existing results only. It separates required-isolation checks from required-delivery checks, groups inconclusiveness by scenario action, shows the final snapshot separately, and identifies started cases without result files. A PASS for the final snapshot does not overwrite an earlier unresolved state. An interrupted run does not establish outcomes for uncompleted histories. The scenario shell script prints this breakdown automatically for new runs.

If you previously applied the transfer patch, Git may refuse to pull over those local files. Preserve that work and inspect the message rather than resetting or forcing the update. The external FaVe checkout, its compiler compatibility change and engine bug fix are separate from this project checkout and must remain in place.

## Alternative: install the reviewable patch

Transfer `updates/netplumber_adapter_trial.patch` from the Mac to `/home/jyu164/netplumber_adapter_trial.patch` on Ubuntu using the same SSH host you normally use. In the Ubuntu project checkout:

```bash
cd ~/sdn-project/computer_network_lab
git apply --check ~/netplumber_adapter_trial.patch
git apply ~/netplumber_adapter_trial.patch
```

Run the second command only if the check succeeds. A failed check means the Ubuntu source differs; keep the local files and inspect the error rather than forcing the patch. The patch also creates new files; it must not be applied twice.

## First run: translator and real-engine controls

Use the system Python, not the Ryu virtual environment:

```bash
cd ~/sdn-project/computer_network_lab
NETPLUMBER_FAVE_ROOT="$HOME/verifier-trial/fave-project" \
  /usr/bin/python3 -m unittest discover -s network_validation \
  -p test_netplumber_adapter.py -v
```

Expected for the adapter-only command above: 15 tests, zero failures, **zero skips**. Eight are translator checks; seven run the actual engine. The scripts also include capture and scenario integration checks. A negative control's PASS means the adapter correctly reported a deliberately faulty snapshot as FAIL. Controls cover cached forwarding, correct blocking, wrong block priority, wrong receiver, stale movement output, controller-bound inconclusiveness, and a path across two switches. Do not proceed if any fails or skips.

## Optional: capture states during the existing packet-test harness

Start with one controller and one network, not another complete maintenance batch:

```bash
cd ~/sdn-project/computer_network_lab
sudo /usr/bin/python3 network_validation/run_network_tests.py \
  --controller controller_refactoring/inputs/attempt_01.py \
  --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
  --case-id runtime_block_and_unblock_cached_destination \
  --configuration single_switch_3_hosts \
  --results-directory "$HOME/verifier-trial/controller-captures" \
  --verbose
```

This optional command retains the original packet tests as well as exporting snapshots. Use the starter above when the controller verdict should come only from NetPlumber. Both paths write `*.netplumber.json` bundles containing raw flow/port dumps, current host attachments, intended blocked hosts from the independent expectation, and controller source hash. Host movement exports updated ports, not the initial topology.

## Analyze captured states without rerunning Mininet

This requires no sudo:

```bash
cd ~/sdn-project/computer_network_lab
/usr/bin/python3 network_validation/verify_netplumber.py \
  --results-root "$HOME/verifier-trial/controller-captures" \
  --fave-root "$HOME/verifier-trial/fave-project" \
  --output "$HOME/verifier-trial/attempt01-netplumber-01"
```

The output directory must be new. Each snapshot produces a translation manifest and raw symbolic path dumps for every ordered endpoint pair, plus a combined `report.json`. Report provenance includes the external verifier commit, tracked patch, and executable SHA-256. The runner owns its temporary localhost engine process and closes it after the analysis.

- PASS: no unresolved modeled branch, delivery agrees with intended policy, and no other host receives that packet class.
- FAIL: a definite delivery violates isolation, reaches a wrong host, or a fully resolved state disagrees with required delivery.
- INCONCLUSIVE: packets reach the controller or an action the adapter cannot interpret. It is not a passing isolation result. A definite forbidden delivery remains FAIL even if another branch is unresolved.
- ERROR: unsupported matches/pipeline/timers, ambiguous equal-priority overlaps, missing port evidence, or engine/translation problems. It is not a controller correctness finding.

Exit codes are 0 for resolved passing results, 1 for failures, and 2 if any error/inconclusive snapshot exists. Inspect `report.json` for all findings: an inconclusive snapshot does not hide failures elsewhere. A `--plan` run translates only and never claims verification.

Initial learning snapshots and other uncached paths may be inconclusive. Do not fabricate forwarding edges from the controller's learned-host API to make these pass. Existing packet tests cover actual controller decisions. Once the first captured snapshots are understood, repeat for the other controllers and histories.

## Combined validation: one passing control and all existing mutants

The combined mode runs the original packet, ping, and cached-rule counter checks
alongside NetPlumber. At learning, policy replacement, movement, invalid-policy
rejection, and final checkpoints, it additionally checks every ordered host pair
with real packets. Once hosts are deliberately learned, the captures also check
other hosts for unintended delivery. This exercises the actual Python controller
on paths where the switch sends packets to CONTROLLER.

Immediate snapshots are saved before these additional probes; settled snapshots
are saved afterward. The added traffic can change learned forwarding state, so
this is an instrumented version of each history, not an identical packet trace.
The immediate snapshots retain evidence that later learning could otherwise hide.

On Ubuntu, after pulling the current code:

```bash
cd ~/sdn-project/computer_network_lab
git pull --ff-only
bash network_validation/run_combined_mutations.sh
```

This first runs the adapter checks, including seven actual-engine controls. It
then runs all 15 cases (nine original cases plus six histories) on
`single_switch_3_hosts` for these four controllers, sequentially:

1. `reference_controller`: the passing control, which must pass all cases before proceeding.
2. `wrong_output_port`: must expose incorrect delivery in the known-destination case.
3. `stale_host_location`: must retain the old learned port in the host-movement case.
4. `cached_policy_bypass`: must leak packets to a blocked destination in the cached-path policy case.

There are 60 planned case executions. Errors, missing cases, timeouts, or unrelated
failures do not count as detecting a bug. An invalid run stops validation. The
final success message is `Mutation validation: PASS`, meaning that the passing
control completed and all three intended defects were detected. Individual faulty
controller suites are expected to report FAIL. Results and console logs are saved
under the printed `~/verifier-trial/combined-mutants.*/results` directory, with
`mutation_report.json` recording completeness, source hashes, and findings.

The summary keeps `execution_status`, `snapshot_verification_status`,
`netplumber_counts`, and `settled_snapshot_counts` separate. A functional case may
PASS with `EXECUTION_PASS_WITH_PARTIAL_SNAPSHOT_PROOF` only when execution checks
complete and the remaining symbolic unknowns are exclusively controller-bound
paths. The raw formal result remains INCONCLUSIVE. Unsupported behavior, missing
evidence, and incomplete execution cannot receive this result. A violation found
by either checker remains a failure. This validates the tested histories and
packet classes; it does not establish that a controller has no bugs.

## Exact supported scope

- Table 0, exact source/destination MAC and ingress-port matches, and ordinary physical output/drop.
- A 96-bit symbolic header stores the two 48-bit MACs. Each query fixes the source/destination endpoint MACs; packet fields not matched by these tables remain unconstrained. This is not a test of arbitrary spoofed MACs, broadcast/multicast destinations, malformed packets, or controller code.
- Separate engine tables per physical ingress prevent an ingress-specific rule from changing another ingress's precedence. OVS priorities are sorted descending and translated into ascending engine rule indices. Physical output back to its input port is suppressed; explicit IN_PORT output is modeled.
- Explicit FLOOD and ALL actions are modeled using live physical ports, respecting NO_FLOOD for FLOOD. Unmapped output ports remain unresolved. CONTROLLER, LOCAL, action lists, and other unsupported actions lead to a separate unknown sink, not a drop. Unsupported match fields reject the snapshot because their overlap cannot safely be guessed. Static FLOOD support does not predict a Python controller's Packet-Out decisions.
- Cookie-filtered deletions need not be reimplemented: each captured state is independently rebuilt from the actual OVS rule dump. This is not a live update-stream verifier.
- Checks reachability/isolation, not a standalone proof of loop freedom or equivalence of Python programs. Multiple switches and partitions in the existing forest configurations are supported; untested topologies are not generated automatically.
- Captures follow the harness's synchronization boundaries. Multiple switches are read sequentially, not atomically; interpret them as a fixed-state model only while the experiment is quiescent. No claims cover intermediate update states or packet timing.
