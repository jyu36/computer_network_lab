# Reproducible expansion of controller coverage

The generator creates saved experiment inputs. It does not generate a fresh
experiment while a controller is running. The initial batch is already saved in
`generated/coverage_v1/`, using seed `20261217`. All controllers should receive
these same files. The original seven configurations and 15 cases are unchanged.
`generated/coverage_v1/INDEX.md` lists every generated history in readable form.

## What was added

Twenty histories each contain six core state-changing actions, plus a final
clear-policy/recovery action. The ten core categories are: block B; block C;
block B and C; block all three actors A/B/C; clear; repeat the current policy;
move A; move B; move C; submit an invalid update. A/B/C are source/destination/other
roles resolved from the selected topology, rather than fixed host numbers.

The generator constructs an Euler walk through the directed action graph and
splits it into 20 histories. Every ordered pair of these ten categories occurs
within a history, including repeated actions: **100 of 100 category pairs**.
Transitions across separate histories do not count. This is pair coverage, not
exhaustive coverage of controller states, policy values, or longer combinations.

Each history learns hosts, warms all six actor-to-actor paths, and explicitly
checks all six ordered actor pairs initially, after every action, and after
cleanup. Expected delivery follows the last accepted destination policy;
movement and rejected updates preserve that policy. A blocked host may still
send to an allowed destination. The combined checker additionally probes all
host pairs at its checkpoints and retains immediate and settled snapshots.

The frozen batch covers moving each actor both while blocked and while allowed,
repeating policies with zero through three blocked actors, invalid updates under
each of those policy sizes, and seven distinct invalid request bodies. There
are 48 explicit actor-pair observations per history, 960 for all 20 histories
on one topology, before the combined checker's additional observations.

Five layouts are saved in `topologies.json`:

| Name after `generated_` | Switches | Hosts | Purpose |
|---|---:|---:|---|
| `chain_3_switches_4_hosts` | 3 | 4 | Hosts on intermediate and end switches |
| `star_4_switches_6_hosts` | 4 | 6 | Traffic among branches and a host on the center switch |
| `broom_5_switches_8_hosts` | 5 | 8 | A chain feeding branches, uneven host placement |
| `asymmetric_5_switches_7_hosts` | 5 | 7 | Different host distribution across an asymmetric tree |
| `chain_and_island_5_switches_8_hosts` | 5 | 8 | Four-switch chain plus a disconnected host/switch |

Ports are unique, nonconsecutive, and reproducible. Actors use a longest reachable
host-to-host path and a third connected host. The last layout also has 14 directed
host pairs that must remain disconnected. Some switch graphs share the same
unrooted tree shape; their host attachments and port assignments differ. New seeds
vary ports, actors, and histories within these five layout families, rather than
sampling every possible network graph.

## Independent checks and limits

Generation audits serialized files before saving them. The audit rejects
duplicate physical ports, incomplete attachments, switch cycles, disconnected
history actors, incorrect delivery expectations, incomplete intermediate sweeps,
invalid-request examples that would actually be valid, mismatched action labels,
and missing category-pair coverage. SHA-256 hashes in `manifest.json` detect edits
to saved experiment inputs. The manifest records the seed, Python version,
generator/source hashes, measured coverage, and phase sizes.

Local tests replay every generated history against an independent policy model
on all 12 existing/generated configurations. They check that six deliberately
faulty policy models are rejected. Separate adjacency-matrix connectivity checks
cross-check the generator's breadth-first audit and the runtime topology class.
Port-renumbering checks cover repeated movements without collisions. Tests also
deliberately corrupt generated inputs to check that validation rejects them.

These are tests of experiment construction, not measurements of real-controller
correctness. The six faulty policy models are separate from the three actual
faulty Python controllers. Actual Mininet/NetPlumber runs are still required.

Current limits: policies vary the three actors; bystander hosts remain unblocked
by these generated policies. Movement stays on the same switch. Histories start
learned and cached, while the original suite retains cold-start cases. No claims
cover concurrent requests, link failures, switch reconnects, cyclic networks,
arbitrary MAC spoofing, or performance latency. More coverage does not prove the
absence of bugs. Packet execution evidence and unresolved symbolic proofs remain
separately reported by the combined checker.

## Validate or deliberately create another batch

On either machine, validate the already saved batch without changing it:

```bash
python3 network_validation/generate_coverage.py \
  --output network_validation/generated/coverage_v1 --validate
```

To deliberately make a separate future batch:

```bash
python3 network_validation/generate_coverage.py \
  --output network_validation/generated/coverage_v2 --seed 20261218
```

An existing output directory is never overwritten. Save the actual generated
files along with the seed: randomness helpers can vary across Python versions.
Do not regenerate inputs separately for each controller.

## Staged execution

| Phase | Cases | Topologies | Executions per controller |
|---|---:|---:|---:|
| `existing_baseline` | Original 15 | Existing seven | 105 |
| `generated_histories` | Generated 20 | Existing single-switch 3-host, two-switch 4-host, and branching 6-host layouts | 60 |
| `generated_topologies` | Original 15 | New five | 75 |

These are saved phase plans, not automatically launched batches. All phases
would be 240 independent case executions per controller. Do not start that full
matrix before checking runtime and results on one selected topology. In
particular, all-host pair counts grow with the number of hosts.

The launcher validates the saved corpus, requires explicit topology selection,
and runs **one controller**, the reference by default. It does not modify
controllers or generate new inputs. Begin with a plan:

```bash
python3 network_validation/run_generated_coverage.py \
  --phase existing_baseline --configuration two_switches_4_hosts --plan
```

Then, on Ubuntu, run the passing reference's 15 original cases on that topology:

```bash
sudo /usr/bin/python3 network_validation/run_generated_coverage.py \
  --phase existing_baseline --configuration two_switches_4_hosts \
  --output "$HOME/verifier-trial/coverage-baseline-two-switches-01"
```

The output directory must be new. The defaults use the existing FaVe checkout
and Ryu virtual environment under your Ubuntu home. `coverage_launch.json`
records the controller hash, corpus-manifest hash, exact command and case count.
The existing harness writes detailed packet, snapshot and failure evidence.

For a preview of the generated histories on the already validated small layout:

```bash
python3 network_validation/run_generated_coverage.py \
  --phase generated_histories --configuration single_switch_3_hosts --plan
```

Use repeated `--configuration` options for selected layouts, or explicitly use
`--all-configurations` to select the entire phase. `--controller /path/to/file.py`
selects another frozen controller. This launcher reports harness results; it does
not automatically attribute failures to particular mutations.

Validate actual faulty-controller detection before the eight-controller study.
For the original 15 cases on another existing layout, the existing strict
mutation runner supports this command:

```bash
sudo /usr/bin/python3 network_validation/run_combined_mutations.py \
  --configuration two_switches_4_hosts \
  --fave-root "$HOME/verifier-trial/fave-project" \
  --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
  --output "$HOME/verifier-trial/coverage-mutants-two-switches-01"
```

That command still runs the original 15 cases, one reference and all three
actual mutants. Generated-history cases are not silently included. For generated
histories, run the saved set on the reference first and inspect the corresponding
faulty-controller runs; a crash, error, or inconclusive result never establishes
successful mutation detection. Freeze the final selected matrix before comparing
all eight original/refactored research controllers.
