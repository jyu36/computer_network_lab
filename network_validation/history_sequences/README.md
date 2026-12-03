# History-sensitive controller evaluation

This suite addresses the meeting request to exercise interacting policies and
host movements over time. It has two parts: six executable histories for the
current contract, and six proposed conflict histories requiring new capabilities.
Neither part is a measured maintainability result yet.

## Sequences and tests

A sequence describes actions in order. A test executes that sequence and checks
its expected outcomes. New sequences therefore need assertions, but can reuse
packet capture, forwarding-table inspection, policy updates and port movement.
Check intermediate states as well as the final state: a final recovery can hide
an earlier policy violation. Include allowed traffic as a positive control so
that dropping everything cannot pass an isolation test.

A runtime policy update changes network state. A maintenance task changes Python
code. Long runtime histories alone do not measure the agent's ability to maintain
code across a long sequence of edits. Record both histories separately.

## Six executable histories using existing capabilities

`current_capabilities.json` is a separate opt-in case file; the existing nine-case
development suite is unchanged. A = source, B = destination, C = other. These
roles are resolved per fixture and share a connected component. Each independent
case starts with a fresh controller/network and an empty blocklist, learns host
locations, and sends A -> B and C -> B to warm forwarding paths.

After the initial state and EVERY action below, check all six directed pairs
among A/B/C using tagged one-way packet observations. Delivery is expected exactly
when the destination is outside the requested blocklist. In particular, a blocked
host is still allowed to SEND to an unblocked destination. Expectations are
explicit booleans in the case file, not copied from controller-reported policy.

| Case | Ordered actions after warmup | Intended bug exposure |
|---|---|---|
| `history_policy_replacement` | block B; replace with C; block B+C; remove C; clear | Treating replacement as union; stale drops; cached permission surviving a block |
| `history_repeated_policy_updates` | block B; repeat; clear; repeat clear; block B; clear | Non-idempotent updates and incomplete cleanup |
| `history_blocked_destination_moves_twice` | block B; move B; move B again; clear; reblock B | Movement bypassing policy; stale destination location after unblocking |
| `history_source_moves_during_block` | block B; move A; clear; reblock B; move A again; clear | New ingress bypass; overblocking the source; stale rules across updates |
| `history_interleaved_moves_and_replacements` | block B; move B; replace with C; move A; move C; block B+C; clear | Old policy or location reappearing after interleaved changes |
| `history_invalid_updates_between_moves` | block B; reject extra key; move B; reject malformed MAC; replace with C; reject wrong type; clear | Rejected requests partially mutating policy or affecting later valid updates |

Invalid requests must return HTTP 400 and preserve the reported blocklist; the
following six packet checks also require the previous policy to remain effective.
Movement uses the existing same-switch OpenFlow port-renumbering method, not
cross-switch roaming. Policy requests use the existing completion contract.
Every trace action is labeled in `events.json` and the failure checkpoint.

Packet observations also invoke the existing concrete-packet forwarding-table
checker. Inconclusive table checks remain inconclusive; this is not exhaustive
verification or a VeriFlow integration. These six role-pair checks do not add
bystander-leakage or disconnected-pair coverage; keep the existing suite for those.
Learning and later allowed probes exercise forwarding, but do not establish a
performance guarantee or prove all traffic used cached rules.

## Run instructions

Edit and review on the Mac, commit/push the selected files, then on Ubuntu enter
the clone and run `git pull --ff-only`. Execute from the repository root:

```bash
source ~/sdn-project/.venv/bin/activate
sudo /usr/bin/python3 network_validation/run_network_tests.py \
  --controller week_three/PASS_attempt_01/runtime/controller.py \
  --case-file network_validation/history_sequences/current_capabilities.json \
  --configuration single_switch_3_hosts \
  --suite full \
  --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
  --verbose
```

This runs six independent cases with 252 directed observations total. Start with
this one small fixture. Each observation includes capture/readiness and flow
inspection overhead, so six cases are not six packet sends. `--quick` does not
reduce explicit trace steps. Do not shorten non-delivery windows just to improve
runtime. To inspect the matrix without starting Linux networking, add `--plan`.
To narrow a run, add `--case-id history_policy_replacement`.

Repeat with `week_three/PASS_attempt_02/runtime/controller.py` and
`week_three/PASS_attempt_05/runtime/controller.py` to compare the three Week 3
outputs. The batch wrapper in `controller_simplification/evaluate_maintenance.py`
selects these three automatically and includes existing regression cases. Add `--configuration two_switches_4_hosts` for an
additional multi-switch fixture after the small run succeeds. Omit configuration
selection only when ready for all seven fixtures: 42 cases / 1,764 directed
observations per controller. Use separate machines/VMs for parallel runs; the
current harness shares OVS resources and controller ports on a single machine.

Local suite checks, runnable on the Mac:

```bash
python3 -m unittest discover -s network_validation -p test_history_sequences.py -v
python3 -m unittest discover -s network_validation -p test_validation_tools.py -v
```

The history checks validate role resolution and expectations against a small
independent policy model on all seven fixtures. They also require designated
histories to reject six deliberately faulty models: union instead of replacement,
cached bypass, blocking sources too, dropping everything, policy lost on movement,
and policy lost on invalid input. This is suite validation, not a real controller
mutation experiment. Ubuntu forwarding results are still required.

## Six conflict histories for the next code-maintenance experiment

These designs match the professor's overlapping-policy example more directly.
They are NOT executable against the current API: source quarantine and directed
exceptions must first be introduced through matched code-maintenance tasks.
An unsupported capability is not a failure of a controller implementing the old
contract. Freeze the new contract before asking agents to implement it.

Proposed semantics for all six designs (researcher choices, not an existing API):

- A destination block denies unicast traffic to that MAC from every source.
- A directed exception A -> B overrides B's destination block for A only.
- A source quarantine denies all unicast traffic FROM A, including exceptions.
  It does not itself deny traffic TO A. Quarantine has highest priority.
- Rules identify hosts by MAC, so they follow same-switch port movement.
- Exceptions persist until explicitly removed, including while masked by
  quarantine or while the destination block is absent. Replacing the destination
  blocklist does not remove exceptions or quarantine state.
- No physical path still means no delivery. Use three connected actors first.
  Test tagged unicast directly; ping requires both directions and can hide the
  distinction between source and destination restrictions.
- At every step below, check the full six-pair A/B/C delivery matrix, reported
  policy state, and supported forwarding-table semantics. After movement, require
  relearning and stale-location invalidation. End with explicit cleanup/recovery.

### P1: Remove an exception while it is hidden by quarantine

Block B -> add A -> B exception -> quarantine A -> remove A -> B exception ->
lift A quarantine -> clear B block.

A -> B outcomes after these steps: deny, allow, deny, deny, deny, allow.
C -> B stays denied until the block is cleared. A -> C is denied only while
A is quarantined. This is the professor's example plus a recovery control.

### P2: Preserve an exception across temporary quarantine

Block B -> add A -> B exception -> quarantine A -> lift A quarantine ->
remove A -> B exception -> clear B block.

A -> B: deny, allow, deny, allow, deny, allow. Compare with P1: lifting
quarantine must recover the exception only if it was not removed.

### P3: Move the destination while policy layers overlap

Block B -> add A -> B exception -> quarantine A -> move B -> lift A quarantine ->
remove A -> B exception -> clear B block.

A -> B: deny, allow, deny, deny, allow, deny, allow. C -> B remains denied
until final cleanup. Recovery must reach B's latest port, not its old one.

### P4: Move a quarantined source and revoke its exception

Block B -> add A -> B exception -> quarantine A -> move A -> remove A -> B
exception -> lift A quarantine -> clear B block.

Moving A must not escape quarantine. After quarantine is lifted, A -> C recovers
but A -> B remains denied until B is unblocked. Incoming C -> A stays allowed
throughout, guarding against accidental bidirectional isolation.

### P5: Replace a blocklist without deleting other policy layers

Block B -> add A -> B exception -> quarantine A -> replace blocklist with C ->
lift A quarantine -> replace blocklist with B+C -> remove A -> B exception ->
clear all blocks.

During quarantine, A cannot send to either B or C. After lifting quarantine with
only C blocked, A -> B is allowed and A -> C denied. After restoring B+C,
A -> B remains allowed by its stored exception, but C -> B is denied. Removing
the exception must then deny A -> B. Clearing blocks restores all six directions.

### P6: Independent exceptions and quarantines must not interfere

Block B -> add A -> B exception -> add C -> B exception -> quarantine A ->
quarantine C -> remove A -> B exception -> lift A quarantine -> lift C quarantine ->
remove C -> B exception -> clear B block.

Adding C's exception must preserve A's. Quarantining one source must not disable
the other's exception. After both quarantines are lifted, A -> B is denied
(its exception was removed), while C -> B is allowed (its exception remains).
Removing C's exception denies both, and final cleanup restores all directions.

## Link runtime histories to maintenance history

Use the same ordered requirements and interface contract for each frozen starting
controller. Suggested next steps are (1) add directed exceptions, (2) add source
quarantine and its precedence, and (3) later revise/remove a specified capability
with an explicit new contract. Save a controller snapshot after each code task.
At each snapshot, run old regression cases plus all histories whose capabilities
are implemented. Record first-pass failures, repair interactions, and changed
code/complexity measurements separately from VM evaluation duration.

Do not replace frozen outputs or silently fix them before first-pass evaluation.
Keep evaluator cases outside future implementation agents' workspaces; these
files are currently development cases, not genuinely hidden held-out tests.
Different final requirements require different expected results; compare histories
only when their intended policy states are specified. No random feature removal
is needed to create a meaningful maintenance task.
