#!/usr/bin/env bash
# Run only the original scenario/topology matrix, with visible startup validation.
set -euo pipefail
comparison_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$comparison_repo"
comparison_fave="${NETPLUMBER_FAVE_ROOT:-$HOME/verifier-trial/fave-project}"
comparison_ryu="$HOME/sdn-project/.venv/bin/ryu-manager"
mkdir -p "$HOME/verifier-trial"
comparison_root="$(mktemp -d "$HOME/verifier-trial/original-comparison.XXXXXX")"
echo "Saved evidence: $comparison_root"
echo "Scope: eight frozen controllers, original 15 scenarios, original seven topologies."
echo "The comparison has 840 case executions, plus one startup validation case."
echo "This runs in the foreground. Keep this terminal and Ubuntu running."
sudo -v
echo "First: check the adapter, then rerun the scenario affected by the Mininet startup error."
NETPLUMBER_FAVE_ROOT="$comparison_fave" /usr/bin/python3 -m unittest discover \
  -s network_validation -p 'test_netplumber*.py' -v
if ! sudo /usr/bin/python3 network_validation/run_network_tests.py \
  --controller controller_refactoring/inputs/attempt_01.py \
  --case-id known_destination_forwarding \
  --configuration single_switch_3_hosts --oracle combined \
  --fave-root "$comparison_fave" --ryu-manager "$comparison_ryu" \
  --results-directory "$comparison_root/startup-check" --stop-on-error --verbose; then
    echo "STOPPED: the startup validation did not pass. The 840-case comparison was NOT started."
    echo "Evidence: $comparison_root/startup-check"
    exit 2
fi
echo "Startup validation passed. Starting the original-only comparison."
comparison_exit=0
sudo /usr/bin/python3 network_validation/run_controller_comparison.py \
  --phase existing_baseline --fave-root "$comparison_fave" --ryu-manager "$comparison_ryu" \
  --output "$comparison_root/comparison" || comparison_exit=$?
echo "Comparison exited with code $comparison_exit (0: all pass; 1: behavioral failures; 2: incomplete/error)."
echo "Status: $comparison_root/comparison/STATUS.txt"
echo "Report: $comparison_root/comparison/comparison_report.json"
exit "$comparison_exit"
