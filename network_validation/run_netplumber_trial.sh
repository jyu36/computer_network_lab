#!/usr/bin/env bash
# Run the adapter controls, capture one real controller, and verify its snapshots.
set -euo pipefail

trial_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
trial_fave="${NETPLUMBER_FAVE_ROOT:-$HOME/verifier-trial/fave-project}"
trial_controller="${1:-controller_refactoring/inputs/attempt_01.py}"
cd "$trial_repo"

if [ ! -x "$trial_fave/net_plumber/build/net_plumber" ]; then
    echo "Missing built NetPlumber executable: $trial_fave/net_plumber/build/net_plumber" >&2
    exit 2
fi
if [ ! -f "$trial_controller" ]; then
    echo "Controller file not found: $trial_controller" >&2
    exit 2
fi

echo "Checking the adapter, including the seven real-engine controls."
NETPLUMBER_FAVE_ROOT="$trial_fave" /usr/bin/python3 -m unittest discover \
    -s network_validation -p 'test_netplumber*.py' -v

mkdir -p "$HOME/verifier-trial"
trial_directory="$(mktemp -d "$HOME/verifier-trial/controller-run.XXXXXX")"
printf '%s\n' "$trial_directory" > "$HOME/verifier-trial/last-controller-run.txt"
echo "Starting $trial_controller with three hosts."
echo "Capture directory: $trial_directory/capture"
sudo /usr/bin/python3 network_validation/capture_netplumber_trial.py \
    --controller "$trial_controller" \
    --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
    --configuration single_switch_3_hosts \
    --output "$trial_directory/capture"

echo "Analyzing the six captured states with NetPlumber."
verification_code=0
/usr/bin/python3 network_validation/verify_netplumber.py \
    --results-root "$trial_directory/capture/snapshots" \
    --fave-root "$trial_fave" \
    --output "$trial_directory/verification" || verification_code=$?

echo "Verifier exit code: $verification_code"
echo "Report: $trial_directory/verification/report.json"
echo "0 = passing resolved states; 1 = failure; 2 = error or inconclusive state."
exit "$verification_code"
