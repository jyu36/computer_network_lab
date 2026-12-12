#!/usr/bin/env bash
# Run the existing nine cases and six histories, using NetPlumber for forwarding.
set -euo pipefail
trial_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
trial_fave="${NETPLUMBER_FAVE_ROOT:-$HOME/verifier-trial/fave-project}"
trial_controller="${1:-controller_refactoring/inputs/attempt_01.py}"
trial_configuration="${2:-single_switch_3_hosts}"
cd "$trial_repo"
if [ ! -x "$trial_fave/net_plumber/build/net_plumber" ]; then
    echo "Missing NetPlumber executable in $trial_fave" >&2
    exit 2
fi
echo "Checking the adapter and the scenario integration."
NETPLUMBER_FAVE_ROOT="$trial_fave" /usr/bin/python3 -m unittest discover \
    -s network_validation -p 'test_netplumber*.py' -v
trial_directory="$(mktemp -d "$HOME/verifier-trial/scenarios.XXXXXX")"
printf '%s\n' "$trial_directory" > "$HOME/verifier-trial/last-scenario-run.txt"
echo "Running the existing cases and histories for $trial_controller on $trial_configuration"
trial_code=0
sudo /usr/bin/python3 network_validation/run_network_tests.py \
    --controller "$trial_controller" \
    --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
    --oracle netplumber --fave-root "$trial_fave" \
    --include-history-cases --configuration "$trial_configuration" \
    --results-directory "$trial_directory" --verbose || trial_code=$?
echo "Experiment exit code: $trial_code"
echo "Evidence and per-case verifier reports: $trial_directory"
/usr/bin/python3 network_validation/summarize_netplumber_run.py "$trial_directory" || true
echo "INCONCLUSIVE is not PASS. API checks remain separate from snapshot reachability."
exit "$trial_code"
