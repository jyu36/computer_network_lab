#!/usr/bin/env bash
set -euo pipefail
trial_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
trial_fave="${NETPLUMBER_FAVE_ROOT:-$HOME/verifier-trial/fave-project}"
cd "$trial_repo"
echo "Checking the combined evaluator before starting Mininet."
NETPLUMBER_FAVE_ROOT="$trial_fave" /usr/bin/python3 -m unittest discover \
    -s network_validation -p 'test_netplumber*.py' -v
mkdir -p "$HOME/verifier-trial"
trial_directory="$(mktemp -d "$HOME/verifier-trial/combined-mutants.XXXXXX")"
echo "Results: $trial_directory/results"
echo "Each controller's progress is written to its .console.log in that directory."
echo "The passing control runs first; failures there stop the validation."
trial_code=0
sudo /usr/bin/python3 network_validation/run_combined_mutations.py \
    --fave-root "$trial_fave" --ryu-manager "$HOME/sdn-project/.venv/bin/ryu-manager" \
    --output "$trial_directory/results" || trial_code=$?
echo "Validation exit code: $trial_code"
echo "Evidence: $trial_directory/results"
exit "$trial_code"
