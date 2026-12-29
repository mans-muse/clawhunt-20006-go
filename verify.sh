#!/bin/sh
# Usage: ./verify.sh [candidate_dir]  (default: solution)
exec python3 "$(dirname "$0")/tests/verifier.py" "${1:-$(dirname "$0")/solution}"
