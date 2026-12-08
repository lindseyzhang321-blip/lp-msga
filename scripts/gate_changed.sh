#!/usr/bin/env bash
# Gate every changed privacy manifest against its base-branch version.
set -euo pipefail
BASE_REF="${1:-origin/main}"
status=0
for f in $(git diff --name-only "$BASE_REF"...HEAD -- 'privacy-manifest*.json' '**/privacy-manifest*.json'); do
  [ -f "$f" ] || continue
  if git cat-file -e "$BASE_REF:$f" 2>/dev/null; then
    git show "$BASE_REF:$f" > /tmp/baseline.json
    python -m lpmsga gate "$f" --baseline /tmp/baseline.json --format github || status=1
  else
    python -m lpmsga gate "$f" --format github || status=1
  fi
done
exit $status
