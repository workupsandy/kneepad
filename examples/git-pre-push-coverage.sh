#!/bin/sh
# Optional local gate: install as .git/hooks/pre-push (chmod +x).
# Blocks a push if, in the last day, an agent on this machine made tool calls Kneepad's hook never saw.
# Skip once with: git push --no-verify
if command -v kneepad >/dev/null 2>&1; then
  kneepad coverage --days 1 --fail-on blind,uncovered --allow-empty --limit 5 || {
    echo "kneepad coverage found gaps (see above). Fix the hook, or push with --no-verify." >&2
    exit 1
  }
fi
