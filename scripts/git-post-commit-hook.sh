#!/bin/sh
# Non-blocking Git post-commit hook for PactBridge zero-effort auto-capture
if command -v pact >/dev/null 2>&1; then
  pact capture --from-git --quiet || true
elif [ -f "./bin/pact.mjs" ]; then
  node --no-warnings ./bin/pact.mjs capture --from-git --quiet || true
fi
exit 0
