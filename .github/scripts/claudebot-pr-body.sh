#!/usr/bin/env bash
# claudebot-pr-body.sh < pr-description
#
# Exit 1 if the pull request description would close an issue when the PR
# merges: a closing keyword (close, fix, resolve and their forms) followed by
# an issue reference (#N, owner/repo#N, or an issues URL). GitHub reads the
# PR description for these, whatever the squash commit says, so
# claudebot-automerge leaves such a PR for Josh.
#
# Tested by tests/claudebot/claudebot-paths-test.sh.
set -euo pipefail

ref='(#[0-9]+|[[:alnum:].-]+/[[:alnum:].-]+#[0-9]+|https?://github\.com/[^[:space:]]+/issues/[0-9]+)'
kw='(close[sd]?|fix(e[sd])?|resolve[sd]?)'
# Markdown emphasis and code marks are dropped and any Unicode space becomes
# a plain one first, so "**Fixes** #1" or a non-breaking space cannot slip
# past. Whole input is read before matching (no early pipe close).
body=$(perl -CSD -pe 's/[*_`~]//g; s/\p{Zs}|\t/ /g')
if grep -Eiq "(^|[^[:alnum:]])${kw}[[:space:]]*:?[[:space:]]+${ref}" <<<"$body"; then
  echo "the description closes an issue"
  exit 1
fi
exit 0
