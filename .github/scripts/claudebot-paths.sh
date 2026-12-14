#!/usr/bin/env bash
# claudebot-paths.sh <base-sha> <head-sha>
#
# Exit 0 only if every change between the merge base of <base> and <head>
# is relay traffic. This is the path gate for
# .github/workflows/claudebot-automerge.yml, which runs it from the BASE
# branch — a pull request cannot edit the copy that judges it.
#
# Allowed, plain .md files (mode 100644) only:
#   claudebot/inbox/    add, edit, delete (delete = moving to archive/)
#   claudebot/archive/  add
# Everything else waits for Josh: PROTOCOL.md and README.md, edits or
# deletes in archive/, any other path or file type, symlinks, exec bits,
# submodules, an empty diff, and any added line marked gitleaks:allow.
#
# Tested by tests/claudebot/claudebot-paths-test.sh, which the workflow runs first.
set -euo pipefail

base=${1:?usage: claudebot-paths.sh <base-sha> <head-sha>}
head=${2:?usage: claudebot-paths.sh <base-sha> <head-sha>}

bad=0
seen=0
while IFS= read -r -d '' meta && IFS= read -r -d '' path; do
  seen=$((seen + 1))
  read -r _oldmode newmode _ _ status <<<"${meta#:}"

  # In a case pattern * also matches /, so strip the folder and refuse
  # anything still nested below it.
  case $status:$path in
    [AMD]:claudebot/inbox/*.md) name=${path#claudebot/inbox/} ;;
    A:claudebot/archive/*.md) name=${path#claudebot/archive/} ;;
    *) name=/ ;;
  esac
  if [[ $name == */* ]]; then
    echo "not relay traffic ($status): $path"
    bad=1
    continue
  fi

  if [[ $status != D && $newmode != 100644 ]]; then
    echo "not a plain file (mode $newmode): $path"
    bad=1
  fi
done < <(git diff --raw -z --no-renames --no-abbrev "$base...$head")

# gitleaks skips any line carrying a gitleaks:allow marker, so a relay note
# could carry a secret past the scan below. No added line may have one.
# Read the whole diff first: `git diff | grep -q` under pipefail fails OPEN
# on a large diff, because grep exits on the first match and git dies of
# SIGPIPE. A git failure refuses.
if ! patch=$(git diff --no-renames "$base...$head"); then
  echo "git diff failed"
  bad=1
elif grep -iq '^+.*gitleaks:allow' <<<"$patch"; then
  echo "adds a gitleaks:allow marker"
  bad=1
fi

if ((seen == 0)); then
  echo "empty diff"
  exit 1
fi
exit "$bad"
