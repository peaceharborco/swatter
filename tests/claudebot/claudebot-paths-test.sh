#!/usr/bin/env bash
# Each case builds a branch off a fresh base commit and checks that
# .github/scripts/claudebot-paths.sh accepts or rejects it.
set -euo pipefail

gate="$(cd "$(dirname "$0")/../../.github/scripts" && pwd)/claudebot-paths.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

git init -q -b main
git config user.email test@example.invalid
git config user.name test
mkdir -p claudebot/inbox claudebot/archive
echo hi >claudebot/inbox/old.md
echo done >claudebot/archive/done.md
echo rules >claudebot/PROTOCOL.md
echo rules >README.md
git add -A
git commit -qm base
base=$(git rev-parse HEAD)

fail=0
check() { # check <want: pass|fail> <name> <setup commands...>
  local want=$1 name=$2
  shift 2
  git checkout -q -B case "$base"
  (eval "$*")
  git add -A
  git commit -qm "$name" --allow-empty
  if bash "$gate" "$base" HEAD >/dev/null; then got=pass; else got=fail; fi
  if [[ $got == "$want" ]]; then
    echo "ok   $name"
  else
    echo "FAIL $name (want $want, got $got)"
    fail=1
  fi
}

check pass "new inbox note"      'echo x >claudebot/inbox/new.md'
check pass "archive a handoff"   'git mv claudebot/inbox/old.md claudebot/archive/old.md'
check pass "edit a handoff"      'echo more >>claudebot/inbox/old.md'
check pass "reply and archive"   'echo reply >>claudebot/inbox/old.md; git mv claudebot/inbox/old.md claudebot/archive/old.md'
check fail "edit PROTOCOL"       'echo weaker >>claudebot/PROTOCOL.md'
check fail "delete PROTOCOL"     'git rm -q claudebot/PROTOCOL.md'
check fail "edit archive"        'echo changed >>claudebot/archive/done.md'
check fail "delete archive"      'git rm -q claudebot/archive/done.md'
check fail "new folder"          'mkdir -p claudebot/other; echo x >claudebot/other/a.md'
check fail "nested in inbox"     'mkdir -p claudebot/inbox/sub; echo x >claudebot/inbox/sub/a.md'
check fail "nested in archive"   'mkdir -p claudebot/archive/sub; echo x >claudebot/archive/sub/a.md'
check fail "gitkeep"           'touch claudebot/inbox/.gitkeep'
check fail "submodule"           'git update-index --add --cacheinfo 160000,'"$base"',claudebot/inbox/sub.md'
check fail "file outside"        'echo x >README.md'
check fail "workflow edit"       'mkdir -p .github/workflows; echo x >.github/workflows/x.yml'
check fail "mixed inside+out"    'echo x >claudebot/inbox/a.md; echo y >>README.md'
check fail "relay + delete outside" 'echo x >claudebot/inbox/a.md; git rm -q README.md'
check fail "move out of folder"  'git mv claudebot/inbox/old.md old.md'
check fail "move in from outside" 'git mv README.md claudebot/inbox/README.md'
check fail "delete outside"      'git rm -q README.md'
check fail "non-markdown"        'echo x >claudebot/inbox/run.sh'
check fail "gitattributes"       'echo "* diff=x" >claudebot/.gitattributes'
check fail "symlink .md"         'ln -s /etc/passwd claudebot/inbox/link.md'
check fail "exec bit .md"        'echo x >claudebot/inbox/x.md; chmod +x claudebot/inbox/x.md'
check fail "lookalike prefix"    'mkdir -p claudebot-x; echo x >claudebot-x/a.md'
check fail "empty diff"          'true'
check fail "gitleaks:allow note" 'echo "key = abc # gitleaks:allow" >claudebot/inbox/new.md'
check fail "gitleaks:allow edit" 'echo "x <!-- GITLEAKS:ALLOW -->" >>claudebot/inbox/old.md'
check pass "names gitleaks"      'echo "gitleaks found nothing" >claudebot/inbox/new.md'
check fail "gitleaks:allow, big diff" '{ echo "k # gitleaks:allow"; head -c 400000 /dev/zero | tr "\\0" "a" | fold -w 80; } >claudebot/inbox/big.md'

# The PR description: GitHub closes any issue it names with a closing
# keyword when the PR merges, whatever the squash commit says.
body_gate="$(dirname "$gate")/claudebot-pr-body.sh"
body() { # body <want: pass|fail> <name> <text>
  if printf '%s' "$3" | bash "$body_gate" >/dev/null; then got=pass; else got=fail; fi
  if [[ $got == "$1" ]]; then
    echo "ok   body: $2"
  else
    echo "FAIL body: $2 (want $1, got $got)"
    fail=1
  fi
}
body pass "empty"            ''
body pass "plain notes"      'Two relay notes from Hound.'
body pass "mentions an issue" 'Follows up on #12.'
body pass "fix without issue" 'Fixes a typo in the note.'
body fail "Fixes #N"         'Fixes #12'
body fail "closes lower"     'this closes #3'
body fail "Resolved:"        'Resolved: #40'
body fail "other repo"       'fixes peaceharborco/swatter#7'
body fail "issue URL"        'Closes https://github.com/peaceharborco/swatter/issues/9'
body fail "second line"      $'Notes.\nfixed #5'
body fail "bold keyword"     '**Fixes** #12'
body fail "nbsp"             $'Fixes\xc2\xa0#12'
body fail "code span"        '`closes #4`'

exit "$fail"
