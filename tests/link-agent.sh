#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
test_root=$(mktemp -d "${TMPDIR:-/tmp}/secure-skills-test.XXXXXX")
trap 'rm -rf -- "$test_root"' EXIT
trap 'exit 1' HUP INT TERM

fresh() {
  copy="$test_root/$1 checkout"
  mkdir -p "$copy/scripts"
  cp -R "$root/.agents" "$copy/.agents"
  cp "$root/scripts/link-agent.sh" "$copy/scripts/"
}
fail() { echo "FAIL: $1" >&2; exit 1; }
link() { sh "$copy/scripts/link-agent.sh" "$@" >/dev/null 2>&1; }

fresh all
link all || fail 'link all'
link all || fail 'idempotence'
for directory in .claude .codex .cursor .github .opencode .junie; do
  [ "$(readlink "$copy/$directory/skills")" = ../.agents/skills ] || fail "relative link: $directory"
  [ -f "$copy/$directory/skills/security-audit/SKILL.md" ] || fail "resolution: $directory"
done
mv "$copy" "$test_root/moved"
[ -f "$test_root/moved/.claude/skills/security-audit/SKILL.md" ] || fail 'survives a move'

fresh collision
mkdir -p "$copy/.codex/skills"
echo keep > "$copy/.codex/skills/existing"
if link codex; then fail 'replaced a directory'; fi
[ "$(cat "$copy/.codex/skills/existing")" = keep ] || fail 'lost existing content'

fresh broken
mkdir -p "$copy/.codex"
ln -s missing "$copy/.codex/skills"
if link codex; then fail 'replaced a broken link'; fi

fresh redirect
mkdir "$test_root/outside"
ln -s "$test_root/outside" "$copy/.codex"
if link codex; then fail 'followed a redirect'; fi
[ ! -e "$test_root/outside/skills" ] || fail 'wrote outside the checkout'

fresh invalid
mkdir "$test_root/app"
if link unknown; then fail 'accepted an unknown agent'; fi
if link ''; then fail 'accepted an empty agent'; fi
if link codex "$test_root/app"; then fail 'accepted an external project'; fi
[ ! -e "$test_root/app/.codex" ] || fail 'wrote into an application'

fresh global
fake="$test_root/fake home"
mkdir -p "$fake/.claude/skills/security-audit"
echo keep > "$fake/.claude/skills/security-audit/existing"
for agent in codex opencode pi omp; do
  HOME="$fake" link --global "$agent" || fail "global link: $agent"
  HOME="$fake" link --global "$agent" || fail "global idempotence: $agent"
done
for directory in .codex/skills .config/opencode/skills .agents/skills .omp/agent/skills; do
  [ -f "$fake/$directory/security-audit/SKILL.md" ] || fail "global resolution: $directory"
  resolved=$(CDPATH='' cd -- "$fake/$directory/security-audit" && pwd -P)
  [ -f "$resolved/../../../scripts/link-agent.sh" ] || fail "global skill cannot find the harness: $directory"
done
if HOME="$fake" link --global claude; then fail 'replaced an existing global skill'; fi
[ "$(cat "$fake/.claude/skills/security-audit/existing")" = keep ] || fail 'lost a global skill'
if HOME="$fake" link --global unknown; then fail 'accepted an unknown global agent'; fi
if HOME="$fake" link --global; then fail 'accepted --global without an agent'; fi
if HOME="$fake" link --global codex "$test_root/app"; then fail 'accepted an extra global argument'; fi
if HOME=relative link --global codex; then fail 'accepted a relative HOME'; fi

echo 'Linker checks passed: project links, global links, move, idempotence, collisions, redirects, no external targets.'
