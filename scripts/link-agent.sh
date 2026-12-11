#!/bin/sh
# Links skills inside this harness only. Reviewed repositories must never receive agent files.
set -eu
PATH=/usr/bin:/bin
export PATH

agents='claude codex cursor copilot opencode junie'
usage() {
  echo 'Usage: sh scripts/link-agent.sh claude|codex|cursor|copilot|opencode|junie|all' >&2
  exit 2
}
[ "$#" -eq 1 ] || usage
case "$1" in
  all) selected=$agents ;;
  claude|codex|cursor|copilot|opencode|junie) selected=$1 ;;
  *) usage ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
[ -d "$root/.agents/skills" ] || { echo 'Canonical skills directory missing' >&2; exit 1; }
target=../.agents/skills
status=0
for agent in $selected; do
  directory=.$agent
  [ "$agent" != copilot ] || directory=.github
  link="$root/$directory/skills"
  if [ -L "$root/$directory" ] || { [ -e "$root/$directory" ] && [ ! -d "$root/$directory" ]; }; then
    echo "Refusing conflicting path: $directory" >&2
    status=1
  elif [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
    echo "Already linked: $agent"
  elif [ -e "$link" ] || [ -L "$link" ]; then
    echo "Refusing to replace: $directory/skills" >&2
    status=1
  else
    mkdir -p -- "$root/$directory"
    ln -s "$target" "$link"
    echo "Linked: $agent"
  fi
done
exit "$status"
