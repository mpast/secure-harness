#!/bin/sh
# Links skills inside this harness, or with --global into your own home directory.
# Reviewed repositories must never receive agent files.
set -eu
PATH=/usr/bin:/bin
export PATH

agents='claude codex cursor copilot opencode junie'
usage() {
  echo 'Usage: sh scripts/link-agent.sh claude|codex|cursor|copilot|opencode|junie|all' >&2
  echo '       sh scripts/link-agent.sh --global claude|codex|opencode|pi|omp|all' >&2
  exit 2
}

# One link per skill, so skills you already have are left alone.
link_global() {
  case "$1" in
    all) chosen='claude codex opencode pi omp' ;;
    claude|codex|opencode|pi|omp) chosen=$1 ;;
    *) usage ;;
  esac
  case "${HOME-}" in
    /*) ;;
    *) echo 'HOME must be an absolute path' >&2; exit 1 ;;
  esac
  status=0
  for agent in $chosen; do
    case "$agent" in
      claude) directory="$HOME/.claude/skills" ;;
      codex) directory="$HOME/.codex/skills" ;;
      opencode) directory="$HOME/.config/opencode/skills" ;;
      pi) directory="$HOME/.agents/skills" ;;
      omp) directory="$HOME/.omp/agent/skills" ;;
    esac
    mkdir -p -- "$directory"
    for skill in "$root"/.agents/skills/*; do
      link="$directory/${skill##*/}"
      if [ -L "$link" ] && [ "$(readlink "$link")" = "$skill" ]; then
        echo "Already linked: $agent ${skill##*/}"
      elif [ -e "$link" ] || [ -L "$link" ]; then
        echo "Refusing to replace: $link" >&2
        status=1
      else
        ln -s "$skill" "$link"
        echo "Linked: $agent ${skill##*/}"
      fi
    done
  done
  exit "$status"
}

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
[ -d "$root/.agents/skills" ] || { echo 'Canonical skills directory missing' >&2; exit 1; }
if [ "${1-}" = --global ]; then
  [ "$#" -eq 2 ] || usage
  link_global "$2"
fi
[ "$#" -eq 1 ] || usage
case "$1" in
  all) selected=$agents ;;
  claude|codex|cursor|copilot|opencode|junie) selected=$1 ;;
  *) usage ;;
esac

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
