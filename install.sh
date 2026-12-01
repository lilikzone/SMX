#!/usr/bin/env bash
# SMX installer — drops the self-contained steering files into a Kiro steering dir.
#
#   bash install.sh                 # install user-level: ~/.kiro/steering  (reusable in every project)
#   bash install.sh --workspace .   # install into THIS project: ./.kiro/steering
#   bash install.sh --workspace /path/to/project
#   bash install.sh --regen         # regenerate steering from skills/ first, then install
#   bash install.sh --uninstall     # remove the SMX steering files from the target
#
# The steering files are self-contained (skill content is inlined), so nothing
# else needs to be copied for Kiro to use them. The tools/ (report generator,
# cbh, engine) run from this cloned repo.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$HOME/.kiro/steering"
REGEN=0
UNINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --workspace) DEST="$(cd "$2" && pwd)/.kiro/steering"; shift 2;;
    --regen) REGEN=1; shift;;
    --uninstall) UNINSTALL=1; shift;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

SRC="$HERE/steering"

if [ "$UNINSTALL" = 1 ]; then
  n=0
  for f in "$SRC"/*.md; do
    b="$(basename "$f")"
    if [ -f "$DEST/$b" ]; then rm -f "$DEST/$b"; n=$((n+1)); fi
  done
  echo "Removed $n SMX steering files from $DEST"
  exit 0
fi

if [ "$REGEN" = 1 ]; then
  python3 "$HERE/tools/gen_steering.py"
fi

mkdir -p "$DEST"
n=0
for f in "$SRC"/*.md; do
  cp "$f" "$DEST/"; n=$((n+1))
done
echo "Installed $n SMX steering files into $DEST"
echo "Restart Kiro (or reload the workspace) so it picks up the new steering."
echo "Then just describe what you are testing — the matching skill loads automatically."
