#!/usr/bin/env bash
# Make a full release tree for penguin out of a one-cell tree.
#
#   fill-kernels-tree.sh PENGUIN_FLAKE_LOCK CELL_TREE OUT
#
# CELL_TREE is this repo's `kernels-<cell>` output: one module, its ISF and a
# BUILT_AGAINST.txt naming that one cell. penguin requires its igloo-driver
# input to hold a module for every kernel cell it stages, each built against
# exactly the kernel it stages (nix/check-built-against.nix), so a one-cell
# tree fails penguin's evaluation.
#
# OUT gets the igloo_driver release that PENGUIN_FLAKE_LOCK pins (fetched by
# that lock's url and narHash, so it is the same store path penguin would use)
# with CELL_TREE's module and ISF in place of the release's for that cell.
# Every other cell is the pinned release, unchanged.
#
# The cell's BUILT_AGAINST.txt line has to name the same kernel store path in
# both trees. If it does not, this tree locks a different linux_builder from
# the one penguin's pinned release was built against: the guest would run this
# module on a kernel it was not compiled for, and penguin's check would refuse
# the tree anyway. That is reported here, with both sides, and OUT is not made.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 PENGUIN_FLAKE_LOCK CELL_TREE OUT" >&2
  exit 2
fi
lock=$(readlink -f "$1")
cell_tree=$(readlink -f "$2")
out=$3

if [ -e "$out" ]; then
  echo "$out already exists" >&2
  exit 2
fi

err() { echo "::error::$*" >&2; }

# "  4.10/armel<TAB>/nix/store/...-igloo-kernel-4.10-armel", the same lines
# penguin's check parses.
cell_lines() {
  grep -E '^[[:space:]]*[0-9][0-9.]*/[^[:space:]/]+[[:space:]]+/nix/store/' "$1" \
    | awk '{print $1, $2}' || true
}
lb_rev() {
  sed -n 's/^[[:space:]]*linux_builder:[[:space:]]*\([^[:space:]]*\).*/\1/p' "$1" | head -n1
}

# The release penguin pins. fetchTree verifies the lock's narHash, so this is
# byte-for-byte what penguin's own evaluation stages.
# shellcheck disable=SC2016  # a Nix expression, not shell
release=$(PENGUIN_LOCK=$lock nix eval --impure --raw --expr '
  let
    lock = builtins.fromJSON (builtins.readFile (builtins.getEnv "PENGUIN_LOCK"));
    node = lock.nodes.${lock.nodes.${lock.root}.inputs.igloo-driver};
  in (builtins.fetchTree node.locked).outPath')
release_url=$(python3 -c '
import json, sys
l = json.load(open(sys.argv[1]))
n = l["nodes"][l["nodes"][l["root"]]["inputs"]["igloo-driver"]]
print(n["locked"].get("url", n["locked"]))' "$lock")
echo "penguin's pinned driver: $release_url"
echo "  -> $release"

if [ ! -f "$release/BUILT_AGAINST.txt" ]; then
  err "penguin's pinned driver ($release_url) has no top-level BUILT_AGAINST.txt; cannot fill from it"
  exit 1
fi

mapfile -t mine < <(cell_lines "$cell_tree/BUILT_AGAINST.txt")
if [ "${#mine[@]}" -ne 1 ]; then
  err "$cell_tree/BUILT_AGAINST.txt names ${#mine[@]} cells; expected exactly one (a kernels-<cell> output)"
  exit 1
fi
read -r cell kernel <<<"${mine[0]}"
ver=${cell%%/*}
target=${cell#*/}

theirs=$(cell_lines "$release/BUILT_AGAINST.txt" | awk -v c="$cell" '$1 == c {print $2}')
if [ -z "$theirs" ]; then
  err "penguin's pinned driver ($release_url) has no module for $cell, so penguin does not stage that kernel; pick a cell it ships"
  exit 1
fi

if [ "$kernel" != "$theirs" ]; then
  err "this tree's $cell module was built against a different kernel from the one penguin stages"
  cat >&2 <<MSG

  $cell
    this tree's module built against: $kernel
      (linux_builder $(lb_rev "$cell_tree/BUILT_AGAINST.txt"))
    penguin stages:                   $theirs
      (linux_builder $(lb_rev "$release/BUILT_AGAINST.txt"), per $release_url)

  penguin requires every module in its igloo-driver input to be built against
  the exact kernel it stages (nix/check-built-against.nix), and this job fills
  every other cell from the release penguin pins. So this tree's flake.lock
  must resolve linux-builder to the same kernels as penguin's lock does.

  If this change moves linux_builder, there is nothing to fill from: build
  every cell from this tree (the kernels output) and build penguin with its
  linux-builder input overridden to this tree's, as guest-tests.yml does.
MSG
  exit 1
fi

# The files penguin stages for this cell, in both trees: igloo.ko.<target> and
# its ISF. A mismatch means the release layout changed under us.
list() {
  local f
  for f in "$1/$ver/igloo.ko.$target" "$1/$ver/igloo.ko.$target".*; do
    [ -f "$f" ] && basename "$f"
  done | sort
}
if [ -z "$(list "$cell_tree")" ] || [ "$(list "$cell_tree")" != "$(list "$release")" ]; then
  err "$cell: this tree has [$(list "$cell_tree" | tr '\n' ' ')] but the pinned release has [$(list "$release" | tr '\n' ' ')]"
  exit 1
fi

cp -a "$release" "$out"
chmod -R u+w "$out"
while read -r f; do
  cp --no-preserve=mode,ownership "$cell_tree/$ver/$f" "$out/$ver/$f"
done < <(list "$cell_tree")
cat >> "$out/BUILT_AGAINST.txt" <<NOTE

Guest-test tree, not a release: $cell holds an unreleased igloo_driver build
(same kernel as above); every other cell is $release_url.
NOTE

echo "filled: $cell from $cell_tree, $(cell_lines "$out/BUILT_AGAINST.txt" | wc -l) cells in all"
(cd "$out" && find . -path "./$ver/igloo.ko.$target*" -type f -exec sha256sum {} +)
