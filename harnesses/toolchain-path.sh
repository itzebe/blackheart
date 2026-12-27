#!/usr/bin/env bash
# Put the repository's own toolchain on PATH, for the harness scripts.
#
# The same directories `blackheart.engines.solidity.base.toolchain_bin_dirs()`
# searches, in the same order: `blackheart engines bootstrap` installs Foundry
# into ~/.blackheart/bin, which is not on PATH, so a script that called `forge`
# by name failed with "command not found" on a host where forge was installed and
# working. The previous fix hardcoded /home/openhands/.foundry/bin, which only
# works for one username.
#
# Source it, do not execute it:   . "$(dirname "$0")/../toolchain-path.sh"
_blackheart_toolchain_dirs=(
  "$HOME/.blackheart/bin"
  "$HOME/.foundry/bin"
  "$HOME/.cargo/bin"
  "$HOME/go/bin"
  "$HOME/.local/bin"
  "/usr/local/go/bin"
)
for _dir in "${_blackheart_toolchain_dirs[@]}"; do
  if [ -d "$_dir" ]; then
    case ":$PATH:" in
      *":$_dir:"*) ;;
      *) PATH="$_dir:$PATH" ;;
    esac
  fi
done
export PATH
unset _dir
