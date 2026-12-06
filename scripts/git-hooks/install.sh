#!/usr/bin/env bash
# install.sh (#9551, #19534): install the commit-msg and pre-push hooks into
# this clone's hooks directory, honouring core.hooksPath.
#
# What is installed is a small DELEGATOR for each hook that runs
# scripts/git-hooks/<name> from the worktree in use. Updating the tracked hooks
# therefore needs no reinstall, and a worktree that does not have them is not
# blocked.
#
# Refuses to replace a DIFFERENT existing hook, because silently overwriting
# someone's hook is its own defect. Idempotent when the delegator is already
# present.
set -euo pipefail

hooks=$(git rev-parse --git-path hooks)
case "$hooks" in
/*) ;;
*) hooks="$(pwd)/$hooks" ;;
esac

mkdir -p "$hooks"

install_hook() {
	local name="$1"
	local target="$hooks/$name"
	local delegator
	# shellcheck disable=SC2016 # the delegator is written out literally; it expands when git runs it
	delegator='#!/bin/sh
# Installed by `make install-git-hooks` (#9551). Delegates to the tracked hook
# in the worktree being committed to; a worktree without it is not blocked.
top=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
hook="$top/scripts/git-hooks/'"$name"'"
[ -f "$hook" ] || exit 0
exec sh "$hook" "$@"'

	if [ -e "$target" ] || [ -L "$target" ]; then
		if [ -f "$target" ] && [ ! -L "$target" ] && [ "$(cat "$target")" = "$delegator" ]; then
			chmod +x "$target"
			echo "install-git-hooks: already installed at $target"
			return 0
		fi
		echo "install-git-hooks: REFUSING to replace a different existing hook at $target" >&2
		if [ "$name" = "commit-msg" ]; then
			echo "  To chain it, add this line to that hook:" >&2
			# shellcheck disable=SC2016 # printed literally for the operator to paste
			echo '    sh "$(git rev-parse --show-toplevel)/scripts/git-hooks/commit-msg" "$1" || exit $?' >&2
		else
			echo "  To chain it without losing stdin, buffer stdin once in that hook:" >&2
			# shellcheck disable=SC2016 # printed literally for the operator to paste
			echo '    refs=$(cat)' >&2
			# shellcheck disable=SC2016 # printed literally for the operator to paste
			echo '    printf '\''%s\n'\'' "$refs" | sh "$(git rev-parse --show-toplevel)/scripts/git-hooks/'"$name"'" "$@" || exit $?' >&2
			# shellcheck disable=SC2016 # printed literally for the operator to paste
			echo '    # then pass `printf '\''%s\n'\'' "$refs" | ...` to your existing hook logic' >&2
		fi
		return 1
	fi
	printf '%s\n' "$delegator" >"$target"
	chmod +x "$target"
	echo "install-git-hooks: installed $target"
}

status=0
for hook_name in commit-msg pre-push; do
	if ! install_hook "$hook_name"; then
		status=1
	fi
done
exit "$status"
