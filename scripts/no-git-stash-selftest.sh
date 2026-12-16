#!/usr/bin/env bash
# #8489: no tracked script may use `git stash` in this repository.
#
# The stash is a property of the REPOSITORY, not of a worktree. Every
# `.claude/wt-*` and `/var/tmp/*` worktree on this box shares one stack while
# several agents run concurrently, so a `push` races every other lane's `pop`
# and `drop` — and neither side gets a signal. A push that exits 0 and creates
# no entry is indistinguishable from a successful one at the call site.
#
# Three incidents have already happened: two bad pops, and one silent loss on
# the write side where the file was reverted in the working tree and the entry
# was never findable.
#
# This guards the TREE rather than the agents. Guidance in
# docs/engineering-style.md covers what a human or an agent should do; this
# stops the harness itself acquiring the hazard, because a script that stashes
# exposes every lane to it at once and without any of them typing the command.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here" || exit 2

pass=0; fail=0
ok(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }

# Shared pattern builder (#20495): match `git` with zero or more global
# options (`-C <dir>`, `-c k=v`, `--git-dir[= ]<dir>`, `--work-tree[= ]<dir>`,
# `--no-pager`, etc.) before the subcommand. Using one builder for both the
# guard and the positive controls ensures option-skipping cannot silently drift.
OPT_VAL='("[^"]*"|'\''[^'\'']*'\''|[^[:space:]]+)'
GIT_OPT="((-[Cc]|--git-dir|--work-tree|--namespace|--super-prefix|--config-env)[[:space:]]+${OPT_VAL}|--?[[:alnum:]][[:alnum:]-]*(=${OPT_VAL})?)"
git_subcmd_re() {
  printf '(^|[^[:alnum:]_.-])git([[:space:]]+%s)*[[:space:]]+%s([^[:alnum:]_-]|$)' "$GIT_OPT" "$1"
}
git_opt_subcmd_re() {
  printf '(^|[^[:alnum:]_.-])git([[:space:]]+%s)+[[:space:]]+%s([^[:alnum:]_-]|$)' "$GIT_OPT" "$1"
}

STASH_RE=$(git_subcmd_re 'stash')
DIFF_RE=$(git_subcmd_re 'diff')
OPT_CMD_RE=$(git_opt_subcmd_re '(diff|status|rev-parse|add|commit|reset|mv|checkout)')

# The subject: tracked shell/python/make sources that invoke the stash.
# `git grep` so untracked scratch files and ignored build output cannot
# contribute; counted with `wc -l` rather than piped through `head`, because a
# truncated listing and an empty one are identical at the point of reading and
# this is an ABSENCE claim.
hits=$(git grep -n -E "$STASH_RE" -- \
        '*.sh' '*.py' 'Makefile' '*.mk' 'scripts/*' 'test/*' 2>/dev/null \
        | grep -v 'no-git-stash-selftest.sh' || true)
n=$(printf '%s' "$hits" | grep -c . || true)

if [ "$n" -eq 0 ]; then
  ok "no tracked script invokes git stash (bare or with global options)"
else
  bad "$n tracked script line(s) invoke git stash — every worktree on this box shares one stack:"
  printf '%s\n' "$hits" | sed 's/^/         /'
fi

# POSITIVE CONTROLS. An absence assertion is only worth what the search is
# worth: if the pattern or the pathspec has stopped matching, or cannot see
# global options like `git -C "$WT" ...`, the count above is zero for a reason
# that has nothing to do with the tree.
ctl=$(git grep -c -E "$DIFF_RE" -- \
       '*.sh' '*.py' 'Makefile' '*.mk' 'scripts/*' 'test/*' 2>/dev/null \
       | grep -v 'no-git-stash-selftest.sh' | grep -c . || true)
if [ "$ctl" -gt 0 ]; then
  ok "positive control: the same search finds 'git [opts] diff' in $ctl file(s)"
else
  bad "positive control FAILED: the search finds no 'git [opts] diff' either, so the \
zero above is about the pattern or the pathspec, not about the tree"
fi

opt_ctl=$(git grep -c -E "$OPT_CMD_RE" -- \
       '*.sh' '*.py' 'Makefile' '*.mk' 'scripts/*' 'test/*' 2>/dev/null \
       | grep -v 'no-git-stash-selftest.sh' | grep -c . || true)
if [ "$opt_ctl" -gt 0 ]; then
  ok "positive control: global-option git matcher finds option-prefixed git commands in $opt_ctl file(s)"
else
  bad "positive control FAILED: global-option git matcher finds no 'git -C ...' commands in tracked scripts"
fi

# Synthetic corpus pinning global-option bypass spellings (#20495): every
# bypass spelling must match STASH_RE, and benign git / non-stash lines must
# not false-positive.
for sample in \
  'git stash' \
  'git stash push' \
  'git -C "$WT" stash push' \
  'git -C "dir with spaces" stash' \
  'git -c user.name=x stash' \
  'git --git-dir=/tmp/g --work-tree=/tmp/w stash pop' \
  'git --git-dir /tmp/g stash' \
  'git --no-pager -C "$WT" stash list'; do
  if printf '%s\n' "$sample" | grep -q -E "$STASH_RE"; then
    ok "corpus match: $sample"
  else
    bad "corpus MISS: STASH_RE failed to match [$sample]"
  fi
done
for benign in \
  'git -C "$WT" diff' \
  'git -C "$WT" status' \
  'git commit -m "no stash"' \
  'git_stash_helper' \
  'echo "stash"'; do
  if printf '%s\n' "$benign" | grep -q -E "$STASH_RE"; then
    bad "corpus FALSE POSITIVE: STASH_RE unexpectedly matched [$benign]"
  else
    ok "corpus non-match: $benign"
  fi
done

printf '\nno-git-stash-selftest: passed=%d failed=%d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
