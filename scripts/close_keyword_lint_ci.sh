#!/usr/bin/env bash
# close_keyword_lint_ci.sh (#9551, #15241 A58-02, #19290): the CI legs, in
# the one place both the workflow and the selftest call.
#
#   PR title         -- (pull_request only) becomes the squash-landed master
#                       commit's subject, so a negated close keyword there
#                       closes an issue unchecked by the body/commit legs
#   PR body          -- (pull_request only) a scope heading there closed an
#                       issue it disclaimed
#   commit messages  -- (pull_request, push, workflow_dispatch) a negated
#                       sentence there closed another
#
# A check that ran only one leg on a PR would have caught exactly one of the
# recorded incidents. All active legs always run, and the verdict is the worse
# of them: 2 (the lint could not read its input) outranks 1 (a refusal).
#
# Inputs (environment): EVENT_NAME (defaults to pull_request when unset; an
# explicitly empty EVENT_NAME fails closed), PR_TITLE, PR_BODY, PR_NUMBER,
# BASE_SHA, HEAD_SHA. The title and body arrive through the environment and
# are never interpolated into a command line, so neither can inject shell.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
lint="$here/close_keyword_lint.py"

if [ -z "${BASE_SHA:-}" ] || [ -z "${HEAD_SHA:-}" ]; then
	echo "close_keyword_lint_ci.sh: BASE_SHA and HEAD_SHA are both required" >&2
	exit 2
fi

title_rc=0
body_rc=0
case "${EVENT_NAME-pull_request}" in
pull_request)
printf '%s' "${PR_TITLE-}" | python3 "$lint" --source "PR ${PR_NUMBER:-?} title" -
title_rc=$?

printf '%s' "${PR_BODY-}" | python3 "$lint" --source "PR ${PR_NUMBER:-?} body" -
body_rc=$?
	;;
push | workflow_dispatch)
	# No PR metadata exists on push or workflow_dispatch; check commit messages only.
	;;
*)
	echo "close_keyword_lint_ci.sh: unsupported EVENT_NAME '${EVENT_NAME}'" >&2
	exit 2
	;;
esac

python3 "$lint" --commits "${BASE_SHA}..${HEAD_SHA}"
commits_rc=$?

if [ "$title_rc" -ge 2 ] || [ "$body_rc" -ge 2 ] || [ "$commits_rc" -ge 2 ]; then
	exit 2
fi
if [ "$title_rc" -ne 0 ] || [ "$body_rc" -ne 0 ] || [ "$commits_rc" -ne 0 ]; then
	exit 1
fi
exit 0
