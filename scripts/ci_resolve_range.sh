#!/usr/bin/env bash
# ci_resolve_range.sh (#19290): resolve BASE_SHA, HEAD_SHA, and range metadata
# across GitHub Actions event types (`push`, `workflow_dispatch`,
# `pull_request`).
#
# Inputs (environment; passed via workflow `env:`, never interpolated into
# shell command lines):
#   EVENT_NAME         pull_request | push | workflow_dispatch
#   PR_BASE_SHA        github.event.pull_request.base.sha  (pull_request)
#   PR_HEAD_SHA        github.event.pull_request.head.sha  (pull_request)
#   PUSH_BEFORE        github.event.before                 (push)
#   HEAD_SHA           github.sha (defaults to HEAD)       (push, workflow_dispatch)
#   DISPATCH_BASE_REF  inputs.base_ref (defaults to HEAD~1)(workflow_dispatch)
#
# Modes:
#   (default)          prints `BASE_SHA=<sha>`, `HEAD_SHA=<sha>`, and
#                      `HAS_16723=<true|false>` to stdout
#   --github-output    appends `base_sha=<sha>`, `head_sha=<sha>`, and
#                      `has_16723=<true|false>` to $GITHUB_OUTPUT (fails
#                      closed if GITHUB_OUTPUT is unset)
#
# Edge cases:
#   - `push` initial push / new branch (`PUSH_BEFORE` is all-zeros or empty)
#     or rewritten history (`PUSH_BEFORE` not present as a commit in the clone):
#     falls back to `${HEAD_SHA}~1`.
#   - Leading `-` (git option injection) and leading `^` (git rev-negation,
#     where `git rev-parse --verify "^HEAD^{commit}"` exits 0 with `^<sha>`)
#     are explicitly rejected, and every resolved SHA is validated against
#     full 40-hex (SHA-1) or 64-hex (SHA-256).
#   - Unknown `EVENT_NAME`, unresolvable commit SHA, or root-only repo with no
#     parent commit fails closed (exit 2).
set -euo pipefail

ZERO_SHA="0000000000000000000000000000000000000000"

die() {
	echo "ci_resolve_range.sh: $*" >&2
	exit 2
}

is_commit_sha() {
	[[ "$1" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]
}

reject_unsafe_ref() {
	local label=$1 ref=$2
	case "$ref" in
	-* | ^*)
		die "$label '$ref' must not start with '-' or '^'"
		;;
	esac
}

resolve_commit() {
	local label=$1 ref=$2
	if [ -z "$ref" ]; then
		die "$label is empty"
	fi
	reject_unsafe_ref "$label" "$ref"
	local sha
	sha=$(git rev-parse --verify --quiet "${ref}^{commit}" 2>/dev/null) ||
		die "$label '$ref' does not resolve to a commit"
	if ! is_commit_sha "$sha"; then
		die "$label '$ref' resolved to non-SHA '$sha'"
	fi
	printf '%s' "$sha"
}

write_github_output=0
while [ "$#" -gt 0 ]; do
	case "$1" in
	--github-output)
		write_github_output=1
		shift
		;;
	*)
		die "usage: $0 [--github-output]"
		;;
	esac
done

event_name="${EVENT_NAME:-}"
if [ -z "$event_name" ]; then
	die "EVENT_NAME is required"
fi

base_sha=""
head_sha=""

case "$event_name" in
pull_request)
	base_sha=$(resolve_commit "PR_BASE_SHA" "${PR_BASE_SHA:-}")
	head_sha=$(resolve_commit "PR_HEAD_SHA" "${PR_HEAD_SHA:-}")
	;;
push)
	head_sha=$(resolve_commit "HEAD_SHA" "${HEAD_SHA:-HEAD}")
	before="${PUSH_BEFORE:-}"
	if [ -n "$before" ] && [ "$before" != "$ZERO_SHA" ]; then
		reject_unsafe_ref "PUSH_BEFORE" "$before"
		if resolved=$(git rev-parse --verify --quiet "${before}^{commit}" 2>/dev/null); then
			if ! is_commit_sha "$resolved"; then
				die "PUSH_BEFORE '$before' resolved to non-SHA '$resolved'"
			fi
			base_sha="$resolved"
		else
			echo "ci_resolve_range.sh: PUSH_BEFORE '$before' not present in clone; falling back to ${head_sha}~1" >&2
			base_sha=$(resolve_commit "fallback ${head_sha}~1" "${head_sha}~1")
		fi
	else
		echo "ci_resolve_range.sh: initial/new-branch push (PUSH_BEFORE='${before}'); falling back to ${head_sha}~1" >&2
		base_sha=$(resolve_commit "fallback ${head_sha}~1" "${head_sha}~1")
	fi
	;;
workflow_dispatch)
	head_sha=$(resolve_commit "HEAD_SHA" "${HEAD_SHA:-HEAD}")
	dispatch_base="${DISPATCH_BASE_REF:-}"
	if [ -z "$dispatch_base" ]; then
		dispatch_base="${head_sha}~1"
	fi
	base_sha=$(resolve_commit "DISPATCH_BASE_REF" "$dispatch_base")
	;;
*)
	die "unsupported EVENT_NAME '$event_name' (expected pull_request, push, or workflow_dispatch)"
	;;
esac

has_16723=false
if [ -n "$(git log --fixed-strings --grep='#16723' --format=%H -n 1 "${base_sha}..${head_sha}" 2>/dev/null)" ]; then
	has_16723=true
fi

if [ "$write_github_output" -eq 1 ]; then
	if [ -z "${GITHUB_OUTPUT:-}" ]; then
		die "GITHUB_OUTPUT is required with --github-output"
	fi
	{
		printf 'base_sha=%s\n' "$base_sha"
		printf 'head_sha=%s\n' "$head_sha"
		printf 'has_16723=%s\n' "$has_16723"
	} >>"$GITHUB_OUTPUT"
else
	printf 'BASE_SHA=%s\n' "$base_sha"
	printf 'HEAD_SHA=%s\n' "$head_sha"
	printf 'HAS_16723=%s\n' "$has_16723"
fi
