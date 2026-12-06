#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ORIG_ARGS=("$@")
ENV_FILE="${BPFRX_CLUSTER_ENV:-${PROJECT_ROOT}/test/incus/loss-userspace-cluster.env}"
WITH_PERF=0
PUSH=0
SMOKE_MODE="${SMOKE_MODE:-matrix}"

while [[ $# -gt 0 ]]; do
	case "$1" in
	--perf) WITH_PERF=1 ;;
	--push) PUSH=1 ;;
	--smoke-matrix | --full-matrix) SMOKE_MODE="matrix" ;;
	--fast) SMOKE_MODE="fast" ;;
	--env)
		if [[ $# -lt 2 ]]; then
			echo "error: --env requires a value" >&2
			exit 2
		fi
		ENV_FILE="$2"
		shift
		;;
	*)
		echo "unknown arg: $1" >&2
		exit 2
		;;
	esac
	shift
done

if [[ -z "${ENV_FILE}" || ! -f "${ENV_FILE}" ]]; then
	echo "error: missing or empty cluster env file: ${ENV_FILE}" >&2
	exit 2
fi
ENV_FILE="$(realpath -- "${ENV_FILE}")"

validation_args=(--env "${ENV_FILE}")
case "$SMOKE_MODE" in
matrix | full | full-matrix | smoke-matrix) validation_args+=(--smoke-matrix) ;;
fast | legacy) validation_args+=(--fast) ;;
*)
	echo "unknown SMOKE_MODE: ${SMOKE_MODE}" >&2
	exit 2
	;;
esac
if [[ ${WITH_PERF} -eq 1 ]]; then
	validation_args+=(--perf)
fi

BRANCH="$(git -C "${PROJECT_ROOT}" rev-parse --abbrev-ref HEAD)"
HEAD_BEFORE="$(git -C "${PROJECT_ROOT}" rev-parse HEAD)"

# #19559: never push before validation, never push a dirty tree, and never push
# protected or detached branches blindly (docs/engineering-style.md).
if [[ ${PUSH} -eq 1 ]]; then
	case "${BRANCH}" in
	"" | master | main | HEAD)
		echo "error: refusing --push on protected or detached branch '${BRANCH}'" >&2
		exit 2
		;;
	esac
	if [[ -n "$(git -C "${PROJECT_ROOT}" status --porcelain)" ]]; then
		echo "error: refusing --push with a dirty working tree; commit or clean changes first" >&2
		exit 2
	fi
fi

# #1875/#19559: hold ONE shared-cluster lock cell across deploy + validation +
# build-identity attestation so another lane cannot interleave between deploy
# and measurement. Keep the caller's CWD across self-reexec so relative --env
# paths resolve identically before and after re-exec; cd to PROJECT_ROOT inside
# the cell.
export BPFRX_CLUSTER_ENV="${ENV_FILE}"
_CELL_DIR="${PROJECT_ROOT}/test/incus"
# shellcheck source=test/incus/cluster-cell.sh
source "${_CELL_DIR}/cluster-cell.sh"
# shellcheck source=test/incus/cluster-build-identity.sh
source "${_CELL_DIR}/cluster-build-identity.sh"
xpf_enter_destructive_cluster_cell "userspace-phase-cycle ${ORIG_ARGS[*]:-}" "${SCRIPT_DIR}/userspace-phase-cycle.sh" "${ORIG_ARGS[@]}"

cd "${PROJECT_ROOT}"

printf '==> userspace-phase-cycle HEAD: %s (branch: %s)\n' "${HEAD_BEFORE}" "${BRANCH}"
BPFRX_CLUSTER_ENV="${ENV_FILE}" "${PROJECT_ROOT}/test/incus/cluster-setup.sh" deploy all
xpf_assert_cluster_build_unchanged

"${PROJECT_ROOT}/scripts/userspace-ha-validation.sh" "${validation_args[@]}"
xpf_assert_cluster_build_unchanged

if [[ ${PUSH} -eq 1 ]]; then
	BRANCH_AFTER="$(git -C "${PROJECT_ROOT}" rev-parse --abbrev-ref HEAD)"
	HEAD_AFTER="$(git -C "${PROJECT_ROOT}" rev-parse HEAD)"
	case "${BRANCH_AFTER}" in
	"" | master | main | HEAD)
		echo "error: refusing post-validation push on protected or detached branch '${BRANCH_AFTER}'" >&2
		exit 2
		;;
	esac
	if [[ "${BRANCH_AFTER}" != "${BRANCH}" ]]; then
		echo "error: refusing post-validation push because branch changed during validation (${BRANCH} -> ${BRANCH_AFTER})" >&2
		exit 2
	fi
	if [[ "${HEAD_AFTER}" != "${HEAD_BEFORE}" ]]; then
		echo "error: refusing post-validation push because HEAD changed during validation (${HEAD_BEFORE} -> ${HEAD_AFTER})" >&2
		exit 2
	fi
	git -C "${PROJECT_ROOT}" push origin "${BRANCH_AFTER}"
fi
