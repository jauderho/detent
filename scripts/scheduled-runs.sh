#!/usr/bin/env bash
#
# scheduled-runs.sh - Keep one GitHub issue that lists the workflows whose last
#                     scheduled run did not succeed.
#
# Usage:
#   scripts/scheduled-runs.sh check [--dryrun] [--verbose] [--root <path>]
#   scripts/scheduled-runs.sh selftest
#
# Commands:
#   check     For every .github/workflows/*.yml with a schedule (not this
#             script's own workflow), read the last completed scheduled run.
#             When one did not succeed, open the issue or update its text. When
#             all succeeded, close it. Only an issue opened by GitHub Actions
#             is touched. Exits 1 when a run or the issues cannot be read.
#   selftest  Run the logic against a stand-in for `gh`. Needs no network.
#
# Switches:
#   --dryrun       Print the text; change no issue.
#   --verbose, -v  Print step-level progress to stderr.
#   --root <path>  Repository root (default: parent of this script's directory).
#   -h, --help     Print this text.
#
# Environment:
#   GH_TOKEN  Read by `gh`. Needs actions:read and issues:write.
#
# Requires: bash, gh, grep, sed.

set -euo pipefail

readonly TITLE="Scheduled runs are failing"
readonly SELF="scheduled-runs.yml"

verbose=0
dryrun=0
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() {
  if [[ "${verbose}" -eq 1 ]]; then
    echo "$*" >&2
  fi
}

# failing_runs: one Markdown line for each workflow whose last completed
# scheduled run did not succeed.
failing_runs() {
  local file name run conclusion
  for file in "${root}"/.github/workflows/*.yml; do
    name="$(basename "${file}")"
    [[ "${name}" == "${SELF}" ]] && continue
    grep -q '^  schedule:' "${file}" || continue
    run="$(gh run list --workflow "${name}" --event schedule --status completed \
      --limit 1 --json conclusion,url,createdAt \
      --jq '.[] | "\(.conclusion) \(.createdAt) \(.url)"')" || {
      echo "could not read the runs of ${name}" >&2
      return 1
    }
    conclusion="${run%% *}"
    log "${name}: ${run:-no scheduled run}"
    case "${conclusion}" in
      "" | success | skipped) ;;
      *) echo "- \`${name}\`: ${run}" ;;
    esac
  done
}

cmd_check() {
  local failing number
  failing="$(failing_runs)" || return 1
  if [[ "${dryrun}" -eq 1 ]]; then
    echo "dryrun: ${failing:-every last scheduled run succeeded}"
    return 0
  fi
  number="$(gh issue list --author 'github-actions[bot]' --state open --limit 200 \
    --json number,title \
    --jq "[.[] | select(.title == \"${TITLE}\") | .number][0] // empty")" || {
    echo "could not list the issues" >&2
    return 1
  }
  if [[ -z "${failing}" ]]; then
    [[ -z "${number}" ]] ||
      gh issue close "${number}" --comment "Every last scheduled run succeeded."
  elif [[ -z "${number}" ]]; then
    gh issue create --title "${TITLE}" --body "${failing}"
  else
    gh issue edit "${number}" --body "${failing}"
  fi
}

# expect <name> <conclusion> <open issue number> <wanted output>: run cmd_check
# with a stand-in for `gh`, over a tree with one scheduled workflow.
expect() {
  local name="$1" fake_conclusion="$2" fake_issue="$3" got
  gh() {
    case "$1 $2" in
      "run list") [[ -z "${fake_conclusion}" ]] || echo "${fake_conclusion} T URL" ;;
      "issue list") echo "${fake_issue}" ;;
      *) echo "$2 $3 $4 $5" ;;
    esac
  }
  got="$(cmd_check)"
  unset -f gh
  if [[ "${got}" == "$4" ]]; then
    echo "ok   ${name}"
  else
    echo "FAIL ${name}: want '$4', got '${got}'"
    return 1
  fi
}

cmd_selftest() {
  local failed=0 line="- \`a.yml\`: failure T URL"
  root="$(mktemp -d)"
  mkdir -p "${root}/.github/workflows"
  printf 'on:\n  schedule:\n' >"${root}/.github/workflows/a.yml"
  printf 'on:\n  schedule:\n' >"${root}/.github/workflows/${SELF}"
  printf 'on:\n  push:\n' >"${root}/.github/workflows/b.yml"

  expect "a failure opens the issue" failure "" \
    "create --title ${TITLE} --body" || failed=1
  expect "a failure updates the open issue" failure 7 \
    "edit 7 --body ${line}" || failed=1
  expect "a cancelled run counts as a failure" cancelled 7 \
    "edit 7 --body ${line/failure/cancelled}" || failed=1
  expect "success closes the issue" success 7 \
    "close 7 --comment Every last scheduled run succeeded." || failed=1
  expect "success with no issue does nothing" success "" "" || failed=1
  expect "a workflow that never ran is not a failure" "" "" "" || failed=1

  rm "${root}"/.github/workflows/*.yml
  rmdir "${root}/.github/workflows" "${root}/.github" "${root}"
  return "${failed}"
}

usage() {
  sed -n '2,/^set -/p' "$0" | sed '$d'
}

cmd="${1:-}"
[[ $# -gt 0 ]] && shift
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dryrun) dryrun=1 ;;
    --verbose | -v) verbose=1 ;;
    --root)
      root="$2"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

case "${cmd}" in
  check) cmd_check ;;
  selftest) cmd_selftest ;;
  -h | --help) usage ;;
  *)
    echo "usage: $0 check|selftest [switches]" >&2
    exit 2
    ;;
esac
