#!/bin/bash
# reset-host.sh — restore a self-hosted runner after a BuildFence job that
# never reached teardown (runner killed, host rebooted mid-job, cancelled
# before the post step). Safe to run at any time: it only undoes what is
# present. Suitable as the runner's ACTIONS_RUNNER_HOOK_JOB_COMPLETED script.
#
#   bash native-proxy/reset-host.sh [--all] [--force]
#
#   --all    also delete the last job's logs and report
#   --force  restore even while another runner's session looks live
#
# Runs as the runner user (it uses sudo) or as root. The session owner is
# RUNNER_NAME, which runner job hooks have; sudo strips it.
set -euo pipefail

# shellcheck source=native-proxy/host_state.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/host_state.sh"
pw_ensure_sudo

PURGE=""
FORCE="false"
for arg in "$@"; do
    case "${arg}" in
        --all) PURGE="--purge-artifacts" ;;
        --force) FORCE="true" ;;
        *) echo "usage: reset-host.sh [--all] [--force]" >&2; exit 2 ;;
    esac
done

pw_adopt_legacy_state
if [ "${FORCE}" != "true" ] && pw_foreign_session; then
    echo "BuildFence: runner '$(pw_baseline_get OWNER)' has a live session on this host — leaving it alone (--force to override)." >&2
    exit 1
fi
left="$(pw_leftovers)"
if [ -z "${left}" ]; then
    echo "BuildFence: nothing to restore."
    exit 0
fi
echo "BuildFence: restoring host (${left})"
pw_restore_host ${PURGE}
left="$(pw_leftovers)"
if [ -n "${left}" ]; then
    echo "BuildFence: could not fully restore the host; still present: ${left}" >&2
    exit 1
fi
echo "BuildFence: host restored."
