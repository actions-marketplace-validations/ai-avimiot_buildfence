#!/bin/bash
# setup.sh — BuildFence native proxy setup for GitHub Actions runners.
#
# Installs mitmproxy, generates a CA certificate, starts mitmdump as a
# background process under a dedicated user, optionally starts a Python DNS
# interceptor, and configures iptables for transparent interception.
set -euo pipefail

# Teardown prefers this file over the environment; one left by an earlier job
# that never tore down must not speak for this one, even if setup exits early.
sudo -n rm -f /opt/buildfence/run/settings.env < /dev/null 2> /dev/null || true

# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------
# Raw policy-file input. Empty ("") means auto-resolve (common + per-pipeline).
POLICY_FILE_INPUT="${INPUT_POLICY_FILE:-}"
MODE="${INPUT_MODE:-enforce}"
case "${MODE}" in
    monitor|enforce) ;;
    *)
        echo "ERROR: mode must be monitor or enforce — got '${MODE}'" >&2
        exit 1
        ;;
esac
# Enforce mode: fail the job when a connection was blocked (default), unless the
# caller opts out to block-but-continue. Consumed by teardown.
FAIL_ON_BLOCK="${INPUT_FAIL_ON_BLOCK:-true}"
PROXY_PORT="${INPUT_PROXY_PORT:-8080}"

# Validate proxy-port
if ! [[ "${PROXY_PORT}" =~ ^[0-9]+$ ]] || [ "${PROXY_PORT}" -lt 1 ] || [ "${PROXY_PORT}" -gt 65535 ]; then
    echo "ERROR: proxy-port must be a number between 1 and 65535, got '${PROXY_PORT}'" >&2
    exit 1
fi

ENABLE_DNS="${INPUT_DNS:-true}"
ACTION_PATH="${INPUT_ACTION_PATH:-.}"
ENABLE_TRANSPARENT="${INPUT_TRANSPARENT:-true}"
# TLS interception (the MITM). When false, no CA is generated or trusted and
# no proxy runs, so certificate-pinned and mutual-TLS clients work unchanged —
# at the cost of body/path/query inspection and upstream-cert verification.
# Interception cannot happen without the proxy, so disabling it also forces
# transparent mode off: the iptables redirect would point at a proxy that
# isn't there. DNS enforcement and conntrack logging are independent and stay.
ENABLE_TLS_INTERCEPT="${INPUT_TLS_INTERCEPT:-true}"
if [ "${ENABLE_TLS_INTERCEPT}" != "true" ]; then
    if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
        echo "BuildFence: tls-intercept=false — running without MITM; DNS enforcement + connection logging only."
    fi
    ENABLE_TRANSPARENT="false"
fi
# Connection attribution: which client — and which process — made each request.
#   off      nothing recorded
#   client   the User-Agent inside the decrypted request (free, no privileges)
#   process  additionally runs a root helper that joins the kernel socket table
#            and audit connect() records, naming the actual process
# An action input rather than a policy key: it decides whether a privileged
# process runs on the runner, which is infrastructure, not allowlist policy.
ATTRIBUTION_MODE="${INPUT_ATTRIBUTION:-client}"
case "${ATTRIBUTION_MODE}" in
    off|client|process) ;;
    *)
        echo "ERROR: attribution must be one of off, client, process — got '${ATTRIBUTION_MODE}'" >&2
        exit 1
        ;;
esac
# Recording a command line can republish a token that was passed as an
# argument, so it is opt-in and scrubbed against both the job's watched values
# and the generic credential patterns before it is written anywhere.
ATTRIBUTION_CMDLINE="${INPUT_ATTRIBUTION_CMDLINE:-false}"
# client mode reads the User-Agent out of a decrypted request, which only
# exists when the proxy terminates TLS. Without interception the helper is the
# only source left, so plain client mode has nothing to report.
if [ "${ENABLE_TLS_INTERCEPT}" != "true" ] && [ "${ATTRIBUTION_MODE}" = "client" ]; then
    echo "BuildFence: attribution=client needs TLS interception to read a User-Agent — no attribution will be recorded (use attribution: process)."
fi
# Report-only step labels; see policy/steps.py.
STEP_ATTRIBUTION="${INPUT_STEP_ATTRIBUTION:-true}"
case "${STEP_ATTRIBUTION}" in
    true|false) ;;
    *)
        echo "ERROR: step-attribution must be true or false — got '${STEP_ATTRIBUTION}'" >&2
        exit 1
        ;;
esac
# Egress from containers on Docker bridges (docker0, br-*), which crosses
# PREROUTING/FORWARD and never meets the OUTPUT redirect:
#   false      not intercepted (logged as IP metadata at best)
#   true       redirected to the proxy; TLS is relayed undecrypted after an
#              SNI + destination check, since a container does not trust the CA
#   intercept  redirected and TLS-terminated; containers must trust the CA
case "${INPUT_CONTAINER_EGRESS:-false}" in
    false|"") CONTAINER_EGRESS="off" ;;
    true) CONTAINER_EGRESS="relay" ;;
    intercept) CONTAINER_EGRESS="intercept" ;;
    *)
        echo "ERROR: container-egress must be one of false, true, intercept — got '${INPUT_CONTAINER_EGRESS}'" >&2
        exit 1
        ;;
esac
if [ "${CONTAINER_EGRESS}" != "off" ] && [ "${ENABLE_TRANSPARENT}" != "true" ]; then
    # Asked-for enforcement that cannot be delivered is an error, not a warning.
    echo "ERROR: container-egress needs the transparent proxy (transparent: true, tls-intercept: true)" >&2
    exit 1
fi
FAIL_FAST="${INPUT_FAIL_FAST:-false}"
IP_ENRICHMENT="${INPUT_IP_ENRICHMENT:-false}"
GH_TOKEN_INPUT="${INPUT_GITHUB_TOKEN:-}"
# Startup canary: true (fail setup if the intercept records nothing),
# warn (log a warning and continue), false (skip the canary).
CANARY="${INPUT_CANARY:-true}"
# Baseline diff (opt-in): report destinations a committed baseline policy does
# not contain. previous-run is resolved by the JS wrapper before this script
# runs and handed over as INPUT_BASELINE_FILE (empty when none was found).
BASELINE_FILE_INPUT="${INPUT_BASELINE_FILE:-}"
BASELINE_FROM="${INPUT_BASELINE_FROM:-}"
BASELINE_LABEL="${INPUT_BASELINE_LABEL:-${BASELINE_FILE_INPUT}}"
BASELINE_LABEL="$(printf '%s' "${BASELINE_LABEL}" | tr -d '\r\n')"
FAIL_ON_NEW_DESTINATION="${INPUT_FAIL_ON_NEW_DESTINATION:-false}"
case "${BASELINE_FROM}" in
    ""|file|previous-run) ;;
    *)
        echo "ERROR: baseline-from must be file or previous-run — got '${BASELINE_FROM}'" >&2
        exit 1
        ;;
esac
case "${FAIL_ON_NEW_DESTINATION}" in
    true|false) ;;
    *)
        echo "ERROR: fail-on-new-destination must be true or false — got '${FAIL_ON_NEW_DESTINATION}'" >&2
        exit 1
        ;;
esac
BASELINE_ENABLED="false"
if [ -n "${BASELINE_FILE_INPUT}" ] || [ "${BASELINE_FROM}" = "previous-run" ]; then
    BASELINE_ENABLED="true"
fi
if [ "${FAIL_ON_NEW_DESTINATION}" = "true" ] && [ "${BASELINE_ENABLED}" != "true" ]; then
    echo "ERROR: fail-on-new-destination needs baseline-file or baseline-from: previous-run" >&2
    exit 1
fi
if [ -n "${BASELINE_FILE_INPUT}" ] && [ ! -f "${BASELINE_FILE_INPUT}" ]; then
    echo "ERROR: baseline-file '${BASELINE_FILE_INPUT}' does not exist" >&2
    exit 1
fi
# Privilege lockdown, applied as setup's last act (section 9b). Once sudo is
# gone nothing can undo either one, so teardown leaves the runner as it is.
DISABLE_SUDO="${INPUT_DISABLE_SUDO:-false}"
DISABLE_DOCKER="${INPUT_DISABLE_DOCKER:-false}"
for _knob in "disable-sudo=${DISABLE_SUDO}" "disable-docker=${DISABLE_DOCKER}"; do
    case "${_knob#*=}" in
        true|false) ;;
        *)
            echo "ERROR: ${_knob%%=*} must be true or false — got '${_knob#*=}'" >&2
            exit 1
            ;;
    esac
done
RUNNER_USER="$(id -un)"
if [ "${DISABLE_SUDO}" = "true" ]; then
    # A self-hosted runner would carry the lockdown into every later job.
    if [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]; then
        echo "ERROR: disable-sudo is supported only on GitHub-hosted runners (RUNNER_ENVIRONMENT='${RUNNER_ENVIRONMENT:-}'): the lockdown cannot be undone without root, so on a reused runner it would outlive the job." >&2
        exit 1
    fi
    if [ "$(id -u)" = "0" ]; then
        echo "ERROR: disable-sudo: the job already runs as root, so there is no privilege to remove." >&2
        exit 1
    fi
    if ! [[ "${RUNNER_USER}" =~ ^[a-z_][a-z0-9_-]*$ ]]; then
        echo "ERROR: disable-sudo: unexpected runner user name '${RUNNER_USER}'" >&2
        exit 1
    fi
    if [ "${ENABLE_TRANSPARENT}" != "true" ] && [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
        echo "::warning title=BuildFence setup::disable-sudo with transparent: false: the proxy runs as ${RUNNER_USER}, so any step can stop it or ignore HTTP_PROXY. The lockdown keeps the DNS rules in place but does not make the proxy a boundary."
    fi
fi

CA_DIR="/tmp/nfw-ca"
LOG_DIR="/tmp/monitor-logs"
PID_FILE="/tmp/nfw-proxy.pid"
# Watched secret values for payload scanning, 0600 and owned by the proxy user.
# Removed by the rollback trap and by teardown.sh.
WATCH_SECRETS_FILE="/tmp/nfw-watch-secrets.json"
# Attribution helper: a root-owned daemon answering "which process owns this
# socket". Separate from the proxy because /proc/<pid>/fd is readable only by
# the process owner or root, and the proxy deliberately does not run as root.
ATTRIBUTION_SOCKET="/tmp/nfw-attribution.sock"
ATTRIBUTION_EVENTS="/tmp/nfw-attribution-events.jsonl"
ATTRIBUTION_PID_FILE="/tmp/nfw-attribution.pid"

ACTION_PATH="$(realpath "${ACTION_PATH}")"
PROJECT_ROOT="$(dirname "${ACTION_PATH}")"

# ---------------------------------------------------------------------------
# Rollback on failure
# ---------------------------------------------------------------------------
# A partial setup must never leave the runner broken: stopping systemd-resolved
# without a replacement DNS server (or leaving iptables rules pointing at a
# dead proxy) wedges every subsequent step of the job. Any non-zero exit rolls
# back the network changes made so far.
RESOLVED_STOPPED="false"
IPTABLES_INSTALLED="false"
CONN_LOG4_INSTALLED="false"
FORWARD_LOG_INSTALLED="false"
IP6TABLES_INSTALLED="false"
PROXY_CT_ZONE_INSTALLED="false"
CTR_RULES_INSTALLED="false"
CTR_DOCKER_USER_CREATED="false"
CONTAINER_DNS_PORT="15353"
CTR_ZONE_EXEMPT="false"
CTR_FWD_JUMP="false"
CTR6_RULES_INSTALLED="false"
CTR6_DOCKER_USER_CREATED="false"
CTR6_FWD_JUMP="false"
INPUT_GUARD_INSTALLED="false"
BLINDSPOT_IPV6="false"
BLINDSPOT_DOCKER="false"
RESOLV_CONF_BACKUP="/tmp/nfw-resolv.conf.bak"
SUDO_LOCKED="false"
DOCKER_SOCK="/var/run/docker.sock"
DOCKER_SOCK_LOCKED="false"
DOCKER_SOCK_MODE=""

# Container-egress rules (section 7). teardown.sh removes the same set.
remove_container_rules() {
    sudo iptables -t raw -D OUTPUT -o docker0 -p tcp -m owner --uid-owner buildfenceuser -j RETURN 2>/dev/null || true
    sudo iptables -t raw -D OUTPUT -o br-+ -p tcp -m owner --uid-owner buildfenceuser -j RETURN 2>/dev/null || true
    sudo iptables -t nat -D PREROUTING -i docker0 -j BUILDFENCE-CTR 2>/dev/null || true
    sudo iptables -t nat -D PREROUTING -i br-+ -j BUILDFENCE-CTR 2>/dev/null || true
    sudo iptables -t nat -D BUILDFENCE-CTR -p udp --dport 53 -j REDIRECT --to-ports "${CONTAINER_DNS_PORT}" 2>/dev/null || true
    sudo iptables -t nat -D BUILDFENCE-CTR -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true
    sudo iptables -t nat -D BUILDFENCE-CTR -d 172.16.0.0/12 -j RETURN 2>/dev/null || true
    sudo iptables -t nat -D BUILDFENCE-CTR -d 192.168.0.0/16 -j RETURN 2>/dev/null || true
    sudo iptables -t nat -D BUILDFENCE-CTR -p tcp --dport 443 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || true
    sudo iptables -t nat -D BUILDFENCE-CTR -p tcp --dport 80 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || true
    sudo iptables -t nat -F BUILDFENCE-CTR 2>/dev/null || true
    sudo iptables -t nat -X BUILDFENCE-CTR 2>/dev/null || true
    sudo iptables -D DOCKER-USER -j BUILDFENCE-CTR-FWD 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-FWD -o docker0 -j RETURN 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-FWD -o br-+ -j RETURN 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: " 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-FWD -i docker0 -g BUILDFENCE-CTR-ENF 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-FWD -i br-+ -g BUILDFENCE-CTR-ENF 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    sudo iptables -F BUILDFENCE-CTR-FWD 2>/dev/null || true
    sudo iptables -X BUILDFENCE-CTR-FWD 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-ENF -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-ENF -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-ENF -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-ENF -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    sudo iptables -D BUILDFENCE-CTR-ENF -p tcp --dport 53 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    sudo iptables -F BUILDFENCE-CTR-ENF 2>/dev/null || true
    sudo iptables -X BUILDFENCE-CTR-ENF 2>/dev/null || true
    # Docker deletes and re-inserts its FORWARD jump when it starts, so once
    # its DOCKER chain exists the jump and chain are Docker's, not ours.
    if { [ "${CTR_FWD_JUMP}" = "true" ] || [ "${CTR_DOCKER_USER_CREATED}" = "true" ]; } \
        && ! sudo iptables -n -L DOCKER > /dev/null 2>&1; then
        if [ "${CTR_FWD_JUMP}" = "true" ]; then
            sudo iptables -D FORWARD -j DOCKER-USER 2>/dev/null || true
        fi
        if [ "${CTR_DOCKER_USER_CREATED}" = "true" ]; then
            sudo iptables -X DOCKER-USER 2>/dev/null || true
        fi
    fi
    if [ "${CTR6_RULES_INSTALLED}" = "true" ]; then
        sudo ip6tables -D DOCKER-USER -j BUILDFENCE-CTR6 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -o docker0 -j RETURN 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -o br-+ -j RETURN 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: " 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
        sudo ip6tables -F BUILDFENCE-CTR6 2>/dev/null || true
        sudo ip6tables -X BUILDFENCE-CTR6 2>/dev/null || true
    fi
    if { [ "${CTR6_FWD_JUMP}" = "true" ] || [ "${CTR6_DOCKER_USER_CREATED}" = "true" ]; } \
        && ! sudo ip6tables -n -L DOCKER > /dev/null 2>&1; then
        if [ "${CTR6_FWD_JUMP}" = "true" ]; then
            sudo ip6tables -D FORWARD -j DOCKER-USER 2>/dev/null || true
        fi
        if [ "${CTR6_DOCKER_USER_CREATED}" = "true" ]; then
            sudo ip6tables -X DOCKER-USER 2>/dev/null || true
        fi
    fi
}

# Section 7's guard on the proxy and container-DNS listeners.
remove_input_guard() {
    sudo iptables -D INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT 2>/dev/null || true
    sudo iptables -D INPUT -p udp --dport "${CONTAINER_DNS_PORT}" -j BUILDFENCE-INPUT 2>/dev/null || true
    sudo iptables -D BUILDFENCE-INPUT -i lo -j RETURN 2>/dev/null || true
    sudo iptables -D BUILDFENCE-INPUT -i docker0 -j RETURN 2>/dev/null || true
    sudo iptables -D BUILDFENCE-INPUT -i br-+ -j RETURN 2>/dev/null || true
    sudo iptables -D BUILDFENCE-INPUT -j DROP 2>/dev/null || true
    sudo iptables -F BUILDFENCE-INPUT 2>/dev/null || true
    sudo iptables -X BUILDFENCE-INPUT 2>/dev/null || true
}

# Cron entries the runner user could rewrite: writable themselves, or a link
# whose target sits under a directory the runner user can write.
CRON_PATHS=(/etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly)
pw_cron_exposed() {
    local entry target dir
    while IFS= read -r entry; do
        if [ -w "${entry}" ]; then
            echo "${entry}"
            continue
        fi
        [ -L "${entry}" ] || continue
        target="$(readlink -f "${entry}" 2>/dev/null || true)"
        if [ -z "${target}" ]; then
            echo "${entry}"
            continue
        fi
        dir="${target}"
        while dir="$(dirname "${dir}")"; [ "${dir}" != "/" ]; do
            if [ -w "${dir}" ]; then
                echo "${entry}"
                break
            fi
        done
    done < <(find "${CRON_PATHS[@]}" -maxdepth 1 2>/dev/null)
}

# Every path sudo's trust in the helper rests on, from / down.
pw_helper_chain() {
    local dir="${BOUNDARY_HELPER}" chain=""
    while dir="$(dirname "${dir}")"; [ "${dir}" != "/" ]; do
        chain="${dir}"$'\n'"${chain}"
    done
    printf '/\n%s' "${chain}"
    printf '%s\n' "${RUNTIME_ROOT}/run" "${RUNTIME_ROOT}/native-proxy" \
        "${RUNTIME_ROOT}/native-proxy/teardown.sh" "${BOUNDARY_HELPER}"
}

# Prints each path a user other than uid $1 could swap. Ownership, not -w: an
# owner can chmod a 0555 directory writable again.
pw_unsafe_paths() {
    local owner="$1" path uid mode
    shift
    for path in "$@"; do
        if [ -L "${path}" ] || ! read -r uid mode < <(stat -c '%u %a' "${path}" 2>/dev/null); then
            echo "${path}"
            continue
        fi
        mode=$((8#${mode}))
        if [ "${uid}" != "${owner}" ]; then
            echo "${path}"
        elif (( mode & 8#022 )) && ! (( mode & 8#1000 )); then
            echo "${path}"
        fi
    done
}

# Set once this job owns the host: before that, a failure (missing privileges,
# another runner's live session) must not touch state that is not ours.
PW_HOST_CLAIMED="false"

rollback_on_failure() {
    local rc=$?
    [ "${rc}" -eq 0 ] && return 0
    [ "${PW_HOST_CLAIMED}" = "true" ] || return 0
    if [ "${SUDO_LOCKED}" = "true" ]; then
        echo "::error::BuildFence setup failed (exit ${rc}) after sudo was locked down — the firewall stays in place (fail closed) until the runner is discarded"
        return 0
    fi
    echo "::error::BuildFence setup failed (exit ${rc}) — rolling back network changes"
    if [ "${DOCKER_SOCK_LOCKED}" = "true" ]; then
        sudo chmod "${DOCKER_SOCK_MODE}" "${DOCKER_SOCK}" 2>/dev/null || true
    fi
    if [ "${IPTABLES_INSTALLED}" = "true" ]; then
        sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 443 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || true
        sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 80 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || true
        sudo iptables -D OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid 2>/dev/null || true
        # Enforce-mode protocol blocks (no-ops if they were never added).
        sudo iptables -D OUTPUT -p udp --dport 443 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        sudo iptables -D OUTPUT -p tcp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo iptables -D OUTPUT -p udp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        # Removed unconditionally: a rollback that leaves DNS rejected would
        # break every later step on the runner, not just BuildFence's own.
        sudo iptables -D OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        sudo iptables -D OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo iptables -D OUTPUT -p tcp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo iptables -D OUTPUT -p udp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    fi
    if [ "${PROXY_CT_ZONE_INSTALLED}" = "true" ]; then
        sudo iptables -t raw -D OUTPUT -p tcp -m owner --uid-owner buildfenceuser -j CT --zone-orig 7770 2>/dev/null || true
    fi
    if [ "${FORWARD_LOG_INSTALLED}" = "true" ]; then
        sudo iptables -D FORWARD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-FWD: " 2>/dev/null || true
    fi
    if [ "${CTR_RULES_INSTALLED}" = "true" ]; then
        remove_container_rules
    fi
    if [ "${INPUT_GUARD_INSTALLED}" = "true" ]; then
        remove_input_guard
    fi
    if [ "${IP6TABLES_INSTALLED}" = "true" ]; then
        sudo ip6tables -D OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser -m multiport --dports 80,443,853 -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p udp -m owner ! --uid-owner buildfenceuser -m multiport --dports 443,853 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p udp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p tcp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    fi
    sudo pkill -f "proxy/dns_server.py" 2>/dev/null || true
    sudo pkill -f "mitmdump" 2>/dev/null || true
    # SIGTERM rather than SIGKILL: the helper deletes its audit rule on the way
    # out, and a rule left installed outlives the job that added it.
    if [ -f "${ATTRIBUTION_PID_FILE}" ]; then
        sudo kill -TERM "$(cat "${ATTRIBUTION_PID_FILE}")" 2>/dev/null || true
        sleep 1
        sudo pkill -f "attribution_helper.py" 2>/dev/null || true
        sudo rm -f "${ATTRIBUTION_PID_FILE}" 2>/dev/null || true
    fi
    sudo rm -f "${ATTRIBUTION_SOCKET}" 2>/dev/null || true
    # Secret values must not outlive the proxy that needed them.
    sudo rm -f "${WATCH_SECRETS_FILE}" 2>/dev/null || true
    if [ "${RESOLVED_STOPPED}" = "true" ]; then
        if [ -f "${RESOLV_CONF_BACKUP}" ]; then
            sudo cp "${RESOLV_CONF_BACKUP}" /etc/resolv.conf 2>/dev/null || true
        fi
        sudo systemctl start systemd-resolved 2>/dev/null || true
    fi
    # The rest of the host (CA, proxy user, sysctls, leftovers): a runner that
    # outlives this job must start the next one clean.
    pw_restore_host
    echo "Rollback complete — runner DNS and firewall restored"
}
trap rollback_on_failure EXIT

# ---------------------------------------------------------------------------
# Preflight and host claim (self-hosted / ARC runners outlive the job)
# ---------------------------------------------------------------------------
# shellcheck source=native-proxy/host_state.sh
source "${ACTION_PATH}/host_state.sh"
echo "::group::BuildFence: Preflight"
pw_preflight
pw_claim_host
PW_HOST_CLAIMED="true"
# The previous job's log and report must not leak into this one's verdict, and
# files another runner user left in sticky /tmp could not be rewritten.
sudo rm -rf "${LOG_DIR}" /tmp/report
sudo rm -f "${PID_FILE}" /tmp/buildfence-effective-policy.yml /tmp/pw-resolve.log
pw_record_baseline
# Kernel log position, so teardown merges only this job's conntrack lines.
KLOG_PATH=""
for candidate in /var/log/syslog /var/log/kern.log /var/log/messages; do
    if [ -f "${candidate}" ]; then
        KLOG_PATH="${candidate}"
        break
    fi
done
KLOG_OFFSET=0
if [ -n "${KLOG_PATH}" ]; then
    KLOG_OFFSET="$(sudo stat -c %s "${KLOG_PATH}" 2>/dev/null || echo 0)"
fi
KLOG_SINCE="$(date +%s)"
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 0. Resolve effective policy
#    - explicit policy-file input wins
#    - else merge .github/buildfence/common.network-policy.yml +
#      .github/buildfence/<workflow>.network-policy.yml
#    - else repo-root network-policy.yml
#    - else discovery (monitor all, generate a policy)
# ---------------------------------------------------------------------------
echo "::group::BuildFence: Resolve policy"
EFFECTIVE_POLICY_OUT="/tmp/buildfence-effective-policy.yml"
POLICY_FILE="$(python3 "${PROJECT_ROOT}/scripts/resolve_policy.py" \
    --explicit "${POLICY_FILE_INPUT}" \
    --mode "${MODE}" \
    --out "${EFFECTIVE_POLICY_OUT}" 2>/tmp/pw-resolve.log)" || { cat /tmp/pw-resolve.log; exit 1; }
cat /tmp/pw-resolve.log || true
# Per-pipeline policy path (for the report's "commit this" tip).
PIPELINE_POLICY_PATH="$(python3 -I -c "import os, sys; sys.path.insert(0, '${PROJECT_ROOT}'); from scripts.resolve_policy import workflow_stem, pipeline_policy_name, BUILDFENCE_DIR; s = workflow_stem(os.environ.get('GITHUB_WORKFLOW_REF', '')); print(os.path.join(BUILDFENCE_DIR, pipeline_policy_name(s)) if s else os.path.join(BUILDFENCE_DIR, 'network-policy.yml'))" 2>/dev/null || echo "")"
echo "Effective policy: ${POLICY_FILE:-<discovery mode>}"
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 0b. Root-owned runtime copy
# ---------------------------------------------------------------------------
# The action checkout belongs to the runner user, and mitmproxy hot-reloads -s
# scripts: a later step could delete or swap addon.py (or the policy) and the
# running proxy would follow. Everything the proxy, DNS server and root helper
# load comes from here instead.
RUNTIME_ROOT="/opt/buildfence"
sudo rm -rf "${RUNTIME_ROOT}"
sudo mkdir -p "${RUNTIME_ROOT}/native-proxy" "${RUNTIME_ROOT}/run"
sudo cp -R "${PROJECT_ROOT}/proxy" "${PROJECT_ROOT}/policy" "${PROJECT_ROOT}/scripts" "${RUNTIME_ROOT}/"
sudo cp "${PROJECT_ROOT}"/native-proxy/*.py "${PROJECT_ROOT}/native-proxy/requirements-lock.txt" "${PROJECT_ROOT}/native-proxy/teardown.sh" "${RUNTIME_ROOT}/native-proxy/"
if [ -n "${POLICY_FILE}" ]; then
    sudo cp "$(realpath "${POLICY_FILE}")" "${RUNTIME_ROOT}/policy.yml"
    POLICY_FILE="${RUNTIME_ROOT}/policy.yml"
fi
# Snapshot the baseline now: diffing against the workspace copy at teardown
# would let any step in the job add its own destination to it first.
BASELINE_FILE=""
if [ -n "${BASELINE_FILE_INPUT}" ]; then
    sudo cp "$(realpath "${BASELINE_FILE_INPUT}")" "${RUNTIME_ROOT}/baseline.yml"
    BASELINE_FILE="${RUNTIME_ROOT}/baseline.yml"
fi
sudo chown -R root:root "${RUNTIME_ROOT}"
sudo chmod -R u=rwX,go=rX "${RUNTIME_ROOT}"
if [ -n "${BASELINE_FILE}" ]; then
    # A committed baseline is the author's config, so a typo fails here. A
    # fetched one is reported as a baseline error at teardown instead.
    if [ "${BASELINE_FROM}" != "previous-run" ]; then
        python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from policy.parser import parse_policy_file; parse_policy_file(sys.argv[2])' \
            "${RUNTIME_ROOT}" "${BASELINE_FILE}" || {
            echo "ERROR: baseline-file '${BASELINE_FILE_INPUT}' is not a valid network policy" >&2
            exit 1
        }
    fi
    echo "BuildFence: baseline diff against ${BASELINE_LABEL} (fail-on-new-destination: ${FAIL_ON_NEW_DESTINATION})"
elif [ "${BASELINE_ENABLED}" = "true" ]; then
    echo "BuildFence: no previous baseline found; this run will seed one"
fi

# ---------------------------------------------------------------------------
# 1. Install mitmproxy (the proven proxy engine)
# ---------------------------------------------------------------------------
# Pin the version so a compromised or breaking PyPI release can't be pulled
# into the runner at job time. Keep this in lockstep with the proxy container
# base image (proxy/Dockerfile: mitmproxy/mitmproxy:<version>). Overridable via
# the mitmproxy-version input for testing against a newer release.
MITMPROXY_VERSION="${INPUT_MITMPROXY_VERSION:-12.3.1}"
MITMPROXY_LOCK="${RUNTIME_ROOT}/native-proxy/requirements-lock.txt"
LOCKED_MITMPROXY_VERSION="$(sed -n 's/^mitmproxy==\([^ ;\\]*\).*/\1/p' "${MITMPROXY_LOCK}")"
if [ -n "${LOCKED_MITMPROXY_VERSION}" ] && [ "${MITMPROXY_VERSION}" = "${LOCKED_MITMPROXY_VERSION}" ]; then
    MITMPROXY_PIP_ARGS=(--require-hashes -r "${MITMPROXY_LOCK}")
else
    MITMPROXY_PIP_ARGS=(typing_extensions "mitmproxy==${MITMPROXY_VERSION}")
fi
echo "::group::BuildFence: Install proxy"
if [ "${ENABLE_TLS_INTERCEPT}" != "true" ]; then
    echo "TLS interception disabled — skipping proxy install (no MITM will run)."
elif [ "${ENABLE_TRANSPARENT}" = "true" ]; then
    if [ -x /usr/local/bin/mitmdump ]; then
        echo "mitmproxy already installed, skipping"
    else
        if [ "${MITMPROXY_PIP_ARGS[0]}" = "--require-hashes" ]; then
            echo "Installing mitmproxy==${MITMPROXY_VERSION} from hash-pinned lock..."
        else
            echo "::warning::BuildFence: mitmproxy-version ${MITMPROXY_VERSION} differs from the locked ${LOCKED_MITMPROXY_VERSION:-<none>} — installing without hash verification; transitive dependencies float."
            echo "Installing mitmproxy==${MITMPROXY_VERSION}..."
        fi
        # sudo strips the environment, so the wheel cache restored by the JS
        # action (PIP_CACHE_DIR, see action/src/main.js) is forwarded
        # explicitly. Unset means no cache was restored — plain install.
        # --ignore-installed: pip cannot uninstall Debian's typing_extensions.
        if [ -n "${PIP_CACHE_DIR:-}" ]; then
            # pip refuses (silently disables) a cache dir not owned by the
            # current user, so ownership must follow whoever touches it:
            # root during the sudo install, the runner user afterwards so
            # the post-step can archive it for the cache save.
            sudo chown -R 0:0 "${PIP_CACHE_DIR}" 2>/dev/null || true
            sudo PIP_CACHE_DIR="${PIP_CACHE_DIR}" pip install --quiet --break-system-packages --ignore-installed "${MITMPROXY_PIP_ARGS[@]}"
            sudo chown -R "$(id -u)":"$(id -g)" "${PIP_CACHE_DIR}" 2>/dev/null || true
        else
            sudo pip install --quiet --break-system-packages --ignore-installed "${MITMPROXY_PIP_ARGS[@]}"
        fi
    fi
else
    if command -v mitmdump &>/dev/null; then
        echo "mitmdump already on PATH, skipping"
    elif [ "${MITMPROXY_PIP_ARGS[0]}" = "--require-hashes" ]; then
        pip install --quiet "${MITMPROXY_PIP_ARGS[@]}"
    else
        echo "::warning::BuildFence: mitmproxy-version ${MITMPROXY_VERSION} differs from the locked ${LOCKED_MITMPROXY_VERSION:-<none>} — installing without hash verification; transitive dependencies float."
        pip install --quiet "mitmproxy==${MITMPROXY_VERSION}"
    fi
fi
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 2 + 3. Generate and trust the per-job CA — only when intercepting.
# ---------------------------------------------------------------------------
# The CA exists solely to sign the forged leaf certificates the proxy presents.
# With no proxy, generating a key and writing it into the system trust store
# would be pure attack surface for no benefit — so both are skipped, and a
# pinned client sees the real certificate chain exactly as it expects.
if [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
    echo "::group::BuildFence: Generate CA certificate"
    python3 "${PROJECT_ROOT}/scripts/generate_ca.py" --out "${CA_DIR}"
    chmod 600 "${CA_DIR}/ca-key.pem"
    echo "::endgroup::"

    echo "::group::BuildFence: Install CA into trust store"
    sudo cp "${CA_DIR}/ca.pem" /usr/local/share/ca-certificates/nfw-ca.crt
    sudo update-ca-certificates > /dev/null 2>&1 || echo "Warning: update-ca-certificates failed"
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 4. Configure transparent mode user (if needed)
# ---------------------------------------------------------------------------
if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
    echo "::group::BuildFence: Configure transparent mode"
    if ! id -u buildfenceuser &>/dev/null; then
        sudo useradd --system --no-create-home --shell /usr/sbin/nologin buildfenceuser
        echo "Created buildfenceuser"
    fi
    pw_record_proxy_uid

    # Read-only /proc/sys in many containers; teardown restores the baseline.
    sudo sysctl -w net.ipv4.ip_forward=1 > /dev/null 2>&1 || true
    sudo sysctl -w net.ipv4.conf.all.send_redirects=0 > /dev/null 2>&1 || true
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 5. Capture upstream DNS before we take over
# ---------------------------------------------------------------------------
UPSTREAM_DNS=""
if [ "${ENABLE_DNS}" = "true" ]; then
    if command -v resolvectl &>/dev/null; then
        UPSTREAM_DNS=$(resolvectl status 2>/dev/null | grep -oP 'DNS Servers: \K.*' | head -1 || true)
    fi
    if [ -z "${UPSTREAM_DNS}" ]; then
        UPSTREAM_DNS=$(grep -oP 'nameserver \K[0-9.]+' /etc/resolv.conf 2>/dev/null | grep -v '127.0.0' | head -2 | tr '\n' ',' || true)
    fi
    if [ -z "${UPSTREAM_DNS}" ]; then
        UPSTREAM_DNS="8.8.8.8,1.1.1.1"
    fi
    UPSTREAM_DNS="${UPSTREAM_DNS%,}"
    # systemd-resolved is stopped later, in step 8, immediately before the
    # replacement DNS server starts — never before the proxy is confirmed up.
    # Stopping it here turned a failed proxy start into a runner with no
    # resolver at all (job wedged until GitHub cancelled it).
fi

# ---------------------------------------------------------------------------
# 6. Start proxy (Go binary handles proxy + DNS in one process)
# ---------------------------------------------------------------------------
echo "::group::BuildFence: Start proxy"
mkdir -p "${LOG_DIR}"
PROXY_PID=""

# Hand the watched secret values to the proxy. sudo strips the environment and
# the `env` below passes only a few variables, so without this the env-secrets
# detector resolves an empty watchlist and silently detects nothing. A file
# rather than argv: /proc/<pid>/cmdline is world-readable.
#
# Written before the mode branch because the attribution helper needs the same
# watchlist to scrub command lines, and it starts before the proxy does.
#
# Remove any leftover first: a job cancelled before teardown leaves the file
# owned by buildfenceuser, the writer (running as the runner user) then can't
# replace it, and chowning the leftover would hand the proxy the PREVIOUS job's
# secrets. The writer creates it O_EXCL, so a fresh path is a precondition, and
# on any failure the path is scrubbed rather than half-trusted.
WATCH_SECRETS_WRITTEN="false"
sudo rm -f "${WATCH_SECRETS_FILE}" 2>/dev/null || true
if python3 "${PROJECT_ROOT}/scripts/write_watch_secrets.py" \
    "${POLICY_FILE}" "${WATCH_SECRETS_FILE}"; then
    WATCH_SECRETS_WRITTEN="true"
else
    echo "Warning: could not materialise watched secrets — env-secrets detection will be inactive this run"
    sudo rm -f "${WATCH_SECRETS_FILE}" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 5b. Attribution helper (process mode only)
# ---------------------------------------------------------------------------
# Started before the proxy on purpose: the addon stops querying a helper that
# refuses several connections in a row, and the startup canary generates
# traffic immediately. A helper that came up late would be written off before
# it ever answered.
#
# Runs as root because /proc/<pid>/fd is readable only by the process owner or
# root, and build steps run as the runner user while the proxy runs as
# buildfenceuser. The privilege lives in this one small process rather than
# being handed to mitmproxy.
if [ "${ATTRIBUTION_MODE}" = "process" ]; then
    sudo rm -f "${ATTRIBUTION_SOCKET}" "${ATTRIBUTION_EVENTS}" 2>/dev/null || true

    # Whoever the proxy runs as needs to reach the socket; nobody else does.
    if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
        ATTRIBUTION_GROUP="buildfenceuser"
    else
        ATTRIBUTION_GROUP="$(id -gn)"
    fi

    ATTRIBUTION_ARGS=(
        --socket "${ATTRIBUTION_SOCKET}"
        --events "${ATTRIBUTION_EVENTS}"
        --group "${ATTRIBUTION_GROUP}"
        --policy "$(realpath "${POLICY_FILE}" 2>/dev/null || echo "${POLICY_FILE}")"
    )
    # The proxy's own upstream connections are not the build's traffic;
    # attributing every request to mitmdump would be worse than nothing. Only
    # transparent mode can express that as a uid, though — there the proxy runs
    # as buildfenceuser, while explicit-proxy mode runs it as the runner user,
    # the very user the build steps use. Passing the runner's own uid here would
    # discard the whole job's traffic instead of the proxy's.
    if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
        ATTRIBUTION_ARGS+=(--ignore-user "buildfenceuser")
    elif [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
        echo "BuildFence: transparent=false runs the proxy as $(id -un), the same user as the build —"
        echo "  connect() records cannot be told apart, so audit-tier attribution is off; socket lookups still work."
        ATTRIBUTION_ARGS+=(--no-audit)
    fi
    if [ "${ATTRIBUTION_CMDLINE}" = "true" ] && [ "${WATCH_SECRETS_WRITTEN}" = "true" ]; then
        ATTRIBUTION_ARGS+=(--include-cmdline --secrets "${WATCH_SECRETS_FILE}")
    elif [ "${ATTRIBUTION_CMDLINE}" = "true" ]; then
        # Without the watchlist the redactor loses the job's own secret values
        # and keeps only the generic patterns. Recording argv anyway would
        # publish exactly the token the watchlist exists to catch.
        echo "Warning: attribution-cmdline=true but no watched-secrets file — command lines will NOT be recorded."
    fi

    nohup sudo python3 "${RUNTIME_ROOT}/scripts/attribution_helper.py" \
        "${ATTRIBUTION_ARGS[@]}" \
        > "${LOG_DIR}/attribution.log" 2>&1 &
    echo "$!" > "${ATTRIBUTION_PID_FILE}"

    # Wait for the socket rather than assume it: a helper that failed to open
    # netlink should degrade to client-only attribution here, not surface as a
    # slow timeout on every request for the rest of the job.
    ATTRIBUTION_READY="false"
    for _ in $(seq 1 25); do
        if [ -S "${ATTRIBUTION_SOCKET}" ]; then
            ATTRIBUTION_READY="true"
            break
        fi
        sleep 0.2
    done

    if [ "${ATTRIBUTION_READY}" = "true" ]; then
        echo "Attribution helper ready (${ATTRIBUTION_SOCKET})"
    else
        echo "::warning::BuildFence: attribution helper did not start — falling back to client attribution"
        [ -s "${LOG_DIR}/attribution.log" ] && cat "${LOG_DIR}/attribution.log"
        sudo pkill -f "attribution_helper.py" 2>/dev/null || true
        sudo rm -f "${ATTRIBUTION_PID_FILE}" 2>/dev/null || true
        # Attribution is diagnostics. Losing it must not fail the job or take
        # egress control down with it.
        ATTRIBUTION_MODE="client"
    fi
fi

# The addon reads these; process mode without a socket downgrades itself.
export ATTRIBUTION_MODE
if [ "${ATTRIBUTION_MODE}" = "process" ]; then
    export ATTRIBUTION_SOCKET
else
    ATTRIBUTION_SOCKET=""
    export ATTRIBUTION_SOCKET
fi

if [ "${ENABLE_TLS_INTERCEPT}" != "true" ]; then
    # No MITM: nothing to launch. The connection log is still created so the
    # DNS server and conntrack merge have somewhere to write, and so teardown
    # and the report generator find the file they expect.
    touch "${LOG_DIR}/connections.jsonl"
    echo "No proxy started (tls-intercept=false)."
    echo "::endgroup::"
elif [ "${ENABLE_TRANSPARENT}" = "true" ]; then
    # Transparent mode: run mitmproxy as buildfenceuser
    RUNNER_GROUP="$(id -gn)"
    sudo usermod -aG "${RUNNER_GROUP}" buildfenceuser 2>/dev/null || true

    # Ensure log dir is writable
    sudo chgrp "${RUNNER_GROUP}" "${LOG_DIR}"
    sudo chmod 770 "${LOG_DIR}"
    touch "${LOG_DIR}/connections.jsonl"
    sudo chgrp "${RUNNER_GROUP}" "${LOG_DIR}/connections.jsonl"
    sudo chmod 660 "${LOG_DIR}/connections.jsonl"

    # Create mitmproxy config dir
    sudo mkdir -p /home/buildfenceuser/.mitmproxy
    sudo cp "${CA_DIR}/ca-key.pem" "${CA_DIR}/ca.pem" /home/buildfenceuser/.mitmproxy/
    cat "${CA_DIR}/ca-key.pem" "${CA_DIR}/ca.pem" \
        | sudo tee /home/buildfenceuser/.mitmproxy/mitmproxy-ca.pem > /dev/null
    sudo chown -R buildfenceuser:buildfenceuser /home/buildfenceuser/.mitmproxy
    sudo chmod 700 /home/buildfenceuser/.mitmproxy
    # Only the proxy needs the signing key; any later step could read this copy.
    rm -f "${CA_DIR}/ca-key.pem"

    if [ "${WATCH_SECRETS_WRITTEN}" = "true" ]; then
        sudo chown buildfenceuser "${WATCH_SECRETS_FILE}" 2>/dev/null || true
    fi

    # mitmdump (and, with container-egress, the DNS listener) binds 0.0.0.0:
    # only loopback and the Docker bridges ever need to reach them. Guarded
    # before the proxy starts listening.
    sudo iptables -N BUILDFENCE-INPUT
    INPUT_GUARD_INSTALLED="true"
    sudo iptables -A BUILDFENCE-INPUT -i lo -j RETURN
    if [ "${CONTAINER_EGRESS}" != "off" ]; then
        sudo iptables -A BUILDFENCE-INPUT -i docker0 -j RETURN
        sudo iptables -A BUILDFENCE-INPUT -i br-+ -j RETURN
    fi
    sudo iptables -A BUILDFENCE-INPUT -j DROP
    sudo iptables -I INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT
    if [ "${CONTAINER_EGRESS}" != "off" ] && [ "${ENABLE_DNS}" = "true" ]; then
        sudo iptables -I INPUT -p udp --dport "${CONTAINER_DNS_PORT}" -j BUILDFENCE-INPUT
    fi

    MITMDUMP_PATH="$(command -v mitmdump)"
    nohup sudo -u buildfenceuser \
        env POLICY_FILE="$(realpath "${POLICY_FILE}" 2>/dev/null || echo "${POLICY_FILE}")" \
            MODE="${MODE}" \
            LOG_PATH="${LOG_DIR}/connections.jsonl" \
            EXFIL_SECRETS_FILE="${WATCH_SECRETS_FILE}" \
            ATTRIBUTION_MODE="${ATTRIBUTION_MODE}" \
            ATTRIBUTION_SOCKET="${ATTRIBUTION_SOCKET}" \
            DNS_IP_MAP_PATH="${RUNTIME_ROOT}/run/dns_ip_map.json" \
            CONTAINER_EGRESS="${CONTAINER_EGRESS}" \
        "${MITMDUMP_PATH}" \
        --mode transparent \
        --listen-host 0.0.0.0 \
        --listen-port "${PROXY_PORT}" \
        --ssl-insecure \
        --showhost \
        -s "${RUNTIME_ROOT}/proxy/addon.py" \
        --set confdir="/home/buildfenceuser/.mitmproxy" \
        > "${LOG_DIR}/proxy.log" 2>&1 &
    PROXY_PID=$!
    echo "${PROXY_PID}" > "${PID_FILE}"
    echo "Proxy started with PID ${PROXY_PID}"
else
    # Non-transparent mode
    # mitmproxy runs as the runner user; created now, the root DNS interceptor
    # cannot create it first and lock the proxy out of its own log.
    touch "${LOG_DIR}/connections.jsonl"
    mkdir -p ~/.mitmproxy
    cat "${CA_DIR}/ca-key.pem" "${CA_DIR}/ca.pem" > ~/.mitmproxy/mitmproxy-ca.pem

    POLICY_FILE="$(realpath "${POLICY_FILE}" 2>/dev/null || echo "${POLICY_FILE}")" \
    MODE="${MODE}" \
    LOG_PATH="${LOG_DIR}/connections.jsonl" \
    ATTRIBUTION_MODE="${ATTRIBUTION_MODE}" \
    ATTRIBUTION_SOCKET="${ATTRIBUTION_SOCKET}" \
    DNS_IP_MAP_PATH="${RUNTIME_ROOT}/run/dns_ip_map.json" \
    nohup mitmdump \
        --mode regular \
        --listen-host 127.0.0.1 \
        --listen-port "${PROXY_PORT}" \
        --ssl-insecure \
        --showhost \
        -s "${RUNTIME_ROOT}/proxy/addon.py" \
        --set confdir="$HOME/.mitmproxy" \
        > "${LOG_DIR}/proxy.log" 2>&1 &
    PROXY_PID=$!
    echo "${PROXY_PID}" > "${PID_FILE}"
    echo "Proxy started with PID ${PROXY_PID}"
fi

# Readiness check. Skipped when no proxy was started (tls-intercept=false):
# there is no port to poll and no process whose absence would be an error.
if [ -n "${PROXY_PID}" ]; then

# Readiness check.
# Liveness uses ps, not `kill -0`: in transparent mode the tracked PID is a
# root-owned sudo wrapper, and `kill -0` from the runner user races sudo's
# uid switch — for the first few milliseconds the process is signalable,
# then EPERM, which reads as "process died" while mitmdump is fine. The
# sleep also comes before the liveness verdict so the proxy gets at least
# one second of grace before being declared dead.
dump_proxy_log() {
    if [ -s "${LOG_DIR}/proxy.log" ]; then
        cat "${LOG_DIR}/proxy.log"
    else
        echo "(proxy.log is empty)"
    fi
}

echo "Waiting for proxy to be ready..."
PROXY_READY="false"
# Poll the port at 0.2s so startup latency (typically ~1s) isn't rounded up
# to a whole second; still bounded to ~20s (100 * 0.2s). Liveness is checked
# each iteration so a dead proxy fails fast rather than waiting out the budget.
# Checked in the socket table, not by connecting: a direct connection to a
# transparent proxy has no original destination, and mitmproxy exits when that
# error lands before its startup has finished.
PROXY_PORT_HEX="$(printf '%04X' "${PROXY_PORT}")"
for _ in $(seq 1 100); do
    if grep -qE ":${PROXY_PORT_HEX} [0-9A-F]+:0000 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
        echo "Proxy is ready (port ${PROXY_PORT} open)"
        PROXY_READY="true"
        break
    fi
    if ! ps -p "${PROXY_PID}" > /dev/null 2>&1; then
        PROXY_EXIT=0
        wait "${PROXY_PID}" 2>/dev/null || PROXY_EXIT=$?
        echo "ERROR: Proxy process exited during startup (exit code ${PROXY_EXIT}). Log output:"
        dump_proxy_log
        exit 1
    fi
    sleep 0.2
done
if [ "${PROXY_READY}" != "true" ]; then
    echo "ERROR: Proxy failed to open port ${PROXY_PORT} after 20s. Log output:"
    dump_proxy_log
    exit 1
fi

# The port check alone is not proof of life: mitmproxy briefly opens the
# port and then exits when the addon script fails to load. A proxy without
# the addon would record and enforce nothing, so treat both cases as fatal.
# Poll for up to ~1.5s: fail the instant an addon error surfaces, otherwise
# accept once the process has stayed up a few polls (no fixed full-second wait).
STABLE_POLLS=0
for _ in $(seq 1 15); do
    if grep -qiE "error in script|ScriptError" "${LOG_DIR}/proxy.log" 2>/dev/null; then
        echo "ERROR: Proxy engine reported an addon script error — connections would not be logged or enforced. Log output:"
        dump_proxy_log
        exit 1
    fi
    if ! ps -p "${PROXY_PID}" > /dev/null 2>&1; then
        echo "ERROR: Proxy exited right after opening its port (usually an addon load failure). Log output:"
        dump_proxy_log
        exit 1
    fi
    STABLE_POLLS=$((STABLE_POLLS + 1))
    [ "${STABLE_POLLS}" -ge 3 ] && break
    sleep 0.1
done
echo "::endgroup::"
fi  # end readiness (proxy started)

# ---------------------------------------------------------------------------
# 7. Iptables rules (transparent mode only)
# ---------------------------------------------------------------------------
if [ "${ENABLE_TLS_INTERCEPT}" != "true" ]; then
    # No proxy to redirect into, so no REDIRECT and no proxy-user exemption —
    # but conntrack logging still gives connection-level visibility (dst IP,
    # port, uid) for every NEW outbound flow. This is the harden-runner-style
    # posture: see who was contacted, without reading what was sent. DNS-layer
    # enforcement is added separately in section 8.
    echo "::group::BuildFence: Configure connection logging (no interception)"
    if sudo iptables -A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid 2>/dev/null; then
        IPTABLES_INSTALLED="true"
        CONN_LOG4_INSTALLED="true"
        echo "Connection logging enabled (no TLS interception)."
    else
        echo "::warning::could not add connection log rule — outbound connections will not be logged this run."
    fi
    if command -v ip6tables &>/dev/null; then
        sudo ip6tables -A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid 2>/dev/null \
            && IP6TABLES_INSTALLED="true" || true
    fi
    # Without these, DNS-layer enforcement is advisory: a step can query an
    # external resolver (or DoT) directly and never meet the interceptor.
    if [ "${MODE}" = "enforce" ]; then
        if [ "${ENABLE_DNS}" = "true" ]; then
            sudo iptables -A OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
            sudo iptables -A OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
            sudo iptables -A OUTPUT -p tcp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
            sudo iptables -A OUTPUT -p udp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
            IPTABLES_INSTALLED="true"
            if [ "${IP6TABLES_INSTALLED}" = "true" ]; then
                if ! sudo ip6tables -A OUTPUT -p udp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with icmp6-port-unreachable \
                    || ! sudo ip6tables -A OUTPUT -p tcp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with tcp-reset; then
                    echo "::error title=BuildFence setup::could not add the ip6tables DNS/DoT REJECT rules (missing ip6t_REJECT or multiport support?); IPv6 DNS would bypass enforcement, failing closed"
                    exit 1
                fi
            fi
            echo "Enforce: blocked direct DNS and DoT (queries must go through the interceptor)"
        fi
    fi
    echo "::endgroup::"
elif [ "${ENABLE_TRANSPARENT}" = "true" ]; then
    echo "::group::BuildFence: Configure iptables rules"
    # The exemption below is consulted only for new conntrack entries. When the proxy's
    # upstream socket reuses the 4-tuple of a client connection it just reset, conntrack
    # revives that entry and its redirect, looping the proxy into itself (#231, #234).
    # A separate zone keeps the proxy's own connections from ever matching a client's.
    if sudo iptables -t raw -A OUTPUT -p tcp -m owner --uid-owner buildfenceuser -j CT --zone-orig 7770 2>/dev/null; then
        PROXY_CT_ZONE_INSTALLED="true"
    else
        echo "::warning title=BuildFence setup::could not give the proxy its own conntrack zone (no CT target?); a rare upstream connection may loop back into the proxy and fail with a 502"
    fi
    sudo iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 443 -j REDIRECT --to-port "${PROXY_PORT}"
    sudo iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 80 -j REDIRECT --to-port "${PROXY_PORT}"
    sudo iptables -A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid
    IPTABLES_INSTALLED="true"

    # Enforce mode: close the protocol-level bypasses of the TCP 80/443 proxy.
    # These are NOT redirected into the proxy (it speaks TCP HTTP/HTTPS), so
    # the only safe enforce action is to reject them, which also forces clients
    # to fall back to the interceptable TCP path:
    #   - QUIC / HTTP-3 over UDP 443 (browsers, google/cloudflare SDKs, and
    #     increasingly package managers negotiate this automatically whenever
    #     UDP 443 is open, sailing straight past a TCP-only proxy)
    #   - DNS-over-TLS / DNS-over-QUIC on 853 (bypasses the DNS interceptor)
    # Monitor mode leaves them alone (nothing is ever blocked in monitor).
    if [ "${MODE}" = "enforce" ]; then
        sudo iptables -A OUTPUT -p udp --dport 443 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable
        sudo iptables -A OUTPUT -p tcp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with tcp-reset
        sudo iptables -A OUTPUT -p udp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable
        echo "Enforce: blocked QUIC (udp/443) and DoT/DoQ (853) to force interceptable TCP"

        # Plain DNS straight to an external resolver. resolv.conf points at our
        # server, but nothing stopped a step from addressing 8.8.8.8 itself, and
        # those queries never reached the log — the name was resolved, and the
        # report simply had no record of anyone asking. Unlike DoT on 853 this
        # needs a destination match rather than a port match, because the
        # allowed case is the same protocol on the same port to our own server.
        #
        # Exempts root, not buildfenceuser: dns_server.py runs as root (port 53
        # needs it) and forwards upstream on this very port, so filtering on the
        # proxy user would reject the forwarder and leave the runner unable to
        # resolve anything at all.
        if [ "${ENABLE_DNS}" = "true" ]; then
            sudo iptables -A OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
            sudo iptables -A OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
            echo "Enforce: blocked direct DNS to external resolvers (queries must go through the interceptor)"
        fi
    fi

    # Visibility for the known interception blind spots. Log-only (never
    # blocks), so it is safe to add unconditionally where the tooling exists:
    #   - FORWARD: egress from Docker containers a job launches traverses
    #     FORWARD, not OUTPUT, so it is otherwise invisible. Logging it means
    #     container traffic at least shows up as IP metadata in the report.
    #   - ip6tables: IPv6 egress bypasses the IPv4-only rules entirely. A LOG
    #     rule makes it visible; enforce mode additionally rejects uninspected
    #     IPv6 web/DoT below (fail-closed) since the proxy is IPv4-only.
    sudo iptables -A FORWARD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-FWD: " 2>/dev/null \
        && FORWARD_LOG_INSTALLED="true" || echo "Note: could not add FORWARD log rule (container egress will be invisible)"

    if command -v ip6tables &>/dev/null; then
        if sudo ip6tables -A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid 2>/dev/null; then
            IP6TABLES_INSTALLED="true"
            if [ "${MODE}" = "enforce" ]; then
                # Proxy is IPv4-only, so uninspected IPv6 web/DoT is fail-closed.
                if ! sudo ip6tables -A OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser -m multiport --dports 80,443,853 -j REJECT --reject-with tcp-reset \
                    || ! sudo ip6tables -A OUTPUT -p udp -m owner ! --uid-owner buildfenceuser -m multiport --dports 443,853 -j REJECT --reject-with icmp6-port-unreachable; then
                    echo "::error title=BuildFence setup::could not add the ip6tables REJECT rules for uninspected IPv6 web/DoT (missing ip6t_REJECT or multiport support?); failing closed"
                    exit 1
                fi
                echo "Enforce: rejected uninspected IPv6 web/DoT (proxy is IPv4-only)"
            fi
        fi
    fi

    if [ "${CONTAINER_EGRESS}" != "off" ]; then
        # Containers on a Docker bridge route through PREROUTING and FORWARD,
        # so the OUTPUT rules above never see them. Matching interface names
        # (br-+ is a wildcard) also covers networks created after setup.
        CTR_RULES_INSTALLED="true"
        sudo iptables -t nat -N BUILDFENCE-CTR
        if [ "${ENABLE_DNS}" = "true" ]; then
            # Ahead of the RETURNs: container DNS goes to the interceptor
            # whichever resolver it addressed, the bridge gateway included.
            sudo iptables -t nat -A BUILDFENCE-CTR -p udp --dport 53 -j REDIRECT --to-ports "${CONTAINER_DNS_PORT}"
        fi
        # Host-bound and container-to-container traffic stays direct: with
        # br_netfilter, same-bridge traffic crosses PREROUTING too, and Docker
        # allocates bridge subnets from these default pools. A private host off
        # the bridges matches as well; FORWARD below logs it and refuses it.
        sudo iptables -t nat -A BUILDFENCE-CTR -m addrtype --dst-type LOCAL -j RETURN
        sudo iptables -t nat -A BUILDFENCE-CTR -d 172.16.0.0/12 -j RETURN
        sudo iptables -t nat -A BUILDFENCE-CTR -d 192.168.0.0/16 -j RETURN
        sudo iptables -t nat -A BUILDFENCE-CTR -p tcp --dport 443 -j REDIRECT --to-port "${PROXY_PORT}"
        sudo iptables -t nat -A BUILDFENCE-CTR -p tcp --dport 80 -j REDIRECT --to-port "${PROXY_PORT}"
        sudo iptables -t nat -A PREROUTING -i docker0 -j BUILDFENCE-CTR
        sudo iptables -t nat -A PREROUTING -i br-+ -j BUILDFENCE-CTR

        # Created here when Docker is not running yet; Docker adopts an
        # existing DOCKER-USER without touching its rules when it starts.
        if ! sudo iptables -n -L DOCKER-USER > /dev/null 2>&1; then
            sudo iptables -N DOCKER-USER
            CTR_DOCKER_USER_CREATED="true"
        fi
        if ! sudo iptables -C FORWARD -j DOCKER-USER 2> /dev/null; then
            sudo iptables -I FORWARD -j DOCKER-USER
            CTR_FWD_JUMP="true"
        fi
        # Redirected traffic goes to INPUT, so anything forwarded off the
        # bridges was not proxied: a private host the nat RETURNs skipped, a
        # bridge not named docker0/br-*, or a non-web port. No uplink match,
        # so it holds without a default route too.
        sudo iptables -N BUILDFENCE-CTR-FWD
        sudo iptables -A BUILDFENCE-CTR-FWD -o docker0 -j RETURN
        sudo iptables -A BUILDFENCE-CTR-FWD -o br-+ -j RETURN
        sudo iptables -A BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: "
        if [ "${MODE}" = "enforce" ]; then
            # From docker0/br-*: what the host is refused too (web ports that
            # skipped the proxy, QUIC, DoT/DoQ, TCP DNS). From anything else: all.
            sudo iptables -N BUILDFENCE-CTR-ENF
            sudo iptables -A BUILDFENCE-CTR-ENF -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset
            sudo iptables -A BUILDFENCE-CTR-ENF -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
            sudo iptables -A BUILDFENCE-CTR-ENF -p tcp --dport 853 -j REJECT --reject-with tcp-reset
            sudo iptables -A BUILDFENCE-CTR-ENF -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
            if [ "${ENABLE_DNS}" = "true" ]; then
                sudo iptables -A BUILDFENCE-CTR-ENF -p tcp --dport 53 -j REJECT --reject-with tcp-reset
            fi
            sudo iptables -A BUILDFENCE-CTR-FWD -i docker0 -g BUILDFENCE-CTR-ENF
            sudo iptables -A BUILDFENCE-CTR-FWD -i br-+ -g BUILDFENCE-CTR-ENF
            sudo iptables -A BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable
        fi
        # -I, not -A: Docker can end DOCKER-USER with an unconditional RETURN.
        sudo iptables -I DOCKER-USER -j BUILDFENCE-CTR-FWD

        # The proxy is IPv4-only, so IPv6 leaving the bridges is logged and,
        # in enforce, refused.
        if [ -d /proc/sys/net/ipv6 ]; then
            if command -v ip6tables &> /dev/null && sudo ip6tables -n -L FORWARD > /dev/null 2>&1; then
                if ! sudo ip6tables -n -L DOCKER-USER > /dev/null 2>&1; then
                    sudo ip6tables -N DOCKER-USER
                    CTR6_DOCKER_USER_CREATED="true"
                fi
                if ! sudo ip6tables -C FORWARD -j DOCKER-USER 2> /dev/null; then
                    sudo ip6tables -I FORWARD -j DOCKER-USER
                    CTR6_FWD_JUMP="true"
                fi
                sudo ip6tables -N BUILDFENCE-CTR6
                CTR6_RULES_INSTALLED="true"
                sudo ip6tables -A BUILDFENCE-CTR6 -o docker0 -j RETURN
                sudo ip6tables -A BUILDFENCE-CTR6 -o br-+ -j RETURN
                sudo ip6tables -A BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: "
                if [ "${MODE}" = "enforce" ]; then
                    sudo ip6tables -A BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited
                fi
                sudo ip6tables -I DOCKER-USER -j BUILDFENCE-CTR6
            elif [ "${MODE}" = "enforce" ]; then
                echo "::error title=BuildFence setup::container-egress in enforce mode needs ip6tables to refuse IPv6 forwarded from the Docker bridges; failing closed"
                exit 1
            else
                echo "::warning::BuildFence: ip6tables is not usable, so IPv6 egress from containers is not logged."
            fi
        fi
        if [ "${PROXY_CT_ZONE_INSTALLED}" = "true" ]; then
            # The zone is for the proxy's upstream connections. Its replies to
            # a container must stay in the zone of the redirected connection,
            # or conntrack sees them as new and cannot undo the redirect.
            sudo iptables -t raw -I OUTPUT -o docker0 -p tcp -m owner --uid-owner buildfenceuser -j RETURN
            sudo iptables -t raw -I OUTPUT -o br-+ -p tcp -m owner --uid-owner buildfenceuser -j RETURN
            CTR_ZONE_EXEMPT="true"
        fi
        echo "Container egress (${CONTAINER_EGRESS}): docker0 and br-* bridges redirected to the proxy"
    fi

    echo "iptables rules configured"
    echo "::endgroup::"

    # ---------------------------------------------------------------------
    # 7a. Interception blind-spot detection — make the gaps loud, not silent
    # ---------------------------------------------------------------------
    # These are recorded to GITHUB_ENV so teardown surfaces them in health.json
    # and the job summary. IPv6 and container egress are only partially covered
    # (logged, and rejected in enforce), and a user relying on enforce should
    # know that up front rather than discover it in an incident.
    BLINDSPOT_IPV6="false"
    BLINDSPOT_DOCKER="false"
    if ip -6 route show default 2>/dev/null | grep -q .; then
        BLINDSPOT_IPV6="true"
        if [ "${MODE}" = "enforce" ]; then
            echo "::warning::BuildFence: this runner has IPv6 egress. The proxy is IPv4-only; IPv6 HTTP/HTTPS/DoT is logged and rejected in enforce mode, but never TLS-inspected."
        else
            echo "::warning::BuildFence: this runner has IPv6 egress. The proxy is IPv4-only; IPv6 HTTP/HTTPS is logged but NOT inspected (monitor mode blocks nothing)."
        fi
    fi
    if [ "${CONTAINER_EGRESS}" = "off" ] && ip -o link show type bridge 2>/dev/null | grep -qiE 'docker0|br-'; then
        BLINDSPOT_DOCKER="true"
        echo "::warning::BuildFence: a Docker bridge is present. Egress from containers a job launches traverses FORWARD, not OUTPUT — it is logged as IP metadata but NOT TLS-inspected or policy-enforced. Set container-egress: true to cover it."
    fi
fi

# ---------------------------------------------------------------------------
# 8. Start DNS server (runs as root for port 53)
# ---------------------------------------------------------------------------
DNS_PID=""
if [ "${ENABLE_DNS}" = "true" ]; then
    echo "::group::BuildFence: Start DNS server"

    # DNS takeover happens only now, with the proxy confirmed up, and as one
    # transactional unit: back up resolv.conf, stop systemd-resolved, start
    # the replacement server. Any failure from here on rolls back via the
    # EXIT trap so the runner is never left without a resolver.
    sudo cp -L /etc/resolv.conf "${RESOLV_CONF_BACKUP}" 2>/dev/null || true
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        echo "Stopping systemd-resolved..."
        sudo systemctl stop systemd-resolved
        RESOLVED_STOPPED="true"
    fi

    # Container DNS is redirected to the bridge's own address, so the
    # interceptor needs a listener beyond loopback when container-egress is on.
    DNS_EXTRA_LISTEN=""
    if [ "${CONTAINER_EGRESS}" != "off" ]; then
        DNS_EXTRA_LISTEN="0.0.0.0:${CONTAINER_DNS_PORT}"
    fi
    # Start Python DNS server as root (port 53 requires root)
    nohup sudo \
        UPSTREAM_DNS="${UPSTREAM_DNS}" \
        DNS_LISTEN_ADDR="127.0.0.53" \
        DNS_EXTRA_LISTEN="${DNS_EXTRA_LISTEN}" \
        DNS_LISTEN_PORT="53" \
        POLICY_FILE="$(realpath "${POLICY_FILE}" 2>/dev/null || echo "${POLICY_FILE}")" \
        MODE="${MODE}" \
        LOG_PATH="${LOG_DIR}/connections.jsonl" \
        DNS_IP_MAP_PATH="${RUNTIME_ROOT}/run/dns_ip_map.json" \
        DNS_SUPPRESS_AAAA="$([ "${ENABLE_TRANSPARENT}" = "true" ] && [ "${ENABLE_TLS_INTERCEPT}" = "true" ] && echo true || echo false)" \
        python3 "${RUNTIME_ROOT}/proxy/dns_server.py" \
        > "${LOG_DIR}/dns.log" 2>&1 &
    DNS_PID=$!

    echo "nameserver 127.0.0.53" | sudo tee /etc/resolv.conf > /dev/null

    # Readiness check for DNS. Fatal on failure: a runner whose only
    # resolver is a dead DNS server cannot finish the job anyway, so fail
    # here while the EXIT trap can still restore systemd-resolved.
    #
    # "Ready" means the server answered, not that it said yes. dns_server.py
    # short-circuits this name (READINESS_PROBE_NAME) ahead of policy
    # evaluation and returns NXDOMAIN, so the check reports on the server
    # rather than on the user's allowlist. Probing a real domain instead
    # conflated the two: under enforce, the policy NXDOMAINs it and setup
    # died claiming the DNS server never started.
    DNS_PROBE_NAME="readiness.buildfence.invalid"
    DNS_READY="false"
    for _ in $(seq 1 25); do
        # dig exits 0 whenever it got a reply — NXDOMAIN included — and 9 when
        # the server did not answer, which is exactly the distinction needed.
        if command -v dig &>/dev/null; then
            if dig +time=2 +tries=1 @127.0.0.53 "${DNS_PROBE_NAME}" &>/dev/null; then
                echo "DNS server is ready"
                DNS_READY="true"
                break
            fi
        else
            # nslookup returns non-zero for NXDOMAIN too, so its exit code
            # cannot be used; separate "answered" from "unreachable" by output.
            NS_OUT="$(nslookup "${DNS_PROBE_NAME}" 127.0.0.53 2>&1 || true)"
            if ! printf '%s' "${NS_OUT}" | grep -qiE \
                'connection refused|no servers could be reached|timed out|no response'; then
                echo "DNS server is ready"
                DNS_READY="true"
                break
            fi
        fi
        sleep 0.2
    done
    if [ "${DNS_READY}" != "true" ]; then
        echo "ERROR: DNS server did not become ready. Log output:"
        cat "${LOG_DIR}/dns.log" 2>/dev/null || true
        exit 1
    fi
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 8a. Startup canary — prove the intercept actually records traffic
# ---------------------------------------------------------------------------
# A proxy that is up but not capturing (addon failure, iptables rules not
# matching, dead DNS) renders a report identical to a clean run. Make one
# real request and require it to appear in the connection log before
# declaring setup healthy. Runs before the fail-fast watcher on purpose: a
# canary blocked by an enforce policy still proves logging works, and must
# not cancel the run.
if [ "${ENABLE_TLS_INTERCEPT}" != "true" ]; then
    # The canary proves the PROXY leg records traffic. With no proxy there is
    # no such leg to prove — conntrack logging is verified separately at
    # teardown — so running it would always fail. Skip, don't weaken.
    echo "Startup canary skipped (tls-intercept=false — no proxy leg to verify)."
elif [ "${CANARY}" != "false" ]; then
    echo "::group::BuildFence: Startup canary"
    # The job's own API host: on GHES, api.github.com may be unreachable.
    CANARY_HOST="${GITHUB_API_URL:-https://api.github.com}"
    CANARY_HOST="${CANARY_HOST#*://}"
    CANARY_HOST="${CANARY_HOST%%/*}"
    CANARY_HOST="${CANARY_HOST%%:*}"
    [[ "${CANARY_HOST}" =~ ^[A-Za-z0-9.-]+$ ]] || CANARY_HOST="api.github.com"
    if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
        # Resolve the canary IP against the upstream resolver directly and pin
        # it with --resolve: an enforce policy may NXDOMAIN the canary host at
        # the DNS leg, and the point here is to exercise the proxy leg. The
        # SNI still carries the hostname, so the proxy logs (and may block)
        # it either way — a blocked canary entry passes the check too.
        CANARY_IP=""
        if [ -n "${UPSTREAM_DNS}" ] && command -v dig &>/dev/null; then
            # As root: the enforce DNS reject rules exempt only uid 0.
            CANARY_IP="$(sudo dig +short +time=3 +tries=1 @"${UPSTREAM_DNS%%,*}" A "${CANARY_HOST}" 2>/dev/null | grep -E '^[0-9.]+$' | head -1 || true)"
        fi
        if [ -n "${CANARY_IP}" ]; then
            curl --silent --show-error --max-time 15 --output /dev/null \
                --resolve "${CANARY_HOST}:443:${CANARY_IP}" "https://${CANARY_HOST}/" \
                || echo "Canary request failed (not fatal by itself — checking the connection log)"
        else
            curl --silent --show-error --max-time 15 --output /dev/null "https://${CANARY_HOST}/" \
                || echo "Canary request failed (not fatal by itself — checking the connection log)"
        fi
    else
        curl --silent --show-error --max-time 15 --output /dev/null \
            --proxy "http://127.0.0.1:${PROXY_PORT}" "https://${CANARY_HOST}/" \
            || echo "Canary request failed (not fatal by itself — checking the connection log)"
    fi
    # Poll for the canary entry (the proxy writes it a beat after the request
    # returns) instead of a flat 1s wait — break as soon as it lands.
    canary_recorded() {
        for _ in $(seq 1 10); do
            if grep "\"host\": \"${CANARY_HOST}\"" "${LOG_DIR}/connections.jsonl" 2>/dev/null | grep -q "\"protocol\": \"$1\""; then
                return 0
            fi
            sleep 0.1
        done
        return 1
    }
    CANARY_SEEN="false"
    if canary_recorded https; then
        CANARY_SEEN="true"
    elif [ "${ENABLE_TRANSPARENT}" != "true" ]; then
        # An HTTPS CONNECT dies at mitmproxy's eager upstream lookup, before
        # any hook, when enforce DNS refuses the name; plain HTTP is hooked first.
        curl --silent --show-error --max-time 15 --output /dev/null \
            --proxy "http://127.0.0.1:${PROXY_PORT}" "http://${CANARY_HOST}/" \
            || echo "Plain-HTTP canary request failed (not fatal by itself — checking the connection log)"
        canary_recorded http && CANARY_SEEN="true"
    fi
    if [ "${CANARY_SEEN}" = "true" ]; then
        echo "Canary OK — ${CANARY_HOST} was recorded by the proxy leg"
        # Drop startup noise (including the canary itself) so the report and
        # enforce-mode blocked counts reflect only the job's own traffic.
        # Truncation (not re-creation) keeps ownership and permissions.
        : > "${LOG_DIR}/connections.jsonl"
    else
        echo "Canary request to ${CANARY_HOST} was NOT recorded by the proxy leg."
        echo "The intercept is not capturing traffic — the job would run unmonitored."
        echo "Proxy log tail:"
        tail -n 50 "${LOG_DIR}/proxy.log" 2>/dev/null || true
        if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
            echo "iptables nat OUTPUT counters (packets column shows whether the REDIRECT matched):"
            sudo iptables -t nat -L OUTPUT -v -n 2>/dev/null || true
        fi
        if [ "${CANARY}" = "warn" ]; then
            echo "::warning::BuildFence startup canary failed — the proxy leg is not recording traffic (canary: warn, continuing)."
        else
            echo "::error::BuildFence startup canary failed — the proxy leg is not recording traffic. Set canary: warn to continue without this guarantee."
            exit 1
        fi
    fi
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 8b. Fail-fast watcher (enforce mode): cancel the run on first blocked conn
# ---------------------------------------------------------------------------
FAILFAST_PID=""
if [ "${FAIL_FAST}" = "true" ] && [ "${MODE}" = "enforce" ]; then
    echo "::group::BuildFence: Fail-fast watcher"
    if [ -n "${GH_TOKEN_INPUT}" ] && [ -n "${GITHUB_RUN_ID:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
        nohup env \
            GH_TOKEN="${GH_TOKEN_INPUT}" \
            GITHUB_REPOSITORY="${GITHUB_REPOSITORY}" \
            GITHUB_RUN_ID="${GITHUB_RUN_ID}" \
            LOG_PATH="${LOG_DIR}/connections.jsonl" \
            python3 "${PROJECT_ROOT}/scripts/fail_fast_watcher.py" \
            > "${LOG_DIR}/failfast.log" 2>&1 &
        FAILFAST_PID=$!
        echo "Fail-fast enabled — will cancel the run on the first blocked connection (watcher PID ${FAILFAST_PID})."
    else
        echo "::warning::fail-fast requested but no github-token / run context available — falling back to fail-at-teardown."
    fi
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 9. Export environment variables to GITHUB_ENV
# ---------------------------------------------------------------------------
echo "::group::BuildFence: Export environment variables"

CA_PATH="${CA_DIR}/ca.pem"
CA_ENV_VARS=(SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS NPM_CONFIG_CAFILE PIP_CERT CARGO_HTTP_CAINFO)

# State for teardown. Also written to a root-owned file that teardown and the
# post-step prefer, since any step can rewrite GITHUB_ENV.
SETTINGS=(
    "NFW_CA_DIR=${CA_DIR}"
    "NFW_LOG_DIR=${LOG_DIR}"
    "NFW_PROXY_PID=${PROXY_PID}"
    "NFW_ACTION_PATH=${ACTION_PATH}"
    "NFW_MODE=${MODE}"
    "NFW_FAIL_ON_BLOCK=${FAIL_ON_BLOCK}"
    "NFW_POLICY_FILE=$(realpath "${POLICY_FILE}" 2>/dev/null || echo "${POLICY_FILE}")"
    "NFW_PIPELINE_POLICY=${PIPELINE_POLICY_PATH}"
    "NFW_BASELINE_ENABLED=${BASELINE_ENABLED}"
    "NFW_BASELINE_FILE=${BASELINE_FILE}"
    "NFW_BASELINE_LABEL=${BASELINE_LABEL}"
    "NFW_FAIL_ON_NEW_DESTINATION=${FAIL_ON_NEW_DESTINATION}"
    # Teardown's cleanup reads this; without it the removal only works while
    # the path happens to match teardown's hardcoded default.
    "NFW_WATCH_SECRETS_FILE=${WATCH_SECRETS_FILE}"
    "NFW_PROXY_PORT=${PROXY_PORT}"
    "NFW_IP_ENRICHMENT=${IP_ENRICHMENT}"
    # Reflects what is actually running, not what was asked for: a helper that
    # failed to start has already downgraded this to client.
    "NFW_ATTRIBUTION_MODE=${ATTRIBUTION_MODE}"
    "NFW_ATTRIBUTION_SOCKET=${ATTRIBUTION_SOCKET}"
    "NFW_ATTRIBUTION_EVENTS=${ATTRIBUTION_EVENTS}"
    "NFW_ATTRIBUTION_PID_FILE=${ATTRIBUTION_PID_FILE}"
    "NFW_STEP_ATTRIBUTION=${STEP_ATTRIBUTION}"
    "NFW_FAILFAST_PID=${FAILFAST_PID}"
    "NFW_TRANSPARENT=${ENABLE_TRANSPARENT}"
    "NFW_TLS_INTERCEPT=${ENABLE_TLS_INTERCEPT}"
    # Whether a conntrack LOG rule is live and needs flushing + parsing at
    # teardown. True in transparent mode and in intercept-off logging mode;
    # decoupled from TRANSPARENT so the intercept-off path is handled too.
    "NFW_CONN_LOGGING=${IPTABLES_INSTALLED}"
    "NFW_CONN_LOG4=${CONN_LOG4_INSTALLED}"
    "NFW_DNS_ENABLED=${ENABLE_DNS}"
    "NFW_DNS_PID=${DNS_PID}"
    # Which hardening rules were installed (so teardown removes exactly those)
    # and which interception blind spots this runner exposes (so teardown
    # surfaces them in health.json).
    "NFW_FORWARD_LOG=${FORWARD_LOG_INSTALLED}"
    "NFW_IP6TABLES=${IP6TABLES_INSTALLED}"
    "NFW_PROXY_CT_ZONE=${PROXY_CT_ZONE_INSTALLED}"
    "NFW_BLINDSPOT_IPV6=${BLINDSPOT_IPV6}"
    "NFW_BLINDSPOT_DOCKER=${BLINDSPOT_DOCKER}"
    "NFW_CONTAINER_EGRESS=${CONTAINER_EGRESS}"
    "NFW_CTR_RULES=${CTR_RULES_INSTALLED}"
    "NFW_CONTAINER_DNS_PORT=${CONTAINER_DNS_PORT}"
    "NFW_CTR_ZONE_EXEMPT=${CTR_ZONE_EXEMPT}"
    "NFW_CTR_DOCKER_USER_CREATED=${CTR_DOCKER_USER_CREATED}"
    "NFW_CTR_FWD_JUMP=${CTR_FWD_JUMP}"
    "NFW_CTR6_RULES=${CTR6_RULES_INSTALLED}"
    "NFW_CTR6_DOCKER_USER_CREATED=${CTR6_DOCKER_USER_CREATED}"
    "NFW_CTR6_FWD_JUMP=${CTR6_FWD_JUMP}"
    "NFW_INPUT_GUARD=${INPUT_GUARD_INSTALLED}"
    "NFW_KLOG_PATH=${KLOG_PATH}"
    "NFW_KLOG_OFFSET=${KLOG_OFFSET}"
    "NFW_KLOG_SINCE=${KLOG_SINCE}"
)
if [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
    # What teardown hands later steps once the CA is gone.
    for _var in "${CA_ENV_VARS[@]}"; do
        _orig="${!_var:-}"
        case "${_orig}" in
            "${CA_DIR}"/*|*$'\n'*) _orig="" ;;
        esac
        SETTINGS+=("NFW_ORIG_${_var}=${_orig}")
    done
fi
SETTINGS_FILE="${RUNTIME_ROOT}/run/settings.env"
printf '%s\n' "${SETTINGS[@]}" | tr -d '\r' | sudo tee "${SETTINGS_FILE}" > /dev/null
sudo chown root:root "${SETTINGS_FILE}"
sudo chmod 0644 "${SETTINGS_FILE}"

if [ -n "${GITHUB_ENV:-}" ]; then
    # Env-var proxy mode: non-transparent but still intercepting. When
    # interception is off there is no proxy to point at, so these must not be
    # exported — otherwise every client would try to reach a dead port.
    if [ "${ENABLE_TRANSPARENT}" != "true" ] && [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
        echo "HTTP_PROXY=http://127.0.0.1:${PROXY_PORT}" >> "${GITHUB_ENV}"
        echo "HTTPS_PROXY=http://127.0.0.1:${PROXY_PORT}" >> "${GITHUB_ENV}"
        echo "http_proxy=http://127.0.0.1:${PROXY_PORT}" >> "${GITHUB_ENV}"
        echo "https_proxy=http://127.0.0.1:${PROXY_PORT}" >> "${GITHUB_ENV}"
    fi

    # CA trust — only when intercepting. With no forged certs, pointing clients
    # at a CA that signed nothing would at best do nothing and at worst make a
    # pinned client that reads these vars distrust the real chain.
    if [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
        for _var in "${CA_ENV_VARS[@]}"; do
            echo "${_var}=${CA_PATH}" >> "${GITHUB_ENV}"
        done
    fi

    printf '%s\n' "${SETTINGS[@]}" | tr -d '\r' >> "${GITHUB_ENV}"
fi

echo "::endgroup::"

# ---------------------------------------------------------------------------
# 9b. Privilege lockdown (disable-docker / disable-sudo) — must stay last
# ---------------------------------------------------------------------------
# Every privileged step above is done by now. After this the runner user can
# no longer flush the rules, stop the interceptors or run as buildfenceuser.
if [ "${DISABLE_DOCKER}" = "true" ]; then
    echo "::group::BuildFence: Lock the Docker socket"
    if [ -S "${DOCKER_SOCK}" ]; then
        DOCKER_SOCK="$(readlink -f "${DOCKER_SOCK}")"
        DOCKER_SOCK_MODE="$(stat -c %a "${DOCKER_SOCK}")"
        # The job's processes already hold the docker group, so editing
        # /etc/group would change nothing; the socket mode is what counts.
        sudo chmod 0600 "${DOCKER_SOCK}"
        DOCKER_SOCK_LOCKED="true"
        if [ -r "${DOCKER_SOCK}" ] || [ -w "${DOCKER_SOCK}" ]; then
            echo "::error title=BuildFence setup::disable-docker: ${RUNNER_USER} can still reach ${DOCKER_SOCK} after chmod 0600"
            exit 1
        fi
        echo "Docker socket ${DOCKER_SOCK} is now root-only (was ${DOCKER_SOCK_MODE})"
        if [ "${DISABLE_SUDO}" != "true" ]; then
            printf '%s\n' "NFW_DOCKER_SOCK=${DOCKER_SOCK}" "NFW_DOCKER_SOCK_MODE=${DOCKER_SOCK_MODE}" \
                | sudo tee -a "${SETTINGS_FILE}" > /dev/null
            if [ -n "${GITHUB_ENV:-}" ]; then
                echo "NFW_DOCKER_SOCK=${DOCKER_SOCK}" >> "${GITHUB_ENV}"
                echo "NFW_DOCKER_SOCK_MODE=${DOCKER_SOCK_MODE}" >> "${GITHUB_ENV}"
            fi
        fi
    else
        echo "No Docker socket at ${DOCKER_SOCK} — nothing to lock"
    fi
    if [ "${DISABLE_SUDO}" != "true" ]; then
        echo "::warning title=BuildFence setup::disable-docker without disable-sudo: any step can sudo the socket open again."
    fi
    echo "::endgroup::"
elif [ "${DISABLE_SUDO}" = "true" ] && { [ -r "${DOCKER_SOCK}" ] || [ -w "${DOCKER_SOCK}" ]; }; then
    echo "::warning title=BuildFence setup::disable-sudo is on but ${RUNNER_USER} can still use the Docker socket, which is root-equivalent (docker run --privileged). Add disable-docker: true if the job does not need Docker after setup."
fi

if [ "${DISABLE_SUDO}" = "true" ]; then
    echo "::group::BuildFence: Lock down sudo"
    LOCKDOWN_SUDOERS="/etc/sudoers.d/zzzz-buildfence-lockdown"
    BOUNDARY_HELPER="${RUNTIME_ROOT}/bin/pw-boundary-check"

    # The one root command left: teardown's read-only rule check, run from the
    # root-owned copy with the values baked in here, never taken from the caller.
    sudo mkdir -p "${RUNTIME_ROOT}/bin"
    {
        echo '#!/bin/bash'
        echo 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin'
        printf 'export NFW_TRANSPARENT=%q\n' "${ENABLE_TRANSPARENT}"
        printf 'export NFW_TLS_INTERCEPT=%q\n' "${ENABLE_TLS_INTERCEPT}"
        printf 'export NFW_CONN_LOGGING=%q\n' "${IPTABLES_INSTALLED}"
        printf 'export NFW_CONN_LOG4=%q\n' "${CONN_LOG4_INSTALLED}"
        printf 'export NFW_MODE=%q\n' "${MODE}"
        printf 'export NFW_DNS_ENABLED=%q\n' "${ENABLE_DNS}"
        printf 'export NFW_PROXY_PORT=%q\n' "${PROXY_PORT}"
        printf 'export NFW_PROXY_CT_ZONE=%q\n' "${PROXY_CT_ZONE_INSTALLED}"
        printf 'export NFW_FORWARD_LOG=%q\n' "${FORWARD_LOG_INSTALLED}"
        printf 'export NFW_IP6TABLES=%q\n' "${IP6TABLES_INSTALLED}"
        printf 'export NFW_CTR_RULES=%q\n' "${CTR_RULES_INSTALLED}"
        printf 'export NFW_CONTAINER_DNS_PORT=%q\n' "${CONTAINER_DNS_PORT}"
        printf 'export NFW_CTR_ZONE_EXEMPT=%q\n' "${CTR_ZONE_EXEMPT}"
        printf 'export NFW_CTR_FWD_JUMP=%q\n' "${CTR_FWD_JUMP}"
        printf 'export NFW_CTR6_RULES=%q\n' "${CTR6_RULES_INSTALLED}"
        printf 'export NFW_CTR6_FWD_JUMP=%q\n' "${CTR6_FWD_JUMP}"
        printf 'export NFW_INPUT_GUARD=%q\n' "${INPUT_GUARD_INSTALLED}"
        printf 'exec /bin/bash %q --boundary-only\n' "${RUNTIME_ROOT}/native-proxy/teardown.sh"
    } | sudo tee "${BOUNDARY_HELPER}" > /dev/null
    sudo chown -R root:root "${RUNTIME_ROOT}/bin"
    sudo chmod 0755 "${RUNTIME_ROOT}/bin" "${BOUNDARY_HELPER}"

    # Recent Ubuntu images ship two setuid sudos (sudo.ws, sudo-rs) reading the
    # same sudoers; only the one on PATH is verified below, so the rest lose
    # the setuid bit.
    PRIMARY_SUDO="$(readlink -f "$(command -v sudo)")"
    OTHER_SUDOS=(/usr/bin/sudo.ws /usr/bin/sudo-rs /usr/lib/cargo/bin/sudo)
    for _sudo in "${OTHER_SUDOS[@]}"; do
        _real="$(readlink -f "${_sudo}" 2>/dev/null || true)"
        if [ -n "${_real}" ] && [ -u "${_real}" ] && [ "${_real}" != "${PRIMARY_SUDO}" ]; then
            sudo chmod u-s "${_real}"
            echo "Removed the setuid bit from ${_real} (a second sudo implementation)"
        fi
    done
    # Hosted images have cron jobs the runner user can rewrite
    # (/etc/cron.daily/microsoft-edge links into runner-owned /opt), and cron
    # runs them as root: stop cron, and take the entries back.
    CRON_UNITS=(cron.service crond.service anacron.timer anacron.service)
    for _unit in "${CRON_UNITS[@]}"; do
        sudo systemctl mask --runtime --now "${_unit}" > /dev/null 2>&1 || true
    done
    sudo pkill -KILL -x cron 2>/dev/null || true
    sudo pkill -KILL -x crond 2>/dev/null || true
    sudo pkill -KILL -x anacron 2>/dev/null || true
    sudo pkill -KILL -f '^run-parts .*/etc/cron\.' 2>/dev/null || true
    while IFS= read -r _entry; do
        if [ -L "${_entry}" ]; then
            _target="$(readlink -f "${_entry}" 2>/dev/null || true)"
            if [ -f "${_target}" ]; then
                sudo cp --remove-destination "${_target}" "${_entry}"
            else
                sudo rm -f "${_entry}"
                continue
            fi
        fi
        sudo chown root:root "${_entry}"
        sudo chmod go-w "${_entry}"
        echo "Took ${_entry} back from ${RUNNER_USER} (cron runs it as root)"
    done < <(pw_cron_exposed)
    _exposed="$(pw_cron_exposed)"
    if [ -n "${_exposed}" ]; then
        echo "::error title=BuildFence setup::disable-sudo: cron entries ${RUNNER_USER} can still rewrite: ${_exposed//$'\n'/, }"
        exit 1
    fi
    for _unit in "${CRON_UNITS[@]}"; do
        if systemctl is-active --quiet "${_unit}" 2>/dev/null; then
            echo "::error title=BuildFence setup::disable-sudo: ${_unit} is still active after masking; cron would run root jobs"
            exit 1
        fi
    done

    # sudoers trusts the helper by path: a directory above it the runner user
    # owns (hosted images: /opt) lets it rename /opt/buildfence away and run
    # its own helper as root. Take such paths back, top down.
    mapfile -t _chain < <(pw_helper_chain)
    while IFS= read -r _path; do
        [ -e "${_path}" ] && [ ! -L "${_path}" ] || continue
        sudo chown -h root:root "${_path}"
        sudo chmod go-w "${_path}"
        echo "Took ${_path} back from ${RUNNER_USER} (it holds the root helper sudo still allows)"
    done < <(pw_unsafe_paths 0 "${_chain[@]}")
    _replaceable="$(pw_unsafe_paths 0 "${_chain[@]}")"
    if [ -n "${_replaceable}" ]; then
        echo "::error title=BuildFence setup::disable-sudo: ${RUNNER_USER} could replace the root helper sudo still allows. Not root-only, or a symlink: ${_replaceable//$'\n'/, }"
        exit 1
    fi

    # Last match wins in sudoers, so this overrides whatever the image granted
    # (e.g. /etc/sudoers.d/runner NOPASSWD:ALL) provided it sorts last. Staged
    # under a name with a dot, which sudo's includedir skips.
    {
        echo "# BuildFence disable-sudo: removes ${RUNNER_USER}'s sudo for the rest of the job."
        echo "Defaults!${BOUNDARY_HELPER} env_reset"
        echo "${RUNNER_USER} ALL=(ALL:ALL) !ALL"
        echo "${RUNNER_USER} ALL=(root) NOPASSWD: ${BOUNDARY_HELPER} \"\""
    } | sudo tee "${LOCKDOWN_SUDOERS}.staged" > /dev/null
    sudo chmod 0440 "${LOCKDOWN_SUDOERS}.staged"
    if ! sudo visudo -cf "${LOCKDOWN_SUDOERS}.staged" > /dev/null; then
        sudo rm -f "${LOCKDOWN_SUDOERS}.staged"
        echo "::error title=BuildFence setup::disable-sudo: the generated sudoers drop-in did not validate"
        exit 1
    fi
    # Teardown keys off this root-owned marker, not GITHUB_ENV, which any step can rewrite.
    sudo touch "${RUNTIME_ROOT}/run/sudo-lockdown"
    sudo mv "${LOCKDOWN_SUDOERS}.staged" "${LOCKDOWN_SUDOERS}"
    SUDO_LOCKED="true"

    if sudo -n true < /dev/null 2>/dev/null; then
        # Still root, so this can be undone and the normal rollback can run.
        sudo rm -f "${LOCKDOWN_SUDOERS}" "${RUNTIME_ROOT}/run/sudo-lockdown"
        SUDO_LOCKED="false"
        echo "::error title=BuildFence setup::disable-sudo: sudo still works after the lockdown (another sudoers rule outranks it); failing rather than reporting a lockdown that is not there"
        exit 1
    fi
    for _sudo in "${OTHER_SUDOS[@]}"; do
        if [ -u "$(readlink -f "${_sudo}" 2>/dev/null || true)" ] && "${_sudo}" -n true < /dev/null 2>/dev/null; then
            echo "::error title=BuildFence setup::disable-sudo: ${_sudo} still grants root after the lockdown"
            exit 1
        fi
    done
    if id -u buildfenceuser > /dev/null 2>&1 && sudo -n -u buildfenceuser true < /dev/null 2>/dev/null; then
        echo "::error title=BuildFence setup::disable-sudo: ${RUNNER_USER} can still run commands as buildfenceuser"
        exit 1
    fi
    LOCKDOWN_CHECK="$(sudo -n "${BOUNDARY_HELPER}" < /dev/null 2>&1 || true)"
    if ! printf '%s\n' "${LOCKDOWN_CHECK}" | grep -qxE 'verdict: (true|unchecked)'; then
        echo "::error title=BuildFence setup::disable-sudo: the root boundary check is not usable, so teardown could not verify the firewall:"
        printf '%s\n' "${LOCKDOWN_CHECK}"
        exit 1
    fi
    echo "sudo removed for ${RUNNER_USER}; only ${BOUNDARY_HELPER} (a read-only rule check) remains."
    for _group in disk lxd libvirt; do
        if id -nG | tr ' ' '\n' | grep -qx "${_group}"; then
            echo "::warning title=BuildFence setup::disable-sudo: ${RUNNER_USER} is in the '${_group}' group, which is root-equivalent; the lockdown does not cover it."
        fi
    done
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 10. Status
# ---------------------------------------------------------------------------
if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
    echo "::warning::BuildFence: ALL HTTP/HTTPS traffic intercepted via iptables transparent proxy. DNS: ${ENABLE_DNS}. Mode: ${MODE}."
else
    echo "::warning::BuildFence: HTTP/HTTPS routed via proxy env vars. DNS: ${ENABLE_DNS}. Mode: ${MODE}."
fi

# Setup finished — disarm the failure rollback.
trap - EXIT
