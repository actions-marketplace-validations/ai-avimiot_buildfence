# host_state.sh — sourced by setup.sh, teardown.sh and reset-host.sh.
#
# Everything a runner that outlives the job (self-hosted, ARC) needs:
# privilege and dependency preflight, a pre-job baseline of the host state
# BuildFence changes, and an idempotent restore that also clears what a
# crashed job left behind.

PW_STATE_DIR="${PW_STATE_DIR:-/var/lib/buildfence}"
PW_BASELINE="${PW_STATE_DIR}/baseline.env"
PW_RESOLV_ORIG="${PW_STATE_DIR}/resolv.conf.orig"
PW_HOST_STATE_PY="${PW_HOST_STATE_PY:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/host_state.py}"
PW_CA_TRUST_PATH="/usr/local/share/ca-certificates/nfw-ca.crt"
PW_CA_LINK="/etc/ssl/certs/nfw-ca.pem"
PW_PROC_PATTERN='/opt/(buildfence|pipewarden)/(proxy|scripts)/'
# v3 ran as PipeWarden; a crashed v3 job on a persistent runner leaves these names.
PW_LEGACY_STATE_DIR="/var/lib/pipewarden"

pw_fail() {
    echo "::error title=BuildFence preflight::$*" >&2
    exit 1
}

# Two runners sharing one host or network namespace would fight over the same
# iptables rules, resolver and proxy user, so a session is owned by a runner.
pw_session_id() {
    printf '%s' "${RUNNER_NAME:-local}"
}

pw_have() {
    command -v "$1" > /dev/null 2>&1 || [ -x "/usr/sbin/$1" ] || [ -x "/sbin/$1" ]
}

# Root without a sudo binary is common in custom runner images; every sudo
# call in the scripts goes through this shim then.
pw_ensure_sudo() {
    if [ "${PW_EUID:-$(id -u)}" = "0" ]; then
        if ! command -v sudo > /dev/null 2>&1; then
            local shim_dir
            shim_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/buildfence-sudo.XXXXXX")"
            cat > "${shim_dir}/sudo" <<'SHIM'
#!/bin/sh
[ "$1" = "-n" ] && shift
if [ "$1" = "-u" ]; then
    user="$2"; shift 2
    # Resolved here: the target user may not be able to search this PATH.
    cmd="$(command -v "$1")" || exit 127
    shift
    exec runuser -u "$user" -- "$cmd" "$@"
fi
exec env "$@"
SHIM
            chmod 755 "${shim_dir}" "${shim_dir}/sudo"
            PATH="${shim_dir}:${PATH}"
            export PATH
        fi
        return 0
    fi
    if ! command -v sudo > /dev/null 2>&1; then
        pw_fail "runner user '$(id -un)' is not root and sudo is not installed. Native mode needs root or passwordless sudo — see docs/self-hosted-runners.md#privileges."
    fi
    local err
    if ! err="$(sudo -n true 2>&1)"; then
        local hint=""
        if grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status 2>/dev/null; then
            hint=" The no_new_privs flag is set (Kubernetes allowPrivilegeEscalation: false?), which stops sudo from elevating."
        fi
        pw_fail "runner user '$(id -un)' has no passwordless sudo (sudo -n true: ${err:-failed}).${hint} Native mode needs root or NOPASSWD sudo — see docs/self-hosted-runners.md#privileges."
    fi
}

pw_cap_in_bounding_set() {
    local bnd
    bnd="$(awk '/^CapBnd:/ {print $2}' /proc/self/status 2>/dev/null)"
    [ -n "${bnd}" ] || return 0
    (( (16#${bnd} >> $1) & 1 ))
}

pw_in_container() {
    [ -f /.dockerenv ] || [ -f /run/.containerenv ] || [ -n "${KUBERNETES_SERVICE_HOST:-}" ] \
        || grep -qaE 'docker|kubepods|containerd|libpod' /proc/1/cgroup 2>/dev/null
}

# Adds and removes the rule shapes setup relies on, in a chain nothing jumps
# to: a missing xt_owner/REDIRECT/conntrack/LOG module or an iptables backend
# mismatch then fails here with a message, not halfway through setup.
pw_probe_netfilter() {
    local err ok="true" table="filter"
    [ "$1" = "transparent" ] && table="nat"
    if ! err="$(sudo iptables -t "${table}" -S OUTPUT 2>&1 > /dev/null)"; then
        pw_fail "iptables cannot read the ${table} table (${err}). In a container this means CAP_NET_ADMIN is missing or the iptables backend (nft/legacy) does not match the host's — see docs/self-hosted-runners.md#arc."
    fi
    [ "$1" = "transparent" ] || return 0
    sudo iptables -t nat -N BUILDFENCE-PROBE 2> /dev/null || sudo iptables -t nat -F BUILDFENCE-PROBE 2> /dev/null || true
    sudo iptables -t filter -N BUILDFENCE-PROBE 2> /dev/null || sudo iptables -t filter -F BUILDFENCE-PROBE 2> /dev/null || true
    if ! err="$(sudo iptables -t nat -A BUILDFENCE-PROBE -p tcp -m owner ! --uid-owner 0 --dport 443 -j REDIRECT --to-port 8080 2>&1)"; then
        ok="false"
    elif ! err="$(sudo iptables -t filter -A BUILDFENCE-PROBE -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-PROBE: " --log-uid 2>&1)"; then
        ok="false"
    fi
    for table in nat filter; do
        sudo iptables -t "${table}" -F BUILDFENCE-PROBE 2> /dev/null || true
        sudo iptables -t "${table}" -X BUILDFENCE-PROBE 2> /dev/null || true
    done
    if [ "${ok}" != "true" ]; then
        pw_fail "the kernel rejected a rule transparent mode needs (${err}). Load xt_owner, xt_REDIRECT, nf_nat, xt_conntrack and xt_LOG on the host, or set transparent: false."
    fi
}

# Inputs: ENABLE_TRANSPARENT, ENABLE_TLS_INTERCEPT, ENABLE_DNS, CANARY.
pw_preflight() {
    [ "$(uname -s)" = "Linux" ] || pw_fail "native mode runs on Linux runners only (this one is $(uname -s))."
    pw_ensure_sudo

    local -a need=(python3 ps pgrep pkill)
    local uses_iptables="false"
    if [ "${ENABLE_TRANSPARENT}" = "true" ] || [ "${ENABLE_TLS_INTERCEPT}" != "true" ]; then
        uses_iptables="true"
        need+=(iptables)
    fi
    if [ "${ENABLE_TLS_INTERCEPT}" = "true" ]; then
        need+=(openssl update-ca-certificates)
        [ "${CANARY:-true}" != "false" ] && need+=(curl)
    fi
    if [ "${ENABLE_TRANSPARENT}" = "true" ]; then
        need+=(useradd usermod userdel)
    fi
    local -a missing=()
    local cmd
    for cmd in "${need[@]}"; do
        pw_have "${cmd}" || missing+=("${cmd}")
    done
    if [ "${ENABLE_DNS}" = "true" ] && ! pw_have dig && ! pw_have nslookup; then
        missing+=(dig)
    fi
    # The policy engine needs PyYAML in both the runner user's and root's
    # python3 (the DNS interceptor and helpers run as root). Run from / because
    # `python3 -c` imports from the working directory, the checked-out repo.
    if pw_have python3; then
        if ! (cd / && python3 -c 'import yaml') > /dev/null 2>&1 \
            || ! (cd / && sudo python3 -c 'import yaml') > /dev/null 2>&1; then
            missing+=(PyYAML)
        fi
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        local -a pkgs=()
        local pkg
        for cmd in "${missing[@]}"; do
            case "${cmd}" in
                ps | pgrep | pkill) pkg="procps" ;;
                update-ca-certificates) pkg="ca-certificates" ;;
                useradd | usermod | userdel) pkg="passwd" ;;
                dig) pkg="dnsutils" ;;
                PyYAML) pkg="python3-yaml" ;;
                *) pkg="${cmd}" ;;
            esac
            [[ " ${pkgs[*]} " == *" ${pkg} "* ]] || pkgs+=("${pkg}")
        done
        pw_fail "missing on this runner: ${missing[*]}. On Debian/Ubuntu: sudo apt-get install -y ${pkgs[*]} (bake it into the runner image) — see docs/self-hosted-runners.md#requirements."
    fi

    if [ "${ENABLE_TRANSPARENT}" = "true" ] && [ "${ENABLE_TLS_INTERCEPT}" = "true" ] && [ ! -x /usr/local/bin/mitmdump ]; then
        local pipver pyver
        pipver="$(sudo pip --version 2> /dev/null || true)"
        if [ -z "${pipver}" ]; then
            pw_fail "pip is not available to root, and mitmproxy is not preinstalled at /usr/local/bin/mitmdump. Install python3-pip, or bake mitmproxy into the runner image — see docs/self-hosted-runners.md#requirements."
        fi
        pyver="$(printf '%s' "${pipver}" | sed -n 's/.*(python \([0-9]*\)\.\([0-9]*\)).*/\1 \2/p')"
        if [ -n "${pyver}" ] && [ "${pyver% *}" -eq 3 ] && [ "${pyver#* }" -lt 12 ]; then
            pw_fail "root's Python is ${pyver/ /.}; the pinned mitmproxy needs Python 3.12+ (Ubuntu 24.04, Debian 13). Use a newer image, or bake mitmproxy into it — see docs/self-hosted-runners.md#requirements."
        fi
    fi

    if [ "${uses_iptables}" = "true" ]; then
        if ! pw_cap_in_bounding_set 12; then
            pw_fail "this runner lacks CAP_NET_ADMIN, so even root cannot change iptables. On ARC/Kubernetes add NET_ADMIN to the runner container's securityContext.capabilities — see docs/self-hosted-runners.md#arc."
        fi
        local probe="log"
        [ "${ENABLE_TRANSPARENT}" = "true" ] && probe="transparent"
        pw_probe_netfilter "${probe}"
    fi

    if [ "${PW_EUID:-$(id -u)}" = "0" ] && [ "${ENABLE_DNS}" = "true" ]; then
        echo "::warning title=BuildFence self-hosted::this job runs as root. The enforce-mode reject on direct DNS exempts root (the interceptor forwards as root), so job steps can query external resolvers directly. Run the runner as a non-root user with sudo."
    fi
    if pw_in_container && [ "${uses_iptables}" = "true" ]; then
        echo "BuildFence: running in a container — iptables LOG lines go to the host kernel log, so non-HTTP connection metadata is only recorded if this container can read it (see docs/self-hosted-runners.md#arc)."
    fi
}

pw_baseline_get() {
    [ -r "${PW_BASELINE}" ] || return 0
    sed -n "s/^$1=//p" "${PW_BASELINE}" | tail -n 1
}

pw_session_alive() {
    pgrep -f "${PW_PROC_PATTERN}" > /dev/null 2>&1
}

# Another runner on this host is mid-job: its baseline names a different
# runner and its processes are still running.
pw_foreign_session() {
    [ -f "${PW_BASELINE}" ] || return 1
    local owner
    owner="$(pw_baseline_get OWNER)"
    [ -n "${owner}" ] && [ "${owner}" != "$(pw_session_id)" ] && pw_session_alive
}

# A v3 baseline still holds the host's original resolver and sysctls.
pw_adopt_legacy_state() {
    if [ -d "${PW_LEGACY_STATE_DIR}" ] && [ ! -e "${PW_STATE_DIR}" ]; then
        sudo mv "${PW_LEGACY_STATE_DIR}" "${PW_STATE_DIR}"
    fi
    return 0
}

pw_leftovers() {
    local found=""
    [ -e "${PW_BASELINE}" ] && found="${found} baseline"
    { [ -e /opt/buildfence ] || [ -e /opt/pipewarden ]; } && found="${found} runtime-dir"
    { [ -e "${PW_CA_TRUST_PATH}" ] || [ -L "${PW_CA_LINK}" ]; } && found="${found} trusted-CA"
    { id -u buildfenceuser > /dev/null 2>&1 || id -u pipewardenuser > /dev/null 2>&1; } && found="${found} proxy-user"
    pw_session_alive && found="${found} processes"
    if { sudo iptables-save; sudo ip6tables-save; } 2> /dev/null | grep -qE 'NFW-|BUILDFENCE-|PIPEWARDEN-|--zone-orig 7770'; then
        found="${found} iptables-rules"
    fi
    printf '%s' "${found# }"
}

# Refuses to share the host, then clears anything a previous job left.
pw_claim_host() {
    pw_adopt_legacy_state
    if pw_foreign_session; then
        pw_fail "runner '$(pw_baseline_get OWNER)' has a live BuildFence session on this host/network namespace. iptables rules, the resolver and the proxy user are host-wide, so run one BuildFence job per host (or per pod) at a time — see docs/self-hosted-runners.md#one-job-per-host."
    fi
    local left
    left="$(pw_leftovers)"
    if [ -n "${left}" ]; then
        echo "::warning title=BuildFence self-hosted::state from a previous job that never finished teardown was found (${left}) — restoring the host before setup."
        pw_restore_host --purge-artifacts
    fi
}

pw_record_baseline() {
    sudo mkdir -p "${PW_STATE_DIR}"
    sudo chmod 755 "${PW_STATE_DIR}"
    local link="" resolved="false" ipf spr
    if [ -L /etc/resolv.conf ]; then
        link="$(readlink /etc/resolv.conf)"
    fi
    if [ -e /etc/resolv.conf ]; then
        sudo cp -L /etc/resolv.conf "${PW_RESOLV_ORIG}"
    fi
    if command -v systemctl > /dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2> /dev/null; then
        resolved="true"
    fi
    ipf="$(cat /proc/sys/net/ipv4/ip_forward 2> /dev/null || true)"
    spr="$(cat /proc/sys/net/ipv4/conf/all/send_redirects 2> /dev/null || true)"
    printf '%s\n' \
        "OWNER=$(pw_session_id)" \
        "RUN=${GITHUB_RUN_ID:-}-${GITHUB_JOB:-}" \
        "RESOLV_LINK=${link}" \
        "RESOLVED_ACTIVE=${resolved}" \
        "SYSCTL_IP_FORWARD=${ipf}" \
        "SYSCTL_SEND_REDIRECTS=${spr}" \
        | sudo tee "${PW_BASELINE}.tmp" > /dev/null
    sudo mv -f "${PW_BASELINE}.tmp" "${PW_BASELINE}"
}

# The uid outlives the user: once teardown deletes buildfenceuser, a leftover
# rule only names the number.
pw_record_proxy_uid() {
    local uid
    uid="$(id -u buildfenceuser 2> /dev/null || true)"
    [ -n "${uid}" ] && [ -f "${PW_BASELINE}" ] && echo "PW_UID=${uid}" | sudo tee -a "${PW_BASELINE}" > /dev/null
    return 0
}

# update-ca-certificates keeps the /etc/ssl/certs links of a local cert whose
# file is gone, so they are removed by hand.
pw_untrust_ca() {
    sudo rm -f "${PW_CA_TRUST_PATH}"
    sudo find /etc/ssl/certs -maxdepth 1 -lname '*nfw-ca*' -delete 2> /dev/null || true
    sudo update-ca-certificates > /dev/null 2>&1 || true
}

pw_restore_dns() {
    local link resolved
    if [ -f "${PW_BASELINE}" ]; then
        link="$(pw_baseline_get RESOLV_LINK)"
        resolved="$(pw_baseline_get RESOLVED_ACTIVE)"
        if [ -n "${link}" ] && [ "$(readlink /etc/resolv.conf 2> /dev/null)" != "${link}" ]; then
            sudo ln -sfn "${link}" /etc/resolv.conf
        fi
        if [ -f "${PW_RESOLV_ORIG}" ] && ! sudo cmp -s "${PW_RESOLV_ORIG}" /etc/resolv.conf; then
            sudo cat "${PW_RESOLV_ORIG}" | sudo tee /etc/resolv.conf > /dev/null
        fi
        if [ "${resolved}" = "true" ] && ! systemctl is-active --quiet systemd-resolved 2> /dev/null; then
            sudo systemctl start systemd-resolved
        fi
        return 0
    fi
    # No baseline (state lost, or left by a version that kept none): only undo
    # the one combination that is certainly ours and certainly broken.
    if grep -q '^nameserver 127\.0\.0\.53' /etc/resolv.conf 2> /dev/null \
        && command -v systemctl > /dev/null 2>&1 \
        && systemctl cat systemd-resolved > /dev/null 2>&1 \
        && ! systemctl is-active --quiet systemd-resolved 2> /dev/null; then
        sudo systemctl start systemd-resolved
    fi
}

pw_restore_sysctl() {
    local key val cur
    for key in ip_forward:SYSCTL_IP_FORWARD conf/all/send_redirects:SYSCTL_SEND_REDIRECTS; do
        val="$(pw_baseline_get "${key#*:}")"
        [ -n "${val}" ] || continue
        cur="$(cat "/proc/sys/net/ipv4/${key%%:*}" 2> /dev/null || true)"
        if [ -n "${cur}" ] && [ "${cur}" != "${val}" ]; then
            echo "${val}" | sudo tee "/proc/sys/net/ipv4/${key%%:*}" > /dev/null
        fi
    done
}

# Idempotent: acts only on what is present. --purge-artifacts also removes the
# previous job's logs and report, which a teardown leaves for the upload step.
pw_restore_host() (
    set +e
    local -a uids=()
    local uid
    uid="$(pw_baseline_get PW_UID)"
    [ -n "${uid}" ] && uids+=(--uid "${uid}")
    for user in buildfenceuser pipewardenuser; do
        uid="$(id -u "${user}" 2> /dev/null)"
        [ -n "${uid}" ] && uids+=(--uid "${uid}")
    done

    if pw_session_alive; then
        sudo pkill -TERM -f "${PW_PROC_PATTERN}" 2> /dev/null
        for _ in $(seq 1 15); do
            pw_session_alive || break
            sleep 0.2
        done
        sudo pkill -KILL -f "${PW_PROC_PATTERN}" 2> /dev/null
    fi
    pkill -f "scripts/fail_fast_watcher.py" 2> /dev/null

    if command -v iptables > /dev/null 2>&1 || [ -x /usr/sbin/iptables ] || [ -x /sbin/iptables ]; then
        sudo python3 -I "${PW_HOST_STATE_PY}" purge "${uids[@]}"
    fi

    pw_restore_dns
    pw_restore_sysctl

    if [ -e "${PW_CA_TRUST_PATH}" ] || [ -L "${PW_CA_LINK}" ]; then
        pw_untrust_ca
    fi
    for user in buildfenceuser pipewardenuser; do
        if id -u "${user}" > /dev/null 2>&1; then
            sudo userdel "${user}" 2> /dev/null
        fi
    done
    sudo rm -rf /home/buildfenceuser /opt/buildfence /home/pipewardenuser /opt/pipewarden /tmp/nfw-ca
    sudo rm -f /tmp/nfw-watch-secrets.json /tmp/nfw-attribution.sock /tmp/nfw-attribution-events.jsonl \
        /tmp/nfw-attribution.pid /tmp/nfw-proxy.pid /tmp/nfw-resolv.conf.bak
    if [ "${1:-}" = "--purge-artifacts" ]; then
        sudo rm -rf /tmp/monitor-logs /tmp/report
        sudo rm -f /tmp/buildfence-effective-policy.yml /tmp/pw-resolve.log
    fi
    sudo rm -rf "${PW_STATE_DIR}" "${PW_LEGACY_STATE_DIR}"
    return 0
)
