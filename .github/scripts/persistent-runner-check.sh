#!/bin/bash
# persistent-runner-check.sh — simulate a self-hosted runner that runs many
# BuildFence jobs on one host, and assert the host is back at its pre-job
# baseline after every one of them (iptables/ip6tables rulesets, trust store,
# resolv.conf, users and groups, sudoers, sysctls, leftover files/processes).
#
#   bash .github/scripts/persistent-runner-check.sh <repo-root>
#
# Needs a Linux host where the caller has passwordless sudo. Destructive to the
# host's network config if BuildFence is broken: run it on a throwaway runner.
set -euo pipefail

ROOT="$(cd "${1:-.}" && pwd)"
# A world-readable copy, so jobs can run as users other than the caller.
SRC="$(mktemp -d /tmp/pw-src.XXXXXX)"
cp -R "${ROOT}/native-proxy" "${ROOT}/proxy" "${ROOT}/policy" "${ROOT}/scripts" "${ROOT}/.github" "${SRC}/"
chmod -R a+rX "${SRC}"
NP="${SRC}/native-proxy"
POLICY="${SRC}/.github/buildfence/common.network-policy.yml"
WORK="$(mktemp -d /tmp/pw-work.XXXXXX)"
chmod 777 "${WORK}"
FAILED=0

snap() {
    sudo python3 -I "${NP}/host_state.py" snapshot > "${WORK}/$1.snap"
}

expect_baseline() {
    snap "$1"
    if diff -u "${WORK}/baseline.snap" "${WORK}/$1.snap"; then
        echo "PASS: host state after '$1' matches the baseline"
    else
        echo "::error title=persistent runner::host state after '$1' differs from the baseline (diff above)"
        FAILED=1
    fi
}

fail() {
    echo "::error title=persistent runner::$*"
    FAILED=1
}

# Run setup as a job would: $1 = job name, $2 = user ('-' for the caller),
# the rest are VAR=value inputs. The job's GITHUB_ENV lands in WORK/<job>.env.
setup_job() {
    local job="$1" user="$2"
    shift 2
    : > "${WORK}/${job}.env"
    chmod 666 "${WORK}/${job}.env"
    local -a cmd=(env RUNNER_NAME="${RUNNER_NAME_OVERRIDE:-ci-runner}" GITHUB_ENV="${WORK}/${job}.env"
        GITHUB_RUN_ID="${GITHUB_RUN_ID:-1}" GITHUB_JOB="${job}" GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
        INPUT_ACTION_PATH="${NP}" INPUT_POLICY_FILE="${POLICY}" "$@" bash "${NP}/setup.sh")
    echo "::group::setup ${job} ($*)"
    local rc=0
    if [ "${user}" = "-" ]; then
        "${cmd[@]}" > "${WORK}/${job}.setup.log" 2>&1 || rc=$?
    else
        sudo -u "${user}" -H "${cmd[@]}" > "${WORK}/${job}.setup.log" 2>&1 || rc=$?
    fi
    cat "${WORK}/${job}.setup.log"
    echo "::endgroup::"
    return "${rc}"
}

teardown_job() {
    local job="$1" user="$2"
    local -a envs=(RUNNER_NAME="${RUNNER_NAME_OVERRIDE:-ci-runner}" INPUT_ACTION_PATH="${NP}"
        GITHUB_ENV="${WORK}/${job}.post.env" GITHUB_OUTPUT="${WORK}/${job}.out"
        GITHUB_STEP_SUMMARY="${WORK}/${job}.md")
    local line
    while IFS= read -r line; do
        [[ "${line}" == NFW_*=* ]] && envs+=("${line}")
    done < "${WORK}/${job}.env"
    touch "${WORK}/${job}.post.env" "${WORK}/${job}.out" "${WORK}/${job}.md"
    chmod 666 "${WORK}/${job}.post.env" "${WORK}/${job}.out" "${WORK}/${job}.md"
    echo "::group::teardown ${job}"
    local rc=0
    if [ "${user}" = "-" ]; then
        env "${envs[@]}" bash "${NP}/teardown.sh" > "${WORK}/${job}.teardown.log" 2>&1 || rc=$?
    else
        sudo -u "${user}" -H env "${envs[@]}" bash "${NP}/teardown.sh" > "${WORK}/${job}.teardown.log" 2>&1 || rc=$?
    fi
    cat "${WORK}/${job}.teardown.log"
    echo "::endgroup::"
    return "${rc}"
}

traffic() {
    curl -sS -o /dev/null --max-time 20 https://api.github.com/ || true
}

# ---------------------------------------------------------------------------
# Negative preflight cases run first: they must change nothing at all.
# ---------------------------------------------------------------------------
snap before-negative

sudo useradd --create-home --shell /bin/bash pw-nosudo
if setup_job no-sudo pw-nosudo INPUT_MODE=monitor; then
    fail "setup succeeded for a user without passwordless sudo"
elif ! grep -q "no passwordless sudo" "${WORK}/no-sudo.setup.log"; then
    fail "setup without sudo failed without naming the missing privilege"
else
    echo "PASS: setup without sudo fails with a clear message"
fi
sudo userdel --remove pw-nosudo 2>/dev/null || true

if sudo setpriv --bounding-set -net_admin -- env RUNNER_NAME=ci-runner GITHUB_ENV=/dev/null \
    INPUT_ACTION_PATH="${NP}" INPUT_POLICY_FILE="${POLICY}" INPUT_MODE=monitor \
    bash "${NP}/setup.sh" > "${WORK}/no-cap.setup.log" 2>&1; then
    fail "setup succeeded without CAP_NET_ADMIN"
elif ! grep -q "CAP_NET_ADMIN" "${WORK}/no-cap.setup.log"; then
    cat "${WORK}/no-cap.setup.log"
    fail "setup without CAP_NET_ADMIN failed without naming it"
else
    echo "PASS: setup without CAP_NET_ADMIN fails with a clear message"
fi

snap after-negative
if ! diff -u "${WORK}/before-negative.snap" "${WORK}/after-negative.snap"; then
    fail "a refused setup changed the host"
fi

# A runner user that is not called 'runner', with its own sudoers entry.
sudo useradd --create-home --shell /bin/bash ci-builder
echo 'ci-builder ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/90-ci-builder > /dev/null
sudo chmod 440 /etc/sudoers.d/90-ci-builder

snap baseline
echo "::group::baseline"
cat "${WORK}/baseline.snap"
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 1-3. Clean jobs, back to back, in different configurations
# ---------------------------------------------------------------------------
setup_job job1 - INPUT_MODE=monitor || fail "job1 setup failed"
traffic
teardown_job job1 - || fail "job1 teardown failed"
expect_baseline job1

setup_job job2 - INPUT_MODE=enforce INPUT_FAIL_ON_BLOCK=false INPUT_ATTRIBUTION=process || fail "job2 setup failed"
traffic
teardown_job job2 - || fail "job2 teardown failed"
expect_baseline job2

setup_job job3 ci-builder INPUT_MODE=enforce INPUT_FAIL_ON_BLOCK=false INPUT_TLS_INTERCEPT=false || fail "job3 setup failed"
traffic
teardown_job job3 ci-builder || fail "job3 teardown failed"
expect_baseline job3

# The previous job's connection log must not reach the next job's report
# (canary off, so nothing truncates it on the way).
echo '{"host": "previous-job.invalid", "status": "blocked"}' | sudo tee -a /tmp/monitor-logs/connections.jsonl > /dev/null
setup_job job4 - INPUT_MODE=monitor INPUT_CANARY=false || fail "job4 setup failed"
if grep -q previous-job.invalid /tmp/monitor-logs/connections.jsonl 2>/dev/null; then
    fail "job4 started with the previous job's connection log"
else
    echo "PASS: setup starts from an empty connection log"
fi
teardown_job job4 - || fail "job4 teardown failed"
expect_baseline job4

# ---------------------------------------------------------------------------
# 5. Crash: setup, then the job dies without teardown; the next job cleans up
# ---------------------------------------------------------------------------
setup_job crashed - INPUT_MODE=enforce INPUT_FAIL_ON_BLOCK=false || fail "crashed-job setup failed"
sudo pkill -KILL -f '/opt/buildfence/proxy/dns_server.py' || true
setup_job after-crash - INPUT_MODE=monitor || fail "setup after a crash failed"
if ! grep -q "never finished teardown" "${WORK}/after-crash.setup.log"; then
    fail "setup after a crash did not report the stale state it cleaned"
fi
teardown_job after-crash - || fail "teardown after a crash failed"
expect_baseline after-crash

# Rules no single setup would leave: duplicates from repeated crashes, a
# redirect whose proxy user is gone, a half-finished preflight probe.
setup_job crashed-dup - INPUT_MODE=enforce INPUT_FAIL_ON_BLOCK=false || fail "crashed-dup setup failed"
sudo iptables -A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid
sudo iptables -A OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
sudo iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner 64999 --dport 443 -j REDIRECT --to-port 8080
sudo iptables -t nat -N BUILDFENCE-PROBE
setup_job after-dup - INPUT_MODE=monitor || fail "setup after duplicated leftovers failed"
teardown_job after-dup - || fail "teardown after duplicated leftovers failed"
expect_baseline after-dup

# ---------------------------------------------------------------------------
# 6. Crash, then the job-completed hook (reset-host.sh) restores the host
# ---------------------------------------------------------------------------
setup_job crashed-hook - INPUT_MODE=enforce INPUT_FAIL_ON_BLOCK=false || fail "crashed-hook setup failed"
RUNNER_NAME=ci-runner bash "${NP}/reset-host.sh" --all || fail "reset-host.sh failed"
if RUNNER_NAME=ci-runner bash "${NP}/reset-host.sh" | grep -q "nothing to restore"; then
    echo "PASS: reset-host.sh is a no-op on a clean host"
else
    fail "reset-host.sh found something to restore on a clean host"
fi
expect_baseline reset-host

# ---------------------------------------------------------------------------
# 7. Two runners on one host: the second must refuse, and leave the first be
# ---------------------------------------------------------------------------
RUNNER_NAME_OVERRIDE=runner-a setup_job runner-a - INPUT_MODE=monitor || fail "runner-a setup failed"
if RUNNER_NAME_OVERRIDE=runner-b setup_job runner-b - INPUT_MODE=monitor; then
    fail "a second runner's setup succeeded while runner-a's session was live"
elif ! grep -q "live BuildFence session" "${WORK}/runner-b.setup.log"; then
    fail "runner-b's setup failed without naming the live session"
fi
RUNNER_NAME_OVERRIDE=runner-b teardown_job runner-b - || fail "runner-b teardown failed"
if ! sudo iptables -t nat -S OUTPUT | grep -q REDIRECT || ! pgrep -f '/opt/buildfence/proxy/' > /dev/null; then
    fail "runner-b's refused setup or teardown tore down runner-a's session"
else
    echo "PASS: a second runner is refused and the live session survives"
fi
RUNNER_NAME_OVERRIDE=runner-a teardown_job runner-a - || fail "runner-a teardown failed"
expect_baseline runner-a

# ---------------------------------------------------------------------------
# 8. Root runner without a sudo binary (custom images, some ARC setups)
# ---------------------------------------------------------------------------
NOSUDO_BIN="$(mktemp -d /tmp/pw-nosudo.XXXXXX)"
chmod 755 "${NOSUDO_BIN}"
for f in /usr/bin/* /usr/local/bin/*; do
    [ "$(basename "${f}")" = "sudo" ] || ln -sf "${f}" "${NOSUDO_BIN}/$(basename "${f}")"
done
nosudo_env=(env PATH="${NOSUDO_BIN}:/usr/sbin:/sbin" RUNNER_NAME=ci-runner INPUT_ACTION_PATH="${NP}")
: > "${WORK}/root.env"
sudo chmod 666 "${WORK}/root.env"
if sudo "${nosudo_env[@]}" GITHUB_ENV="${WORK}/root.env" INPUT_POLICY_FILE="${POLICY}" INPUT_MODE=monitor \
    bash "${NP}/setup.sh" > "${WORK}/root.setup.log" 2>&1; then
    root_envs=()
    while IFS= read -r line; do
        [[ "${line}" == NFW_*=* ]] && root_envs+=("${line}")
    done < "${WORK}/root.env"
    traffic
    sudo "${nosudo_env[@]}" "${root_envs[@]}" GITHUB_ENV=/dev/null GITHUB_OUTPUT=/dev/null \
        bash "${NP}/teardown.sh" > "${WORK}/root.teardown.log" 2>&1 || fail "root (no sudo) teardown failed"
else
    fail "root (no sudo) setup failed"
fi
cat "${WORK}/root.setup.log" "${WORK}/root.teardown.log" 2>/dev/null | sed 's/^/  [root] /'
expect_baseline root-no-sudo

sudo rm -f /etc/sudoers.d/90-ci-builder
sudo userdel --remove ci-builder 2>/dev/null || true

if [ "${FAILED}" -ne 0 ]; then
    echo "::error title=persistent runner::at least one check failed (see above)"
    exit 1
fi
echo "All persistent-runner checks passed."
