"""disable-sudo / disable-docker wiring in setup.sh and the action manifests.

The lockdown itself only runs on a GitHub-hosted runner (the bypass suite's
lockdown job exercises it); these pin the properties that make it safe.
"""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SETUP = (REPO_ROOT / "native-proxy" / "setup.sh").read_text(encoding="utf-8")


def test_lockdown_is_the_last_privileged_step():
    """Anything after it that needed sudo would fail with enforcement half-built."""
    lockdown = SETUP.index("# 9b. Privilege lockdown")
    assert SETUP.index("# 9. Export environment variables") < lockdown
    tail = SETUP[SETUP.index("mv \"${LOCKDOWN_SUDOERS}.staged\""):]
    for line in tail.splitlines():
        stripped = line.strip()
        if stripped.startswith("sudo ") and not stripped.startswith("sudo -n"):
            # Only the undo path, reached when sudo demonstrably still works.
            assert "rm -f \"${LOCKDOWN_SUDOERS}\"" in stripped, stripped


def test_rollback_does_not_try_sudo_once_locked():
    rollback = SETUP[SETUP.index("rollback_on_failure() {"):SETUP.index("trap rollback_on_failure EXIT")]
    locked = rollback.index('if [ "${SUDO_LOCKED}" = "true" ]; then')
    assert locked < rollback.index("sudo ")
    assert "return 0" in rollback[locked:rollback.index("\n    fi\n", locked)]


def test_lockdown_is_verified_not_assumed():
    assert "sudo -n true" in SETUP
    assert "sudo -n -u buildfenceuser true" in SETUP
    assert 'grep -qxE \'verdict: (true|unchecked)\'' in SETUP


def test_sudoers_dropin_shape():
    block = SETUP[SETUP.index("# Last match wins in sudoers"):SETUP.index("sudo chmod 0440")]
    assert '${RUNNER_USER} ALL=(ALL:ALL) !ALL' in block
    # The only exception: the helper, as root, with no arguments.
    assert '${RUNNER_USER} ALL=(root) NOPASSWD: ${BOUNDARY_HELPER} \\"\\"' in block
    assert block.index("!ALL") < block.index("NOPASSWD: ${BOUNDARY_HELPER}")
    assert 'LOCKDOWN_SUDOERS="/etc/sudoers.d/zzzz-buildfence-lockdown"' in SETUP
    assert "visudo -cf" in SETUP


def test_helper_runs_the_root_owned_teardown_copy():
    assert '"${PROJECT_ROOT}/native-proxy/teardown.sh" "${RUNTIME_ROOT}/native-proxy/"' in SETUP
    assert "--boundary-only" in SETUP
    assert 'BOUNDARY_HELPER="${RUNTIME_ROOT}/bin/pw-boundary-check"' in SETUP


def test_helper_carries_the_container_rule_state():
    # Without these the root check would skip every container-egress rule.
    helper = SETUP[SETUP.index('BOUNDARY_HELPER="${RUNTIME_ROOT}/bin/pw-boundary-check"'):]
    helper = helper[:helper.index("--boundary-only")]
    for var in ("NFW_CTR_RULES", "NFW_CONTAINER_DNS_PORT", "NFW_CTR_ZONE_EXEMPT", "NFW_CTR_FWD_JUMP",
                "NFW_CTR6_RULES", "NFW_CTR6_FWD_JUMP", "NFW_INPUT_GUARD"):
        assert f"export {var}=" in helper, var


def _run_setup(env):
    """Input validation runs before anything is touched, so it is safe to run here."""
    full = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/tmp"), **env}
    return subprocess.run(["bash", str(REPO_ROOT / "native-proxy" / "setup.sh")],
                          env=full, capture_output=True, text=True, timeout=30)


def test_refuses_on_self_hosted_runners():
    res = _run_setup({"INPUT_DISABLE_SUDO": "true", "RUNNER_ENVIRONMENT": "self-hosted"})
    assert res.returncode == 1
    assert "only on GitHub-hosted runners" in res.stderr


def test_rejects_non_boolean_values():
    res = _run_setup({"INPUT_DISABLE_DOCKER": "yes"})
    assert res.returncode == 1
    assert "disable-docker must be true or false" in res.stderr


def test_inputs_are_wired_everywhere():
    for rel in ("action.yml", "native-proxy/action/action.yml", "native-proxy/action-setup/action.yml"):
        inputs = yaml.safe_load((REPO_ROOT / rel).read_text())["inputs"]
        for name in ("disable-sudo", "disable-docker"):
            assert inputs[name]["default"] == "false", (rel, name)
    setup_action = (REPO_ROOT / "native-proxy/action-setup/action.yml").read_text()
    assert "INPUT_DISABLE_SUDO: ${{ inputs.disable-sudo }}" in setup_action
    assert "INPUT_DISABLE_DOCKER: ${{ inputs.disable-docker }}" in setup_action
    main_js = (REPO_ROOT / "native-proxy/action/src/main.js").read_text()
    assert 'process.env["INPUT_DISABLE-SUDO"]' in main_js
    assert 'process.env["INPUT_DISABLE-DOCKER"]' in main_js


def test_warns_that_an_explicit_proxy_is_no_boundary():
    """transparent: false runs the proxy as the runner user, which keeps the power to stop it."""
    block = SETUP[SETUP.index('if [ "${DISABLE_SUDO}" = "true" ]; then'):SETUP.index('CA_DIR="/tmp/nfw-ca"')]
    assert '"${ENABLE_TRANSPARENT}" != "true"' in block
    assert "does not make the proxy a boundary" in block


def test_teardown_flags_a_lockdown_that_left_docker_reachable():
    teardown = (REPO_ROOT / "native-proxy" / "teardown.sh").read_text(encoding="utf-8")
    assert "PW_DOCKER_REACHABLE=" in teardown
    assert '"sudo_lockdown_docker_reachable": sudo_lockdown and docker_reachable' in teardown


def test_a_second_sudo_implementation_loses_setuid_and_is_rechecked():
    """sudo.ws and sudo-rs read the same sudoers, but only one is verified by `sudo -n true`."""
    lockdown = SETUP[SETUP.index("# 9b. Privilege lockdown"):]
    strip = lockdown.index('sudo chmod u-s "${_real}"')
    assert strip < lockdown.index('sudo mv "${LOCKDOWN_SUDOERS}.staged"')
    assert '"${_real}" != "${PRIMARY_SUDO}"' in lockdown
    assert '"${_sudo}" -n true < /dev/null' in lockdown
    for path in ("/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo"):
        assert path in lockdown


def test_cron_is_masked_and_its_entries_taken_back_before_the_lockdown():
    """Hosted images ship cron jobs the runner user can rewrite, and cron runs them as root."""
    lockdown = SETUP[SETUP.index("# 9b. Privilege lockdown"):]
    mv = lockdown.index('sudo mv "${LOCKDOWN_SUDOERS}.staged"')
    mask = lockdown.index('sudo systemctl mask --runtime --now "${_unit}"')
    assert mask < mv
    assert "CRON_UNITS=(cron.service crond.service anacron.timer anacron.service)" in lockdown
    take_back = lockdown.index('sudo chown root:root "${_entry}"')
    assert mask < take_back < mv
    assert 'sudo chmod go-w "${_entry}"' in lockdown
    # Still exposed, or still running: fail before the lockdown claims success.
    recheck = lockdown.index('_exposed="$(pw_cron_exposed)"')
    assert take_back < recheck < mv
    assert "exit 1" in lockdown[recheck:lockdown.index('systemctl is-active --quiet "${_unit}"')]
    assert "exit 1" in lockdown[lockdown.index('systemctl is-active --quiet "${_unit}"'):mv]
    assert "|| true\n    done\n    if systemctl is-active --quiet cron.service" not in lockdown


def _cron_exposed(paths):
    fn = SETUP[SETUP.index("pw_cron_exposed() {"):]
    fn = fn[:fn.index("\n}\n") + 3]
    script = "set -euo pipefail\nCRON_PATHS=(\"$@\")\n" + fn + "pw_cron_exposed\n"
    res = subprocess.run(["bash", "-c", script, "bash", *map(str, paths)],
                         capture_output=True, text=True, check=True)
    return set(res.stdout.split())


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anything")
def test_cron_exposure_follows_links_into_writable_directories(tmp_path):
    locked = tmp_path / "etc"
    locked.mkdir()
    safe = locked / "safe"
    safe.write_text("#!/bin/sh\n")
    writable = locked / "writable"
    writable.write_text("#!/bin/sh\n")
    runner_dir = tmp_path / "opt" / "edge"
    runner_dir.mkdir(parents=True)
    (runner_dir / "job").write_text("#!/bin/sh\n")
    (runner_dir / "job").chmod(0o555)
    link = locked / "edge-link"
    link.symlink_to(runner_dir / "job")
    dangling = locked / "dangling"
    dangling.symlink_to(tmp_path / "missing" / "deeper" / "job")
    safe.chmod(0o444)
    locked.chmod(0o555)
    try:
        exposed = _cron_exposed([locked])
    finally:
        locked.chmod(0o755)
    assert str(writable) in exposed
    assert str(link) in exposed
    assert str(dangling) in exposed
    assert str(safe) not in exposed
    assert str(locked) not in exposed


def test_helper_path_cannot_be_swapped_by_the_runner_user():
    """sudoers trusts the helper by path; a directory above it the runner user owns is root."""
    lockdown = SETUP[SETUP.index("# 9b. Privilege lockdown"):]
    check = lockdown.index("mapfile -t _chain < <(pw_helper_chain)")
    assert check < lockdown.index('sudo mv "${LOCKDOWN_SUDOERS}.staged"')
    block = lockdown[check:lockdown.index("# Last match wins in sudoers")]
    take_back = block.index('sudo chown -h root:root "${_path}"')
    assert 'sudo chmod go-w "${_path}"' in block
    recheck = block.index('_replaceable="$(pw_unsafe_paths 0 "${_chain[@]}")"')
    assert take_back < recheck < block.index("exit 1")
    assert '[ ! -L "${_path}" ] || continue' in block
    assert "[ -w " not in block


def _shell_fn(name):
    fn = SETUP[SETUP.index(f"{name}() {{"):]
    return fn[:fn.index("\n}\n") + 3]


def _run_fn(script, *args):
    res = subprocess.run(["bash", "-c", "set -euo pipefail\n" + script, "bash", *map(str, args)],
                         capture_output=True, text=True, check=True)
    return res.stdout.splitlines()


def _unsafe(owner, *paths):
    return set(_run_fn(_shell_fn("pw_unsafe_paths") + 'pw_unsafe_paths "$@"\n', owner, *paths))


def test_helper_chain_runs_from_root_down():
    script = ('BOUNDARY_HELPER=/opt/buildfence/bin/pw-boundary-check\nRUNTIME_ROOT=/opt/buildfence\n'
              + _shell_fn("pw_helper_chain") + "pw_helper_chain\n")
    assert _run_fn(script) == [
        "/", "/opt", "/opt/buildfence", "/opt/buildfence/bin",
        "/opt/buildfence/run", "/opt/buildfence/native-proxy",
        "/opt/buildfence/native-proxy/teardown.sh", "/opt/buildfence/bin/pw-boundary-check",
    ]


_GNU_STAT = subprocess.run(["stat", "-c", "%u", "/"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _GNU_STAT, reason="needs GNU stat, as on the runner")
def test_unsafe_paths_judge_ownership_not_current_mode(tmp_path):
    me = os.getuid()
    other = me + 1
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o555)
    try:
        # The runner user owns it, so it can chmod it writable again.
        assert _unsafe(other, locked) == {str(locked)}
        assert _unsafe(me, locked) == set()
    finally:
        locked.chmod(0o755)


@pytest.mark.skipif(not _GNU_STAT, reason="needs GNU stat, as on the runner")
def test_unsafe_paths_flag_group_or_world_write_and_symlinks(tmp_path):
    me = os.getuid()
    safe = tmp_path / "safe"
    safe.mkdir()
    group = tmp_path / "group"
    group.mkdir()
    group.chmod(0o775)
    world = tmp_path / "world"
    world.write_text("")
    world.chmod(0o646)
    sticky = tmp_path / "sticky"
    sticky.mkdir()
    sticky.chmod(0o1777)
    link = tmp_path / "link"
    link.symlink_to(safe)
    missing = tmp_path / "missing"
    assert _unsafe(me, safe, group, world, sticky, link, missing) == {
        str(group), str(world), str(link), str(missing),
    }
    # Sticky protects entries only when the directory is root's.
    assert _unsafe(me + 1, sticky) == {str(sticky)}
