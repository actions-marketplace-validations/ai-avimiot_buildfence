"""Teardown state that later steps cannot rewrite, and what it leaves them.

The relevant teardown.sh sections are cut out and executed, so what is tested
is the shipped shell rather than a reimplementation.
"""

import os
import re
import subprocess
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETUP_SH = os.path.join(REPO_ROOT, "native-proxy", "setup.sh")
TEARDOWN_SH = os.path.join(REPO_ROOT, "native-proxy", "teardown.sh")
SETTINGS_PATH = "/opt/buildfence/run/settings.env"


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


SETUP = _read(SETUP_SH)
TEARDOWN = _read(TEARDOWN_SH)


def _settings_block(path):
    block = TEARDOWN[TEARDOWN.index('PW_SETTINGS_FILE="'):TEARDOWN.index('PROXY_PID="${NFW_PROXY_PID')]
    # The file is root-owned on a runner; here it belongs to whoever runs pytest.
    return (block.replace(SETTINGS_PATH, str(path))
            .replace('= "0" ]', '= "$(id -u)" ]'))


def _run(script, env):
    full = {"PATH": os.environ["PATH"], **env}
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script],
                          env=full, capture_output=True, text=True, check=True).stdout


class TestSettingsFile:
    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="GNU stat")
    def test_root_owned_settings_override_a_rewritten_environment(self, tmp_path):
        settings = tmp_path / "settings.env"
        settings.write_text("NFW_MODE=enforce\nNFW_FAIL_ON_NEW_DESTINATION=true\n"
                            "NFW_BASELINE_LABEL=main branch\nPATH=/evil\n")
        out = _run(_settings_block(settings)
                   + 'echo "$NFW_MODE|$NFW_FAIL_ON_NEW_DESTINATION|$NFW_BASELINE_LABEL|$PATH"',
                   {"NFW_MODE": "monitor", "NFW_FAIL_ON_NEW_DESTINATION": "false"})
        mode, fail_new, label, path = out.strip().split("|")
        assert (mode, fail_new, label) == ("enforce", "true", "main branch")
        assert path != "/evil"

    def test_environment_is_the_fallback_without_a_file(self, tmp_path):
        out = _run(_settings_block(tmp_path / "missing") + 'echo "$NFW_MODE"',
                   {"NFW_MODE": "monitor"})
        assert out.strip() == "monitor"

    def test_a_symlinked_file_is_ignored(self, tmp_path):
        real = tmp_path / "real"
        real.write_text("NFW_MODE=monitor\n")
        link = tmp_path / "settings.env"
        link.symlink_to(real)
        out = _run(_settings_block(link) + 'echo "$NFW_MODE"', {"NFW_MODE": "enforce"})
        assert out.strip() == "enforce"

    def test_loaded_before_any_setting_is_read(self):
        load = TEARDOWN.index('PW_SETTINGS_FILE="')
        first_read = min(m.start() for m in re.finditer(r'"\$\{NFW_', TEARDOWN))
        assert load < first_read

    def test_setup_writes_every_teardown_setting_root_owned(self):
        assert 'SETTINGS_FILE="${RUNTIME_ROOT}/run/settings.env"' in SETUP
        assert 'sudo chown root:root "${SETTINGS_FILE}"' in SETUP
        assert 'sudo chmod 0644 "${SETTINGS_FILE}"' in SETUP
        written = set(re.findall(r'"(NFW_[A-Z0-9_]+)=', SETUP))
        for key in ("NFW_MODE", "NFW_FAIL_ON_BLOCK", "NFW_BASELINE_FILE", "NFW_BASELINE_ENABLED",
                    "NFW_FAIL_ON_NEW_DESTINATION", "NFW_POLICY_FILE", "NFW_ACTION_PATH",
                    "NFW_TRANSPARENT", "NFW_CTR_RULES", "NFW_INPUT_GUARD", "NFW_CTR6_RULES"):
            assert key in written, key
        read = set(re.findall(r"\$\{(NFW_[A-Z0-9_]+)", TEARDOWN))
        unrecorded = {k for k in read if k not in written and not k.startswith("NFW_ORIG_")}
        assert unrecorded <= {"NFW_DOCKER_SOCK", "NFW_DOCKER_SOCK_MODE"}, unrecorded

    def test_settings_are_written_before_the_lockdown(self):
        write = SETUP.index('sudo tee "${SETTINGS_FILE}"')
        assert write < SETUP.index("# 9b. Privilege lockdown")

    def test_baseline_is_snapshotted_root_owned(self):
        assert 'sudo cp "$(realpath "${BASELINE_FILE_INPUT}")" "${RUNTIME_ROOT}/baseline.yml"' in SETUP
        assert SETUP.index('"${RUNTIME_ROOT}/baseline.yml"') < SETUP.index('sudo chown -R root:root "${RUNTIME_ROOT}"')


class TestCaVariablesAfterTeardown:
    def _block(self):
        start = TEARDOWN.index("# The CA file the trust variables name is gone")
        end = TEARDOWN.index('echo "Cleanup complete"')
        return TEARDOWN[start:end].rsplit("fi\n", 1)[0]

    def test_originals_are_restored_and_the_rest_get_the_system_bundle(self, tmp_path):
        github_env = tmp_path / "github_env"
        own_bundle = tmp_path / "corp.pem"
        own_bundle.write_text("x")
        _run('TLS_INTERCEPT=true\n' + self._block(), {
            "GITHUB_ENV": str(github_env),
            "NFW_ORIG_GIT_SSL_CAINFO": str(own_bundle),
            "NFW_ORIG_PIP_CERT": str(tmp_path / "gone.pem"),
        })
        lines = dict(ln.split("=", 1) for ln in github_env.read_text().splitlines())
        assert lines["GIT_SSL_CAINFO"] == str(own_bundle)
        for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
                    "NPM_CONFIG_CAFILE", "PIP_CERT", "CARGO_HTTP_CAINFO"):
            assert "/nfw-ca/" not in lines[var], var
            assert lines[var] != str(tmp_path / "gone.pem")

    def test_every_variable_setup_points_at_the_ca_is_handed_back(self):
        exported = re.search(r"CA_ENV_VARS=\(([^)]*)\)", SETUP).group(1).split()
        restored = re.search(r"for _var in ([A-Z_ ]+); do\n\s+_orig_var=", TEARDOWN).group(1).split()
        assert exported == restored

    def test_not_under_disable_sudo(self):
        """The proxy keeps intercepting there, so the CA must stay trusted."""
        start = TEARDOWN.index("# Unset proxy env vars for subsequent steps")
        assert 'if [ -n "${GITHUB_ENV:-}" ] && [ "${SUDO_LOCKED}" != "true" ]; then' in TEARDOWN[start:start + 200]

    def test_setup_does_not_record_its_own_ca_as_an_original(self):
        assert '"${CA_DIR}"/*' in SETUP[SETUP.index("What teardown hands later steps"):]


class TestInlinePythonIsIsolated:
    """setup/teardown run with the checked-out workspace as cwd, which a plain
    `python3 -c` puts first on sys.path: a planted json.py would be imported."""

    def test_every_inline_python_runs_isolated(self):
        for path in (SETUP_SH, TEARDOWN_SH):
            for n, line in enumerate(_read(path).splitlines(), 1):
                if re.search(r"\bpython3\s+(-c\b|-\s|-$)", line):
                    raise AssertionError(f"{os.path.basename(path)}:{n}: {line.strip()}")
            assert re.search(r"python3 -I (-c|-)", _read(path))

    def test_planted_module_in_cwd_is_not_imported(self, tmp_path):
        (tmp_path / "json.py").write_text("raise SystemExit('planted json.py was imported')\n")
        res = subprocess.run(["python3", "-I", "-c", "import json; print('ok')"],
                             cwd=tmp_path, capture_output=True, text=True)
        assert res.returncode == 0 and res.stdout.strip() == "ok"


def test_setup_drops_a_stale_settings_file_before_it_can_exit():
    """Teardown prefers the file; one from a job that never tore down must not
    speak for a setup that exits early (bad input, policy error)."""
    setup = open(os.path.join(REPO_ROOT, "native-proxy", "setup.sh")).read()
    drop = setup.index("rm -f /opt/buildfence/run/settings.env")
    assert drop < setup.index("exit 1")
