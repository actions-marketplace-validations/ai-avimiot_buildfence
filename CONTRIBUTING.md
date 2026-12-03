# Contributing to BuildFence

Thanks for your interest in contributing.
This page covers setup, tests and how to send a change.

## Development setup

```bash
git clone https://github.com/ai-avimiot/buildfence.git
cd buildfence
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements/requirements.txt
pytest
```

## Running tests

```bash
pytest                  # all tests
pytest -v               # verbose
pytest tests/test_*.py  # specific test file
```

The suite includes property-based tests with [Hypothesis](https://hypothesis.readthedocs.io/).

## Submitting changes

1. Fork the repository.
2. Create a feature branch (`git checkout -b my-feature`).
3. Make your changes and add tests.
4. Run `pytest` and check that all tests pass.
5. Commit with a clear message, for example `fix: correct blocked count key in post.js`.
6. Open a pull request against `main`.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` new feature
- `fix:` bug fix
- `security:` security improvement
- `docs:` documentation only
- `test:` adding or updating tests
- `ci:` CI/CD changes
- `perf:` performance improvement
- `cleanup:` code cleanup or refactoring

## Reporting bugs

Open a [GitHub issue](https://github.com/ai-avimiot/buildfence/issues/new?template=bug_report.yml) with steps to reproduce.

## Security issues

Don't report security vulnerabilities in public issues.
Report them through [GitHub Security Advisories](https://github.com/ai-avimiot/buildfence/security/advisories/new).
See [SECURITY.md](SECURITY.md) for details.

## Licence

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
