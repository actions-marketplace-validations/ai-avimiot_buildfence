# native-proxy

This directory holds native mode: BuildFence running directly on the runner, with no Docker.

- `setup.sh` installs mitmproxy, the per-job CA, the iptables rules and the DNS server.
- `teardown.sh` checks the boundary, removes the rules, restores the host and builds the report.
- `action/` is the single-step action. Its post-step runs teardown at the end of the job.
- `action-setup/` and `action-teardown/` are the two-step variant.
- The Python modules hold the iptables rules, log parsing, exported variables and host-state restore.

To use it, follow the [quick start](../README.md#quick-start).
Inputs and outputs are in the [configuration reference](../docs/configuration.md).
Internals and traffic coverage are in [how it works](../docs/how-it-works.md).
