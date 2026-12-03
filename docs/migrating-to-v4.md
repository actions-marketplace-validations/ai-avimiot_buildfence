# Migrating to BuildFence v4

PipeWarden is now called Avimiot BuildFence, or BuildFence for short.
v4.0 is the rename. Firewall behaviour is the same as PipeWarden v3.2.
PipeWarden releases and images are no longer published, so move to `@v4`.

## What you change

| Was | Now |
| --- | --- |
| `ai-avimiot/pipewarden/...@v3` | `ai-avimiot/buildfence/...@v4` |
| `.github/pipewarden/` | `.github/buildfence/` |
| `ghcr.io/ai-avimiot/pipewarden*` | `ghcr.io/ai-avimiot/buildfence*` |
| `PIPEWARDEN_*_IMAGE` | `BUILDFENCE_*_IMAGE` |
| `pipewarden.sarif` | `buildfence.sarif` |
| `X-PipeWarden-Block-Reason` | `X-BuildFence-Block-Reason` |

## What keeps working

- A `.github/pipewarden/` policy folder, when `.github/buildfence/` does not exist.
  The log asks you to rename it.
- `PIPEWARDEN_PROXY_IMAGE` and `PIPEWARDEN_RUNNER_IMAGE` in container mode.

Update a SARIF upload step or a script that greps for the old header.
Nothing else needs a change.
