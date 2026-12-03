# native-proxy/action

This is the single-step BuildFence action, a Node.js action with a post-step.

- `src/main.js` restores the pip wheel cache and runs `../setup.sh`.
- `src/post.js` runs `../teardown.sh` at the end of the job, even when the job fails, and uploads the report artifact.
- `dist/` is the bundled build that `action.yml` runs. Rebuild it with `npm run build` after changing `src/`.

The report is built in the post-step, so an in-job upload step finds nothing and later steps can't read the outputs.
Use the two-step variant if you need them.
See [single-step and two-step actions](../../docs/how-it-works.md#single-step-and-two-step-actions).

To use it, follow the [quick start](../../README.md#quick-start).
Inputs and outputs are in the [configuration reference](../../docs/configuration.md).
