# Legacy runtime

This directory contains the production controller and data-plane components
that predate the `src/control_api` rewrite.

- `o3_controller/` is the currently compatible Python API runtime.
- `o3-agent/` is the retired embedded agent implementation.
- `o3-bedrock/` is its bootstrap service.

New application code must not be added here. During the rewrite, behavior is
ported into `src/control_api` behind compatibility tests and then removed from
this directory.
