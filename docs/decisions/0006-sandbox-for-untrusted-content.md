# 0006. Sandbox for untrusted content

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md (A.6) forbids running untrusted samples, models, MCP servers or
payloads on the host, "only inside the sandbox/VM defined in this README",
but the README did not define one. This project handles live prompt
injection corpora and runs red-team tools against an agent with tools, so the
boundary has to be concrete enough to review a pull request against.

## Decision

Adopt the two-tier sandbox described in [Sandbox](../sandbox.md):

* **Tier 1, data only (host allowed):** reading payload text as data with
  safe parsers, bounded input sizes, and nothing executed, rendered or
  fetched.
* **Tier 2, execution (sandbox required):** anything that runs untrusted
  code or models happens in a disposable Docker container (inside the
  Colima/Lima VM on macOS) with a non-root user, all capabilities dropped,
  read-only root filesystem, no network by default or an internal network
  that reaches only the model server, no secrets, resource limits, and base
  images pinned by digest.
* Canary secrets, reserved non-resolving domains (RFC 2606) and simulated
  tools replace real credentials, endpoints and actions.
* Model inference uses ONNX or safetensors only; checkpoints are pinned by
  revision and SHA-256.

The README links to this page, and AGENTS.md points to it instead of "this
README".

## Alternatives considered

* **Full VM per run (Firecracker, a dedicated Lima VM).** Stronger
  isolation, but heavier to set up on a free, laptop-based project. The
  container-in-VM arrangement on macOS gives two boundaries already.
* **gVisor (`runsc`).** A good hardening step on Linux hosts; recorded as an
  optional upgrade rather than a requirement because it is not available on
  Docker Desktop or Colima by default.
* **No sandbox, careful handling only.** Not acceptable given the red-team
  tooling planned for M6.

## Consequences

Evaluation work from M1 onwards needs Docker (or Colima on macOS). The
sandbox image and its Dockerfile are delivered with the first milestone that
runs Tier 2 activities, and must match the flags on the sandbox page.
