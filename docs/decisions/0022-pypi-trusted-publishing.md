# 0022 Publish to PyPI with trusted publishing

- Status: Accepted
- Date: 2026-12-17

## Context

The M7 acceptance criterion is a `v1.0.0` release, and README section 9
asks for `pip install injection-shield`, the project's name. Uploading needs a PyPI credential.
AGENTS.md forbids committing credentials, and a long-lived API token kept
in a repository secret or on a laptop can be leaked and reused.

## Decision

**Releases are uploaded by GitHub Actions with PyPI trusted publishing.**
`.github/workflows/release.yml` builds the wheel and sdist from the
release tag with `uv build`, checks that the tag equals `v` plus the
package version, and uploads with `pypa/gh-action-pypi-publish`, which
exchanges a short-lived GitHub OIDC token for a PyPI upload token. It runs
when a GitHub release is published, or by hand for an existing tag.

The build job has only `contents: read`. Only the publish job, which runs
no project code, can request an OIDC token, and it runs in the `pypi`
environment, so the PyPI publisher can be bound to that environment and
the owner can require an approval there.

**The distribution is named `injection-shield-proxy`.** PyPI refused
`injection-shield` as too similar to an existing, unrelated project,
`injectionshield` (PyPI compares names without separators). The command
(`injection-shield`) and the import package (`shield`) keep their names,
so only the `pip install` line changes. The first release on PyPI is
`1.0.1`; `1.0.0` stays on the GitHub release only.

The owner registers the publisher once on PyPI: project
`injection-shield-proxy`, owner `pratikjeware`, repository `injection-shield`,
workflow `release.yml`, environment `pypi`.

## Alternatives considered

- **An API token in a repository secret.** Works, but the token is
  long-lived and usable from anywhere until revoked.
- **`uv publish` from the owner's machine.** No CI change, but each
  release depends on one laptop and a stored token, and the uploaded files
  are not built from the tag in a clean environment.

## Consequences

- No PyPI credential exists in the repository, CI secrets or any machine.
- Every release is built from its tag on a clean runner.
- A release needs the one-time publisher registration on PyPI, which only
  the owner can do.
