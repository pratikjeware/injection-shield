# Security policy

InjectionShield is a security tool; we take vulnerabilities in it seriously,
including bypasses of its defenses.

## Supported versions

The project is pre-release (milestone M0). Only the `main` branch receives
fixes until v1.0.0 is published.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
private vulnerability reporting:
[Report a vulnerability](https://github.com/pratikjeware/injection-shield/security/advisories/new).

Include:

* what is affected (component, version or commit);
* how to reproduce it, using canary values and reserved domains rather than
  real secrets or endpoints;
* the impact you expect.

You should receive an acknowledgement within 7 days. We will agree a
disclosure date with you, normally within 90 days of the report, and credit
you in the advisory unless you prefer otherwise.

## What counts

* Vulnerabilities in InjectionShield's own code or configuration (for
  example log injection, secret leakage in events, denial of service, unsafe
  deserialisation).
* Reliable **bypasses** of a layer that the documentation claims it covers.
  Known residual risks listed in `docs/threat-model.md` are not new findings,
  but new techniques against them are welcome as regular issues once you are
  sure they carry no risk to third parties.

## Out of scope

* Weaknesses of upstream LLMs themselves.
* Findings that require write access to the shield host or its policy files.
