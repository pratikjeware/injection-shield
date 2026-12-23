"""InjectionShield: a benchmarked runtime firewall for LLM agents.

The package is organised by concern as laid out in README section 6.
``shield.core`` holds the domain types that every other module shares; see
``docs/architecture.md`` for how the components fit together.
"""

from importlib.metadata import version

__version__ = version("injection-shield-proxy")
