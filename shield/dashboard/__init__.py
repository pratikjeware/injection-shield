"""Streamlit dashboard over the decision log and the benchmark results.

The package is split so almost all of it is plain, tested Python:

* :mod:`shield.dashboard.events` reads the NDJSON decision log with bounds
  and turns it into the tables the dashboard shows (decisions over time, top
  rules, per-layer catches, sessions and their timelines).
* :mod:`shield.dashboard.benchmarks` reads the evaluation results in
  ``eval/results/``.
* :mod:`shield.dashboard.charts` builds Altair charts from those tables.
* :mod:`shield.dashboard.app` is the thin Streamlit page that wires them
  together; ``injection-shield dashboard`` starts it.

Streamlit and Altair are an optional extra (``injection-shield-proxy[dashboard]``),
so the proxy installs without them; only ``charts`` and ``app`` import them.
See ``docs/dashboard.md`` and ADR 0020.
"""
