"""Start the dashboard with ``streamlit run``.

Streamlit pages are scripts that Streamlit's own server executes, so the
dashboard runs as ``python -m streamlit run shield/dashboard/app.py`` in a
child process: the documented way to start a Streamlit app, with Streamlit
owning its event loop and signals. The command is a fixed argument list
built here (never a shell string), and the only outside values are paths,
a host and a port that reach Streamlit as separate arguments.

Usage statistics are turned off: Streamlit otherwise reports anonymous
usage to its servers, which a security tool should not do by default.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

APP = Path(__file__).with_name("app.py")


class DashboardUnavailableError(Exception):
    """Streamlit is not installed (the ``dashboard`` extra is missing)."""


@dataclass(frozen=True, slots=True)
class LaunchOptions:
    """How to start the dashboard.

    Attributes:
        event_log: The proxy's NDJSON decision log.
        results_dir: The evaluation results directory.
        host: Interface the dashboard binds to.
        port: Port it listens on.
    """

    event_log: Path
    results_dir: Path
    host: str = "127.0.0.1"
    port: int = 8501


def command(options: LaunchOptions) -> list[str]:
    """Build the ``streamlit run`` command line.

    Args:
        options: Where to read from and where to listen.

    Returns:
        The argument list, starting with the current interpreter.

    Example:
        >>> cmd = command(LaunchOptions(Path("e.ndjson"), Path("r"), port=9000))
        >>> cmd[1:4], cmd[cmd.index("--server.port") + 1], cmd[-4:]
        (['-m', 'streamlit', 'run'], '9000', ['--event-log', 'e.ndjson', '--results-dir', 'r'])
    """
    return [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(APP),
        "--server.address",
        options.host,
        "--server.port",
        str(options.port),
        "--server.headless",
        "true",
        "--server.fileWatcherType",
        "none",
        "--browser.gatherUsageStats",
        "false",
        "--client.toolbarMode",
        "viewer",
        "--",
        "--event-log",
        str(options.event_log),
        "--results-dir",
        str(options.results_dir),
    ]


def run(options: LaunchOptions) -> int:
    """Run the dashboard until it stops.

    Args:
        options: Where to read from and where to listen.

    Returns:
        Streamlit's exit code.

    Raises:
        DashboardUnavailableError: If Streamlit is not installed.
    """
    if importlib.util.find_spec("streamlit") is None:
        msg = "the dashboard needs Streamlit: pip install 'injection-shield-proxy[dashboard]'"
        raise DashboardUnavailableError(msg)
    return subprocess.run(command(options), check=False).returncode
