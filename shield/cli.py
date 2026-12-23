"""Command-line interface: ``injection-shield``.

Examples:
    Start the proxy in front of a local Ollama on the default port::

        injection-shield serve

    Point it at another OpenAI-compatible server and port::

        injection-shield serve --upstream http://127.0.0.1:8000/v1 --port 9090

    Block attacks instead of only logging them, with the strict policy::

        SHIELD_MODE=enforce SHIELD_POLICY=strict injection-shield serve

Start the dashboard over the proxy's decision log (needs the ``dashboard``
extra)::

    injection-shield dashboard --port 8501

Every option can also be set with a ``SHIELD_*`` environment variable; see
``docs/configuration.md``. Command-line options win over the environment.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer
import uvicorn

from shield import __version__
from shield.config import ShieldSettings
from shield.core.policy import PolicyError
from shield.dashboard.launch import DashboardUnavailableError, LaunchOptions
from shield.dashboard.launch import run as run_dashboard
from shield.layers.catalogue import render_catalogue
from shield.layers.classifier import ClassifierError
from shield.layers.heuristics import SignatureEngine, SignatureError
from shield.proxy import create_app
from shield.telemetry import configure_logging

app = typer.Typer(
    name="injection-shield",
    help="InjectionShield: a runtime firewall for LLM agents.",
    no_args_is_help=True,
    add_completion=False,
)


def _version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="Print the version."),
    ] = False,
) -> None:
    """InjectionShield: a runtime firewall for LLM agents."""


@app.command()
def serve(
    host: Annotated[str | None, typer.Option(help="Interface to bind.")] = None,
    port: Annotated[int | None, typer.Option(help="Port to listen on.")] = None,
    upstream: Annotated[
        str | None,
        typer.Option(help="Upstream OpenAI-compatible base URL."),
    ] = None,
    event_log: Annotated[
        Path | None,
        typer.Option(help="NDJSON decision log file."),
    ] = None,
) -> None:
    """Run the OpenAI-compatible proxy.

    Point any OpenAI client at http://HOST:PORT/v1. Mode and policy come from
    SHIELD_MODE (monitor or enforce) and SHIELD_POLICY (default,
    hardened, strict, unattended or a YAML path). Example:

        SHIELD_MODE=enforce injection-shield serve --port 8080
    """
    overrides: dict[str, Any] = {
        "host": host,
        "port": port,
        "upstream_base_url": upstream,
        "event_log_path": event_log,
    }
    settings = ShieldSettings(**{k: v for k, v in overrides.items() if v is not None})
    configure_logging(settings.log_level, settings.log_format)
    try:
        proxy = create_app(settings)
    except (PolicyError, SignatureError, ClassifierError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(
        f"InjectionShield {__version__} on http://{settings.host}:{settings.port}/v1 "
        f"-> {settings.upstream_base_url} (mode={settings.mode}, policy={settings.policy}, "
        f"events={settings.event_log_path})"
    )
    uvicorn.run(proxy, host=settings.host, port=settings.port, log_level="warning")


@app.command()
def signatures() -> None:
    """Print the built-in signatures as a Markdown table."""
    typer.echo(render_catalogue(SignatureEngine.builtin().signatures), nl=False)


@app.command()
def dashboard(
    event_log: Annotated[
        Path | None,
        typer.Option(help="NDJSON decision log to show [default: SHIELD_EVENT_LOG_PATH]."),
    ] = None,
    results_dir: Annotated[
        Path,
        typer.Option(help="Directory of evaluation results to chart."),
    ] = Path("eval/results"),
    host: Annotated[str, typer.Option(help="Interface to bind.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port to listen on.", min=1, max=65535)] = 8501,
) -> None:
    """Run the Streamlit dashboard over the decision log and benchmark results.

    Needs the dashboard extra, pip install 'injection-shield-proxy[dashboard]'. For
    example:

        injection-shield dashboard --event-log logs/shield-events.ndjson
    """
    log = event_log if event_log is not None else ShieldSettings().event_log_path
    try:
        code = run_dashboard(LaunchOptions(log, results_dir, host, port))
    except DashboardUnavailableError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=code)
