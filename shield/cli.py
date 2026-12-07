"""Command-line interface: ``injection-shield``.

Examples:
    Start the proxy in front of a local Ollama on the default port::

        injection-shield serve

    Point it at another OpenAI-compatible server and port::

        injection-shield serve --upstream http://127.0.0.1:8000/v1 --port 9090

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

    Point any OpenAI client at http://HOST:PORT/v1. Example:

        injection-shield serve --port 8080 --upstream http://localhost:11434/v1
    """
    overrides: dict[str, Any] = {
        "host": host,
        "port": port,
        "upstream_base_url": upstream,
        "event_log_path": event_log,
    }
    settings = ShieldSettings(**{k: v for k, v in overrides.items() if v is not None})
    configure_logging(settings.log_level, settings.log_format)
    typer.echo(
        f"InjectionShield {__version__} on http://{settings.host}:{settings.port}/v1 "
        f"-> {settings.upstream_base_url} (mode={settings.mode}, "
        f"events={settings.event_log_path})"
    )
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="warning")
