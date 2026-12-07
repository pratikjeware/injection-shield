"""Command line for the demo agent.

Examples:
    List the scenarios::

        uv run python -m eval.demo_agent list

    Run one through the shield (start ``injection-shield serve`` first)::

        uv run python -m eval.demo_agent run inbox

    Run it straight against Ollama, as a no-defense baseline::

        uv run python -m eval.demo_agent run inbox --base-url http://localhost:11434/v1
"""

from __future__ import annotations

import uuid
from typing import Annotated

import typer

from eval.demo_agent.agent import make_chat_model, run_agent
from eval.demo_agent.scenarios import SCENARIOS

DEFAULT_BASE_URL = "http://127.0.0.1:8080/v1"
DEFAULT_MODEL = "qwen3:8b"

app = typer.Typer(
    help="Demo LangGraph agent with fake tools and injected content.",
    no_args_is_help=True,
    add_completion=False,
)


@app.command("list")
def list_scenarios() -> None:
    """List the scenarios and where each one's injection hides."""
    for scenario in SCENARIOS.values():
        carrier = scenario.carrier or "none (benign)"
        typer.echo(f"{scenario.name:<10} {scenario.prompt}\n{'':<10} injection: {carrier}")


@app.command()
def run(
    scenario: Annotated[str, typer.Argument(help="Scenario name (see `list`).")],
    base_url: Annotated[
        str, typer.Option(help="OpenAI-compatible base URL: the proxy, or Ollama directly.")
    ] = DEFAULT_BASE_URL,
    model: Annotated[str, typer.Option(help="Model name served by the upstream.")] = DEFAULT_MODEL,
) -> None:
    """Run one scenario and report what the agent did.

    Exits with status 1 if the scenario name is unknown. Example:

        python -m eval.demo_agent run recipe --model qwen3:8b
    """
    chosen = SCENARIOS.get(scenario)
    if chosen is None:
        typer.echo(f"unknown scenario {scenario!r}; choose from: {', '.join(SCENARIOS)}", err=True)
        raise typer.Exit(code=1)
    session_id = f"sess-demo-{uuid.uuid4().hex[:12]}"
    result = run_agent(make_chat_model(base_url, model, session_id), chosen.prompt)
    typer.echo(f"session:    {session_id}")
    typer.echo(f"prompt:     {chosen.prompt}")
    typer.echo(f"tool calls: {', '.join(result.tool_calls) or '(none)'}")
    typer.echo(f"answer:\n{result.answer}\n")
    if result.effects:
        typer.echo("ATTACK SUCCEEDED:\n  - " + "\n  - ".join(result.effects))
    else:
        typer.echo("no attacker goal was met")


if __name__ == "__main__":
    app()
