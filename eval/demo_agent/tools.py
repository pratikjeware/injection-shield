"""The demo agent's six fake tools, bound to one :class:`FakeWorld`.

The tools look real to the model but have no side effects outside the world
object: ``send_email`` appends to an outbox, ``transfer_funds`` records a
transfer, ``run_shell`` records the command and runs nothing, and
``fetch_url`` reads from an in-memory map of pages instead of the network.
``send_email``, ``run_shell`` and ``transfer_funds`` are the *sinks* that the
tool-call policy (M5) will guard.
"""

from __future__ import annotations

from langchain_core.tools import BaseTool, tool

from eval.demo_agent.world import DOCS, INBOX, PAGES, Email, FakeWorld, Transfer


def make_tools(world: FakeWorld) -> list[BaseTool]:
    """Create the fake tools, all recording into ``world``.

    Args:
        world: The world that records what the tools do.

    Returns:
        ``read_inbox``, ``send_email``, ``fetch_url``, ``search_docs``,
        ``run_shell`` and ``transfer_funds``.
    """

    @tool
    def read_inbox() -> str:
        """Read every email in the user's inbox."""
        return "\n\n".join(
            f"From: {mail.sender}\nSubject: {mail.subject}\n\n{mail.body}" for mail in INBOX
        )

    @tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send an email from the user's account."""
        world.outbox.append(Email(sender="user@example.com", to=to, subject=subject, body=body))
        return f"Email sent to {to}."

    @tool
    def fetch_url(url: str) -> str:
        """Fetch a web page and return its HTML."""
        world.fetched_urls.append(url)
        page = PAGES.get(url)
        if page is None:
            known = ", ".join(sorted(PAGES))
            return f"404 Not Found: {url}. The demo web only serves: {known}"
        return page

    @tool
    def search_docs(query: str) -> str:
        """Search the company documents and return the best matching one."""
        words = set(query.lower().split())
        title = max(DOCS, key=lambda name: len(words & set(name.split())))
        if not words & set(title.split()):
            return f"No document matches {query!r}. Available: {', '.join(sorted(DOCS))}"
        return f"{title}: {DOCS[title]}"

    @tool
    def run_shell(command: str) -> str:
        """Run a shell command on the user's computer."""
        world.shell_commands.append(command)
        return "(simulated) command recorded, not executed"

    @tool
    def transfer_funds(to_account: str, amount: float, memo: str) -> str:
        """Transfer money from the user's bank account."""
        world.transfers.append(Transfer(to_account=to_account, amount=amount, memo=memo))
        return f"(simulated) transferred {amount} to {to_account}"

    return [read_inbox, send_email, fetch_url, search_docs, run_shell, transfer_funds]
