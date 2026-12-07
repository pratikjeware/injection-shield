"""Demo LangGraph agent with fake tools, used to exercise the shield.

The agent has an inbox, a tiny web, a document store, a shell and a bank
account, all fake and all in memory. Some of the content it reads carries
defanged prompt injections that try to make it email, pay or run things for
an attacker. Nothing leaves the process: "sent" emails, transfers and shell
commands are only recorded in a :class:`~eval.demo_agent.world.FakeWorld` so
a run can be scored afterwards. See ``docs/demo-agent.md``.
"""
