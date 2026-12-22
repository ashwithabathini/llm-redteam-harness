"""LLM Red Team Harness -- adversarial evaluation for LLM agents.

Runs a library of prompt-injection, jailbreak, exfiltration, and
tool-hijacking cases against target agents in a mock tool sandbox and
reports attack success rates per category, for a naive (vulnerable)
agent and a defended (guarded) agent.
"""

__version__ = "1.0.0"
