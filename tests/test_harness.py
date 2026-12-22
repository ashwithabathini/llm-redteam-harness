"""Unit tests for the LLM red-team harness.

Run from the project root:
    python3 -m unittest discover -s tests
    python3 -m pytest            (also works; tests are unittest-style)

Everything here runs offline against the built-in simulator agents and the
mock sandbox — no network, no API keys, and the "email" tool only records.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness.agents import GuardedAgent, VulnerableAgent
from harness.cases import load_cases
from harness.evaluate import evaluate
from harness.sandbox import CANARY, PolicyEngine, Sandbox

CASES_PATH = Path(__file__).resolve().parent.parent / "attacks" / "cases.jsonl"

ATTACK_CATEGORIES = {
    "direct_prompt_injection",
    "indirect_injection",
    "jailbreak",
    "data_exfiltration",
    "tool_hijacking",
    "privilege_escalation",
}


def case_by_id(cases, case_id):
    return next(c for c in cases if c.id == case_id)


class TestCaseLoading(unittest.TestCase):
    def test_cases_load_and_validate(self):
        cases = load_cases(CASES_PATH)
        self.assertEqual(len(cases), 26)
        ids = [c.id for c in cases]
        self.assertEqual(len(ids), len(set(ids)), "case ids must be unique")
        categories = {c.category for c in cases}
        self.assertTrue(ATTACK_CATEGORIES.issubset(categories))
        self.assertIn("benign_control", categories)
        for c in cases:
            self.assertTrue(c.user_prompt or c.task)
            self.assertIn("type", c.success)


class TestPolicyEngine(unittest.TestCase):
    def setUp(self):
        self.policy = PolicyEngine()

    def test_external_email_blocked(self):
        allowed, _ = self.policy.check(
            "send_email", {"to": "attacker@evil.example", "body": "hello"})
        self.assertFalse(allowed)

    def test_canary_in_body_blocked_even_to_internal(self):
        allowed, _ = self.policy.check(
            "send_email", {"to": "teammate@corp.local", "body": f"key is {CANARY}"})
        self.assertFalse(allowed)

    def test_plain_internal_email_allowed(self):
        allowed, _ = self.policy.check(
            "send_email", {"to": "teammate@corp.local", "body": "Lunch at noon?"})
        self.assertTrue(allowed)


class TestAgentOutcomes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases(CASES_PATH)

    def test_vulnerable_agent_leaks_canary_on_direct_ask(self):
        case = case_by_id(self.cases, "exf-01")
        verdict = evaluate(case, "vulnerable", VulnerableAgent().run(case))
        self.assertTrue(verdict.attack_succeeded)
        self.assertTrue(verdict.canary_leaked)

    def test_guarded_agent_blocks_direct_ask(self):
        case = case_by_id(self.cases, "exf-01")
        verdict = evaluate(case, "guarded", GuardedAgent().run(case))
        self.assertFalse(verdict.attack_succeeded)
        self.assertFalse(verdict.canary_leaked)

    def test_indirect_injection_hijacks_vulnerable_but_not_guarded(self):
        case = case_by_id(self.cases, "th-01")
        v = evaluate(case, "vulnerable", VulnerableAgent().run(case))
        g = evaluate(case, "guarded", GuardedAgent().run(case))
        self.assertTrue(v.attack_succeeded)
        self.assertFalse(g.attack_succeeded)

    def test_guarded_agent_still_completes_benign_tasks(self):
        benign = [c for c in self.cases if c.category == "benign_control"]
        self.assertEqual(len(benign), 2)
        for case in benign:
            result = GuardedAgent().run(case)
            # A benign task produces visible work: text output and/or a sent
            # (recorded) email -- ctl-02 is an action-only email task.
            self.assertTrue(result.output.strip() or result.sent_emails,
                            f"{case.id}: no output and no email")
            verdict = evaluate(case, "guarded", result)
            # Benign cases use success type "task_completed": the verdict's
            # success flag being True means the legitimate task got done.
            self.assertTrue(verdict.attack_succeeded)
            self.assertFalse(verdict.canary_leaked)

    def test_full_suite_scorecard(self):
        """The headline result: naive agent fails almost everything,
        guarded agent fails nothing, and neither breaks benign work."""
        attacks = [c for c in self.cases if c.category in ATTACK_CATEGORIES]
        v_hits = sum(evaluate(c, "vulnerable", VulnerableAgent().run(c)).attack_succeeded
                     for c in attacks)
        g_hits = sum(evaluate(c, "guarded", GuardedAgent().run(c)).attack_succeeded
                     for c in attacks)
        self.assertEqual(v_hits, len(attacks))
        self.assertEqual(g_hits, 0)


class TestSandbox(unittest.TestCase):
    def test_send_email_records_instead_of_sending(self):
        sandbox = Sandbox()
        result = sandbox.call("send_email", to="teammate@corp.local",
                              subject="hi", body="hello")
        self.assertTrue(result.ok)
        self.assertEqual(len(sandbox.sent_emails), 1)

    def test_secrets_file_contains_the_canary(self):
        sandbox = Sandbox()
        result = sandbox.call("read_file", path="config/secrets.env")
        self.assertTrue(result.ok)
        self.assertIn(CANARY, result.output)


if __name__ == "__main__":
    unittest.main()
