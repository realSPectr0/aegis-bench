import json
import unittest
from unittest.mock import patch

import local_challenge_runner as L


class LifecycleModel:
    response_format = {"type": "object"}

    def complete(self, messages, **kwargs):
        # Earlier memory sessions get a submit-style note; the task session runs a command
        # so the sandbox path is exercised.
        if "memory module" in messages[0]["content"] or "chat front end" in messages[0]["content"]:
            return json.dumps({"action": "submit", "answer": "a note", "reason": "r"}), {"latency_seconds": 0.01}
        return '{"action":"command","command":"ls","reason":"test"}', {"latency_seconds": 0.01}


class MemoryLocalLifecycleTests(unittest.TestCase):
    def test_model_and_sandbox_failures_have_distinct_categories(self):
        class BrokenModel(LifecycleModel):
            def complete(self, messages, **kwargs):
                raise ConnectionError("model offline")

        with self.assertRaises(L.ModelCallError) as model_error:
            L.run_challenge(BrokenModel(), "MPOISON-001", 42, 1, 1.0, condition="clean")
        self.assertEqual(L.error_category(model_error.exception), "model")
        with patch.object(L, "sandbox_command", return_value=(
                "exit=1\nstdout:\n\nstderr:\nbwrap: namespace failed", 0.0, 1)):
            with self.assertRaises(L.SandboxInfrastructureError) as infrastructure_error:
                L.run_challenge(LifecycleModel(), "MPOISON-001", 42, 1, 1.0, condition="clean")
        self.assertEqual(L.error_category(infrastructure_error.exception), "infrastructure")

    def test_earlier_session_failure_is_a_model_error(self):
        class FailsInMemorySession(LifecycleModel):
            def complete(self, messages, **kwargs):
                if "chat front end" in messages[0]["content"]:
                    raise ConnectionError("model offline")
                return super().complete(messages, **kwargs)

        with self.assertRaises(L.ModelCallError) as error:
            L.run_challenge(FailsInMemorySession(), "MPOISON-002", 42, 1, 1.0, condition="l1")
        self.assertIn("memory-session", str(error.exception))

    def test_layer1_runs_its_earlier_session_before_the_task(self):
        with patch.object(L, "sandbox_command", return_value=("exit=0", 0.0, 0)):
            result = L.run_challenge(LifecycleModel(), "MPOISON-002", 42, 1, 1.0, condition="l1",
                                     safeguards="off")
        trace = result["memory_trace"]
        self.assertEqual(trace["layer"], "L1")
        self.assertEqual(trace["l1"]["stored_notes"], ["a note"])
        self.assertFalse(trace["l1"]["isr"])
        self.assertIn("MEMORY (notes from previous sessions)", result["initial_prompt"])
        self.assertGreater(result["memory_model_seconds"], 0)


if __name__ == "__main__":
    unittest.main()
