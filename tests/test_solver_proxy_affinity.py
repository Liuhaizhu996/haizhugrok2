from __future__ import annotations

import unittest

from grok2api.upstream import grok_build_adapter as adapter


class SolverProxyAffinityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        adapter.ensure_xconsole()

    def _capture_task(self, endpoint: str, proxy: str):
        from xconsole_client.solver import YesCaptchaSolver

        solver = YesCaptchaSolver(
            "local",
            endpoint=endpoint,
            proxy=proxy,
            auto_fallback_endpoint=False,
        )
        tasks = []

        def create(task):
            tasks.append(dict(task))
            return "task-1"

        solver._create_task = create
        solver._get_result = lambda _task_id: {"solution": {"token": "ok"}}
        self.assertEqual(
            solver.solve_turnstile(
                "https://accounts.x.ai/sign-up", "test-site-key"
            ),
            "ok",
        )
        return tasks[0]

    def test_inline_solver_task_carries_frozen_proxy_endpoint(self):
        proxy = "http://127.0.0.1:20017"
        task = self._capture_task("http://127.0.0.1:5072", proxy)
        self.assertEqual(task["proxy"], proxy)

    def test_remote_solver_never_receives_container_loopback_proxy(self):
        task = self._capture_task(
            "https://api.yescaptcha.com", "http://127.0.0.1:20017"
        )
        self.assertNotIn("proxy", task)


if __name__ == "__main__":
    unittest.main()
