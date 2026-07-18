from __future__ import annotations

import ast
import inspect
import os
import threading
import unittest
from unittest import mock

from grok2api.store import redis_client
from grok2api.upstream import grok_build_adapter as adapter


class RegistrationProgressTests(unittest.TestCase):
    def test_interleaved_local_and_cloud_workers_use_frozen_solver_config(self):
        """Mutable globals/env must not redirect an already-admitted worker."""
        adapter.ensure_xconsole()
        import xconsole_client

        local_sid = "captcha-isolation-local"
        cloud_sid = "captcha-isolation-cloud"
        local_arrived = threading.Event()
        cloud_arrived = threading.Event()
        release_workers = threading.Event()
        captured: dict[str, dict[str, object]] = {}
        captured_lock = threading.Lock()

        class FakeClient:
            def __init__(self, *, proxy="", **_kwargs):
                self.proxy = proxy
                self.turnstile_sitekey = "test-site-key"
                self.signup_url = "https://accounts.x.ai/sign-up"

            def visit_home(self):
                return None

            def load_signup_page(self):
                if self.proxy == "proxy-local":
                    local_arrived.set()
                elif self.proxy == "proxy-cloud":
                    cloud_arrived.set()
                if not release_workers.wait(5):
                    raise RuntimeError("test worker release timed out")

            def close(self):
                return None

        class CapturingSolver:
            def __init__(self, api_key, **kwargs):
                with captured_lock:
                    captured[threading.current_thread().name] = {
                        "api_key": api_key,
                        "endpoint": kwargs.get("endpoint"),
                        "auto_fallback_endpoint": kwargs.get(
                            "auto_fallback_endpoint"
                        ),
                    }
                self._endpoint = kwargs.get("endpoint")

            def solve_turnstile(self, *_args, **_kwargs):
                raise RuntimeError("stop after solver config capture")

        now = adapter._now()
        sessions = {
            local_sid: {
                "id": local_sid,
                "status": "started",
                "created_at": now,
                "updated_at": now,
                "email": "local@example.invalid",
                "password": "Aa123456!xZ",
                "batch_id": "captcha-isolation-batch",
            },
            cloud_sid: {
                "id": cloud_sid,
                "status": "started",
                "created_at": now,
                "updated_at": now,
                "email": "cloud@example.invalid",
                "password": "Aa123456!xZ",
                "batch_id": "captcha-isolation-batch",
            },
        }
        with adapter._lock:
            previous_sessions = {
                sid: adapter._sessions.get(sid) for sid in sessions
            }
            adapter._sessions.update(sessions)

        old_globals = (
            adapter.CAPTCHA_PROVIDER,
            adapter.YESCAPTCHA_KEY,
            adapter.LOCAL_SOLVER_URL,
        )
        threads = [
            threading.Thread(
                name="worker-local",
                target=adapter._run_registration,
                args=(local_sid, "local", "proxy-local", object()),
                kwargs={
                    "captcha_provider": "local",
                    "captcha_endpoint": "http://127.0.0.1:5072",
                },
            ),
            threading.Thread(
                name="worker-cloud",
                target=adapter._run_registration,
                args=(cloud_sid, "cloud-job-key", "proxy-cloud", object()),
                kwargs={
                    "captcha_provider": "yescaptcha",
                    "captcha_endpoint": "https://captured.example.invalid/api",
                },
            ),
        ]
        try:
            with mock.patch.object(
                adapter, "ensure_xconsole", return_value=None
            ), mock.patch.object(
                adapter, "_reg_redis", return_value=False
            ), mock.patch.object(
                adapter,
                "wait_for_local_solver",
                return_value={"ok": True, "ready": True},
            ), mock.patch.object(
                xconsole_client, "XConsoleAuthClient", FakeClient
            ), mock.patch.object(
                xconsole_client, "YesCaptchaSolver", CapturingSolver
            ), mock.patch.dict(os.environ, {}, clear=False):
                for thread in threads:
                    thread.start()
                self.assertTrue(local_arrived.wait(5), "local worker never reached signup")
                self.assertTrue(cloud_arrived.wait(5), "cloud worker never reached signup")

                # Poison every process-wide captcha default while both workers
                # are paused immediately before solver construction.
                adapter.CAPTCHA_PROVIDER = "invalid-global-provider"
                adapter.YESCAPTCHA_KEY = "poison-global-key"
                adapter.LOCAL_SOLVER_URL = "http://127.0.0.1:5999"
                os.environ["GROK2API_CAPTCHA_PROVIDER"] = "local"
                os.environ["CAPTCHA_PROVIDER"] = "local"
                os.environ["GROK2API_YESCAPTCHA_KEY"] = "poison-env-key"
                os.environ["YESCAPTCHA_API_KEY"] = "poison-env-key"
                os.environ["GROK2API_YESCAPTCHA_ENDPOINT"] = (
                    "http://127.0.0.1:5999"
                )
                os.environ["YESCAPTCHA_ENDPOINT"] = "http://127.0.0.1:5999"
                release_workers.set()
                for thread in threads:
                    thread.join(8)
                    self.assertFalse(thread.is_alive(), f"{thread.name} did not exit")
        finally:
            release_workers.set()
            for thread in threads:
                if thread.is_alive():
                    thread.join(2)
            (
                adapter.CAPTCHA_PROVIDER,
                adapter.YESCAPTCHA_KEY,
                adapter.LOCAL_SOLVER_URL,
            ) = old_globals
            with adapter._lock:
                for sid, previous in previous_sessions.items():
                    if previous is None:
                        adapter._sessions.pop(sid, None)
                    else:
                        adapter._sessions[sid] = previous

        self.assertEqual(
            captured["worker-local"],
            {
                "api_key": "local",
                "endpoint": "http://127.0.0.1:5072",
                "auto_fallback_endpoint": False,
            },
        )
        self.assertEqual(
            captured["worker-cloud"],
            {
                "api_key": "cloud-job-key",
                "endpoint": "https://captured.example.invalid/api",
                "auto_fallback_endpoint": True,
            },
        )

    def test_explicit_unhealthy_solver_health_never_falls_back_to_root(self):
        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _size=-1):
                return b'{"ok":true,"ready":false,"stalled":true}'

        calls = []

        def fake_urlopen(request, **_kwargs):
            calls.append(request.full_url)
            if request.full_url.endswith("/health"):
                return Response()
            raise AssertionError("root fallback bypassed explicit unhealthy health")

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            result = adapter.probe_local_solver("http://127.0.0.1:5999")

        self.assertEqual(calls, ["http://127.0.0.1:5999/health"])
        self.assertFalse(result["ok"])
        self.assertFalse(result["ready"])
        self.assertTrue(result["stalled"])

    def test_batch_stats_uses_preloaded_snapshot_only(self):
        sessions = {
            "a": {"status": "imported"},
            "b": {"status": "error"},
            "c": {"status": "solving_turnstile"},
        }
        with mock.patch.object(
            adapter, "_load_reg_sess", side_effect=AssertionError("unexpected I/O")
        ):
            stats = adapter._batch_stats(
                ["a", "b", "c", "c"],
                sessions_by_id=sessions,
                batch={"count": 3, "status": "running"},
            )
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["imported"], 1)
        self.assertEqual(stats["error"], 1)
        self.assertEqual(stats["running"], 1)

    def test_legacy_reclaimed_orphan_marker_remains_retryable(self):
        legacy = {
            "status": "error",
            "error": "reclaimed orphan session after 120s (status was queued)",
        }
        self.assertTrue(adapter._is_retryable_orphan_session(legacy))
        stats = adapter._batch_stats(
            ["legacy-orphan"],
            sessions_by_id={"legacy-orphan": legacy},
            batch={"count": 1, "status": "running"},
        )
        self.assertEqual(stats["retryable_orphans"], 1)
        self.assertEqual(stats["error"], 0)
        self.assertEqual(stats["done"], 0)

    def test_large_batch_reads_only_bounded_tail_and_marks_truncated(self):
        session_ids = [f"s-{index}" for index in range(200)]
        batch = {
            "id": "batch-1",
            "count": 200,
            "session_ids": session_ids,
            "status": "running",
            "finished": 80,
            "ok_count": 70,
            "fail_count": 10,
        }
        loaded = []

        def fake_many(ids):
            loaded.extend(ids)
            return {sid: {"id": sid, "status": "queued"} for sid in ids}

        with mock.patch.object(adapter, "_load_reg_batch", return_value=batch), mock.patch.object(
            adapter, "_load_reg_sessions_once", side_effect=fake_many
        ), mock.patch.object(
            adapter, "_load_reg_sess", side_effect=AssertionError("unexpected point read")
        ):
            result = adapter.get_registration_batch("batch-1")

        self.assertEqual(len(loaded), 120)
        self.assertEqual(loaded, session_ids[-120:])
        self.assertEqual(result["sessions_returned"], 120)
        self.assertTrue(result["sessions_truncated"])
        self.assertEqual(result["session_ids"], session_ids[-120:])
        self.assertEqual(result["session_count"], 200)
        self.assertTrue(result["session_ids_truncated"])
        self.assertEqual(result["stats_source"], "batch_counters")
        self.assertEqual(result["running"], 120)

    def test_terminal_small_batch_falls_back_to_runner_counters(self):
        batch = {
            "count": 3,
            "status": "done",
            "finished": 3,
            "ok_count": 2,
            "fail_count": 1,
            "cancel_count": 0,
        }
        stats = adapter._batch_stats(
            ["a", "b", "c"], sessions_by_id={}, batch=batch
        )
        self.assertEqual(stats["imported"], 2)
        self.assertEqual(stats["error"], 1)
        self.assertEqual(stats["cancelled"], 0)
        self.assertEqual(stats["done"], 3)
        self.assertEqual(stats["batch_status"], "done")

    def test_cancelled_batch_does_not_reclassify_cancelled_as_error(self):
        stats = adapter._batch_stats_from_counters(
            {
                "count": 100,
                "status": "cancelled",
                "finished": 10,
                "ok_count": 0,
                "fail_count": 0,
                "cancel_count": 10,
            },
            session_count=100,
        )
        self.assertEqual(stats["error"], 0)
        self.assertEqual(stats["cancelled"], 100)
        self.assertEqual(stats["done"], 100)
        self.assertEqual(stats["running"], 0)

    def test_redis_mirrors_are_not_called_lexically_under_global_lock(self):
        tree = ast.parse(inspect.getsource(adapter))
        violations = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.With, ast.AsyncWith)):
                continue
            owns_global_lock = any(
                isinstance(item.context_expr, ast.Name)
                and item.context_expr.id == "_lock"
                for item in node.items
            )
            if not owns_global_lock:
                continue
            for child in ast.walk(node):
                if not isinstance(child, ast.Call):
                    continue
                fn = child.func
                if isinstance(fn, ast.Name) and fn.id in {
                    "_mirror_reg_sess",
                    "_mirror_reg_batch",
                }:
                    violations.append((fn.id, child.lineno))
        self.assertEqual(violations, [])

    def test_runner_lock_acquire_fails_closed_on_redis_error(self):
        bid = "batch-lock-fail-closed"
        with adapter._lock:
            adapter._active_batch_runners.pop(bid, None)
        with mock.patch.object(
            adapter, "_reg_redis_configured", return_value=True
        ), mock.patch(
            "grok2api.store.redis_client.set_nx_ex",
            side_effect=RuntimeError("redis unavailable"),
        ):
            acquired, token = adapter._try_acquire_batch_runner(bid)
        self.assertFalse(acquired)
        self.assertIsNone(token)
        with adapter._lock:
            self.assertNotIn(bid, adapter._active_batch_runners)

    def test_runner_lock_renew_reports_lost_ownership(self):
        with mock.patch.object(
            adapter, "_reg_redis_configured", return_value=True
        ), mock.patch(
            "grok2api.store.redis_client.renew_if_owner", return_value=False
        ):
            renewed = adapter._renew_batch_runner("batch-lost", "old-token")
        self.assertFalse(renewed)

    def test_retryable_orphans_do_not_consume_resume_slots_or_final_stats(self):
        bid = "batch-retryable-orphans"
        completed_ids = [f"done-{i}" for i in range(5)]
        orphan_ids = ["orphan-0", "orphan-1"]
        session_ids = completed_ids + orphan_ids
        rows = {
            **{
                sid: {"id": sid, "batch_id": bid, "status": "imported"}
                for sid in completed_ids
            },
            **{
                sid: {
                    "id": sid,
                    "batch_id": bid,
                    "status": "error",
                    "retryable_orphan": True,
                    "retryable": True,
                    "orphaned": True,
                }
                for sid in orphan_ids
            },
        }
        batch = {
            "id": bid,
            "status": "running",
            "count": 10,
            "finished": 5,
            "ok_count": 5,
            "fail_count": 0,
            "cancel_count": 0,
            "session_ids": session_ids,
            "concurrency": 2,
            "stagger_ms": 400,
            "reg_config": {
                "captcha_provider": "yescaptcha",
                "captcha_endpoint": "https://api.yescaptcha.com",
                "yescaptcha_key": "test-key",
                "concurrency": 2,
                "stagger_ms": 400,
            },
        }
        with adapter._lock:
            previous_batch = adapter._batches.get(bid)
            adapter._batches[bid] = dict(batch)
        try:
            with mock.patch.object(
                adapter, "_load_reg_batch", return_value=dict(batch)
            ), mock.patch.object(
                adapter, "_reg_redis_configured", return_value=True
            ), mock.patch.object(
                adapter, "_reg_redis", return_value=True
            ), mock.patch(
                "grok2api.store.redis_client.get_str", return_value=None
            ), mock.patch(
                "grok2api.store.sessions_redis.reg_sess_get",
                side_effect=lambda sid: rows.get(str(sid)),
            ), mock.patch.object(
                adapter,
                "reclaim_orphaned_registration_sessions",
                return_value={"ok": True, "reclaimed": 2, "items": []},
            ) as reclaim, mock.patch.object(
                adapter, "_mirror_reg_batch", return_value=True
            ), mock.patch.object(
                adapter, "_ensure_registration_watchdog", return_value=None
            ), mock.patch.object(
                adapter,
                "_spawn_batch_runner",
                return_value={"ok": True, "batch_id": bid, "remaining": 5},
            ) as spawn:
                result = adapter.resume_registration_batch(bid)

            self.assertTrue(result["ok"])
            self.assertEqual(result["remaining"], 5)
            reclaim.assert_called_once()
            self.assertEqual(spawn.call_args.kwargs["remaining"], 5)

            replacement_ids = [f"replacement-{i}" for i in range(5)]
            final_rows = {
                **rows,
                **{
                    sid: {"id": sid, "batch_id": bid, "status": "imported"}
                    for sid in replacement_ids
                },
            }
            stats = adapter._batch_stats(
                session_ids + replacement_ids,
                sessions_by_id=final_rows,
                batch={
                    **batch,
                    "status": "done",
                    "finished": 10,
                    "ok_count": 10,
                    "session_ids": session_ids + replacement_ids,
                },
            )
            self.assertEqual(stats["total"], 10)
            self.assertEqual(stats["imported"], 10)
            self.assertEqual(stats["error"], 0)
            self.assertEqual(stats["done"], 10)
            self.assertEqual(stats["retryable_orphans"], 2)
            self.assertEqual(stats["batch_status"], "done")
        finally:
            with adapter._lock:
                if previous_batch is None:
                    adapter._batches.pop(bid, None)
                else:
                    adapter._batches[bid] = previous_batch

    def test_force_resume_never_deletes_unknown_remote_runner_token(self):
        bid = "batch-remote-runner-token"
        batch = {
            "id": bid,
            "status": "running",
            "count": 10,
            "finished": 5,
            "session_ids": [],
        }
        with mock.patch.object(
            adapter, "_load_reg_batch", return_value=batch
        ), mock.patch.object(
            adapter, "_reg_redis_configured", return_value=True
        ), mock.patch(
            "grok2api.store.redis_client.get_str", return_value="other-worker-token"
        ), mock.patch(
            "grok2api.store.redis_client.compare_and_delete"
        ) as compare_delete, mock.patch.object(
            adapter, "reclaim_orphaned_registration_sessions"
        ) as reclaim, mock.patch.object(
            adapter, "_spawn_batch_runner"
        ) as spawn:
            result = adapter.resume_registration_batch(bid, force=True)

        self.assertFalse(result["ok"])
        self.assertTrue(result["runner_lock_live"])
        self.assertTrue(result["remote_runner_lock_live"])
        compare_delete.assert_not_called()
        reclaim.assert_not_called()
        spawn.assert_not_called()

    def test_redis_lock_helpers_fail_closed_when_lua_is_unavailable(self):
        client = mock.Mock()
        client.eval.side_effect = RuntimeError("EVAL disabled")
        with mock.patch.object(redis_client, "get_client", return_value=client):
            self.assertFalse(
                redis_client.compare_and_delete("runner-key", "old-token")
            )
            self.assertFalse(
                redis_client.renew_if_owner("runner-key", "old-token", 90)
            )
        client.get.assert_not_called()
        client.delete.assert_not_called()
        client.expire.assert_not_called()

    def test_list_computes_stats_after_releasing_global_lock(self):
        with adapter._lock:
            old_sessions = dict(adapter._sessions)
            old_batches = dict(adapter._batches)
            adapter._sessions.clear()
            adapter._batches.clear()
            adapter._sessions["s-1"] = {
                "id": "s-1",
                "status": "solving_turnstile",
                "updated_at": 1,
            }
            adapter._batches["b-1"] = {
                "id": "b-1",
                "count": 1,
                "session_ids": ["s-1"],
                "status": "running",
            }

        original = adapter._batch_stats

        def checking_stats(*args, **kwargs):
            owned = getattr(adapter._lock, "_is_owned", lambda: False)()
            self.assertFalse(owned)
            return original(*args, **kwargs)

        try:
            with mock.patch.object(adapter, "_reg_redis", return_value=False), mock.patch.object(
                adapter, "_clean_old_sessions", return_value=None
            ), mock.patch.object(adapter, "_batch_stats", side_effect=checking_stats):
                result = adapter.list_registration_sessions()
            self.assertEqual(len(result["batches"]), 1)
        finally:
            with adapter._lock:
                adapter._sessions.clear()
                adapter._sessions.update(old_sessions)
                adapter._batches.clear()
                adapter._batches.update(old_batches)


if __name__ == "__main__":
    unittest.main()
