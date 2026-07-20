from __future__ import annotations

import ast
import inspect
import os
import threading
import time
import unittest
from unittest import mock

from grok2api.store import redis_client
from grok2api.upstream import grok_build_adapter as adapter


class RegistrationProgressTests(unittest.TestCase):
    def test_public_batch_config_strips_all_credentials(self):
        secrets = {
            "yescaptcha_key": "yes-secret",
            "moemail_api_key": "moe-secret",
            "api_key": "generic-secret",
            "yyds_api_key": "yyds-secret",
            "gptmail_api_key": "gpt-secret",
            "cfmail_api_key": "cf-secret",
            "proxy_username": "proxy-user",
            "proxy_password": "proxy-pass",
        }
        public = adapter._public_reg_config(
            {
                **secrets,
                "proxy": "http://uri-user:uri-pass@proxy.example:8080",
                "concurrency": 3,
            }
        )

        for key, value in secrets.items():
            self.assertNotIn(key, public)
            self.assertNotIn(value, repr(public))
        self.assertEqual(public["proxy"], "")
        self.assertTrue(public["proxy_set"])
        self.assertEqual(public["proxy_count"], 1)
        self.assertNotIn("uri-user", repr(public))
        self.assertNotIn("uri-pass", repr(public))
        self.assertEqual(public["concurrency"], 3)

    def test_managed_proxy_session_lease_is_released_exactly_once(self):
        endpoint = "http://127.0.0.1:23456"
        receiver = object()
        with mock.patch(
            "grok2api.upstream.proxy_nodes.is_managed_proxy_endpoint",
            return_value=True,
        ), mock.patch(
            "grok2api.upstream.proxy_nodes.retain_managed_proxy_endpoint",
            return_value=True,
        ) as retain, mock.patch(
            "grok2api.upstream.proxy_nodes.release_managed_proxy_endpoint",
            return_value=True,
        ) as release, mock.patch.object(
            adapter,
            "_make_email_receiver",
            return_value=("lease@example.invalid", receiver),
        ), mock.patch.object(adapter, "_reg_redis", return_value=False):
            prepared = adapter._prepare_registration_session(
                captcha_provider="local",
                captcha_endpoint="http://127.0.0.1:5072",
                yescaptcha_key="local",
                proxy=endpoint,
            )
            self.assertTrue(prepared["ok"])
            sid = str(prepared["id"])
            try:
                with adapter._lock:
                    self.assertEqual(
                        adapter._sessions[sid]["_managed_proxy_lease"], endpoint
                    )
                    stale_snapshot = adapter._sessions[sid]
                    # Redis/admin refresh can replace the map object while the
                    # worker still holds its original ``sess`` reference.
                    adapter._sessions[sid] = dict(stale_snapshot)
                adapter._release_session_proxy_lease(sid, stale_snapshot)
                adapter._release_session_proxy_lease(sid, stale_snapshot)
            finally:
                with adapter._lock:
                    adapter._sessions.pop(sid, None)

        retain.assert_called_once_with(endpoint)
        release.assert_called_once_with(endpoint)

    def test_single_thread_start_failure_terminalizes_session_and_releases_lease(self):
        sid = "single-thread-start-failure"
        worker = mock.Mock()
        worker.start.side_effect = RuntimeError("thread quota")
        with adapter._lock:
            adapter._sessions[sid] = {
                "id": sid,
                "status": "queued",
                "email": "thread-fail@example.invalid",
                "password": "Aa123456!xZ",
                "_receiver": object(),
                "_managed_proxy_lease": "http://managed.invalid:1234",
            }
        try:
            with mock.patch.object(
                adapter,
                "_prepare_registration_session",
                return_value={"ok": True, "id": sid},
            ), mock.patch.object(
                adapter.threading, "Thread", return_value=worker
            ), mock.patch.object(
                adapter, "_release_session_proxy_lease"
            ) as release, mock.patch.object(
                adapter, "_mirror_reg_sess"
            ), mock.patch.object(adapter, "_record_register_task"):
                result = adapter._start_one_registration(
                    captcha_provider="local",
                    captcha_endpoint="http://127.0.0.1:5072",
                    yescaptcha_key="local",
                    proxy="http://managed.invalid:1234",
                )

            self.assertFalse(result["ok"])
            self.assertEqual(result["status"], "error")
            with adapter._lock:
                current = adapter._sessions[sid]
                self.assertEqual(current["status"], "error")
                self.assertNotIn("_receiver", current)
            release.assert_called_once_with(sid)
        finally:
            with adapter._lock:
                adapter._sessions.pop(sid, None)

    def test_batch_thread_start_failure_releases_runner_claim(self):
        bid = "batch-thread-start-failure"
        batch = {
            "id": bid,
            "status": "queued",
            "count": 2,
            "session_ids": [],
            "finished": 0,
            "ok_count": 0,
            "fail_count": 0,
            "cancel_count": 0,
        }
        failed_thread = mock.Mock()
        failed_thread.start.side_effect = RuntimeError("thread quota")
        with adapter._lock:
            adapter._batches[bid] = batch
            adapter._active_batch_runners.pop(bid, None)
        try:
            with mock.patch.object(
                adapter, "_reg_redis_configured", return_value=False
            ), mock.patch.object(
                adapter, "_reg_redis", return_value=False
            ), mock.patch.object(
                adapter,
                "_load_reg_batch",
                side_effect=lambda key: adapter._batches.get(key),
            ), mock.patch.object(
                adapter, "wait_for_local_solver", return_value={"ready": True}
            ), mock.patch.object(
                adapter, "_proxy_pool", return_value=[]
            ), mock.patch.object(
                adapter.threading, "Thread", return_value=failed_thread
            ), mock.patch.object(
                adapter, "_mirror_reg_batch"
            ), mock.patch.object(adapter, "_record_register_task"):
                result = adapter._spawn_batch_runner(
                    bid,
                    remaining=2,
                    concurrency=2,
                    stagger_ms=0,
                    captcha_provider="local",
                    captcha_endpoint="http://127.0.0.1:5072",
                    yescaptcha_key="local",
                    proxy="",
                    moemail_api_key=None,
                    moemail_base_url=None,
                    prefix=None,
                    domain=None,
                    expiry_ms=None,
                )

            self.assertFalse(result["ok"])
            with adapter._lock:
                self.assertEqual(adapter._batches[bid]["status"], "error")
                self.assertFalse(adapter._batches[bid]["runner_alive"])
                self.assertNotIn(bid, adapter._active_batch_runners)
        finally:
            with adapter._lock:
                adapter._batches.pop(bid, None)
                adapter._active_batch_runners.pop(bid, None)

    def test_renew_and_executor_start_failures_terminalize_batch(self):
        class BadPool:
            def __init__(self, *_args, **_kwargs):
                pass

            def __enter__(self):
                raise RuntimeError("worker thread quota")

            def __exit__(self, *_args):
                return False

        for mode in ("renew", "executor"):
            with self.subTest(mode=mode):
                bid = f"batch-inner-start-failure-{mode}"
                batch = {
                    "id": bid,
                    "status": "queued",
                    "count": 2,
                    "session_ids": [],
                    "finished": 0,
                    "ok_count": 0,
                    "fail_count": 0,
                    "cancel_count": 0,
                }

                class InlineOuterThread:
                    made = 0

                    def __init__(self, target=None, **_kwargs):
                        type(self).made += 1
                        self.number = type(self).made
                        self.target = target

                    def start(self):
                        if self.number == 1:
                            return self.target()
                        if mode == "renew":
                            raise RuntimeError("renew thread quota")
                        return None

                with adapter._lock:
                    adapter._batches[bid] = batch
                    adapter._active_batch_runners.pop(bid, None)
                try:
                    patches = [
                        mock.patch.object(
                            adapter, "_reg_redis_configured", return_value=False
                        ),
                        mock.patch.object(adapter, "_reg_redis", return_value=False),
                        mock.patch.object(
                            adapter,
                            "_load_reg_batch",
                            side_effect=lambda key: adapter._batches.get(key),
                        ),
                        mock.patch.object(
                            adapter,
                            "wait_for_local_solver",
                            return_value={"ready": True},
                        ),
                        mock.patch.object(adapter, "_proxy_pool", return_value=[]),
                        mock.patch.object(
                            adapter.threading, "Thread", InlineOuterThread
                        ),
                        mock.patch.object(adapter, "_mirror_reg_batch"),
                        mock.patch.object(adapter, "_record_register_task"),
                    ]
                    if mode == "executor":
                        patches.append(
                            mock.patch(
                                "concurrent.futures.ThreadPoolExecutor", BadPool
                            )
                        )
                    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7]:
                        if mode == "executor":
                            with patches[8]:
                                adapter._spawn_batch_runner(
                                    bid,
                                    remaining=2,
                                    concurrency=2,
                                    stagger_ms=0,
                                    captcha_provider="local",
                                    captcha_endpoint="http://127.0.0.1:5072",
                                    yescaptcha_key="local",
                                    proxy="",
                                    moemail_api_key=None,
                                    moemail_base_url=None,
                                    prefix=None,
                                    domain=None,
                                    expiry_ms=None,
                                )
                        else:
                            adapter._spawn_batch_runner(
                                bid,
                                remaining=2,
                                concurrency=2,
                                stagger_ms=0,
                                captcha_provider="local",
                                captcha_endpoint="http://127.0.0.1:5072",
                                yescaptcha_key="local",
                                proxy="",
                                moemail_api_key=None,
                                moemail_base_url=None,
                                prefix=None,
                                domain=None,
                                expiry_ms=None,
                            )

                    with adapter._lock:
                        current = adapter._batches[bid]
                        self.assertEqual(current["status"], "error")
                        self.assertEqual(current["finished"], 0)
                        self.assertNotEqual(current["status"], "done")
                        self.assertFalse(current["runner_alive"])
                        self.assertNotIn(bid, adapter._active_batch_runners)
                finally:
                    with adapter._lock:
                        adapter._batches.pop(bid, None)
                        adapter._active_batch_runners.pop(bid, None)

    def test_async_probe_delay_is_absolute_not_repeated_per_queue_item(self):
        finished = threading.Event()
        published = 0
        published_lock = threading.Lock()

        def publish(_sid, _summaries):
            nonlocal published
            with published_lock:
                published += 1
                if published == 6:
                    finished.set()

        started = time.monotonic()
        with mock.patch.object(
            adapter, "_probe_registered_accounts", return_value=[]
        ), mock.patch.object(
            adapter, "_publish_scheduled_registration_probe", side_effect=publish
        ), mock.patch.dict(
            os.environ, {"GROK2API_REG_ASYNC_PROBE_WORKERS": "2"}, clear=False
        ):
            for index in range(6):
                result = adapter._schedule_registration_probe(
                    f"async-probe-{index}", [f"account-{index}"], 0.15
                )
                self.assertTrue(result["scheduled"])
            self.assertTrue(finished.wait(2), "async probe queue did not drain")
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.35)

    def test_async_probe_immediate_task_preempts_far_future_task(self):
        immediate_done = threading.Event()
        published: list[str] = []
        published_lock = threading.Lock()

        def publish(sid, _summaries):
            with published_lock:
                published.append(sid)
            if sid == "probe-now":
                immediate_done.set()

        with mock.patch.object(
            adapter, "_probe_registered_accounts", return_value=[]
        ), mock.patch.object(
            adapter, "_publish_scheduled_registration_probe", side_effect=publish
        ), mock.patch.dict(
            os.environ, {"GROK2API_REG_ASYNC_PROBE_WORKERS": "2"}, clear=False
        ):
            self.assertTrue(
                adapter._schedule_registration_probe(
                    "probe-in-600s", ["slow-account"], 600
                )["scheduled"]
            )
            started = time.monotonic()
            self.assertTrue(
                adapter._schedule_registration_probe(
                    "probe-now", ["fast-account"], 0
                )["scheduled"]
            )
            self.assertTrue(
                immediate_done.wait(1),
                "immediate probe was starved behind a future queue item",
            )
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertNotIn("probe-in-600s", published)

        # Remove the intentionally far-future fixture so daemon workers do not
        # retain it for the rest of this test process.
        while True:
            try:
                _due, _seq, queued_sid, _ids = (
                    adapter._registration_probe_queue.get_nowait()
                )
            except adapter.queue.Empty:
                break
            else:
                with adapter._registration_probe_workers_lock:
                    adapter._registration_probe_pending.discard(queued_sid)
                adapter._registration_probe_queue.task_done()

    def test_wait_for_local_solver_does_not_swallow_cancel(self):
        with mock.patch.object(
            adapter,
            "probe_local_solver",
            return_value={"ok": False, "ready": False, "error": "down"},
        ):
            with self.assertRaises(adapter._RegCancelled):
                adapter.wait_for_local_solver(
                    "http://127.0.0.1:5072",
                    timeout_sec=30,
                    progress=mock.Mock(
                        side_effect=adapter._RegCancelled("cancel during readiness")
                    ),
                )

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
                        "proxy": kwargs.get("proxy"),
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
                "proxy": "proxy-local",
            },
        )
        self.assertEqual(
            captured["worker-cloud"],
            {
                "api_key": "cloud-job-key",
                "endpoint": "https://captured.example.invalid/api",
                "auto_fallback_endpoint": True,
                "proxy": "proxy-cloud",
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
