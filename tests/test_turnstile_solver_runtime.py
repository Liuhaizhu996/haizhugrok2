from __future__ import annotations

import asyncio
import importlib.util
import sys
import types
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOLVER_DIR = ROOT / "turnstile-solver"


def _install_import_stubs() -> None:
    class FakeQuart:
        def __init__(self, _name):
            self.before = []
            self.after = []

        def before_serving(self, fn):
            self.before.append(fn)
            return fn

        def after_serving(self, fn):
            self.after.append(fn)
            return fn

        def route(self, *_args, **_kwargs):
            return lambda fn: fn

        def run(self, **_kwargs):
            return None

    quart = types.ModuleType("quart")
    quart.Quart = FakeQuart
    quart.request = types.SimpleNamespace(args={})
    quart.jsonify = lambda value: value
    sys.modules["quart"] = quart

    camoufox = types.ModuleType("camoufox")
    camoufox_async = types.ModuleType("camoufox.async_api")
    camoufox_async.AsyncCamoufox = object
    camoufox.async_api = camoufox_async
    sys.modules["camoufox"] = camoufox
    sys.modules["camoufox.async_api"] = camoufox_async

    patchright = types.ModuleType("patchright")
    patchright_async = types.ModuleType("patchright.async_api")
    patchright_async.async_playwright = lambda: None
    patchright.async_api = patchright_async
    sys.modules["patchright"] = patchright
    sys.modules["patchright.async_api"] = patchright_async

    rich = types.ModuleType("rich")
    rich.box = types.SimpleNamespace(ROUNDED="rounded")
    rich_console = types.ModuleType("rich.console")
    rich_panel = types.ModuleType("rich.panel")
    rich_text = types.ModuleType("rich.text")
    rich_align = types.ModuleType("rich.align")

    class Console:
        def clear(self):
            return None

        def print(self, *_args, **_kwargs):
            return None

    class Text:
        def append(self, *_args, **_kwargs):
            return None

    rich_console.Console = Console
    rich_panel.Panel = lambda *_args, **_kwargs: None
    rich_text.Text = Text
    rich_align.Align = types.SimpleNamespace(left=lambda value: value)
    sys.modules["rich"] = rich
    sys.modules["rich.console"] = rich_console
    sys.modules["rich.panel"] = rich_panel
    sys.modules["rich.text"] = rich_text
    sys.modules["rich.align"] = rich_align


def _load_solver_module():
    _install_import_stubs()
    sys.path.insert(0, str(SOLVER_DIR))
    spec = importlib.util.spec_from_file_location(
        "turnstile_api_solver_tested", SOLVER_DIR / "api_solver.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


solver_module = _load_solver_module()
db_results = sys.modules["db_results"]


class FakeBrowser:
    def __init__(self, *, connected: bool = True, fail_context: bool = False):
        self.connected = connected
        self.fail_context = fail_context
        self.closed = False
        self.context_calls = 0

    def is_connected(self):
        return self.connected

    async def new_context(self, **_kwargs):
        self.context_calls += 1
        if self.fail_context:
            raise RuntimeError("injected new_context failure")
        raise AssertionError("test did not provide a context")

    async def close(self):
        self.closed = True


class HangingContext:
    async def close(self):
        await asyncio.Event().wait()


class GatedBrowser(FakeBrowser):
    def __init__(self):
        super().__init__()
        self.close_started = asyncio.Event()
        self.allow_close = asyncio.Event()

    async def close(self):
        self.close_started.set()
        await self.allow_close.wait()
        self.closed = True


class FakeManager:
    def __init__(self):
        self.closed = False

    async def __aexit__(self, *_args):
        self.closed = True


class CancellationResistantBrowser(FakeBrowser):
    def __init__(self):
        super().__init__()
        self.close_started = asyncio.Event()
        self.close_cancelled = asyncio.Event()
        self.allow_close = asyncio.Event()

    async def close(self):
        self.close_started.set()
        while not self.allow_close.is_set():
            try:
                await self.allow_close.wait()
            except asyncio.CancelledError:
                self.close_cancelled.set()
        self.closed = True


class SolverRuntimeTests(unittest.IsolatedAsyncioTestCase):
    def make_server(self):
        server = solver_module.TurnstileAPIServer(
            headless=True,
            useragent=None,
            debug=False,
            browser_type="camoufox",
            thread=1,
            proxy_support=False,
        )
        server._pool_lock = asyncio.Lock()
        server._task_lock = asyncio.Lock()
        server.acquire_timeout_sec = 0.03
        server.close_timeout_sec = 0.02
        server.task_timeout_sec = 0.2
        return server

    async def asyncSetUp(self):
        db_results.results_db.clear()

    async def test_setup_failure_retires_slot_and_writes_terminal_result(self):
        server = self.make_server()
        browser = FakeBrowser(fail_context=True)
        item = (1, browser, {})
        server._owned_browsers = [item]
        server._pool_ready = True
        await server.browser_pool.put(item)

        await asyncio.wait_for(
            server._run_turnstile_task("setup-fail", "https://local.invalid", "key", None, None),
            timeout=1,
        )

        result = await db_results.load_result("setup-fail")
        self.assertEqual(result["value"], "CAPTCHA_FAIL")
        self.assertIn("new_context", result["error"])
        self.assertEqual(server._checked_out, 0)
        self.assertEqual(server.browser_pool.qsize(), 0)
        self.assertFalse(server._pool_ready)
        self.assertTrue(browser.closed)

    async def test_explicit_proxy_context_failure_never_retries_direct(self):
        server = self.make_server()
        browser = FakeBrowser(fail_context=True)
        item = (1, browser, {})
        server._owned_browsers = [item]
        server._pool_ready = True
        await server.browser_pool.put(item)

        await asyncio.wait_for(
            server._run_turnstile_task(
                "proxy-setup-fail",
                "https://local.invalid",
                "key",
                None,
                None,
                proxy="http://127.0.0.1:20000",
            ),
            timeout=1,
        )

        result = await db_results.load_result("proxy-setup-fail")
        self.assertEqual(result["value"], "CAPTCHA_FAIL")
        self.assertIn("proxied browser context", result["error"])
        self.assertEqual(browser.context_calls, 1)

    async def test_frozen_proxy_is_forwarded_to_turnstile_worker(self):
        server = self.make_server()
        captured = []

        async def capture(_task_id, _url, _sitekey, _action, _cdata, *, proxy=None):
            captured.append(proxy)

        server._solve_turnstile = capture
        endpoint = "http://127.0.0.1:20007"
        await server._run_turnstile_task(
            "proxy-forward", "https://local.invalid", "key", None, None, endpoint
        )
        self.assertEqual(captured, [endpoint])

    async def test_empty_pool_rebuild_ignores_callers_inflight_counter(self):
        server = self.make_server()
        server._pool_ready = True
        server._owned_browsers = [(1, FakeBrowser(), {})]
        server._in_flight = 1
        server._checked_out = 0
        calls = []

        async def fake_shutdown():
            calls.append("shutdown")
            server._owned_browsers = []
            server._pool_ready = False

        async def fake_initialize():
            calls.append("initialize")
            server._pool_ready = True

        server._shutdown_browsers = fake_shutdown
        server._initialize_browser = fake_initialize
        await asyncio.wait_for(server._ensure_pool(), timeout=0.5)
        self.assertEqual(calls, ["shutdown", "initialize"])

    async def test_eager_startup_warm_timeout_is_hard_and_rolls_back_late_init(self):
        server = self.make_server()
        server.lazy_browsers = False
        server.warm_timeout_sec = 0.02
        init_started = asyncio.Event()
        init_cancelled = asyncio.Event()
        allow_late_return = asyncio.Event()
        late_browser = FakeBrowser()

        async def cancellation_resistant_initialize():
            init_started.set()
            while not allow_late_return.is_set():
                try:
                    await allow_late_return.wait()
                except asyncio.CancelledError:
                    init_cancelled.set()
            item = (1, late_browser, {})
            server._owned_browsers = [item]
            await server.browser_pool.put(item)
            server._pool_ready = True

        server._initialize_browser = cancellation_resistant_initialize
        try:
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(server._startup(), timeout=0.5)
            await asyncio.wait_for(init_started.wait(), timeout=0.5)
            await asyncio.wait_for(init_cancelled.wait(), timeout=0.5)
            self.assertFalse(server._pool_ready)

            allow_late_return.set()

            async def rollback_finished():
                while server._warm_task is not None or not late_browser.closed:
                    await asyncio.sleep(0)

            await asyncio.wait_for(rollback_finished(), timeout=0.5)
            self.assertFalse(server._pool_ready)
            self.assertEqual(server._owned_browsers, [])
            self.assertEqual(server.browser_pool.qsize(), 0)
        finally:
            allow_late_return.set()
            await server._shutdown_server()

    async def test_acquire_timeout_converges_to_failure(self):
        server = self.make_server()
        server._pool_ready = True
        server._owned_browsers = [(1, FakeBrowser(), {})]
        server._checked_out = 1

        await asyncio.wait_for(
            server._run_turnstile_task("acquire-timeout", "https://local.invalid", "key", None, None),
            timeout=1,
        )
        result = await db_results.load_result("acquire-timeout")
        self.assertEqual(result["value"], "CAPTCHA_FAIL")
        self.assertEqual(server._in_flight, 0)

    async def test_disconnected_browser_is_not_requeued(self):
        server = self.make_server()
        browser = FakeBrowser(connected=False)
        item = (1, browser, {})
        server._owned_browsers = [item]
        server._pool_ready = True
        await server.browser_pool.put(item)

        await server._run_turnstile_task(
            "disconnected", "https://local.invalid", "key", None, None
        )
        result = await db_results.load_result("disconnected")
        self.assertEqual(result["value"], "CAPTCHA_FAIL")
        self.assertEqual(result["error"], "browser_disconnected")
        self.assertEqual(server.browser_pool.qsize(), 0)
        self.assertFalse(server._pool_ready)

    async def test_hanging_context_close_is_bounded_and_retires_slot(self):
        server = self.make_server()
        browser = FakeBrowser()
        server._owned_browsers = [(1, browser, {})]
        server._pool_ready = True
        server._checked_out = 1

        await asyncio.wait_for(
            server._release_browser_lease(
                1, browser, {}, HangingContext(), reusable=True
            ),
            timeout=0.5,
        )
        self.assertEqual(server._checked_out, 0)
        self.assertEqual(server.browser_pool.qsize(), 0)
        self.assertFalse(server._pool_ready)

    async def test_cancel_resistant_context_close_cannot_stall_lease_release(self):
        server = self.make_server()
        server.close_timeout_sec = 0.02
        browser = FakeBrowser()
        context = CancellationResistantBrowser()
        server._owned_browsers = [(1, browser, {})]
        server._pool_ready = True
        server._checked_out = 1

        await asyncio.wait_for(
            server._release_browser_lease(
                1, browser, {}, context, reusable=True
            ),
            timeout=0.5,
        )
        await asyncio.wait_for(context.close_cancelled.wait(), timeout=0.5)
        self.assertEqual(server._checked_out, 0)
        self.assertFalse(server._pool_ready)
        self.assertTrue(browser.closed)

        context.allow_close.set()

        async def context_finished():
            while not context.closed:
                await asyncio.sleep(0)

        await asyncio.wait_for(context_finished(), timeout=0.5)

    async def test_old_slot_cleanup_cannot_close_rebuilt_slot_manager(self):
        server = self.make_server()
        server.close_timeout_sec = 1
        old_browser = GatedBrowser()
        old_manager = FakeManager()
        new_browser = FakeBrowser()
        new_manager = FakeManager()
        server._owned_browsers = [(1, old_browser, {})]
        server._camoufox_managers[1] = old_manager
        server._pool_ready = True
        server._checked_out = 1

        async def fake_initialize():
            server._camoufox_managers[1] = new_manager
            server._owned_browsers = [(1, new_browser, {})]
            await server.browser_pool.put((1, new_browser, {}))
            server._pool_ready = True

        server._initialize_browser = fake_initialize

        retiring = asyncio.create_task(
            server._release_browser_lease(
                1, old_browser, {}, None, reusable=False
            )
        )
        await asyncio.wait_for(old_browser.close_started.wait(), timeout=0.5)
        await asyncio.wait_for(server._ensure_pool(), timeout=0.5)
        old_browser.allow_close.set()
        await asyncio.wait_for(retiring, timeout=0.5)

        self.assertTrue(old_manager.closed)
        self.assertIs(server._camoufox_managers.get(1), new_manager)
        self.assertFalse(new_manager.closed)
        self.assertEqual(server._owned_browsers, [(1, new_browser, {})])
        self.assertEqual(server.browser_pool.qsize(), 1)
        self.assertTrue(server._pool_ready)

    async def test_detached_old_lease_cannot_reenter_rebuilt_pool(self):
        server = self.make_server()
        old_browser = FakeBrowser()
        new_browser = FakeBrowser()
        new_manager = FakeManager()
        server._owned_browsers = [(1, new_browser, {})]
        server._camoufox_managers[1] = new_manager
        server._pool_ready = True
        server._checked_out = 1

        await server._release_browser_lease(
            1, old_browser, {}, None, reusable=True
        )

        self.assertTrue(old_browser.closed)
        self.assertEqual(server.browser_pool.qsize(), 0)
        self.assertEqual(server._owned_browsers, [(1, new_browser, {})])
        self.assertIs(server._camoufox_managers.get(1), new_manager)
        self.assertFalse(new_manager.closed)
        self.assertTrue(server._pool_ready)

    async def test_task_timeout_does_not_overwrite_persisted_success(self):
        server = self.make_server()
        server.task_timeout_sec = 0.02

        async def solved_then_slow_cleanup(task_id, *_args):
            await db_results.save_result(
                task_id, "turnstile", {"value": "valid-token"}
            )
            await asyncio.Event().wait()

        server._solve_turnstile = solved_then_slow_cleanup
        await asyncio.wait_for(
            server._run_turnstile_task(
                "success-before-timeout", "https://local.invalid", "key", None, None
            ),
            timeout=0.5,
        )

        result = await db_results.load_result("success-before-timeout")
        self.assertEqual(result["value"], "valid-token")

    async def test_task_cancel_does_not_overwrite_persisted_success(self):
        server = self.make_server()
        saved = asyncio.Event()

        async def solved_then_slow_cleanup(task_id, *_args):
            await db_results.save_result(
                task_id, "turnstile", {"value": "valid-token"}
            )
            saved.set()
            await asyncio.Event().wait()

        server._solve_turnstile = solved_then_slow_cleanup
        task = asyncio.create_task(
            server._run_turnstile_task(
                "success-before-cancel", "https://local.invalid", "key", None, None
            )
        )
        await asyncio.wait_for(saved.wait(), timeout=0.5)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

        result = await db_results.load_result("success-before-cancel")
        self.assertEqual(result["value"], "valid-token")

    async def test_force_reclaim_freezes_admission_during_task_cancellation(self):
        server = self.make_server()
        cancellation_started = asyncio.Event()
        allow_cancel = asyncio.Event()

        async def slow_cancel():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancellation_started.set()
                await allow_cancel.wait()

        active = asyncio.create_task(slow_cancel())
        server._tasks[active] = ("active", asyncio.get_running_loop().time())
        active.add_done_callback(server._on_task_done)
        solver_module.request.args = {"force": "1"}
        reclaiming = asyncio.create_task(server.reclaim())
        try:
            await asyncio.wait_for(cancellation_started.wait(), timeout=0.5)
            task_id, error = await server._enqueue_turnstile(
                "https://local.invalid", "key"
            )
            self.assertIsNone(task_id)
            self.assertEqual(error["errorCode"], "ERROR_NO_SLOT_AVAILABLE")
            self.assertIn("maintenance", error["errorDescription"].lower())
        finally:
            allow_cancel.set()
            await asyncio.wait_for(reclaiming, timeout=0.5)
            solver_module.request.args = {}
        self.assertFalse(server._maintenance)

    async def test_cancelled_shutdown_keeps_detached_cleanup_alive(self):
        server = self.make_server()
        server.close_timeout_sec = 1
        browser = GatedBrowser()
        manager = FakeManager()
        item = (1, browser, {})
        server._owned_browsers = [item]
        server._camoufox_managers[1] = manager
        server._pool_ready = True
        await server.browser_pool.put(item)

        shutdown = asyncio.create_task(server._shutdown_browsers())
        await asyncio.wait_for(browser.close_started.wait(), timeout=0.5)
        shutdown.cancel()
        await asyncio.gather(shutdown, return_exceptions=True)

        self.assertFalse(server._pool_ready)
        self.assertEqual(server._owned_browsers, [])
        self.assertEqual(server.browser_pool.qsize(), 0)
        browser.allow_close.set()

        async def cleanup_finished():
            while not manager.closed:
                await asyncio.sleep(0)

        await asyncio.wait_for(cleanup_finished(), timeout=0.5)
        self.assertTrue(browser.closed)
        self.assertTrue(manager.closed)

    async def test_cancelled_retire_keeps_detached_manager_cleanup_alive(self):
        server = self.make_server()
        server.close_timeout_sec = 1
        browser = GatedBrowser()
        manager = FakeManager()
        server._owned_browsers = [(1, browser, {})]
        server._camoufox_managers[1] = manager
        server._pool_ready = True
        server._checked_out = 1

        retiring = asyncio.create_task(
            server._release_browser_lease(
                1, browser, {}, None, reusable=False
            )
        )
        await asyncio.wait_for(browser.close_started.wait(), timeout=0.5)
        retiring.cancel()
        await asyncio.gather(retiring, return_exceptions=True)
        browser.allow_close.set()

        async def cleanup_finished():
            while not manager.closed:
                await asyncio.sleep(0)

        await asyncio.wait_for(cleanup_finished(), timeout=0.5)
        self.assertTrue(browser.closed)
        self.assertTrue(manager.closed)
        self.assertNotIn(1, server._camoufox_managers)
        self.assertEqual(server._owned_browsers, [])

    async def test_shutdown_does_not_wait_forever_for_cancel_resistant_close(self):
        server = self.make_server()
        server.close_timeout_sec = 0.02
        browser = CancellationResistantBrowser()
        item = (1, browser, {})
        server._owned_browsers = [item]
        server._pool_ready = True
        await server.browser_pool.put(item)

        await asyncio.wait_for(server._shutdown_browsers(), timeout=0.5)
        await asyncio.wait_for(browser.close_cancelled.wait(), timeout=0.5)
        self.assertFalse(server._pool_ready)
        self.assertEqual(server._owned_browsers, [])
        self.assertEqual(server.browser_pool.qsize(), 0)

        browser.allow_close.set()

        async def close_finished():
            while not browser.closed:
                await asyncio.sleep(0)

        await asyncio.wait_for(close_finished(), timeout=0.5)

    async def test_full_admission_queue_fails_fast(self):
        server = self.make_server()
        server.max_pending = 1
        blocker = asyncio.create_task(asyncio.Event().wait())
        server._tasks[blocker] = ("busy", asyncio.get_running_loop().time())
        try:
            task_id, error = await server._enqueue_turnstile(
                "https://local.invalid", "key"
            )
            self.assertIsNone(task_id)
            self.assertEqual(error["errorCode"], "ERROR_NO_SLOT_AVAILABLE")
        finally:
            blocker.cancel()
            await asyncio.gather(blocker, return_exceptions=True)
            server._tasks.clear()


class ResultStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_terminal_update_preserves_creation_time_and_cleanup_works(self):
        db_results.results_db.clear()
        old = 1.0
        await db_results.save_result(
            "old-task", "turnstile", {"status": "CAPTCHA_NOT_READY", "createTime": old}
        )
        await db_results.save_result(
            "old-task", "turnstile", {"value": "CAPTCHA_FAIL", "error": "test"}
        )
        self.assertEqual(db_results.results_db["old-task"]["createTime"], old)
        deleted = await db_results.cleanup_old_results(days_old=1)
        self.assertEqual(deleted, 1)
        self.assertNotIn("old-task", db_results.results_db)


if __name__ == "__main__":
    unittest.main()
