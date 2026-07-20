import os
import sys
import time
import uuid
import random
import logging
import asyncio
from typing import Optional, Union
from urllib.parse import unquote, urlsplit
import argparse
from quart import Quart, request, jsonify
from camoufox.async_api import AsyncCamoufox
from patchright.async_api import async_playwright
from db_results import (
    init_db,
    save_result,
    save_failure_if_pending,
    load_result,
    cleanup_old_results,
)
from browser_configs import browser_config
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.align import Align
from rich import box


def _env_float(name: str, default: float, minimum: float, maximum: float) -> float:
    """Read a bounded float without letting a bad env value break startup."""
    try:
        value = float(os.getenv(name, str(default)) or default)
    except (TypeError, ValueError):
        value = float(default)
    return max(float(minimum), min(float(maximum), value))


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a bounded integer without letting a bad env value break startup."""
    try:
        value = int(os.getenv(name, str(default)) or default)
    except (TypeError, ValueError):
        value = int(default)
    return max(int(minimum), min(int(maximum), value))


def _redact_proxy(value: Optional[str]) -> str:
    raw = (value or "").strip()
    if not raw:
        return "direct"
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or "?"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        auth = "***@" if parsed.username or parsed.password else ""
        return f"{parsed.scheme}://{auth}{host}{port}"
    except Exception:
        return "proxy://***"



COLORS = {
    'MAGENTA': '\033[35m',
    'BLUE': '\033[34m',
    'GREEN': '\033[32m',
    'YELLOW': '\033[33m',
    'RED': '\033[31m',
    'RESET': '\033[0m',
}


class CustomLogger(logging.Logger):
    @staticmethod
    def format_message(level, color, message):
        timestamp = time.strftime('%H:%M:%S')
        return f"[{timestamp}] [{COLORS.get(color)}{level}{COLORS.get('RESET')}] -> {message}"

    def debug(self, message, *args, **kwargs):
        super().debug(self.format_message('DEBUG', 'MAGENTA', message), *args, **kwargs)

    def info(self, message, *args, **kwargs):
        super().info(self.format_message('INFO', 'BLUE', message), *args, **kwargs)

    def success(self, message, *args, **kwargs):
        super().info(self.format_message('SUCCESS', 'GREEN', message), *args, **kwargs)

    def warning(self, message, *args, **kwargs):
        super().warning(self.format_message('WARNING', 'YELLOW', message), *args, **kwargs)

    def error(self, message, *args, **kwargs):
        super().error(self.format_message('ERROR', 'RED', message), *args, **kwargs)


logging.setLoggerClass(CustomLogger)
logger: CustomLogger = logging.getLogger("TurnstileAPIServer")  # type: ignore
logger.setLevel(logging.DEBUG)
handler = logging.StreamHandler(sys.stdout)
logger.addHandler(handler)


class TurnstileAPIServer:

    def __init__(self, headless: bool, useragent: Optional[str], debug: bool, browser_type: str, thread: int, proxy_support: bool, use_random_config: bool = False, browser_name: Optional[str] = None, browser_version: Optional[str] = None):
        self.app = Quart(__name__)
        self.debug = debug
        self.browser_type = browser_type
        self.headless = headless
        self.thread_count = max(1, int(thread or 1))
        self.proxy_support = proxy_support
        # A bounded queue catches duplicate returns instead of silently growing.
        self.browser_pool = asyncio.Queue(maxsize=self.thread_count)
        self.use_random_config = use_random_config
        self.browser_name = browser_name
        self.browser_version = browser_version
        self.console = Console()

        # Lazy pool: do not keep Camoufox/Chromium warm while idle.
        # TURNSTILE_LAZY=1 (default) starts browsers on first solve request.
        # TURNSTILE_IDLE_SEC (default 180) reclaims the pool after quiet period.
        lazy_raw = (os.getenv("TURNSTILE_LAZY", "1") or "1").strip().lower()
        self.lazy_browsers = lazy_raw not in ("0", "false", "no", "off")
        try:
            self.idle_sec = float(os.getenv("TURNSTILE_IDLE_SEC", "180") or 180)
        except (TypeError, ValueError):
            self.idle_sec = 180.0
        if self.idle_sec < 0:
            self.idle_sec = 0.0
        self._pool_ready = False
        self._pool_lock: Optional[asyncio.Lock] = None
        self._task_lock: Optional[asyncio.Lock] = None
        self._owned_browsers: list = []
        self._playwright = None
        # AsyncCamoufox.start() is a context-manager entry. Reusing one manager
        # for multiple starts overwrites its connection and leaks all earlier
        # drivers, so each slot owns exactly one manager.
        self._camoufox_managers: dict[int, object] = {}
        self._last_used = 0.0
        self._idle_task: Optional[asyncio.Task] = None
        self._cleanup_task: Optional[asyncio.Task] = None
        self._warm_task: Optional[asyncio.Task] = None
        self._resource_cleanup_tasks: set[asyncio.Future] = set()
        self._in_flight = 0
        self._checked_out = 0
        self._tasks: dict[asyncio.Task, tuple[str, float]] = {}
        self._maintenance = False
        self._last_error: Optional[str] = None
        self._timeouts = 0
        self._pool_rebuilds = 0
        self._degraded = False

        self.task_timeout_sec = _env_float(
            "TURNSTILE_TASK_TIMEOUT_SEC", 90.0, 15.0, 600.0
        )
        self.acquire_timeout_sec = _env_float(
            "TURNSTILE_BROWSER_ACQUIRE_TIMEOUT_SEC", 45.0, 1.0, 300.0
        )
        self.warm_timeout_sec = _env_float(
            "TURNSTILE_POOL_WARM_TIMEOUT_SEC", 90.0, 5.0, 600.0
        )
        self.close_timeout_sec = _env_float(
            "TURNSTILE_CONTEXT_CLOSE_TIMEOUT_SEC", 5.0, 0.5, 30.0
        )
        self.max_pending = _env_int(
            "TURNSTILE_MAX_PENDING",
            max(self.thread_count + 1, self.thread_count * 2),
            self.thread_count,
            256,
        )

        # Initialize useragent and sec_ch_ua attributes
        self.useragent = useragent
        self.sec_ch_ua = None


        if self.browser_type in ['chromium', 'chrome', 'msedge']:
            if browser_name and browser_version:
                config = browser_config.get_browser_config(browser_name, browser_version)
                if config:
                    useragent, sec_ch_ua = config
                    self.useragent = useragent
                    self.sec_ch_ua = sec_ch_ua
            elif useragent:
                self.useragent = useragent
            else:
                browser, version, useragent, sec_ch_ua = browser_config.get_random_browser_config(self.browser_type)
                self.browser_name = browser
                self.browser_version = version
                self.useragent = useragent
                self.sec_ch_ua = sec_ch_ua

        self.browser_args = []
        if self.useragent:
            self.browser_args.append(f"--user-agent={self.useragent}")

        self._setup_routes()

    def display_welcome(self):
        """Displays welcome screen with logo."""
        self.console.clear()
        
        combined_text = Text()
        combined_text.append("\n📢 Channel: ", style="bold white")
        combined_text.append("https://t.me/D3_vin", style="cyan")
        combined_text.append("\n💬 Chat: ", style="bold white")
        combined_text.append("https://t.me/D3vin_chat", style="cyan")
        combined_text.append("\n📁 GitHub: ", style="bold white")
        combined_text.append("https://github.com/D3-vin", style="cyan")
        combined_text.append("\n📁 Version: ", style="bold white")
        combined_text.append("1.2a", style="green")
        combined_text.append("\n")

        info_panel = Panel(
            Align.left(combined_text),
            title="[bold blue]Turnstile Solver[/bold blue]",
            subtitle="[bold magenta]Dev by D3vin[/bold magenta]",
            box=box.ROUNDED,
            border_style="bright_blue",
            padding=(0, 1),
            width=50
        )

        self.console.print(info_panel)
        self.console.print()




    def _setup_routes(self) -> None:
        """Set up the application routes."""
        self.app.before_serving(self._startup)
        self.app.after_serving(self._shutdown_server)
        self.app.route('/turnstile', methods=['GET'])(self.process_turnstile)
        self.app.route('/result', methods=['GET'])(self.get_result)
        # YesCaptcha / CapSolver 兼容协议
        self.app.route('/createTask', methods=['POST'])(self.create_task)
        self.app.route('/getTaskResult', methods=['POST'])(self.get_task_result)
        # Memory/ops helpers
        self.app.route('/health', methods=['GET'])(self.health)
        self.app.route('/reclaim', methods=['POST', 'GET'])(self.reclaim)
        self.app.route('/')(self.index)
        

    async def _startup(self) -> None:
        """Boot HTTP + DB; optionally warm browsers (or wait for first task)."""
        self.display_welcome()
        self._pool_lock = asyncio.Lock()
        self._task_lock = asyncio.Lock()
        try:
            await init_db()
            # Periodic result cleanup (independent of browsers)
            self._cleanup_task = asyncio.create_task(self._periodic_cleanup())

            if self.lazy_browsers:
                logger.info(
                    f"Lazy browser mode ON — pool starts on first captcha "
                    f"(thread={self.thread_count}, idle_reclaim={self.idle_sec:.0f}s)"
                )
                if self.idle_sec > 0:
                    self._idle_task = asyncio.create_task(self._idle_reaper())
            else:
                logger.info("Starting browser initialization (eager)")
                await self._warm_pool_bounded()
                self._last_used = time.time()
                if self.idle_sec > 0:
                    self._idle_task = asyncio.create_task(self._idle_reaper())
        except Exception as e:
            logger.error(f"Failed to start turnstile solver: {str(e)}")
            raise

    async def _shutdown_server(self) -> None:
        """Cancel background work and close every owned browser on app stop."""
        if self._task_lock is None:
            self._task_lock = asyncio.Lock()
        async with self._task_lock:
            self._maintenance = True
        background = [self._idle_task, self._cleanup_task, self._warm_task]
        for task in list(self._tasks):
            task.cancel()
            background.append(task)
        for task in background:
            if task is not None and not task.done():
                task.cancel()
        pending_background = [task for task in background if task is not None]
        if pending_background:
            _done, pending = await asyncio.wait(
                pending_background,
                timeout=max(1.0, self.close_timeout_sec * 4.0),
            )
            if pending:
                logger.warning(
                    f"Shutdown detached {len(pending)} cancellation-resistant task(s)"
                )
        self._tasks.clear()
        if self._pool_lock is None:
            self._pool_lock = asyncio.Lock()
        async with self._pool_lock:
            await self._shutdown_browsers()

    async def _initialize_browser(self) -> None:
        """Initialize the browser and create the page pool."""
        # Drain any leftover entries before rebuilding.
        self._pool_ready = False
        await self._drain_pool_discard()

        playwright = None

        if self.browser_type in ['chromium', 'chrome', 'msedge']:
            playwright = await async_playwright().start()
            self._playwright = playwright

        browser_configs = []
        for _ in range(self.thread_count):
            if self.browser_type in ['chromium', 'chrome', 'msedge']:
                if self.use_random_config:
                    browser, version, useragent, sec_ch_ua = browser_config.get_random_browser_config(self.browser_type)
                elif self.browser_name and self.browser_version:
                    config = browser_config.get_browser_config(self.browser_name, self.browser_version)
                    if config:
                        useragent, sec_ch_ua = config
                        browser = self.browser_name
                        version = self.browser_version
                    else:
                        browser, version, useragent, sec_ch_ua = browser_config.get_random_browser_config(self.browser_type)
                else:
                    browser = getattr(self, 'browser_name', 'custom')
                    version = getattr(self, 'browser_version', 'custom')
                    useragent = self.useragent
                    sec_ch_ua = getattr(self, 'sec_ch_ua', '')
            else:
                # Для camoufox и других браузеров используем значения по умолчанию
                browser = self.browser_type
                version = 'custom'
                useragent = self.useragent
                sec_ch_ua = getattr(self, 'sec_ch_ua', '')


            browser_configs.append({
                'browser_name': browser,
                'browser_version': version,
                'useragent': useragent,
                'sec_ch_ua': sec_ch_ua
            })

        owned = []
        # Publish the list immediately so a cancelled/failed partial warm-up can
        # be reclaimed on the next attempt.
        self._owned_browsers = owned
        for i in range(self.thread_count):
            slot = i + 1
            config = browser_configs[i]

            browser_args = [
                "--window-position=0,0",
                "--force-device-scale-factor=1"
            ]
            if config['useragent']:
                browser_args.append(f"--user-agent={config['useragent']}")

            browser = None
            if self.browser_type in ['chromium', 'chrome', 'msedge'] and playwright:
                browser = await playwright.chromium.launch(
                    channel=self.browser_type,
                    headless=self.headless,
                    args=browser_args
                )
            elif self.browser_type == "camoufox":
                manager = AsyncCamoufox(headless=self.headless)
                self._camoufox_managers[slot] = manager
                browser = await manager.start()

            if browser:
                item = (slot, browser, config)
                owned.append(item)
                await self.browser_pool.put(item)

            if self.debug:
                logger.info(f"Browser {i + 1} initialized successfully with {config['browser_name']} {config['browser_version']}")

        if not owned:
            raise RuntimeError("browser pool warm-up produced no usable browsers")
        self._pool_ready = True
        self._degraded = False
        self._pool_rebuilds += 1
        self._last_used = time.time()
        logger.info(f"Browser pool initialized with {self.browser_pool.qsize()} browsers")

        if self.use_random_config:
            logger.info(f"Each browser in pool received random configuration")
        elif self.browser_name and self.browser_version:
            logger.info(f"All browsers using configuration: {self.browser_name} {self.browser_version}")
        else:
            logger.info("Using custom configuration")

        if self.debug:
            for i, config in enumerate(browser_configs):
                logger.debug(f"Browser {i+1} config: {config['browser_name']} {config['browser_version']}")
                logger.debug(f"Browser {i+1} User-Agent: {config['useragent']}")
                logger.debug(f"Browser {i+1} Sec-CH-UA: {config['sec_ch_ua']}")

    def _drain_pool_discard_nowait(self) -> None:
        """Synchronously empty the queue while pool state is being detached."""
        while True:
            try:
                self.browser_pool.get_nowait()
            except asyncio.QueueEmpty:
                break
            except Exception:
                break

    async def _drain_pool_discard(self) -> None:
        """Empty the asyncio queue without closing browsers (caller closes)."""
        self._drain_pool_discard_nowait()

    def _track_resource_cleanup(self, task: asyncio.Future) -> None:
        """Keep detached cleanup alive and always consume its exception."""
        self._resource_cleanup_tasks.add(task)

        def done_callback(done: asyncio.Future) -> None:
            self._resource_cleanup_tasks.discard(done)
            try:
                done.exception()
            except (asyncio.CancelledError, Exception):
                pass

        task.add_done_callback(done_callback)

    async def _close_maybe_async(self, obj, *method_names: str, label: str = "resource") -> bool:
        """Best-effort close helper with a hard caller-side deadline."""
        if obj is None:
            return False
        for meth_name in method_names:
            meth = getattr(obj, meth_name, None)
            if meth is None:
                continue
            try:
                if meth_name == "__aexit__":
                    result = meth(None, None, None)
                else:
                    result = meth()
                if asyncio.isfuture(result) or asyncio.iscoroutine(result):
                    close_task = asyncio.ensure_future(result)
                    self._track_resource_cleanup(close_task)
                    try:
                        done, _pending = await asyncio.wait(
                            {close_task}, timeout=self.close_timeout_sec
                        )
                    except asyncio.CancelledError:
                        close_task.cancel()
                        raise
                    if close_task not in done:
                        close_task.cancel()
                        if self.debug:
                            logger.warning(f"{label}: {meth_name} timed out")
                        return False
                    if close_task.cancelled():
                        if self.debug:
                            logger.warning(f"{label}: {meth_name} cancelled itself")
                        return False
                    close_task.result()
                logger.debug(f"{label}: {meth_name} ok")
                return True
            except Exception as e:
                if self.debug:
                    logger.warning(f"{label}: {meth_name} failed: {e}")
        return False

    def _kill_process_tree(self, proc) -> None:
        """Force-kill a browser child process tree (Camoufox/Chromium leftovers)."""
        if proc is None:
            return
        pid = getattr(proc, "pid", None)
        if not pid:
            return
        try:
            import signal
            import os as _os

            # Only signal a separate child process group. Playwright commonly
            # shares our process group; killpg() there would kill the service.
            try:
                pgid = _os.getpgid(int(pid))
                own_pgid = _os.getpgrp()
                if pgid and pgid != own_pgid:
                    _os.killpg(pgid, signal.SIGTERM)
                else:
                    _os.kill(int(pid), signal.SIGTERM)
            except Exception:
                try:
                    _os.kill(int(pid), signal.SIGTERM)
                except Exception:
                    pass
            try:
                # Give it a moment, then hard kill.
                time.sleep(0.05)
                try:
                    pgid = _os.getpgid(int(pid))
                    own_pgid = _os.getpgrp()
                    if pgid and pgid != own_pgid:
                        _os.killpg(pgid, signal.SIGKILL)
                    else:
                        _os.kill(int(pid), signal.SIGKILL)
                except Exception:
                    try:
                        _os.kill(int(pid), signal.SIGKILL)
                    except Exception:
                        pass
            except Exception:
                pass
        except Exception as e:
            if self.debug:
                logger.warning(f"kill process tree pid={pid} failed: {e}")

    async def _force_kill_browser(self, browser, index: int | None = None) -> None:
        """Hard cleanup for browsers that ignore close()/aclose()."""
        label = f"Browser {index}" if index is not None else "Browser"
        # Playwright-style browser process
        for attr in ("process", "_process"):
            proc = getattr(browser, attr, None)
            if proc is not None:
                self._kill_process_tree(proc)
                if self.debug:
                    logger.debug(f"{label}: force-killed via {attr}")
                return
        # Nested browser objects (some wrappers)
        for attr in ("browser", "_browser", "impl_obj", "_impl_obj"):
            nested = getattr(browser, attr, None)
            if nested is None or nested is browser:
                continue
            for nested_attr in ("process", "_process"):
                proc = getattr(nested, nested_attr, None)
                if proc is not None:
                    self._kill_process_tree(proc)
                    if self.debug:
                        logger.debug(f"{label}: force-killed nested {attr}.{nested_attr}")
                    return

    async def _retire_browser_slot(self, index: int, browser, reason: str) -> None:
        """Remove one broken slot and release its per-slot driver manager."""
        self._last_error = str(reason or "browser slot retired")[:500]
        self._degraded = True

        # Detach this exact generation before the first await. A replacement
        # pool may reuse ``index`` while the old browser is still closing; an
        # index-only pop after that await would close the replacement manager
        # and leave a connected-looking poison browser in the queue.
        owned = list(self._owned_browsers or [])
        owns_generation = any(
            item[0] == index and item[1] is browser for item in owned
        )
        manager = None
        if owns_generation:
            self._owned_browsers = [
                item
                for item in owned
                if not (item[0] == index and item[1] is browser)
            ]
            manager = self._camoufox_managers.get(index)
            if manager is not None and self._camoufox_managers.get(index) is manager:
                self._camoufox_managers.pop(index, None)
            self._pool_ready = bool(self._owned_browsers)

        cleanup_task = asyncio.create_task(
            self._close_retired_slot_resources(index, browser, manager, reason)
        )
        self._track_resource_cleanup(cleanup_task)
        await asyncio.shield(cleanup_task)

    async def _close_retired_slot_resources(
        self, index: int, browser, manager, reason: str
    ) -> None:
        """Finish one detached slot cleanup even if its solve task is cancelled."""
        closed = await self._close_maybe_async(
            browser, "close", "aclose", label=f"Browser {index}"
        )
        if not closed:
            await self._force_kill_browser(browser, index=index)
        if manager is not None:
            await self._close_maybe_async(
                manager,
                "aclose",
                "close",
                "__aexit__",
                label=f"Camoufox {index}",
            )
        logger.warning(f"Browser {index} retired: {reason}")

    async def _release_browser_lease(
        self,
        index: int,
        browser,
        browser_config: dict,
        context,
        *,
        reusable: bool,
    ) -> None:
        """Bound cleanup and either return a healthy slot or retire it."""
        healthy = bool(reusable)
        if context is not None:
            context_closed = await self._close_maybe_async(
                context, "close", label=f"Context {index}"
            )
            if not context_closed:
                healthy = False
                self._last_error = f"context close failed for slot {index}"
                logger.warning(self._last_error)
        try:
            if hasattr(browser, "is_connected") and not browser.is_connected():
                healthy = False
        except Exception:
            healthy = False

        try:
            owns_generation = any(
                item[0] == index and item[1] is browser
                for item in (self._owned_browsers or [])
            )
            if healthy and self._pool_ready and owns_generation:
                self.browser_pool.put_nowait((index, browser, browser_config))
                if self.debug:
                    logger.debug(f"Browser {index}: returned to pool")
            else:
                await self._retire_browser_slot(
                    index, browser, self._last_error or "browser disconnected"
                )
        except asyncio.QueueFull:
            await self._retire_browser_slot(index, browser, "duplicate/full pool return")
        finally:
            self._checked_out = max(0, self._checked_out - 1)

    async def _close_browser_snapshot(self, items, managers, playwright) -> None:
        """Close one detached pool generation without touching live pool state."""
        for index, browser, _config in items:
            closed = await self._close_maybe_async(
                browser, "close", "aclose", label=f"Browser {index}"
            )
            if not closed:
                await self._force_kill_browser(browser, index=index)
            manager = managers.pop(index, None)
            if manager is not None:
                await self._close_maybe_async(
                    manager,
                    "aclose",
                    "close",
                    "__aexit__",
                    label=f"Camoufox {index}",
                )
            if self.debug:
                logger.debug(f"Browser {index}: closed")

        if playwright is not None:
            await self._close_maybe_async(
                playwright, "stop", label="Playwright"
            )

        # Also close managers whose browser failed before it entered `owned`.
        for index, manager in managers.items():
            await self._close_maybe_async(
                manager,
                "aclose",
                "close",
                "__aexit__",
                label=f"Camoufox {index}",
            )

        logger.info("Detached browser pool cleanup finished")

    async def _shutdown_browsers(self) -> None:
        """Detach a pool generation and let shielded bounded cleanup finish."""
        # No await is allowed before the cleanup task owns these references.
        items = list(self._owned_browsers or [])
        managers = dict(self._camoufox_managers)
        playwright = self._playwright
        self._owned_browsers = []
        self._camoufox_managers.clear()
        self._playwright = None
        self._drain_pool_discard_nowait()

        self._pool_ready = False
        self._degraded = False
        # Keep last_used as historical activity; do not bump it here or reclaim loops thrash.
        logger.info("Browser pool reclaimed (idle / rebuild)")

        cleanup_task = asyncio.create_task(
            self._close_browser_snapshot(items, managers, playwright)
        )
        self._track_resource_cleanup(cleanup_task)
        await asyncio.shield(cleanup_task)

    def _on_warm_done(self, task: asyncio.Task) -> None:
        """Release the shared warm generation and consume its exception."""
        if self._warm_task is task:
            self._warm_task = None
        try:
            task.exception()
        except (asyncio.CancelledError, Exception):
            pass

    async def _rebuild_pool_generation(self) -> None:
        """Own one complete shutdown + initialize generation."""
        try:
            if (
                self._pool_ready
                or self._owned_browsers
                or self._playwright
                or self._camoufox_managers
            ):
                await self._shutdown_browsers()
            await self._initialize_browser()
            # A browser launcher may suppress CancelledError. Never publish that
            # late generation after its caller already observed a warm timeout.
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise asyncio.CancelledError
        except BaseException:
            try:
                await self._shutdown_browsers()
            except BaseException as cleanup_exc:
                logger.warning(f"Warm-up rollback cleanup failed: {cleanup_exc}")
            raise

    async def _warm_pool_bounded(self) -> None:
        """Wait a bounded time for the one shared pool warm generation."""
        task = self._warm_task
        if task is None or task.done():
            task = asyncio.create_task(self._rebuild_pool_generation())
            self._warm_task = task
            task.add_done_callback(self._on_warm_done)

        try:
            done, _pending = await asyncio.wait(
                {task}, timeout=self.warm_timeout_sec
            )
        except asyncio.CancelledError:
            task.cancel()
            raise
        if task not in done:
            task.cancel()
            raise asyncio.TimeoutError(
                f"browser pool warm-up exceeded {self.warm_timeout_sec:.1f}s"
            )
        if task.cancelled():
            raise RuntimeError("browser pool warm-up was cancelled")
        task.result()

    async def _ensure_pool(self) -> None:
        """Make sure the browser pool is warm before solving."""
        self._last_used = time.time()
        warming = self._warm_task is not None and not self._warm_task.done()
        if self._pool_ready and self.browser_pool.qsize() > 0 and not warming:
            return
        if self._pool_lock is None:
            self._pool_lock = asyncio.Lock()
        async with self._pool_lock:
            self._last_used = time.time()
            warming = self._warm_task is not None and not self._warm_task.done()
            if self._pool_ready and self.browser_pool.qsize() > 0 and not warming:
                return
            # Rebuild if never ready, or all instances were dropped/disconnected.
            if (
                not warming
                and self._pool_ready
                and self.browser_pool.empty()
                and self._checked_out > 0
            ):
                # All browsers currently checked out — nothing to warm.
                return
            logger.info(
                f"Warming browser pool (thread={self.thread_count}, type={self.browser_type})"
            )
            try:
                await self._warm_pool_bounded()
            except Exception as exc:
                self._last_error = f"browser pool warm-up failed: {exc}"[:500]
                self._pool_ready = False
                raise

    async def _idle_reaper(self) -> None:
        """Close browsers after TURNSTILE_IDLE_SEC with no captcha activity."""
        # Check more frequently than idle window so reclaim is timely.
        interval = 15.0 if self.idle_sec <= 60 else min(30.0, max(10.0, self.idle_sec / 6.0))
        stuck_since = 0.0
        while True:
            try:
                await asyncio.sleep(interval)
                if self.idle_sec <= 0:
                    continue
                # Nothing warm / owned → nothing to reclaim.
                if not self._pool_ready and not self._owned_browsers:
                    stuck_since = 0.0
                    continue

                idle_for = time.time() - (self._last_used or 0.0)
                if idle_for < self.idle_sec:
                    stuck_since = 0.0
                    continue

                # Task deadlines own stuck-work recovery. Reclaiming a leased
                # browser here races its finally block and strands queue waiters.
                if self._in_flight > 0 or self._checked_out > 0:
                    if self.debug:
                        logger.debug(
                            f"Idle reaper waiting: in_flight={self._in_flight}, "
                            f"checked_out={self._checked_out}, idle={idle_for:.0f}s"
                        )
                    continue
                stuck_since = 0.0

                if self._pool_lock is None:
                    self._pool_lock = asyncio.Lock()
                async with self._pool_lock:
                    idle_for = time.time() - (self._last_used or 0.0)
                    if idle_for < self.idle_sec:
                        continue
                    if self._in_flight > 0 or self._checked_out > 0:
                        continue
                    owned_n = len(self._owned_browsers or [])
                    qsize = self.browser_pool.qsize()
                    logger.info(
                        f"No captcha for {idle_for:.0f}s — reclaiming "
                        f"queue={qsize} owned={owned_n} in_flight={self._in_flight}"
                    )
                    await self._shutdown_browsers()
                    stuck_since = 0.0
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.error(f"Idle reaper error: {e}")

    async def _periodic_cleanup(self):
        """Periodic cleanup of old results every hour"""
        while True:
            try:
                await asyncio.sleep(3600)
                deleted_count = await cleanup_old_results(days_old=7)
                if deleted_count > 0:
                    logger.info(f"Cleaned up {deleted_count} old results")
            except Exception as e:
                logger.error(f"Error during periodic cleanup: {e}")

    async def _antishadow_inject(self, page):
        await page.add_init_script("""
          (function() {
            const originalAttachShadow = Element.prototype.attachShadow;
            Element.prototype.attachShadow = function(init) {
              const shadow = originalAttachShadow.call(this, init);
              if (init.mode === 'closed') {
                window.__lastClosedShadowRoot = shadow;
              }
              return shadow;
            };
          })();
        """)



    async def _optimized_route_handler(self, route):
        """Оптимизированный обработчик маршрутов для экономии ресурсов."""
        url = route.request.url
        resource_type = route.request.resource_type

        allowed_types = {'document', 'script', 'xhr', 'fetch'}

        allowed_domains = [
            'challenges.cloudflare.com',
            'static.cloudflareinsights.com',
            'cloudflare.com'
        ]
        
        if resource_type in allowed_types:
            await route.continue_()
        elif any(domain in url for domain in allowed_domains):
            await route.continue_() 
        else:
            await route.abort()

    async def _block_rendering(self, page):
        """Блокировка рендеринга для экономии ресурсов"""
        await page.route("**/*", self._optimized_route_handler)

    async def _unblock_rendering(self, page):
        """Разблокировка рендеринга"""
        await page.unroute("**/*", self._optimized_route_handler)

    async def _find_turnstile_elements(self, page, index: int):
        """Умная проверка всех возможных Turnstile элементов"""
        selectors = [
            '.cf-turnstile',
            '[data-sitekey]',
            'iframe[src*="turnstile"]',
            'iframe[title*="widget"]',
            'div[id*="turnstile"]',
            'div[class*="turnstile"]'
        ]
        
        elements = []
        for selector in selectors:
            try:
                # Безопасная проверка count()
                try:
                    count = await page.locator(selector).count()
                except Exception:
                    # Если count() дает ошибку, пропускаем этот селектор
                    continue
                    
                if count > 0:
                    elements.append((selector, count))
                    if self.debug:
                        logger.debug(f"Browser {index}: Found {count} elements with selector '{selector}'")
            except Exception as e:
                if self.debug:
                    logger.debug(f"Browser {index}: Selector '{selector}' failed: {str(e)}")
                continue
        
        return elements

    async def _find_and_click_checkbox(self, page, index: int):
        """Найти и кликнуть по чекбоксу Turnstile CAPTCHA внутри iframe"""
        try:
            # Пробуем разные селекторы iframe с защитой от ошибок
            iframe_selectors = [
                'iframe[src*="challenges.cloudflare.com"]',
                'iframe[src*="turnstile"]',
                'iframe[title*="widget"]'
            ]
            
            iframe_locator = None
            for selector in iframe_selectors:
                try:
                    test_locator = page.locator(selector).first
                    # Безопасная проверка count для iframe
                    try:
                        iframe_count = await test_locator.count()
                    except Exception:
                        iframe_count = 0
                        
                    if iframe_count > 0:
                        iframe_locator = test_locator
                        if self.debug:
                            logger.debug(f"Browser {index}: Found Turnstile iframe with selector: {selector}")
                        break
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Browser {index}: Iframe selector '{selector}' failed: {str(e)}")
                    continue
            
            if iframe_locator:
                try:
                    # Получаем frame из iframe
                    iframe_element = await iframe_locator.element_handle()
                    frame = await iframe_element.content_frame()
                    
                    if frame:
                        # Ищем чекбокс внутри iframe
                        checkbox_selectors = [
                            'input[type="checkbox"]',
                            '.cb-lb input[type="checkbox"]',
                            'label input[type="checkbox"]'
                        ]
                        
                        for selector in checkbox_selectors:
                            try:
                                # Полностью избегаем locator.count() в iframe - используем альтернативный подход
                                try:
                                    # Пробуем кликнуть напрямую без count проверки
                                    checkbox = frame.locator(selector).first
                                    await checkbox.click(timeout=2000)
                                    if self.debug:
                                        logger.debug(f"Browser {index}: Successfully clicked checkbox in iframe with selector '{selector}'")
                                    return True
                                except Exception as click_e:
                                    # Если прямой клик не сработал, записываем в debug но не падаем
                                    if self.debug:
                                        logger.debug(f"Browser {index}: Direct checkbox click failed for '{selector}': {str(click_e)}")
                                    continue
                            except Exception as e:
                                if self.debug:
                                    logger.debug(f"Browser {index}: Iframe checkbox selector '{selector}' failed: {str(e)}")
                                continue
                    
                        # Если нашли iframe, но не смогли кликнуть чекбокс, пробуем клик по iframe
                        try:
                            if self.debug:
                                logger.debug(f"Browser {index}: Trying to click iframe directly as fallback")
                            await iframe_locator.click(timeout=1000)
                            return True
                        except Exception as e:
                            if self.debug:
                                logger.debug(f"Browser {index}: Iframe direct click failed: {str(e)}")
                
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Browser {index}: Failed to access iframe content: {str(e)}")
            
        except Exception as e:
            if self.debug:
                logger.debug(f"Browser {index}: General iframe search failed: {str(e)}")
        
        return False


    async def _dismiss_cookie_banners(self, page, index: int = 0):
        """Dismiss OneTrust / cookie consent overlays that intercept Turnstile clicks."""
        # CSS / text selectors commonly used by xAI / CF pages.
        selectors = [
            '#onetrust-accept-btn-handler',
            'button#onetrust-accept-btn-handler',
            '#onetrust-reject-all-handler',
            'button[aria-label*="Accept"]',
            'button:has-text("Accept All Cookies")',
            'button:has-text("Accept all cookies")',
            'button:has-text("Accept All")',
            'button:has-text("I Accept")',
            'button:has-text("Allow all")',
            'button:has-text("同意")',
            'button:has-text("接受全部")',
            '.onetrust-close-btn-handler',
            '#onetrust-close-btn-container button',
        ]
        for sel in selectors:
            try:
                loc = page.locator(sel).first
                # short visibility check
                if await loc.count() == 0:
                    continue
                try:
                    visible = await loc.is_visible(timeout=300)
                except Exception:
                    visible = False
                if not visible:
                    continue
                try:
                    await loc.click(timeout=800, force=True)
                except Exception:
                    try:
                        await page.evaluate(
                            """(s) => { const el = document.querySelector(s); if (el) el.click(); }""",
                            sel if not sel.startswith('button:has-text') else '#onetrust-accept-btn-handler',
                        )
                    except Exception:
                        pass
                # Hide residual overlay so it cannot intercept pointer events.
                try:
                    await page.evaluate(
                        """
                        () => {
                          const ids = ['onetrust-consent-sdk','onetrust-banner-sdk','onetrust-pc-sdk'];
                          for (const id of ids) {
                            const el = document.getElementById(id);
                            if (el) { el.style.display='none'; el.style.pointerEvents='none'; el.remove(); }
                          }
                          document.querySelectorAll('.onetrust-pc-dark-filter, .ot-fade-in').forEach(el => {
                            el.style.display='none'; el.style.pointerEvents='none';
                          });
                          document.body && document.body.classList.remove('ot-overflow-y-hidden');
                          document.documentElement && document.documentElement.classList.remove('ot-overflow-y-hidden');
                        }
                        """
                    )
                except Exception:
                    pass
                if self.debug:
                    logger.debug(f"Browser {index}: Dismissed cookie banner via {sel}")
                await asyncio.sleep(0.3)
                return True
            except Exception as e:
                if self.debug:
                    logger.debug(f"Browser {index}: cookie dismiss {sel} failed: {e}")
                continue
        # Always try force-hide even if no button found.
        try:
            await page.evaluate(
                """
                () => {
                  const ids = ['onetrust-consent-sdk','onetrust-banner-sdk','onetrust-pc-sdk'];
                  for (const id of ids) {
                    const el = document.getElementById(id);
                    if (el) { el.style.display='none'; el.style.pointerEvents='none'; }
                  }
                }
                """
            )
        except Exception:
            pass
        return False

    async def _try_click_strategies(self, page, index: int):
        strategies = [
            ('checkbox_click', lambda: self._find_and_click_checkbox(page, index)),
            ('direct_widget', lambda: self._safe_click(page, '.cf-turnstile', index)),
            ('iframe_click', lambda: self._safe_click(page, 'iframe[src*="turnstile"]', index)),
            ('js_click', lambda: page.evaluate("document.querySelector('.cf-turnstile')?.click()")),
            ('sitekey_attr', lambda: self._safe_click(page, '[data-sitekey]', index)),
            ('any_turnstile', lambda: self._safe_click(page, '*[class*="turnstile"]', index)),
            ('xpath_click', lambda: self._safe_click(page, "//div[@class='cf-turnstile']", index))
        ]
        
        for strategy_name, strategy_func in strategies:
            try:
                result = await strategy_func()
                if result is True or result is None:  # None означает успех для большинства стратегий
                    if self.debug:
                        logger.debug(f"Browser {index}: Click strategy '{strategy_name}' succeeded")
                    return True
            except Exception as e:
                if self.debug:
                    logger.debug(f"Browser {index}: Click strategy '{strategy_name}' failed: {str(e)}")
                continue
        
        return False

    async def _safe_click(self, page, selector: str, index: int):
        """Полностью безопасный клик с максимальной защитой от ошибок"""
        try:
            # Пробуем кликнуть напрямую без count() проверки
            locator = page.locator(selector).first
            try:
                await locator.click(timeout=1000, force=True)
            except Exception:
                await locator.click(timeout=1000)
            return True
        except Exception as e:
            # Логируем ошибку только в debug режиме
            if self.debug and "Can't query n-th element" not in str(e):
                logger.debug(f"Browser {index}: Safe click failed for '{selector}': {str(e)}")
            return False

    async def _inject_captcha_directly(self, page, websiteKey: str, action: str = '', cdata: str = '', index: int = 0):
        """Inject CAPTCHA directly into the target website"""
        script = f"""
        // Remove any existing turnstile widgets first
        document.querySelectorAll('.cf-turnstile').forEach(el => el.remove());
        document.querySelectorAll('[data-sitekey]').forEach(el => el.remove());
        
        // Create turnstile widget directly on the page
        const captchaDiv = document.createElement('div');
        captchaDiv.className = 'cf-turnstile';
        captchaDiv.setAttribute('data-sitekey', '{websiteKey}');
        captchaDiv.setAttribute('data-callback', 'onTurnstileCallback');
        {f'captchaDiv.setAttribute("data-action", "{action}");' if action else ''}
        {f'captchaDiv.setAttribute("data-cdata", "{cdata}");' if cdata else ''}
        captchaDiv.style.position = 'fixed';
        captchaDiv.style.top = '20px';
        captchaDiv.style.left = '20px';
        captchaDiv.style.zIndex = '9999';
        captchaDiv.style.backgroundColor = 'white';
        captchaDiv.style.padding = '15px';
        captchaDiv.style.border = '2px solid #0f79af';
        captchaDiv.style.borderRadius = '8px';
        captchaDiv.style.boxShadow = '0 4px 12px rgba(0, 0, 0, 0.3)';
        
        // Add to body immediately
        document.body.appendChild(captchaDiv);
        
        // Load Turnstile script and render widget
        const loadTurnstile = () => {{
            const script = document.createElement('script');
            script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
            script.async = true;
            script.defer = true;
            script.onload = function() {{
                console.log('Turnstile script loaded');
                // Wait a bit for script to initialize
                setTimeout(() => {{
                    if (window.turnstile && window.turnstile.render) {{
                        try {{
                            window.turnstile.render(captchaDiv, {{
                                sitekey: '{websiteKey}',
                                {f'action: "{action}",' if action else ''}
                                {f'cdata: "{cdata}",' if cdata else ''}
                                callback: function(token) {{
                                    console.log('Turnstile solved with token:', token);
                                    // Create hidden input for token
                                    let tokenInput = document.querySelector('input[name="cf-turnstile-response"]');
                                    if (!tokenInput) {{
                                        tokenInput = document.createElement('input');
                                        tokenInput.type = 'hidden';
                                        tokenInput.name = 'cf-turnstile-response';
                                        document.body.appendChild(tokenInput);
                                    }}
                                    tokenInput.value = token;
                                }},
                                'error-callback': function(error) {{
                                    console.log('Turnstile error:', error);
                                }}
                            }});
                        }} catch (e) {{
                            console.log('Turnstile render error:', e);
                        }}
                    }} else {{
                        console.log('Turnstile API not available');
                    }}
                }}, 1000);
            }};
            script.onerror = function() {{
                console.log('Failed to load Turnstile script');
            }};
            document.head.appendChild(script);
        }};
        
        // Check if Turnstile is already loaded
        if (window.turnstile) {{
            console.log('Turnstile already loaded, rendering immediately');
            try {{
                window.turnstile.render(captchaDiv, {{
                    sitekey: '{websiteKey}',
                    {f'action: "{action}",' if action else ''}
                    {f'cdata: "{cdata}",' if cdata else ''}
                    callback: function(token) {{
                        console.log('Turnstile solved with token:', token);
                        let tokenInput = document.querySelector('input[name="cf-turnstile-response"]');
                        if (!tokenInput) {{
                            tokenInput = document.createElement('input');
                            tokenInput.type = 'hidden';
                            tokenInput.name = 'cf-turnstile-response';
                            document.body.appendChild(tokenInput);
                        }}
                        tokenInput.value = token;
                    }},
                    'error-callback': function(error) {{
                        console.log('Turnstile error:', error);
                    }}
                }});
            }} catch (e) {{
                console.log('Immediate render error:', e);
                loadTurnstile();
            }}
        }} else {{
            loadTurnstile();
        }}
        
        // Setup global callback
        window.onTurnstileCallback = function(token) {{
            console.log('Global turnstile callback executed:', token);
        }};
        """

        await page.evaluate(script)
        if self.debug:
            logger.debug(f"Browser {index}: Injected CAPTCHA directly into website with sitekey: {websiteKey}")

    def _build_context_options(self, browser_config: dict, proxy: Optional[str] = None) -> dict:
        """Build browser context options with Camoufox-safe defaults."""
        context_options: dict = {}

        # Camoufox + newer Playwright rejects default viewport.isMobile scheme.
        # Always disable default viewport and set size after page creation.
        context_options["no_viewport"] = True

        useragent = (browser_config or {}).get("useragent")
        if useragent:
            context_options["user_agent"] = useragent

        sec_ch_ua = (browser_config or {}).get("sec_ch_ua")
        if sec_ch_ua and str(sec_ch_ua).strip():
            context_options["extra_http_headers"] = {"sec-ch-ua": str(sec_ch_ua).strip()}

        if proxy:
            raw = str(proxy).strip()
            # Preserve the legacy scheme:host:port:user:pass shorthand.
            if "://" not in raw and len(raw.split(":")) == 5:
                scheme, host, port, username, password = raw.split(":", 4)
                raw = f"{scheme}://{username}:{password}@{host}:{port}"
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"}:
                raise ValueError("proxy scheme must be http, https, socks5, or socks5h")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError("proxy port is invalid") from exc
            if not parsed.hostname or port is None:
                raise ValueError("proxy must include host and port")
            host = parsed.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            options = {"server": f"{parsed.scheme.lower()}://{host}:{port}"}
            if parsed.username is not None:
                options["username"] = unquote(parsed.username)
            if parsed.password is not None:
                options["password"] = unquote(parsed.password)
            context_options["proxy"] = options

        return context_options

    async def _solve_turnstile(
        self,
        task_id: str,
        url: str,
        sitekey: str,
        action: Optional[str] = None,
        cdata: Optional[str] = None,
        proxy: Optional[str] = None,
    ):
        """Solve the Turnstile challenge."""
        context = None
        page = None
        start_time = time.time()
        index = None
        browser = None
        browser_config = None
        acquired = False
        reusable = True

        # Mark in-flight before warm-up so the idle reaper cannot reclaim mid-acquire.
        # Always pair with the outer finally decrement — never leave this sticky.
        self._in_flight += 1
        try:
            try:
                await self._ensure_pool()
                self._last_used = time.time()
                index, browser, browser_config = await asyncio.wait_for(
                    self.browser_pool.get(), timeout=self.acquire_timeout_sec
                )
                acquired = True
                self._checked_out += 1
                self._last_used = time.time()
            except Exception as e:
                self._last_error = f"failed to acquire browser: {e}"[:500]
                logger.error(f"Failed to acquire browser from pool: {e}")
                await save_result(task_id, "turnstile", {"value": "CAPTCHA_FAIL", "elapsed_time": 0, "error": str(e)})
                return

            try:
                if hasattr(browser, 'is_connected') and not browser.is_connected():
                    reusable = False
                    if self.debug:
                        logger.warning(f"Browser {index}: Browser disconnected, skipping")
                    await save_result(task_id, "turnstile", {"value": "CAPTCHA_FAIL", "elapsed_time": 0, "error": "browser_disconnected"})
                    return
            except Exception as e:
                if self.debug:
                    logger.warning(f"Browser {index}: Cannot check browser state: {str(e)}")

            if self.proxy_support and not proxy:
                proxy_file_path = os.path.join(os.getcwd(), "proxies.txt")

                try:
                    with open(proxy_file_path) as proxy_file:
                        proxies = [line.strip() for line in proxy_file if line.strip()]

                    proxy = random.choice(proxies) if proxies else None

                    if self.debug and proxy:
                        logger.debug(
                            f"Browser {index}: Selected proxy: {_redact_proxy(proxy)}"
                        )
                    elif self.debug and not proxy:
                        logger.debug(f"Browser {index}: No proxies available")

                except FileNotFoundError:
                    logger.warning(f"Proxy file not found: {proxy_file_path}")
                    proxy = None
                except Exception as e:
                    logger.error(f"Error reading proxy file: {str(e)}")
                    proxy = None

            if proxy and self.debug:
                logger.debug(
                    f"Browser {index}: Creating context with proxy {_redact_proxy(proxy)}"
                )
            elif self.debug:
                logger.debug(f"Browser {index}: Creating context without proxy")

            context_options = self._build_context_options(browser_config or {}, proxy)
            try:
                context = await browser.new_context(**context_options)
            except Exception as ctx_err:
                if proxy:
                    # A proxied task must fail closed. Retrying without proxy
                    # changes the captcha IP and can leak direct traffic.
                    raise RuntimeError(
                        "failed to create proxied browser context"
                    ) from ctx_err
                # Proxyless path keeps the compatibility fallback for browser
                # versions that reject optional fingerprint fields.
                if self.debug:
                    logger.warning(
                        f"Browser {index}: new_context failed ({ctx_err}); "
                        "retry minimal options"
                    )
                context = await browser.new_context(no_viewport=True)

            page = await context.new_page()

            try:
                await page.set_viewport_size({"width": 500, "height": 100})
            except Exception:
                pass

            await self._antishadow_inject(page)
            await self._block_rendering(page)
            await page.add_init_script("""
        Object.defineProperty(navigator, 'webdriver', {
            get: () => undefined,
        });

        window.chrome = {
            runtime: {},
            loadTimes: function() {},
            csi: function() {},
        };
        """)

            try:
                if self.debug:
                    logger.debug(
                        f"Browser {index}: Starting Turnstile solve for URL: {url} "
                        f"with Sitekey: {sitekey} | Action: {action} | "
                        f"Cdata: {cdata} | Proxy: {_redact_proxy(proxy)}"
                    )
                    logger.debug(f"Browser {index}: Setting up optimized page loading with resource blocking")
                    logger.debug(f"Browser {index}: Loading real website directly: {url}")

                await page.goto(url, wait_until='domcontentloaded', timeout=30000)
                await self._unblock_rendering(page)
                try:
                    await self._dismiss_cookie_banners(page, index)
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Browser {index}: cookie dismiss after goto failed: {e}")

                if self.debug:
                    logger.debug(f"Browser {index}: Injecting Turnstile widget directly into target site")

                await self._inject_captcha_directly(page, sitekey, action or '', cdata or '', index)
                await asyncio.sleep(1)
                try:
                    await self._dismiss_cookie_banners(page, index)
                except Exception:
                    pass
                await asyncio.sleep(2)

                locator = page.locator('input[name="cf-turnstile-response"]')
                max_attempts = 30
                click_count = 0
                max_clicks = 10

                for attempt in range(max_attempts):
                    try:
                        try:
                            count = await locator.count()
                        except Exception as e:
                            if self.debug:
                                logger.debug(f"Browser {index}: Locator count failed on attempt {attempt + 1}: {str(e)}")
                            count = 0

                        if count == 0:
                            if self.debug and attempt % 5 == 0:
                                logger.debug(f"Browser {index}: No token elements found on attempt {attempt + 1}")
                        elif count == 1:
                            try:
                                token = await locator.input_value(timeout=500)
                                if token:
                                    elapsed_time = round(time.time() - start_time, 3)
                                    logger.success(f"Browser {index}: Successfully solved captcha - {COLORS.get('MAGENTA')}{token[:10]}{COLORS.get('RESET')} in {COLORS.get('GREEN')}{elapsed_time}{COLORS.get('RESET')} Seconds")
                                    await save_result(task_id, "turnstile", {"value": token, "elapsed_time": elapsed_time})
                                    return
                            except Exception as e:
                                if self.debug:
                                    logger.debug(f"Browser {index}: Single token element check failed: {str(e)}")
                        else:
                            if self.debug:
                                logger.debug(f"Browser {index}: Found {count} token elements, checking all")
                            for i in range(count):
                                try:
                                    element_token = await locator.nth(i).input_value(timeout=500)
                                    if element_token:
                                        elapsed_time = round(time.time() - start_time, 3)
                                        logger.success(f"Browser {index}: Successfully solved captcha - {COLORS.get('MAGENTA')}{element_token[:10]}{COLORS.get('RESET')} in {COLORS.get('GREEN')}{elapsed_time}{COLORS.get('RESET')} Seconds")
                                        await save_result(task_id, "turnstile", {"value": element_token, "elapsed_time": elapsed_time})
                                        return
                                except Exception as e:
                                    if self.debug:
                                        logger.debug(f"Browser {index}: Token element {i} check failed: {str(e)}")
                                    continue

                        if attempt > 2 and attempt % 3 == 0 and click_count < max_clicks:
                            try:
                                await self._dismiss_cookie_banners(page, index)
                            except Exception:
                                pass
                            click_success = await self._try_click_strategies(page, index)
                            click_count += 1
                            if click_success and self.debug:
                                logger.debug(f"Browser {index}: Click successful (click #{click_count}/{max_clicks})")
                            elif not click_success and self.debug:
                                logger.debug(f"Browser {index}: All click strategies failed on attempt {attempt + 1} (click #{click_count}/{max_clicks})")

                        wait_time = min(0.5 + (attempt * 0.05), 2.0)
                        await asyncio.sleep(wait_time)

                        if self.debug and attempt % 5 == 0:
                            logger.debug(f"Browser {index}: Attempt {attempt + 1}/{max_attempts} - Waiting for token (clicks: {click_count}/{max_clicks})")

                    except Exception as e:
                        if self.debug:
                            logger.debug(f"Browser {index}: Attempt {attempt + 1} error: {str(e)}")
                        continue

                elapsed_time = round(time.time() - start_time, 3)
                await save_result(task_id, "turnstile", {"value": "CAPTCHA_FAIL", "elapsed_time": elapsed_time, "error": "timeout"})
                if self.debug:
                    logger.error(f"Browser {index}: Error solving Turnstile in {COLORS.get('RED')}{elapsed_time}{COLORS.get('RESET')} Seconds")
            except Exception as e:
                elapsed_time = round(time.time() - start_time, 3)
                await save_result(task_id, "turnstile", {"value": "CAPTCHA_FAIL", "elapsed_time": elapsed_time, "error": str(e)})
                logger.error(f"Browser {index}: Error solving Turnstile: {str(e)}")
            finally:
                if self.debug:
                    logger.debug(f"Browser {index}: Closing browser context and cleaning up")

                if acquired and browser is not None and index is not None:
                    await self._release_browser_lease(
                        index,
                        browser,
                        browser_config or {},
                        context,
                        reusable=reusable,
                    )
                    acquired = False
                    context = None
        except BaseException:
            # Setup errors and deadline cancellation mean the slot may be stuck.
            reusable = False
            raise
        finally:
            # Setup failures used to bypass the inner cleanup block entirely,
            # leaking one queue slot per failure until every request hung.
            if acquired and browser is not None and index is not None:
                try:
                    await self._release_browser_lease(
                        index,
                        browser,
                        browser_config or {},
                        context,
                        reusable=reusable,
                    )
                except Exception as cleanup_exc:
                    self._last_error = f"lease cleanup failed: {cleanup_exc}"[:500]
            # Always release in-flight even on early return / unexpected exception.
            if self._in_flight > 0:
                self._in_flight -= 1
            self._last_used = time.time()






    def _check_client_key(self, client_key: Optional[str]) -> Optional[dict]:
        """校验 clientKey。未设置 API_KEY 时跳过鉴权。"""
        expected = os.getenv("API_KEY", "").strip()
        if not expected:
            return None
        if not client_key or client_key.strip() != expected:
            return {
                "errorId": 1,
                "errorCode": "ERROR_KEY_DOES_NOT_EXIST",
                "errorDescription": "Invalid clientKey"
            }
        return None

    async def _run_turnstile_task(
        self,
        task_id: str,
        url: str,
        sitekey: str,
        action: Optional[str],
        cdata: Optional[str],
        proxy: Optional[str] = None,
    ) -> None:
        """Run one solve under a hard wall-clock deadline and persist failures."""
        try:
            solve = (
                self._solve_turnstile(
                    task_id, url, sitekey, action, cdata, proxy=proxy
                )
                if proxy
                else self._solve_turnstile(task_id, url, sitekey, action, cdata)
            )
            await asyncio.wait_for(
                solve,
                timeout=self.task_timeout_sec,
            )
        except asyncio.TimeoutError:
            self._timeouts += 1
            self._last_error = (
                f"task {task_id} exceeded {self.task_timeout_sec:.1f}s deadline"
            )
            logger.error(self._last_error)
            await save_failure_if_pending(
                task_id,
                "turnstile",
                {
                    "value": "CAPTCHA_FAIL",
                    "elapsed_time": self.task_timeout_sec,
                    "error": "task_timeout",
                },
            )
        except asyncio.CancelledError:
            await save_failure_if_pending(
                task_id,
                "turnstile",
                {"value": "CAPTCHA_FAIL", "error": "task_cancelled"},
            )
            raise
        except Exception as exc:
            self._last_error = f"task {task_id} failed: {exc}"[:500]
            logger.error(self._last_error)
            await save_failure_if_pending(
                task_id,
                "turnstile",
                {"value": "CAPTCHA_FAIL", "error": str(exc)[:500]},
            )

    def _on_task_done(self, task: asyncio.Task) -> None:
        """Drop the strong task reference and consume its exception."""
        self._tasks.pop(task, None)
        try:
            task.exception()
        except (asyncio.CancelledError, Exception):
            pass

    async def _enqueue_turnstile(
        self,
        url: str,
        sitekey: str,
        action: Optional[str] = None,
        cdata: Optional[str] = None,
        proxy: Optional[str] = None,
    ):
        """创建任务并异步求解，返回 (task_id, error_response)。"""
        if not url or not sitekey:
            return None, {
                "errorId": 1,
                "errorCode": "ERROR_WRONG_PAGEURL",
                "errorDescription": "Both 'url' and 'sitekey' are required"
            }

        if proxy:
            try:
                # Parse before enqueue so malformed schemes cannot be ignored
                # by a background browser task.
                self._build_context_options({}, proxy)
            except Exception:
                return None, {
                    "errorId": 1,
                    "errorCode": "ERROR_PROXY_FORMAT",
                    "errorDescription": (
                        "Proxy must be http(s)/socks5 with an explicit host and port"
                    ),
                }

        if self._task_lock is None:
            self._task_lock = asyncio.Lock()
        async with self._task_lock:
            if self._maintenance:
                return None, {
                    "errorId": 1,
                    "errorCode": "ERROR_NO_SLOT_AVAILABLE",
                    "errorDescription": "Solver maintenance in progress; retry with backoff",
                }
            if len(self._tasks) >= self.max_pending:
                return None, {
                    "errorId": 1,
                    "errorCode": "ERROR_NO_SLOT_AVAILABLE",
                    "errorDescription": (
                        f"Solver queue full ({len(self._tasks)}/{self.max_pending}); "
                        "retry with backoff"
                    ),
                }

            task_id = str(uuid.uuid4())
            await save_result(task_id, "turnstile", {
                "status": "CAPTCHA_NOT_READY",
                "createTime": time.time(),
                "url": url,
                "sitekey": sitekey,
                "action": action,
                "cdata": cdata,
                "proxied": bool(proxy)
            })

            try:
                task = asyncio.create_task(
                    self._run_turnstile_task(
                        task_id=task_id,
                        url=url,
                        sitekey=sitekey,
                        action=action,
                        cdata=cdata,
                        proxy=proxy,
                    )
                )
                self._tasks[task] = (task_id, time.time())
                task.add_done_callback(self._on_task_done)
                if self.debug:
                    logger.debug(f"Request completed with taskid {task_id}.")
                return task_id, None
            except Exception as e:
                logger.error(f"Unexpected error processing request: {str(e)}")
                return None, {
                    "errorId": 1,
                    "errorCode": "ERROR_UNKNOWN",
                    "errorDescription": str(e)
                }

    def _format_task_result(self, task_id: str, result) -> dict:
        """统一格式化任务结果（兼容 YesCaptcha）。"""
        if not result:
            return {
                "errorId": 1,
                "errorCode": "ERROR_CAPTCHA_UNSOLVABLE",
                "errorDescription": "Task not found"
            }

        if result == "CAPTCHA_NOT_READY" or (
            isinstance(result, dict) and result.get("status") == "CAPTCHA_NOT_READY"
        ):
            return {
                "errorId": 0,
                "status": "processing",
                "taskId": task_id,
            }

        if isinstance(result, dict) and result.get("value") == "CAPTCHA_FAIL":
            detail = str(result.get("error") or "Workers could not solve the Captcha")
            return {
                "errorId": 1,
                "errorCode": "ERROR_CAPTCHA_UNSOLVABLE",
                "errorDescription": detail[:500]
            }

        if isinstance(result, dict) and result.get("value") and result.get("value") != "CAPTCHA_FAIL":
            return {
                "errorId": 0,
                "status": "ready",
                "taskId": task_id,
                "solution": {
                    "token": result["value"]
                }
            }

        return {
            "errorId": 1,
            "errorCode": "ERROR_CAPTCHA_UNSOLVABLE",
            "errorDescription": "Workers could not solve the Captcha"
        }

    async def process_turnstile(self):
        """Handle the /turnstile endpoint requests."""
        url = request.args.get('url')
        sitekey = request.args.get('sitekey')
        action = request.args.get('action')
        cdata = request.args.get('cdata')

        task_id, err = await self._enqueue_turnstile(url, sitekey, action, cdata)
        if err:
            return jsonify(err), 200
        return jsonify({"errorId": 0, "taskId": task_id}), 200

    async def get_result(self):
        """Return solved data"""
        task_id = request.args.get('id')

        if not task_id:
            return jsonify({
                "errorId": 1,
                "errorCode": "ERROR_WRONG_CAPTCHA_ID",
                "errorDescription": "Invalid task ID/Request parameter"
            }), 200

        result = await load_result(task_id)
        return jsonify(self._format_task_result(task_id, result)), 200

    async def create_task(self):
        """YesCaptcha 兼容：POST /createTask"""
        try:
            body = await request.get_json(force=True, silent=True) or {}
        except Exception:
            body = {}

        auth_err = self._check_client_key(body.get("clientKey"))
        if auth_err:
            return jsonify(auth_err), 200

        task = body.get("task") or {}
        task_type = (task.get("type") or "").strip()
        # Local Camoufox solver only has one Turnstile path. Accept YesCaptcha /
        # CapSolver premium aliases (M1/M2) as Proxyless so registration clients
        # that default premium=True do not fail createTask with
        # ERROR_TASK_NOT_SUPPORTED before falling back.
        supported = {
            "TurnstileTaskProxyless",
            "TurnstileTaskProxylessM1",
            "TurnstileTaskProxylessM2",
            "TurnstileTask",
            "AntiTurnstileTaskProxyLess",
            "AntiTurnstileTaskProxyless",
            "AntiTurnstileTask",
        }
        if task_type and task_type not in supported:
            return jsonify({
                "errorId": 1,
                "errorCode": "ERROR_TASK_NOT_SUPPORTED",
                "errorDescription": f"Unsupported task type: {task_type}"
            }), 200

        url = task.get("websiteURL") or task.get("websiteUrl") or task.get("url")
        sitekey = task.get("websiteKey") or task.get("sitekey") or task.get("siteKey")
        action = task.get("action") or task.get("pageAction")
        cdata = task.get("cdata") or task.get("data")
        proxy = task.get("proxy")

        # CapSolver 风格 metadata
        metadata = task.get("metadata") or {}
        if isinstance(metadata, dict):
            action = action or metadata.get("action")
            cdata = cdata or metadata.get("cdata")

        task_id, err = await self._enqueue_turnstile(
            url, sitekey, action, cdata, proxy=proxy
        )
        if err:
            return jsonify(err), 200
        return jsonify({"errorId": 0, "taskId": task_id}), 200

    async def get_task_result(self):
        """YesCaptcha 兼容：POST /getTaskResult"""
        try:
            body = await request.get_json(force=True, silent=True) or {}
        except Exception:
            body = {}

        auth_err = self._check_client_key(body.get("clientKey"))
        if auth_err:
            return jsonify(auth_err), 200

        task_id = body.get("taskId") or body.get("id")
        if not task_id:
            return jsonify({
                "errorId": 1,
                "errorCode": "ERROR_WRONG_CAPTCHA_ID",
                "errorDescription": "Invalid task ID/Request parameter"
            }), 200

        result = await load_result(task_id)
        return jsonify(self._format_task_result(task_id, result)), 200

    

    async def health(self):
        """Lightweight pool status for ops / memory debugging."""
        idle_for = None
        if self._last_used:
            idle_for = round(time.time() - self._last_used, 1)
        now = time.time()
        task_ages = [max(0.0, now - started) for _tid, started in self._tasks.values()]
        oldest_task_age = round(max(task_ages), 1) if task_ages else None
        owned = len(self._owned_browsers or [])
        queue_size = self.browser_pool.qsize()
        pending = len(self._tasks)
        warming = self._warm_task is not None and not self._warm_task.done()
        stalled = bool(
            (self._pool_ready and owned > 0 and queue_size == 0 and self._checked_out == 0)
            or (
                oldest_task_age is not None
                and oldest_task_age > self.task_timeout_sec + self.close_timeout_sec
            )
        )
        ready = bool(
            not self._maintenance
            and not warming
            and not stalled
            and pending < self.max_pending
        )
        return jsonify({
            "ok": True,
            "ready": ready,
            "stalled": stalled,
            "degraded": bool(self._degraded),
            "maintenance": bool(self._maintenance),
            "warming": warming,
            "lazy": bool(self.lazy_browsers),
            "idle_sec": self.idle_sec,
            "pool_ready": bool(self._pool_ready),
            "thread": self.thread_count,
            "browser_type": self.browser_type,
            "queue": queue_size,
            "owned": owned,
            "checked_out": int(self._checked_out or 0),
            "in_flight": int(self._in_flight or 0),
            "pending": pending,
            "queued": max(0, pending - int(self._checked_out or 0)),
            "max_pending": self.max_pending,
            "oldest_task_age_sec": oldest_task_age,
            "task_timeout_sec": self.task_timeout_sec,
            "acquire_timeout_sec": self.acquire_timeout_sec,
            "timeouts": self._timeouts,
            "pool_rebuilds": self._pool_rebuilds,
            "last_error": self._last_error,
            "idle_for_sec": idle_for,
        }), 200

    async def reclaim(self):
        """Force reclaim browser pool (manual memory drop)."""
        force = str(request.args.get("force") or "").strip().lower() in {
            "1", "true", "yes", "on"
        }
        if self._task_lock is None:
            self._task_lock = asyncio.Lock()
        async with self._task_lock:
            if self._maintenance:
                return jsonify({
                    "ok": False,
                    "error": "solver maintenance already in progress",
                }), 409
            warming = self._warm_task is not None and not self._warm_task.done()
            if (self._tasks or warming) and not force:
                return jsonify({
                    "ok": False,
                    "error": "solver busy; retry when pending=0 or pass force=1",
                    "pending": len(self._tasks),
                    "checked_out": self._checked_out,
                    "warming": warming,
                }), 409
            self._maintenance = True
            active = list(self._tasks) if force else []
            if force and warming and self._warm_task not in active:
                active.append(self._warm_task)

        try:
            for task in active:
                task.cancel()
            if active:
                _done, pending_cancel = await asyncio.wait(
                    active,
                    timeout=max(1.0, self.close_timeout_sec * 4.0),
                )
                if pending_cancel:
                    logger.warning(
                        f"Reclaim detached {len(pending_cancel)} cancellation-resistant task(s)"
                    )
            if self._pool_lock is None:
                self._pool_lock = asyncio.Lock()
            async with self._pool_lock:
                owned = len(self._owned_browsers or [])
                qsize = self.browser_pool.qsize()
                in_flight = int(self._in_flight or 0)
                await self._shutdown_browsers()
            return jsonify({
                "ok": True,
                "reclaimed": True,
                "owned_before": owned,
                "queue_before": qsize,
                "in_flight_before": in_flight,
                "pool_ready": bool(self._pool_ready),
                "owned": len(self._owned_browsers or []),
                "queue": self.browser_pool.qsize(),
                "checked_out": int(self._checked_out or 0),
                "in_flight": int(self._in_flight or 0),
            }), 200
        finally:
            async with self._task_lock:
                self._maintenance = False

    @staticmethod
    async def index():
        """Serve the API documentation page."""
        return """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>Turnstile Solver API</title>
                <script src="https://cdn.tailwindcss.com"></script>
            </head>
            <body class="bg-gray-900 text-gray-200 min-h-screen flex items-center justify-center">
                <div class="bg-gray-800 p-8 rounded-lg shadow-md max-w-2xl w-full border border-red-500">
                    <h1 class="text-3xl font-bold mb-6 text-center text-red-500">Welcome to Turnstile Solver API</h1>

                    <p class="mb-4 text-gray-300">支持两套协议：原生 GET，以及 YesCaptcha/CapSolver 兼容 POST。</p>

                    <h2 class="text-xl font-semibold mb-3 text-red-400">1) 原生协议</h2>
                    <ul class="list-disc pl-6 mb-4 text-gray-300">
                        <li><code>GET /turnstile?url=...&amp;sitekey=...</code> → 返回 taskId</li>
                        <li><code>GET /result?id=TASK_ID</code> → 轮询结果</li>
                    </ul>
                    <div class="bg-gray-700 p-4 rounded-lg mb-6 border border-red-500">
                        <p class="font-semibold mb-2 text-red-400">Example:</p>
                        <code class="text-sm break-all text-red-300">/turnstile?url=https://example.com&sitekey=0x4AAAA...</code>
                    </div>

                    <h2 class="text-xl font-semibold mb-3 text-red-400">2) YesCaptcha 兼容协议</h2>
                    <ul class="list-disc pl-6 mb-4 text-gray-300">
                        <li><code>POST /createTask</code></li>
                        <li><code>POST /getTaskResult</code></li>
                    </ul>
                    <div class="bg-gray-700 p-4 rounded-lg mb-6 border border-red-500">
                        <p class="font-semibold mb-2 text-red-400">createTask body:</p>
                        <pre class="text-sm text-red-300 whitespace-pre-wrap">{
  "clientKey": "optional-if-API_KEY-set",
  "task": {
    "type": "TurnstileTaskProxyless",
    "websiteURL": "https://example.com",
    "websiteKey": "0x4AAAA..."
  }
}</pre>
                    </div>


                    <div class="bg-gray-700 p-4 rounded-lg mb-6">
                        <p class="text-gray-200 font-semibold mb-3">📢 Connect with Us</p>
                        <div class="space-y-2 text-sm">
                            <p class="text-gray-300">
                                📢 <strong>Channel:</strong> 
                                <a href="https://t.me/D3_vin" class="text-red-300 hover:underline">https://t.me/D3_vin</a> 
                                - Latest updates and releases
                            </p>
                            <p class="text-gray-300">
                                💬 <strong>Chat:</strong> 
                                <a href="https://t.me/D3vin_chat" class="text-red-300 hover:underline">https://t.me/D3vin_chat</a> 
                                - Community support and discussions
                            </p>
                            <p class="text-gray-300">
                                📁 <strong>GitHub:</strong> 
                                <a href="https://github.com/D3-vin" class="text-red-300 hover:underline">https://github.com/D3-vin</a> 
                                - Source code and development
                            </p>
                        </div>
                    </div>
                </div>
            </body>
            </html>
        """


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description="Turnstile API Server")

    parser.add_argument('--no-headless', action='store_true', help='Run the browser with GUI (disable headless mode). By default, headless mode is enabled.')
    parser.add_argument('--useragent', type=str, help='User-Agent string (if not specified, random configuration is used)')
    parser.add_argument('--debug', action='store_true', help='Enable or disable debug mode for additional logging and troubleshooting information (default: False)')
    parser.add_argument('--browser_type', type=str, default='chromium', help='Specify the browser type for the solver. Supported options: chromium, chrome, msedge, camoufox (default: chromium)')
    parser.add_argument('--thread', type=int, default=4, help='Set the number of browser threads to use for multi-threaded mode. Increasing this will speed up execution but requires more resources (default: 1)')
    parser.add_argument('--proxy', action='store_true', help='Enable proxy support for the solver (Default: False)')
    parser.add_argument('--random', action='store_true', help='Use random User-Agent and Sec-CH-UA configuration from pool')
    parser.add_argument('--browser', type=str, help='Specify browser name to use (e.g., chrome, firefox)')
    parser.add_argument('--version', type=str, help='Specify browser version to use (e.g., 139, 141)')
    parser.add_argument('--host', type=str, default='0.0.0.0', help='Specify the IP address where the API solver runs. (Default: 127.0.0.1)')
    parser.add_argument('--port', type=str, default='5072', help='Set the port for the API solver to listen on. (Default: 5072)')
    return parser.parse_args()


def create_app(headless: bool, useragent: str, debug: bool, browser_type: str, thread: int, proxy_support: bool, use_random_config: bool, browser_name: str, browser_version: str) -> Quart:
    server = TurnstileAPIServer(headless=headless, useragent=useragent, debug=debug, browser_type=browser_type, thread=thread, proxy_support=proxy_support, use_random_config=use_random_config, browser_name=browser_name, browser_version=browser_version)
    return server.app


if __name__ == '__main__':
    args = parse_args()
    browser_types = [
        'chromium',
        'chrome',
        'msedge',
        'camoufox',
    ]
    if args.browser_type not in browser_types:
        logger.error(f"Unknown browser type: {COLORS.get('RED')}{args.browser_type}{COLORS.get('RESET')} Available browser types: {browser_types}")
    else:
        app = create_app(
            headless=not args.no_headless, 
            debug=args.debug, 
            useragent=args.useragent, 
            browser_type=args.browser_type, 
            thread=args.thread, 
            proxy_support=args.proxy,
            use_random_config=args.random,
            browser_name=args.browser,
            browser_version=args.version
        )
        app.run(host=args.host, port=int(args.port))
