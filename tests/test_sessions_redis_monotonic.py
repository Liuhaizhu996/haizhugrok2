from __future__ import annotations

import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from grok2api.store import sessions_redis
from grok2api.upstream import grok_build_adapter as adapter


class WatchError(RuntimeError):
    pass


class FakePipeline:
    """Small WATCH/MULTI model with real version-conflict behavior."""

    def __init__(self, redis: "FakeRedis"):
        self.redis = redis
        self.key: str | None = None
        self.version = 0
        self.commands: list[tuple] = []

    def watch(self, key: str):
        with self.redis.lock:
            self.key = key
            self.version = self.redis.versions.get(key, 0)
        return self

    def get(self, key: str):
        with self.redis.lock:
            return self.redis.values.get(key)

    def multi(self):
        return self

    def set(self, key: str, value: str, *, ex: int):
        self.commands.append(("set", key, value, ex))
        return self

    def expire(self, key: str, ttl: int):
        self.commands.append(("expire", key, ttl))
        return self

    def execute(self):
        with self.redis.lock:
            self.redis.execute_calls += 1
            if self.redis.inject_conflicts > 0:
                self.redis.inject_conflicts -= 1
                raise WatchError("injected transaction conflict")
            if self.key is None or self.redis.versions.get(self.key, 0) != self.version:
                raise WatchError("watched key changed")
            for command in self.commands:
                if command[0] == "set":
                    _, key, value, ttl = command
                    self.redis.values[key] = value
                    self.redis.ttls[key] = ttl
                    self.redis.versions[key] = self.redis.versions.get(key, 0) + 1
                else:
                    _, key, ttl = command
                    if key in self.redis.values:
                        self.redis.ttls[key] = ttl
                        self.redis.versions[key] = self.redis.versions.get(key, 0) + 1
            return [True for _ in self.commands]

    def reset(self):
        self.commands.clear()


class FakeRedis:
    def __init__(self):
        self.lock = threading.RLock()
        self.values: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.versions: dict[str, int] = {}
        self.inject_conflicts = 0
        self.execute_calls = 0

    def pipeline(self):
        return FakePipeline(self)

    def read(self, key: str) -> dict:
        with self.lock:
            return json.loads(self.values[key])


class RegistrationRedisMonotonicTests(unittest.TestCase):
    def setUp(self):
        self.redis = FakeRedis()
        self.enabled = mock.patch.object(
            sessions_redis, "redis_enabled", return_value=True
        )
        self.client = mock.patch.object(
            sessions_redis, "get_client", return_value=self.redis
        )
        self.enabled.start()
        self.client.start()

    def tearDown(self):
        self.client.stop()
        self.enabled.stop()

    def session(self, session_id: str) -> dict:
        return self.redis.read(sessions_redis._reg_sess_key(session_id))

    def batch(self, batch_id: str) -> dict:
        return self.redis.read(sessions_redis._reg_batch_key(batch_id))

    def test_old_or_newer_progress_cannot_erase_session_stop(self):
        sessions_redis.reg_sess_put(
            "s1", {"id": "s1", "status": "registering", "message": "work", "updated_at": 10}
        )
        sessions_redis.reg_sess_put(
            "s1",
            {
                "id": "s1",
                "status": "stopping",
                "cancel_requested": True,
                "message": "stop requested",
                "updated_at": 20,
            },
            ttl=77,
        )

        # Both an objectively old snapshot and a late worker heartbeat are
        # rejected wholesale; neither may advance updated_at past the stop.
        sessions_redis.reg_sess_put(
            "s1", {"id": "s1", "status": "registering", "message": "old", "updated_at": 15}
        )
        sessions_redis.reg_sess_put(
            "s1", {"id": "s1", "status": "solving_turnstile", "message": "late", "updated_at": 30}
        )
        stopped = self.session("s1")
        self.assertEqual(stopped["status"], "stopping")
        self.assertTrue(stopped["cancel_requested"])
        self.assertEqual(stopped["message"], "stop requested")
        self.assertEqual(stopped["updated_at"], 20)

        sessions_redis.reg_sess_put(
            "s1",
            {
                "id": "s1",
                "status": "cancelled",
                "cancel_requested": True,
                "message": "worker exited",
                "updated_at": 21,
            },
        )
        sessions_redis.reg_sess_put(
            "s1", {"id": "s1", "status": "registering", "updated_at": 40}
        )
        final = self.session("s1")
        self.assertEqual(final["status"], "cancelled")
        self.assertEqual(final["message"], "worker exited")
        self.assertEqual(final["updated_at"], 21)

    def test_terminal_session_is_immutable_but_same_status_details_can_refresh(self):
        sessions_redis.reg_sess_put(
            "s2", {"id": "s2", "status": "imported", "message": "done", "updated_at": 10}
        )
        sessions_redis.reg_sess_put(
            "s2", {"id": "s2", "status": "registering", "message": "zombie", "updated_at": 20}
        )
        self.assertEqual(self.session("s2")["message"], "done")

        sessions_redis.reg_sess_put(
            "s2",
            {
                "id": "s2",
                "status": "imported",
                "message": "done with audit detail",
                "updated_at": 20,
            },
        )
        refreshed = self.session("s2")
        self.assertEqual(refreshed["status"], "imported")
        self.assertEqual(refreshed["message"], "done with audit detail")

    def test_batch_stop_wins_same_timestamp_race_and_counters_do_not_regress(self):
        for index in range(24):
            batch_id = f"b-{index}"
            sessions_redis.reg_batch_put(
                batch_id,
                {
                    "id": batch_id,
                    "status": "running",
                    "finished": 8,
                    "ok_count": 6,
                    "fail_count": 2,
                    "updated_at": 10,
                },
            )
            barrier = threading.Barrier(2)

            def progress():
                barrier.wait()
                sessions_redis.reg_batch_put(
                    batch_id,
                    {
                        "id": batch_id,
                        "status": "running",
                        "finished": 3,
                        "ok_count": 2,
                        "fail_count": 1,
                        "message": "late progress",
                        "updated_at": 20,
                    },
                )

            def stop():
                barrier.wait()
                sessions_redis.reg_batch_put(
                    batch_id,
                    {
                        "id": batch_id,
                        "status": "stopping",
                        "cancel_requested": True,
                        "finished": 8,
                        "ok_count": 6,
                        "fail_count": 2,
                        "message": "stop requested",
                        "updated_at": 20,
                    },
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(lambda fn: fn(), (progress, stop)))

            result = self.batch(batch_id)
            self.assertEqual(result["status"], "stopping")
            self.assertTrue(result["cancel_requested"])
            self.assertEqual(result["finished"], 8)
            self.assertEqual(result["ok_count"], 6)
            self.assertEqual(result["fail_count"], 2)

    def test_terminal_batch_cannot_return_to_running(self):
        sessions_redis.reg_batch_put(
            "b-terminal",
            {"id": "b-terminal", "status": "done", "finished": 10, "updated_at": 10},
        )
        sessions_redis.reg_batch_put(
            "b-terminal",
            {"id": "b-terminal", "status": "running", "finished": 1, "updated_at": 99},
        )
        result = self.batch("b-terminal")
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["finished"], 10)
        self.assertEqual(result["updated_at"], 10)

    def test_explicit_epoch_reset_reopens_batch_and_rejects_old_generation(self):
        sessions_redis.reg_batch_put(
            "b-reset",
            {
                "id": "b-reset",
                "status": "cancelled",
                "cancel_requested": True,
                "finished": 4,
                "state_epoch": 3,
                "updated_at": 100,
            },
        )

        # Neither a higher epoch by itself nor allow_state_reset on the same
        # epoch grants reset authority.
        sessions_redis.reg_batch_put(
            "b-reset",
            {
                "id": "b-reset",
                "status": "running",
                "cancel_requested": False,
                "state_epoch": 4,
                "updated_at": 101,
            },
        )
        sessions_redis.reg_batch_put(
            "b-reset",
            {
                "id": "b-reset",
                "status": "running",
                "cancel_requested": False,
                "state_epoch": 3,
                "updated_at": 102,
            },
            allow_state_reset=True,
        )
        sessions_redis.reg_batch_put(
            "b-reset",
            {
                "id": "b-reset",
                "status": "running",
                "cancel_requested": False,
                "state_epoch": 5,
                "updated_at": 103,
            },
            allow_state_reset=True,
        )
        self.assertEqual(self.batch("b-reset")["status"], "cancelled")

        # Generation dominates wall-clock skew only for the single authorized
        # +1 reset. Cumulative counters still remain monotonic.
        sessions_redis.reg_batch_put(
            "b-reset",
            {
                "id": "b-reset",
                "status": "running",
                "cancel_requested": False,
                "finished": 2,
                "state_epoch": 4,
                "updated_at": 1,
            },
            allow_state_reset=True,
        )
        reopened = self.batch("b-reset")
        self.assertEqual(reopened["status"], "running")
        self.assertFalse(reopened["cancel_requested"])
        self.assertEqual(reopened["state_epoch"], 4)
        self.assertEqual(reopened["finished"], 4)

        sessions_redis.reg_batch_put(
            "b-reset",
            {
                "id": "b-reset",
                "status": "running",
                "message": "old generation zombie",
                "finished": 99,
                "state_epoch": 3,
                "updated_at": 999,
            },
        )
        after_zombie = self.batch("b-reset")
        self.assertNotEqual(after_zombie.get("message"), "old generation zombie")
        self.assertEqual(after_zombie["finished"], 4)
        self.assertEqual(after_zombie["state_epoch"], 4)

    def test_force_resume_increments_epoch_and_marks_only_reset_mirror(self):
        batch_id = "force-resume-epoch"
        seed = {
            "id": batch_id,
            "status": "cancelled",
            "cancel_requested": True,
            "count": 2,
            "finished": 0,
            "session_ids": [],
            "state_epoch": 7,
            "reg_config": {
                "captcha_provider": "yescaptcha",
                "concurrency": 1,
                "stagger_ms": 0,
            },
        }
        with adapter._lock:
            old = adapter._batches.get(batch_id)
            adapter._batches[batch_id] = dict(seed)
        mirror = mock.Mock(return_value=True)
        try:
            with mock.patch.object(
                adapter, "_load_reg_batch", return_value=dict(seed)
            ), mock.patch.object(
                adapter,
                "reclaim_orphaned_registration_sessions",
                return_value={"ok": True, "reclaimed": 0},
            ), mock.patch.object(
                adapter, "_reg_redis", return_value=False
            ), mock.patch.object(
                adapter, "_reg_redis_configured", return_value=False
            ), mock.patch.object(
                adapter, "_mirror_reg_batch", mirror
            ), mock.patch.object(
                adapter, "_ensure_registration_watchdog", return_value=None
            ), mock.patch.object(
                adapter,
                "_spawn_batch_runner",
                return_value={"ok": True, "batch_id": batch_id},
            ):
                result = adapter.resume_registration_batch(batch_id, force=True)
            self.assertTrue(result["ok"])
            mirror.assert_called_once()
            mirrored = mirror.call_args.args[1]
            self.assertEqual(mirrored["state_epoch"], 8)
            self.assertEqual(mirrored["status"], "running")
            self.assertFalse(mirrored["cancel_requested"])
            self.assertIs(mirror.call_args.kwargs["allow_state_reset"], True)
        finally:
            with adapter._lock:
                if old is None:
                    adapter._batches.pop(batch_id, None)
                else:
                    adapter._batches[batch_id] = old

    def test_concurrent_force_reset_rejection_never_spawns_runner(self):
        batch_id = "force-resume-lost-race"
        seed = {
            "id": batch_id,
            "status": "cancelled",
            "cancel_requested": True,
            "count": 2,
            "finished": 0,
            "session_ids": [],
            "state_epoch": 7,
            "updated_at": 100,
            "reg_config": {
                "captcha_provider": "yescaptcha",
                "concurrency": 1,
                "stagger_ms": 0,
            },
        }
        sessions_redis.reg_batch_put(batch_id, seed)
        # Another force-resume wins epoch 8 after this worker loaded epoch 7.
        self.assertTrue(
            sessions_redis.reg_batch_put(
                batch_id,
                {
                    **seed,
                    "status": "running",
                    "cancel_requested": False,
                    "state_epoch": 8,
                    "updated_at": 101,
                    "message": "competing resume won",
                },
                allow_state_reset=True,
            )
        )

        with adapter._lock:
            old = adapter._batches.get(batch_id)
            adapter._batches[batch_id] = dict(seed)
        spawn = mock.Mock(return_value={"ok": True, "batch_id": batch_id})
        watchdog = mock.Mock()
        try:
            with mock.patch.object(
                adapter, "_load_reg_batch", return_value=dict(seed)
            ), mock.patch.object(
                adapter,
                "reclaim_orphaned_registration_sessions",
                return_value={"ok": True, "reclaimed": 0},
            ), mock.patch.object(
                adapter, "_reg_redis", return_value=True
            ), mock.patch.object(
                adapter, "_reg_redis_configured", return_value=True
            ), mock.patch(
                "grok2api.store.redis_client.get_str", return_value=None
            ), mock.patch.object(
                adapter, "_ensure_registration_watchdog", watchdog
            ), mock.patch.object(
                adapter, "_spawn_batch_runner", spawn
            ):
                result = adapter.resume_registration_batch(batch_id, force=True)

            self.assertFalse(result["ok"])
            self.assertIn("not accepted", result["error"])
            spawn.assert_not_called()
            watchdog.assert_not_called()
            with adapter._lock:
                local = dict(adapter._batches[batch_id])
            self.assertEqual(local["status"], "cancelled")
            self.assertEqual(local["state_epoch"], 7)
            remote = self.batch(batch_id)
            self.assertEqual(remote["status"], "running")
            self.assertEqual(remote["state_epoch"], 8)
            self.assertEqual(remote["message"], "competing resume won")
        finally:
            with adapter._lock:
                if old is None:
                    adapter._batches.pop(batch_id, None)
                else:
                    adapter._batches[batch_id] = old

    def test_watch_conflict_retries_and_runtime_fields_stay_out_of_json(self):
        self.redis.inject_conflicts = 1
        sessions_redis.reg_sess_put(
            "s-retry",
            {
                "id": "s-retry",
                "status": "queued",
                "updated_at": 1,
                "_receiver": object(),
                "callback": lambda: None,
                "bad": object(),
            },
        )
        result = self.session("s-retry")
        self.assertEqual(result["status"], "queued")
        self.assertNotIn("_receiver", result)
        self.assertNotIn("callback", result)
        self.assertNotIn("bad", result)
        self.assertGreaterEqual(self.redis.execute_calls, 2)


if __name__ == "__main__":
    unittest.main()
