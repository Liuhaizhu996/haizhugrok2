from __future__ import annotations

import inspect
import os
import unittest
from unittest import mock

from grok2api.upstream import grok_build_adapter as adapter


class RegistrationProbeDelayIsolationTests(unittest.TestCase):
    def test_single_admission_freezes_delay_without_mutating_process_defaults(self):
        default_before = adapter.REGISTER_PROBE_DELAY_SEC
        with mock.patch.object(adapter, "ensure_xconsole", return_value=None), mock.patch.object(
            adapter, "_clean_old_sessions", return_value=None
        ), mock.patch.object(
            adapter, "_start_one_registration", return_value={"ok": True, "id": "one"}
        ) as start_one, mock.patch.dict(
            os.environ, {"GROK2API_REG_PROBE_DELAY_SEC": "91"}, clear=False
        ):
            result = adapter.start_registration(
                captcha_provider="yescaptcha",
                yescaptcha_key="job-key",
                yescaptcha_endpoint="https://captcha.example.invalid/api",
                probe_delay_sec=12.5,
                count=1,
            )

            self.assertTrue(result["ok"])
            self.assertEqual(start_one.call_args.kwargs["probe_delay_sec"], 12.5)
            self.assertEqual(os.environ["GROK2API_REG_PROBE_DELAY_SEC"], "91")
            self.assertEqual(adapter.REGISTER_PROBE_DELAY_SEC, default_before)

    def test_batch_snapshot_and_runner_receive_same_frozen_delay(self):
        with mock.patch.object(adapter, "ensure_xconsole", return_value=None), mock.patch.object(
            adapter, "_clean_old_sessions", return_value=None
        ), mock.patch.object(
            adapter, "_mirror_reg_batch", return_value=True
        ), mock.patch.object(
            adapter, "_record_register_task", return_value=None
        ), mock.patch.object(
            adapter, "_ensure_registration_watchdog", return_value=None
        ), mock.patch.object(
            adapter,
            "_spawn_batch_runner",
            return_value={"ok": True, "batch_id": "stub"},
        ) as spawn, mock.patch.object(adapter.time, "sleep", return_value=None):
            result = adapter.start_registration(
                captcha_provider="yescaptcha",
                yescaptcha_key="job-key",
                yescaptcha_endpoint="https://captcha.example.invalid/api",
                probe_delay_sec=17.25,
                count=2,
                concurrency=1,
            )

        bid = str(result["batch_id"])
        try:
            with adapter._lock:
                batch = dict(adapter._batches[bid])
            self.assertEqual(batch["reg_config"]["probe_delay_sec"], 17.25)
            self.assertEqual(spawn.call_args.kwargs["probe_delay_sec"], 17.25)
        finally:
            with adapter._lock:
                adapter._batches.pop(bid, None)

    def test_session_persists_normalized_delay(self):
        receiver = object()
        with mock.patch.object(
            adapter, "_make_email_receiver", return_value=("delay@example.invalid", receiver)
        ), mock.patch.object(adapter, "_mirror_reg_sess", return_value=None), mock.patch.object(
            adapter, "_mirror_reg_batch", return_value=True
        ):
            result = adapter._prepare_registration_session(
                captcha_provider="yescaptcha",
                captcha_endpoint="https://captcha.example.invalid/api",
                yescaptcha_key="job-key",
                proxy="",
                probe_delay_sec=999,
            )

        sid = str(result["id"])
        try:
            with adapter._lock:
                self.assertEqual(adapter._sessions[sid]["probe_delay_sec"], 600.0)
        finally:
            with adapter._lock:
                adapter._sessions.pop(sid, None)

    def test_legacy_batch_resume_uses_process_start_default(self):
        bid = "legacy-probe-delay"
        batch = {
            "id": bid,
            "status": "running",
            "count": 2,
            "finished": 0,
            "session_ids": [],
            "reg_config": {
                "captcha_provider": "yescaptcha",
                "captcha_endpoint": "https://captcha.example.invalid/api",
                "yescaptcha_key": "job-key",
                "concurrency": 1,
                "stagger_ms": 400,
            },
        }
        with adapter._lock:
            previous = adapter._batches.get(bid)
            adapter._batches[bid] = dict(batch)
        try:
            with mock.patch.object(adapter, "_load_reg_batch", return_value=batch), mock.patch.object(
                adapter, "_reg_redis", return_value=False
            ), mock.patch.object(
                adapter, "_reg_redis_configured", return_value=False
            ), mock.patch.object(
                adapter,
                "reclaim_orphaned_registration_sessions",
                return_value={"ok": True, "reclaimed": 0},
            ), mock.patch.object(
                adapter, "_mirror_reg_batch", return_value=True
            ), mock.patch.object(
                adapter, "_ensure_registration_watchdog", return_value=None
            ), mock.patch.object(
                adapter,
                "_spawn_batch_runner",
                return_value={"ok": True, "batch_id": bid},
            ) as spawn:
                result = adapter.resume_registration_batch(bid)

            self.assertTrue(result["ok"])
            self.assertEqual(
                spawn.call_args.kwargs["probe_delay_sec"],
                adapter.REGISTER_PROBE_DELAY_SEC,
            )
        finally:
            with adapter._lock:
                if previous is None:
                    adapter._batches.pop(bid, None)
                else:
                    adapter._batches[bid] = previous

    def test_probe_phase_no_longer_reads_mutable_global_or_environment(self):
        source = inspect.getsource(adapter._run_registration)
        self.assertNotIn("REGISTER_PROBE_DELAY_SEC", source)
        self.assertNotIn("GROK2API_REG_PROBE_DELAY_SEC", source)
        self.assertIn("delay = job_probe_delay", source)


if __name__ == "__main__":
    unittest.main()
