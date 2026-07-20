from __future__ import annotations

import importlib
import sys
import types
import unittest
from unittest import mock

from grok2api.upstream import proxy_pool

try:
    sso = importlib.import_module("scripts.sso_to_auth_json")
except ModuleNotFoundError as exc:
    if exc.name != "curl_cffi":
        raise
    fake_curl = types.ModuleType("curl_cffi")
    fake_curl.requests = types.SimpleNamespace()
    with mock.patch.dict(sys.modules, {"curl_cffi": fake_curl}):
        sso = importlib.import_module("scripts.sso_to_auth_json")


class SSOProxyAffinityTests(unittest.TestCase):
    def test_empty_string_freezes_direct_flow_without_reselecting_pool(self):
        with mock.patch.object(
            proxy_pool,
            "resolve_proxy_for_request",
            side_effect=AssertionError("global pool must not be reselected"),
        ) as resolve:
            self.assertEqual(sso._proxy_kwargs(""), {})  # noqa: SLF001
        resolve.assert_not_called()

    def test_explicit_endpoint_is_used_for_both_http_schemes(self):
        endpoint = "http://127.0.0.1:24567"
        self.assertEqual(
            sso._proxy_kwargs(endpoint),  # noqa: SLF001
            {"proxies": {"http": endpoint, "https": endpoint}},
        )

    def test_configured_pool_failure_propagates_instead_of_going_direct(self):
        with mock.patch.object(
            proxy_pool,
            "resolve_proxy_for_request",
            side_effect=RuntimeError("node core unavailable"),
        ):
            with self.assertRaisesRegex(RuntimeError, "node core unavailable"):
                sso._proxy_kwargs(None)  # noqa: SLF001


if __name__ == "__main__":
    unittest.main()
