from __future__ import annotations

import copy
import json
import unittest
from unittest import mock

from grok2api.admin import settings_store


class SettingsStoreRedactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registration = {
            "mail_provider": "moemail",
            "api_key": "mail-api-secret-token",
            "moemail_api_key": "mail-api-secret-token",
            "yescaptcha_key": "captcha-secret-token",
            "proxy": (
                "vless://11111111-1111-1111-1111-111111111111@"
                "proxy.example.test:443?security=tls#private-node"
            ),
            "proxy_username": "registration-proxy-user",
            "proxy_password": "registration-proxy-password",
            "proxy_strategy": "round_robin",
        }
        self.outbound = {
            "enabled": True,
            "proxy": "http://uri-user:uri-password@outbound.example.test:8080",
            "proxy_username": "outbound-proxy-user",
            "proxy_password": "outbound-proxy-password",
            "proxy_strategy": "sticky",
        }

    def _setting_value(self, key: str, default=None):
        if key == "registration_config":
            return copy.deepcopy(self.registration)
        if key == "outbound_proxy_config":
            return copy.deepcopy(self.outbound)
        return default

    def _read_patches(self):
        return (
            mock.patch.object(
                settings_store,
                "_get_setting_value",
                side_effect=self._setting_value,
            ),
            mock.patch.object(
                settings_store,
                "_env_registration_defaults",
                return_value={},
            ),
            mock.patch.object(
                settings_store,
                "_env_outbound_proxy_defaults",
                return_value={},
            ),
        )

    def test_public_settings_mask_all_registration_and_outbound_credentials(self):
        read_setting, reg_env, outbound_env = self._read_patches()
        with read_setting, reg_env, outbound_env, mock.patch.object(
            settings_store,
            "_load",
            return_value={"updated_at": 1},
        ), mock.patch.object(
            settings_store,
            "_pg_settings",
            return_value=None,
        ), mock.patch(
            "grok2api.upstream.proxy_pool.outbound_pool_public_summary",
            return_value={
                "enabled": True,
                "count": 1,
                "strategy": "sticky",
                "source": "settings",
                "preview": [],
            },
        ):
            public = settings_store.get_public_settings()
            internal_reg = settings_store.get_registration_config(include_secrets=True)
            internal_outbound = settings_store.get_outbound_proxy_config(
                include_secrets=True
            )

        reg_public = public["registration_config"]
        outbound_public = public["outbound_proxy_config"]
        for key in settings_store._REG_PUBLIC_SECRET_KEYS:  # noqa: SLF001
            expected_set = bool(self.registration.get(key))
            self.assertEqual(reg_public[f"{key}_set"], expected_set)
            if expected_set:
                if key in settings_store._PROXY_SECRET_KEYS:  # noqa: SLF001
                    self.assertEqual(reg_public[key], "****")
                else:
                    self.assertNotEqual(reg_public[key], self.registration[key])
            else:
                self.assertEqual(reg_public[key], "")
        for key in settings_store._PROXY_SECRET_KEYS:  # noqa: SLF001
            self.assertTrue(outbound_public[f"{key}_set"])
            self.assertEqual(outbound_public[key], "****")

        serialized = json.dumps(public, ensure_ascii=False, sort_keys=True)
        for secret in (
            *[self.registration[key] for key in settings_store._REG_PUBLIC_SECRET_KEYS if self.registration.get(key)],  # noqa: SLF001
            *[self.outbound[key] for key in settings_store._PROXY_SECRET_KEYS],  # noqa: SLF001
        ):
            self.assertNotIn(secret, serialized)

        # Internal callers explicitly requesting secrets keep the old behavior.
        self.assertEqual(internal_reg["proxy"], self.registration["proxy"])
        self.assertEqual(internal_reg["api_key"], self.registration["api_key"])
        self.assertEqual(internal_outbound["proxy"], self.outbound["proxy"])
        self.assertEqual(
            internal_outbound["proxy_password"],
            self.outbound["proxy_password"],
        )

    def test_masked_writeback_preserves_values_and_empty_proxy_fields_clear(self):
        read_setting, reg_env, outbound_env = self._read_patches()
        with read_setting, reg_env, outbound_env:
            reg_public = settings_store.get_registration_config(include_secrets=False)
            outbound_public = settings_store.get_outbound_proxy_config(
                include_secrets=False
            )

        saved: dict[str, dict] = {}

        def capture(key: str, value):
            saved[key] = copy.deepcopy(value)
            return value

        read_setting, reg_env, outbound_env = self._read_patches()
        with read_setting, reg_env, outbound_env, mock.patch.object(
            settings_store,
            "_set_setting_value",
            side_effect=capture,
        ), mock.patch.object(
            settings_store,
            "apply_registration_config_to_runtime",
        ), mock.patch.object(
            settings_store,
            "apply_outbound_proxy_config_to_runtime",
        ):
            preserved_reg = settings_store.set_registration_config(
                {
                    key: reg_public[key]
                    for key in settings_store._REG_PUBLIC_SECRET_KEYS  # noqa: SLF001
                }
            )
            preserved_outbound = settings_store.set_outbound_proxy_config(
                {
                    key: outbound_public[key]
                    for key in settings_store._PROXY_SECRET_KEYS  # noqa: SLF001
                }
            )

            cleared_reg = settings_store.set_registration_config(
                {"proxy": "", "proxy_username": "", "proxy_password": ""}
            )
            cleared_outbound = settings_store.set_outbound_proxy_config(
                {"proxy": "", "proxy_username": "", "proxy_password": ""}
            )

        for key in settings_store._REG_PUBLIC_SECRET_KEYS:  # noqa: SLF001
            if self.registration.get(key):
                self.assertEqual(preserved_reg[key], self.registration[key])
        for key in settings_store._PROXY_SECRET_KEYS:  # noqa: SLF001
            self.assertEqual(preserved_outbound[key], self.outbound[key])
            self.assertEqual(cleared_reg[key], "")
            self.assertEqual(cleared_outbound[key], "")


if __name__ == "__main__":
    unittest.main()
