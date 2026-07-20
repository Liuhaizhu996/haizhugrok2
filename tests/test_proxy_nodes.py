from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from grok2api.upstream import proxy_nodes
from grok2api.upstream.proxy_pool import (
    _mask_proxy_url,
    canonicalize_proxy_line,
    get_outbound_proxy_source,
    invalidate_outbound_proxy_cache,
    parse_proxy_pool,
    validate_proxy_pool,
)


def _b64(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _sample_uris() -> dict[str, str]:
    vmess_payload = json.dumps(
        {
            "v": "2",
            "ps": "VMess Node",
            "add": "vmess.example.test",
            "port": "443",
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "cdn.example.test",
            "path": "/vmess",
            "tls": "tls",
            "sni": "vmess.example.test",
            "alpn": "h2,http/1.1",
        },
        separators=(",", ":"),
    )
    return {
        "ss": (
            f"ss://{_b64('aes-256-gcm:ss-secret')}@ss.example.test:8388"
            "#SS%20Node"
        ),
        "vmess": f"vmess://{_b64(vmess_payload)}",
        "vless": (
            "vless://22222222-2222-2222-2222-222222222222@"
            "vless.example.test:443?encryption=none&security=reality&type=grpc"
            "&sni=vless.example.test&pbk=PUBLIC_KEY&sid=abcd"
            "&serviceName=g2a-service&fp=chrome&alpn=h2%2Chttp%2F1.1"
            "#VLESS%20Node"
        ),
        "trojan": (
            "trojan://trojan-secret@trojan.example.test:443?security=tls"
            "&type=ws&host=cdn.example.test&path=%2Ftrojan"
            "&alpn=h2%2Chttp%2F1.1#Trojan%20Node"
        ),
        "hysteria2": (
            "hysteria2://hy2-secret@hy2.example.test:443?sni=hy2.example.test"
            "&insecure=1&obfs=salamander&obfs-password=obfs-secret"
            "&alpn=h3%2Ch2#Hysteria2%20Node"
        ),
    }


class ProxyNodeParserTests(unittest.TestCase):
    def test_all_five_share_link_protocols_compile_to_mihomo_proxies(self):
        uris = _sample_uris()
        nodes = {scheme: proxy_nodes.parse_proxy_node(uri) for scheme, uri in uris.items()}

        self.assertEqual(set(nodes), {"ss", "vmess", "vless", "trojan", "hysteria2"})
        for scheme, node in nodes.items():
            self.assertEqual(node.protocol, scheme)
            self.assertEqual(node.mihomo_proxy["type"], scheme)
            self.assertEqual(node.mihomo_proxy["name"], node.core_name)
            self.assertTrue(node.node_id)
            self.assertTrue(node.server.endswith(".example.test"))
            self.assertGreater(node.port, 0)

        self.assertEqual(nodes["ss"].mihomo_proxy["cipher"], "aes-256-gcm")
        self.assertEqual(nodes["ss"].mihomo_proxy["password"], "ss-secret")

        vmess = nodes["vmess"].mihomo_proxy
        self.assertEqual(vmess["uuid"], "11111111-1111-1111-1111-111111111111")
        self.assertEqual(vmess["network"], "ws")
        self.assertEqual(vmess["ws-opts"]["headers"]["Host"], "cdn.example.test")
        self.assertTrue(vmess["tls"])
        self.assertEqual(vmess["alpn"], ["h2", "http/1.1"])

        vless = nodes["vless"].mihomo_proxy
        self.assertEqual(vless["network"], "grpc")
        self.assertEqual(vless["grpc-opts"]["grpc-service-name"], "g2a-service")
        self.assertEqual(vless["reality-opts"]["public-key"], "PUBLIC_KEY")
        self.assertEqual(vless["reality-opts"]["short-id"], "abcd")

        trojan = nodes["trojan"].mihomo_proxy
        self.assertEqual(trojan["password"], "trojan-secret")
        self.assertEqual(trojan["network"], "ws")
        self.assertTrue(trojan["tls"])

        hysteria2 = nodes["hysteria2"].mihomo_proxy
        self.assertEqual(hysteria2["password"], "hy2-secret")
        self.assertEqual(hysteria2["obfs"], "salamander")
        self.assertEqual(hysteria2["obfs-password"], "obfs-secret")
        self.assertEqual(hysteria2["alpn"], ["h3", "h2"])

    def test_whole_document_base64_subscription_is_decoded_before_parsing(self):
        uris = list(_sample_uris().values())
        encoded_subscription = _b64("\n".join(uris))

        split = proxy_nodes.split_import_text(encoded_subscription)
        parsed = proxy_nodes.parse_proxy_nodes(split)

        self.assertEqual(split, uris)
        self.assertEqual(
            [node.protocol for node in parsed],
            ["ss", "vmess", "vless", "trojan", "hysteria2"],
        )

    def test_node_query_commas_and_semicolons_are_not_treated_as_pool_separators(self):
        ss_uri = (
            f"ss://{_b64('aes-256-gcm:plugin-secret')}@ss-plugin.example.test:8388"
            "?plugin=v2ray-plugin;mode=websocket;host=cdn.example.test#Plugin"
        )
        vless_uri = (
            "vless://33333333-3333-3333-3333-333333333333@"
            "vless-alpn.example.test:443?encryption=none&security=tls&type=ws"
            "&host=cdn.example.test&path=%2Fws&alpn=h2,http/1.1#ALPN"
        )

        split = proxy_nodes.split_import_text(f"{ss_uri}\n{vless_uri}")

        self.assertEqual(split, [ss_uri, vless_uri])
        ss_node, vless_node = proxy_nodes.parse_proxy_nodes(split)
        self.assertEqual(ss_node.mihomo_proxy["plugin"], "v2ray-plugin")
        self.assertEqual(ss_node.mihomo_proxy["plugin-opts"]["mode"], "websocket")
        self.assertEqual(
            ss_node.mihomo_proxy["plugin-opts"]["host"], "cdn.example.test"
        )
        self.assertEqual(vless_node.mihomo_proxy["alpn"], ["h2", "http/1.1"])

    def test_http_upgrade_xhttp_mode_and_single_percent_decode_are_preserved(self):
        upgrade = proxy_nodes.parse_proxy_node(
            "vless://44444444-4444-4444-4444-444444444444@up.example.test:443"
            "?encryption=none&security=tls&type=httpupgrade"
            "&host=cdn.example.test&path=%252Fedge#Upgrade"
        ).mihomo_proxy
        self.assertEqual(upgrade["network"], "ws")
        self.assertTrue(upgrade["ws-opts"]["v2ray-http-upgrade"])
        self.assertEqual(upgrade["ws-opts"]["path"], "%2Fedge")

        xhttp = proxy_nodes.parse_proxy_node(
            "vless://55555555-5555-5555-5555-555555555555@xhttp.example.test:443"
            "?encryption=none&security=tls&type=xhttp&mode=stream-up"
            "&host=cdn.example.test&path=%2Fxhttp#XHTTP"
        ).mihomo_proxy
        self.assertEqual(xhttp["network"], "xhttp")
        self.assertEqual(xhttp["xhttp-opts"]["mode"], "stream-up")
        self.assertEqual(xhttp["xhttp-opts"]["path"], "/xhttp")

    def test_modern_tls_ech_certificate_pin_and_verify_name_are_preserved(self):
        vless = proxy_nodes.parse_proxy_node(
            "vless://66666666-6666-6666-6666-666666666666@tls.example.test:443"
            "?encryption=none&security=tls&type=ws&path=%2Fedge"
            "&ech=ECH_CONFIG&pcs=AA%3ABB%3ACC&vcn=cert.example.test"
        ).mihomo_proxy
        self.assertEqual(vless["client-fingerprint"], "chrome")
        self.assertEqual(vless["fingerprint"], "AA:BB:CC")
        self.assertEqual(vless["name-cert-verify"], "cert.example.test")
        self.assertEqual(
            vless["ech-opts"],
            {"enable": True, "config": "ECH_CONFIG"},
        )

        trojan = proxy_nodes.parse_proxy_node(
            "trojan://secret@trojan-modern.example.test:443?security=tls"
            "&ech=&pcs=11%3A22%3A33&vcn=trojan-cert.example.test"
        ).mihomo_proxy
        self.assertEqual(trojan["fingerprint"], "11:22:33")
        self.assertEqual(
            trojan["name-cert-verify"], "trojan-cert.example.test"
        )
        self.assertEqual(
            trojan["ech-opts"],
            {"enable": True, "config": ""},
        )

    def test_standard_vmess_uri_and_xhttp_extra_are_compiled(self):
        vmess = proxy_nodes.parse_proxy_node(
            "vmess://77777777-7777-7777-7777-777777777777@"
            "vmess-uri.example.test:443?encryption=auto&security=tls&type=ws"
            "&host=cdn.example.test&path=%2Fws&ed=2048&eh=X-Early-Data"
            "&sni=vmess-uri.example.test#VMess%20URI"
        )
        self.assertEqual(vmess.protocol, "vmess")
        self.assertEqual(vmess.display_name, "VMess URI")
        self.assertEqual(vmess.mihomo_proxy["alterId"], 0)
        self.assertEqual(vmess.mihomo_proxy["client-fingerprint"], "chrome")
        self.assertEqual(vmess.mihomo_proxy["ws-opts"]["max-early-data"], 2048)
        self.assertEqual(
            vmess.mihomo_proxy["ws-opts"]["early-data-header-name"],
            "X-Early-Data",
        )

        extra = json.dumps(
            {
                "noGRPCHeader": True,
                "sessionIDTable": "base36",
                "sessionIDLength": "16-24",
                "xmux": {
                    "maxConcurrency": "8-16",
                    "hKeepAlivePeriod": 15,
                },
            },
            separators=(",", ":"),
        )
        xhttp = proxy_nodes.parse_proxy_node(
            "vless://88888888-8888-8888-8888-888888888888@"
            "xhttp-extra.example.test:443?encryption=none&security=tls"
            "&type=xhttp&mode=packet-up&path=%2Fx&extra="
            + extra.replace("{", "%7B").replace("}", "%7D").replace('"', "%22")
        ).mihomo_proxy["xhttp-opts"]
        self.assertTrue(xhttp["no-grpc-header"])
        self.assertEqual(xhttp["session-table"], "base36")
        self.assertEqual(xhttp["session-length"], "16-24")
        self.assertEqual(xhttp["reuse-settings"]["max-concurrency"], "8-16")
        self.assertEqual(xhttp["reuse-settings"]["h-keep-alive-period"], 15)

    def test_legacy_vmess_reality_is_not_silently_downgraded(self):
        payload = json.dumps(
            {
                "v": "2",
                "add": "legacy-reality.example.test",
                "port": "443",
                "id": "12121212-1212-1212-1212-121212121212",
                "aid": "0",
                "net": "grpc",
                "tls": "reality",
                "sni": "legacy-reality.example.test",
                "pbk": "REALITY_PUBLIC_KEY",
                "sid": "cafe",
                "serviceName": "legacy-reality",
            },
            separators=(",", ":"),
        )

        proxy = proxy_nodes.parse_proxy_node(f"vmess://{_b64(payload)}").mihomo_proxy

        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["network"], "grpc")
        self.assertEqual(proxy["reality-opts"]["public-key"], "REALITY_PUBLIC_KEY")
        self.assertEqual(proxy["reality-opts"]["short-id"], "cafe")

    def test_tcp_http_header_maps_to_http_transport_for_standard_and_legacy_links(self):
        standard = proxy_nodes.parse_proxy_node(
            "vless://13131313-1313-1313-1313-131313131313@"
            "http-header.example.test:80?encryption=none&type=tcp&headerType=http"
            "&host=cdn.example.test&path=%2Fedge"
        ).mihomo_proxy
        self.assertEqual(standard["network"], "http")
        self.assertEqual(standard["http-opts"]["path"], ["/edge"])
        self.assertEqual(
            standard["http-opts"]["headers"]["Host"], ["cdn.example.test"]
        )

        payload = json.dumps(
            {
                "v": "2",
                "add": "legacy-http.example.test",
                "port": "80",
                "id": "14141414-1414-1414-1414-141414141414",
                "aid": "0",
                "net": "tcp",
                "type": "http",
                "host": "legacy-cdn.example.test",
                "path": "/legacy",
                "tls": "none",
            },
            separators=(",", ":"),
        )
        legacy = proxy_nodes.parse_proxy_node(f"vmess://{_b64(payload)}").mihomo_proxy
        self.assertEqual(legacy["network"], "http")
        self.assertEqual(legacy["http-opts"]["path"], ["/legacy"])

    def test_invalid_vless_userinfo_and_multi_value_tls_constraints_fail_closed(self):
        with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "only the uuid"):
            proxy_nodes.parse_proxy_node(
                "vless://15151515-1515-1515-1515-151515151515:extra@"
                "userinfo.example.test:443?encryption=none&security=tls"
            )

        with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "fingerprints"):
            proxy_nodes.parse_proxy_node(
                "vless://16161616-1616-1616-1616-161616161616@"
                "pins.example.test:443?encryption=none&security=tls&pcs=AA,BB"
            )

        with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "verification names"):
            proxy_nodes.parse_proxy_node(
                "trojan://secret@verify.example.test:443?security=tls"
                "&vcn=one.example.test,two.example.test"
            )

    def test_unsupported_transport_variants_fail_instead_of_silent_downgrade(self):
        with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "gRPC mode"):
            proxy_nodes.parse_proxy_node(
                "vless://99999999-9999-9999-9999-999999999999@grpc.example.test:443"
                "?encryption=none&security=tls&type=grpc&mode=multi"
                "&serviceName=test"
            )
        with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "downloadSettings"):
            proxy_nodes.parse_proxy_node(
                "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@xhttp.example.test:443"
                "?encryption=none&security=tls&type=xhttp"
                "&extra=%7B%22downloadSettings%22%3A%7B%7D%7D"
            )
        with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "header type"):
            proxy_nodes.parse_proxy_node(
                "vmess://17171717-1717-1717-1717-171717171717@"
                "header.example.test:443?encryption=auto&security=tls"
                "&type=tcp&headerType=srtp"
            )

    def test_hysteria2_official_auth_ports_tls_and_gecko_fields_are_preserved(self):
        node = proxy_nodes.parse_proxy_node(
            "hy2://alice%3Ap%40ss@hy2-hop.example.test:443,5000-6000/"
            "?sni=real.example.test&pinSHA256=AA%3ABB%3ACC&ech=QUJDRA%3D%3D"
            "&obfs=gecko&obfs-password=gecko-secret"
            "&obfs-min-packet-size=512&obfs-max-packet-size=1200#Hy2"
        )
        proxy = node.mihomo_proxy
        self.assertEqual(proxy["port"], 443)
        self.assertEqual(proxy["ports"], "443,5000-6000")
        self.assertEqual(proxy["password"], "alice:p@ss")
        self.assertEqual(proxy["fingerprint"], "AA:BB:CC")
        self.assertEqual(
            proxy["ech-opts"],
            {"enable": True, "config": "QUJDRA=="},
        )
        self.assertEqual(proxy["obfs"], "gecko")
        self.assertEqual(proxy["obfs-min-packet-size"], 512)
        self.assertEqual(proxy["obfs-max-packet-size"], 1200)

        default_port = proxy_nodes.parse_proxy_node(
            "hysteria2://secret@hy2-default.example.test?sni=real.example.test"
        )
        self.assertEqual(default_port.port, 443)

    def test_direct_proxy_requires_explicit_port_and_rejects_subscription_url(self):
        self.assertEqual(
            canonicalize_proxy_line("https://proxy.example.test:8443"),
            "https://proxy.example.test:8443",
        )
        with self.assertRaisesRegex(ValueError, "explicit port"):
            canonicalize_proxy_line("https://sub.example.test")
        with self.assertRaisesRegex(ValueError, "subscription URLs"):
            canonicalize_proxy_line(
                "https://sub.example.test:443/api/v1/subscribe?token=secret"
            )

        validated = validate_proxy_pool(
            "http://USERNAME_TOKEN:proxy-secret@proxy.example.test:8080"
        )
        self.assertTrue(validated["ok"])
        self.assertNotIn("USERNAME_TOKEN", validated["preview"][0])
        self.assertNotIn("proxy-secret", validated["preview"][0])

    def test_explicit_pool_never_inherits_unrelated_global_proxy_credentials(self):
        from grok2api.upstream import moemail

        leaked_user = "GLOBAL_USER_MUST_NOT_LEAK"
        leaked_password = "GLOBAL_PASSWORD_MUST_NOT_LEAK"
        with mock.patch.object(
            moemail, "XAI_PROXY_USERNAME", leaked_user
        ), mock.patch.object(
            moemail, "XAI_PROXY_PASSWORD", leaked_password
        ), mock.patch.dict(
            os.environ,
            {
                "GROK2API_XAI_PROXY_USERNAME": leaked_user,
                "GROK2API_XAI_PROXY_PASSWORD": leaked_password,
            },
            clear=False,
        ):
            parsed = parse_proxy_pool(
                "http://fresh-proxy.example.test:8080",
                fallback_env=False,
            )
            validated = validate_proxy_pool(
                "http://fresh-proxy.example.test:8080",
                fallback_env=False,
            )

        self.assertEqual(parsed, ["http://fresh-proxy.example.test:8080"])
        self.assertTrue(validated["ok"])
        combined = repr({"parsed": parsed, "validated": validated})
        self.assertNotIn(leaked_user, combined)
        self.assertNotIn(leaked_password, combined)

    def test_malformed_proxy_preview_never_reflects_raw_credentials(self):
        samples = {
            "http://LEAK_USER:LEAK_PASS@[broken:8080": "http://***",
            "vmess://LEAK_BASE64_SECRET": "vmess://***",
            "not-a-url:LEAK_PASSWORD": "***",
        }
        for raw, expected in samples.items():
            with self.subTest(raw=raw):
                masked = _mask_proxy_url(raw)
                self.assertEqual(masked, expected)
                self.assertNotIn("LEAK", masked)

    def test_invalid_node_errors_and_public_views_do_not_disclose_credentials(self):
        leaked_password = "DO_NOT_LEAK_BAD_NODE_PASSWORD"
        bad_uri = (
            f"trojan://{leaked_password}@bad.example.test:not-a-port"
            "?security=tls#Broken"
        )

        with self.assertRaises(proxy_nodes.ProxyNodeError) as raised:
            proxy_nodes.parse_proxy_node(bad_uri)

        error = str(raised.exception)
        self.assertNotIn(leaked_password, error)
        self.assertNotIn(bad_uri, error)
        self.assertIn("invalid port", error.lower())

        for uri in _sample_uris().values():
            node = proxy_nodes.parse_proxy_node(uri)
            masked = node.masked
            self.assertIn("://***@", masked)
            for credential in (
                "ss-secret",
                "trojan-secret",
                "hy2-secret",
                "obfs-secret",
                "11111111-1111-1111-1111-111111111111",
                "22222222-2222-2222-2222-222222222222",
                "PUBLIC_KEY",
            ):
                self.assertNotIn(credential, masked)

        manager = proxy_nodes.MihomoBridgeManager()
        core_error = manager._safe_error(  # noqa: SLF001 - redaction contract
            "password: LEAK_ONE uuid=LEAK_TWO public-key: LEAK_THREE "
            "short-id: LEAK_FOUR secret: LEAK_FIVE\n"
            'token: "LEAK SIX WITH SPACES" '
            "trojan://URI_SECRET@example.test:443"
        )
        for credential in (
            "LEAK_ONE",
            "LEAK_TWO",
            "LEAK_THREE",
            "LEAK_FOUR",
            "LEAK_FIVE",
            "LEAK SIX WITH SPACES",
            "URI_SECRET",
        ):
            self.assertNotIn(credential, core_error)


class MihomoBridgeManagerTests(unittest.TestCase):
    def test_fresh_health_ttl_skips_repeated_listener_handshakes(self):
        node = proxy_nodes.parse_proxy_node(_sample_uris()["ss"])
        manager = proxy_nodes.MihomoBridgeManager()
        now = proxy_nodes.time.monotonic()
        manager._nodes = {node.node_id: node}  # noqa: SLF001
        manager._ports = {node.node_id: 23456}  # noqa: SLF001
        manager._healthy_at = {node.node_id: now}  # noqa: SLF001
        manager._controller_healthy_at = now  # noqa: SLF001
        manager._process = mock.Mock()  # noqa: SLF001
        manager._process.poll.return_value = None  # noqa: SLF001

        with mock.patch.object(manager, "_wait_ready") as wait_ready, mock.patch.object(
            manager, "_binary"
        ) as binary:
            endpoints = manager.ensure_nodes([node])

        self.assertEqual(endpoints[node.node_id], manager.endpoint_for(node.node_id))
        wait_ready.assert_not_called()
        binary.assert_not_called()

    def test_healthy_loaded_subset_returns_without_config_reload(self):
        node = proxy_nodes.parse_proxy_node(_sample_uris()["ss"])
        manager = proxy_nodes.MihomoBridgeManager()
        manager._nodes = {node.node_id: node}  # noqa: SLF001
        manager._ports = {node.node_id: 23456}  # noqa: SLF001
        manager._process = mock.Mock()  # noqa: SLF001
        manager._process.poll.return_value = None  # noqa: SLF001

        with mock.patch.object(manager, "_binary") as binary, mock.patch.object(
            manager, "_reload_core"
        ) as reload_core, mock.patch.object(manager, "_wait_ready") as wait_ready:
            endpoints = manager.ensure_nodes([node])

        self.assertEqual(
            endpoints,
            {node.node_id: manager._endpoint(node.node_id, 23456)},  # noqa: SLF001
        )
        wait_ready.assert_called_once_with({node.node_id: 23456}, timeout=2.0)
        binary.assert_not_called()
        reload_core.assert_not_called()

    def test_status_requires_recent_authenticated_health_not_only_live_pid(self):
        node = proxy_nodes.parse_proxy_node(_sample_uris()["ss"])
        manager = proxy_nodes.MihomoBridgeManager()
        manager._nodes = {node.node_id: node}  # noqa: SLF001
        manager._ports = {node.node_id: 23456}  # noqa: SLF001
        manager._process = mock.Mock()  # noqa: SLF001
        manager._process.poll.return_value = None  # noqa: SLF001

        self.assertFalse(manager.status()["ready"])
        now = proxy_nodes.time.monotonic()
        manager._controller_healthy_at = now  # noqa: SLF001
        manager._healthy_at = {node.node_id: now}  # noqa: SLF001
        self.assertTrue(manager.status()["ready"])

    def test_recv_exact_accepts_partial_local_handshake_reads(self):
        conn = mock.Mock()
        conn.recv.side_effect = [b"\x05", b"\x02"]
        self.assertEqual(proxy_nodes._recv_exact(conn, 2), b"\x05\x02")

    def test_rendered_config_binds_each_node_to_its_own_listener_and_proxy(self):
        samples = _sample_uris()
        nodes = [
            proxy_nodes.parse_proxy_node(samples["ss"]),
            proxy_nodes.parse_proxy_node(samples["vless"]),
            proxy_nodes.parse_proxy_node(samples["trojan"]),
        ]
        manager = proxy_nodes.MihomoBridgeManager()
        by_id = {node.node_id: node for node in nodes}

        ports = manager._allocate_ports(by_id)  # noqa: SLF001 - config contract
        config = manager._render_config(by_id, ports)  # noqa: SLF001

        self.assertEqual(len(config["proxies"]), len(nodes))
        self.assertEqual(len(config["listeners"]), len(nodes))
        self.assertEqual(len(set(ports.values())), len(nodes))
        self.assertEqual(config["rules"], ["MATCH,REJECT"])
        self.assertEqual(
            {proxy["name"] for proxy in config["proxies"]},
            {node.core_name for node in nodes},
        )

        listeners = {listener["name"]: listener for listener in config["listeners"]}
        for node in nodes:
            listener = listeners[f"g2a-in-{node.node_id}"]
            self.assertEqual(listener["type"], "mixed")
            self.assertEqual(listener["listen"], "127.0.0.1")
            self.assertEqual(listener["port"], ports[node.node_id])
            self.assertEqual(listener["proxy"], node.core_name)
            username, password = manager._listener_auth(node.node_id)  # noqa: SLF001
            self.assertEqual(
                listener["users"],
                [{"username": username, "password": password}],
            )

    def test_missing_mihomo_core_fails_closed_without_publishing_endpoints(self):
        node = proxy_nodes.parse_proxy_node(_sample_uris()["ss"])
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.dict(
            os.environ,
            {
                "GROK2API_PROXY_NODE_CORE": os.path.join(
                    temp_dir, "definitely-missing-mihomo"
                ),
                "GROK2API_PROXY_NODE_WORKDIR": os.path.join(temp_dir, "state"),
            },
            clear=False,
        ):
            manager = proxy_nodes.MihomoBridgeManager()
            with mock.patch.object(
                proxy_nodes.shutil, "which", return_value=None
            ), mock.patch.object(manager, "_start_core") as start_core:
                with self.assertRaises(proxy_nodes.ProxyNodeError) as raised:
                    manager.ensure_nodes([node])

            self.assertIn("core is unavailable", str(raised.exception))
            start_core.assert_not_called()
            self.assertIsNone(manager.endpoint_for(node.node_id))
            self.assertEqual(manager.status()["node_count"], 0)
            self.assertFalse(manager.status()["enabled"])
            self.assertFalse(manager.status()["ready"])

    def test_reload_failure_without_old_config_closes_unknown_live_core(self):
        samples = _sample_uris()
        old_node = proxy_nodes.parse_proxy_node(samples["ss"])
        new_node = proxy_nodes.parse_proxy_node(
            samples["ss"].replace("ss.example.test", "ss-new.example.test")
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            manager = proxy_nodes.MihomoBridgeManager()
            manager._workdir = Path(temp_dir)  # noqa: SLF001
            manager._config_path = Path(temp_dir) / "config.yaml"  # noqa: SLF001
            manager._nodes = {old_node.node_id: old_node}  # noqa: SLF001
            manager._ports = {old_node.node_id: 23001}  # noqa: SLF001
            process = mock.Mock()
            process.poll.return_value = None
            manager._process = process  # noqa: SLF001
            staged_ports = {old_node.node_id: 23001, new_node.node_id: 23002}

            with mock.patch.object(
                manager, "_allocate_ports", return_value=staged_ports
            ), mock.patch.object(
                manager, "_binary", return_value="mihomo"
            ), mock.patch.object(
                manager, "_check_config"
            ), mock.patch.object(
                manager, "_reload_core", side_effect=RuntimeError("reload failed")
            ), mock.patch.object(manager, "_wait_ready") as wait_ready:
                with self.assertRaisesRegex(RuntimeError, "reload failed"):
                    manager.ensure_nodes([new_node])

            self.assertIsNone(manager._process)  # noqa: SLF001
            process.terminate.assert_called_once()
            wait_ready.assert_not_called()

    def test_idle_lru_nodes_are_evicted_but_active_leases_are_protected(self):
        samples = _sample_uris()
        first = proxy_nodes.parse_proxy_node(samples["ss"])
        second = proxy_nodes.parse_proxy_node(
            samples["ss"].replace("ss.example.test", "ss-second.example.test")
        )
        incoming = proxy_nodes.parse_proxy_node(
            samples["ss"].replace("ss.example.test", "ss-incoming.example.test")
        )
        manager = proxy_nodes.MihomoBridgeManager()
        manager._nodes = {  # noqa: SLF001 - exercise capacity policy
            first.node_id: first,
            second.node_id: second,
        }
        manager._ports = {first.node_id: 23001, second.node_id: 23002}  # noqa: SLF001
        manager._last_used = {first.node_id: 1.0, second.node_id: 2.0}  # noqa: SLF001

        with mock.patch.object(proxy_nodes, "MAX_NODES", 2):
            staged = manager._stage_nodes([incoming])  # noqa: SLF001
            self.assertNotIn(first.node_id, staged)
            self.assertIn(second.node_id, staged)
            self.assertIn(incoming.node_id, staged)

            first_endpoint = manager.endpoint_for(first.node_id)
            second_endpoint = manager.endpoint_for(second.node_id)
            self.assertTrue(manager.retain_endpoint(first_endpoint))
            self.assertTrue(manager.retain_endpoint(second_endpoint))
            with self.assertRaisesRegex(proxy_nodes.ProxyNodeError, "capacity is busy"):
                manager._stage_nodes([incoming])  # noqa: SLF001

            self.assertTrue(manager.release_endpoint(first_endpoint))
            self.assertFalse(manager.release_endpoint(first_endpoint))

    def test_reused_port_cannot_turn_a_stale_endpoint_into_a_different_node(self):
        samples = _sample_uris()
        old_node = proxy_nodes.parse_proxy_node(samples["ss"])
        new_node = proxy_nodes.parse_proxy_node(
            samples["ss"].replace("ss.example.test", "ss-replacement.example.test")
        )
        manager = proxy_nodes.MihomoBridgeManager()
        manager._nodes = {old_node.node_id: old_node}  # noqa: SLF001
        manager._ports = {old_node.node_id: 23001}  # noqa: SLF001
        stale_endpoint = manager.endpoint_for(old_node.node_id)

        # Model the state immediately after an LRU reload reuses the same port.
        manager._nodes = {new_node.node_id: new_node}  # noqa: SLF001
        manager._ports = {new_node.node_id: 23001}  # noqa: SLF001
        replacement_endpoint = manager.endpoint_for(new_node.node_id)

        self.assertNotEqual(stale_endpoint, replacement_endpoint)
        self.assertFalse(manager.owns_endpoint(stale_endpoint))
        self.assertFalse(manager.retain_endpoint(stale_endpoint))
        self.assertTrue(manager.retain_endpoint(replacement_endpoint))

    def test_validation_errors_do_not_load_a_partial_node_set(self):
        payload = _sample_uris()["ss"] + "\nhttps://subscription.example.test:443/path"
        with mock.patch.object(proxy_nodes, "resolve_proxy_nodes") as resolve:
            result = validate_proxy_pool(payload)

        self.assertFalse(result["ok"])
        self.assertEqual(result["proxies"], [])
        resolve.assert_not_called()


class OutboundProxySourceTests(unittest.TestCase):
    def test_settings_read_failure_reuses_last_proxy_and_never_goes_direct(self):
        from grok2api.admin import settings_store

        proxy_env = {
            "GROK2API_XAI_PROXY_POOL": "",
            "GROK2API_PROXY_POOL": "",
            "GROK2API_XAI_PROXY": "",
            "GROK2API_PROXY": "",
            "GROK_CLI_PROXY": "",
            "GROK2API_AUTO_PROXY": "",
            "GROK2API_AUTO_PROXY_DISCOVERY": "0",
        }
        invalidate_outbound_proxy_cache()
        try:
            with mock.patch.dict(os.environ, proxy_env, clear=False), mock.patch.object(
                settings_store,
                "get_outbound_proxy_config",
                return_value={
                    "enabled": True,
                    "proxy": "http://proxy-cache.example.test:8080",
                    "proxy_strategy": "sticky",
                },
            ):
                warm = get_outbound_proxy_source()
            self.assertEqual(warm["pool"], ["http://proxy-cache.example.test:8080"])

            with mock.patch.dict(os.environ, proxy_env, clear=False), mock.patch.object(
                settings_store,
                "get_outbound_proxy_config",
                side_effect=RuntimeError("database unavailable"),
            ), mock.patch.object(
                settings_store,
                "get_registration_config",
                side_effect=RuntimeError("database unavailable"),
            ):
                recovered = get_outbound_proxy_source()
            self.assertEqual(recovered["pool"], warm["pool"])
            self.assertTrue(recovered["enabled"])

            invalidate_outbound_proxy_cache()
            with mock.patch.dict(os.environ, proxy_env, clear=False), mock.patch.object(
                settings_store,
                "get_outbound_proxy_config",
                side_effect=RuntimeError("database unavailable"),
            ), mock.patch.object(
                settings_store,
                "get_registration_config",
                side_effect=RuntimeError("database unavailable"),
            ):
                with self.assertRaisesRegex(RuntimeError, "refusing direct fallback"):
                    get_outbound_proxy_source()
        finally:
            invalidate_outbound_proxy_cache()


if __name__ == "__main__":
    unittest.main()
