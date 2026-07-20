"""Import share-link proxy nodes and bridge them through a local Mihomo core.

The HTTP clients used by grok2api intentionally only see ordinary local HTTP
proxy endpoints.  Protocol-specific credentials and transports stay inside a
separate Mihomo process.  Every node owns a dedicated ``mixed`` listener, so
parallel registration jobs never race on a global proxy selector.

Supported share links:

* ``ss://`` (SIP002 and legacy whole-link base64)
* ``vmess://`` (legacy base64 JSON and current standard URI)
* ``vless://``
* ``trojan://``
* ``hysteria2://`` / ``hy2://``

Plain-text and whole-document base64 node-list payloads are accepted.  This
module deliberately does not fetch subscription URLs: doing so here would add
an SSRF-capable network fetcher to an otherwise local import operation.
"""

from __future__ import annotations

import atexit
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, unquote, urlsplit


NODE_SCHEMES = frozenset({"ss", "vmess", "vless", "trojan", "hysteria2", "hy2"})
DIRECT_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


class ProxyNodeError(ValueError):
    """A share link or the local protocol bridge is invalid/unavailable."""


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)) or default)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    """Read exactly ``size`` local handshake bytes or fail closed."""
    payload = bytearray()
    while len(payload) < size:
        chunk = conn.recv(size - len(payload))
        if not chunk:
            raise OSError("local proxy listener closed during handshake")
        payload.extend(chunk)
    return bytes(payload)


MAX_IMPORT_BYTES = _env_int(
    "GROK2API_PROXY_NODE_MAX_IMPORT_BYTES", 256 * 1024, 4 * 1024, 4 * 1024 * 1024
)
MAX_NODES = _env_int("GROK2API_PROXY_NODE_MAX_NODES", 128, 1, 1024)


def is_proxy_node_uri(value: str | None) -> bool:
    raw = (value or "").lstrip()
    match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://", raw)
    return bool(match and match.group(1).lower() in NODE_SCHEMES)


def _decode_base64_bytes(value: str, *, label: str) -> bytes:
    compact = re.sub(r"\s+", "", value or "")
    if not compact:
        raise ProxyNodeError(f"{label} is empty")
    if not re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        raise ProxyNodeError(f"{label} is not valid base64")
    padded = compact + ("=" * (-len(compact) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise ProxyNodeError(f"{label} is not valid base64") from exc


def _decode_base64_text(value: str, *, label: str) -> str:
    try:
        return _decode_base64_bytes(value, label=label).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProxyNodeError(f"{label} is not UTF-8 text") from exc


def _looks_like_subscription_payload(value: str) -> bool:
    return any(f"{scheme}://" in value.lower() for scheme in NODE_SCHEMES)


def _decode_subscription_blob(value: str) -> str | None:
    compact = re.sub(r"\s+", "", value or "")
    if len(compact) < 16 or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        return None
    try:
        decoded = _decode_base64_text(compact, label="subscription payload")
    except ProxyNodeError:
        return None
    if not _looks_like_subscription_payload(decoded):
        return None
    return decoded


def split_import_text(text: str | None) -> list[str]:
    """Split a local paste/base64 payload without corrupting URI query values.

    Share links are one-per-line.  Commas and semicolons are only interpreted
    for legacy direct proxy lines; node URI queries may legitimately contain
    both (``alpn=h2,http/1.1`` and Shadowsocks plugin options).
    """

    raw = (text or "").strip()
    if not raw:
        return []
    if len(raw.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise ProxyNodeError(
            f"proxy import exceeds {MAX_IMPORT_BYTES} bytes; split it into smaller batches"
        )

    decoded = _decode_subscription_blob(raw)
    if decoded is not None:
        raw = decoded.strip()

    out: list[str] = []
    seen: set[str] = set()
    for original in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = original.strip()
        if not line or line.startswith("#"):
            continue

        nested = None if is_proxy_node_uri(line) else _decode_subscription_blob(line)
        if nested is not None:
            for item in split_import_text(nested):
                if item not in seen:
                    seen.add(item)
                    out.append(item)
            continue

        parts = [line]
        if not is_proxy_node_uri(line):
            # Preserve a normal URL containing query separators.  This keeps
            # backwards compatibility for host:port and comma/semicolon lists.
            if ";" in line and "?" not in line:
                parts = [part.strip() for part in line.split(";") if part.strip()]
            elif "," in line and "?" not in line:
                parts = [part.strip() for part in line.split(",") if part.strip()]

        for item in parts:
            if item and not item.startswith("#") and item not in seen:
                seen.add(item)
                out.append(item)

    if len(out) > MAX_NODES:
        raise ProxyNodeError(
            f"proxy import has {len(out)} entries; maximum is {MAX_NODES}"
        )
    return out


def _one(query: dict[str, list[str]], *names: str, default: str = "") -> str:
    for name in names:
        values = query.get(name)
        if values:
            return str(values[0]).strip()
    return default


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "allow"}


def _port(value: Any, *, protocol: str) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ProxyNodeError(f"{protocol} node has an invalid port") from exc
    if parsed < 1 or parsed > 65535:
        raise ProxyNodeError(f"{protocol} node port must be between 1 and 65535")
    return parsed


def _authority(value: str, *, protocol: str) -> tuple[str, int]:
    parsed = urlsplit("//" + value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ProxyNodeError(f"{protocol} node has an invalid port") from exc
    if not parsed.hostname or port is None:
        raise ProxyNodeError(f"{protocol} node must include server and port")
    return parsed.hostname, _port(port, protocol=protocol)


def _split_hysteria2_ports(raw: str) -> tuple[str, str]:
    """Normalize a Hysteria2 multi-port authority for urlsplit.

    Mirrors Mihomo's converter: keep the complete port range in the
    ``ports`` field while parsing the first port as the required scalar port.
    """
    scheme_at = raw.find("://")
    if scheme_at < 0:
        return raw, ""
    head, rest = raw[: scheme_at + 3], raw[scheme_at + 3 :]
    end = len(rest)
    for marker in "/?#":
        found = rest.find(marker)
        if found >= 0:
            end = min(end, found)
    authority, tail = rest[:end], rest[end:]
    userinfo = ""
    hostports = authority
    if "@" in authority:
        raw_user, hostports = authority.rsplit("@", 1)
        userinfo = raw_user + "@"
    # Mihomo's URI converter intentionally excludes bracketed IPv6 from this
    # rewrite because its colons are ambiguous with the hopping syntax.
    if "]" in hostports or ":" not in hostports:
        return raw, ""
    host, ports = hostports.rsplit(":", 1)
    if not host or ("," not in ports and "-" not in ports):
        return raw, ""
    first = re.split(r"[,-]", ports, maxsplit=1)[0]
    if not first:
        return raw, ""
    return f"{head}{userinfo}{host}:{first}{tail}", ports


def _validate_hysteria2_ports(value: str) -> None:
    if not value or len(value) > 256:
        raise ProxyNodeError("hysteria2 port hopping value is invalid")
    for item in value.split(","):
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", item)
        if not match:
            raise ProxyNodeError("hysteria2 port hopping value is invalid")
        start = _port(match.group(1), protocol="hysteria2")
        end = _port(match.group(2), protocol="hysteria2") if match.group(2) else start
        if start > end:
            raise ProxyNodeError("hysteria2 port hopping range is reversed")


def _name(fragment: str, protocol: str, server: str, port: int) -> str:
    raw = unquote(fragment or "").strip()
    if not raw:
        raw = f"{protocol}-{server}:{port}"
    # Names are display-only.  Bound their size and remove control characters.
    return re.sub(r"[\x00-\x1f\x7f]", "", raw)[:96]


def _alpn(value: str) -> list[str]:
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def _apply_xhttp_extra(opts: dict[str, Any], raw: str) -> None:
    """Map Xray XHTTP ``extra`` JSON fields supported by Mihomo."""
    value = str(raw or "").strip()
    if not value:
        return
    try:
        extra = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ProxyNodeError("xhttp extra is not valid JSON") from exc
    if not isinstance(extra, dict):
        raise ProxyNodeError("xhttp extra must be a JSON object")
    if extra.get("downloadSettings") is not None:
        # A partial conversion would silently send one side of XHTTP through
        # the wrong destination. Reject until the complete nested transport
        # can be represented, instead of pretending the link is supported.
        raise ProxyNodeError("xhttp downloadSettings is not supported")

    scalar_fields = {
        "noGRPCHeader": "no-grpc-header",
        "xPaddingBytes": "x-padding-bytes",
        "xPaddingObfsMode": "x-padding-obfs-mode",
        "xPaddingKey": "x-padding-key",
        "xPaddingHeader": "x-padding-header",
        "xPaddingPlacement": "x-padding-placement",
        "xPaddingMethod": "x-padding-method",
        "uplinkHttpMethod": "uplink-http-method",
        "sessionIDPlacement": "session-placement",
        "sessionPlacement": "session-placement",
        "sessionIDKey": "session-key",
        "sessionKey": "session-key",
        "sessionIDTable": "session-table",
        "sessionIDLength": "session-length",
        "seqPlacement": "seq-placement",
        "seqKey": "seq-key",
        "uplinkDataPlacement": "uplink-data-placement",
        "uplinkDataKey": "uplink-data-key",
        "uplinkChunkSize": "uplink-chunk-size",
        "scMaxEachPostBytes": "sc-max-each-post-bytes",
        "scMinPostsIntervalMs": "sc-min-posts-interval-ms",
    }
    for source, target in scalar_fields.items():
        if source not in extra or extra[source] is None:
            continue
        item = extra[source]
        if isinstance(item, bool):
            opts[target] = item
        elif isinstance(item, (str, int, float)):
            opts[target] = str(int(item)) if isinstance(item, float) and item.is_integer() else item
        else:
            raise ProxyNodeError(f"xhttp extra field {source} has an invalid type")

    xmux = extra.get("xmux")
    if xmux is not None:
        if not isinstance(xmux, dict):
            raise ProxyNodeError("xhttp extra xmux must be a JSON object")
        reuse: dict[str, Any] = {}
        for source, target in (
            ("maxConnections", "max-connections"),
            ("maxConcurrency", "max-concurrency"),
            ("cMaxReuseTimes", "c-max-reuse-times"),
            ("hMaxRequestTimes", "h-max-request-times"),
            ("hMaxReusableSecs", "h-max-reusable-secs"),
            ("hKeepAlivePeriod", "h-keep-alive-period"),
        ):
            if source not in xmux or xmux[source] is None:
                continue
            item = xmux[source]
            if not isinstance(item, (str, int, float)) or isinstance(item, bool):
                raise ProxyNodeError(f"xhttp xmux field {source} has an invalid type")
            if source == "hKeepAlivePeriod":
                try:
                    reuse[target] = int(item)
                except (TypeError, ValueError) as exc:
                    raise ProxyNodeError(
                        "xhttp xmux hKeepAlivePeriod is invalid"
                    ) from exc
            else:
                reuse[target] = str(int(item)) if isinstance(item, float) and item.is_integer() else str(item)
        if reuse:
            opts["reuse-settings"] = reuse


def _apply_transport(
    proxy: dict[str, Any],
    *,
    network: str,
    header_type: str = "",
    host: str = "",
    path: str = "",
    service_name: str = "",
    xhttp_mode: str = "",
    xhttp_extra: str = "",
    grpc_mode: str = "",
    grpc_authority: str = "",
    early_data: str = "",
    early_data_header: str = "",
    allow_xhttp: bool = False,
) -> None:
    requested_net = (network or "tcp").strip().lower()
    requested_header = (header_type or "").strip().lower()
    if requested_header not in {"", "none"}:
        if requested_net in {"tcp", "raw"} and requested_header == "http":
            # Xray's legacy TCP HTTP header maps to Mihomo's HTTP transport.
            requested_net = "http"
        else:
            raise ProxyNodeError(
                f"unsupported {requested_net or 'tcp'} header type: {requested_header}"
            )
    http_upgrade = requested_net in {"httpupgrade", "http-upgrade"}
    aliases = {
        "websocket": "ws",
        "httpupgrade": "ws",
        "http-upgrade": "ws",
        "gun": "grpc",
        "raw": "tcp",
    }
    net = requested_net
    net = aliases.get(net, net)
    allowed = {"tcp", "ws", "grpc", "http", "h2"}
    if allow_xhttp:
        allowed.add("xhttp")
    if net not in allowed:
        raise ProxyNodeError(f"unsupported transport: {net}")
    if net == "tcp":
        return
    proxy["network"] = net
    # Query strings have already been decoded once by parse_qs. A second
    # unquote would corrupt legitimate literal percent sequences.
    clean_path = str(path or "") or "/"
    clean_host = str(host or "").strip()
    if net == "ws":
        opts: dict[str, Any] = {"path": clean_path}
        if clean_host:
            opts["headers"] = {"Host": clean_host}
        if http_upgrade:
            opts["v2ray-http-upgrade"] = True
        if early_data:
            try:
                max_early_data = int(str(early_data).strip())
            except ValueError as exc:
                raise ProxyNodeError("WebSocket early-data size is invalid") from exc
            if max_early_data < 0:
                raise ProxyNodeError("WebSocket early-data size is invalid")
            opts["max-early-data"] = max_early_data
            if http_upgrade:
                opts["v2ray-http-upgrade-fast-open"] = True
            else:
                opts["early-data-header-name"] = "Sec-WebSocket-Protocol"
        if early_data_header:
            opts["early-data-header-name"] = str(early_data_header).strip()
        proxy["ws-opts"] = opts
    elif net == "grpc":
        mode = str(grpc_mode or "").strip().lower()
        if mode and mode != "gun":
            raise ProxyNodeError(f"unsupported gRPC mode: {mode}")
        if str(grpc_authority or "").strip():
            raise ProxyNodeError("gRPC authority override is not supported")
        proxy["grpc-opts"] = {
            "grpc-service-name": str(service_name or path or "").lstrip("/")
        }
    elif net == "h2":
        opts = {"path": clean_path}
        if clean_host:
            opts["host"] = [part.strip() for part in clean_host.split(",") if part.strip()]
        proxy["h2-opts"] = opts
    elif net == "http":
        opts = {"path": [clean_path]}
        if clean_host:
            opts["headers"] = {"Host": [clean_host]}
        proxy["http-opts"] = opts
    elif net == "xhttp":
        opts = {"path": clean_path}
        if clean_host:
            opts["host"] = clean_host
        mode = str(xhttp_mode or "").strip().lower()
        if mode:
            if mode not in {"auto", "stream-one", "stream-up", "packet-up"}:
                raise ProxyNodeError(f"unsupported xhttp mode: {mode}")
            opts["mode"] = mode
        _apply_xhttp_extra(opts, xhttp_extra)
        proxy["xhttp-opts"] = opts


def _apply_tls(
    proxy: dict[str, Any],
    *,
    security: str,
    sni: str,
    insecure: Any,
    fingerprint: str,
    alpn: str,
    public_key: str = "",
    short_id: str = "",
    certificate_fingerprint: str = "",
    name_cert_verify: str = "",
    ech: str | None = None,
) -> None:
    sec = (security or "").strip().lower()
    if sec in {"", "none", "false", "0"}:
        return
    if sec not in {"tls", "reality", "true", "1"}:
        raise ProxyNodeError(f"unsupported TLS security mode: {sec}")
    proxy["tls"] = True
    if sni:
        proxy["servername"] = str(sni).strip()
    proxy["skip-cert-verify"] = _truthy(insecure)
    fp = (fingerprint or "").strip()
    if fp and fp.lower() not in {"none", "off"}:
        proxy["client-fingerprint"] = fp
    cert_fp = (certificate_fingerprint or "").strip()
    if cert_fp:
        if "," in cert_fp:
            raise ProxyNodeError(
                "multiple certificate fingerprints (pcs) are not supported"
            )
        # Mihomo's ``fingerprint`` is certificate pinning; do not confuse it
        # with the uTLS ``client-fingerprint`` field above.
        proxy["fingerprint"] = cert_fp
    verify_name = (name_cert_verify or "").strip()
    if verify_name:
        if "," in verify_name:
            raise ProxyNodeError(
                "multiple certificate verification names (vcn) are not supported"
            )
        proxy["name-cert-verify"] = verify_name
    alpns = _alpn(alpn)
    if alpns:
        proxy["alpn"] = alpns
    if ech is not None:
        # An explicitly empty ECH value means DNS discovery according to the
        # VLESS share-link standard, so presence and value are distinct here.
        proxy["ech-opts"] = {"enable": True, "config": str(ech).strip()}
    if sec == "reality":
        if not public_key:
            raise ProxyNodeError("Reality node is missing its public key (pbk)")
        reality: dict[str, Any] = {"public-key": str(public_key).strip()}
        if short_id:
            reality["short-id"] = str(short_id).strip()
        proxy["reality-opts"] = reality


def _node_identity(proxy: dict[str, Any]) -> str:
    stable = {key: value for key, value in proxy.items() if key != "name"}
    payload = json.dumps(stable, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


@dataclass(frozen=True)
class ProxyNode:
    node_id: str
    protocol: str
    display_name: str
    server: str
    port: int
    mihomo_proxy: dict[str, Any]

    @property
    def core_name(self) -> str:
        return f"g2a-{self.node_id}"

    @property
    def masked(self) -> str:
        host = self.server
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"{self.protocol}://***@{host}:{self.port}"


def _finish_node(
    *, protocol: str, display_name: str, server: str, port: int, proxy: dict[str, Any]
) -> ProxyNode:
    identity = _node_identity(proxy)
    final = dict(proxy)
    final["name"] = f"g2a-{identity}"
    return ProxyNode(
        node_id=identity,
        protocol=protocol,
        display_name=display_name,
        server=server,
        port=port,
        mihomo_proxy=final,
    )


def _parse_ss(raw: str) -> ProxyNode:
    value = raw[len("ss://") :]
    body, _, fragment = value.partition("#")
    body, sep, query_text = body.partition("?")
    query = parse_qs(query_text, keep_blank_values=True) if sep else {}

    if "@" in body:
        userinfo, authority = body.rsplit("@", 1)
        decoded_userinfo = unquote(userinfo)
        if ":" not in decoded_userinfo:
            decoded_userinfo = _decode_base64_text(decoded_userinfo, label="ss credentials")
    else:
        decoded = _decode_base64_text(body, label="legacy ss link")
        if "@" not in decoded:
            raise ProxyNodeError("legacy ss link must contain credentials and server")
        decoded_userinfo, authority = decoded.rsplit("@", 1)

    if ":" not in decoded_userinfo:
        raise ProxyNodeError("ss node credentials must contain cipher and password")
    cipher, password = decoded_userinfo.split(":", 1)
    cipher = cipher.strip()
    if not cipher or not password:
        raise ProxyNodeError("ss node cipher/password is empty")
    server, port = _authority(authority.rstrip("/"), protocol="ss")
    proxy: dict[str, Any] = {
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": cipher,
        "password": password,
        "udp": True,
    }

    plugin_value = _one(query, "plugin")
    if plugin_value:
        chunks = [item.strip() for item in plugin_value.split(";") if item.strip()]
        plugin = chunks[0].lower() if chunks else ""
        plugin_aliases = {"simple-obfs": "obfs", "obfs-local": "obfs"}
        plugin = plugin_aliases.get(plugin, plugin)
        if plugin not in {"obfs", "v2ray-plugin", "gost-plugin"}:
            raise ProxyNodeError(f"unsupported ss plugin: {plugin or 'empty'}")
        opts: dict[str, Any] = {}
        for chunk in chunks[1:]:
            if "=" in chunk:
                key, val = chunk.split("=", 1)
                opts[key.strip()] = val.strip()
            else:
                opts[chunk] = True
        if plugin in {"v2ray-plugin", "gost-plugin"} and opts.get("mode") == "ws":
            opts["mode"] = "websocket"
        proxy["plugin"] = plugin
        if opts:
            proxy["plugin-opts"] = opts

    return _finish_node(
        protocol="ss",
        display_name=_name(fragment, "ss", server, port),
        server=server,
        port=port,
        proxy=proxy,
    )


def _parse_vmess_uri(raw: str) -> ProxyNode:
    parsed = urlsplit(raw)
    query = parse_qs(parsed.query, keep_blank_values=True)
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ProxyNodeError("vmess node has an invalid port") from exc
    server = parsed.hostname or ""
    user_id = unquote(parsed.username or "").strip()
    if not server or parsed_port is None or not user_id:
        raise ProxyNodeError("vmess URI is missing server, port, or uuid")
    if parsed.password is not None:
        raise ProxyNodeError("vmess URI userinfo must contain only the uuid")
    port = _port(parsed_port, protocol="vmess")
    proxy: dict[str, Any] = {
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": user_id,
        "alterId": 0,
        "cipher": _one(query, "encryption", default="auto"),
        "udp": True,
    }
    packet_encoding = _one(query, "packetEncoding", "packet-encoding")
    if packet_encoding:
        proxy["packet-encoding"] = packet_encoding
    _apply_transport(
        proxy,
        network=_one(query, "type", "network", default="tcp"),
        header_type=_one(query, "headerType", "header-type"),
        host=_one(query, "host"),
        path=_one(query, "path"),
        service_name=_one(query, "serviceName", "service-name"),
        grpc_mode=_one(query, "mode"),
        grpc_authority=_one(query, "authority"),
        early_data=_one(query, "ed"),
        early_data_header=_one(query, "eh"),
    )
    _apply_tls(
        proxy,
        security=_one(query, "security"),
        sni=_one(query, "sni", "serverName"),
        insecure=_one(query, "allowInsecure", "insecure"),
        fingerprint=_one(
            query, "fp", "client-fingerprint", "fingerprint", default="chrome"
        ),
        alpn=_one(query, "alpn"),
        public_key=_one(query, "pbk", "publicKey"),
        short_id=_one(query, "sid", "shortId"),
        certificate_fingerprint=_one(query, "pcs"),
        name_cert_verify=_one(query, "vcn"),
        ech=_one(query, "ech") if "ech" in query else None,
    )
    return _finish_node(
        protocol="vmess",
        display_name=_name(parsed.fragment, "vmess", server, port),
        server=server,
        port=port,
        proxy=proxy,
    )


def _parse_vmess(raw: str) -> ProxyNode:
    # Current Xray links use URI userinfo; legacy clients still emit base64
    # JSON. Base64's alphabet cannot contain '@', so the forms are unambiguous.
    if "@" in raw[len("vmess://") :].split("#", 1)[0]:
        return _parse_vmess_uri(raw)
    payload = raw[len("vmess://") :].split("#", 1)[0].strip()
    decoded = _decode_base64_text(payload, label="vmess payload")
    try:
        data = json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise ProxyNodeError("vmess payload is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ProxyNodeError("vmess payload must be a JSON object")
    server = str(data.get("add") or data.get("server") or "").strip()
    port = _port(data.get("port"), protocol="vmess")
    user_id = str(data.get("id") or data.get("uuid") or "").strip()
    if not server or not user_id:
        raise ProxyNodeError("vmess node is missing server or uuid")
    try:
        alter_id = int(data.get("aid") or data.get("alterId") or 0)
    except (TypeError, ValueError) as exc:
        raise ProxyNodeError("vmess alterId is invalid") from exc
    proxy: dict[str, Any] = {
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": user_id,
        "alterId": alter_id,
        "cipher": str(data.get("scy") or data.get("security") or "auto"),
        "udp": True,
    }
    network = str(data.get("net") or data.get("network") or "tcp")
    _apply_transport(
        proxy,
        network=network,
        header_type=str(data.get("headerType") or data.get("type") or ""),
        host=str(data.get("host") or ""),
        path=str(data.get("path") or ""),
        service_name=str(data.get("serviceName") or ""),
        grpc_mode=str(data.get("mode") or ""),
        grpc_authority=str(data.get("authority") or ""),
        early_data=str(data.get("ed") or ""),
        early_data_header=str(data.get("eh") or ""),
    )
    tls_value = str(data.get("tls") or "")
    # Legacy exporters put ``reality`` directly in ``tls``. Preserve unknown
    # non-empty values too so _apply_tls rejects them instead of silently
    # compiling a plaintext node.
    security = str(data.get("securityType") or tls_value)
    _apply_tls(
        proxy,
        security=security,
        sni=str(data.get("sni") or data.get("serverName") or ""),
        insecure=data.get("allowInsecure") or data.get("insecure"),
        fingerprint=str(data.get("fp") or ""),
        alpn=str(data.get("alpn") or ""),
        public_key=str(data.get("pbk") or ""),
        short_id=str(data.get("sid") or ""),
        certificate_fingerprint=str(data.get("pcs") or ""),
        name_cert_verify=str(data.get("vcn") or ""),
        ech=(str(data.get("ech") or "") if "ech" in data else None),
    )
    display = str(data.get("ps") or "")
    return _finish_node(
        protocol="vmess",
        display_name=_name(display, "vmess", server, port),
        server=server,
        port=port,
        proxy=proxy,
    )


def _parse_standard_uri(raw: str, protocol: str) -> ProxyNode:
    parse_raw = raw
    hysteria_ports = ""
    if protocol == "hysteria2" and raw.lower().startswith("hy2://"):
        parse_raw = "hysteria2://" + raw[len("hy2://") :]
    if protocol == "hysteria2":
        parse_raw, hysteria_ports = _split_hysteria2_ports(parse_raw)
        if hysteria_ports:
            _validate_hysteria2_ports(hysteria_ports)
    parsed = urlsplit(parse_raw)
    query = parse_qs(parsed.query, keep_blank_values=True)
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ProxyNodeError(f"{protocol} node has an invalid port") from exc
    if not parsed.hostname:
        raise ProxyNodeError(f"{protocol} node must include server")
    if parsed_port is None:
        if protocol == "hysteria2":
            parsed_port = 443
        else:
            raise ProxyNodeError(f"{protocol} node must include server and port")
    server = parsed.hostname
    port = _port(parsed_port, protocol=protocol)
    display = _name(parsed.fragment, protocol, server, port)

    if protocol == "vless":
        if parsed.password is not None:
            raise ProxyNodeError("vless URI userinfo must contain only the uuid")
        user_id = unquote(parsed.username or "").strip()
        if not user_id:
            raise ProxyNodeError("vless node is missing uuid")
        proxy: dict[str, Any] = {
            "type": "vless",
            "server": server,
            "port": port,
            "uuid": user_id,
            "udp": True,
        }
        flow = _one(query, "flow")
        if flow:
            proxy["flow"] = flow
        packet_encoding = _one(query, "packetEncoding", "packet-encoding")
        if packet_encoding:
            proxy["packet-encoding"] = packet_encoding
        encryption = _one(query, "encryption")
        proxy["encryption"] = "" if encryption.lower() in {"", "none"} else encryption
        _apply_transport(
            proxy,
            network=_one(query, "type", "network", default="tcp"),
            header_type=_one(query, "headerType", "header-type"),
            host=_one(query, "host"),
            path=_one(query, "path"),
            service_name=_one(query, "serviceName", "service-name"),
            xhttp_mode=_one(query, "mode"),
            xhttp_extra=_one(query, "extra"),
            grpc_mode=_one(query, "mode"),
            grpc_authority=_one(query, "authority"),
            early_data=_one(query, "ed"),
            early_data_header=_one(query, "eh"),
            allow_xhttp=True,
        )
        _apply_tls(
            proxy,
            security=_one(query, "security"),
            sni=_one(query, "sni", "serverName"),
            insecure=_one(query, "allowInsecure", "insecure"),
            fingerprint=_one(
                query,
                "fp",
                "client-fingerprint",
                "fingerprint",
                default="chrome",
            ),
            alpn=_one(query, "alpn"),
            public_key=_one(query, "pbk", "publicKey"),
            short_id=_one(query, "sid", "shortId"),
            certificate_fingerprint=_one(query, "pcs"),
            name_cert_verify=_one(query, "vcn"),
            ech=_one(query, "ech") if "ech" in query else None,
        )
    elif protocol == "trojan":
        password = unquote(parsed.username or "")
        if parsed.password is not None:
            password = unquote(parsed.password)
        if not password:
            raise ProxyNodeError("trojan node is missing password")
        proxy = {
            "type": "trojan",
            "server": server,
            "port": port,
            "password": password,
            "udp": True,
        }
        _apply_transport(
            proxy,
            network=_one(query, "type", "network", default="tcp"),
            header_type=_one(query, "headerType", "header-type"),
            host=_one(query, "host"),
            path=_one(query, "path"),
            service_name=_one(query, "serviceName", "service-name"),
            grpc_mode=_one(query, "mode"),
            grpc_authority=_one(query, "authority"),
            early_data=_one(query, "ed"),
            early_data_header=_one(query, "eh"),
        )
        _apply_tls(
            proxy,
            security=_one(query, "security", default="tls"),
            sni=_one(query, "sni", "peer", "serverName"),
            insecure=_one(query, "allowInsecure", "insecure"),
            fingerprint=_one(query, "fp", "fingerprint"),
            alpn=_one(query, "alpn"),
            public_key=_one(query, "pbk", "publicKey"),
            short_id=_one(query, "sid", "shortId"),
            certificate_fingerprint=_one(query, "pcs"),
            name_cert_verify=_one(query, "vcn"),
            ech=_one(query, "ech") if "ech" in query else None,
        )
    else:
        # Hysteria2 auth is the complete userinfo. For userpass servers the
        # required value is literally ``username:password``.
        password = ""
        if "@" in parsed.netloc:
            password = unquote(parsed.netloc.rsplit("@", 1)[0])
        proxy = {
            "type": "hysteria2",
            "server": server,
            "port": port,
            "password": password,
        }
        ports = hysteria_ports or _one(query, "mport", "ports")
        if ports:
            _validate_hysteria2_ports(ports)
            proxy["ports"] = ports
        hop = _one(query, "hop-interval", "hopInterval")
        if hop:
            proxy["hop-interval"] = hop
        sni = _one(query, "sni", "peer", "serverName")
        if sni:
            proxy["sni"] = sni
        proxy["skip-cert-verify"] = _truthy(
            _one(query, "insecure", "allowInsecure")
        )
        fingerprint = _one(query, "pinSHA256", "pin-sha256", "fingerprint")
        if fingerprint:
            proxy["fingerprint"] = fingerprint
        ech = _one(query, "ech")
        if ech:
            proxy["ech-opts"] = {"enable": True, "config": ech}
        alpns = _alpn(_one(query, "alpn"))
        if alpns:
            proxy["alpn"] = alpns
        obfs = _one(query, "obfs")
        if obfs:
            if obfs not in {"salamander", "gecko"}:
                raise ProxyNodeError(f"unsupported hysteria2 obfs: {obfs}")
            proxy["obfs"] = obfs
            obfs_password = _one(query, "obfs-password", "obfsPassword")
            if not obfs_password:
                raise ProxyNodeError(f"hysteria2 {obfs} obfs is missing its password")
            proxy["obfs-password"] = obfs_password
            if obfs == "gecko":
                for query_name, config_name in (
                    ("obfs-min-packet-size", "obfs-min-packet-size"),
                    ("obfs-max-packet-size", "obfs-max-packet-size"),
                ):
                    raw_size = _one(query, query_name)
                    if raw_size:
                        try:
                            size = int(raw_size)
                        except ValueError as exc:
                            raise ProxyNodeError(
                                f"hysteria2 {query_name} is invalid"
                            ) from exc
                        if size < 1 or size > 65535:
                            raise ProxyNodeError(
                                f"hysteria2 {query_name} is out of range"
                            )
                        proxy[config_name] = size
        up = _one(query, "up", "upmbps")
        down = _one(query, "down", "downmbps")
        if up:
            proxy["up"] = up
        if down:
            proxy["down"] = down

    return _finish_node(
        protocol=protocol,
        display_name=display,
        server=server,
        port=port,
        proxy=proxy,
    )


def parse_proxy_node(raw: str) -> ProxyNode:
    value = (raw or "").strip()
    if not value:
        raise ProxyNodeError("empty proxy node")
    scheme = value.split("://", 1)[0].lower() if "://" in value else ""
    if scheme not in NODE_SCHEMES:
        raise ProxyNodeError(f"unsupported node protocol: {scheme or 'missing'}")
    try:
        if scheme == "ss":
            return _parse_ss(value)
        if scheme == "vmess":
            return _parse_vmess(value)
        protocol = "hysteria2" if scheme == "hy2" else scheme
        return _parse_standard_uri(value, protocol)
    except ProxyNodeError:
        raise
    except Exception as exc:  # noqa: BLE001
        # Do not echo the original share link: it contains credentials.
        raise ProxyNodeError(f"invalid {scheme} node: {exc}") from exc


def parse_proxy_nodes(values: Iterable[str]) -> list[ProxyNode]:
    out: list[ProxyNode] = []
    seen: set[str] = set()
    for value in values:
        node = parse_proxy_node(value)
        if node.node_id not in seen:
            seen.add(node.node_id)
            out.append(node)
    if len(out) > MAX_NODES:
        raise ProxyNodeError(f"proxy import exceeds the {MAX_NODES}-node limit")
    return out


class MihomoBridgeManager:
    """Own one local core and an immutable listener per imported node."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._nodes: dict[str, ProxyNode] = {}
        self._ports: dict[str, int] = {}
        self._leases: dict[str, int] = {}
        self._last_used: dict[str, float] = {}
        self._healthy_at: dict[str, float] = {}
        self._controller_healthy_at = 0.0
        self._process: subprocess.Popen[Any] | None = None
        self._controller_secret = secrets.token_urlsafe(24)
        # Every listener gets an authenticated, node-bound endpoint. A stale
        # ``host:port`` must never become a valid lease for a different node
        # after LRU rotation reuses that port (the classic ABA race).
        self._listener_secret = secrets.token_bytes(32)
        try:
            self._health_ttl = max(
                0.25,
                min(
                    10.0,
                    float(os.getenv("GROK2API_PROXY_NODE_HEALTH_TTL_SEC", "2") or 2),
                ),
            )
        except (TypeError, ValueError):
            self._health_ttl = 2.0
        self._last_error = ""
        self._generation = 0
        self._workdir = Path(
            os.getenv("GROK2API_PROXY_NODE_WORKDIR")
            or (Path(tempfile.gettempdir()) / "grok2api-proxy-core")
        )
        self._config_path = self._workdir / "config.yaml"
        self._controller_port = _env_int(
            "GROK2API_PROXY_NODE_CONTROLLER_PORT", 19090, 1024, 65535
        )
        self._port_base = _env_int(
            "GROK2API_PROXY_NODE_PORT_BASE", 20000, 1024, 65000
        )
        if self._port_base + MAX_NODES > 65535:
            self._port_base = 65535 - MAX_NODES

    def _binary(self) -> str:
        configured = (os.getenv("GROK2API_PROXY_NODE_CORE") or "/app/bin/mihomo").strip()
        found = shutil.which(configured)
        if found:
            return found
        if configured != "mihomo":
            found = shutil.which("mihomo")
            if found:
                return found
        raise ProxyNodeError(
            "node proxy core is unavailable; rebuild the Docker image with Mihomo "
            "or set GROK2API_PROXY_NODE_CORE to its executable path"
        )

    def _allocate_ports(self, nodes: dict[str, ProxyNode]) -> dict[str, int]:
        # Drop allocations for nodes evicted from the staged configuration so
        # long-running processes can rotate pools without exhausting ports.
        ports = {
            node_id: port
            for node_id, port in self._ports.items()
            if node_id in nodes
        }
        used = set(ports.values()) | {self._controller_port}
        for node_id in nodes:
            if node_id in ports:
                continue
            assigned = None
            for candidate in range(self._port_base, 65536):
                if candidate in used or not self._port_available(candidate):
                    continue
                assigned = candidate
                break
            if assigned is None:
                raise ProxyNodeError("node proxy listener port range is exhausted")
            ports[node_id] = assigned
            used.add(assigned)
        return ports

    def _stage_nodes(self, requested: Iterable[ProxyNode]) -> dict[str, ProxyNode]:
        requested_by_id = {node.node_id: node for node in requested}
        if len(requested_by_id) > MAX_NODES:
            raise ProxyNodeError(
                f"proxy import exceeds the {MAX_NODES}-node core limit"
            )

        staged = dict(self._nodes)
        staged.update(requested_by_id)
        excess = len(staged) - MAX_NODES
        if excess <= 0:
            return staged

        # Never evict a node requested by the current operation or held by an
        # active registration. Among idle nodes, evict least-recently-used.
        candidates = sorted(
            (
                node_id
                for node_id in self._nodes
                if node_id not in requested_by_id
                and self._leases.get(node_id, 0) <= 0
            ),
            key=lambda node_id: (self._last_used.get(node_id, 0.0), node_id),
        )
        if len(candidates) < excess:
            active = sum(1 for count in self._leases.values() if count > 0)
            raise ProxyNodeError(
                f"node proxy core capacity is busy: maximum={MAX_NODES}, "
                f"active_nodes={active}; wait for running registrations to finish"
            )
        for node_id in candidates[:excess]:
            staged.pop(node_id, None)
        return staged

    @staticmethod
    def _port_available(port: int) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", int(port)))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    def _render_config(
        self, nodes: dict[str, ProxyNode], ports: dict[str, int]
    ) -> dict[str, Any]:
        proxies = [nodes[key].mihomo_proxy for key in sorted(nodes)]
        listeners = [
            {
                "name": f"g2a-in-{key}",
                "type": "mixed",
                "listen": "127.0.0.1",
                "port": ports[key],
                "udp": True,
                "users": [
                    {
                        "username": self._listener_auth(key)[0],
                        "password": self._listener_auth(key)[1],
                    }
                ],
                "proxy": nodes[key].core_name,
            }
            for key in sorted(nodes)
        ]
        return {
            "mode": "rule",
            "log-level": "warning",
            "ipv6": True,
            "allow-lan": False,
            "find-process-mode": "off",
            "external-controller": f"127.0.0.1:{self._controller_port}",
            "secret": self._controller_secret,
            "proxies": proxies,
            "listeners": listeners,
            # Any traffic that does not enter a node-bound listener is rejected.
            "rules": ["MATCH,REJECT"],
        }

    def _listener_auth(self, node_id: str) -> tuple[str, str]:
        """Return stable process-local credentials bound to one node id."""
        digest = hmac.new(
            self._listener_secret,
            str(node_id).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return "g2a", digest

    def _endpoint(self, node_id: str, port: int) -> str:
        username, password = self._listener_auth(node_id)
        return f"http://{username}:{password}@127.0.0.1:{int(port)}"

    @staticmethod
    def _safe_error(text: str) -> str:
        # Core validation should normally mention field names only. Redact
        # URI userinfo plus JSON/YAML/key=value credential fields defensively.
        value = str(text or "")
        value = re.sub(
            r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@",
            r"\1***@",
            value,
        )
        names = (
            r"password|passwd|uuid|public-key|private-key|short-id|secret|"
            r"token|authorization|auth|api-key|obfs-password"
        )
        value = re.sub(
            rf'''(?i)((?:["']?(?:{names})["']?)\s*[:=]\s*)(["'])(.*?)(\2)''',
            r"\1\2***\2",
            value,
        )
        value = re.sub(
            rf"(?im)^(\s*(?:{names})\s*:\s*).*$",
            r"\1***",
            value,
        )
        value = re.sub(
            rf"(?i)\b((?:{names})\s*=\s*)([^\s,}}\]]+)",
            r"\1***",
            value,
        )
        value = re.sub(
            r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            "***",
            value,
        )
        return value[-1200:]

    def _prepare_workdir(self) -> None:
        self._workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self._workdir, 0o700)
        except OSError:
            pass

    @staticmethod
    def _write_private(path: Path, payload: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(payload)
        finally:
            if fd >= 0:
                os.close(fd)

    def _write_candidate(self, config: dict[str, Any]) -> Path:
        self._prepare_workdir()
        candidate = self._workdir / (
            f"config.{os.getpid()}.{threading.get_ident()}."
            f"{secrets.token_hex(4)}.next.yaml"
        )
        payload = json.dumps(config, ensure_ascii=False, separators=(",", ":"))
        self._write_private(candidate, payload.encode("utf-8"))
        return candidate

    def _check_config(self, binary: str, candidate: Path) -> None:
        try:
            result = subprocess.run(
                [binary, "-t", "-d", str(self._workdir), "-f", str(candidate)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=20,
                check=False,
                env={**os.environ, "SAFE_PATHS": str(self._workdir)},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ProxyNodeError(f"node proxy core config check failed: {exc}") from exc
        if result.returncode != 0:
            raise ProxyNodeError(
                "node proxy configuration rejected by Mihomo: "
                + self._safe_error(result.stdout)
            )

    def _controller_request(self, method: str, path: str, body: dict[str, Any] | None = None) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self._controller_port, timeout=3)
        headers = {
            "Authorization": f"Bearer {self._controller_secret}",
            "Content-Type": "application/json",
        }
        payload = None if body is None else json.dumps(body).encode("utf-8")
        try:
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            response.read(4096)
            return int(response.status)
        finally:
            conn.close()

    def _wait_ready(
        self, listeners: dict[str, int], *, timeout: float = 12.0
    ) -> None:
        deadline = time.monotonic() + timeout
        wanted = dict(listeners)
        last_error = ""
        while time.monotonic() < deadline:
            if self._process is not None and self._process.poll() is not None:
                raise ProxyNodeError(
                    f"node proxy core exited during startup (code={self._process.returncode})"
                )
            try:
                if self._controller_request("GET", "/version") != 200:
                    raise OSError("controller not ready")
                for node_id, port in wanted.items():
                    with socket.create_connection(
                        ("127.0.0.1", int(port)), timeout=0.4
                    ) as listener:
                        # A local SOCKS5 greeting proves this is a Mihomo mixed
                        # listener rather than an unrelated process occupying
                        # the same TCP port. It does not initiate any outbound
                        # connection to the node or a third-party service.
                        listener.settimeout(0.4)
                        username, password = self._listener_auth(node_id)
                        user_bytes = username.encode("utf-8")
                        pass_bytes = password.encode("utf-8")
                        listener.sendall(b"\x05\x01\x02")
                        if _recv_exact(listener, 2) != b"\x05\x02":
                            raise OSError(f"port {port} is not a Mihomo mixed listener")
                        listener.sendall(
                            b"\x01"
                            + bytes((len(user_bytes),))
                            + user_bytes
                            + bytes((len(pass_bytes),))
                            + pass_bytes
                        )
                        if _recv_exact(listener, 2) != b"\x01\x00":
                            raise OSError(
                                f"port {port} rejected its node-bound credentials"
                            )
                checked_at = time.monotonic()
                self._controller_healthy_at = checked_at
                for node_id in wanted:
                    self._healthy_at[node_id] = checked_at
                return
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
                time.sleep(0.15)
        raise ProxyNodeError(
            "node proxy core did not expose all listeners before timeout"
            + (f": {last_error}" if last_error else "")
        )

    def _start_core(self, binary: str) -> None:
        try:
            self._process = subprocess.Popen(
                [binary, "-d", str(self._workdir), "-f", str(self._config_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env={**os.environ, "SAFE_PATHS": str(self._workdir)},
            )
        except OSError as exc:
            self._process = None
            raise ProxyNodeError(f"failed to start node proxy core: {exc}") from exc

    def _reload_core(self) -> None:
        status = self._controller_request(
            "PUT", "/configs?force=true", {"path": str(self._config_path), "payload": ""}
        )
        if status < 200 or status >= 300:
            raise ProxyNodeError(f"node proxy core reload failed with HTTP {status}")

    def _restore_config(self, payload: bytes | None) -> None:
        if payload is None:
            self._config_path.unlink(missing_ok=True)
            return
        self._prepare_workdir()
        rollback = self._workdir / (
            f"config.{os.getpid()}.{secrets.token_hex(4)}.rollback.yaml"
        )
        self._write_private(rollback, payload)
        os.replace(rollback, self._config_path)

    def ensure_nodes(self, nodes: Iterable[ProxyNode]) -> dict[str, str]:
        requested = list({node.node_id: node for node in nodes}.values())
        if not requested:
            return {}
        with self._lock:
            now = time.monotonic()
            process_alive = self._process is not None and self._process.poll() is None
            # Validation, batch admission and SSO workers often resolve the
            # same pool repeatedly. A healthy loaded subset needs no config
            # check or hot reload; reloading on every worker serializes high
            # concurrency and can interrupt active node connections.
            if process_alive and all(
                node.node_id in self._nodes and node.node_id in self._ports
                for node in requested
            ):
                requested_ports = {
                    node.node_id: self._ports[node.node_id] for node in requested
                }
                health_fresh = (
                    self._controller_healthy_at > 0
                    and now - self._controller_healthy_at <= self._health_ttl
                    and all(
                        self._healthy_at.get(node.node_id, 0.0) > 0
                        and now - self._healthy_at[node.node_id] <= self._health_ttl
                        for node in requested
                    )
                )
                if health_fresh:
                    for node in requested:
                        self._last_used[node.node_id] = now
                    self._last_error = ""
                    return {
                        node.node_id: self._endpoint(
                            node.node_id, self._ports[node.node_id]
                        )
                        for node in requested
                    }
                try:
                    # ``poll() is None`` alone does not prove the controller or
                    # node-bound listeners are responsive. Verify both before
                    # publishing cached endpoints. A short health TTL prevents
                    # 128 local handshakes from serializing every concurrent
                    # resolver call under the manager lock.
                    self._wait_ready(requested_ports, timeout=2.0)
                except Exception as exc:  # noqa: BLE001
                    self._last_error = self._safe_error(str(exc))
                    self.close()
                    process_alive = False
                else:
                    for node in requested:
                        self._last_used[node.node_id] = now
                    self._last_error = ""
                    return {
                        node.node_id: self._endpoint(
                            node.node_id, self._ports[node.node_id]
                        )
                        for node in requested
                    }

            staged_nodes = self._stage_nodes(requested)
            staged_ports = self._allocate_ports(staged_nodes)
            config = self._render_config(staged_nodes, staged_ports)
            binary = self._binary()
            candidate = self._write_candidate(config)
            old_payload = self._config_path.read_bytes() if self._config_path.exists() else None
            replaced = False
            started_new = False
            try:
                self._check_config(binary, candidate)
                os.replace(candidate, self._config_path)
                replaced = True
                if process_alive:
                    self._reload_core()
                else:
                    self._start_core(binary)
                    started_new = True
                # Reload is atomic only if every staged listener, including
                # leased listeners used by other jobs, still authenticates.
                self._wait_ready(staged_ports)
            except Exception as exc:
                self._last_error = self._safe_error(str(exc))
                if started_new:
                    self.close()
                if replaced:
                    try:
                        self._restore_config(old_payload)
                        if process_alive and old_payload is not None:
                            self._reload_core()
                            # Rollback is not successful until every old listener
                            # (including active leases) authenticates again.
                            self._wait_ready(dict(self._ports))
                        elif process_alive:
                            # There is no known-good on-disk config to reload;
                            # the live process may still hold the failed candidate.
                            self.close()
                    except Exception:
                        # The live process may now hold an unknown partial
                        # configuration. Stop it so a later ensure cannot hit
                        # the healthy-subset fast path and publish stale ports.
                        self.close()
                try:
                    candidate.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

            self._nodes = staged_nodes
            self._ports = staged_ports
            self._leases = {
                node_id: count
                for node_id, count in self._leases.items()
                if node_id in staged_nodes and count > 0
            }
            self._last_used = {
                node_id: self._last_used.get(node_id, now)
                for node_id in staged_nodes
            }
            self._healthy_at = {
                node_id: self._healthy_at.get(node_id, now)
                for node_id in staged_nodes
            }
            for node in requested:
                self._last_used[node.node_id] = now
            self._generation += 1
            self._last_error = ""
            return {
                node.node_id: self._endpoint(node.node_id, staged_ports[node.node_id])
                for node in requested
            }

    def endpoint_for(self, node_id: str) -> str | None:
        key = str(node_id)
        with self._lock:
            port = self._ports.get(key)
        return self._endpoint(key, port) if port else None

    def owns_endpoint(self, endpoint: str | None) -> bool:
        value = (endpoint or "").strip()
        with self._lock:
            return any(
                value == self._endpoint(node_id, port)
                for node_id, port in self._ports.items()
            )

    def retain_endpoint(self, endpoint: str | None) -> bool:
        """Lease a managed endpoint so pool rotation cannot evict its node."""
        value = (endpoint or "").strip()
        with self._lock:
            for node_id, port in self._ports.items():
                if value != self._endpoint(node_id, port):
                    continue
                self._leases[node_id] = self._leases.get(node_id, 0) + 1
                self._last_used[node_id] = time.monotonic()
                return True
        return False

    def release_endpoint(self, endpoint: str | None) -> bool:
        """Release one lease acquired by :meth:`retain_endpoint`."""
        value = (endpoint or "").strip()
        with self._lock:
            for node_id, port in self._ports.items():
                if value != self._endpoint(node_id, port):
                    continue
                count = self._leases.get(node_id, 0)
                if count <= 0:
                    return False
                if count == 1:
                    self._leases.pop(node_id, None)
                else:
                    self._leases[node_id] = count - 1
                self._last_used[node_id] = time.monotonic()
                return True
        return False

    def status(self) -> dict[str, Any]:
        with self._lock:
            alive = self._process is not None and self._process.poll() is None
            now = time.monotonic()
            health_fresh = (
                self._controller_healthy_at > 0
                and now - self._controller_healthy_at <= self._health_ttl
                and all(
                    self._healthy_at.get(node_id, 0.0) > 0
                    and now - self._healthy_at[node_id] <= self._health_ttl
                    for node_id in self._nodes
                )
            )
            return {
                "enabled": bool(self._nodes),
                "ready": bool(self._nodes) and alive and health_fresh,
                "core": "mihomo",
                "node_count": len(self._nodes),
                "leased_node_count": sum(
                    1 for count in self._leases.values() if count > 0
                ),
                "active_leases": sum(self._leases.values()),
                "generation": self._generation,
                "last_error": self._last_error,
            }

    def close(self) -> None:
        with self._lock:
            process = self._process
            self._process = None
            self._controller_healthy_at = 0.0
            self._healthy_at.clear()
        if process is None or process.poll() is not None:
            return
        try:
            process.terminate()
            process.wait(timeout=3)
        except Exception:
            try:
                process.kill()
            except Exception:
                pass


_manager = MihomoBridgeManager()
atexit.register(_manager.close)


def resolve_proxy_nodes(nodes: Iterable[ProxyNode]) -> dict[str, str]:
    return _manager.ensure_nodes(nodes)


def is_managed_proxy_endpoint(endpoint: str | None) -> bool:
    return _manager.owns_endpoint(endpoint)


def retain_managed_proxy_endpoint(endpoint: str | None) -> bool:
    return _manager.retain_endpoint(endpoint)


def release_managed_proxy_endpoint(endpoint: str | None) -> bool:
    return _manager.release_endpoint(endpoint)


def proxy_node_core_status() -> dict[str, Any]:
    return _manager.status()
