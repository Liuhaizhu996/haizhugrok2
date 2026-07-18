"""Redis JSON sessions for device-login and registration progress."""

from __future__ import annotations

import json
import math
import os
from typing import Any

from grok2api.store.redis_client import (
    delete,
    get_client,
    get_json,
    key,
    redis_enabled,
    set_json,
)

DEVICE_TTL = 15 * 60  # 15 minutes
# Bulk registration (thousands of accounts) can run well beyond a few hours.
# Keep durable batch/session metadata long enough that a paused/resumed
# 5k job does not silently lose progress mid-flight.
try:
    REG_TTL = max(
        6 * 3600,
        min(
            14 * 86400,
            int(os.environ.get("GROK2API_REG_TTL_SEC", str(72 * 3600)) or (72 * 3600)),
        ),
    )
except (TypeError, ValueError):
    REG_TTL = 72 * 3600  # 72 hours
ADMIN_TTL = 7 * 86400  # 7 days

_REG_CANCEL_STATUSES = frozenset({"stopping", "cancelled", "stopped"})
_REG_TERMINAL_STATUSES = frozenset(
    {
        "imported",
        "success",
        "completed",
        "done",
        "partial",
        "error",
        "failed",
        "expired",
        "protocol_error",
        "protocol_blocked",
        "cancelled",
        "stopped",
    }
)
_REG_MONOTONIC_COUNTERS = (
    "finished",
    "ok_count",
    "fail_count",
    "cancel_count",
    "done",
    "imported",
    "error_count",
    "cancelled_count",
)
_REG_CAS_RETRIES = 16


def _device_key(session_id: str) -> str:
    return key("device", "sess", session_id)


def _reg_sess_key(session_id: str) -> str:
    return key("reg", "sess", session_id)


def _reg_batch_key(batch_id: str) -> str:
    return key("reg", "batch", batch_id)


def _admin_key(token: str) -> str:
    return key("admin", "sess", token)


def _reg_status(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return ""
    return str(payload.get("status") or "").strip().lower()


def _reg_timestamp(payload: dict[str, Any] | None) -> float:
    if not isinstance(payload, dict):
        return 0.0
    try:
        value = float(payload.get("updated_at") or 0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return value if math.isfinite(value) else 0.0


def _reg_state_epoch(payload: dict[str, Any] | None) -> int:
    if not isinstance(payload, dict):
        return 0
    try:
        return max(0, int(payload.get("state_epoch") or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _reg_cancel_signal(payload: dict[str, Any] | None) -> bool:
    if not isinstance(payload, dict):
        return False
    return payload.get("cancel_requested") is True or _reg_status(payload) in _REG_CANCEL_STATUSES


def _numeric(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


def _merge_registration_payload(
    existing: dict[str, Any] | None,
    incoming: dict[str, Any],
    *,
    allow_state_reset: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Return a monotonic snapshot and whether the incoming write was accepted.

    This function runs inside a Redis WATCH/MULTI compare-and-set loop. Rejecting
    a regressive write as a whole is important: merely preserving ``status``
    while accepting a newer stale progress timestamp could prevent the real
    ``cancelled`` completion from being written later.
    """
    old = dict(existing) if isinstance(existing, dict) else {}
    new = dict(incoming or {})
    if not old:
        if _reg_cancel_signal(new):
            new["cancel_requested"] = True
        return new, True

    old_epoch = _reg_state_epoch(old)
    new_epoch = _reg_state_epoch(new)
    if new_epoch < old_epoch:
        return old, False
    epoch_reset = new_epoch > old_epoch
    if allow_state_reset:
        # A reset is an explicit generation change, never an incidental field
        # update. Requiring exactly +1 prevents a malformed writer from jumping
        # over the generation owned by a concurrent resume. It also makes the
        # permission single-use: a concurrent winner occupying the proposed
        # epoch causes the loser to be rejected instead of treated as a normal
        # same-generation progress write.
        if new_epoch != old_epoch + 1:
            return old, False
        epoch_reset = True
    elif epoch_reset:
        return old, False
    elif _reg_timestamp(new) < _reg_timestamp(old):
        return old, False

    old_status = _reg_status(old)
    new_status = _reg_status(new)
    old_cancel = _reg_cancel_signal(old)
    new_cancel = _reg_cancel_signal(new)

    # Stop/cancel is sticky. Only the forward stopping -> cancelled/stopped
    # transition (or another snapshot of the same protected state) is allowed.
    if old_cancel and not epoch_reset:
        if not new_cancel:
            return old, False
        if old_status == "stopping":
            if new_status not in _REG_CANCEL_STATUSES:
                return old, False
        elif old_status in {"cancelled", "stopped"}:
            if new_status != old_status:
                return old, False
        elif new_status not in _REG_CANCEL_STATUSES and new_status != old_status:
            return old, False

    # A terminal result is immutable except for same-status detail refreshes.
    if (
        not epoch_reset
        and old_status in _REG_TERMINAL_STATUSES
        and new_status != old_status
    ):
        return old, False

    merged = {**old, **new}
    if new_cancel or (old_cancel and not epoch_reset):
        merged["cancel_requested"] = True
        merged_status = _reg_status(merged)
        if (
            merged_status not in _REG_CANCEL_STATUSES
            and merged_status not in _REG_TERMINAL_STATUSES
        ):
            merged["status"] = "stopping"

    # Runner counters are cumulative. A same/newer snapshot must not reduce
    # them even when status itself is still running.
    for field in _REG_MONOTONIC_COUNTERS:
        old_value = _numeric(old.get(field))
        new_value = _numeric(merged.get(field))
        if old_value is not None and new_value is not None and new_value < old_value:
            merged[field] = old[field]
    return merged, True


def _decode_reg_payload(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _is_watch_conflict(exc: BaseException) -> bool:
    return any(cls.__name__ == "WatchError" for cls in type(exc).__mro__)


def _atomic_reg_put(
    redis_key: str,
    payload: dict[str, Any],
    ttl: int,
    *,
    allow_state_reset: bool = False,
) -> bool:
    """Atomically compare/merge/write one registration JSON document."""
    client = get_client()
    if client is None:
        return False
    try:
        ttl_value = max(1, int(ttl))
    except (TypeError, ValueError, OverflowError):
        ttl_value = REG_TTL

    for _attempt in range(_REG_CAS_RETRIES):
        pipe = client.pipeline()
        try:
            pipe.watch(redis_key)
            existing = _decode_reg_payload(pipe.get(redis_key))
            merged, accepted = _merge_registration_payload(
                existing,
                payload,
                allow_state_reset=allow_state_reset,
            )
            encoded = json.dumps(merged, ensure_ascii=False, separators=(",", ":"))
            pipe.multi()
            if accepted:
                pipe.set(redis_key, encoded, ex=ttl_value)
            else:
                # A live stale writer may still refresh retention, but cannot
                # rewrite the protected value or timestamp.
                pipe.expire(redis_key, ttl_value)
            pipe.execute()
            return accepted
        except Exception as exc:
            if not _is_watch_conflict(exc):
                raise
        finally:
            reset = getattr(pipe, "reset", None)
            if callable(reset):
                reset()
    raise RuntimeError(f"registration Redis CAS contention exceeded {_REG_CAS_RETRIES} retries")


# ── device login ─────────────────────────────────────────────────────────────


def device_put(session_id: str, sess: dict[str, Any], *, ttl: int = DEVICE_TTL) -> None:
    if not redis_enabled():
        return
    # Drop non-serializable runtime objects if any
    clean = {k: v for k, v in sess.items() if not str(k).startswith("_")}
    set_json(_device_key(session_id), clean, ttl)


def device_get(session_id: str) -> dict[str, Any] | None:
    if not redis_enabled():
        return None
    data = get_json(_device_key(session_id))
    return data if isinstance(data, dict) else None


def device_delete(session_id: str) -> None:
    if not redis_enabled():
        return
    delete(_device_key(session_id))


def device_list() -> list[tuple[str, dict[str, Any]]]:
    if not redis_enabled():
        return []
    c = get_client()
    if c is None:
        return []
    out: list[tuple[str, dict[str, Any]]] = []
    for k in c.scan_iter(match=key("device", "sess", "*"), count=50):
        data = get_json(str(k))
        if isinstance(data, dict):
            sid = str(k).rsplit(":", 1)[-1]
            out.append((sid, data))
    return out


# ── registration ─────────────────────────────────────────────────────────────


def reg_sess_put(session_id: str, sess: dict[str, Any], *, ttl: int = REG_TTL) -> None:
    if not redis_enabled():
        return
    # Never mirror process-local handles (_receiver / clients) — they break
    # json.dumps and leave other workers unable to observe progress.
    clean: dict[str, Any] = {}
    for k, v in (sess or {}).items():
        if not isinstance(k, str):
            continue
        if k.startswith("_") or k in ("_client", "_oauth_client", "_receiver"):
            continue
        if callable(v):
            continue
        clean[k] = v
    try:
        _atomic_reg_put(_reg_sess_key(session_id), clean, ttl)
    except (TypeError, ValueError):
        # Last resort: drop any remaining non-JSON values.
        safe = {}
        for k, v in clean.items():
            try:
                json.dumps(v)
                safe[k] = v
            except Exception:
                continue
        _atomic_reg_put(_reg_sess_key(session_id), safe, ttl)


def reg_sess_touch(session_id: str, *, ttl: int = REG_TTL) -> bool:
    """Refresh Redis TTL only — do not mutate session payload/timestamps."""
    if not redis_enabled():
        return False
    from grok2api.store.redis_client import expire

    return bool(expire(_reg_sess_key(session_id), ttl))


def reg_sess_get(session_id: str) -> dict[str, Any] | None:
    if not redis_enabled():
        return None
    data = get_json(_reg_sess_key(session_id))
    return data if isinstance(data, dict) else None


def reg_sess_get_many(
    session_ids: list[str], *, chunk_size: int = 500
) -> dict[str, dict[str, Any]]:
    """Load registration sessions with bounded MGET round trips."""
    if not redis_enabled():
        return {}
    ids: list[str] = []
    seen: set[str] = set()
    for value in session_ids or []:
        sid = str(value or "").strip()
        if not sid or sid in seen:
            continue
        seen.add(sid)
        ids.append(sid)
    if not ids:
        return {}
    c = get_client()
    if c is None:
        return {}
    try:
        size = max(1, min(2000, int(chunk_size or 500)))
    except (TypeError, ValueError):
        size = 500
    out: dict[str, dict[str, Any]] = {}
    for pos in range(0, len(ids), size):
        chunk = ids[pos : pos + size]
        raw_values = c.mget([_reg_sess_key(sid) for sid in chunk]) or []
        for sid, raw in zip(chunk, raw_values):
            if raw is None:
                continue
            try:
                data = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                out[sid] = data
    return out


def reg_sess_delete(session_id: str) -> None:
    if not redis_enabled():
        return
    delete(_reg_sess_key(session_id))


def reg_sess_list() -> list[dict[str, Any]]:
    if not redis_enabled():
        return []
    c = get_client()
    if c is None:
        return []
    keys = [str(k) for k in c.scan_iter(match=key("reg", "sess", "*"), count=200)]
    out: list[dict[str, Any]] = []
    for pos in range(0, len(keys), 500):
        values = c.mget(keys[pos : pos + 500]) or []
        for raw in values:
            try:
                data = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                out.append(data)
    return out


def reg_batch_put(
    batch_id: str,
    batch: dict[str, Any],
    *,
    ttl: int = REG_TTL,
    allow_state_reset: bool = False,
) -> bool:
    if not redis_enabled():
        return False
    return _atomic_reg_put(
        _reg_batch_key(batch_id),
        dict(batch or {}),
        ttl,
        allow_state_reset=allow_state_reset,
    )


def reg_batch_touch(batch_id: str, *, ttl: int = REG_TTL) -> bool:
    """Refresh Redis TTL only — do not mutate batch payload/timestamps."""
    if not redis_enabled():
        return False
    from grok2api.store.redis_client import expire

    return bool(expire(_reg_batch_key(batch_id), ttl))


def reg_batch_get(batch_id: str) -> dict[str, Any] | None:
    if not redis_enabled():
        return None
    data = get_json(_reg_batch_key(batch_id))
    return data if isinstance(data, dict) else None


def reg_batch_list() -> list[dict[str, Any]]:
    if not redis_enabled():
        return []
    c = get_client()
    if c is None:
        return []
    keys = [str(k) for k in c.scan_iter(match=key("reg", "batch", "*"), count=200)]
    out: list[dict[str, Any]] = []
    for pos in range(0, len(keys), 500):
        values = c.mget(keys[pos : pos + 500]) or []
        for raw in values:
            try:
                data = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                out.append(data)
    return out


# ── admin UI sessions ────────────────────────────────────────────────────────


def admin_session_put(token: str, *, ttl: int = ADMIN_TTL) -> None:
    if not redis_enabled() or not token:
        return
    set_json(_admin_key(token), {"ts": __import__("time").time()}, ttl)


def admin_session_touch(token: str, *, ttl: int = ADMIN_TTL) -> bool:
    if not redis_enabled() or not token:
        return False
    existing = get_json(_admin_key(token))
    if existing is None:
        return False
    set_json(_admin_key(token), {"ts": __import__("time").time()}, ttl)
    return True


def admin_session_get(token: str) -> bool:
    if not redis_enabled() or not token:
        return False
    return get_json(_admin_key(token)) is not None


def admin_session_delete(token: str) -> None:
    if not redis_enabled() or not token:
        return
    delete(_admin_key(token))
