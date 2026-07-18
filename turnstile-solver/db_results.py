"""Small in-memory result store used by the local solver."""

import os
import time


results_db = {}


async def init_db():
    print("[solver-result] in-memory result store initialized")


async def save_result(task_id, task_type, data):
    """Store a result without losing the task's original creation time."""
    now = time.time()
    previous = results_db.get(task_id)
    previous = previous if isinstance(previous, dict) else {}
    payload = dict(data) if isinstance(data, dict) else {"value": data}
    payload.setdefault("createTime", previous.get("createTime") or now)
    payload["updateTime"] = now
    results_db[task_id] = payload

    # Never print captcha tokens. Per-task synchronous stdout can backpressure
    # the event loop when container logging is slow.
    if (os.getenv("TURNSTILE_RESULT_LOG", "0") or "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        state = payload.get("status") or (
            "failed" if payload.get("value") == "CAPTCHA_FAIL" else "ready"
        )
        print(f"[solver-result] task={task_id} state={state}")


async def save_failure_if_pending(task_id, task_type, data):
    """Atomically persist a failure only while a task has no terminal result."""
    current = results_db.get(task_id)
    pending = current is None or current == "CAPTCHA_NOT_READY" or (
        isinstance(current, dict)
        and current.get("status") == "CAPTCHA_NOT_READY"
        and not current.get("value")
    )
    if not pending:
        return False
    await save_result(task_id, task_type, data)
    return True


async def load_result(task_id):
    return results_db.get(task_id)


async def cleanup_old_results(days_old=7):
    now = time.time()
    cutoff_age = max(0.0, float(days_old)) * 86400
    to_delete = []
    for task_id, result in list(results_db.items()):
        if not isinstance(result, dict):
            continue
        created = result.get("createTime") or result.get("updateTime") or now
        try:
            age = now - float(created)
        except (TypeError, ValueError):
            age = 0
        if age > cutoff_age:
            to_delete.append(task_id)
    for task_id in to_delete:
        results_db.pop(task_id, None)
    return len(to_delete)
