# turnstile-solver

`grokcli-2api` 子模块：本地 Cloudflare Turnstile 过盾。

默认以**内联方式**运行在主容器 `grokcli-2api` 内（同一容器，loopback `127.0.0.1:5072`）。

## 运行方式（推荐）

主容器启动时，`entrypoint.sh` 自动拉起：

```bash
cd /root/grokcli-2api
docker compose up -d --build grokcli-2api
```

容器内地址：

```text
http://127.0.0.1:5072
```

环境变量：

```env
GROK2API_CAPTCHA_PROVIDER=local
GROK2API_LOCAL_SOLVER_URL=http://127.0.0.1:5072
GROK2API_INLINE_SOLVER=1
TURNSTILE_THREAD=3
TURNSTILE_TASK_TIMEOUT_SEC=90
TURNSTILE_BROWSER_ACQUIRE_TIMEOUT_SEC=45
TURNSTILE_POOL_WARM_TIMEOUT_SEC=90
TURNSTILE_CONTEXT_CLOSE_TIMEOUT_SEC=5
TURNSTILE_MAX_PENDING=6
```

## 高负载保护

- `createTask` 达到 `TURNSTILE_MAX_PENDING` 后立即返回 `ERROR_NO_SLOT_AVAILABLE`，调用方应退避重试。
- 浏览器取槽、池启动、单任务和 context 清理都有独立 deadline；异常任务一定收敛到 `ready` 或失败，不会永久保持 `processing`。
- 断连或清理超时的 browser slot 会被淘汰，不会作为 poison slot 重新入池。
- 每个 Camoufox slot 使用独立 manager，warm/reclaim 不再泄漏旧 driver connection。
- `GET /health` 暴露 `ready`、`stalled`、`degraded`、`pending`、`checked_out`、`last_error` 等状态。
- `POST /reclaim` 在有任务运行时返回 409；仅显式 `?force=1` 会取消运行任务后回收。

## 协议

- `POST /createTask`
- `POST /getTaskResult`

## 日志

```bash
docker exec grokcli-2api tail -n 100 /app/turnstile-solver/logs/turnstile_solver.log
# 或宿主机映射
tail -n 100 /root/grokcli-2api/turnstile-solver/logs/turnstile_solver.log
```

## 可选：宿主机单独启动

仅调试用：

```bash
./start.sh
./stop.sh
```
