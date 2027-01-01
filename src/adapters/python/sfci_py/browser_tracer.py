"""
Python Playwright raw CDP tracer, API client hooks, WS/file hooks, and run-server manager.

Uses a dedicated stdlib RFC 6455 raw WebSocket client connected to Chromium's
`--remote-debugging-port` (NEVER Playwright's broken flattened `CDPSession.send()`).
Supports both `playwright.sync_api` and `playwright.async_api` by patching
`playwright._impl.*` classes, and handles both `playwright._impl.browser_context`
and `playwright._impl._browser_context`.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import importlib
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .runner import CLI_SCRIPT, _is_excluded_rel, get_git_root

SFCI_TEST_ID_HEADER = "x-sfci-test-id"
SFCI_REQ_ID_HEADER = "x-sfci-req-id"
SFCI_FLUSH_PATH = "/__sfci_flush"

POLYGLOT_JS_EXTS = (".js", ".ts", ".tsx", ".mjs", ".jsx")

_LOOPBACK_IPV4_RE = re.compile(r"^127(?:\.\d+){3}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"})

_LOOPBACK_FETCH_PATTERNS = [
    {"urlPattern": "http://127.0.0.1:*"},
    {"urlPattern": "http://localhost:*"},
    {"urlPattern": "http://[::1]:*"},
    {"urlPattern": "https://127.0.0.1:*"},
    {"urlPattern": "https://localhost:*"},
    {"urlPattern": "https://[::1]:*"},
]

_NON_NETWORK_SCHEMES = frozenset(
    {"about", "data", "blob", "javascript", "chrome", "chrome-extension", "devtools", "edge", "view-source"}
)

_WS_INIT_SCRIPT = r"""
(() => {
  if (window.__sfciWsWrapped) return;
  window.__sfciWsWrapped = true;
  const RealWebSocket = window.WebSocket;
  let seq = 0;
  function isLoopbackHost(host) {
    if (!host) return false;
    const h = String(host).toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]" || /^127(?:\.\d+){3}$/.test(h);
  }
  function WrappedWebSocket(url, protocols) {
    let parsed;
    try {
      parsed = new URL(String(url), window.location.href);
    } catch (_err) {
      return protocols !== undefined ? new RealWebSocket(url, protocols) : new RealWebSocket(url);
    }
    const cleanUrl = parsed.toString();
    const tid = window.__sfci_tid;
    if (tid && isLoopbackHost(parsed.hostname)) {
      seq += 1;
      const rid = `ws-${tid}-${seq}`;
      parsed.searchParams.set("__sfci_tid", String(tid));
      parsed.searchParams.set("__sfci_rid", rid);
    }
    const targetUrl = parsed.toString();
    const ws = protocols !== undefined ? new RealWebSocket(targetUrl, protocols) : new RealWebSocket(targetUrl);
    try {
      Object.defineProperty(ws, "url", { configurable: true, get: () => cleanUrl });
    } catch (_err) {}
    return ws;
  }
  WrappedWebSocket.prototype = RealWebSocket.prototype;
  WrappedWebSocket.CONNECTING = RealWebSocket.CONNECTING;
  WrappedWebSocket.OPEN = RealWebSocket.OPEN;
  WrappedWebSocket.CLOSING = RealWebSocket.CLOSING;
  WrappedWebSocket.CLOSED = RealWebSocket.CLOSED;
  window.WebSocket = WrappedWebSocket;
})();
"""


def _now_ms() -> int:
    return int(time.time() * 1000)


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h_inner = h[1:-1]
        if h_inner == "::1":
            return True
    return h in _LOOPBACK_HOSTS or bool(_LOOPBACK_IPV4_RE.fullmatch(h))


def parse_network_url(url: str | None) -> tuple[str, str, int] | None:
    """Return (scheme, host, port) for http/https/ws/wss URLs, else None."""
    if not url or not isinstance(url, str):
        return None
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if not scheme or scheme in _NON_NETWORK_SCHEMES or scheme == "file":
        return None
    if scheme not in ("http", "https", "ws", "wss"):
        return None
    host = parsed.hostname or ""
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme in ("https", "wss") else 80
    return scheme, host, int(port)


def allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _register_hermetic_socket(sock: Any) -> None:
    """Mark an internal sfci socket as hermetic on any active PythonTracer."""
    if sock is None:
        return
    try:
        from . import runner as runner_mod

        active = getattr(runner_mod, "_ACTIVE_TRACER", None)
        if active is not None:
            active._hermetic_socks.add(sock)
    except Exception:
        pass


def _resolve_repo_rel(raw_path: str | os.PathLike[str], git_root: Path) -> str | None:
    """Resolve a local path or file:// URI to a repo-relative POSIX path, or None."""
    text = os.fspath(raw_path)
    if text.startswith("file://"):
        parsed = urllib.parse.urlsplit(text)
        text = urllib.parse.unquote(parsed.path)
    try:
        p = Path(text).resolve()
        rel = str(p.relative_to(git_root)).replace("\\", "/")
    except (OSError, ValueError):
        return None
    if not rel or rel == "." or _is_excluded_rel(rel, str(git_root)):
        return None
    return rel


def hash_polyglot_files(git_root: Path, rel_paths: list[str] | set[str]) -> dict[str, Any]:
    """Batch-hash .js/.ts/.tsx/.mjs/.jsx files via `node src/cli.ts hash`."""
    candidates = sorted(
        {
            r
            for r in rel_paths
            if r.endswith(POLYGLOT_JS_EXTS) and (git_root / r).is_file()
        }
    )
    if not candidates:
        return {}
    cmd = ["node", str(CLI_SCRIPT), "hash", "--repo", str(git_root.resolve()), *candidates]
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.PIPE, timeout=60)
        parsed = json.loads(out)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def resolve_sourcemap_via_cli(
    git_root: Path,
    bundle_abs: Path,
    executed_ranges: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Resolve bundled JS V8 ranges via `node src/cli.ts resolve-sourcemap`."""
    with tempfile.TemporaryDirectory(prefix="sfci-smap-") as td:
        ranges_path = Path(td) / "ranges.json"
        ranges_path.write_text(json.dumps(executed_ranges), encoding="utf-8")
        cmd = [
            "node",
            str(CLI_SCRIPT),
            "resolve-sourcemap",
            "--bundle",
            str(bundle_abs.resolve()),
            "--repo",
            str(git_root.resolve()),
            "--ranges",
            str(ranges_path),
        ]
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.PIPE, timeout=60)
            parsed = json.loads(out)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None


def merge_e2e_via_cli(
    tests: list[dict[str, Any]],
    spans_dir: Path,
    client_requests: list[dict[str, Any]],
    token_map: dict[str, Any],
) -> dict[str, Any]:
    """Invoke the canonical `node src/cli.ts merge-e2e` domain merger."""
    with tempfile.TemporaryDirectory(prefix="sfci-merge-e2e-") as td:
        td_path = Path(td)
        tests_in = td_path / "tests.json"
        out_path = td_path / "merged.json"
        tests_in.write_text(
            json.dumps(
                {
                    "tests": tests,
                    "clientRequests": client_requests,
                    "tokenMap": token_map,
                }
            ),
            encoding="utf-8",
        )
        cmd = [
            "node",
            str(CLI_SCRIPT),
            "merge-e2e",
            "--tests",
            str(tests_in),
            "--spans-dir",
            str(spans_dir.resolve()),
            "--out",
            str(out_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise RuntimeError(f"merge-e2e failed (exit {proc.returncode}): {proc.stderr.strip()}")
        return json.loads(out_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Pure-stdlib RFC 6455 Async WebSocket Client (Zero Third-Party Dependencies)
# ---------------------------------------------------------------------------


class _RawWebSocket:
    """Minimal RFC 6455 WebSocket client over asyncio streams for local CDP."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._reader = reader
        self._writer = writer
        self._closed = False

    @classmethod
    async def connect(cls, ws_url: str, timeout: float = 10.0) -> _RawWebSocket:
        parsed = urllib.parse.urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, limit=64 * 1024 * 1024),
            timeout=timeout,
        )
        sock = writer.get_extra_info("socket")
        _register_hermetic_socket(sock)

        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        writer.write(req.encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if b"101" not in status_line:
            writer.close()
            raise RuntimeError(f"WebSocket handshake failed: {status_line!r}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        got_accept = ""
        while True:
            hdr = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if hdr in (b"\r\n", b"\n", b""):
                break
            if b":" in hdr:
                k, v = hdr.decode("latin1").split(":", 1)
                if k.strip().lower() == "sec-websocket-accept":
                    got_accept = v.strip()
        if got_accept and got_accept != expected_accept:
            writer.close()
            raise RuntimeError("WebSocket Sec-WebSocket-Accept mismatch")
        return cls(reader, writer)

    async def send_text(self, text: str) -> None:
        if self._closed:
            raise RuntimeError("WebSocket is closed")
        payload = text.encode("utf-8")
        await self._send_frame(0x1, payload)

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        mask = secrets.token_bytes(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self._writer.write(bytes(header) + masked)
        await self._writer.drain()

    async def recv_text(self) -> str | None:
        fragments: list[bytes] = []
        while True:
            try:
                head = await self._reader.readexactly(2)
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                self._closed = True
                return None
            b1, b2 = head[0], head[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", await self._reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", await self._reader.readexactly(8))[0]
            mask_key = await self._reader.readexactly(4) if masked else None
            data = await self._reader.readexactly(length) if length else b""
            if mask_key is not None:
                data = bytes(b ^ mask_key[i & 3] for i, b in enumerate(data))

            if opcode == 0x8:  # Close
                self._closed = True
                return None
            if opcode == 0x9:  # Ping
                try:
                    await self._send_frame(0xA, data)
                except Exception:
                    pass
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode in (0x0, 0x1, 0x2):
                fragments.append(data)
                if fin:
                    return b"".join(fragments).decode("utf-8", errors="replace")

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Dedicated Background Event Loop Thread for Raw CDP Clients
# ---------------------------------------------------------------------------


class _CdpLoopThread:
    """Single daemon thread running an asyncio loop for all raw CDP connections."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._lock = threading.Lock()

    def ensure_started(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is not None and self._thread is not None and self._thread.is_alive():
                return self._loop
            self._ready.clear()
            self._thread = threading.Thread(target=self._run, name="sfci-cdp-loop", daemon=True)
            self._thread.start()
        self._ready.wait(timeout=5.0)
        if self._loop is None:
            raise RuntimeError("Failed to start sfci CDP event loop")
        return self._loop

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            loop.close()

    def run_coro(self, coro: Any, timeout: float = 15.0) -> Any:
        loop = self.ensure_started()
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
        return fut.result(timeout=timeout)

    def stop(self) -> None:
        with self._lock:
            loop = self._loop
            thread = self._thread
            self._loop = None
            self._thread = None
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)


# ---------------------------------------------------------------------------
# Per-Test Browser Trace Bucket & Coverage Record
# ---------------------------------------------------------------------------


@dataclass
class _BrowserTestBucket:
    scripts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    script_sourcemaps: dict[str, str] = field(default_factory=dict)
    assets: set[str] = field(default_factory=set)
    unskippable: bool = False
    unskippable_reason: str | None = None
    contexts_used: set[str] = field(default_factory=set)
    context_mutated: set[str] = field(default_factory=set)
    context_closed: set[str] = field(default_factory=set)
    storage_state_assets: set[str] = field(default_factory=set)

    def mark_unskippable(self, reason: str) -> None:
        self.unskippable = True
        if self.unskippable_reason is None:
            self.unskippable_reason = reason


# ---------------------------------------------------------------------------
# Raw CDP Multiplexed Browser Client
# ---------------------------------------------------------------------------


class RawCdpClient:
    """
    Raw CDP WebSocket client attached directly to Chromium's `--remote-debugging-port`.

    Multiplexes flattened sessions via `sessionId` with `asyncio.Lock` send serialization,
    auto-attaches browser-level AND page-level targets (popups, OOPIFs, Web Workers),
    injects loopback-only X-SFCI-Test-Id / X-SFCI-Req-Id via Fetch.enable, flags external
    origins immediately, and merges per-process V8 Profiler.takePreciseCoverage deltas.
    """

    def __init__(self, ws_url: str, owner: BrowserTracer) -> None:
        self.ws_url = ws_url
        self._owner = owner
        self._ws: _RawWebSocket | None = None
        self._send_lock = asyncio.Lock()
        self._next_id = 0
        self._pending: dict[int, tuple[asyncio.Future[Any], str]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._script_urls: dict[tuple[str, str], str] = {}
        self._script_sourcemaps: dict[tuple[str, str], str] = {}
        self._reader_task: asyncio.Task[Any] | None = None
        self._setup_tasks: set[asyncio.Task[Any]] = set()
        self._closed = False
        self._network_id_to_req: dict[str, dict[str, Any]] = {}
        self._doc_script_ids: dict[str, str] = {}

    async def start(self) -> None:
        self._ws = await _RawWebSocket.connect(self.ws_url, timeout=10.0)
        self._reader_task = asyncio.create_task(self._reader_loop())
        # Browser-level Fetch.enable intercepts navigation requests (including popups and
        # OOPIFs) before their renderer targets attach.
        await self._try_rpc("Fetch.enable", {"patterns": _LOOPBACK_FETCH_PATTERNS})
        await self.rpc(
            "Target.setAutoAttach",
            {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
        )

    async def rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        session_id: str | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        if self._ws is None or self._closed:
            raise RuntimeError("CDP WebSocket not connected")
        self._next_id += 1
        req_id = self._next_id
        msg: dict[str, Any] = {"id": req_id, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[req_id] = (fut, method)
        try:
            async with self._send_lock:
                await self._ws.send_text(json.dumps(msg))
            return await asyncio.wait_for(fut, timeout=timeout)
        except Exception:
            self._pending.pop(req_id, None)
            raise

    async def _try_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        session_id: str | None = None,
        timeout: float = 8.0,
    ) -> dict[str, Any] | None:
        try:
            return await self.rpc(method, params, session_id=session_id, timeout=timeout)
        except Exception:
            return None

    async def _reader_loop(self) -> None:
        assert self._ws is not None
        try:
            while not self._closed:
                raw = await self._ws.recv_text()
                if raw is None:
                    break
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if "id" in msg:
                    entry = self._pending.pop(msg["id"], None)
                    if entry is not None:
                        fut, method = entry
                        if not fut.done():
                            if "error" in msg:
                                fut.set_exception(RuntimeError(f"{method}: {msg['error']}"))
                            else:
                                fut.set_result(msg.get("result", {}))
                    continue

                method = msg.get("method")
                params = msg.get("params") or {}
                sid = msg.get("sessionId")

                if method == "Target.attachedToTarget":
                    child_sid = params.get("sessionId")
                    ti = params.get("targetInfo") or {}
                    if child_sid:
                        self._sessions[child_sid] = {
                            "type": ti.get("type", ""),
                            "url": ti.get("url", ""),
                            "targetId": ti.get("targetId", ""),
                            "profiled": False,
                        }
                        task = asyncio.create_task(self._setup_session(child_sid, ti))
                        self._setup_tasks.add(task)
                        task.add_done_callback(self._setup_tasks.discard)
                elif method == "Target.detachedFromTarget":
                    child_sid = params.get("sessionId")
                    if child_sid:
                        self._sessions.pop(child_sid, None)
                elif method == "Debugger.scriptParsed":
                    script_id = params.get("scriptId")
                    url = params.get("url") or ""
                    smap = params.get("sourceMapURL") or ""
                    if sid and script_id:
                        if url:
                            self._script_urls[(sid, script_id)] = url
                        if smap:
                            self._script_sourcemaps[(sid, script_id)] = smap
                elif method == "Fetch.requestPaused":
                    task = asyncio.create_task(self._handle_fetch_paused(sid, params))
                    self._setup_tasks.add(task)
                    task.add_done_callback(self._setup_tasks.discard)
                elif method == "Network.requestWillBeSent":
                    self._handle_network_request(params)
                elif method == "Network.webSocketCreated":
                    self._handle_ws_created(params)
                elif method in ("Network.loadingFinished", "Network.loadingFailed"):
                    net_id = params.get("requestId")
                    if net_id and net_id in self._network_id_to_req:
                        rec = self._network_id_to_req.pop(net_id)
                        rec["finished"] = True
                        rec["endedAtMs"] = _now_ms()
        finally:
            self._closed = True
            for fut, _ in list(self._pending.values()):
                if not fut.done():
                    fut.set_exception(RuntimeError("CDP connection closed"))
            self._pending.clear()

    async def _setup_session(self, sid: str, target_info: dict[str, Any]) -> None:
        t_type = str(target_info.get("type") or "")
        try:
            if t_type == "service_worker":
                self._owner.mark_active_unskippable("unprofiled-target")
                return

            # Flush existing sessions BEFORE calling startPreciseCoverage on a new
            # target: in V8, a same-process popup shares the opener's isolate, and
            # re-starting precise coverage resets uncollected opener deltas.
            if self._owner.active_token and len(self._sessions) > 1:
                await self._flush_existing_sessions_into_owner(exclude_sid=sid)

            # Enable coverage, debugger, network, and loopback-only fetch interception
            # BEFORE resuming the paused target.
            await self._try_rpc("Profiler.enable", {}, session_id=sid)
            cov_res = await self._try_rpc(
                "Profiler.startPreciseCoverage",
                {"callCount": True, "detailed": True},
                session_id=sid,
            )
            if cov_res is not None and sid in self._sessions:
                self._sessions[sid]["profiled"] = True
            elif t_type in ("page", "iframe", "worker", "shared_worker"):
                self._owner.mark_active_unskippable("unprofiled-target")

            await self._try_rpc("Debugger.enable", {}, session_id=sid)
            await self._try_rpc("Network.enable", {}, session_id=sid)
            await self._try_rpc("Network.setCacheDisabled", {"cacheDisabled": True}, session_id=sid)
            await self._try_rpc(
                "Fetch.enable",
                {"patterns": _LOOPBACK_FETCH_PATTERNS},
                session_id=sid,
            )
            # Tolerate per-domain errors (e.g., Page.enable fails on workers)
            await self._try_rpc("Page.enable", {}, session_id=sid)
            await self._try_rpc("Runtime.enable", {}, session_id=sid)

            # Inject WS wrapper + current active test token on every new document
            if t_type in ("page", "iframe"):
                await self._try_rpc(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": _WS_INIT_SCRIPT},
                    session_id=sid,
                    timeout=2.0,
                )
                active_tok = self._owner.active_token
                if active_tok:
                    await self._install_token_on_session(sid, active_tok)

            # Page-level auto-attach captures dedicated Web Workers and nested OOPIFs
            await self._try_rpc(
                "Target.setAutoAttach",
                {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
                session_id=sid,
            )
        finally:
            await self._try_rpc("Runtime.runIfWaitingForDebugger", {}, session_id=sid)

    async def _flush_existing_sessions_into_owner(self, exclude_sid: str) -> None:
        tok = self._owner.active_token
        if not tok:
            return
        scripts, smaps = await self.flush_coverage(exclude_sid=exclude_sid)
        if scripts or smaps:
            self._owner.merge_coverage_into_bucket(tok, scripts, smaps)

    async def _install_token_on_session(self, sid: str, token: str | None) -> None:
        expr = f"window.__sfci_tid = {json.dumps(token)};"
        prev_id = self._doc_script_ids.pop(sid, None)
        if prev_id:
            await self._try_rpc(
                "Page.removeScriptToEvaluateOnNewDocument",
                {"identifier": prev_id},
                session_id=sid,
                timeout=2.0,
            )
        if token:
            res = await self._try_rpc(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": expr},
                session_id=sid,
                timeout=2.0,
            )
            if res and isinstance(res.get("identifier"), str):
                self._doc_script_ids[sid] = res["identifier"]
        await self._try_rpc(
            "Runtime.evaluate",
            {"expression": expr},
            session_id=sid,
            timeout=2.0,
        )

    async def _handle_fetch_paused(self, sid: str | None, params: dict[str, Any]) -> None:
        fetch_req_id = params.get("requestId")
        if not fetch_req_id:
            return
        req = params.get("request") or {}
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET").upper()
        raw_headers = req.get("headers") or {}
        parsed = parse_network_url(url)

        # Never inject custom headers onto external origins or CORS preflight OPTIONS
        if parsed is None or not is_loopback_host(parsed[1]):
            if parsed is not None:
                self._owner.mark_active_unskippable("external-socket")
            await self._try_rpc("Fetch.continueRequest", {"requestId": fetch_req_id}, session_id=sid)
            return

        if method == "OPTIONS":
            await self._try_rpc("Fetch.continueRequest", {"requestId": fetch_req_id}, session_id=sid)
            return

        _, host, port = parsed
        # Skip internal flush or CDP ports
        url_path = urllib.parse.urlsplit(url).path
        if url_path == SFCI_FLUSH_PATH or self._owner.is_internal_port(port):
            await self._try_rpc("Fetch.continueRequest", {"requestId": fetch_req_id}, session_id=sid)
            return

        token = self._owner.active_token
        headers_list: list[dict[str, str]] = []
        has_tid = False
        has_rid = False
        for k, v in raw_headers.items():
            kl = str(k).lower()
            if kl == SFCI_TEST_ID_HEADER:
                has_tid = True
            elif kl == SFCI_REQ_ID_HEADER:
                has_rid = True
            headers_list.append({"name": str(k), "value": str(v)})

        if token:
            rid = self._owner.next_req_id()
            if not has_tid:
                headers_list.append({"name": "X-SFCI-Test-Id", "value": token})
            if not has_rid:
                headers_list.append({"name": "X-SFCI-Req-Id", "value": rid})
            rec = self._owner.record_client_request(token, rid, host, port, finished=False)
            net_id = params.get("networkId")
            if net_id:
                self._network_id_to_req[str(net_id)] = rec
            else:
                rec["finished"] = True

        await self._try_rpc(
            "Fetch.continueRequest",
            {"requestId": fetch_req_id, "headers": headers_list},
            session_id=sid,
        )

    def _handle_network_request(self, params: dict[str, Any]) -> None:
        req = params.get("request") or {}
        url = str(req.get("url") or "")
        if not url:
            return
        if url.startswith("file://"):
            self._owner.record_file_asset(url)
            return
        parsed = parse_network_url(url)
        if parsed is None:
            return
        _, host, port = parsed
        if not is_loopback_host(host):
            self._owner.mark_active_unskippable("external-socket")
        elif not self._owner.is_internal_port(port):
            self._owner.record_contacted_server(host, port)

    def _handle_ws_created(self, params: dict[str, Any]) -> None:
        url = str(params.get("url") or "")
        parsed = parse_network_url(url)
        if parsed is None:
            return
        _, host, port = parsed
        if not is_loopback_host(host):
            self._owner.mark_active_unskippable("external-socket")
        elif not self._owner.is_internal_port(port):
            self._owner.record_contacted_server(host, port)

    async def set_active_token_on_pages(self, token: str | None) -> None:
        for sid, info in list(self._sessions.items()):
            if info.get("type") in ("page", "iframe"):
                await self._install_token_on_session(sid, token)

    async def flush_coverage(
        self,
        exclude_sid: str | None = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """Take and merge per-process V8 precise coverage deltas across all active sessions."""
        merged_scripts: dict[str, list[dict[str, Any]]] = {}
        sourcemaps: dict[str, str] = {}
        for sid in list(self._sessions.keys()):
            if exclude_sid is not None and sid == exclude_sid:
                continue
            res = await self._try_rpc("Profiler.takePreciseCoverage", {}, session_id=sid, timeout=5.0)
            if not res:
                continue
            for script in res.get("result") or []:
                script_id = str(script.get("scriptId") or "")
                url = str(script.get("url") or self._script_urls.get((sid, script_id), ""))
                if not url:
                    continue
                smap = self._script_sourcemaps.get((sid, script_id))
                if smap:
                    sourcemaps[url] = smap
                funcs = script.get("functions") or []
                executed_funcs = []
                for fn in funcs:
                    ranges = [r for r in (fn.get("ranges") or []) if int(r.get("count", 0)) > 0]
                    if ranges:
                        executed_funcs.append(
                            {
                                "functionName": str(fn.get("functionName") or ""),
                                "ranges": ranges,
                            }
                        )
                if executed_funcs:
                    merged_scripts.setdefault(url, []).extend(executed_funcs)
        return merged_scripts, sourcemaps

    async def close(self) -> None:
        self._closed = True
        for task in list(self._setup_tasks):
            task.cancel()
        if self._reader_task is not None:
            self._reader_task.cancel()
        if self._ws is not None:
            await self._ws.close()
            self._ws = None


# ---------------------------------------------------------------------------
# Optional `playwright run-server` Manager (Runs Chromium Outside strace)
# ---------------------------------------------------------------------------


class PlaywrightRunServerManager:
    """
    Starts `playwright run-server --host 127.0.0.1 --port <port> --unsafe` outside strace
    so Chromium does not pay ptrace/seccomp overhead, while passing its exact single
    driver `(host, port)` to `strace_tracer.py`'s `exempt_driver_addrs`.
    """

    def __init__(self, playwright_bin: str | list[str] | None = None, host: str = "127.0.0.1") -> None:
        self.host = host
        self.port = allocate_loopback_port()
        if isinstance(playwright_bin, str):
            self.playwright_cmd = [playwright_bin]
        elif isinstance(playwright_bin, list):
            self.playwright_cmd = list(playwright_bin)
        else:
            self.playwright_cmd = self._find_playwright_bin()
        self._proc: subprocess.Popen[Any] | None = None

    @staticmethod
    def _find_playwright_bin() -> list[str]:
        sibling = Path(sys.executable).parent / "playwright"
        if sibling.is_file():
            return [str(sibling)]
        found = shutil.which("playwright")
        if found:
            return [found]
        return [sys.executable, "-m", "playwright"]

    @property
    def ws_endpoint(self) -> str:
        return f"ws://{self.host}:{self.port}/"

    @property
    def driver_addr(self) -> tuple[str, int]:
        return (self.host, self.port)

    def start(self, timeout: float = 15.0) -> str:
        if self._proc is not None and self._proc.poll() is None:
            return self.ws_endpoint
        cmd = [
            *self.playwright_cmd,
            "run-server",
            "--host",
            self.host,
            "--port",
            str(self.port),
            "--unsafe",
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"playwright run-server exited early with code {self._proc.returncode}")
            try:
                with socket.create_connection((self.host, self.port), timeout=0.2):
                    return self.ws_endpoint
            except OSError:
                time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"Timed out waiting for playwright run-server on {self.host}:{self.port}")

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=5.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def __enter__(self) -> PlaywrightRunServerManager:
        self.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Main BrowserTracer Orchestrator (Playwright + HTTP Client Patches)
# ---------------------------------------------------------------------------


def _import_browser_context_module() -> Any | None:
    """Support both playwright._impl.browser_context and playwright._impl._browser_context."""
    for mod_name in ("playwright._impl.browser_context", "playwright._impl._browser_context"):
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    return None


def _wait_for_cdp_ws_url(port: int, timeout: float = 10.0) -> str:
    url = f"http://127.0.0.1:{port}/json/version"
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.connect()
            _register_hermetic_socket(conn.sock)
            conn.request("GET", "/json/version")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            if resp.status == 200:
                data = json.loads(body.decode("utf-8"))
                ws_url = data.get("webSocketDebuggerUrl")
                if isinstance(ws_url, str) and ws_url.startswith("ws://"):
                    return ws_url
        except Exception as exc:
            last_err = exc
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for Chromium CDP endpoint at {url}: {last_err}")


def _inject_remote_debugging_args(args: list[str] | tuple[str, ...] | None) -> tuple[list[str], int]:
    """Ensure Chromium launches with a known loopback --remote-debugging-port."""
    cleaned: list[str] = []
    chosen_port: int | None = None
    has_addr = False
    for arg in args or ():
        s = str(arg)
        if s.startswith("--remote-debugging-port="):
            raw_val = s.split("=", 1)[1].strip()
            try:
                p = int(raw_val)
            except ValueError:
                p = 0
            if p > 0:
                chosen_port = p
                cleaned.append(s)
            # Replace --remote-debugging-port=0 with an allocated loopback port
            continue
        if s.startswith("--remote-debugging-address="):
            has_addr = True
        cleaned.append(s)

    if chosen_port is None:
        chosen_port = allocate_loopback_port()
        cleaned.append(f"--remote-debugging-port={chosen_port}")
    if not has_addr:
        cleaned.append("--remote-debugging-address=127.0.0.1")
    return cleaned, chosen_port


def _extract_input_file_paths(files: Any) -> list[str]:
    if files is None:
        return []
    items = files if isinstance(files, (list, tuple)) else [files]
    out: list[str] = []
    for item in items:
        if isinstance(item, (str, os.PathLike)):
            out.append(os.fspath(item))
    return out


class BrowserTracer:
    """
    Coordinates raw CDP tracing, Playwright impl patches, HTTP client patches,
    browser-context lifecycle tracking, and per-test flush/merge helpers.
    """

    def __init__(
        self,
        git_root: Path,
        run_server_endpoint: str | None = None,
    ) -> None:
        self.git_root = git_root.resolve()
        self.run_server_endpoint = run_server_endpoint or os.environ.get("SFCI_PW_WS_ENDPOINT") or None
        self._loop_thread = _CdpLoopThread()
        self._lock = threading.Lock()
        self._installed = False
        self._pw_patched = False
        self._http_patched = False
        self._used = False

        self._active_token: str | None = None
        self._req_seq = 0
        self._ctx_seq = 0
        self._buckets: dict[str, _BrowserTestBucket] = {}
        self._client_requests: list[dict[str, Any]] = []
        self._contacted_servers: set[tuple[str, int]] = set()
        self._cdp_clients: list[RawCdpClient] = []
        self._browser_to_cdp: dict[int, RawCdpClient] = {}
        self._context_ids: dict[int, str] = {}
        self._internal_ports: set[int] = set()
        self._exempt_driver_addrs: set[tuple[str, int]] = set()

        if self.run_server_endpoint:
            parsed = parse_network_url(self.run_server_endpoint)
            if parsed is not None:
                self._exempt_driver_addrs.add((parsed[1], parsed[2]))
                self._internal_ports.add(parsed[2])

        self._orig_pw: list[tuple[Any, str, Any]] = []
        self._orig_http: list[tuple[Any, str, Any]] = []
        self._in_internal_http = threading.local()

    @property
    def active_token(self) -> str | None:
        return self._active_token

    @property
    def used(self) -> bool:
        return self._used

    def get_exempt_driver_addrs(self) -> set[tuple[str, int]]:
        with self._lock:
            return set(self._exempt_driver_addrs)

    def is_internal_port(self, port: int) -> bool:
        with self._lock:
            return port in self._internal_ports

    def next_req_id(self) -> str:
        with self._lock:
            self._req_seq += 1
            return f"r-{os.getpid()}-{self._req_seq}"

    def _bucket(self, token: str | None = None) -> _BrowserTestBucket | None:
        tok = token or self._active_token
        if not tok:
            return None
        with self._lock:
            b = self._buckets.get(tok)
            if b is None:
                b = _BrowserTestBucket()
                self._buckets[tok] = b
            return b

    def begin_test(self, token: str) -> None:
        self._active_token = token
        with self._lock:
            self._buckets.setdefault(token, _BrowserTestBucket())
            clients = list(self._cdp_clients)
        for client in clients:
            try:
                self._loop_thread.run_coro(client.set_active_token_on_pages(token), timeout=5.0)
            except Exception:
                pass

    def end_test(self, token: str) -> _BrowserTestBucket:
        self.flush_cdp_coverage(token)
        self.flush_contacted_servers()
        if self._active_token == token:
            self._active_token = None
        with self._lock:
            return self._buckets.get(token, _BrowserTestBucket())

    def mark_active_unskippable(self, reason: str, token: str | None = None) -> None:
        b = self._bucket(token)
        if b is not None:
            b.mark_unskippable(reason)

    def record_file_asset(self, raw_path: str | os.PathLike[str], token: str | None = None) -> None:
        rel = _resolve_repo_rel(raw_path, self.git_root)
        if rel is None:
            return
        b = self._bucket(token)
        if b is not None:
            b.assets.add(rel)

    def record_contacted_server(self, host: str, port: int) -> None:
        if not is_loopback_host(host) or self.is_internal_port(port):
            return
        with self._lock:
            self._contacted_servers.add((host, int(port)))

    def record_client_request(
        self,
        test_token: str,
        req_id: str,
        host: str,
        port: int,
        finished: bool = True,
    ) -> dict[str, Any]:
        self._used = True
        self.record_contacted_server(host, port)
        rec: dict[str, Any] = {
            "testToken": test_token,
            "reqId": req_id,
            "host": host,
            "port": int(port),
            "finished": finished,
            "startedAtMs": _now_ms(),
        }
        if finished:
            rec["endedAtMs"] = rec["startedAtMs"]
        with self._lock:
            self._client_requests.append(rec)
        return rec

    def get_client_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._client_requests]

    def get_bucket(self, token: str) -> _BrowserTestBucket | None:
        with self._lock:
            return self._buckets.get(token)

    def merge_coverage_into_bucket(
        self,
        token: str,
        scripts: dict[str, list[dict[str, Any]]],
        sourcemaps: dict[str, str],
    ) -> None:
        b = self._bucket(token)
        if b is None:
            return
        with self._lock:
            for url, funcs in scripts.items():
                b.scripts.setdefault(url, []).extend(funcs)
            for url, smap in sourcemaps.items():
                b.script_sourcemaps[url] = smap

    def flush_cdp_coverage(self, token: str | None = None) -> None:
        tok = token or self._active_token
        if not tok:
            return
        with self._lock:
            clients = list(self._cdp_clients)
        for client in clients:
            try:
                scripts, smaps = self._loop_thread.run_coro(client.flush_coverage(), timeout=8.0)
            except Exception:
                continue
            self.merge_coverage_into_bucket(tok, scripts, smaps)

    def flush_contacted_servers(self) -> None:
        """Send synchronous HEAD /__sfci_flush to every contacted local server."""
        with self._lock:
            servers = list(self._contacted_servers)
        if not servers:
            return
        self._in_internal_http.active = True
        try:
            for host, port in servers:
                conn: http.client.HTTPConnection | None = None
                try:
                    conn = http.client.HTTPConnection(host, port, timeout=2.0)
                    conn.connect()
                    _register_hermetic_socket(conn.sock)
                    conn.request("HEAD", SFCI_FLUSH_PATH)
                    resp = conn.getresponse()
                    resp.read()
                except Exception:
                    pass
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
        finally:
            self._in_internal_http.active = False

    def _attach_cdp_for_browser(self, browser_obj: Any, cdp_port: int) -> None:
        try:
            ws_url = _wait_for_cdp_ws_url(cdp_port, timeout=10.0)
            client = RawCdpClient(ws_url, self)
            self._loop_thread.run_coro(client.start(), timeout=10.0)
            with self._lock:
                self._cdp_clients.append(client)
                self._browser_to_cdp[id(browser_obj)] = client
            if self._active_token:
                self._loop_thread.run_coro(
                    client.set_active_token_on_pages(self._active_token),
                    timeout=3.0,
                )
        except Exception:
            self.mark_active_unskippable("unprofiled-target")

    def _detach_cdp_for_browser(self, browser_obj: Any) -> None:
        # Flush any final coverage before closing the browser
        if self._active_token:
            self.flush_cdp_coverage(self._active_token)
        with self._lock:
            client = self._browser_to_cdp.pop(id(browser_obj), None)
            if client is not None and client in self._cdp_clients:
                self._cdp_clients.remove(client)
        if client is not None:
            try:
                self._loop_thread.run_coro(client.close(), timeout=5.0)
            except Exception:
                pass

    def _get_or_create_context_id(self, ctx: Any) -> str:
        with self._lock:
            cid = self._context_ids.get(id(ctx))
            if cid is None:
                self._ctx_seq += 1
                cid = f"ctx-{os.getpid()}-{self._ctx_seq}"
                self._context_ids[id(ctx)] = cid
            return cid

    def _record_context_use(
        self,
        ctx: Any,
        *,
        mutated: bool = False,
        closed: bool = False,
        storage_state_path: str | os.PathLike[str] | None = None,
    ) -> None:
        cid = self._get_or_create_context_id(ctx)
        b = self._bucket()
        if b is None:
            return
        b.contexts_used.add(cid)
        if mutated:
            b.context_mutated.add(cid)
        if closed:
            b.context_closed.add(cid)
        if storage_state_path is not None and isinstance(storage_state_path, (str, os.PathLike)):
            rel = _resolve_repo_rel(storage_state_path, self.git_root)
            if rel is not None:
                b.storage_state_assets.add(rel)
                b.assets.add(rel)

    # ------------------------------------------------------------------
    # Installation / Patching
    # ------------------------------------------------------------------

    def install(self) -> None:
        if self._installed:
            return
        self._installed = True
        self._install_http_client_hooks()
        self.try_patch_playwright()

    def try_patch_playwright(self) -> bool:
        """Patch Playwright _impl classes if playwright is importable. Idempotent."""
        if self._pw_patched:
            return True
        try:
            bt_mod = importlib.import_module("playwright._impl.browser_type")
            br_mod = importlib.import_module("playwright._impl.browser")
            bc_mod = _import_browser_context_module()
            page_mod = importlib.import_module("playwright._impl.page")
            loc_mod = importlib.import_module("playwright._impl.locator")
            fc_mod = importlib.import_module("playwright._impl.file_chooser")
            fetch_mod = importlib.import_module("playwright._impl.fetch")
        except ImportError:
            return False
        if bc_mod is None:
            return False

        self._pw_patched = True
        tracer = self

        def _patch(obj: Any, attr: str, wrapper: Any) -> None:
            orig = getattr(obj, attr)
            tracer._orig_pw.append((obj, attr, orig))
            setattr(obj, attr, wrapper)

        # 1. BrowserType.launch
        BrowserType = bt_mod.BrowserType
        orig_launch = BrowserType.launch

        async def patched_launch(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                return await orig_launch(bt_self, *args, **kwargs)

            raw_args = kwargs.get("args")
            new_args, cdp_port = _inject_remote_debugging_args(raw_args)
            with tracer._lock:
                tracer._internal_ports.add(cdp_port)

            if tracer.run_server_endpoint:
                # Route launch through external playwright run-server (outside strace)
                launch_opts: dict[str, Any] = {"args": new_args}
                for key, camel in (
                    ("headless", "headless"),
                    ("executable_path", "executablePath"),
                    ("channel", "channel"),
                    ("slow_mo", "slowMo"),
                    ("chromium_sandbox", "chromiumSandbox"),
                    ("ignore_default_args", "ignoreDefaultArgs"),
                    ("proxy", "proxy"),
                    ("env", "env"),
                ):
                    if key in kwargs and kwargs[key] is not None:
                        val = kwargs[key]
                        launch_opts[camel] = str(val) if isinstance(val, Path) else val
                with tracer._lock:
                    tracer._exempt_driver_addrs.add(("127.0.0.1", cdp_port))
                browser = await orig_connect(
                    bt_self,
                    tracer.run_server_endpoint,
                    launch_options=launch_opts,
                )
            else:
                kwargs["args"] = new_args
                browser = await orig_launch(bt_self, *args, **kwargs)

            tracer._attach_cdp_for_browser(browser, cdp_port)
            return browser

        # 2. BrowserType.connect
        orig_connect = BrowserType.connect

        async def patched_connect(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                return await orig_connect(bt_self, *args, **kwargs)

            launch_opts = dict(kwargs.get("launch_options") or {})
            new_args, cdp_port = _inject_remote_debugging_args(launch_opts.get("args"))
            launch_opts["args"] = new_args
            kwargs["launch_options"] = launch_opts
            with tracer._lock:
                tracer._internal_ports.add(cdp_port)
                tracer._exempt_driver_addrs.add(("127.0.0.1", cdp_port))

            browser = await orig_connect(bt_self, *args, **kwargs)
            tracer._attach_cdp_for_browser(browser, cdp_port)
            return browser

        # 3. BrowserType.launch_persistent_context
        orig_lpc = BrowserType.launch_persistent_context

        async def patched_lpc(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                return await orig_lpc(bt_self, *args, **kwargs)

            new_args, cdp_port = _inject_remote_debugging_args(kwargs.get("args"))
            kwargs["args"] = new_args
            with tracer._lock:
                tracer._internal_ports.add(cdp_port)
            ctx = await orig_lpc(bt_self, *args, **kwargs)
            tracer._attach_cdp_for_browser(ctx, cdp_port)
            try:
                await ctx.add_init_script(_WS_INIT_SCRIPT, None)
            except Exception:
                pass
            tracer._record_context_use(ctx, mutated=True)
            return ctx

        # 4. Browser.new_context & Browser.close
        Browser = br_mod.Browser
        orig_new_context = Browser.new_context
        orig_browser_close = Browser.close

        async def patched_new_context(br_self: Any, *args: Any, **kwargs: Any) -> Any:
            storage_state = kwargs.get("storage_state")
            ctx = await orig_new_context(br_self, *args, **kwargs)
            try:
                await ctx.add_init_script(_WS_INIT_SCRIPT, None)
            except Exception:
                pass
            tracer._record_context_use(ctx, storage_state_path=storage_state)
            return ctx

        async def patched_browser_close(br_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._detach_cdp_for_browser(br_self)
            return await orig_browser_close(br_self, *args, **kwargs)

        # 5. BrowserContext.close & BrowserContext.new_page & BrowserContext.storage_state
        BrowserContext = bc_mod.BrowserContext
        orig_ctx_close = BrowserContext.close
        orig_ctx_new_page = BrowserContext.new_page
        orig_ctx_storage_state = BrowserContext.storage_state

        async def patched_ctx_close(ctx_self: Any, *args: Any, **kwargs: Any) -> Any:
            if tracer._active_token:
                tracer.flush_cdp_coverage(tracer._active_token)
            tracer._record_context_use(ctx_self, closed=True)
            tracer._detach_cdp_for_browser(ctx_self)
            return await orig_ctx_close(ctx_self, *args, **kwargs)

        async def patched_ctx_new_page(ctx_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._record_context_use(ctx_self)
            return await orig_ctx_new_page(ctx_self, *args, **kwargs)

        async def patched_ctx_storage_state(ctx_self: Any, *args: Any, **kwargs: Any) -> Any:
            path_arg = kwargs.get("path") or (args[0] if args else None)
            res = await orig_ctx_storage_state(ctx_self, *args, **kwargs)
            if path_arg is not None:
                tracer._record_context_use(ctx_self, storage_state_path=path_arg)
            return res

        # 6. Page.goto (pre-goto coverage flush + file:// asset capture + context mutation)
        Page = page_mod.Page
        orig_goto = Page.goto

        async def patched_goto(page_self: Any, *args: Any, **kwargs: Any) -> Any:
            url = kwargs.get("url") if "url" in kwargs else (args[0] if args else "")
            if tracer._active_token:
                # Flush V8 coverage BEFORE navigation so prior page coverage is never wiped
                tracer.flush_cdp_coverage(tracer._active_token)
            ctx = getattr(page_self, "_browser_context", None) or getattr(page_self, "context", None)
            if ctx is not None:
                tracer._record_context_use(ctx, mutated=True)
            if isinstance(url, str) and url.startswith("file://"):
                tracer.record_file_asset(url)
            return await orig_goto(page_self, *args, **kwargs)

        # 7. File upload hooks: Page.set_input_files, Locator.set_input_files, FileChooser.set_files
        orig_page_sif = Page.set_input_files

        async def patched_page_sif(page_self: Any, *args: Any, **kwargs: Any) -> Any:
            files = kwargs.get("files") if "files" in kwargs else (args[1] if len(args) > 1 else None)
            for fpath in _extract_input_file_paths(files):
                tracer.record_file_asset(fpath)
            return await orig_page_sif(page_self, *args, **kwargs)

        Locator = loc_mod.Locator
        orig_loc_sif = Locator.set_input_files

        async def patched_loc_sif(loc_self: Any, *args: Any, **kwargs: Any) -> Any:
            files = kwargs.get("files") if "files" in kwargs else (args[0] if args else None)
            for fpath in _extract_input_file_paths(files):
                tracer.record_file_asset(fpath)
            return await orig_loc_sif(loc_self, *args, **kwargs)

        FileChooser = fc_mod.FileChooser
        orig_fc_sf = FileChooser.set_files

        async def patched_fc_sf(fc_self: Any, *args: Any, **kwargs: Any) -> Any:
            files = kwargs.get("files") if "files" in kwargs else (args[0] if args else None)
            for fpath in _extract_input_file_paths(files):
                tracer.record_file_asset(fpath)
            return await orig_fc_sf(fc_self, *args, **kwargs)

        # 8. APIRequestContext.fetch (loopback header injection + external-origin detection)
        APIRequestContext = fetch_mod.APIRequestContext
        orig_arc_fetch = APIRequestContext.fetch

        async def patched_arc_fetch(arc_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            url_or_req = kwargs.get("url_or_request") if "url_or_request" in kwargs else (args[0] if args else None)
            raw_url = url_or_req if isinstance(url_or_req, str) else getattr(url_or_req, "url", None)
            base_url = getattr(arc_self, "_base_url", None)
            full_url = urllib.parse.urljoin(base_url, raw_url) if (base_url and raw_url) else raw_url
            parsed = parse_network_url(full_url)
            req_rec: dict[str, Any] | None = None
            if parsed is not None:
                _, host, port = parsed
                if is_loopback_host(host):
                    if not tracer.is_internal_port(port) and tracer._active_token:
                        rid = tracer.next_req_id()
                        # APIRequestContext.fetch accepts `headers` as arg index 3 or kwarg
                        if "headers" in kwargs or len(args) < 4:
                            hdrs = dict(kwargs.get("headers") or {})
                            hdrs.setdefault("X-SFCI-Test-Id", tracer._active_token)
                            hdrs.setdefault("X-SFCI-Req-Id", rid)
                            kwargs["headers"] = hdrs
                        else:
                            args_list = list(args)
                            hdrs = dict(args_list[3] or {})
                            hdrs.setdefault("X-SFCI-Test-Id", tracer._active_token)
                            hdrs.setdefault("X-SFCI-Req-Id", rid)
                            args_list[3] = hdrs
                            args = tuple(args_list)
                        req_rec = tracer.record_client_request(
                            tracer._active_token, rid, host, port, finished=False
                        )
                else:
                    tracer.mark_active_unskippable("external-socket")
            try:
                return await orig_arc_fetch(arc_self, *args, **kwargs)
            finally:
                if req_rec is not None:
                    req_rec["finished"] = True
                    req_rec["endedAtMs"] = _now_ms()

        _patch(BrowserType, "launch", patched_launch)
        _patch(BrowserType, "connect", patched_connect)
        _patch(BrowserType, "launch_persistent_context", patched_lpc)
        _patch(Browser, "new_context", patched_new_context)
        _patch(Browser, "close", patched_browser_close)
        _patch(BrowserContext, "close", patched_ctx_close)
        _patch(BrowserContext, "new_page", patched_ctx_new_page)
        _patch(BrowserContext, "storage_state", patched_ctx_storage_state)
        _patch(Page, "goto", patched_goto)
        _patch(Page, "set_input_files", patched_page_sif)
        _patch(Locator, "set_input_files", patched_loc_sif)
        _patch(FileChooser, "set_files", patched_fc_sf)
        _patch(APIRequestContext, "fetch", patched_arc_fetch)
        return True

    def _install_http_client_hooks(self) -> None:
        if self._http_patched:
            return
        self._http_patched = True
        tracer = self

        def _patch_http(obj: Any, attr: str, wrapper: Any) -> None:
            orig = getattr(obj, attr)
            tracer._orig_http.append((obj, attr, orig))
            setattr(obj, attr, wrapper)

        def _has_sfci_header(headers: Any) -> bool:
            if not headers:
                return False
            if isinstance(headers, dict):
                return any(str(k).lower() == SFCI_REQ_ID_HEADER for k in headers)
            return False

        # 1. stdlib http.client.HTTPConnection.request (also covers urllib.request / urllib3)
        orig_hc_req = http.client.HTTPConnection.request

        def patched_hc_req(
            hc_self: http.client.HTTPConnection,
            method: str,
            url: str,
            body: Any = None,
            headers: dict[str, Any] | None = None,
            *,
            encode_chunked: bool = False,
        ) -> Any:
            if getattr(tracer._in_internal_http, "active", False):
                return orig_hc_req(hc_self, method, url, body, headers or {}, encode_chunked=encode_chunked)
            host = getattr(hc_self, "host", "")
            port = int(getattr(hc_self, "port", 80) or 80)
            url_path = urllib.parse.urlsplit(str(url)).path
            if url_path == SFCI_FLUSH_PATH or tracer.is_internal_port(port):
                return orig_hc_req(hc_self, method, url, body, headers or {}, encode_chunked=encode_chunked)

            hdrs = dict(headers) if headers else {}
            if is_loopback_host(host):
                if tracer._active_token and not _has_sfci_header(hdrs):
                    rid = tracer.next_req_id()
                    hdrs.setdefault("X-SFCI-Test-Id", tracer._active_token)
                    hdrs.setdefault("X-SFCI-Req-Id", rid)
                    tracer.record_client_request(tracer._active_token, rid, host, port, finished=True)
            elif host:
                tracer.mark_active_unskippable("external-socket")
            return orig_hc_req(hc_self, method, url, body, hdrs, encode_chunked=encode_chunked)

        _patch_http(http.client.HTTPConnection, "request", patched_hc_req)

        # 2. requests.Session.request (if installed)
        try:
            import requests

            orig_req_session = requests.Session.request

            def patched_requests_session(req_self: Any, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
                parsed = parse_network_url(str(url))
                if parsed is not None:
                    _, host, port = parsed
                    if is_loopback_host(host):
                        if (
                            tracer._active_token
                            and not tracer.is_internal_port(port)
                            and urllib.parse.urlsplit(str(url)).path != SFCI_FLUSH_PATH
                        ):
                            hdrs = dict(kwargs.get("headers") or {})
                            if not _has_sfci_header(hdrs):
                                rid = tracer.next_req_id()
                                hdrs.setdefault("X-SFCI-Test-Id", tracer._active_token)
                                hdrs.setdefault("X-SFCI-Req-Id", rid)
                                kwargs["headers"] = hdrs
                                tracer.record_client_request(tracer._active_token, rid, host, port, finished=True)
                    else:
                        tracer.mark_active_unskippable("external-socket")
                return orig_req_session(req_self, method, url, *args, **kwargs)

            _patch_http(requests.Session, "request", patched_requests_session)
        except ImportError:
            pass

        # 3. httpx.Client.send & httpx.AsyncClient.send (if installed)
        try:
            import httpx

            orig_httpx_sync = httpx.Client.send
            orig_httpx_async = httpx.AsyncClient.send

            def _inject_httpx_request(request: Any) -> None:
                parsed = parse_network_url(str(getattr(request, "url", "")))
                if parsed is None:
                    return
                _, host, port = parsed
                if is_loopback_host(host):
                    if (
                        tracer._active_token
                        and not tracer.is_internal_port(port)
                        and urllib.parse.urlsplit(str(request.url)).path != SFCI_FLUSH_PATH
                    ):
                        if SFCI_REQ_ID_HEADER not in {k.lower() for k in request.headers.keys()}:
                            rid = tracer.next_req_id()
                            request.headers["X-SFCI-Test-Id"] = tracer._active_token
                            request.headers["X-SFCI-Req-Id"] = rid
                            tracer.record_client_request(tracer._active_token, rid, host, port, finished=True)
                else:
                    tracer.mark_active_unskippable("external-socket")

            def patched_httpx_sync(client_self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
                _inject_httpx_request(request)
                return orig_httpx_sync(client_self, request, *args, **kwargs)

            async def patched_httpx_async(client_self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
                _inject_httpx_request(request)
                return await orig_httpx_async(client_self, request, *args, **kwargs)

            _patch_http(httpx.Client, "send", patched_httpx_sync)
            _patch_http(httpx.AsyncClient, "send", patched_httpx_async)
        except ImportError:
            pass

        # 4. aiohttp.ClientSession._request (if installed)
        try:
            import aiohttp

            orig_aiohttp_req = aiohttp.ClientSession._request

            async def patched_aiohttp_req(sess_self: Any, method: str, str_or_url: Any, *args: Any, **kwargs: Any) -> Any:
                parsed = parse_network_url(str(str_or_url))
                if parsed is not None:
                    _, host, port = parsed
                    if is_loopback_host(host):
                        if (
                            tracer._active_token
                            and not tracer.is_internal_port(port)
                            and urllib.parse.urlsplit(str(str_or_url)).path != SFCI_FLUSH_PATH
                        ):
                            hdrs = dict(kwargs.get("headers") or {})
                            if not _has_sfci_header(hdrs):
                                rid = tracer.next_req_id()
                                hdrs.setdefault("X-SFCI-Test-Id", tracer._active_token)
                                hdrs.setdefault("X-SFCI-Req-Id", rid)
                                kwargs["headers"] = hdrs
                                tracer.record_client_request(tracer._active_token, rid, host, port, finished=True)
                    else:
                        tracer.mark_active_unskippable("external-socket")
                return await orig_aiohttp_req(sess_self, method, str_or_url, *args, **kwargs)

            _patch_http(aiohttp.ClientSession, "_request", patched_aiohttp_req)
        except ImportError:
            pass

    def uninstall(self) -> None:
        if not self._installed:
            return
        self._installed = False
        for client in list(self._cdp_clients):
            try:
                self._loop_thread.run_coro(client.close(), timeout=3.0)
            except Exception:
                pass
        self._cdp_clients.clear()
        self._browser_to_cdp.clear()
        self._loop_thread.stop()

        for obj, attr, orig in reversed(self._orig_pw):
            try:
                setattr(obj, attr, orig)
            except Exception:
                pass
        self._orig_pw.clear()
        self._pw_patched = False

        for obj, attr, orig in reversed(self._orig_http):
            try:
                setattr(obj, attr, orig)
            except Exception:
                pass
        self._orig_http.clear()
        self._http_patched = False

    # ------------------------------------------------------------------
    # Script URL -> Repo File Resolution & Browser Span Generation
    # ------------------------------------------------------------------

    def _resolve_script_url_to_repo_rel(
        self,
        url: str,
        served_assets_by_basename: dict[str, list[str]],
    ) -> str | None:
        if url.startswith("file://"):
            return _resolve_repo_rel(url, self.git_root)
        parsed = parse_network_url(url)
        if parsed is None or not is_loopback_host(parsed[1]):
            return None
        url_path = urllib.parse.unquote(urllib.parse.urlsplit(url).path).lstrip("/")
        if not url_path:
            return None
        direct = self.git_root / url_path
        if direct.is_file():
            rel = _resolve_repo_rel(direct, self.git_root)
            if rel is not None:
                return rel
        # Try matching against assets observed by the server for this path suffix / basename
        base = url_path.rsplit("/", 1)[-1]
        cands = served_assets_by_basename.get(base, [])
        for cand in cands:
            if cand.endswith("/" + url_path) or cand == url_path:
                return cand
        if len(cands) == 1:
            return cands[0]
        # Fallback: check common static asset roots inside git_root
        for prefix in ("static", "public", "assets", "dist", "build", "frontend", "web", "client"):
            cand_path = self.git_root / prefix / url_path
            if cand_path.is_file():
                rel = _resolve_repo_rel(cand_path, self.git_root)
                if rel is not None:
                    return rel
        return None

    def resolve_and_build_browser_spans(
        self,
        token_map: dict[str, dict[str, Any]],
        known_server_assets: set[str] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], set[str]]:
        """
        Resolve V8 script coverage for every recorded test token into BrowserContextSpan dicts,
        polyglot fileHashes, and the set of JS/TS repo files promoted from raw assets.
        """
        assets_by_base: dict[str, list[str]] = {}
        for rel in sorted(known_server_assets or ()):
            base = rel.rsplit("/", 1)[-1]
            assets_by_base.setdefault(base, []).append(rel)

        # First pass: collect all referenced JS/TS repo files so we batch-hash them once
        url_to_rel: dict[str, str] = {}
        all_js_rels: set[str] = set()
        with self._lock:
            buckets_snap = dict(self._buckets)

        for bucket in buckets_snap.values():
            for url in bucket.scripts:
                if url not in url_to_rel:
                    rel = self._resolve_script_url_to_repo_rel(url, assets_by_base)
                    if rel is not None:
                        url_to_rel[url] = rel
                        if rel.endswith(POLYGLOT_JS_EXTS):
                            all_js_rels.add(rel)

        js_file_hashes = hash_polyglot_files(self.git_root, all_js_rels)
        promoted_js_files: set[str] = set()
        spans: list[dict[str, Any]] = []

        for token, bucket in buckets_snap.items():
            meta = token_map.get(token)
            if meta is None:
                continue
            mods: set[str] = set()
            funcs: set[str] = set()
            assets: set[str] = set(bucket.assets)
            unskippable = bucket.unskippable
            unskippable_reason = bucket.unskippable_reason

            for url, fn_entries in bucket.scripts.items():
                rel = url_to_rel.get(url)
                if rel is None:
                    continue
                if not rel.endswith(POLYGLOT_JS_EXTS):
                    assets.add(rel)
                    continue

                abs_path = self.git_root / rel
                has_smap = bool(bucket.script_sourcemaps.get(url)) or (
                    abs_path.with_suffix(abs_path.suffix + ".map").is_file()
                )
                if has_smap and abs_path.is_file():
                    res = resolve_sourcemap_via_cli(self.git_root, abs_path, fn_entries)
                    if res is not None and not res.get("missingSourcemap"):
                        for m in res.get("modules") or ():
                            mods.add(m)
                            if m.endswith(POLYGLOT_JS_EXTS):
                                all_js_rels.add(m)
                                promoted_js_files.add(m)
                        for f in res.get("functions") or ():
                            funcs.add(f)
                        promoted_js_files.add(rel)
                        continue
                    elif res is not None and res.get("missingSourcemap"):
                        unskippable = True
                        if unskippable_reason is None:
                            unskippable_reason = "missing-sourcemap"
                        continue

                fhash = js_file_hashes.get(rel)
                if fhash is not None:
                    mods.add(rel)
                    promoted_js_files.add(rel)
                    known_fns = fhash.get("functions") or {}
                    for fn_entry in fn_entries:
                        fn_name = str(fn_entry.get("functionName") or "")
                        if not fn_name:
                            continue
                        if fn_name in known_fns:
                            funcs.add(f"{rel}::{fn_name}")
                        elif "." in fn_name and fn_name.rsplit(".", 1)[-1] in known_fns:
                            funcs.add(f"{rel}::{fn_name.rsplit('.', 1)[-1]}")
                        elif fn_name.startswith(("window.", "globalThis.", "self.")):
                            # Top-level global property assignment is already hashed in <module>
                            continue
                        else:
                            # Unknown / anonymous / initializer symbol: fail open at file level
                            funcs.add(f"{rel}::<unmapped>")
                else:
                    assets.add(rel)

            # Emit BrowserContextSpan for every context used, or a synthetic single-use context
            ctx_ids = sorted(bucket.contexts_used) or [f"browser-{token}"]
            for idx, cid in enumerate(ctx_ids):
                span: dict[str, Any] = {
                    "kind": "browser_context",
                    "contextId": cid,
                    "testToken": token,
                    "closedAfter": cid in bucket.context_closed or cid.startswith("browser-"),
                }
                if meta.get("workerId") is not None:
                    span["workerId"] = meta["workerId"]
                if meta.get("order") is not None:
                    span["order"] = meta["order"]
                if cid in bucket.context_mutated:
                    span["mutatesState"] = True
                if idx == 0:
                    if mods:
                        span["modules"] = sorted(mods)
                    if funcs:
                        span["functions"] = sorted(funcs)
                    if assets:
                        span["assets"] = sorted(assets)
                    if bucket.storage_state_assets:
                        span["storageStateAssets"] = sorted(bucket.storage_state_assets)
                    if unskippable:
                        span["unskippable"] = True
                        if unskippable_reason:
                            span["unskippableReason"] = unskippable_reason
                spans.append(span)

        # Hash any additional sourcemap-resolved TS/JS modules not in initial batch
        missing_js = all_js_rels - set(js_file_hashes.keys())
        if missing_js:
            js_file_hashes.update(hash_polyglot_files(self.git_root, missing_js))

        return spans, js_file_hashes, promoted_js_files
