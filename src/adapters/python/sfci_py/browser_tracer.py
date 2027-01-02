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
import glob
import hashlib
import http.client
import importlib
import inspect
import json
import os
import re
import secrets
import shlex
import shutil
import signal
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


_SPAWNED_CLI_LOCK = threading.Lock()
_SPAWNED_CLI_PIDS: set[str] = set()


def get_spawned_cli_pids() -> list[str]:
    """Return sorted PID strings of internal `node src/cli.ts` helpers spawned by sfci."""
    with _SPAWNED_CLI_LOCK:
        return sorted(_SPAWNED_CLI_PIDS)


def _node_cli_env() -> dict[str, str]:
    """Build env for internal `node src/cli.ts` helpers without tripping strace io_uring."""
    env = dict(os.environ)
    env["UV_USE_IO_URING"] = "0"
    return env


def _run_node_cli(cmd: list[str], timeout: float) -> tuple[int, str, str]:
    """Spawn an internal `node src/cli.ts` helper and record its exact PID for strace verification."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_node_cli_env(),
    )
    with _SPAWNED_CLI_LOCK:
        _SPAWNED_CLI_PIDS.add(str(proc.pid))
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    return proc.returncode, stdout, stderr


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
        rc, out, _ = _run_node_cli(cmd, timeout=60)
        if rc != 0:
            return {}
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
            rc, out, _ = _run_node_cli(cmd, timeout=60)
            if rc != 0:
                return None
            parsed = json.loads(out)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None


def finalize_e2e_via_cli(
    git_root: Path,
    *,
    browser_buckets: dict[str, dict[str, Any]] | None = None,
    url_to_rel: dict[str, str] | None = None,
    setup_spans: dict[str, dict[str, Any]] | None = None,
    setup_dependents: dict[str, list[str]] | None = None,
    spans_dir: Path | None = None,
    tests: list[dict[str, Any]] | None = None,
    client_requests: list[dict[str, Any]] | None = None,
    token_map: dict[str, Any] | None = None,
    extra_hash_files: list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Batch hash, resolve-sourcemap, and merge-e2e into ONE `node src/cli.ts finalize-e2e` spawn."""
    with tempfile.TemporaryDirectory(prefix="sfci-finalize-e2e-") as td:
        td_path = Path(td)
        in_path = td_path / "input.json"
        out_path = td_path / "output.json"
        payload: dict[str, Any] = {"repoRoot": str(git_root.resolve())}
        if browser_buckets is not None:
            payload["browserBuckets"] = browser_buckets
        if url_to_rel is not None:
            payload["urlToRel"] = url_to_rel
        if setup_spans is not None:
            payload["setupSpans"] = setup_spans
        if setup_dependents is not None:
            payload["setupDependents"] = setup_dependents
        if spans_dir is not None:
            payload["spansDir"] = str(spans_dir.resolve())
        if tests is not None:
            payload["tests"] = tests
        if client_requests is not None:
            payload["clientRequests"] = client_requests
        if token_map is not None:
            payload["tokenMap"] = token_map
        if extra_hash_files:
            payload["extraHashFiles"] = sorted(extra_hash_files)
        in_path.write_text(json.dumps(payload), encoding="utf-8")
        cmd = [
            "node",
            str(CLI_SCRIPT),
            "finalize-e2e",
            "--input",
            str(in_path),
            "--out",
            str(out_path),
        ]
        rc, _, stderr = _run_node_cli(cmd, timeout=120)
        if rc != 0:
            raise RuntimeError(f"finalize-e2e failed (exit {rc}): {stderr.strip()}")
        return json.loads(out_path.read_text(encoding="utf-8"))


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
        rc, _, stderr = _run_node_cli(cmd, timeout=120)
        if rc != 0:
            raise RuntimeError(f"merge-e2e failed (exit {rc}): {stderr.strip()}")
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
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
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
        if n:
            mask_rep = (mask * ((n // 4) + 1))[:n]
            masked = (
                int.from_bytes(payload, "little") ^ int.from_bytes(mask_rep, "little")
            ).to_bytes(n, "little")
        else:
            masked = b""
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
        resume_sent = False
        try:
            if t_type == "service_worker":
                self._owner.mark_active_unskippable("unprofiled-target")
                return

            # Flush existing sessions BEFORE calling startPreciseCoverage on a new
            # target: in V8, a same-process popup shares the opener's isolate, and
            # re-starting precise coverage resets uncollected opener deltas.
            if self._owner.active_token and len(self._sessions) > 1:
                await self._flush_existing_sessions_into_owner(exclude_sid=sid)

            # Chromium answers nothing on a paused `noopener` popup until it is resumed, so never
            # await a reply first: commands on one session run in send order, which still puts
            # coverage and the test token in place before any page script.
            commands: list[Any] = [
                self._try_rpc("Profiler.enable", {}, session_id=sid),
                self._try_rpc("Debugger.enable", {}, session_id=sid),
                self._try_rpc("Network.enable", {}, session_id=sid),
                self._try_rpc("Page.enable", {}, session_id=sid),
                self._try_rpc("Runtime.enable", {}, session_id=sid),
            ]
            coverage_idx = len(commands)
            commands += [
                self._try_rpc(
                    "Profiler.startPreciseCoverage",
                    {"callCount": True, "detailed": True},
                    session_id=sid,
                ),
                self._try_rpc("Network.setCacheDisabled", {"cacheDisabled": True}, session_id=sid),
                # Page-level auto-attach captures dedicated Web Workers and nested OOPIFs
                self._try_rpc(
                    "Target.setAutoAttach",
                    {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
                    session_id=sid,
                ),
            ]
            token_script_idx: int | None = None
            if t_type in ("page", "iframe"):
                commands.append(
                    self._try_rpc(
                        "Page.addScriptToEvaluateOnNewDocument",
                        {"source": _WS_INIT_SCRIPT},
                        session_id=sid,
                        timeout=2.0,
                    )
                )
                active_tok = self._owner.active_token
                if active_tok:
                    token_commands, add_idx = self._token_commands(sid, active_tok)
                    if add_idx is not None:
                        token_script_idx = len(commands) + add_idx
                    commands += token_commands
            resume_sent = True
            commands.append(self._try_rpc("Runtime.runIfWaitingForDebugger", {}, session_id=sid))
            results = await asyncio.gather(*commands)
            if token_script_idx is not None:
                self._remember_token_script(sid, results[token_script_idx])
            if results[coverage_idx] is not None and sid in self._sessions:
                self._sessions[sid]["profiled"] = True
            elif t_type in ("page", "iframe", "worker", "shared_worker"):
                self._owner.mark_active_unskippable("unprofiled-target")
        finally:
            if not resume_sent:
                await self._try_rpc("Runtime.runIfWaitingForDebugger", {}, session_id=sid)

    async def _flush_existing_sessions_into_owner(self, exclude_sid: str) -> None:
        tok = self._owner.active_token
        if not tok:
            return
        scripts, smaps = await self.flush_coverage(exclude_sid=exclude_sid)
        if scripts or smaps:
            self._owner.merge_coverage_into_bucket(tok, scripts, smaps)

    def _token_commands(self, sid: str, token: str | None) -> tuple[list[Any], int | None]:
        expr = f"window.__sfci_tid = {json.dumps(token)};"
        prev_id = self._doc_script_ids.pop(sid, None)
        tasks: list[Any] = []
        if prev_id:
            tasks.append(
                self._try_rpc(
                    "Page.removeScriptToEvaluateOnNewDocument",
                    {"identifier": prev_id},
                    session_id=sid,
                    timeout=2.0,
                )
            )
        add_idx: int | None = None
        if token:
            add_idx = len(tasks)
            tasks.append(
                self._try_rpc(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": expr},
                    session_id=sid,
                    timeout=2.0,
                )
            )
        tasks.append(
            self._try_rpc(
                "Runtime.evaluate",
                {"expression": expr},
                session_id=sid,
                timeout=2.0,
            )
        )
        return tasks, add_idx

    def _remember_token_script(self, sid: str, added: dict[str, Any] | None) -> None:
        if added and isinstance(added.get("identifier"), str):
            self._doc_script_ids[sid] = added["identifier"]

    async def _install_token_on_session(self, sid: str, token: str | None) -> None:
        tasks, add_idx = self._token_commands(sid, token)
        results = await asyncio.gather(*tasks)
        if add_idx is not None:
            self._remember_token_script(sid, results[add_idx])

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

        # Browser-level and session-level Fetch.enable both pause the same request.
        # If X-SFCI-Req-Id is already present, continue without recording a phantom second request.
        if has_rid:
            await self._try_rpc(
                "Fetch.continueRequest",
                {"requestId": fetch_req_id},
                session_id=sid,
            )
            return

        if token:
            net_id = params.get("networkId")
            existing = self._network_id_to_req.get(str(net_id)) if net_id else None
            if existing is not None:
                rid = str(existing["reqId"])
                if not has_tid:
                    headers_list.append({"name": "X-SFCI-Test-Id", "value": str(existing["testToken"])})
                headers_list.append({"name": "X-SFCI-Req-Id", "value": rid})
            else:
                rid = self._owner.next_req_id()
                if not has_tid:
                    headers_list.append({"name": "X-SFCI-Test-Id", "value": token})
                headers_list.append({"name": "X-SFCI-Req-Id", "value": rid})
                rec = self._owner.record_client_request(token, rid, host, port, finished=False)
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

    def has_page_sessions(self) -> bool:
        return any(info.get("type") in ("page", "iframe") for info in list(self._sessions.values()))

    def has_profiled_sessions(self) -> bool:
        return any(bool(info and info.get("profiled")) for info in list(self._sessions.values()))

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
        target_sids = [
            sid
            for sid, info in list(self._sessions.items())
            if (exclude_sid is None or sid != exclude_sid) and info and info.get("profiled")
        ]
        if not target_sids:
            return merged_scripts, sourcemaps
        results = await asyncio.gather(
            *(
                self._try_rpc("Profiler.takePreciseCoverage", {}, session_id=sid, timeout=5.0)
                for sid in target_sids
            )
        )
        for sid, res in zip(target_sids, results):
            if res is None:
                # Fail open if a still-attached profiled session failed or timed out.
                if sid in self._sessions:
                    self._owner.mark_active_unskippable("unprofiled-target")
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
    Starts `playwright run-server --host 127.0.0.1 --port <backend_port> --unsafe`
    outside strace in its own process group (`start_new_session=True`), and exposes a
    single loopback `(host, port)` driver endpoint that multiplexes Playwright driver
    traffic and `/__sfci_cdp/<cdp_port>/devtools/...` CDP streams so `strace_tracer`
    only ever exempts this single exact `(host, port)` address.
    """

    def __init__(self, playwright_bin: str | list[str] | None = None, host: str = "127.0.0.1") -> None:
        self.host = host
        self.port = allocate_loopback_port()
        self._backend_port = allocate_loopback_port()
        if isinstance(playwright_bin, str):
            self.playwright_cmd = [playwright_bin]
        elif isinstance(playwright_bin, list):
            self.playwright_cmd = list(playwright_bin)
        else:
            self.playwright_cmd = self._find_playwright_bin()
        self._proc: subprocess.Popen[Any] | None = None
        self._proxy_sock: socket.socket | None = None
        self._proxy_thread: threading.Thread | None = None
        self._stop_ev = threading.Event()

    @staticmethod
    def _find_playwright_bin() -> list[str]:
        try:
            from playwright._impl._driver import compute_driver_executable

            driver_exe, driver_cli = compute_driver_executable()
            exe_s, cli_s = str(driver_exe), str(driver_cli)
            if os.path.isfile(exe_s) and os.path.isfile(cli_s):
                return [exe_s, cli_s]
        except Exception:
            pass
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

    @staticmethod
    def _pipe_sockets(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_proxy_client(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            try:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            client.settimeout(5.0)
            buf = b""
            while b"\r\n" not in buf and len(buf) < 8192:
                chunk = client.recv(4096)
                if not chunk:
                    return
                buf += chunk
            client.settimeout(None)
            first_line, rest = buf.split(b"\r\n", 1)
            target_port = self._backend_port
            out_buf = buf
            m = re.match(rb"^GET /__sfci_cdp/(\d+)(/devtools/[^\s]+) HTTP/1\.[01]$", first_line)
            if m:
                target_port = int(m.group(1))
                rewritten_first = b"GET " + m.group(2) + b" HTTP/1.1"
                out_buf = rewritten_first + b"\r\n" + rest
            upstream = socket.create_connection((self.host, target_port), timeout=5.0)
            # The connect timeout must not outlive the handshake: an idle driver channel
            # waits for the test app and a timed-out recv would kill the browser.
            upstream.settimeout(None)
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            upstream.sendall(out_buf)
            t1 = threading.Thread(target=self._pipe_sockets, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe_sockets, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def _proxy_loop(self) -> None:
        assert self._proxy_sock is not None
        while not self._stop_ev.is_set():
            try:
                conn, _ = self._proxy_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_proxy_client, args=(conn,), daemon=True).start()

    def start(self, timeout: float = 15.0) -> str:
        if self._proc is not None and self._proc.poll() is None:
            return self.ws_endpoint
        self._stop_ev.clear()
        cmd = [
            *self.playwright_cmd,
            "run-server",
            "--host",
            self.host,
            "--port",
            str(self._backend_port),
            "--unsafe",
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        ready = False
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                rc = self._proc.returncode
                self.stop()
                raise RuntimeError(f"playwright run-server exited early with code {rc}")
            try:
                with socket.create_connection((self.host, self._backend_port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.015)
        if not ready:
            self.stop()
            raise RuntimeError(f"Timed out waiting for playwright run-server on {self.host}:{self._backend_port}")

        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind((self.host, self.port))
        srv_sock.listen(32)
        srv_sock.settimeout(0.05)
        self._proxy_sock = srv_sock
        self._proxy_thread = threading.Thread(target=self._proxy_loop, name="sfci-pw-proxy", daemon=True)
        self._proxy_thread.start()
        return self.ws_endpoint

    def stop(self) -> None:
        self._stop_ev.set()
        psock = self._proxy_sock
        self._proxy_sock = None
        if psock is not None:
            try:
                psock.close()
            except OSError:
                pass
        pthread = self._proxy_thread
        self._proxy_thread = None
        if pthread is not None and pthread.is_alive():
            pthread.join(timeout=2.0)

        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=5.0)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2.0)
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


def _import_pw_impl_module(name: str) -> Any | None:
    """Support both playwright._impl.<name> and legacy playwright._impl._<name>."""
    for mod_name in (f"playwright._impl.{name}", f"playwright._impl._{name}"):
        try:
            return importlib.import_module(mod_name)
        except ImportError:
            continue
    return None


def _call_impl_connect(
    orig_connect: Any,
    bt_self: Any,
    endpoint: str,
    launch_options: dict[str, Any] | None = None,
    *,
    timeout: Any = None,
    slow_mo: Any = None,
    headers: Any = None,
    expose_network: Any = None,
) -> Any:
    """Invoke Playwright's _impl BrowserType.connect matching its exact signature."""
    sig = inspect.signature(orig_connect)
    params = list(sig.parameters.values())[1:]  # skip self
    call_kwargs: dict[str, Any] = {}
    value_map = {
        "endpoint": endpoint,
        "wsEndpoint": endpoint,
        "ws_endpoint": endpoint,
        "timeout": timeout,
        "slow_mo": slow_mo,
        "slowMo": slow_mo,
        "headers": headers,
        "expose_network": expose_network,
        "exposeNetwork": expose_network,
        "launch_options": launch_options,
        "launchOptions": launch_options,
    }
    for param in params:
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if param.name in value_map:
            call_kwargs[param.name] = value_map[param.name]
        elif param.default is inspect.Parameter.empty:
            call_kwargs[param.name] = None
    return orig_connect(bt_self, **call_kwargs)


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


def _read_devtools_active_port(path: Path) -> tuple[str, int] | None:
    try:
        lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        return None
    if len(lines) < 2 or not lines[0].isdigit():
        return None
    port = int(lines[0])
    ws_path = lines[1]
    if port <= 0 or not ws_path.startswith("/"):
        return None
    return f"ws://127.0.0.1:{port}{ws_path}", port


def _find_user_data_dir_by_launch_tag(launch_tag: str) -> Path | None:
    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return None
    tag_bytes = launch_tag.encode("utf-8")
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            raw = Path(f"/proc/{entry}/cmdline").read_bytes()
        except OSError:
            continue
        if tag_bytes not in raw or b"--type=" in raw:
            continue
        text = raw.decode("utf-8", "ignore")
        m = re.search(r"--user-data-dir=([^\x00\s]+)", text)
        if m:
            return Path(m.group(1))
    return None


def _snapshot_devtools_active_port_files() -> set[str]:
    base = tempfile.gettempdir()
    return set(glob.glob(os.path.join(base, "playwright_chromiumdev_profile-*", "DevToolsActivePort")))


def _discover_cdp_ws_url(
    launch_tag: str | None,
    *,
    explicit_port: int | None = None,
    user_data_dir: str | os.PathLike[str] | None = None,
    pre_files: set[str] | None = None,
    timeout: float = 10.0,
) -> tuple[str, int]:
    """Discover Chromium's actual bound CDP WebSocket URL without bind-and-release port races."""
    if explicit_port is not None and explicit_port > 0:
        ws_url = _wait_for_cdp_ws_url(explicit_port, timeout=timeout)
        return ws_url, explicit_port

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if user_data_dir is not None:
            found = _read_devtools_active_port(Path(user_data_dir) / "DevToolsActivePort")
            if found is not None:
                return found
        if launch_tag:
            udd = _find_user_data_dir_by_launch_tag(launch_tag)
            if udd is not None:
                found = _read_devtools_active_port(udd / "DevToolsActivePort")
                if found is not None:
                    return found
        if pre_files is not None and not Path("/proc").is_dir():
            cur_files = _snapshot_devtools_active_port_files()
            for new_path in sorted(cur_files - pre_files):
                found = _read_devtools_active_port(Path(new_path))
                if found is not None:
                    return found
        time.sleep(0.03)

    # Final fallback: check newly created DevToolsActivePort in tempdir even on Linux
    if pre_files is not None:
        cur_files = _snapshot_devtools_active_port_files()
        for new_path in sorted(cur_files - pre_files):
            found = _read_devtools_active_port(Path(new_path))
            if found is not None:
                return found
    raise RuntimeError("Timed out discovering Chromium DevToolsActivePort for --remote-debugging-port=0")


def _inject_remote_debugging_args(
    args: list[str] | tuple[str, ...] | None,
) -> tuple[list[str], int | None, str | None]:
    """Ensure Chromium launches with --remote-debugging-port=0 (no bind-and-release race)."""
    cleaned: list[str] = []
    explicit_port: int | None = None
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
                explicit_port = p
                cleaned.append(s)
            continue
        if s.startswith("--remote-debugging-address="):
            has_addr = True
        cleaned.append(s)

    launch_tag: str | None = None
    if explicit_port is None:
        cleaned.append("--remote-debugging-port=0")
        launch_tag = f"--sfci-launch-id={os.getpid()}-{secrets.token_hex(6)}"
        cleaned.append(launch_tag)
    if not has_addr:
        cleaned.append("--remote-debugging-address=127.0.0.1")
    return cleaned, explicit_port, launch_tag


def _extract_input_file_paths(files: Any) -> list[str]:
    if files is None:
        return []
    items = files if isinstance(files, (list, tuple)) else [files]
    out: list[str] = []
    for item in items:
        if isinstance(item, (str, os.PathLike)):
            out.append(os.fspath(item))
    return out


_PYTHON_SERVER_CLIS = frozenset({
    "uvicorn",
    "gunicorn",
    "hypercorn",
    "flask",
    "shiny",
    "waitress-serve",
    "daphne",
    "granian",
})
_PYTHON_EXE_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PY_ARG_FLAGS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_PY_ENV_VALUE_FLAGS = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"})


def _normalize_command_argv(args: Any) -> list[str]:
    """Extract argv tokens from Popen args (list/tuple or shell string)."""
    if args is None:
        return []
    if isinstance(args, (str, bytes, os.PathLike)):
        raw = os.fsdecode(args) if isinstance(args, (bytes, os.PathLike)) else args
        text = raw.strip()
        if not text:
            return []
        try:
            return shlex.split(text)
        except ValueError:
            return text.split()
    if isinstance(args, (list, tuple)):
        out: list[str] = []
        for item in args:
            if isinstance(item, (str, bytes, os.PathLike)):
                out.append(os.fsdecode(item) if isinstance(item, (bytes, os.PathLike)) else item)
        return out
    return []


def _strip_env_prefix(argv: list[str]) -> list[str]:
    """Strip leading KEY=VAL assignments and `env [flags] [KEY=VAL]...` wrappers."""
    idx = 0
    n = len(argv)
    while idx < n:
        tok = argv[idx]
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok.replace("\\", "/")).lower()
        if base == "env":
            idx += 1
            while idx < n:
                sub = argv[idx]
                if sub == "--":
                    idx += 1
                    break
                if sub in _PY_ENV_VALUE_FLAGS:
                    idx += 2
                    continue
                if sub.startswith("-") or _ENV_ASSIGN_RE.match(sub):
                    idx += 1
                    continue
                break
            continue
        break
    return argv[idx:]


def _classify_python_executable(token: str) -> str | None:
    if not token:
        return None
    base = os.path.basename(token.replace("\\", "/")).lower()
    stem = base[:-4] if base.endswith(".exe") else base
    if stem in _PYTHON_SERVER_CLIS:
        return "cli"
    if _PYTHON_EXE_RE.match(base):
        return "python"
    try:
        if os.path.realpath(token) == os.path.realpath(sys.executable):
            return "python"
    except OSError:
        pass
    return None


def _python_args_allow_injection(rest: list[str]) -> bool:
    """Return True for `python -m <mod>` and `python <script.py>`, False for `-c`, `-S`, stdin, or REPL."""
    idx = 0
    n = len(rest)
    while idx < n:
        tok = rest[idx]
        if tok == "--":
            return idx + 1 < n and bool(rest[idx + 1]) and rest[idx + 1] != "-"
        if tok == "-":
            return False
        if tok in _PY_ARG_FLAGS:
            idx += 2
            continue
        if tok.startswith(("-W", "-X")) and len(tok) > 2:
            idx += 1
            continue
        if tok.startswith("--"):
            if tok.startswith("--check-hash-based-pycs="):
                idx += 1
                continue
            return False
        if tok.startswith("-") and len(tok) > 1:
            flags = tok[1:]
            for pos, ch in enumerate(flags):
                if ch in ("c", "S"):
                    return False
                if ch == "m":
                    return True
                if ch in ("W", "X"):
                    # Remaining characters are the flag argument if attached; otherwise consume next token.
                    if pos + 1 < len(flags):
                        break
                    idx += 1
                    break
            idx += 1
            continue
        # First positional argument is a script file path.
        return True
    return False


def _is_python_server_command(args: Any, executable: Any = None) -> bool:
    raw_argv = _normalize_command_argv(args)
    if executable is not None:
        exec_str = os.fsdecode(executable) if isinstance(executable, (bytes, os.PathLike)) else str(executable)
        kind = _classify_python_executable(exec_str)
        if kind == "cli":
            return True
        if kind == "python":
            return _python_args_allow_injection(raw_argv[1:])
        return False
    argv = _strip_env_prefix(raw_argv)
    if not argv:
        return False
    kind = _classify_python_executable(argv[0])
    if kind == "cli":
        return True
    if kind == "python":
        return _python_args_allow_injection(argv[1:])
    return False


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
        self._resolved_server_hosts: dict[tuple[str, int], str] = {}
        self._cdp_clients: list[RawCdpClient] = []
        self._browser_to_cdp: dict[int, RawCdpClient] = {}
        self._context_ids: dict[int, str] = {}
        self._open_context_ids: set[str] = set()
        self._browser_open_contexts: dict[int, set[str]] = {}
        self._non_chromium_browsers: set[int] = set()
        self._non_chromium_contexts: set[int] = set()
        self._non_chromium_context_ids: set[str] = set()
        self._internal_ports: set[int] = set()
        self._exempt_driver_addrs: set[tuple[str, int]] = set()
        self._run_server_addr: tuple[str, int] | None = None

        if self.run_server_endpoint:
            parsed = parse_network_url(self.run_server_endpoint)
            if parsed is not None:
                self._run_server_addr = (parsed[1], parsed[2])
                self._exempt_driver_addrs.add((parsed[1], parsed[2]))
                self._internal_ports.add(parsed[2])

        self._orig_pw: list[tuple[Any, str, Any]] = []
        self._orig_http: list[tuple[Any, str, Any]] = []
        self._orig_subprocess: list[tuple[Any, str, Any]] = []
        self._subprocess_patched = False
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
            if not client.has_page_sessions():
                continue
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
            if not client.has_profiled_sessions():
                continue
            try:
                scripts, smaps = self._loop_thread.run_coro(client.flush_coverage(), timeout=8.0)
            except Exception:
                self.mark_active_unskippable("unprofiled-target", token=tok)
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
                cached_host = self._resolved_server_hosts.get((host, port))
                if cached_host is not None:
                    hosts_to_try: tuple[str, ...] = (cached_host,)
                elif host.strip().lower() == "localhost":
                    hosts_to_try = ("127.0.0.1", "::1")
                else:
                    hosts_to_try = (host,)
                for try_host in hosts_to_try:
                    conn: http.client.HTTPConnection | None = None
                    try:
                        conn = http.client.HTTPConnection(try_host, port, timeout=2.0)
                        conn.connect()
                        _register_hermetic_socket(conn.sock)
                        conn.request("HEAD", SFCI_FLUSH_PATH)
                        resp = conn.getresponse()
                        resp.read()
                        self._resolved_server_hosts[(host, port)] = try_host
                        break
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

    def _rewrite_cdp_ws_for_run_server(self, ws_url: str, cdp_port: int) -> str:
        """Route CDP through the single exempted run-server driver socket when active."""
        if self._run_server_addr is None:
            return ws_url
        parsed = urllib.parse.urlsplit(ws_url)
        if parsed.path.startswith("/devtools/") and is_loopback_host(parsed.hostname):
            rs_host, rs_port = self._run_server_addr
            return f"ws://{rs_host}:{rs_port}/__sfci_cdp/{cdp_port}{parsed.path}"
        return ws_url

    def _attach_cdp_ws_for_browser(self, browser_obj: Any, ws_url: str, cdp_port: int | None = None) -> bool:
        try:
            if cdp_port is not None and cdp_port > 0:
                with self._lock:
                    self._internal_ports.add(cdp_port)
                ws_url = self._rewrite_cdp_ws_for_run_server(ws_url, cdp_port)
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
            return True
        except Exception:
            self.mark_active_unskippable("unprofiled-target")
            return False

    def _attach_cdp_for_browser(
        self,
        browser_obj: Any,
        cdp_port: int | None = None,
        *,
        launch_tag: str | None = None,
        user_data_dir: str | os.PathLike[str] | None = None,
        pre_files: set[str] | None = None,
    ) -> bool:
        try:
            ws_url, discovered_port = _discover_cdp_ws_url(
                launch_tag,
                explicit_port=cdp_port,
                user_data_dir=user_data_dir,
                pre_files=pre_files,
                timeout=10.0,
            )
            return self._attach_cdp_ws_for_browser(browser_obj, ws_url, discovered_port)
        except Exception:
            self.mark_active_unskippable("unprofiled-target")
            return False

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
        existing = getattr(ctx, "_sfci_ctx_id", None)
        if isinstance(existing, str) and existing:
            return existing
        with self._lock:
            self._ctx_seq += 1
            cid = f"ctx-{os.getpid()}-{self._ctx_seq}"
        try:
            setattr(ctx, "_sfci_ctx_id", cid)
        except Exception:
            with self._lock:
                cid = self._context_ids.setdefault(id(ctx), cid)
        return cid

    def _record_context_use(
        self,
        ctx: Any,
        *,
        mutated: bool = False,
        closed: bool = False,
        storage_state_path: str | os.PathLike[str] | None = None,
        browser: Any | None = None,
        non_chromium: bool = False,
    ) -> None:
        cid = self._get_or_create_context_id(ctx)
        with self._lock:
            is_non_chromium = (
                non_chromium
                or id(ctx) in self._non_chromium_contexts
                or cid in self._non_chromium_context_ids
                or (browser is not None and id(browser) in self._non_chromium_browsers)
            )
            if is_non_chromium:
                self._non_chromium_contexts.add(id(ctx))
                self._non_chromium_context_ids.add(cid)
            if closed:
                self._open_context_ids.discard(cid)
                self._non_chromium_contexts.discard(id(ctx))
                self._non_chromium_context_ids.discard(cid)
                for cids in self._browser_open_contexts.values():
                    cids.discard(cid)
            else:
                self._open_context_ids.add(cid)
                if browser is not None:
                    self._browser_open_contexts.setdefault(id(browser), set()).add(cid)

        b = self._bucket()
        if b is None:
            return
        b.contexts_used.add(cid)
        if is_non_chromium:
            b.mark_unskippable("non-chromium")
        if mutated:
            b.context_mutated.add(cid)
        if closed:
            b.context_closed.add(cid)
        if storage_state_path is not None and isinstance(storage_state_path, (str, os.PathLike)):
            rel = _resolve_repo_rel(storage_state_path, self.git_root)
            if rel is not None:
                b.storage_state_assets.add(rel)
                b.assets.add(rel)

    def _close_browser_contexts(self, browser: Any) -> None:
        with self._lock:
            cids = self._browser_open_contexts.pop(id(browser), set())
            for cid in cids:
                self._open_context_ids.discard(cid)
                self._non_chromium_context_ids.discard(cid)
            self._non_chromium_browsers.discard(id(browser))
        if cids:
            b = self._bucket()
            if b is not None:
                b.context_closed.update(cids)

    # ------------------------------------------------------------------
    # Installation / Patching
    # ------------------------------------------------------------------

    def install(self) -> None:
        if self._installed:
            return
        self._installed = True
        self._install_http_client_hooks()
        self._install_subprocess_hooks()
        self.try_patch_playwright()

    def _traced_python_subprocess_env(self, env_mapping: Any) -> dict[Any, Any]:
        """Copy an explicit Popen env and inject sfci tracing bootstrap for Python children."""
        merged = dict(env_mapping)
        existing_keys = list(merged.keys())
        use_bytes = bool(existing_keys) and all(isinstance(k, (bytes, bytearray)) for k in existing_keys)

        def _find_keys(name: str) -> list[Any]:
            target_b = name.encode("ascii")
            return [
                k
                for k in list(merged.keys())
                if (isinstance(k, str) and k == name)
                or (isinstance(k, (bytes, bytearray)) and bytes(k) == target_b)
            ]

        def _set_env(name: str, value: str, *, only_if_empty: bool = False) -> None:
            matches = _find_keys(name)
            if only_if_empty:
                for mk in matches:
                    if merged.get(mk):
                        return
            if matches:
                target_key: Any = matches[0]
                for dup in matches[1:]:
                    merged.pop(dup, None)
            else:
                target_key = name.encode("ascii") if use_bytes else name
            merged[target_key] = os.fsencode(value) if isinstance(target_key, (bytes, bytearray)) else value

        collector = os.environ.get("SFCI_TRACE_COLLECTOR_DIR")
        if not collector:
            try:
                from .server_tracer import get_active_server_tracer

                active = get_active_server_tracer()
                if active is not None and active.collector_dir is not None:
                    collector = str(active.collector_dir)
            except Exception:
                pass
        if not collector:
            collector = str(self.git_root / ".sfci" / "e2e-spans")
        nonce = os.environ.get("SFCI_TRACE_NONCE") or secrets.token_hex(12)
        _set_env("SFCI_TRACE_MODE", "record")
        _set_env("SFCI_TRACE_COLLECTOR_DIR", collector)
        _set_env("SFCI_TRACE_NONCE", nonce)
        _set_env("SFCI_GIT_ROOT", str(self.git_root), only_if_empty=True)
        bootstrap_dir = str(Path(__file__).resolve().parent / "bootstrap")
        pp_matches = _find_keys("PYTHONPATH")
        cur_pp_raw = merged.get(pp_matches[0], "") if pp_matches else ""
        if isinstance(cur_pp_raw, (bytes, bytearray)):
            cur_pp = os.fsdecode(bytes(cur_pp_raw))
        else:
            cur_pp = str(cur_pp_raw or "")
        parts = [p for p in cur_pp.split(os.pathsep) if p and p != bootstrap_dir]
        _set_env("PYTHONPATH", os.pathsep.join([bootstrap_dir, *parts]))
        return merged

    def _install_subprocess_hooks(self) -> None:
        if self._subprocess_patched:
            return
        self._subprocess_patched = True
        tracer = self
        orig_popen_init = subprocess.Popen.__init__
        self._orig_subprocess.append((subprocess.Popen, "__init__", orig_popen_init))

        def hooked_popen_init(popen_self: Any, *args: Any, **kwargs: Any) -> Any:
            new_args = args
            new_kwargs = kwargs
            if os.environ.get("SFCI_TRACE_MODE") == "record":
                cmd_args = args[0] if len(args) >= 1 else kwargs.get("args")
                executable = args[2] if len(args) > 2 else kwargs.get("executable")
                env_pos_idx = 10
                env_mapping: Any = None
                env_is_positional = False
                if len(args) > env_pos_idx and args[env_pos_idx] is not None:
                    env_mapping = args[env_pos_idx]
                    env_is_positional = True
                elif kwargs.get("env") is not None:
                    env_mapping = kwargs.get("env")
                if env_mapping is not None and _is_python_server_command(cmd_args, executable):
                    try:
                        traced_env = tracer._traced_python_subprocess_env(env_mapping)
                    except Exception:
                        traced_env = None
                    if traced_env is not None:
                        if env_is_positional:
                            args_list = list(args)
                            args_list[env_pos_idx] = traced_env
                            new_args = tuple(args_list)
                        else:
                            new_kwargs = dict(kwargs)
                            new_kwargs["env"] = traced_env
            return orig_popen_init(popen_self, *new_args, **new_kwargs)

        subprocess.Popen.__init__ = hooked_popen_init  # type: ignore[method-assign]


    def try_patch_playwright(self) -> bool:
        """Patch Playwright _impl classes if playwright is importable. Idempotent."""
        if self._pw_patched:
            return True
        bt_mod = _import_pw_impl_module("browser_type")
        br_mod = _import_pw_impl_module("browser")
        bc_mod = _import_pw_impl_module("browser_context")
        page_mod = _import_pw_impl_module("page")
        loc_mod = _import_pw_impl_module("locator")
        fc_mod = _import_pw_impl_module("file_chooser")
        fetch_mod = _import_pw_impl_module("fetch")
        if any(m is None for m in (bt_mod, br_mod, bc_mod, page_mod, loc_mod, fc_mod, fetch_mod)):
            return False

        self._pw_patched = True
        tracer = self

        def _patch(obj: Any, attr: str, wrapper: Any) -> None:
            orig = getattr(obj, attr)
            tracer._orig_pw.append((obj, attr, orig))
            setattr(obj, attr, wrapper)

        def _is_non_chromium_browser(br_obj: Any) -> bool:
            if id(br_obj) in tracer._non_chromium_browsers:
                return True
            btype = getattr(br_obj, "_browser_type", None) or getattr(br_obj, "browser_type", None)
            bname = getattr(btype, "name", None) or getattr(br_obj, "_browser_name", None)
            return isinstance(bname, str) and bool(bname) and bname != "chromium"

        # 1. BrowserType.launch
        BrowserType = bt_mod.BrowserType
        orig_launch = BrowserType.launch
        orig_connect = BrowserType.connect

        async def patched_launch(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                browser = await orig_launch(bt_self, *args, **kwargs)
                with tracer._lock:
                    tracer._non_chromium_browsers.add(id(browser))
                return browser

            raw_args = kwargs.get("args")
            new_args, explicit_port, launch_tag = _inject_remote_debugging_args(raw_args)
            if explicit_port is not None:
                with tracer._lock:
                    tracer._internal_ports.add(explicit_port)
            pre_files = _snapshot_devtools_active_port_files() if explicit_port is None else None

            connect_supports_launch_opts = any(
                k in inspect.signature(orig_connect).parameters
                for k in ("launch_options", "launchOptions")
            )
            if tracer.run_server_endpoint and connect_supports_launch_opts:
                # Route launch through external playwright run-server (outside strace).
                # NEVER add CDP ports to _exempt_driver_addrs; only the single run-server
                # driver endpoint is exempted.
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
                browser = await _call_impl_connect(
                    orig_connect,
                    bt_self,
                    tracer.run_server_endpoint,
                    launch_opts,
                    timeout=kwargs.get("timeout"),
                    slow_mo=kwargs.get("slow_mo"),
                )
            else:
                kwargs["args"] = new_args
                browser = await orig_launch(bt_self, *args, **kwargs)

            tracer._attach_cdp_for_browser(
                browser,
                explicit_port,
                launch_tag=launch_tag,
                pre_files=pre_files,
            )
            return browser

        # 2. BrowserType.connect
        async def patched_connect(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                browser = await orig_connect(bt_self, *args, **kwargs)
                with tracer._lock:
                    tracer._non_chromium_browsers.add(id(browser))
                return browser

            sig = inspect.signature(orig_connect)
            param_names = list(sig.parameters.keys())[1:]
            lo_key = "launch_options" if "launch_options" in param_names else (
                "launchOptions" if "launchOptions" in param_names else None
            )
            explicit_port: int | None = None
            launch_tag: str | None = None
            pre_files: set[str] | None = None
            if lo_key is not None:
                lo_idx = param_names.index(lo_key)
                if lo_key in kwargs:
                    launch_opts = dict(kwargs.get(lo_key) or {})
                    new_args, explicit_port, launch_tag = _inject_remote_debugging_args(launch_opts.get("args"))
                    launch_opts["args"] = new_args
                    kwargs[lo_key] = launch_opts
                elif len(args) > lo_idx:
                    args_list = list(args)
                    launch_opts = dict(args_list[lo_idx] or {})
                    new_args, explicit_port, launch_tag = _inject_remote_debugging_args(launch_opts.get("args"))
                    launch_opts["args"] = new_args
                    args_list[lo_idx] = launch_opts
                    args = tuple(args_list)
                else:
                    new_args, explicit_port, launch_tag = _inject_remote_debugging_args(None)
                    kwargs[lo_key] = {"args": new_args}
                if explicit_port is not None:
                    with tracer._lock:
                        tracer._internal_ports.add(explicit_port)
                else:
                    pre_files = _snapshot_devtools_active_port_files()

            browser = await orig_connect(bt_self, *args, **kwargs)
            tracer._attach_cdp_for_browser(
                browser,
                explicit_port,
                launch_tag=launch_tag,
                pre_files=pre_files,
            )
            return browser

        # 2b. BrowserType.connect_over_cdp
        orig_connect_cdp = getattr(BrowserType, "connect_over_cdp", None)

        async def patched_connect_over_cdp(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            assert orig_connect_cdp is not None
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                browser = await orig_connect_cdp(bt_self, *args, **kwargs)
                with tracer._lock:
                    tracer._non_chromium_browsers.add(id(browser))
                return browser

            endpoint_url = (
                kwargs.get("endpoint_url")
                or kwargs.get("endpointURL")
                or (args[0] if args else None)
            )
            browser = await orig_connect_cdp(bt_self, *args, **kwargs)
            attached = False
            if isinstance(endpoint_url, str) and endpoint_url:
                parsed = parse_network_url(endpoint_url)
                if parsed is not None and is_loopback_host(parsed[1]):
                    scheme, _, port = parsed
                    with tracer._lock:
                        tracer._internal_ports.add(port)
                    if scheme in ("ws", "wss"):
                        attached = tracer._attach_cdp_ws_for_browser(browser, endpoint_url, port)
                    else:
                        attached = tracer._attach_cdp_for_browser(browser, port)
            if not attached:
                tracer.mark_active_unskippable("unprofiled-target")
            return browser

        # 3. BrowserType.launch_persistent_context
        orig_lpc = BrowserType.launch_persistent_context

        async def patched_lpc(bt_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            name = getattr(bt_self, "name", "")
            if name != "chromium":
                tracer.mark_active_unskippable("non-chromium")
                ctx = await orig_lpc(bt_self, *args, **kwargs)
                tracer._record_context_use(ctx, mutated=True, non_chromium=True)
                return ctx

            new_args, explicit_port, launch_tag = _inject_remote_debugging_args(kwargs.get("args"))
            kwargs["args"] = new_args
            if explicit_port is not None:
                with tracer._lock:
                    tracer._internal_ports.add(explicit_port)
            user_data_dir = kwargs.get("user_data_dir") if "user_data_dir" in kwargs else (args[0] if args else None)
            pre_files = _snapshot_devtools_active_port_files() if explicit_port is None else None
            ctx = await orig_lpc(bt_self, *args, **kwargs)
            tracer._attach_cdp_for_browser(
                ctx,
                explicit_port,
                launch_tag=launch_tag,
                user_data_dir=user_data_dir,
                pre_files=pre_files,
            )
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
            base_url = kwargs.get("base_url") or kwargs.get("baseURL")
            non_chrom = _is_non_chromium_browser(br_self)
            if non_chrom:
                tracer.mark_active_unskippable("non-chromium")
            ctx = await orig_new_context(br_self, *args, **kwargs)
            if isinstance(base_url, str) and base_url:
                req_ctx = getattr(ctx, "request", None)
                if req_ctx is not None:
                    try:
                        setattr(req_ctx, "_sfci_base_url", base_url)
                    except Exception:
                        pass
            if not non_chrom and not tracer._cdp_clients:
                try:
                    await ctx.add_init_script(_WS_INIT_SCRIPT, None)
                except Exception:
                    pass
            tracer._record_context_use(
                ctx,
                storage_state_path=storage_state,
                browser=br_self,
                non_chromium=non_chrom,
            )
            return ctx

        async def patched_browser_close(br_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._detach_cdp_for_browser(br_self)
            tracer._close_browser_contexts(br_self)
            return await orig_browser_close(br_self, *args, **kwargs)

        # 5. BrowserContext.close, new_page, storage_state, add_cookies, clear_cookies
        BrowserContext = bc_mod.BrowserContext
        orig_ctx_close = BrowserContext.close
        orig_ctx_new_page = BrowserContext.new_page
        orig_ctx_storage_state = BrowserContext.storage_state
        orig_ctx_add_cookies = getattr(BrowserContext, "add_cookies", None)
        orig_ctx_clear_cookies = getattr(BrowserContext, "clear_cookies", None)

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

        async def patched_ctx_add_cookies(ctx_self: Any, *args: Any, **kwargs: Any) -> Any:
            assert orig_ctx_add_cookies is not None
            tracer._record_context_use(ctx_self, mutated=True)
            return await orig_ctx_add_cookies(ctx_self, *args, **kwargs)

        async def patched_ctx_clear_cookies(ctx_self: Any, *args: Any, **kwargs: Any) -> Any:
            assert orig_ctx_clear_cookies is not None
            tracer._record_context_use(ctx_self, mutated=True)
            return await orig_ctx_clear_cookies(ctx_self, *args, **kwargs)

        # 6. Page.goto & Page.evaluate
        Page = page_mod.Page
        orig_goto = Page.goto
        orig_page_eval = getattr(Page, "evaluate", None)

        async def patched_goto(page_self: Any, *args: Any, **kwargs: Any) -> Any:
            url = kwargs.get("url") if "url" in kwargs else (args[0] if args else "")
            cur_url = getattr(page_self, "url", "")
            if tracer._active_token and cur_url and cur_url != "about:blank":
                # Flush V8 coverage BEFORE navigation so prior page coverage is never wiped
                tracer.flush_cdp_coverage(tracer._active_token)
            ctx = getattr(page_self, "_browser_context", None) or getattr(page_self, "context", None)
            if ctx is not None:
                tracer._record_context_use(ctx, mutated=True)
            if isinstance(url, str) and url.startswith("file://"):
                tracer.record_file_asset(url)
            return await orig_goto(page_self, *args, **kwargs)

        async def patched_page_eval(page_self: Any, *args: Any, **kwargs: Any) -> Any:
            assert orig_page_eval is not None
            ctx = getattr(page_self, "_browser_context", None) or getattr(page_self, "context", None)
            if ctx is not None:
                tracer._record_context_use(ctx)
            return await orig_page_eval(page_self, *args, **kwargs)

        # 6b. Frame read/interaction hooks (records exact shared BrowserContext usage on ANY
        # page/locator interaction without smearing unrelated tests!)
        frame_mod = _import_pw_impl_module("frame")
        if frame_mod is not None and hasattr(frame_mod, "Frame"):
            Frame = frame_mod.Frame

            def _frame_ctx(frame_self: Any) -> Any | None:
                pg = getattr(frame_self, "_page", None) or getattr(frame_self, "page", None)
                if pg is None:
                    return None
                return getattr(pg, "_browser_context", None) or getattr(pg, "context", None)

            def _wrap_frame_method(orig_fn: Any, *, mutates: bool) -> Any:
                async def _wrapped(frame_self: Any, *args: Any, **kwargs: Any) -> Any:
                    ctx = _frame_ctx(frame_self)
                    if ctx is not None:
                        tracer._record_context_use(ctx, mutated=mutates)
                    return await orig_fn(frame_self, *args, **kwargs)

                return _wrapped

            for _rm in (
                "text_content",
                "inner_text",
                "inner_html",
                "content",
                "title",
                "evaluate",
                "eval_on_selector",
                "eval_on_selector_all",
                "query_selector",
                "query_selector_all",
                "wait_for_selector",
                "wait_for_function",
                "get_attribute",
                "input_value",
                "is_checked",
                "is_disabled",
                "is_editable",
                "is_enabled",
                "is_hidden",
                "is_visible",
            ):
                orig_rm = getattr(Frame, _rm, None)
                if orig_rm is not None:
                    _patch(Frame, _rm, _wrap_frame_method(orig_rm, mutates=False))

            for _mm in (
                "click",
                "dblclick",
                "fill",
                "type",
                "press",
                "check",
                "uncheck",
                "select_option",
                "set_content",
                "dispatch_event",
                "tap",
                "focus",
            ):
                orig_mm = getattr(Frame, _mm, None)
                if orig_mm is not None:
                    _patch(Frame, _mm, _wrap_frame_method(orig_mm, mutates=True))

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

        # 8. APIRequest.new_context & APIRequestContext.fetch
        APIRequest = getattr(fetch_mod, "APIRequest", None)
        orig_ar_new_ctx = getattr(APIRequest, "new_context", None) if APIRequest is not None else None
        if APIRequest is not None and orig_ar_new_ctx is not None:
            ar_nc_sig = inspect.signature(orig_ar_new_ctx)
            ar_bu_key = "base_url" if "base_url" in ar_nc_sig.parameters else "baseURL"

            async def patched_ar_new_context(ar_self: Any, *args: Any, **kwargs: Any) -> Any:
                base_url = None
                try:
                    b = ar_nc_sig.bind(ar_self, *args, **kwargs)
                    base_url = b.arguments.get(ar_bu_key)
                except Exception:
                    base_url = kwargs.get("base_url") or kwargs.get("baseURL")
                ctx = await orig_ar_new_ctx(ar_self, *args, **kwargs)
                if isinstance(base_url, str) and base_url:
                    try:
                        setattr(ctx, "_sfci_base_url", base_url)
                    except Exception:
                        pass
                return ctx

            _patch(APIRequest, "new_context", patched_ar_new_context)

        APIRequestContext = fetch_mod.APIRequestContext
        orig_arc_fetch = APIRequestContext.fetch
        arc_sig = inspect.signature(orig_arc_fetch)
        arc_url_key = "url_or_request" if "url_or_request" in arc_sig.parameters else "urlOrRequest"
        arc_mr_key = "max_redirects" if "max_redirects" in arc_sig.parameters else "maxRedirects"

        async def patched_arc_fetch(arc_self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer._used = True
            bound = arc_sig.bind(arc_self, *args, **kwargs)
            bound.apply_defaults()
            url_or_req = bound.arguments.get(arc_url_key)
            raw_url = url_or_req if isinstance(url_or_req, str) else getattr(url_or_req, "url", None)
            base_url = getattr(arc_self, "_sfci_base_url", None) or getattr(arc_self, "_base_url", None)
            full_url = urllib.parse.urljoin(base_url, raw_url) if (base_url and raw_url) else raw_url
            parsed = parse_network_url(full_url)

            if parsed is None:
                return await orig_arc_fetch(arc_self, *args, **kwargs)

            _, host, port = parsed
            if not is_loopback_host(host):
                tracer.mark_active_unskippable("external-socket")
                # Strip any X-SFCI-* headers before sending to external origin
                raw_hdrs = bound.arguments.get("headers")
                if isinstance(raw_hdrs, dict):
                    clean_hdrs = {
                        k: v for k, v in raw_hdrs.items()
                        if str(k).lower() not in (SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER)
                    }
                    bound.arguments["headers"] = clean_hdrs
                return await orig_arc_fetch(*bound.args, **bound.kwargs)

            if tracer.is_internal_port(port) or not tracer._active_token:
                return await orig_arc_fetch(arc_self, *args, **kwargs)

            caller_mr = bound.arguments.get(arc_mr_key)
            remaining_redirects = 20 if caller_mr is None else int(caller_mr)
            cur_url = full_url
            cur_bound = bound
            while True:
                cur_parsed = parse_network_url(cur_url)
                if cur_parsed is None or not is_loopback_host(cur_parsed[1]):
                    if cur_parsed is not None:
                        tracer.mark_active_unskippable("external-socket")
                    raw_hdrs = cur_bound.arguments.get("headers")
                    clean_hdrs = (
                        {
                            k: v for k, v in raw_hdrs.items()
                            if str(k).lower() not in (SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER)
                        }
                        if isinstance(raw_hdrs, dict)
                        else {}
                    )
                    cur_bound.arguments["headers"] = clean_hdrs
                    cur_bound.arguments[arc_mr_key] = max(0, remaining_redirects)
                    return await orig_arc_fetch(*cur_bound.args, **cur_bound.kwargs)

                _, cur_host, cur_port = cur_parsed
                rid = tracer.next_req_id()
                orig_hdrs = dict(cur_bound.arguments.get("headers") or {})
                hop_hdrs = {
                    k: v for k, v in orig_hdrs.items()
                    if str(k).lower() not in (SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER)
                }
                hop_hdrs["X-SFCI-Test-Id"] = tracer._active_token
                hop_hdrs["X-SFCI-Req-Id"] = rid
                cur_bound.arguments["headers"] = hop_hdrs
                # Intercept 3xx manually so Playwright never forwards X-SFCI-* to an external redirect target
                cur_bound.arguments[arc_mr_key] = 0
                req_rec = tracer.record_client_request(
                    tracer._active_token, rid, cur_host, cur_port, finished=False
                )
                try:
                    resp = await orig_arc_fetch(*cur_bound.args, **cur_bound.kwargs)
                finally:
                    req_rec["finished"] = True
                    req_rec["endedAtMs"] = _now_ms()

                status = getattr(resp, "status", 0)
                resp_headers = getattr(resp, "headers", None) or {}
                location = None
                if isinstance(resp_headers, dict):
                    for hk, hv in resp_headers.items():
                        if str(hk).lower() == "location":
                            location = str(hv)
                            break
                if remaining_redirects <= 0 or status not in (301, 302, 303, 307, 308) or not location:
                    return resp

                next_url = urllib.parse.urljoin(cur_url, location)
                remaining_redirects -= 1
                cur_url = next_url
                cur_bound.arguments[arc_url_key] = next_url
                cur_bound.arguments["params"] = None
                cur_bound.arguments["headers"] = {
                    k: v for k, v in orig_hdrs.items()
                    if str(k).lower() not in (SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER)
                }
                if status == 303 or (status in (301, 302) and str(cur_bound.arguments.get("method") or "GET").upper() == "POST"):
                    cur_bound.arguments["method"] = "GET"
                    cur_bound.arguments["data"] = None
                    cur_bound.arguments["form"] = None
                    cur_bound.arguments["multipart"] = None

        _patch(BrowserType, "launch", patched_launch)
        _patch(BrowserType, "connect", patched_connect)
        if orig_connect_cdp is not None:
            _patch(BrowserType, "connect_over_cdp", patched_connect_over_cdp)
        _patch(BrowserType, "launch_persistent_context", patched_lpc)
        _patch(Browser, "new_context", patched_new_context)
        _patch(Browser, "close", patched_browser_close)
        _patch(BrowserContext, "close", patched_ctx_close)
        _patch(BrowserContext, "new_page", patched_ctx_new_page)
        _patch(BrowserContext, "storage_state", patched_ctx_storage_state)
        if orig_ctx_add_cookies is not None:
            _patch(BrowserContext, "add_cookies", patched_ctx_add_cookies)
        if orig_ctx_clear_cookies is not None:
            _patch(BrowserContext, "clear_cookies", patched_ctx_clear_cookies)
        _patch(Page, "goto", patched_goto)
        if orig_page_eval is not None:
            _patch(Page, "evaluate", patched_page_eval)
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
                # Never forward X-SFCI-* headers to external origins (e.g. after a 302 redirect)
                for k in [k for k in hdrs if str(k).lower() in (SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER)]:
                    hdrs.pop(k, None)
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

        # 3. httpx per-hop request hooks (prevents leaking X-SFCI-* across 302 redirects to external hosts)
        try:
            import httpx

            sync_attr = "_send_single_request" if hasattr(httpx.Client, "_send_single_request") else "send"
            async_attr = (
                "_send_single_request" if hasattr(httpx.AsyncClient, "_send_single_request") else "send"
            )
            orig_httpx_sync = getattr(httpx.Client, sync_attr)
            orig_httpx_async = getattr(httpx.AsyncClient, async_attr)

            def _prepare_httpx_hop(request: Any) -> None:
                # Always strip inherited X-SFCI-* headers from prior redirect hops first
                for hk in list(request.headers.keys()):
                    if str(hk).lower() in (SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER):
                        del request.headers[hk]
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
                        rid = tracer.next_req_id()
                        request.headers["X-SFCI-Test-Id"] = tracer._active_token
                        request.headers["X-SFCI-Req-Id"] = rid
                        tracer.record_client_request(tracer._active_token, rid, host, port, finished=True)
                else:
                    tracer.mark_active_unskippable("external-socket")

            def patched_httpx_sync(client_self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
                _prepare_httpx_hop(request)
                return orig_httpx_sync(client_self, request, *args, **kwargs)

            async def patched_httpx_async(client_self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
                _prepare_httpx_hop(request)
                return await orig_httpx_async(client_self, request, *args, **kwargs)

            _patch_http(httpx.Client, sync_attr, patched_httpx_sync)
            _patch_http(httpx.AsyncClient, async_attr, patched_httpx_async)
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

        for obj, attr, orig in reversed(self._orig_subprocess):
            try:
                setattr(obj, attr, orig)
            except Exception:
                pass
        self._orig_subprocess.clear()
        self._subprocess_patched = False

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

    def _resolve_bucket_scripts(
        self,
        bucket: _BrowserTestBucket,
        url_to_rel: dict[str, str],
        js_file_hashes: dict[str, Any],
        all_js_rels: set[str],
        promoted_js_files: set[str],
    ) -> tuple[set[str], set[str], set[str], bool, str | None]:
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
                        continue
                    else:
                        funcs.add(f"{rel}::<unmapped>")
            else:
                assets.add(rel)

        return mods, funcs, assets, unskippable, unskippable_reason

    def prepare_finalize_payload(
        self,
        known_server_assets: set[str] | None = None,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        """Serialize browser buckets and URL-to-repo-rel mappings for `finalize-e2e`."""
        assets_by_base: dict[str, list[str]] = {}
        for rel in sorted(known_server_assets or ()):
            base = rel.rsplit("/", 1)[-1]
            assets_by_base.setdefault(base, []).append(rel)

        url_to_rel: dict[str, str] = {}
        with self._lock:
            buckets_snap = dict(self._buckets)

        serialized: dict[str, dict[str, Any]] = {}
        for token, bucket in buckets_snap.items():
            for url in bucket.scripts:
                if url not in url_to_rel:
                    rel = self._resolve_script_url_to_repo_rel(url, assets_by_base)
                    if rel is not None:
                        url_to_rel[url] = rel
            serialized[token] = {
                "scripts": dict(bucket.scripts),
                "scriptSourcemaps": dict(bucket.script_sourcemaps),
                "assets": sorted(bucket.assets),
                "contextsUsed": sorted(bucket.contexts_used),
                "contextMutated": sorted(bucket.context_mutated),
                "contextClosed": sorted(bucket.context_closed),
                "storageStateAssets": sorted(bucket.storage_state_assets),
                "unskippable": bucket.unskippable,
                "unskippableReason": bucket.unskippable_reason,
            }
        return serialized, url_to_rel

    def resolve_and_build_browser_spans(
        self,
        token_map: dict[str, dict[str, Any]],
        known_server_assets: set[str] | None = None,
        setup_spans: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], set[str]]:
        """
        Resolve V8 script coverage for every recorded test token (and __suite_setup__ tokens)
        into BrowserContextSpan / SuiteSetupSpan dicts, polyglot fileHashes, and promoted JS files
        using ONE batched `node src/cli.ts finalize-e2e` invocation.
        """
        serialized_buckets, url_to_rel = self.prepare_finalize_payload(known_server_assets)
        if not serialized_buckets:
            return [], {}, set()
        res = finalize_e2e_via_cli(
            self.git_root,
            browser_buckets=serialized_buckets,
            url_to_rel=url_to_rel,
            setup_spans=setup_spans,
            token_map=token_map,
        )
        if setup_spans is not None and isinstance(res.get("setupSpans"), dict):
            for sid, updated in res["setupSpans"].items():
                if sid in setup_spans and isinstance(updated, dict):
                    setup_spans[sid].update(updated)
        spans = res.get("browserSpans") if isinstance(res.get("browserSpans"), list) else []
        js_file_hashes = res.get("jsFileHashes") if isinstance(res.get("jsFileHashes"), dict) else {}
        promoted = set(res.get("promotedJsFiles") or ())
        return spans, js_file_hashes, promoted


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--run-server":
        ready_file = Path(sys.argv[2])
        mgr = PlaywrightRunServerManager()

        def _handle_stop(_signum: int, _frame: Any) -> None:
            mgr.stop()
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)
        try:
            endpoint = mgr.start()
            tmp_ready = ready_file.with_suffix(".tmp")
            tmp_ready.write_text(
                json.dumps({"endpoint": endpoint, "host": mgr.host, "port": mgr.port}),
                encoding="utf-8",
            )
            tmp_ready.replace(ready_file)
            parent_pid = os.getppid()
            while True:
                time.sleep(0.1)
                if os.getppid() != parent_pid:
                    break
        finally:
            mgr.stop()
