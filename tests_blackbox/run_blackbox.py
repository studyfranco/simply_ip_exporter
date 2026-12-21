#!/usr/bin/env python3
"""Black-box STDD test runner for simply_ip_exporter (Python 3 stdlib only).

Usage:
  PYTHONDONTWRITEBYTECODE=1 CHROMIUM_NO_SANDBOX=1 python3 -B tests_blackbox/run_blackbox.py --build
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO_ROOT / "target" / "debug" / "simply_ip_exporter"


def req(*req_ids: str) -> Callable[[Any], Any]:
    """Attach REQ-XXX traceability tags to a black-box unittest method."""

    def _dec(fn: Any) -> Any:
        existing = tuple(getattr(fn, "TAGS", ()))
        fn.TAGS = tuple(dict.fromkeys(existing + req_ids))
        return fn

    return _dec


def load_active_reqs() -> list[str]:
    """Extract active REQ-XXX identifiers from docs/specs/FEATURES.md, excluding REMOVED sections."""
    features_file = REPO_ROOT / "docs" / "specs" / "FEATURES.md"
    reqs: list[str] = []
    removed_level: int | None = None
    for line in features_file.read_text(encoding="utf-8").splitlines():
        hd = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hd:
            level = len(hd.group(1))
            title = hd.group(2)
            if re.search(r"\bREMOVED\b", title, re.IGNORECASE):
                removed_level = level if removed_level is None else min(removed_level, level)
            elif removed_level is not None and level <= removed_level:
                removed_level = None
        if removed_level is not None:
            continue
        m = re.match(r"^###\s+(REQ-\d{3})\b", line)
        if m:
            reqs.append(m.group(1))
    return reqs


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class CanonicalClient:
    """Minimal CANONICAL_V1 HMAC-SHA256 HTTP client."""

    _cursor_lock = threading.Lock()
    _last_ts_by_key: dict[tuple[str, str], int] = {}

    def __init__(self, base_url: str, api_key: str, signing_secret: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.signing_secret = signing_secret

    def sign_headers(
        self,
        method: str,
        path_and_query: str,
        raw_body: bytes,
        *,
        timestamp: str | None = None,
    ) -> dict[str, str]:
        if timestamp is not None:
            ts = timestamp
        else:
            cursor_key = (self.base_url, self.api_key)
            with self._cursor_lock:
                # Offset automatic API client timestamps behind wall-clock so consecutive
                # Python requests never collide in ReplayGuard with browser Date.now() calls.
                base_ts = int(time.time()) - 120
                prev = self._last_ts_by_key.get(cursor_key, 0)
                next_ts = max(base_ts, prev + 1)
                self._last_ts_by_key[cursor_key] = next_ts
            ts = str(next_ts)
        msg = f"{method.upper()}\n{path_and_query}\n{ts}\n".encode("utf-8") + raw_body
        digest = hmac.new(self.signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return {
            "X-API-Key": self.api_key,
            "X-Timestamp": ts,
            "X-Signature-256": f"sha256={digest}",
        }

    def request(
        self,
        method: str,
        path_and_query: str,
        *,
        json_body: Any = None,
        raw_body: bytes | None = None,
        signed: bool = True,
        timestamp: str | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes]:
        if json_body is not None and raw_body is None:
            raw_body = json.dumps(json_body).encode("utf-8")
        body_bytes = raw_body if raw_body is not None else b""

        headers: dict[str, str] = {}
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        if signed:
            headers.update(self.sign_headers(method, path_and_query, body_bytes, timestamp=timestamp))
        if extra_headers:
            headers.update(extra_headers)

        req_obj = urllib.request.Request(
            f"{self.base_url}{path_and_query}",
            data=body_bytes if body_bytes else None,
            headers=headers,
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req_obj, timeout=timeout) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()

    def json(
        self,
        method: str,
        path_and_query: str,
        body: Any = None,
        *,
        expected_status: int | tuple[int, ...] = 200,
    ) -> Any:
        status, _, data = self.request(method, path_and_query, json_body=body)
        allowed = (expected_status,) if isinstance(expected_status, int) else expected_status
        if status not in allowed:
            raise AssertionError(
                f"{method} {path_and_query} expected {allowed}, got {status}: {data.decode('utf-8', 'replace')}"
            )
        return json.loads(data.decode("utf-8")) if data else None


class MockVaultServer:
    """In-process stub of simply_ip_vault for black-box exporter sync tests."""

    GROUP_MAIN_ID = "11111111-1111-4111-8111-111111111111"
    GROUP_EXTRA_ID = "22222222-2222-4222-8222-222222222222"

    def __init__(self) -> None:
        self.offline = False
        self.tombstoned = False
        self.tombstone_at = "2026-12-06T12:00:00"
        self.extra_groups: list[dict[str, str]] = []
        self.requests_log: list[str] = []
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: Any) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parent.requests_log.append(self.path)
                if parent.offline:
                    self._send(503, {"error": "vault offline"})
                    return
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/api/groups":
                    groups_payload = [
                        {"id": parent.GROUP_MAIN_ID, "name": "Main_Ban"},
                        {"id": parent.GROUP_EXTRA_ID, "name": "Extra_Ban"},
                    ] + list(parent.extra_groups)
                    self._send(200, groups_payload)
                    return
                if parsed.path == "/api/ips":
                    qs = urllib.parse.parse_qs(parsed.query)
                    groups = set(qs.get("groups", [""])[0].split(","))
                    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
                    rows: list[dict[str, Any]] = []
                    if "Main_Ban" in groups:
                        rows = [
                            {"target_address": "93.184.216.0/25", "last_seen_at": now_str, "is_deleted": False},
                            {"target_address": "93.184.216.128/25", "last_seen_at": now_str, "is_deleted": False},
                            {"target_address": "10.20.30.40/32", "last_seen_at": now_str, "is_deleted": False},
                            {"target_address": "100.64.0.10/32", "last_seen_at": now_str, "is_deleted": False},
                            {"target_address": "127.0.0.2/32", "last_seen_at": now_str, "is_deleted": False},
                            {
                                "target_address": "93.184.217.99/32",
                                "last_seen_at": parent.tombstone_at if parent.tombstoned else now_str,
                                "is_deleted": bool(parent.tombstoned),
                            },
                        ]
                    elif "Extra_Ban" in groups:
                        rows = [
                            {"target_address": "192.0.2.44/32", "last_seen_at": now_str, "is_deleted": False},
                        ]
                    if "include_total" in qs:
                        self._send(200, {"data": rows, "total_pages": 1, "next_cursor": None})
                    else:
                        self._send(200, {"data": rows, "next_cursor": None})
                    return
                self._send(404, {"error": "not found"})

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class ExporterDaemon:
    """Spawn and manage a real simply_ip_exporter process."""

    def __init__(self, binary_path: Path, vault: MockVaultServer) -> None:
        self.binary_path = binary_path
        self.vault = vault
        self.tmpdir = tempfile.TemporaryDirectory(prefix="sie-blackbox-")
        self.db_path = Path(self.tmpdir.name) / "blackbox.db"
        self.port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.master_key = "a1" * 32
        self.master_signing_secret = "b2" * 32
        self.encryption_key = "c3" * 32
        self.log_lines: list[str] = []
        self._proc: subprocess.Popen[str] | None = None
        self._reader_thread: threading.Thread | None = None

    def start(self) -> None:
        env = os.environ.copy()
        env.update(
            {
                "BIND_HOST": "127.0.0.1",
                "PORT": str(self.port),
                "DATABASE_URL": f"sqlite://{self.db_path}?mode=rwc",
                "INITIAL_MASTER_KEY": self.master_key,
                "INITIAL_MASTER_SIGNING_SECRET": self.master_signing_secret,
                "EXPORTER_ENCRYPTION_KEY": self.encryption_key,
                "VAULT_BASE_URL": self.vault.base_url,
                "VAULT_API_KEY": "vault-read-key",
                "VAULT_SIGNING_SECRET": "vault-read-secret",
                "TRUSTED_PROXIES": "127.0.0.1/32",
                "RUST_LOG": "info",
            }
        )
        self._proc = subprocess.Popen(
            [str(self.binary_path)],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        def _drain() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            for line in self._proc.stdout:
                self.log_lines.append(line.rstrip("\n"))

        self._reader_thread = threading.Thread(target=_drain, daemon=True)
        self._reader_thread.start()

        last_ready_err: str | None = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(
                    f"simply_ip_exporter exited early ({self._proc.returncode}):\n"
                    + "\n".join(self.log_lines[-30:])
                )
            try:
                with urllib.request.urlopen(f"{self.base_url}/ready", timeout=1.0) as resp:
                    if resp.status == 200:
                        return
                    last_ready_err = f"HTTP {resp.status}"
            except OSError as exc:
                last_ready_err = f"{type(exc).__name__}: {exc}"
            time.sleep(0.1)
        raise RuntimeError(
            f"Timed out waiting for simply_ip_exporter /ready (last_err={last_ready_err}):\n"
            + "\n".join(self.log_lines[-30:])
        )

    def client(self) -> CanonicalClient:
        return CanonicalClient(self.base_url, self.master_key, self.master_signing_secret)

    def stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2)
        self.tmpdir.cleanup()


CTX: dict[str, Any] = {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run simply_ip_exporter STDD black-box suite.")
    parser.add_argument("--build", action="store_true", help="Build debug binary before running tests.")
    parser.add_argument("--binary", default=str(DEFAULT_BIN), help="Path to simply_ip_exporter binary.")
    args = parser.parse_args()

    if args.build or not Path(args.binary).is_file():
        subprocess.run(["cargo", "build", "--quiet"], cwd=str(REPO_ROOT), check=True)

    vault = MockVaultServer()
    daemon = ExporterDaemon(Path(args.binary), vault)
    daemon.start()
    CTX["vault"] = vault
    CTX["daemon"] = daemon

    try:
        tests_dir = str(Path(__file__).resolve().parent)
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        sys.modules.setdefault("run_blackbox", sys.modules[__name__])
        suite = unittest.defaultTestLoader.discover(start_dir=tests_dir, pattern="test_*.py")

        covered: set[str] = set()
        results: list[tuple[str, str, list[str], float, str]] = []

        class _TaggedResult(unittest.TestResult):
            def startTest(self, test: unittest.TestCase) -> None:
                super().startTest(test)
                self._t0 = time.monotonic()

            def _tags(self, test: unittest.TestCase) -> list[str]:
                method = getattr(test, test._testMethodName, None)
                return list(getattr(method, "TAGS", ()))

            def addSuccess(self, test: unittest.TestCase) -> None:
                tags = self._tags(test)
                covered.update(tags)
                results.append(("PASS", test.id(), tags, (time.monotonic() - self._t0) * 1000.0, ""))

            def addFailure(self, test: unittest.TestCase, err: Any) -> None:
                super().addFailure(test, err)
                results.append(("FAIL", test.id(), self._tags(test), (time.monotonic() - self._t0) * 1000.0, self._exc_info_to_string(err, test)))

            def addError(self, test: unittest.TestCase, err: Any) -> None:
                super().addError(test, err)
                results.append(("ERROR", test.id(), self._tags(test), (time.monotonic() - self._t0) * 1000.0, self._exc_info_to_string(err, test)))

            def addSkip(self, test: unittest.TestCase, reason: str) -> None:
                super().addSkip(test, reason)
                results.append(("SKIP", test.id(), self._tags(test), (time.monotonic() - self._t0) * 1000.0, reason))

        tr = _TaggedResult()
        suite.run(tr)

        active_reqs = set(load_active_reqs())
        for status, tid, tags, ms, detail in results:
            tag_str = f" [{','.join(tags)}]" if tags else ""
            print(f"[{status}] {tid} ({ms:.2f}ms){tag_str}")
            if detail:
                print(detail.rstrip())

        failed = sum(1 for r in results if r[0] in ("FAIL", "ERROR"))
        skipped = sum(1 for r in results if r[0] == "SKIP")
        passed = sum(1 for r in results if r[0] == "PASS")
        print(f"\nSummary: total={len(results)} passed={passed} failed={failed} skipped={skipped} reqs={len(covered & active_reqs)}/{len(active_reqs)}")
        missing = sorted(active_reqs - covered)
        if missing:
            print(f"Missing REQs: {missing}")
        return 0 if (failed == 0 and skipped == 0 and not missing) else 1
    finally:
        daemon.stop()
        vault.stop()


if __name__ == "__main__":
    raise SystemExit(main())
