#!/usr/bin/env python3
"""Runtime fail-closed tests for the split self-host pools.

Runs a single real Mihomo instance (baseline pinned to v1.19.2, matching the workflow
validation core) and drives it through the full state machine:

1. healthy: the Direct and the Relay pool each complete a real business dial;
2. provider refresh with no role match: both pools must select REJECT and business dials fail;
3. matched nodes all dead: both pools must fall back to REJECT and business dials fail.

Health-check traffic and business traffic target separate local servers, so the business
counters prove whether a business request actually left through a self-host node.
"""

from __future__ import annotations

import gzip
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

import sys  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import go_render  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_TEMPLATE = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")

MIHOMO_BASELINE_VERSION = "v1.19.2"
MIHOMO_BASELINE_URL = (
    f"https://github.com/MetaCubeX/mihomo/releases/download/{MIHOMO_BASELINE_VERSION}/"
    f"mihomo-linux-amd64-{MIHOMO_BASELINE_VERSION}.gz"
)


SYNTH_UUID = "-".join(["55555555", "6666", "4777", "8888", "999999999999"])
SYNTH_PUBKEY = "H" * 43

DIRECT_POOL = "🛡️ 自建直连"
RELAY_POOL = "🛡️ 自建中转"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError("unexpected EOF")
        data += chunk
    return data


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                return
            dst.sendall(data)
    except Exception:
        return


class _Socks5Server:
    """Minimal SOCKS5 CONNECT server standing in for a healthy self-host node."""

    def __init__(self) -> None:
        self.port = _free_port()
        self.count = 0
        self._lock = threading.Lock()
        self._closed = False
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.port))
        self._sock.listen(32)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def close(self) -> None:
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        remote = None
        try:
            conn.settimeout(10)
            _recv_exact(conn, 2)
            methods = _recv_exact(conn, 1)[0]
            _recv_exact(conn, methods)
            conn.sendall(b"\x05\x00")
            _, cmd, _, atyp = _recv_exact(conn, 4)
            if cmd != 1:
                return
            if atyp == 1:
                addr = socket.inet_ntoa(_recv_exact(conn, 4))
            elif atyp == 3:
                addr = _recv_exact(conn, _recv_exact(conn, 1)[0]).decode("ascii")
            elif atyp == 4:
                addr = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
            else:
                return
            port = struct.unpack("!H", _recv_exact(conn, 2))[0]
            remote = socket.create_connection((addr, port), timeout=10)
            with self._lock:
                self.count += 1
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
            threading.Thread(target=_pipe, args=(remote, conn), daemon=True).start()
            _pipe(conn, remote)
        except Exception:
            return
        finally:
            for sock in (conn, remote):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


class _HttpCounterServer:
    """Tiny HTTP server with a request counter; used for health checks and business targets."""

    def __init__(self, status: int = 204) -> None:
        self.port = _free_port()
        self.status = status
        self.count = 0
        self._lock = threading.Lock()
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.port))
        self._sock.listen(32)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            with self._lock:
                self.count += 1
            reason = b"No Content" if self.status == 204 else b"OK"
            conn.sendall(
                b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                % (self.status, reason)
            )
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _download_mihomo(workdir: str) -> str:
    binary = os.path.join(workdir, "mihomo-v1.19.2")
    gz_path = binary + ".gz"
    urllib.request.urlretrieve(MIHOMO_BASELINE_URL, gz_path)
    with gzip.open(gz_path, "rb") as src, open(binary, "wb") as dst:
        shutil.copyfileobj(src, dst)
    os.chmod(binary, 0o755)
    return binary


def _extract_group_block(text: str, name: str) -> str:
    lines = text.splitlines(keepends=True)
    pattern = re.compile(r'^  - name:\s*"' + re.escape(name) + r'"\s*$')
    for idx, line in enumerate(lines):
        if not pattern.match(line):
            continue
        block = [line]
        for nxt in lines[idx + 1 :]:
            if re.match(r"^  - name:", nxt) or (nxt[:1] not in (" ", "\t", "#", "\n", "")):
                break
            block.append(nxt)
        return "".join(block)
    raise AssertionError(f"group block not found in template: {name}")


def _render_template(workdir: str) -> str:
    sec_dir = os.path.join(workdir, "render", "sec_providers")
    os.makedirs(sec_dir, exist_ok=True)
    secrets = os.path.join(sec_dir, "secrets.yaml")
    with open(secrets, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            'controller_secret: "FailClosedStrongSecret123"\n'
            'controller_bind: "127.0.0.1:9090"\n'
            'proxy_bind: "127.0.0.1"\n'
            'subscriptions:\n  primary: "https://example.invalid/primary"\n'
            "vps_nodes:\n"
            '  - name: "LAX"\n'
            '    region: "US"\n'
            '    server: "node.example.invalid"\n'
            '    port: "443"\n'
            f'    uuid: "{SYNTH_UUID}"\n'
            '    sni: "www.microsoft.com"\n'
            f'    public_key: "{SYNTH_PUBKEY}"\n'
            '    short_id: "01234567"\n'
            "high_risk_domains:\n"
            '  - "DOMAIN-SUFFIX,risk.example.invalid"\n'
        )
    os.chmod(secrets, 0o600)
    rules = os.path.join(sec_dir, "high_risk_custom.yaml")
    landing = os.path.join(sec_dir, "landing_nodes.yaml")
    rendered = os.path.join(workdir, "render", "rendered.yaml")
    # PR-G4 C5 (ruling C4-f 4): Go render source (real `homenet sync` in a
    # private OPENCLASH_DIR) replaces engine.cmd_merge_rules + engine.cmd_render.
    go_render.render_into(os.path.join(workdir, "render"), secrets, MAIN_TEMPLATE, rules, landing, rendered)
    with open(rendered, "r", encoding="utf-8") as handle:
        return handle.read()


def _provider_text(node_names: list[str], socks_port: int) -> str:
    if not node_names:
        return "proxies: []\n"
    lines = ["proxies:"]
    for name in node_names:
        lines.append(
            f'  - {{name: "{name}", type: socks5, server: 127.0.0.1, port: {socks_port}, udp: false}}'
        )
    return "\n".join(lines) + "\n"


def _pool_block(rendered: str, name: str, health_url: str) -> str:
    block = _extract_group_block(rendered, name)
    block = block.replace("url: https://www.gstatic.com/generate_204", f'url: "{health_url}"')
    return block.replace("interval: 180", "interval: 3")


def _build_config(
    mixed_port: int,
    api_port: int,
    provider_path: str,
    direct_block: str,
    relay_block: str,
    direct_biz_port: int,
    relay_biz_port: int,
) -> str:
    return (
        f"mixed-port: {mixed_port}\n"
        "mode: rule\n"
        "log-level: warning\n"
        f'external-controller: "127.0.0.1:{api_port}"\n'
        'secret: "t"\n'
        "proxy-providers:\n"
        "  landing_nodes:\n"
        "    type: file\n"
        f"    path: {json.dumps(provider_path)}\n"
        "proxy-groups:\n"
        + direct_block
        + relay_block
        + '  - {name: "TEST-DIRECT", type: select, proxies: ["' + DIRECT_POOL + '"]}\n'
        + '  - {name: "TEST-RELAY", type: select, proxies: ["' + RELAY_POOL + '"]}\n'
        + "rules:\n"
        + f"  - DST-PORT,{direct_biz_port},TEST-DIRECT\n"
        + f"  - DST-PORT,{relay_biz_port},TEST-RELAY\n"
        + "  - MATCH,REJECT\n"
    )


def _api(api_port: int, path: str, method: str = "GET", timeout: float = 2.0) -> dict:
    request = urllib.request.Request(
        f"http://127.0.0.1:{api_port}{path}",
        method=method,
        headers={"Authorization": "Bearer t"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read()
        return json.loads(raw) if raw else {}


def _now(api_port: int, group: str) -> str | None:
    return _api(api_port, "/proxies/" + urllib.parse.quote(group)).get("now")


def _wait_api(api_port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            _api(api_port, "/proxies", timeout=0.5)
            return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("mihomo REST API did not become ready")


def _wait_until(predicate, timeout: float, step: float = 0.25):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
        except Exception as exc:
            last = f"error:{exc}"
        if last is True:
            return True
        time.sleep(step)
    return last


def _dial_through_proxy(mixed_port: int, target_port: int, timeout: float = 5.0):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{mixed_port}"})
    )
    try:
        with opener.open(f"http://127.0.0.1:{target_port}/", timeout=timeout) as response:
            return response.status
    except Exception as exc:
        return exc


class TestSelfHostFailClosedRuntime(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._work = tempfile.mkdtemp(prefix="failclosed-")
        binary = os.environ.get("MIHOMO_BIN", "").strip()
        pinned_baseline = False
        if not binary:
            binary = os.environ.get("MIHOMO_FAILCLOSED_BIN", "").strip()
            pinned_baseline = bool(binary)
        if not binary:
            if os.environ.get("GITHUB_ACTIONS") == "true" and platform.system() == "Linux":
                binary = _download_mihomo(cls._work)
                pinned_baseline = True
            else:
                raise unittest.SkipTest(
                    "Requires MIHOMO_BIN / MIHOMO_FAILCLOSED_BIN or a Linux GitHub Actions runner"
                )
        cls.mihomo = binary
        version = subprocess.run(
            [binary, "-v"], capture_output=True, text=True, timeout=30
        )
        version_text = (version.stdout or version.stderr).strip()
        print("runtime fail-closed core:", version_text)
        if pinned_baseline:
            # CI must prove the fail-closed contract against the pinned workflow core version.
            # Parse the complete version field and require the exact release (rejects v1.19.2-rc1 etc.).
            version_field = next(
                (
                    token
                    for token in version_text.split()
                    if re.fullmatch(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", token)
                ),
                None,
            )
            if version_field != "v1.19.2":
                raise AssertionError(
                    f"unexpected runtime core (expected exact v1.19.2 release, got {version_field!r}): {version_text}"
                )

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._work, ignore_errors=True)

    def test_single_instance_state_transitions(self) -> None:
        socks = _Socks5Server()
        health = _HttpCounterServer(204)
        biz_direct = _HttpCounterServer(200)
        biz_relay = _HttpCounterServer(200)
        try:
            rendered = _render_template(self._work)
            health_url = f"http://127.0.0.1:{health.port}/"
            direct_block = _pool_block(rendered, DIRECT_POOL, health_url)
            relay_block = _pool_block(rendered, RELAY_POOL, health_url)
            for block, pool in ((direct_block, DIRECT_POOL), (relay_block, RELAY_POOL)):
                self.assertIn("type: fallback", block)
                self.assertIn("- REJECT", block)
                self.assertIn('filter: "^([A-Z]{2}-)?Self-', block)
                self.assertIn("interval: 3", block)

            case_dir = os.path.join(self._work, "instance")
            os.makedirs(case_dir, exist_ok=True)
            provider = os.path.join(case_dir, "providers.yaml")
            direct_node = "US-Self-Direct-LAX"
            relay_node = "US-Self-Relay-LAX"
            with open(provider, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(_provider_text([direct_node, relay_node], socks.port))

            mixed_port = _free_port()
            api_port = _free_port()
            config = os.path.join(case_dir, "config.yaml")
            with open(config, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(
                    _build_config(
                        mixed_port,
                        api_port,
                        provider,
                        direct_block,
                        relay_block,
                        biz_direct.port,
                        biz_relay.port,
                    )
                )
            proc = subprocess.Popen(
                [self.mihomo, "-d", case_dir, "-f", config],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_api(api_port)
                self.assertTrue(
                    _wait_until(
                        lambda: _now(api_port, DIRECT_POOL) == direct_node
                        and _now(api_port, RELAY_POOL) == relay_node,
                        25,
                    )
                )

                # 1) healthy state: one business dial through each pool must reach its target
                self.assertEqual(_dial_through_proxy(mixed_port, biz_direct.port), 200)
                self.assertEqual(_dial_through_proxy(mixed_port, biz_relay.port), 200)
                self.assertEqual(biz_direct.count, 1)
                self.assertEqual(biz_relay.count, 1)
                baseline_direct, baseline_relay = biz_direct.count, biz_relay.count

                # 2) provider refresh with a node that matches no role pool
                with open(provider, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(_provider_text(["UNMATCHED-Node"], socks.port))
                _api(api_port, "/providers/proxies/landing_nodes", method="PUT")
                self.assertTrue(
                    _wait_until(
                        lambda: _now(api_port, DIRECT_POOL) == "REJECT"
                        and _now(api_port, RELAY_POOL) == "REJECT",
                        30,
                    )
                )
                self.assertNotEqual(_dial_through_proxy(mixed_port, biz_direct.port), 200)
                self.assertNotEqual(_dial_through_proxy(mixed_port, biz_relay.port), 200)
                self.assertEqual(biz_direct.count, baseline_direct)
                self.assertEqual(biz_relay.count, baseline_relay)

                # 3) matched nodes restored, then all upstream nodes go dead
                with open(provider, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(_provider_text([direct_node, relay_node], socks.port))
                _api(api_port, "/providers/proxies/landing_nodes", method="PUT")
                self.assertTrue(
                    _wait_until(
                        lambda: _now(api_port, DIRECT_POOL) == direct_node
                        and _now(api_port, RELAY_POOL) == relay_node,
                        30,
                    )
                )
                # Repoint the same role-matching nodes at a guaranteed-closed port and force a
                # provider refresh: this simulates "matched nodes all dead" deterministically,
                # without relying on the platform-specific behaviour of closing a listening
                # socket while another thread is blocked in accept().
                socks.close()
                dead_port = _free_port()
                with open(provider, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(_provider_text([direct_node, relay_node], dead_port))
                _api(api_port, "/providers/proxies/landing_nodes", method="PUT")
                self.assertTrue(
                    _wait_until(
                        lambda: _now(api_port, DIRECT_POOL) == "REJECT"
                        and _now(api_port, RELAY_POOL) == "REJECT",
                        60,
                    )
                )
                self.assertNotEqual(_dial_through_proxy(mixed_port, biz_direct.port), 200)
                self.assertNotEqual(_dial_through_proxy(mixed_port, biz_relay.port), 200)
                self.assertEqual(biz_direct.count, baseline_direct)
                self.assertEqual(biz_relay.count, baseline_relay)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        finally:
            socks.close()
            health.close()
            biz_direct.close()
            biz_relay.close()


if __name__ == "__main__":
    unittest.main()
