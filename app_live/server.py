"""Standard-library ThreadingHTTPServer + SSE endpoint for the ThreatOps live demo."""
import ipaddress
import json
import mimetypes
import os
import queue
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from src.config import load_config
from src.live_demo.runtime import LiveDemoRuntime
from src.prevention.enforcer import DryRunEnforcer, Enforcer

STATIC_DIR = Path(__file__).resolve().parent / "static"


class AccessPolicy:
    """Remote-address access control for monitoring vs management actions."""

    def __init__(
        self,
        mgmt_net: str = "192.168.56.0/24",
        lab_net: str = "10.10.10.0/24",
    ):
        self.mgmt_network = ipaddress.ip_network(mgmt_net, strict=False)
        self.lab_network = ipaddress.ip_network(lab_net, strict=False)

    def is_loopback_or_mgmt(self, remote_ip: str) -> bool:
        try:
            ip = ipaddress.ip_address(remote_ip)
        except ValueError:
            return False
        return ip.is_loopback or (ip in self.mgmt_network)

    def is_lab_or_mgmt(self, remote_ip: str) -> bool:
        try:
            ip = ipaddress.ip_address(remote_ip)
        except ValueError:
            return False
        return ip.is_loopback or (ip in self.mgmt_network) or (ip in self.lab_network)


def _parse_bool_env(val: Optional[str], default: bool = True) -> bool:
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _select_enforcer(dry_run: bool, lab_iface: str, lab_net: str, mgmt_net: str, self_ips: List[str]) -> Enforcer:
    if dry_run:
        return DryRunEnforcer()
    from src.enforcers.iptables_enforcer import IptablesEnforcer
    return IptablesEnforcer(
        lab_iface=lab_iface,
        lab_net=lab_net,
        mgmt_net=mgmt_net,
        self_ips=self_ips,
    )


def build_runtime_from_env() -> tuple[LiveDemoRuntime, AccessPolicy, str, int]:
    """Build LiveDemoRuntime and AccessPolicy from environment variables and config.yaml."""
    host = os.environ.get("THREATOPS_HOST", "127.0.0.1")
    port = int(os.environ.get("THREATOPS_PORT", "8080"))
    dry_run = _parse_bool_env(os.environ.get("DRY_RUN"), default=True)
    lab_iface = os.environ.get("THREATOPS_LAB_IFACE", "enp0s8")
    target_label = os.environ.get("THREATOPS_TARGET_LABEL", "ThreatOps monitor").strip() or "ThreatOps monitor"
    mgmt_net = os.environ.get("THREATOPS_MGMT_NET", "192.168.56.0/24")
    lab_net = os.environ.get("THREATOPS_LAB_NET", "10.10.10.0/24")
    self_ips_raw = os.environ.get("THREATOPS_SELF_IPS", "")
    self_ips = [s.strip() for s in self_ips_raw.split(",") if s.strip()]
    ttl_env = os.environ.get("THREATOPS_BLOCK_TTL")
    block_ttl = float(ttl_env) if ttl_env else None

    enforcer = _select_enforcer(dry_run, lab_iface, lab_net, mgmt_net, self_ips)
    config = load_config()
    runtime = LiveDemoRuntime(
        config=config,
        enforcer=enforcer,
        source_mode="replay",
        mgmt_net=mgmt_net,
        lab_net=lab_net,
        target_label=target_label,
        self_ips=self_ips,
        block_ttl_override=block_ttl,
    )
    policy = AccessPolicy(mgmt_net=mgmt_net, lab_net=lab_net)
    return runtime, policy, host, port


class LiveHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying runtime, access policy, and static directory."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address,
        runtime: LiveDemoRuntime,
        policy: AccessPolicy,
        static_dir: Path = STATIC_DIR,
        heartbeat_seconds: float = 15.0,
    ):
        self.runtime = runtime
        self.policy = policy
        self.static_dir = Path(static_dir)
        self.heartbeat_seconds = float(heartbeat_seconds)
        super().__init__(server_address, LiveRequestHandler)

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class LiveRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _remote_ip(self) -> str:
        return str(self.client_address[0])

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        if length > 65536:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _require_lab_or_mgmt(self) -> bool:
        if not self.server.policy.is_lab_or_mgmt(self._remote_ip()):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden remote address"})
            return False
        return True

    def _require_loopback_or_mgmt(self) -> bool:
        if not self.server.policy.is_loopback_or_mgmt(self._remote_ip()):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "admin action restricted to loopback or mgmt net"})
            return False
        return True

    def _serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/") or "index.html"
        target = (self.server.static_dir / clean).resolve()
        root = self.server.static_dir.resolve()
        if root not in target.parents and target != root:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid path"})
            return
        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        data = target.read_bytes()
        ctype, _ = mimetypes.guess_type(str(target))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_benchmarks(self) -> None:
        path = (self.server.static_dir / "benchmarks.json").resolve()
        if not path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "benchmarks.json not found"})
            return
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"invalid benchmarks.json: {exc}"})
            return
        self._send_json(HTTPStatus.OK, payload)

    def _serve_sse(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        q = self.server.runtime.bus.subscribe()
        try:
            state = self.server.runtime.get_state()
            init_frames = [
                ("status", {
                    "state": state["state"],
                    "source_mode": state["source_mode"],
                    "enforcement": state["enforcement"],
                    "target_label": state["target_label"],
                    "threshold": state["threshold"],
                }),
                ("blocklist", {"entries": state["blocklist"]}),
                ("state", state),
            ]
            for ev_type, payload in init_frames:
                frame = f"event: {ev_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
                self.wfile.write(frame)
            self.wfile.flush()

            while True:
                try:
                    ev_type, payload = q.get(timeout=self.server.heartbeat_seconds)
                    frame = f"event: {ev_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
                except queue.Empty:
                    frame = b": heartbeat\n\n"
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.server.runtime.bus.unsubscribe(q)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if not self._require_lab_or_mgmt():
            return
        if path == "/api/attacks":
            self._send_json(HTTPStatus.OK, {"attacks": self.server.runtime.get_attacks()})
            return
        if path == "/api/state":
            self._send_json(HTTPStatus.OK, self.server.runtime.get_state())
            return
        if path == "/api/benchmarks":
            self._serve_benchmarks()
            return
        if path == "/api/attack_stats":
            qs = parse_qs(urlparse(self.path).query)
            attack = (qs.get("attack") or [""])[0]
            stats = self.server.runtime.session_stats.get(attack)
            if stats is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"unknown attack: {attack!r}"})
            else:
                self._send_json(HTTPStatus.OK, stats)
            return
        if path == "/api/stream":
            self._serve_sse()
            return
        if path == "/" or not path.startswith("/api/"):
            self._serve_static("index.html" if path == "/" else path)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path in ("/api/unblock", "/api/reset"):
            if not self._require_loopback_or_mgmt():
                return
        elif path in ("/api/start", "/api/stop", "/api/launch"):
            if not self._require_lab_or_mgmt():
                return
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        try:
            body = self._read_json_body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/start":
            self._send_json(HTTPStatus.OK, self.server.runtime.start())
        elif path == "/api/stop":
            self._send_json(HTTPStatus.OK, self.server.runtime.stop())
        elif path == "/api/reset":
            self._send_json(HTTPStatus.OK, self.server.runtime.reset())
        elif path == "/api/launch":
            attack = body.get("attack")
            if not isinstance(attack, str) or not attack:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing 'attack' string"})
                return
            try:
                res = self.server.runtime.launch(attack, remote_ip=self._remote_ip())
                self._send_json(HTTPStatus.OK, res)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        elif path == "/api/unblock":
            ip = body.get("ip")
            if not isinstance(ip, str) or not ip:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing 'ip' string"})
                return
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid ip: {ip!r}"})
                return
            self._send_json(HTTPStatus.OK, self.server.runtime.unblock(ip))


def create_server(
    runtime: Optional[LiveDemoRuntime] = None,
    policy: Optional[AccessPolicy] = None,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> LiveHTTPServer:
    if runtime is None or policy is None:
        env_runtime, env_policy, env_host, env_port = build_runtime_from_env()
        runtime = runtime or env_runtime
        policy = policy or env_policy
        if host == "127.0.0.1" and port == 8080:
            host, port = env_host, env_port
    return LiveHTTPServer((host, port), runtime=runtime, policy=policy)
