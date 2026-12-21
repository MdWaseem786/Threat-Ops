"""Linux iptables enforcer implementing src.prevention.enforcer.Enforcer."""
import atexit
import ipaddress
import re
import subprocess
import sys
import threading
from typing import Callable, Dict, Iterable, List, Optional

from src.prevention.enforcer import Enforcer, EnforcerResult

IPTABLES_BIN = "/usr/sbin/iptables"
CHAIN_NAME = "THREATOPS"
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def _default_runner(cmd: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


class IptablesEnforcer(Enforcer):
    """Enforces source IP rate-limits and blocks inside dedicated Linux iptables chain."""

    def __init__(
        self,
        lab_iface: str = "enp0s8",
        lab_net: str = "10.10.10.0/24",
        mgmt_net: str = "192.168.56.0/24",
        self_ips: Optional[Iterable[str]] = None,
        max_simultaneous: int = 5,
        runner: Callable[[List[str]], subprocess.CompletedProcess] = _default_runner,
        platform_name: Optional[str] = None,
        register_atexit: bool = True,
    ):
        plat = platform_name if platform_name is not None else sys.platform
        if not plat.startswith("linux"):
            raise RuntimeError(
                f"DRY_RUN=false requires Linux iptables; refusing to start on platform {plat!r}."
            )
        if not IFACE_RE.match(lab_iface):
            raise ValueError(f"Invalid interface name: {lab_iface!r}")

        self.lab_iface = lab_iface
        self.lab_network = ipaddress.ip_network(lab_net, strict=False)
        self.mgmt_network = ipaddress.ip_network(mgmt_net, strict=False)
        self.self_ips = {str(ipaddress.ip_address(ip)) for ip in (self_ips or []) if ip}
        self.max_simultaneous = int(max_simultaneous)
        self.runner = runner
        self._lock = threading.Lock()
        self._blocked_ips: set[str] = set()
        self._rate_limited_ips: Dict[str, List[str]] = {}
        self._cleaned = False

        probe = self._run(["sudo", "-n", IPTABLES_BIN, "-S"])
        if probe.returncode != 0:
            detail = (probe.stderr or probe.stdout or "sudo/iptables probe failed").strip()
            raise RuntimeError(
                f"DRY_RUN=false requires passwordless 'sudo -n {IPTABLES_BIN} -S': {detail}"
            )

        self._ensure_chain()
        if register_atexit:
            atexit.register(self.cleanup)

    def _run(self, cmd: List[str]) -> subprocess.CompletedProcess:
        return self.runner(cmd)

    def _ensure_chain(self) -> None:
        check_chain = self._run(["sudo", "-n", IPTABLES_BIN, "-S", CHAIN_NAME])
        if check_chain.returncode != 0:
            res = self._run(["sudo", "-n", IPTABLES_BIN, "-N", CHAIN_NAME])
            if res.returncode != 0:
                raise RuntimeError(f"Failed to create {CHAIN_NAME} chain: {res.stderr.strip()}")
        jump_args = ["-i", self.lab_iface, "-j", CHAIN_NAME]
        check_jump = self._run(["sudo", "-n", IPTABLES_BIN, "-C", "INPUT", *jump_args])
        if check_jump.returncode != 0:
            res = self._run(["sudo", "-n", IPTABLES_BIN, "-I", "INPUT", "1", *jump_args])
            if res.returncode != 0:
                raise RuntimeError(f"Failed to add INPUT jump to {CHAIN_NAME}: {res.stderr.strip()}")

    def validate_ip(self, src_ip: str) -> str:
        ip = ipaddress.ip_address(src_ip)
        if ip.is_loopback:
            raise ValueError(f"Refusing to block loopback address: {ip}")
        if ip in self.mgmt_network:
            raise ValueError(f"Refusing to block management network address: {ip}")
        if str(ip) in self.self_ips:
            raise ValueError(f"Refusing to block self address: {ip}")
        if ip not in self.lab_network:
            raise ValueError(f"Refusing to block address outside lab net {self.lab_network}: {ip}")
        if ip == self.lab_network.network_address or ip == self.lab_network.broadcast_address:
            raise ValueError(f"Refusing to block network/broadcast address: {ip}")
        return str(ip)

    def rate_limit(self, src_ip: str) -> EnforcerResult:
        ip_str = self.validate_ip(src_ip)
        hl_name = f"to_{ip_str.replace('.', '_')}"
        rule = [
            "-s", ip_str,
            "-m", "hashlimit",
            "--hashlimit-name", hl_name,
            "--hashlimit-above", "10/sec",
            "--hashlimit-burst", "20",
            "--hashlimit-mode", "srcip",
            "-j", "DROP",
        ]
        with self._lock:
            res = self._run(["sudo", "-n", IPTABLES_BIN, "-A", CHAIN_NAME, *rule])
            if res.returncode != 0:
                return EnforcerResult(
                    "SKIP_RATE_LIMIT",
                    "hashlimit module unavailable; skipping rate-limit and blocking directly",
                )
            self._rate_limited_ips[ip_str] = rule
        return EnforcerResult("RATE_LIMIT", f"iptables hashlimit applied to {ip_str}")

    def block(self, src_ip: str) -> EnforcerResult:
        ip_str = self.validate_ip(src_ip)
        with self._lock:
            if ip_str not in self._blocked_ips and len(self._blocked_ips) >= self.max_simultaneous:
                raise RuntimeError(
                    f"Refusing to block {ip_str}: simultaneous block limit ({self.max_simultaneous}) reached"
                )
            self._remove_rate_limit_locked(ip_str)
            rule = ["-s", ip_str, "-j", "DROP"]
            chk = self._run(["sudo", "-n", IPTABLES_BIN, "-C", CHAIN_NAME, *rule])
            if chk.returncode != 0:
                res = self._run(["sudo", "-n", IPTABLES_BIN, "-I", CHAIN_NAME, "1", *rule])
                if res.returncode != 0:
                    raise RuntimeError(f"iptables block failed for {ip_str}: {res.stderr.strip()}")
            self._blocked_ips.add(ip_str)
        return EnforcerResult("BLOCK", f"iptables DROP {ip_str}")

    def _remove_rate_limit_locked(self, ip_str: str) -> None:
        rule = self._rate_limited_ips.pop(ip_str, None)
        if rule is not None:
            self._run(["sudo", "-n", IPTABLES_BIN, "-D", CHAIN_NAME, *rule])

    def unblock(self, src_ip: str) -> EnforcerResult:
        ip_str = str(ipaddress.ip_address(src_ip))
        with self._lock:
            self._remove_rate_limit_locked(ip_str)
            self._run(["sudo", "-n", IPTABLES_BIN, "-D", CHAIN_NAME, "-s", ip_str, "-j", "DROP"])
            self._blocked_ips.discard(ip_str)
        return EnforcerResult("UNBLOCK", f"iptables removed rules for {ip_str}")

    def cleanup(self) -> None:
        with self._lock:
            if self._cleaned:
                return
            self._cleaned = True
            self._run(["sudo", "-n", IPTABLES_BIN, "-D", "INPUT", "-i", self.lab_iface, "-j", CHAIN_NAME])
            self._run(["sudo", "-n", IPTABLES_BIN, "-F", CHAIN_NAME])
            self._run(["sudo", "-n", IPTABLES_BIN, "-X", CHAIN_NAME])
            self._blocked_ips.clear()
            self._rate_limited_ips.clear()
