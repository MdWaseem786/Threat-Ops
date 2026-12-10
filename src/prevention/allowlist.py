"""Configured IP and network exclusions for simulated blocking."""

import ipaddress
from typing import Any, Dict, Iterable


def _plain_ip(value: str) -> str:
    return value.removeprefix("SIMULATED:")


class Allowlist:
    def __init__(self, config: Dict[str, Any]):
        values = config["prevention"]["allowlist"]
        self.ips = {str(ipaddress.ip_address(_plain_ip(ip))) for ip in values["ips"]}
        self.networks = [ipaddress.ip_network(cidr) for cidr in values["cidrs"]]

    def contains(self, address: str) -> bool:
        parsed = ipaddress.ip_address(_plain_ip(address))
        return str(parsed) in self.ips or any(parsed in network for network in self.networks)
