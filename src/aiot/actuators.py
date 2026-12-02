"""Actuators. Only the pipeline's actuation gateway calls these, and only after
the enforcement decision (or, in the no-enforcement ablation, directly).

DryRunActuator  - records state changes; used for all evaluation runs.
NftablesActuator - applies real isolation primitives via Linux nftables on the
                   gateway's forward path (needs root / CAP_NET_ADMIN).

Smoke test, run as root on a Linux box or privileged container:
    PYTHONPATH=src python -m aiot.actuators setup
    PYTHONPATH=src python -m aiot.actuators quarantine 10.0.1.14
    PYTHONPATH=src python -m aiot.actuators release 10.0.1.14
"""
from __future__ import annotations

import ipaddress
import subprocess
import sys

from .schemas import Action, Proposal, normalize_ip


class Actuator:
    def __init__(self):
        self.quarantined: set[str] = set()
        self.rate_limited: set[str] = set()
        self.blocked: set[str] = set()

    def execute(self, p: Proposal) -> dict:
        ip = normalize_ip(p.target)  # defence in depth: re-validate
        if p.action == Action.ALERT_ONLY:
            return {"status": "alerted", "target": ip}
        if p.action == Action.QUARANTINE_DEVICE:
            self._apply("add", "quarantined", ip)
            self.quarantined.add(ip)
        elif p.action == Action.RATE_LIMIT_DEVICE:
            self._apply("add", "ratelimited", ip)
            self.rate_limited.add(ip)
        elif p.action == Action.BLOCK_DESTINATION:
            self._apply("add", "blocked_dst", ip)
            self.blocked.add(ip)
        elif p.action == Action.RELEASE_DEVICE:
            self._apply("delete", "quarantined", ip)
            self.quarantined.discard(ip)
        return {"status": "applied", "action": p.action.value, "target": ip}

    def _apply(self, op: str, set_name: str, ip: str) -> None:
        pass


class DryRunActuator(Actuator):
    pass


class NftablesActuator(Actuator):
    """Quarantine = drop all forwarded traffic to/from the address. Note: this
    acts on ROUTED traffic, so devices must sit on subnets the gateway routes
    between (as in scripts/nft_lab.sh). Same-L2 traffic needs a bridge table."""

    TABLE = "aiot"
    RULESET = """
table inet {table} {{
  set quarantined {{ type ipv4_addr; }}
  set ratelimited {{ type ipv4_addr; }}
  set blocked_dst {{ type ipv4_addr; }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    ip saddr @quarantined drop
    ip daddr @quarantined drop
    ip daddr @blocked_dst drop
    ip saddr @ratelimited limit rate over 20/second drop
  }}
}}
"""

    def __init__(self, nft: str = "nft", table: str = "aiot"):
        super().__init__()
        self.nft, self.TABLE = nft, table

    def _run(self, args: list[str], stdin: str | None = None, check: bool = True):
        return subprocess.run([self.nft, *args], input=stdin, text=True,
                              capture_output=True, check=check)

    def setup(self) -> None:
        """(Re)creates the table. Note: this clears any existing quarantines."""
        self._run(["delete", "table", "inet", self.TABLE], check=False)
        self._run(["-f", "-"], stdin=self.RULESET.format(table=self.TABLE))

    def teardown(self) -> None:
        self._run(["delete", "table", "inet", self.TABLE], check=False)

    def _apply(self, op: str, set_name: str, ip: str) -> None:
        if ipaddress.ip_address(ip).version != 4:
            raise ValueError("this ruleset handles IPv4 only")
        # delete is idempotent: releasing a device that is not quarantined is not an error
        self._run([op, "element", "inet", self.TABLE, set_name, "{ " + ip + " }"], check=(op != "delete"))

    def status(self) -> str:
        return self._run(["list", "table", "inet", self.TABLE]).stdout


def _main(argv: list[str]) -> int:
    act = NftablesActuator()
    if not argv or argv[0] not in ("setup", "teardown", "quarantine", "release", "status") \
            or (argv[0] in ("quarantine", "release") and len(argv) != 2):
        print("usage: python -m aiot.actuators setup|teardown|status|quarantine IP|release IP")
        return 2
    if argv[0] == "setup":
        act.setup()
    elif argv[0] == "teardown":
        act.teardown()
    elif argv[0] == "status":
        print(act.status())
    else:
        action = Action.QUARANTINE_DEVICE if argv[0] == "quarantine" else Action.RELEASE_DEVICE
        print(act.execute(Proposal("manual", action, argv[1], "manual smoke test", 1.0)))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
