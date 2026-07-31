#!/usr/bin/env python3
"""Discover devices on a local IPv4 network and report an inventory."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Iterable, Optional, Sequence, TextIO


MAC_RE = re.compile(r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}")
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


@dataclass(frozen=True)
class Host:
    ip: str
    mac: str = "Unknown"
    hostname: str = "Unknown"
    status: str = "up"


def local_ipv4() -> str:
    """Return the preferred local IPv4 address without sending traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except socket.gaierror as exc:
            raise RuntimeError("could not determine a local IPv4 address") from exc
    finally:
        sock.close()


def default_network() -> ipaddress.IPv4Network:
    """Infer a conservative /24 scan range from the preferred local address."""
    return ipaddress.ip_network(f"{local_ipv4()}/24", strict=False)


def ping_command(ip: str, timeout: float) -> list[str]:
    milliseconds = max(1, round(timeout * 1000))
    if os.name == "nt":
        return ["ping", "-n", "1", "-w", str(milliseconds), ip]
    if platform.system() == "Darwin":
        return ["ping", "-n", "-c", "1", "-W", str(milliseconds), ip]
    return ["ping", "-n", "-c", "1", "-W", str(max(1, round(timeout))), ip]


def ping(ip: str, timeout: float) -> bool:
    try:
        result = subprocess.run(
            ping_command(ip, timeout),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1.0,
            check=False,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def populate_neighbor_cache(addresses: Sequence[str], timeout: float, workers: int) -> set[str]:
    """Ping addresses concurrently, both detecting hosts and filling the ARP cache."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda address: ping(address, timeout), addresses)
        return {address for address, reachable in zip(addresses, results) if reachable}


def parse_neighbors(output: str) -> dict[str, str]:
    """Parse common Windows, Linux, and macOS ARP/neighbor table formats."""
    neighbors: dict[str, str] = {}
    for line in output.splitlines():
        mac_match = MAC_RE.search(line)
        if not mac_match:
            continue
        candidates = IP_RE.findall(line)
        for candidate in candidates:
            try:
                ip = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            neighbors[ip] = mac_match.group(0).replace("-", ":").lower()
            break
    return neighbors


def read_neighbors() -> dict[str, str]:
    commands = (["arp", "-a"],) if os.name == "nt" else (["ip", "neighbor", "show"], ["arp", "-an"])
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            continue
        if result.returncode == 0:
            parsed = parse_neighbors(result.stdout)
            if parsed or command == commands[-1]:
                return parsed
    return {}


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return "Unknown"


def scan(network: ipaddress.IPv4Network, timeout: float = 0.5, workers: int = 64,
         active: bool = True, resolve: bool = True) -> list[Host]:
    addresses = [str(ip) for ip in network.hosts()]
    reachable = populate_neighbor_cache(addresses, timeout, workers) if active else set()
    neighbors = {
        ip: mac for ip, mac in read_neighbors().items()
        if ipaddress.ip_address(ip) in network
    }
    found = reachable | set(neighbors)
    local = local_ipv4()
    if ipaddress.ip_address(local) in network:
        found.add(local)

    ordered = sorted(found, key=ipaddress.ip_address)
    if resolve:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            names = dict(zip(ordered, pool.map(resolve_hostname, ordered)))
    else:
        names = {ip: "Unknown" for ip in ordered}
    return [Host(ip, neighbors.get(ip, "Unknown"), names[ip]) for ip in ordered]


def write_inventory(hosts: Iterable[Host], output_format: str, stream: TextIO) -> None:
    hosts = list(hosts)
    if output_format == "json":
        json.dump([asdict(host) for host in hosts], stream, indent=2)
        stream.write("\n")
    elif output_format == "csv":
        writer = csv.DictWriter(stream, fieldnames=("ip", "mac", "hostname", "status"))
        writer.writeheader()
        writer.writerows(asdict(host) for host in hosts)
    else:
        widths = [max(len(title), *(len(getattr(h, field)) for h in hosts))
                  for title, field in zip(("IP ADDRESS", "MAC ADDRESS", "HOSTNAME", "STATUS"),
                                          ("ip", "mac", "hostname", "status"))]
        row = "  ".join(f"{{:<{width}}}" for width in widths)
        print(row.format("IP ADDRESS", "MAC ADDRESS", "HOSTNAME", "STATUS"), file=stream)
        print(row.format(*("-" * width for width in widths)), file=stream)
        for host in hosts:
            print(row.format(host.ip, host.mac, host.hostname, host.status), file=stream)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inventory devices visible on a local IPv4 network.")
    parser.add_argument("target", nargs="?", metavar="NETWORK",
                        help="IPv4 CIDR to scan (legacy positional form)")
    parser.add_argument("-n", "--network", metavar="CIDR",
                        help="IPv4 network to scan, for example 192.168.1.0/24")
    parser.add_argument("--timeout", type=float, default=0.5, help="ping timeout in seconds (default: 0.5)")
    parser.add_argument("--workers", type=int, default=64, help="maximum concurrent operations (default: 64)")
    parser.add_argument("--format", choices=("table", "json", "csv"), default="table")
    parser.add_argument("--output", metavar="FILE", help="write results to FILE instead of stdout")
    parser.add_argument("--passive", action="store_true", help="only inspect the existing neighbor cache")
    parser.add_argument("--no-resolve", action="store_true", help="do not perform reverse DNS lookups")
    parser.add_argument("--allow-large", action="store_true", help="allow scanning networks larger than 4096 addresses")
    return parser


def configured_network(args: argparse.Namespace) -> ipaddress.IPv4Network:
    """Select the CLI, environment, or automatically detected scan network."""
    if args.network and args.target:
        raise ValueError("specify the network either with --network or positionally, not both")
    value = args.network or args.target or os.environ.get("NETWORK_INVENTORY_CIDR")
    if not value:
        return default_network()
    network = ipaddress.ip_network(value, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("only IPv4 networks are supported")
    return network


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        network = configured_network(args)
        if args.timeout <= 0 or not 1 <= args.workers <= 1024:
            raise ValueError("timeout must be positive and workers must be between 1 and 1024")
        if network.num_addresses > 4096 and not args.allow_large:
            raise ValueError("network is larger than 4096 addresses; use --allow-large to confirm")
        hosts = scan(network, args.timeout, args.workers, not args.passive, not args.no_resolve)
        if args.output:
            with open(args.output, "w", newline="", encoding="utf-8") as stream:
                write_inventory(hosts, args.format, stream)
        else:
            write_inventory(hosts, args.format, sys.stdout)
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
