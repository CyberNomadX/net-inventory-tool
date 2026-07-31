# Network Inventory Tool

A dependency-free Python command-line tool that inventories IPv4 devices visible on a local network. It actively pings hosts to populate the operating system's neighbor cache, reads MAC addresses from that cache, optionally resolves hostnames, and prints table, JSON, or CSV output.

## Requirements

- Python 3.9 or newer
- The system `ping` command
- `ip` or `arp` for MAC-address discovery (the tool still reports pingable hosts if neither is installed)

## Usage

Scan the automatically detected local `/24`:

```bash
python3 main.py
```

Define a specific subnet with `--network` (or `-n`) and return JSON:

```bash
python3 main.py --network 192.168.1.0/24 --format json --output inventory.json
```

The network must use CIDR notation. For example, `/24` checks the usable addresses in
`192.168.1.0` through `192.168.1.255`, while `/28` checks a smaller block. A host
address is accepted too—the tool normalizes `192.168.1.42/24` to `192.168.1.0/24`.
The original positional form (`python3 main.py 192.168.1.0/24`) remains supported.

To configure a default network for repeated use, set `NETWORK_INVENTORY_CIDR`:

```bash
export NETWORK_INVENTORY_CIDR=10.20.30.0/24
python3 main.py
```

An explicit `--network` value takes precedence over the environment variable. If no
network is supplied by either method, the tool detects the local IPv4 address and
scans its `/24`.

Only report entries already in the neighbor cache, without reverse DNS:

```bash
python3 main.py --network 192.168.1.0/24 --passive --no-resolve
```

Run `python3 main.py --help` for all options. Scans are restricted to 4,096 addresses by default as a safety measure; explicitly pass `--allow-large` to scan a larger CIDR. Only scan networks you own or are authorized to test.

## Tests

```bash
python3 -m unittest -v
```
