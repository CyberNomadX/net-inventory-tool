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

Scan a specific subnet and return JSON:

```bash
python3 main.py 192.168.1.0/24 --format json --output inventory.json
```

Only report entries already in the neighbor cache, without reverse DNS:

```bash
python3 main.py 192.168.1.0/24 --passive --no-resolve
```

Run `python3 main.py --help` for all options. Scans are restricted to 4,096 addresses by default as a safety measure; explicitly pass `--allow-large` to scan a larger CIDR. Only scan networks you own or are authorized to test.

## Tests

```bash
python3 -m unittest -v
```
