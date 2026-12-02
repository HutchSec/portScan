# portScan

A small Bash wrapper around Nmap. It runs a full TCP port scan with default scripts and version detection, then a UDP scan of the 100 most common ports, and saves both results to a timestamped folder.

## Requirements

- Bash
- [Nmap](https://nmap.org/download.html)
- Root privileges (SYN and UDP scans need raw sockets)

## Usage

```bash
chmod +x portScan.sh
sudo ./portScan.sh <target>
```

`<target>` is anything Nmap accepts: a single IP, a hostname, a CIDR range, or a range like `10.0.0.1-20`.

Examples:

```bash
sudo ./portScan.sh 10.10.10.10
sudo ./portScan.sh 192.168.1.0/24
```

## What it runs

| Scan | Command |
|------|---------|
| TCP  | `nmap -p- -sS -sC -sV <target>` |
| UDP  | `nmap -sU --top-ports 100 <target>` |

A full 65535-port TCP scan with scripts is slow, especially against ranges. Expect several minutes per host.

## Output

```
scan_<YYYYMMDD_HHMMSS>/
  tcp_<timestamp>.txt
  udp_<timestamp>.txt
```

Both files are in Nmap's normal output format.

## Authorization

This tool sends active traffic to the target. Only scan systems you own or have written permission to test.

## License

MIT. See [LICENSE](LICENSE).
