# portScan

A Bash wrapper around Nmap that runs a fast two-phase scan and writes one XML file with everything [nmapVisualizer](https://github.com/HutchSec/nmapVisualizer) uses: service versions, CPEs, NSE script output and CVE data.

1. **Discovery:** all 65535 TCP ports with `--min-rate 1000 --max-retries 5 --max-rtt-timeout 1000ms -Pn`.
2. **Detail:** `-sV` with the `default`, `vulners` and `vuln` scripts, run only on the ports phase 1 found open, in a single Nmap run.

Running version detection and scripts only on open ports, in one pass, is much faster than separate `-sV -sC` and `--script vuln` runs against the default top 1000 ports.

## Requirements

- Bash 4+
- [Nmap](https://nmap.org/download.html) 7.80 or newer (for `vulners.nse`)
- Root privileges (SYN and UDP scans need raw sockets)

## Usage

```bash
chmod +x portScan.sh
sudo ./portScan.sh 10.10.10.0/24
```

Then load `scan_<timestamp>/results.xml` in nmapVisualizer.

More examples:

```bash
sudo ./portScan.sh -iL targets.txt --exclude 10.10.10.1
sudo ./portScan.sh --ping 10.10.10.0/24              # large range: skip dead hosts first
sudo ./portScan.sh -u 50 --os 10.10.10.5             # add top 50 UDP ports and OS detection
sudo ./portScan.sh --min-rate 300 10.10.10.5         # slow or lossy network
sudo ./portScan.sh --no-vulners 192.168.56.101       # no internet from the scanning host
```

## Options

| Option | Default | Description |
|--------|---------|-------------|
| `-iL FILE` | | Read targets from a file, one per line |
| `-o DIR` | `scan_<timestamp>` | Output directory |
| `-p PORTS` | all | TCP ports for discovery |
| `--min-rate N` | 1000 | Discovery packets per second floor |
| `--max-retries N` | 5 | Discovery probe retransmissions |
| `--max-rtt T` | 1000ms | Discovery max round-trip timeout |
| `-T N` | 4 | Timing template for phase 2 |
| `--exclude LIST` | | Hosts or ranges to skip |
| `--ping` | off | Run host discovery instead of `-Pn` (faster for large ranges) |
| `-u N` | 0 | Add the top N UDP ports to phase 2 |
| `--os` | off | Add OS detection (`-O`) |
| `--all-vuln` | off | Include `vuln` scripts in the `dos` category |
| `--safe-vuln` | off | Only `vuln` scripts that are also `safe` |
| `--no-vuln` | off | Skip `vuln` scripts |
| `--no-vulners` | off | Skip `vulners.nse` |
| `--script-timeout T` | 3m | Stop any single script after this long |
| `-h` | | Show help |

## What runs

| Phase | Nmap options |
|-------|--------------|
| 1 | `-sS -p- --open --min-rate 1000 --max-retries 5 --max-rtt-timeout 1000ms -Pn -v` |
| 2 | `-sS -sV -T4 --open --script "default or vulners or (vuln and not dos)" --script-timeout 3m -Pn -v` on the open ports |

The `dos` subset of the `vuln` category (for example `http-slowloris-check`) is left out by default. Those checks hold connections open or send malformed traffic, so they are slow and can take a service down. Use `--all-vuln` to include them.

## Output

```
scan_<timestamp>/
  results.xml      load this in nmapVisualizer
  results.nmap     same scan, human-readable
  results.gnmap    same scan, grepable
  ports.*          phase 1 open port list
  scan.log         everything printed during the run
```

The script ends with a short summary: hosts with open ports, open port count, unique CVE IDs, and how many NSE checks reported `VULNERABLE`.

## About vulners.nse

`vulners` looks up CVEs for each detected product version. It sends the CPE strings (for example `cpe:/a:openbsd:openssh:8.9p1`) to vulners.com, never target IPs. It needs internet access from the scanning host. On isolated networks, or when an engagement forbids sending any data out, use `--no-vulners`. nmapVisualizer still applies its own built-in version checks.

## Authorization

This tool sends active traffic to every target. Only scan systems you own or have written permission to test.

## License

MIT. See [LICENSE](LICENSE).
