# portScan

A Bash wrapper around Nmap that runs a fast two-phase scan and writes one XML file with everything [nmapVisualizer](https://github.com/HutchSec/nmapVisualizer) uses: service versions, CPEs, OS guesses, NSE script output and CVE data.

1. **Discovery:** a SYN scan of all 65535 TCP ports to find what is open.
2. **Detail:** service and OS detection plus NSE scripts, run only on the open TCP ports and the most common UDP ports, in a single Nmap run.

Scanning only the open ports in phase 2 is much faster than running `-sV -sC` across every port.

## Requirements

- Bash 4+
- [Nmap](https://nmap.org/download.html) 7.80 or newer (for `vulners.nse`)
- Root privileges (SYN, UDP and OS detection need raw sockets)

## Usage

```bash
chmod +x portScan.sh
sudo ./portScan.sh 10.10.10.0/24
```

Then load `scan_<timestamp>/results.xml` in nmapVisualizer.

More examples:

```bash
sudo ./portScan.sh -iL targets.txt --exclude 10.10.10.1
sudo ./portScan.sh --vuln 10.10.10.5                  # add safe vuln checks
sudo ./portScan.sh -p 1-10000 -u 50 -o webscan 10.10.10.0/24
sudo ./portScan.sh -Pn --no-vulners 192.168.56.101     # host blocks ping, no internet
```

## Options

| Option | Description |
|--------|-------------|
| `-iL FILE` | Read targets from a file, one per line |
| `-o DIR` | Output directory (default `scan_<timestamp>`) |
| `-p PORTS` | TCP ports for discovery (default all) |
| `-u N` | Top N UDP ports to include (default 100, `0` to skip UDP) |
| `-T N` | Nmap timing template 0-5 (default 4) |
| `--min-rate N` | Send at least N packets per second |
| `--exclude LIST` | Hosts or ranges to skip |
| `--vuln` | Also run NSE scripts in both the `vuln` and `safe` categories |
| `--no-vulners` | Skip `vulners.nse` |
| `-Pn` | Treat all hosts as up |
| `-h` | Show help |

## What runs

| Phase | Nmap options |
|-------|--------------|
| 1 | `-sS -p- --open -T4 --reason` |
| 2 | `-sS -sU -sV -O --osscan-guess --open --script default,vulners` on the open TCP ports plus the top UDP ports |

With `--vuln`, phase 2 uses `--script "(default,vulners) or (vuln and safe)"`. Restricting to the `safe` category keeps out checks that can crash services or lock accounts.

## Output

```
scan_<timestamp>/
  results.xml      load this in nmapVisualizer
  results.nmap     same scan, human-readable
  results.gnmap    same scan, grepable
  discovery.*      phase 1 output
  scan.log         everything printed during the run
```

The script ends with a short summary: hosts with open ports, open port count, unique CVE IDs, and how many NSE checks reported `VULNERABLE`.

## About vulners.nse

`vulners` looks up CVEs for each detected product version. It sends the CPE strings (for example `cpe:/a:openbsd:openssh:8.9p1`) to vulners.com, never target IPs. It needs internet access from the scanning host. On isolated networks, or when an engagement forbids sending any data out, use `--no-vulners`. nmapVisualizer still applies its own built-in version checks.

## Authorization

This tool sends active traffic to every target. Only scan systems you own or have written permission to test.

## License

MIT. See [LICENSE](LICENSE).
