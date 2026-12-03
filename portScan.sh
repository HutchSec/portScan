#!/usr/bin/env bash
#
# portScan.sh: fast two-phase Nmap scan that produces one XML file with
# everything nmapVisualizer uses (versions, CPEs, NSE output, CVEs).
#
#   Phase 1  all 65535 TCP ports with aggressive timing  -> ports.*
#   Phase 2  -sV -sC + vulners + vuln scripts, only on the
#            ports phase 1 found open                     -> results.*
#
# Usage: sudo ./portScan.sh [options] <target> [target...]
# Run ./portScan.sh -h for options.
#
# Only scan systems you own or have written permission to test.

set -euo pipefail

# ---------- defaults ----------
TCP_PORTS="-"        # phase 1 port spec ("-" = all ports)
MIN_RATE=1000
MAX_RTT="1000ms"
MAX_RETRIES=5
TIMING=4
UDP_TOP=0            # top UDP ports to add in phase 2 (0 = no UDP; UDP is slow)
OS_DETECT=0
VULNERS=1            # vulners.nse (CVE lookup by CPE via vulners.com)
VULN_MODE="nodos"    # nodos = vuln minus dos, all = whole vuln category, safe, none
SCRIPT_TIMEOUT="3m"  # cap on any single NSE script per host
SKIP_PING=1          # -Pn by default, like most CTF/lab workflows
OUT_DIR=""
TARGET_FILE=""
EXCLUDE=""
TARGETS=()

c_grn='\033[0;32m'; c_yel='\033[0;33m'; c_red='\033[0;31m'; c_rst='\033[0m'
log()  { echo -e "${c_grn}[+]${c_rst} $(date +%H:%M:%S) $*"; }
warn() { echo -e "${c_yel}[!]${c_rst} $*" >&2; }
die()  { echo -e "${c_red}[-]${c_rst} $*" >&2; exit 1; }

usage() {
  cat <<EOF
Usage: sudo $0 [options] <target> [target...]

Targets are anything Nmap accepts: IPs, hostnames, CIDR ranges, 10.0.0.1-20.

Speed:
  --min-rate N      packets per second floor for discovery (default: $MIN_RATE)
  --max-retries N   probe retransmissions in discovery (default: $MAX_RETRIES)
  --max-rtt T       max probe round-trip timeout in discovery (default: $MAX_RTT)
  -T N              timing template 0-5 for phase 2 (default: $TIMING)

Scope:
  -iL FILE          read targets from FILE (one per line)
  -p PORTS          TCP ports for discovery (default: all, e.g. 1-1024 or 22,80,443)
  --exclude LIST    hosts or ranges to exclude (comma-separated)
  --ping            do host discovery first instead of -Pn (faster for large ranges)

Phase 2 extras:
  -u N              add the top N UDP ports (default: off; UDP is slow)
  --os              add OS detection (-O)

Scripts (default: default + vulners + vuln scripts outside the "dos" category,
which are slow and can crash services):
  --all-vuln        run the whole "vuln" category, including dos checks
  --safe-vuln       only run vuln scripts that are also in the "safe" category
  --no-vuln         skip vuln scripts
  --script-timeout T  stop any single script after T (default: $SCRIPT_TIMEOUT)
  --no-vulners      skip vulners.nse (it sends product/version CPEs, not IPs,
                    to vulners.com; use this for offline or restricted networks)

Other:
  -o DIR            output directory (default: scan_<timestamp>)
  -h, --help        show this help

Output (in the output directory):
  results.xml       load this in nmapVisualizer
  results.nmap      human-readable version of the same scan
  ports.nmap        phase 1 open port list
  scan.log          everything printed during the run
EOF
}

# ---------- argument parsing ----------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -iL) TARGET_FILE="${2:?-iL needs a file}"; shift 2 ;;
    -o) OUT_DIR="${2:?-o needs a directory}"; shift 2 ;;
    -p) TCP_PORTS="${2:?-p needs a port list}"; shift 2 ;;
    -u) UDP_TOP="${2:?-u needs a number}"; shift 2 ;;
    -T) TIMING="${2:?-T needs 0-5}"; shift 2 ;;
    --min-rate) MIN_RATE="${2:?--min-rate needs a number}"; shift 2 ;;
    --max-retries) MAX_RETRIES="${2:?--max-retries needs a number}"; shift 2 ;;
    --max-rtt) MAX_RTT="${2:?--max-rtt needs a time like 1000ms}"; shift 2 ;;
    --exclude) EXCLUDE="${2:?--exclude needs a list}"; shift 2 ;;
    --os) OS_DETECT=1; shift ;;
    --vuln) VULN_MODE="nodos"; shift ;;          # default; kept for compatibility
    --all-vuln) VULN_MODE="all"; shift ;;
    --script-timeout) SCRIPT_TIMEOUT="${2:?--script-timeout needs a time like 3m}"; shift 2 ;;
    --safe-vuln) VULN_MODE="safe"; shift ;;
    --no-vuln) VULN_MODE="none"; shift ;;
    --no-vulners) VULNERS=0; shift ;;
    --ping) SKIP_PING=0; shift ;;
    -Pn) SKIP_PING=1; shift ;;                   # default; kept for compatibility
    --) shift; TARGETS+=("$@"); break ;;
    -*) die "unknown option: $1 (see -h)" ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

[[ ${#TARGETS[@]} -gt 0 || -n "$TARGET_FILE" ]] || { usage; exit 1; }
[[ -z "$TARGET_FILE" || -r "$TARGET_FILE" ]] || die "cannot read target file: $TARGET_FILE"
[[ "$UDP_TOP" =~ ^[0-9]+$ ]] || die "-u must be a number"
[[ "$TIMING" =~ ^[0-5]$ ]] || die "-T must be 0-5"
[[ "$MIN_RATE" =~ ^[0-9]+$ ]] || die "--min-rate must be a number"
[[ "$MAX_RETRIES" =~ ^[0-9]+$ ]] || die "--max-retries must be a number"
[[ "$MAX_RTT" =~ ^[0-9]+(ms|s)?$ ]] || die "--max-rtt must look like 1000ms or 1s"
[[ "$SCRIPT_TIMEOUT" =~ ^[0-9]+(ms|s|m|h)?$ ]] || die "--script-timeout must look like 90s or 3m"
[[ "$TCP_PORTS" == "-" || "$TCP_PORTS" =~ ^[0-9,-]+$ ]] || die "-p must look like 1-1024 or 22,80,443"

command -v nmap >/dev/null 2>&1 || die "nmap is not installed (sudo apt install nmap)"
[[ $EUID -eq 0 ]] || die "run as root: SYN and UDP scans need raw sockets (sudo $0 ...)"

# ---------- setup ----------
OUT_DIR="${OUT_DIR:-scan_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUT_DIR"
# Mirror output to scan.log, without terminal color codes.
exec > >(tee >(sed -u 's/\x1b\[[0-9;]*m//g' >>"$OUT_DIR/scan.log")) 2>&1

COMMON=(-v --reason)
[[ -n "$EXCLUDE" ]] && COMMON+=(--exclude "$EXCLUDE")
[[ $SKIP_PING -eq 1 ]] && COMMON+=(-Pn)
TARGET_ARGS=()
[[ -n "$TARGET_FILE" ]] && TARGET_ARGS+=(-iL "$TARGET_FILE")
TARGET_ARGS+=("${TARGETS[@]}")

# NSE script selection for phase 2.
# Nmap rejects comma lists inside boolean expressions, so join with "or".
SCRIPTS="default"
if [[ $VULNERS -eq 1 ]]; then
  if nmap --script-help vulners >/dev/null 2>&1; then
    SCRIPTS+=" or vulners"
  else
    warn "vulners.nse not found; CVE lookups will rely on nmapVisualizer's built-in signatures"
  fi
fi
case "$VULN_MODE" in
  nodos) SCRIPTS+=" or (vuln and not dos)" ;;
  all)  SCRIPTS+=" or vuln" ;;
  safe) SCRIPTS+=" or (vuln and safe)" ;;
esac

nmap_services_file() {
  local d
  for d in "$(dirname "$(command -v nmap)")/../share/nmap" /usr/share/nmap /usr/local/share/nmap /opt/homebrew/share/nmap; do
    [[ -r "$d/nmap-services" ]] && { echo "$d/nmap-services"; return 0; }
  done
  return 1
}

# Top N UDP ports by frequency, from Nmap's own services file.
top_udp_ports() {
  local n="$1" f
  f="$(nmap_services_file)" || return 1
  awk '$2 ~ /\/udp$/ && $3 ~ /^[0-9.]+$/ { split($2, a, "/"); print $3, a[1] }' "$f" \
    | sort -k1,1gr | head -n "$n" | awk '{print $2}' | sort -n | paste -sd, -
}

log "Targets: ${TARGET_ARGS[*]}"
log "Output:  $OUT_DIR"
START=$(date +%s)

# ---------- phase 1: TCP discovery ----------
log "Phase 1: TCP ports ${TCP_PORTS/#-/all} (min-rate $MIN_RATE, max-retries $MAX_RETRIES, max-rtt $MAX_RTT)"
nmap -sS -p"$TCP_PORTS" --open \
  --min-rate "$MIN_RATE" --max-retries "$MAX_RETRIES" --max-rtt-timeout "$MAX_RTT" \
  "${COMMON[@]}" -oA "$OUT_DIR/ports" "${TARGET_ARGS[@]}"
T1=$(date +%s)

G1="$OUT_DIR/ports.gnmap"
TCP_OPEN=$(grep -oE '[0-9]+/open/tcp' "$G1" | cut -d/ -f1 | sort -un | paste -sd, - || true)
# Only hosts with at least one open port go to phase 2. With UDP enabled,
# every host that answered is included so its UDP ports get checked.
if [[ "$UDP_TOP" -gt 0 ]]; then
  HOSTS2=$(grep -E 'Status: Up|Ports:' "$G1" | awk '{print $2}' | sort -u || true)
else
  HOSTS2=$(grep -E 'Ports:.*/open/' "$G1" | awk '{print $2}' | sort -u || true)
fi

UDP_LIST=""
if [[ "$UDP_TOP" -gt 0 ]]; then
  UDP_LIST=$(top_udp_ports "$UDP_TOP" || true)
  [[ -n "$UDP_LIST" ]] || warn "could not read nmap-services; skipping UDP"
fi

PORT_SPEC=""
[[ -n "$TCP_OPEN" ]] && PORT_SPEC="T:$TCP_OPEN"
[[ -n "$UDP_LIST" ]] && PORT_SPEC="${PORT_SPEC:+$PORT_SPEC,}U:$UDP_LIST"

if [[ -z "$PORT_SPEC" || -z "$HOSTS2" ]]; then
  warn "no open TCP ports found; try a lower rate (--min-rate 300) or add UDP with -u 100"
  exit 0
fi
log "Phase 1 done in $((T1 - START))s: open TCP ports ${TCP_OPEN:-none}"

mapfile -t PHASE2_TARGETS <<<"$HOSTS2"

SCAN_TYPES=()
[[ -n "$TCP_OPEN" ]] && SCAN_TYPES+=(-sS)
[[ -n "$UDP_LIST" ]] && SCAN_TYPES+=(-sU)
EXTRA=()
[[ $OS_DETECT -eq 1 ]] && EXTRA+=(-O --osscan-guess)

# ---------- phase 2: versions, scripts, vulns ----------
log "Phase 2: -sV, scripts: $SCRIPTS${UDP_LIST:+, plus top $UDP_TOP UDP}${EXTRA[*]:+, OS detection}"
nmap "${SCAN_TYPES[@]}" -sV "${EXTRA[@]}" -T"$TIMING" \
  -p "$PORT_SPEC" --open --script "$SCRIPTS" --script-timeout "$SCRIPT_TIMEOUT" \
  -v --reason -Pn --webxml \
  -oA "$OUT_DIR/results" "${PHASE2_TARGETS[@]}"

# ---------- summary ----------
END=$(date +%s)
G="$OUT_DIR/results.gnmap"
count() { "$@" 2>/dev/null || true; }
HOSTS=$(count grep -c 'Ports:' "$G")
OPEN=$(count grep -oE '[0-9]+/open/(tcp|udp)' "$G" | wc -l | tr -d ' ')
CVES=$(count grep -oE 'CVE-[0-9]{4}-[0-9]+' "$OUT_DIR/results.xml" | sort -u | wc -l | tr -d ' ')
VULN=$(count grep -c 'State: VULNERABLE' "$OUT_DIR/results.nmap")

echo
log "Done in $((END - START))s (discovery $((T1 - START))s, detail $((END - T1))s)"
cat <<EOF

  Hosts with open ports : ${HOSTS:-0}
  Open ports            : ${OPEN:-0}
  Unique CVE IDs        : ${CVES:-0}
  NSE VULNERABLE results: ${VULN:-0}

  Load $OUT_DIR/results.xml in nmapVisualizer.
EOF
