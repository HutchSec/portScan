#!/usr/bin/env bash
#
# portScan.sh: two-phase Nmap scan that produces one XML file with
# everything nmapVisualizer uses (versions, CPEs, OS, NSE output, CVEs).
#
#   Phase 1  fast TCP discovery across all 65535 ports
#   Phase 2  service/OS detection and NSE scripts on the open TCP ports,
#            plus the top UDP ports, in a single run -> results.xml
#
# Usage: sudo ./portScan.sh [options] <target> [target...]
# Run ./portScan.sh -h for options.
#
# Only scan systems you own or have written permission to test.

set -euo pipefail

# ---------- defaults ----------
TCP_PORTS="-"        # phase 1 port spec ("-" = all ports)
UDP_TOP=100          # top UDP ports for phase 2 (0 disables UDP)
TIMING=4
MIN_RATE=""
VULNERS=1            # vulners.nse (CVE lookup by CPE via vulners.com)
SAFE_VULN=0          # NSE scripts in both the "vuln" and "safe" categories
SKIP_PING=0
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

Options:
  -iL FILE        read targets from FILE (one per line)
  -o DIR          output directory (default: scan_<timestamp>)
  -p PORTS        TCP ports for discovery (default: all, e.g. 1-1024 or 22,80,443)
  -u N            top N UDP ports to include (default: $UDP_TOP, 0 to skip UDP)
  -T N            Nmap timing template 0-5 (default: $TIMING)
  --min-rate N    send at least N packets per second
  --exclude LIST  hosts or ranges to exclude (comma-separated)
  --vuln          also run NSE scripts that are in both the "vuln" and "safe"
                  categories (adds confirmed findings, takes longer)
  --no-vulners    skip vulners.nse (it sends product/version CPEs, not IPs,
                  to vulners.com; use this for offline or restricted networks)
  -Pn             treat all hosts as up (skip host discovery)
  -h, --help      show this help

Output (in the output directory):
  results.xml       load this in nmapVisualizer
  results.nmap      human-readable version of the same scan
  results.gnmap     grepable version
  discovery.*       phase 1 TCP discovery output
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
    --exclude) EXCLUDE="${2:?--exclude needs a list}"; shift 2 ;;
    --vuln) SAFE_VULN=1; shift ;;
    --no-vulners) VULNERS=0; shift ;;
    -Pn) SKIP_PING=1; shift ;;
    --) shift; TARGETS+=("$@"); break ;;
    -*) die "unknown option: $1 (see -h)" ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

[[ ${#TARGETS[@]} -gt 0 || -n "$TARGET_FILE" ]] || { usage; exit 1; }
[[ -z "$TARGET_FILE" || -r "$TARGET_FILE" ]] || die "cannot read target file: $TARGET_FILE"
[[ "$UDP_TOP" =~ ^[0-9]+$ ]] || die "-u must be a number"
[[ "$TIMING" =~ ^[0-5]$ ]] || die "-T must be 0-5"
[[ -z "$MIN_RATE" || "$MIN_RATE" =~ ^[0-9]+$ ]] || die "--min-rate must be a number"
[[ "$TCP_PORTS" == "-" || "$TCP_PORTS" =~ ^[0-9,-]+$ ]] || die "-p must look like 1-1024 or 22,80,443"

command -v nmap >/dev/null 2>&1 || die "nmap is not installed (sudo apt install nmap)"
[[ $EUID -eq 0 ]] || die "run as root: SYN, UDP and OS detection need raw sockets (sudo $0 ...)"

# ---------- setup ----------
OUT_DIR="${OUT_DIR:-scan_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUT_DIR"
# Mirror output to scan.log, without terminal color codes.
exec > >(tee >(sed -u 's/\x1b\[[0-9;]*m//g' >>"$OUT_DIR/scan.log")) 2>&1

COMMON=(-T"$TIMING" --reason)
[[ -n "$MIN_RATE" ]] && COMMON+=(--min-rate "$MIN_RATE")
[[ -n "$EXCLUDE" ]] && COMMON+=(--exclude "$EXCLUDE")
[[ $SKIP_PING -eq 1 ]] && COMMON+=(-Pn)
TARGET_ARGS=()
[[ -n "$TARGET_FILE" ]] && TARGET_ARGS+=(-iL "$TARGET_FILE")
TARGET_ARGS+=("${TARGETS[@]}")

# NSE script selection for phase 2.
SCRIPTS="default"
if [[ $VULNERS -eq 1 ]]; then
  if nmap --script-help vulners >/dev/null 2>&1; then
    SCRIPTS+=",vulners"
  else
    warn "vulners.nse not found; CVE lookups will rely on nmapVisualizer's built-in signatures"
  fi
fi
[[ $SAFE_VULN -eq 1 ]] && SCRIPTS="($SCRIPTS) or (vuln and safe)"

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
log "Scripts: $SCRIPTS"
START=$(date +%s)

# ---------- phase 1: TCP discovery ----------
log "Phase 1: TCP discovery (ports: ${TCP_PORTS/#-/all})"
nmap -sS -p"$TCP_PORTS" --open "${COMMON[@]}" -oA "$OUT_DIR/discovery" "${TARGET_ARGS[@]}"

TCP_OPEN=$(grep -oE '[0-9]+/open/tcp' "$OUT_DIR/discovery.gnmap" | cut -d/ -f1 | sort -un | paste -sd, - || true)
UP_HOSTS=$(grep -E 'Status: Up' "$OUT_DIR/discovery.gnmap" | awk '{print $2}' | sort -u || true)

if [[ -z "$UP_HOSTS" && $SKIP_PING -eq 0 ]]; then
  warn "no hosts responded to discovery; if they block ping, re-run with -Pn"
fi

UDP_LIST=""
if [[ "$UDP_TOP" -gt 0 ]]; then
  UDP_LIST=$(top_udp_ports "$UDP_TOP" || true)
  [[ -n "$UDP_LIST" ]] || warn "could not read nmap-services; skipping UDP"
fi

PORT_SPEC=""
[[ -n "$TCP_OPEN" ]] && PORT_SPEC="T:$TCP_OPEN"
[[ -n "$UDP_LIST" ]] && PORT_SPEC="${PORT_SPEC:+$PORT_SPEC,}U:$UDP_LIST"

if [[ -z "$PORT_SPEC" ]]; then
  warn "no open TCP ports found and UDP is disabled; nothing to fingerprint"
  exit 0
fi

# Phase 2 targets: hosts that answered in phase 1, or the original list with -Pn.
PHASE2_TARGETS=()
if [[ -n "$UP_HOSTS" ]]; then
  mapfile -t PHASE2_TARGETS <<<"$UP_HOSTS"
  PHASE2_SKIP=()
  [[ $SKIP_PING -eq 0 ]] && PHASE2_SKIP=(-Pn)   # already known to be up
else
  PHASE2_TARGETS=("${TARGET_ARGS[@]}")
  PHASE2_SKIP=()
fi

SCAN_TYPES=()
[[ -n "$TCP_OPEN" ]] && SCAN_TYPES+=(-sS)
[[ -n "$UDP_LIST" ]] && SCAN_TYPES+=(-sU)

# ---------- phase 2: services, OS, scripts ----------
log "Phase 2: version, OS and NSE scripts"
log "  TCP ports: ${TCP_OPEN:-none}"
if [[ -n "$UDP_LIST" ]]; then log "  UDP ports: top $UDP_TOP"; else log "  UDP ports: none"; fi
nmap "${SCAN_TYPES[@]}" -sV -O --osscan-guess \
  -p "$PORT_SPEC" --open --script "$SCRIPTS" \
  "${COMMON[@]}" "${PHASE2_SKIP[@]}" \
  --webxml \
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
log "Done in $((END - START))s"
cat <<EOF

  Hosts with open ports : ${HOSTS:-0}
  Open ports            : ${OPEN:-0}
  Unique CVE IDs        : ${CVES:-0}
  NSE VULNERABLE results: ${VULN:-0}

  Load $OUT_DIR/results.xml in nmapVisualizer.
EOF
