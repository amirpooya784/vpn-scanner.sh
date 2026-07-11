#!/usr/bin/env bash
# Lightweight VPN / Proxy / Tunnel scanner for Linux
# Bash 4+ | Read-only | No external dependencies required

set -u
set -o pipefail
IFS=$'\n\t'

VERSION="2.0-lite"
START_TIME=$(date +%s)

# Colors
if [[ -t 1 && "${NO_COLOR:-0}" != "1" ]]; then
  R=$'\033[31m'; G=$'\033[32m'; Y=$'\033[33m'; B=$'\033[34m'
  C=$'\033[36m'; M=$'\033[35m'; W=$'\033[37m'; BD=$'\033[1m'; X=$'\033[0m'
else
  R=""; G=""; Y=""; B=""; C=""; M=""; W=""; BD=""; X=""
fi

# Fast signature list. Keep names specific to reduce false positives.
SIG_REGEX='wireguard|wg-quick|openvpn|xray|v2ray|sing-box|singbox|hysteria2?|tuic|trojan-go|trojan|shadowsocks|ss-server|ss-local|ssserver|sslocal|gost|brook|naiveproxy|cloak|softether|vpnserver|strongswan|swanctl|charon|libreswan|pluto|openconnect|ocserv|pptpd|xl2tpd|badvpn|udp2raw|kcptun|frps|frpc|chisel|zerotier|tailscale|nebula|outline|autossh|mtproto|mtproxy|mieru|juicity|cloudflared|warp-svc|warp-cli|rathole|shadowtls|wireproxy|openziti|netmaker|headscale|amnezia|openclash|passwall|shadowsocksr|vless|vmess|danted|sockd|microsocks|tinyproxy|squid|privoxy'

# Important directories only; no deep full-disk traversal.
BIN_DIRS=(/usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /opt)
CFG_DIRS=(/etc /usr/local/etc /opt)

TMP_DIR=$(mktemp -d -t vpn-scanner-lite.XXXXXX 2>/dev/null || true)
[[ -n "$TMP_DIR" && -d "$TMP_DIR" ]] || { echo "Cannot create temporary directory" >&2; exit 1; }
trap 'rm -rf "$TMP_DIR" >/dev/null 2>&1 || true' EXIT INT TERM HUP

SERVICES=()
PROCESSES=()
BINARIES=()
CONFIGS=()
PORTS=()
CRONS=()
CONTAINERS=()
STARTUPS=()

command_exists() { command -v "$1" >/dev/null 2>&1; }
clean() { printf '%s' "${1:-}" | tr '\t\r\n' ' ' | tr -s ' '; }
shorten() { local s="${1:-}" n="${2:-70}"; ((${#s}>n)) && printf '%s…' "${s:0:n-1}" || printf '%s' "$s"; }
add_unique() {
  local arr_name="$1" value="$2" item
  eval 'for item in "${'"$arr_name"'[@]:-}"; do [[ "$item" == "$value" ]] && return 0; done'
  eval "$arr_name+=(\"\$value\")"
}

banner() {
  clear 2>/dev/null || true
  printf '%s%s' "$C" "$BD"
  cat <<'BANNER'
╔══════════════════════════════════════════════════════════════╗
║              VPN / PROXY / TUNNEL SCANNER LITE              ║
╚══════════════════════════════════════════════════════════════╝
BANNER
  printf '%sVersion:%s %s   %sMode:%s Fast read-only scan\n' "$BD" "$X" "$VERSION" "$BD" "$X"
  printf '%sHost:%s %s   %sUser:%s %s\n\n' "$BD" "$X" "$(hostname 2>/dev/null || echo unknown)" "$BD" "$X" "$(id -un 2>/dev/null || echo unknown)"
}

step() { printf '%s▶%s %s\n' "$C" "$X" "$1"; }
found() { printf '%s✔%s %s\n' "$G" "$X" "$1"; }
none() { printf '%s✘%s %s\n' "$R" "$X" "$1"; }

scan_systemd() {
  command_exists systemctl || return 0
  local unit state enabled pid user execp file desc
  while IFS= read -r unit; do
    [[ -n "$unit" ]] || continue
    desc=$(systemctl show "$unit" -p Description --value 2>/dev/null || true)
    file=$(systemctl show "$unit" -p FragmentPath --value 2>/dev/null || true)
    execp=$(systemctl show "$unit" -p ExecStart --value 2>/dev/null || true)
    if printf '%s\n' "$unit $desc $file $execp" | grep -Eqi "$SIG_REGEX"; then
      state=$(systemctl is-active "$unit" 2>/dev/null || true)
      enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
      pid=$(systemctl show "$unit" -p MainPID --value 2>/dev/null || true)
      [[ "$pid" =~ ^[1-9][0-9]*$ ]] || pid="-"
      user="-"
      [[ "$pid" != "-" ]] && user=$(ps -p "$pid" -o user= 2>/dev/null | xargs || true)
      add_unique SERVICES "$(clean "$unit|$state|$enabled|$pid|${user:--}|${file:--}")"
    fi
  done < <({ systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null; systemctl list-units --type=service --all --no-legend --no-pager 2>/dev/null; } | awk '{print $1}' | sort -u)
}

scan_processes() {
  local pid user etime cmd exe ports
  ps -eo pid=,user=,etime=,args= 2>/dev/null | while read -r pid user etime cmd; do
    [[ -n "$cmd" ]] || continue
    [[ "$cmd" == *"vpn-scanner.sh"* ]] && continue
    printf '%s\n' "$cmd" | grep -Eqi "$SIG_REGEX" || continue
    exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || command -v "${cmd%% *}" 2>/dev/null || true)
    ports=$(pid_ports "$pid")
    add_unique PROCESSES "$(clean "$pid|$user|$etime|${exe:--}|${ports:--}|$cmd")"
  done
}

socket_snapshot() {
  if command_exists ss; then
    ss -H -lntup 2>/dev/null > "$TMP_DIR/sockets" || ss -H -lntu 2>/dev/null > "$TMP_DIR/sockets" || true
    echo ss
  elif command_exists netstat; then
    netstat -lntup 2>/dev/null > "$TMP_DIR/sockets" || netstat -lntu 2>/dev/null > "$TMP_DIR/sockets" || true
    echo netstat
  elif command_exists lsof; then
    { lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null; lsof -nP -iUDP 2>/dev/null; } > "$TMP_DIR/sockets" || true
    echo lsof
  else
    : > "$TMP_DIR/sockets"
    echo none
  fi
}

pid_ports() {
  local pid="$1" out=""
  [[ -s "$TMP_DIR/sockets" ]] || { echo "-"; return; }
  if command_exists ss; then
    out=$(grep -E "pid=$pid([,)]|$)" "$TMP_DIR/sockets" 2>/dev/null | awk '{print $1":"$5}' | sort -u | paste -sd, -)
  elif command_exists netstat; then
    out=$(grep -E "[[:space:]]$pid/" "$TMP_DIR/sockets" 2>/dev/null | awk '{print $1":"$4}' | sort -u | paste -sd, -)
  elif command_exists lsof; then
    out=$(awk -v p="$pid" '$2==p {print $8":"$9}' "$TMP_DIR/sockets" 2>/dev/null | sort -u | paste -sd, -)
  fi
  echo "${out:--}"
}

scan_ports() {
  local line
  [[ -s "$TMP_DIR/sockets" ]] || return 0
  while IFS= read -r line; do
    printf '%s\n' "$line" | grep -Eqi "$SIG_REGEX" || continue
    add_unique PORTS "$(clean "$line")"
  done < "$TMP_DIR/sockets"
}

scan_binaries() {
  local dir file
  for dir in "${BIN_DIRS[@]}"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r -d '' file; do
      printf '%s\n' "$file" | grep -Eqi "$SIG_REGEX" || continue
      add_unique BINARIES "$(readlink -f "$file" 2>/dev/null || echo "$file")"
    done < <(find "$dir" -maxdepth 3 \( -type f -o -type l \) -perm /111 -print0 2>/dev/null)
  done
}

scan_configs() {
  local dir file
  for dir in "${CFG_DIRS[@]}"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r -d '' file; do
      if printf '%s\n' "$file" | grep -Eqi "$SIG_REGEX"; then
        add_unique CONFIGS "$file"
        continue
      fi
      [[ -r "$file" ]] || continue
      [[ $(stat -c '%s' "$file" 2>/dev/null || echo 9999999) -le 2097152 ]] || continue
      grep -Eqi -m 1 "$SIG_REGEX" "$file" 2>/dev/null && add_unique CONFIGS "$file"
    done < <(find "$dir" -maxdepth 4 -type f \( -iname '*.conf' -o -iname '*.config' -o -iname '*.cfg' -o -iname '*.json' -o -iname '*.yaml' -o -iname '*.yml' -o -iname '*.toml' -o -iname '*.service' -o -iname '*.ini' \) -print0 2>/dev/null)
  done
}

scan_cron_startup() {
  local file line
  for file in /etc/crontab /etc/rc.local /etc/rc.d/rc.local; do
    [[ -r "$file" ]] || continue
    while IFS= read -r line; do
      printf '%s\n' "$line" | grep -Eqi "$SIG_REGEX" || continue
      case "$file" in
        *cron*) add_unique CRONS "$(clean "$file|$line")" ;;
        *) add_unique STARTUPS "$(clean "$file|$line")" ;;
      esac
    done < "$file"
  done

  for file in /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/init.d/*; do
    [[ -r "$file" && -f "$file" ]] || continue
    while IFS= read -r line; do
      printf '%s\n' "$line" | grep -Eqi "$SIG_REGEX" || continue
      case "$file" in
        */init.d/*) add_unique STARTUPS "$(clean "$file|$line")" ;;
        *) add_unique CRONS "$(clean "$file|$line")" ;;
      esac
    done < "$file"
  done
}

scan_containers() {
  local runtime line
  for runtime in docker podman; do
    command_exists "$runtime" || continue
    while IFS= read -r line; do
      printf '%s\n' "$line" | grep -Eqi "$SIG_REGEX" || continue
      add_unique CONTAINERS "$(clean "$runtime|$line")"
    done < <("$runtime" ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null || true)
  done
}

print_array() {
  local title="$1" arr_name="$2" count i=0 item
  eval 'count=${#'"$arr_name"'[@]}'
  printf '\n%s%s%s (%s)\n' "$BD" "$title" "$X" "$count"
  if ((count==0)); then none "No matching item found"; return; fi
  eval 'for item in "${'"$arr_name"'[@]}"; do
    printf "  %s✔%s %s\n" "$G" "$X" "$(shorten "$item" 150)"
    i=$((i+1)); ((i>=100)) && break
  done'
}

summary() {
  local installed running open startup files risk score elapsed
  installed=$((${#SERVICES[@]} + ${#BINARIES[@]} + ${#CONFIGS[@]} + ${#CONTAINERS[@]}))
  running=${#PROCESSES[@]}
  open=${#PORTS[@]}
  startup=$((${#CRONS[@]} + ${#STARTUPS[@]}))
  files=$((${#BINARIES[@]} + ${#CONFIGS[@]}))
  score=$((running*15 + open*8 + startup*10 + installed*2))
  if ((score>=90)); then risk="CRITICAL"; rc="$R$BD"
  elif ((score>=50)); then risk="HIGH"; rc="$R"
  elif ((score>=15)); then risk="MEDIUM"; rc="$Y"
  else risk="LOW"; rc="$G"; fi
  elapsed=$(($(date +%s)-START_TIME))

  printf '\n%s╔════════════════════ FINAL SUMMARY ════════════════════╗%s\n' "$C$BD" "$X"
  printf '  %-34s %s\n' "Installed indicators:" "$installed"
  printf '  %-34s %s\n' "Running matching processes:" "$running"
  printf '  %-34s %s\n' "Related listening ports:" "$open"
  printf '  %-34s %s\n' "Startup persistence findings:" "$startup"
  printf '  %-34s %s\n' "Binary/config findings:" "$files"
  printf '  %-34s %b%s%b\n' "Risk level:" "$rc" "$risk" "$X"
  printf '  %-34s %ss\n' "Scan duration:" "$elapsed"
  printf '%s╚════════════════════════════════════════════════════════╝%s\n' "$C$BD" "$X"
}

main() {
  banner
  step "Collecting listening sockets"
  SOCKET_SOURCE=$(socket_snapshot)
  found "Socket source: $SOCKET_SOURCE"

  step "Checking systemd services"
  scan_systemd
  found "Systemd scan completed"

  step "Checking running processes"
  scan_processes
  found "Process scan completed"

  step "Checking important binary paths"
  scan_binaries
  found "Binary scan completed"

  step "Checking important configuration paths"
  scan_configs
  found "Configuration scan completed"

  step "Checking listening ports"
  scan_ports
  found "Port scan completed"

  step "Checking cron and startup scripts"
  scan_cron_startup
  found "Startup scan completed"

  step "Checking Docker and Podman"
  scan_containers
  found "Container scan completed"

  print_array "Systemd services" SERVICES
  print_array "Running processes" PROCESSES
  print_array "Binaries" BINARIES
  print_array "Configuration files" CONFIGS
  print_array "Listening ports" PORTS
  print_array "Cron jobs" CRONS
  print_array "Startup scripts" STARTUPS
  print_array "Containers" CONTAINERS
  summary
}

main "$@"
