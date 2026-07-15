#!/usr/bin/env bash
# VPN / Proxy / Tunnel Evidence Scanner
# Version: 1.0
# Author: Amir Hossein Pouya
# GitHub: https://github.com/amirpooya784

set -u
set -o pipefail
shopt -s nocasematch
IFS=$'\n\t'

VERSION="1.0"
AUTHOR="Amir Hossein Pouya"
GITHUB="https://github.com/amirpooya784"
START_TIME=$(date +%s)
MAX_RESULTS_PER_SECTION=120

if [[ -t 1 && "${NO_COLOR:-0}" != "1" ]]; then
  RED=$'\033[31m'
  GREEN=$'\033[32m'
  YELLOW=$'\033[33m'
  BLUE=$'\033[34m'
  CYAN=$'\033[36m'
  MAGENTA=$'\033[35m'
  BOLD=$'\033[1m'
  DIM=$'\033[2m'
  RESET=$'\033[0m'
else
  RED=""; GREEN=""; YELLOW=""; BLUE=""; CYAN=""; MAGENTA=""
  BOLD=""; DIM=""; RESET=""
fi

TMP_DIR=$(mktemp -d -t vpn-scanner.XXXXXX 2>/dev/null || true)
if [[ -z "$TMP_DIR" || ! -d "$TMP_DIR" ]]; then
  printf 'Unable to create a temporary directory.\n' >&2
  exit 1
fi
trap 'rm -rf "$TMP_DIR" >/dev/null 2>&1 || true' EXIT INT TERM HUP

CATEGORIES=(
  active_services inactive_services active_processes active_network
  installed_binaries config_evidence installed_packages active_containers
  inactive_containers persistence history installer_artifacts package_logs journal_evidence
)

for category in "${CATEGORIES[@]}"; do
  : > "$TMP_DIR/$category"
done

# Deliberately specific names. Generic words such as "proxy", "vpn", "tunnel",
# "server", "client", "outline", and "naive" are not used by themselves.
TOOL_TOKEN_REGEX='(^|[^[:alnum:]_])(xray|xrayr|v2ray|v2ray-core|sing-box|singbox|x-ui|3x-ui|s-ui|soga|remnawave|marzban|hiddify|hiddify-manager|wireguard|wg-easy|boringtun|wg-quick|openvpn|hysteria|hysteria2|tuic|trojan-go|trojan|shadowsocks-libev|shadowsocks-rust|ss-server|ss-local|ssserver|sslocal|gost|brook|naiveproxy|cloak|softether|vpnserver|strongswan|swanctl|charon|libreswan|pluto|openconnect|openfortivpn|ocserv|pptpd|xl2tpd|badvpn|udp2raw|kcptun|frps|frpc|chisel|zerotier-one|zerotier|tailscaled|tailscale|nebula|outline-ss-server|shadowbox|mtg|mtproto-proxy|mtproxy|mieru|juicity|cloudflared|warp-svc|warp-cli|rathole|shadow-tls|shadowtls|wireproxy|amnezia|amneziawg|headscale|netmaker|netclient|netbird|netbird-mgmt|netbird-signal|easytier-core|easytier-cli|tincd|tinc|innernet|wesher|wstunnel|sshuttle|autossh|ngrok|zrok|inlets|ligolo-proxy|ligolo-agent|n2n-edge|supernode|anytls-server|anytls-client|dnstt|slipstream|heyp|nps|npc|iodine|sstp-client|sstpc|ipsec)([^[:alnum:]_]|$)'

BASENAME_REGEX='^(xray|xrayr|v2ray|sing-box|singbox|x-ui|3x-ui|s-ui|soga|remnawave|marzban|hiddify|hiddify-manager|wg|wg-quick|wg-easy|boringtun|openvpn|hysteria|hysteria2|tuic|trojan-go|trojan|ss-server|ss-local|ssserver|sslocal|gost|brook|naiveproxy|ck-server|ck-client|vpnserver|vpncmd|swanctl|charon|pluto|openconnect|openfortivpn|ocserv|pptpd|xl2tpd|udp2raw|kcptun|frps|frpc|chisel|zerotier-one|zerotier-cli|tailscaled|tailscale|nebula|outline-ss-server|shadowbox|mtg|mtproto-proxy|mtproxy|mieru|juicity|cloudflared|warp-svc|warp-cli|rathole|shadow-tls|shadowtls|wireproxy|amnezia|amneziawg-go|headscale|netmaker|netclient|netbird|netbird-mgmt|netbird-signal|easytier-core|easytier-cli|tincd|tinc|innernet|wesher|wstunnel|sshuttle|autossh|ngrok|zrok|inlets|ligolo-proxy|ligolo-agent|n2n-edge|supernode|anytls-server|anytls-client|dnstt-server|dnstt-client|slipstream-server|slipstream-client|heyp|nps|npc|iodined|iodine|sstpc)$'

PACKAGE_REGEX='^(xray|v2ray|v2ray-core|sing-box|singbox|wireguard|wireguard-tools|openvpn|openvpn3|strongswan|libreswan|openconnect|openfortivpn|ocserv|pptpd|xl2tpd|shadowsocks-libev|shadowsocks-rust|tailscale|zerotier-one|cloudflared|hysteria|hysteria2|trojan|trojan-go|gost|brook|nebula|headscale|iodine|sstp-client)$'

KNOWN_INSTALLER_REGEX='(XTLS/Xray-install|233boy/v2ray|mack-a/v2ray-agent|MHSanaei/3x-ui|sprov065/x-ui|alireza0/x-ui|vaxilu/x-ui|MarzbanDevelopers/Marzban|hiddify/Hiddify-Manager|angristan/openvpn-install|Nyr/openvpn-install|Nyr/wireguard-install|P3TERX/warp\.sh|fscarmen/warp|tailscale\.com/install|install\.zerotier\.com|get\.outline\.org|Jrohy/trojan|tcpioneer/udp2raw|wangyu-/udp2raw|apernet/hysteria|EAimTY/tuic|SagerNet/sing-box|eooce/Sing-box|cloudflare/cloudflared|WireGuard/wireguard-tools)'

KNOWN_CONFIG_PATHS=(
  /etc/xray /usr/local/etc/xray /opt/xray
  /etc/v2ray /usr/local/etc/v2ray /opt/v2ray
  /etc/sing-box /usr/local/etc/sing-box /opt/sing-box
  /etc/x-ui /usr/local/x-ui /opt/x-ui /opt/3x-ui
  /opt/marzban /var/lib/marzban /etc/marzban
  /opt/hiddify-manager /opt/hiddify-config /etc/hiddify
  /etc/wireguard /usr/local/etc/wireguard
  /etc/openvpn /usr/local/etc/openvpn
  /etc/ipsec.conf /etc/ipsec.secrets /etc/strongswan.conf /etc/strongswan.d
  /etc/swanctl /etc/libreswan /etc/ocserv /etc/xl2tpd
  /etc/hysteria /usr/local/etc/hysteria /opt/hysteria
  /etc/tuic /usr/local/etc/tuic /opt/tuic
  /etc/trojan /usr/local/etc/trojan /opt/trojan
  /etc/shadowsocks-libev /etc/shadowsocks-rust /etc/shadowsocks
  /etc/gost /usr/local/etc/gost /opt/gost
  /etc/zerotier-one /var/lib/zerotier-one
  /etc/tailscale /var/lib/tailscale
  /etc/nebula /usr/local/etc/nebula
  /etc/cloudflared /root/.cloudflared
  /etc/wireproxy /usr/local/etc/wireproxy
  /etc/headscale /var/lib/headscale
  /etc/netmaker /etc/netclient /var/lib/netclient
  /etc/netbird /var/lib/netbird /etc/easytier /var/lib/easytier
  /etc/tinc /var/lib/tinc /etc/innernet
  /etc/remnawave /opt/remnawave /etc/s-ui /usr/local/s-ui /etc/xrayr /etc/soga
  /etc/dnstt /etc/iodine
)

command_exists() {
  command -v "$1" >/dev/null 2>&1
}

clean_line() {
  printf '%s' "${1:-}" | tr '\t\r\n' ' ' | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//'
}

shorten() {
  local value="${1:-}" limit="${2:-180}"
  if ((${#value} > limit)); then
    printf '%s...' "${value:0:limit-3}"
  else
    printf '%s' "$value"
  fi
}

record() {
  local category="$1" value
  value=$(clean_line "$2")
  [[ -n "$value" ]] || return 0
  if ! grep -Fqx -- "$value" "$TMP_DIR/$category" 2>/dev/null; then
    printf '%s\n' "$value" >> "$TMP_DIR/$category"
  fi
}

count_records() {
  local file="$TMP_DIR/$1"
  [[ -s "$file" ]] && awk 'END {print NR}' "$file" || printf '0'
}

matches_tool() {
  [[ "$1" =~ $TOOL_TOKEN_REGEX ]]
}

is_scanner_line() {
  case "$1" in
    *vpn-scanner.sh*|*amirpooya784/vpn-scanner.sh*|*"VPN / Proxy / Tunnel Evidence Scanner"*) return 0 ;;
    *) return 1 ;;
  esac
}

banner() {
  clear 2>/dev/null || true
  printf '%s%s' "$CYAN" "$BOLD"
  cat <<'BANNER'
╔══════════════════════════════════════════════════════════════════════╗
║                 VPN / PROXY / TUNNEL SCANNER                       ║
║              Active Services + Historical Evidence                 ║
╠══════════════════════════════════════════════════════════════════════╣
║  Version : 1.0                                                      ║
║  Author  : Amir Hossein Pouya                                      ║
║  GitHub  : https://github.com/amirpooya784                         ║
╚══════════════════════════════════════════════════════════════════════╝
BANNER
  printf '%s' "$RESET"
  printf '%sHost:%s %s\n' "$BOLD" "$RESET" "$(hostname 2>/dev/null || printf 'unknown')"
  printf '%sUser:%s %s (UID %s)\n' "$BOLD" "$RESET" "$(id -un 2>/dev/null || printf 'unknown')" "$(id -u 2>/dev/null || printf '?')"
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    printf '%sVisibility:%s Full system scan\n\n' "$BOLD" "$RESET"
  else
    printf '%sVisibility:%s User-level scan; unreadable root-owned evidence is skipped\n\n' "$BOLD" "$RESET"
  fi
}

step() {
  printf '%s▶%s %s\n' "$CYAN" "$RESET" "$1"
}

done_step() {
  printf '%s✔%s %s\n' "$GREEN" "$RESET" "$1"
}

socket_snapshot() {
  if command_exists ss; then
    ss -H -lntup 2>/dev/null > "$TMP_DIR/sockets" || ss -H -lntu 2>/dev/null > "$TMP_DIR/sockets" || true
    printf 'ss'
  elif command_exists netstat; then
    netstat -lntup 2>/dev/null > "$TMP_DIR/sockets" || netstat -lntu 2>/dev/null > "$TMP_DIR/sockets" || true
    printf 'netstat'
  elif command_exists lsof; then
    { lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null; lsof -nP -iUDP 2>/dev/null; } > "$TMP_DIR/sockets" || true
    printf 'lsof'
  else
    : > "$TMP_DIR/sockets"
    printf 'none'
  fi
}

pid_ports() {
  local pid="$1" result=""
  [[ -s "$TMP_DIR/sockets" ]] || { printf '-'; return 0; }

  if command_exists ss; then
    result=$(grep -E "pid=$pid([,)]|$)" "$TMP_DIR/sockets" 2>/dev/null | awk '{print $1 ":" $5}' | sort -u | paste -sd, -)
  elif command_exists netstat; then
    result=$(grep -E "[[:space:]]$pid/" "$TMP_DIR/sockets" 2>/dev/null | awk '{print $1 ":" $4}' | sort -u | paste -sd, -)
  elif command_exists lsof; then
    result=$(awk -v p="$pid" '$2 == p {print $8 ":" $9}' "$TMP_DIR/sockets" 2>/dev/null | sort -u | paste -sd, -)
  fi

  printf '%s' "${result:--}"
}

scan_systemd_scope() {
  local scope="$1" prefix=()
  local unit enabled active pid fragment exec_start blob source_label

  [[ "$scope" == "user" ]] && prefix=(--user)
  source_label="$scope"

  command_exists systemctl || return 0

  {
    systemctl "${prefix[@]}" list-unit-files --type=service --no-legend --no-pager 2>/dev/null || true
    systemctl "${prefix[@]}" list-units --type=service --all --no-legend --no-pager 2>/dev/null || true
  } | awk '{print $1}' | sed '/^$/d' | sort -u > "$TMP_DIR/systemd-$scope-units"

  while IFS= read -r unit; do
    [[ -n "$unit" ]] || continue
    fragment=$(systemctl "${prefix[@]}" show "$unit" -p FragmentPath --value 2>/dev/null || true)
    exec_start=$(systemctl "${prefix[@]}" show "$unit" -p ExecStart --value 2>/dev/null || true)
    blob="$unit $fragment $exec_start"
    matches_tool "$blob" || continue

    active=$(systemctl "${prefix[@]}" is-active "$unit" 2>/dev/null || true)
    enabled=$(systemctl "${prefix[@]}" is-enabled "$unit" 2>/dev/null || true)
    pid=$(systemctl "${prefix[@]}" show "$unit" -p MainPID --value 2>/dev/null || true)
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || pid="-"

    if [[ "$active" == "active" || "$active" == "activating" ]]; then
      record active_services "$source_label|$unit|active=$active|enabled=${enabled:-unknown}|pid=$pid|unit=${fragment:--}|exec=$(shorten "$exec_start" 220)"
    else
      record inactive_services "$source_label|$unit|active=${active:-unknown}|enabled=${enabled:-unknown}|unit=${fragment:--}|exec=$(shorten "$exec_start" 220)"
    fi
  done < "$TMP_DIR/systemd-$scope-units"
}

scan_systemd() {
  scan_systemd_scope system
  scan_systemd_scope user
}


scan_service_files() {
  local dir file name content
  local service_dirs=(/etc/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system)

  for dir in "${service_dirs[@]}"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r -d '' file; do
      name=${file##*/}
      content=$(head -c 262144 "$file" 2>/dev/null || true)
      if matches_tool "$name $content"; then
        if ! grep -Fq "|$name|" "$TMP_DIR/active_services" "$TMP_DIR/inactive_services" 2>/dev/null; then
          record inactive_services "service-file|$name|state=present-not-loaded|unit=$file|exec=$(shorten "$(printf '%s\n' "$content" | awk -F= '/^[[:space:]]*ExecStart[[:space:]]*=/{print $2; exit}')" 220)"
        fi
      fi
    done < <(find "$dir" -maxdepth 2 -type f -name '*.service' -print0 2>/dev/null)
  done
}

scan_processes() {
  local pid user etime comm args executable ports blob

  while IFS=' ' read -r pid user etime comm args; do
    [[ -n "${pid:-}" && -n "${comm:-}" ]] || continue
    blob="$comm ${args:-}"
    is_scanner_line "$blob" && continue
    case "$comm" in
      grep|egrep|fgrep|rg|ripgrep|awk|sed|find|locate|cat|head|tail|less|more|vim|vi|nano|ps|pgrep|journalctl) continue ;;
    esac
    if [[ "$comm" =~ ^(bash|sh|dash|zsh)$ ]] && [[ "${args:-}" =~ (grep|egrep|fgrep|rg|find|locate|cat|head|tail|sed|awk)[[:space:]] ]] && [[ ! "${args:-}" =~ $KNOWN_INSTALLER_REGEX ]]; then
      continue
    fi
    matches_tool "$blob" || continue

    executable=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
    [[ -n "$executable" ]] || executable=$(command -v "$comm" 2>/dev/null || true)
    ports=$(pid_ports "$pid")

    record active_processes "pid=$pid|user=$user|etime=$etime|binary=${executable:--}|ports=$ports|cmd=$(shorten "$blob" 260)"
  done < <(ps -eo pid=,user=,etime=,comm=,args= 2>/dev/null)
}

scan_active_network() {
  local line
  [[ -s "$TMP_DIR/sockets" ]] || return 0

  while IFS= read -r line; do
    is_scanner_line "$line" && continue
    matches_tool "$line" || continue
    record active_network "$(shorten "$line" 260)"
  done < "$TMP_DIR/sockets"

  if command_exists ip; then
    while IFS= read -r line; do
      [[ "$line" =~ (^|:\ )(wg[0-9A-Za-z_.-]*|tun[0-9A-Za-z_.-]*|tap[0-9A-Za-z_.-]*|tailscale[0-9A-Za-z_.-]*|zt[0-9A-Za-z_.-]*|ppp[0-9A-Za-z_.-]*|ipsec[0-9A-Za-z_.-]*)(:|@) ]] || continue
      record active_network "interface|$(shorten "$line" 240)"
    done < <(ip -o link show 2>/dev/null || true)
  fi
}

scan_binaries() {
  local dir file base
  local search_dirs=(/usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /opt)

  for dir in "${search_dirs[@]}"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r -d '' file; do
      base=${file##*/}
      [[ "$base" =~ $BASENAME_REGEX ]] || continue
      record installed_binaries "$(readlink -f "$file" 2>/dev/null || printf '%s' "$file")"
    done < <(find "$dir" -maxdepth 4 \( -type f -o -type l \) -perm /111 -print0 2>/dev/null)
  done
}

scan_known_configs() {
  local path kind file_count sample

  for path in "${KNOWN_CONFIG_PATHS[@]}"; do
    [[ -e "$path" ]] || continue

    if [[ -d "$path" ]]; then
      file_count=$(find "$path" -maxdepth 3 -type f 2>/dev/null | awk 'END {print NR+0}')
      sample=$(find "$path" -maxdepth 3 -type f 2>/dev/null | head -n 4 | paste -sd, -)
      record config_evidence "directory=$path|files=$file_count|sample=${sample:--}"
    else
      kind=$(file -b "$path" 2>/dev/null || printf 'file')
      record config_evidence "file=$path|type=$(shorten "$kind" 100)"
    fi
  done
}

scan_packages() {
  local package version line

  if command_exists dpkg-query; then
    while IFS=$'\t' read -r package version; do
      [[ "$package" =~ $PACKAGE_REGEX ]] || continue
      record installed_packages "dpkg|$package|${version:--}"
    done < <(dpkg-query -W -f='${binary:Package}\t${Version}\n' 2>/dev/null | sed 's/:.*\t/\t/' || true)
  fi

  if command_exists rpm; then
    while IFS= read -r line; do
      package=${line%%|*}
      version=${line#*|}
      [[ "$package" =~ $PACKAGE_REGEX ]] || continue
      record installed_packages "rpm|$package|$version"
    done < <(rpm -qa --qf '%{NAME}|%{VERSION}-%{RELEASE}\n' 2>/dev/null || true)
  fi

  if command_exists apk; then
    while IFS= read -r package; do
      [[ "$package" =~ $PACKAGE_REGEX ]] || continue
      version=$(apk info -e "$package" 2>/dev/null && apk info -v "$package" 2>/dev/null | head -n 1 || true)
      record installed_packages "apk|$package|${version:--}"
    done < <(apk info 2>/dev/null || true)
  fi

  if command_exists pacman; then
    while IFS= read -r package; do
      [[ "$package" =~ $PACKAGE_REGEX ]] || continue
      version=$(pacman -Q "$package" 2>/dev/null | awk '{print $2}' || true)
      record installed_packages "pacman|$package|${version:--}"
    done < <(pacman -Qq 2>/dev/null || true)
  fi
}

scan_containers() {
  local runtime line status category

  for runtime in docker podman; do
    command_exists "$runtime" || continue

    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      is_scanner_line "$line" && continue
      matches_tool "$line" || continue

      status=$(printf '%s' "$line" | awk -F'|' '{print $4}')
      case "$status" in
        Up*|running*|Running*) category=active_containers ;;
        *) category=inactive_containers ;;
      esac
      record "$category" "$runtime|$(shorten "$line" 260)"
    done < <("$runtime" ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Command}}' 2>/dev/null || true)
  done
}

scan_persistence_file() {
  local file="$1" source="$2" line line_no=0
  [[ -r "$file" && -f "$file" ]] || return 0

  while IFS= read -r line; do
    line_no=$((line_no + 1))
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    is_scanner_line "$line" && continue
    matches_tool "$line" || continue
    record persistence "$source|$file:$line_no|$(shorten "$line" 260)"
  done < "$file"
}

scan_persistence() {
  local file

  for file in /etc/crontab /etc/rc.local /etc/rc.d/rc.local; do
    scan_persistence_file "$file" system
  done

  for file in /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/init.d/*; do
    scan_persistence_file "$file" system
  done

  if command_exists crontab; then
    while IFS= read -r file; do
      [[ -n "$file" ]] || continue
      is_scanner_line "$file" && continue
      matches_tool "$file" || continue
      record persistence "current-user-crontab|$(shorten "$file" 260)"
    done < <(crontab -l 2>/dev/null || true)
  fi

  for file in "$HOME/.config/autostart"/*.desktop "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
    scan_persistence_file "$file" user
  done
}

history_line_is_relevant() {
  local line="$1" trimmed
  is_scanner_line "$line" && return 1
  trimmed=${line#${line%%[![:space:]]*}}

  if [[ "$line" =~ $KNOWN_INSTALLER_REGEX ]]; then
    return 0
  fi

  matches_tool "$line" || return 1

  case "$trimmed" in
    grep\ *|egrep\ *|fgrep\ *|rg\ *|ripgrep\ *|find\ *|locate\ *|cat\ *|head\ *|tail\ *|less\ *|more\ *|vim\ *|vi\ *|nano\ *|sed\ *|awk\ *)
      return 1
      ;;
  esac

  if [[ "$line" =~ (curl|wget|bash|sh|apt|apt-get|yum|dnf|apk|pacman|zypper|snap|flatpak|docker|podman|compose|systemctl|service|journalctl|git[[:space:]]+clone|pip|pip3|npm|chmod|chown|cp|mv|rm|install|uninstall|update|upgrade|run|start|stop|restart|enable|disable|status|up|down|show|config|generate|import|export) ]]; then
    return 0
  fi

  if [[ "$trimmed" =~ ^(xray|xrayr|v2ray|sing-box|singbox|x-ui|3x-ui|s-ui|wg|wg-quick|openvpn|hysteria|hysteria2|tuic|trojan|gost|brook|tailscale|zerotier-cli|cloudflared|warp-cli|wireproxy|headscale|netbird|easytier-cli|tinc|wstunnel|sshuttle|ngrok|zrok)[[:space:]] ]]; then
    return 0
  fi

  return 1
}

scan_history_file() {
  local file="$1" owner="$2" line line_no=0
  [[ -r "$file" && -f "$file" ]] || return 0

  while IFS= read -r line; do
    line_no=$((line_no + 1))
    [[ -n "$line" ]] || continue
    history_line_is_relevant "$line" || continue
    record history "user=$owner|$file:$line_no|$(shorten "$line" 300)"
  done < "$file"
}

scan_histories() {
  local home_dir owner file
  local history_names=(.bash_history .zsh_history .ash_history .local/share/fish/fish_history)
  local homes=(/root)

  if [[ -d /home ]]; then
    while IFS= read -r home_dir; do
      homes+=("$home_dir")
    done < <(find /home -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)
  fi

  [[ "$HOME" == /root || "$HOME" == /home/* ]] || homes+=("$HOME")

  for home_dir in "${homes[@]}"; do
    [[ -d "$home_dir" ]] || continue
    owner=$(stat -c '%U' "$home_dir" 2>/dev/null || basename "$home_dir")
    for file in "${history_names[@]}"; do
      scan_history_file "$home_dir/$file" "$owner"
    done
  done
}


scan_installer_artifacts() {
  local root file base size content list_file
  local roots=(/root /home /opt /usr/local/src)

  for root in "${roots[@]}"; do
    [[ -d "$root" ]] || continue
    list_file="$TMP_DIR/artifacts-$(printf '%s' "$root" | tr '/' '_')"
    : > "$list_file"

    if command_exists timeout; then
      timeout -k 1s 8s find "$root" -xdev -maxdepth 4 -type f \
        \( -iname '*xray*' -o -iname '*v2ray*' -o -iname '*sing-box*' -o -iname '*singbox*' \
        -o -iname '*wireguard*' -o -iname '*openvpn*' -o -iname '*hysteria*' -o -iname '*tuic*' \
        -o -iname '*trojan*' -o -iname '*shadowsocks*' -o -iname '*x-ui*' -o -iname '*3x-ui*' \
        -o -iname '*marzban*' -o -iname '*hiddify*' -o -iname '*tailscale*' -o -iname '*zerotier*' \
        -o -iname '*cloudflared*' -o -iname '*warp*' -o -iname '*gost*' -o -iname '*brook*' \
        -o -iname '*udp2raw*' -o -iname '*kcptun*' -o -iname '*chisel*' -o -iname '*wireproxy*' \
        -o -iname '*headscale*' -o -iname '*netmaker*' -o -iname '*netbird*' -o -iname '*easytier*' -o -iname '*tinc*' -o -iname '*wstunnel*' -o -iname '*sshuttle*' -o -iname '*ngrok*' -o -iname '*zrok*' -o -iname '*ligolo*' -o -iname '*remnawave*' -o -iname '*xrayr*' -o -iname '*dnstt*' -o -iname '*iodine*' \
        -o -iname 'install*.sh' -o -iname 'installer*.sh' -o -iname 'setup*.sh' \) \
        -print0 > "$list_file" 2>/dev/null || true
    else
      find "$root" -xdev -maxdepth 4 -type f \
        \( -iname '*xray*' -o -iname '*v2ray*' -o -iname '*sing-box*' -o -iname '*singbox*' \
        -o -iname '*wireguard*' -o -iname '*openvpn*' -o -iname '*hysteria*' -o -iname '*tuic*' \
        -o -iname '*trojan*' -o -iname '*shadowsocks*' -o -iname '*x-ui*' -o -iname '*3x-ui*' \
        -o -iname '*marzban*' -o -iname '*hiddify*' -o -iname '*tailscale*' -o -iname '*zerotier*' \
        -o -iname '*cloudflared*' -o -iname '*warp*' -o -iname '*gost*' -o -iname '*brook*' \
        -o -iname '*udp2raw*' -o -iname '*kcptun*' -o -iname '*chisel*' -o -iname '*wireproxy*' \
        -o -iname '*headscale*' -o -iname '*netmaker*' -o -iname '*netbird*' -o -iname '*easytier*' -o -iname '*tinc*' -o -iname '*wstunnel*' -o -iname '*sshuttle*' -o -iname '*ngrok*' -o -iname '*zrok*' -o -iname '*ligolo*' -o -iname '*remnawave*' -o -iname '*xrayr*' -o -iname '*dnstt*' -o -iname '*iodine*' \
        -o -iname 'install*.sh' -o -iname 'installer*.sh' -o -iname 'setup*.sh' \) \
        -print0 > "$list_file" 2>/dev/null || true
    fi

    while IFS= read -r -d '' file; do
      is_scanner_line "$file" && continue
      base=${file##*/}
      size=$(stat -c '%s' "$file" 2>/dev/null || printf '999999999')
      ((size <= 2097152)) || continue

      if matches_tool "$base $file"; then
        record installer_artifacts "named-artifact|$file|size=$size"
        continue
      fi

      [[ -r "$file" ]] || continue
      content=$(head -c 524288 "$file" 2>/dev/null || true)
      if matches_tool "$content" && [[ "$content" =~ (apt|apt-get|yum|dnf|apk|pacman|systemctl|docker|podman|curl|wget|install) ]]; then
        record installer_artifacts "installer-script|$file|size=$size"
      fi
    done < "$list_file"
  done
}

scan_package_log_file() {
  local file="$1" line
  [[ -r "$file" && -f "$file" ]] || return 0

  case "$file" in
    *.gz)
      command_exists zgrep || return 0
      while IFS= read -r line; do
        matches_tool "$line" || continue
        record package_logs "$file|$(shorten "$line" 300)"
      done < <(zgrep -Eai "$TOOL_TOKEN_REGEX" "$file" 2>/dev/null || true)
      ;;
    *)
      while IFS= read -r line; do
        matches_tool "$line" || continue
        record package_logs "$file|$(shorten "$line" 300)"
      done < <(grep -Eai "$TOOL_TOKEN_REGEX" "$file" 2>/dev/null || true)
      ;;
  esac
}

scan_package_logs() {
  local file
  for file in \
    /var/log/apt/history.log /var/log/apt/history.log.* \
    /var/log/dpkg.log /var/log/dpkg.log.* \
    /var/log/yum.log /var/log/yum.log.* \
    /var/log/dnf.log /var/log/dnf.log.* \
    /var/log/pacman.log /var/log/apk.log; do
    scan_package_log_file "$file"
  done
}

scan_journal() {
  local line
  command_exists journalctl || return 0

  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    is_scanner_line "$line" && continue
    matches_tool "$line" || continue
    record journal_evidence "$(shorten "$line" 320)"
  done < <(journalctl --no-pager -o short-iso -n 20000 2>/dev/null || true)
}

print_section() {
  local title="$1" category="$2" count shown=0 item
  count=$(count_records "$category")

  printf '\n%s%s%s (%s)\n' "$BOLD" "$title" "$RESET" "$count"
  printf '%s\n' "$(printf '%*s' "${#title}" '' | tr ' ' '-')"

  if ((count == 0)); then
    printf '  %s-%s No matching evidence found\n' "$DIM" "$RESET"
    return 0
  fi

  while IFS= read -r item; do
    printf '  %s✔%s %s\n' "$GREEN" "$RESET" "$item"
    shown=$((shown + 1))
    if ((shown >= MAX_RESULTS_PER_SECTION)); then
      if ((count > shown)); then
        printf '  %s... %s more result(s) omitted%s\n' "$YELLOW" "$((count - shown))" "$RESET"
      fi
      break
    fi
  done < "$TMP_DIR/$category"
}

summary() {
  local active_services active_processes active_network active_containers
  local inactive_services inactive_containers binaries configs packages persistence
  local history installer_artifacts package_logs journal historical active_total installed_total historical_total
  local verdict confidence elapsed

  active_services=$(count_records active_services)
  active_processes=$(count_records active_processes)
  active_network=$(count_records active_network)
  active_containers=$(count_records active_containers)

  inactive_services=$(count_records inactive_services)
  inactive_containers=$(count_records inactive_containers)
  binaries=$(count_records installed_binaries)
  configs=$(count_records config_evidence)
  packages=$(count_records installed_packages)
  persistence=$(count_records persistence)
  history=$(count_records history)
  installer_artifacts=$(count_records installer_artifacts)
  package_logs=$(count_records package_logs)
  journal=$(count_records journal_evidence)

  active_total=$((active_services + active_processes + active_network + active_containers))
  installed_total=$((inactive_services + inactive_containers + binaries + configs + packages + persistence))
  historical_total=$((history + installer_artifacts + package_logs + journal))

  if ((active_total > 0)); then
    verdict="ACTIVE VPN / PROXY / TUNNEL EVIDENCE FOUND"
    confidence="HIGH"
  elif ((installed_total > 0)); then
    verdict="INSTALLED OR DISABLED VPN / TUNNEL EVIDENCE FOUND"
    confidence="HIGH"
  elif ((historical_total > 0)); then
    verdict="HISTORICAL INSTALLATION OR EXECUTION EVIDENCE FOUND"
    confidence="MEDIUM"
  else
    verdict="NO MATCHING VPN / PROXY / TUNNEL EVIDENCE FOUND"
    confidence="LOW"
  fi

  elapsed=$(($(date +%s) - START_TIME))

  printf '\n%s%s╔════════════════════════ FINAL SUMMARY ════════════════════════╗%s\n' "$CYAN" "$BOLD" "$RESET"
  printf '  %-39s %s\n' 'Active services:' "$active_services"
  printf '  %-39s %s\n' 'Active matching processes:' "$active_processes"
  printf '  %-39s %s\n' 'Active network evidence:' "$active_network"
  printf '  %-39s %s\n' 'Active matching containers:' "$active_containers"
  printf '  %-39s %s\n' 'Inactive/disabled services:' "$inactive_services"
  printf '  %-39s %s\n' 'Inactive matching containers:' "$inactive_containers"
  printf '  %-39s %s\n' 'Installed binaries:' "$binaries"
  printf '  %-39s %s\n' 'Known configuration locations:' "$configs"
  printf '  %-39s %s\n' 'Installed packages:' "$packages"
  printf '  %-39s %s\n' 'Persistence findings:' "$persistence"
  printf '  %-39s %s\n' 'Shell history findings:' "$history"
  printf '  %-39s %s\n' 'Installer/download artifacts:' "$installer_artifacts"
  printf '  %-39s %s\n' 'Package-manager log findings:' "$package_logs"
  printf '  %-39s %s\n' 'Journal findings:' "$journal"
  printf '  %-39s %s\n' 'Scan duration:' "${elapsed}s"
  printf '\n  %sResult:%s %s\n' "$BOLD" "$RESET" "$verdict"
  printf '  %sConfidence:%s %s\n' "$BOLD" "$RESET" "$confidence"
  printf '%s%s╚════════════════════════════════════════════════════════════════╝%s\n' "$CYAN" "$BOLD" "$RESET"

  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    printf '%sNote:%s The scan completed without sudo. Root-owned histories, logs, sockets, or units may be unreadable.\n' "$YELLOW" "$RESET"
  fi
}

main() {
  local socket_source

  banner

  step "Collecting listening sockets and interfaces"
  socket_source=$(socket_snapshot)
  scan_active_network
  done_step "Network snapshot completed (source: $socket_source)"

  step "Checking active and inactive systemd services"
  scan_systemd
  done_step "Systemd scan completed"

  step "Checking standalone systemd service files"
  scan_service_files
  done_step "Service-file scan completed"

  step "Checking running processes"
  scan_processes
  done_step "Process scan completed"

  step "Checking exact VPN/tunnel binary names"
  scan_binaries
  done_step "Binary scan completed"

  step "Checking known configuration locations"
  scan_known_configs
  done_step "Configuration scan completed"

  step "Checking installed packages"
  scan_packages
  done_step "Package scan completed"

  step "Checking active and stopped containers"
  scan_containers
  done_step "Container scan completed"

  step "Checking cron, startup, and user persistence"
  scan_persistence
  done_step "Persistence scan completed"

  step "Checking shell histories for installation or execution commands"
  scan_histories
  done_step "History scan completed"

  step "Checking downloaded installer and setup artifacts"
  scan_installer_artifacts
  done_step "Installer artifact scan completed"

  step "Checking package-manager logs for previous installs or removals"
  scan_package_logs
  done_step "Package log scan completed"

  step "Checking recent system journal evidence"
  scan_journal
  done_step "Journal scan completed"

  print_section "Active systemd services" active_services
  print_section "Inactive or disabled systemd services" inactive_services
  print_section "Active matching processes" active_processes
  print_section "Active network evidence" active_network
  print_section "Installed matching binaries" installed_binaries
  print_section "Known configuration evidence" config_evidence
  print_section "Installed matching packages" installed_packages
  print_section "Active matching containers" active_containers
  print_section "Stopped or inactive matching containers" inactive_containers
  print_section "Cron and startup persistence" persistence
  print_section "Shell history evidence" history
  print_section "Downloaded installer and setup artifacts" installer_artifacts
  print_section "Package-manager historical evidence" package_logs
  print_section "System journal evidence" journal_evidence
  summary
}

main "$@"
