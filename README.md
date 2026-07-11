# VPN Scanner

A fast, read-only Bash utility for detecting common VPN, proxy, tunnel, relay, and filtering-bypass indicators on Linux servers.

## Features

- Interactive management menu
- Fast systemd, process, binary, config, port, cron, and container scan
- Clean colored output and risk summary
- Optional plain-text report export
- Works with Bash 4+ and requires no extra packages
- Supports Ubuntu, Debian, CentOS, AlmaLinux, Rocky Linux, RHEL, Fedora, and Oracle Linux

## Run

Run directly from GitHub:

```bash
curl -fsSLO https://raw.githubusercontent.com/amirpooya784/vpn-scanner.sh/main/vpn-scanner.sh && sudo bash vpn-scanner.sh
```

Replace `USERNAME` with your GitHub username.

Run a non-interactive scan:

```bash
curl -fsSLO https://raw.githubusercontent.com/amirpooya784/vpn-scanner.sh/main/vpn-scanner.sh && sudo bash vpn-scanner.sh --scan
```

## Local Installation

```bash
curl -fsSL https://raw.githubusercontent.com/amirpooya784/vpn-scanner.sh/main/vpn-scanner.sh -o vpn-scanner.sh
chmod +x vpn-scanner.sh
sudo ./vpn-scanner.sh
```

## Important

This tool reports indicators only. A match does not automatically mean that a service is malicious or unauthorized. Review every finding before taking action.

## License

MIT
