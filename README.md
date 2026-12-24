# FortiVPN (`forti-vpn-panel`)

Unofficial Omarchy bar widget for Fortinet SSL-VPN backed by NetworkManager (`networkmanager-openconnect` with `protocol=fortinet`). Not affiliated with or endorsed by Fortinet.

![FortiVPN panel preview](preview.png)

## Features

- Live VPN status indicator in the Omarchy bar with virtual IP, DNS suffix, gateway, interface, IPv6, DNS, routes, duration, and tunnel traffic counters.
- Create, edit, and remove NetworkManager Fortinet SSL-VPN (`openconnect`, `protocol=fortinet`) profiles directly from the panel.
- Explicit SHA-256 server certificate pinning (`trusted-cert`): inspect a gateway's TLS certificate fingerprint, subject, issuer, and expiry before choosing to pin it.
- Interactive Password and OTP / 2FA sign-in via `openconnect --protocol=fortinet --authenticate` over a PTY, with clean cancellation (`Cancel`, `Esc`, closing the panel, or toggling the header switch).
- Passwordless Browser SSO (SAML / Microsoft 365 / Entra ID) login: opens your system browser on `/remote/saml/start?redirect=1`, captures the local `127.0.0.1:8020` redirect, exchanges `SVPNCOOKIE`, and passes it to NetworkManager in memory via `passwd-file /dev/fd/...`.
- Full keyboard navigation (`Arrow` keys, `Return`, `Esc`, `Tab` between panels) and `ShellIpc` actions (`open`, `close`, `toggle`, `refresh`, `connectVpn`, `disconnectVpn`, `status`, `addForm`).
- English and Italian translations (`i18n/en.json`, `i18n/it.json`), live-following Omarchy's language and theme.

## Requirements

- [Omarchy](https://omarchy.org) desktop shell (`Quickshell`)
- `NetworkManager` (`nmcli`)
- `networkmanager-openconnect` (official Arch `extra` repository — pulls in `openconnect`; no AUR packages required)
- Python 3, used only to run the bundled `fortivpn-ctl.py` helper

## Installation

1. Install the Fortinet SSL-VPN backend packages on Arch / Omarchy:

```sh
yay -S --needed networkmanager networkmanager-openconnect
```

2. Add and enable the plugin in Omarchy:

```sh
omarchy plugin add https://github.com/gbordiga/fortivpn --enable
omarchy bar put io.github.gbordiga.forti-vpn-panel --section right
```

## Usage

- **Left click**: open or close the panel
- **Right click**: connect (single profile) or disconnect / cancel active login
- **Middle click**: refresh VPN status
- **Polling**: checks NetworkManager status every `refreshIntervalSec` seconds (default `15`, minimum `5`), and every `2` seconds while the panel is open or connecting.

## Removal

```sh
omarchy plugin remove io.github.gbordiga.forti-vpn-panel
```

Removing the plugin does not delete your NetworkManager VPN connections.

## Security Notes

- This plugin does not require sudo and does not use pkexec or any privilege-elevation wrapper; NetworkManager handles VPN interface and routing privileges via polkit.
- VPN passwords, OTP codes, and SAML session cookies are passed only over a PTY or in-memory `/dev/fd/...` pipe and are never placed in command-line arguments, disk files, JSON output, or logs.
- Server certificates are never auto-trusted: optional pinning uses the exact 64-character SHA-256 certificate digest after explicit user confirmation, verified against OpenConnect's `pin-sha256` SPKI pin.

## Maintenance

Provided as-is on a best-effort basis. Tested with `networkmanager-openconnect 1.2.10` and `openconnect 9.21`; PRs and forks are welcome.

## License

MIT — see [LICENSE](LICENSE).
