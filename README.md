# FortiVPN (`forti-vpn-panel`)

Unofficial Omarchy bar widget for Fortinet SSL-VPN backed by NetworkManager (`networkmanager-openconnect` with `protocol=fortinet`).

## Features

- Live VPN status indicator in the Omarchy bar with virtual IP, gateway, interface, DNS, routes, duration, and traffic counters.
- Create, edit, and remove NetworkManager Fortinet SSL-VPN (`openconnect`, `protocol=fortinet`) profiles directly from the panel.
- Explicit SHA-256 server certificate pinning (`trusted-cert`): inspect a gateway's TLS certificate fingerprint, subject, issuer, and expiry before choosing to pin it.
- Interactive Password and OTP / 2FA sign-in via `openconnect --protocol=fortinet --authenticate` over a PTY, with clean cancellation (`Cancel`, `Esc`, closing the panel, or toggling the header switch).
- Passwordless Browser SSO (SAML / Microsoft 365 / Entra ID) login: opens your browser on `/remote/saml/start?redirect=1`, captures the local `127.0.0.1:8020` redirect, exchanges `SVPNCOOKIE`, and passes it to NetworkManager in memory via `passwd-file /dev/fd/...`.
- English and Italian translations (`i18n/en.json`, `i18n/it.json`).

## Requirements

- [Omarchy](https://omarchy.org) desktop shell (`Quickshell`)
- `NetworkManager` (`nmcli`)
- `networkmanager-openconnect` (official Arch `extra` repository — pulls in `openconnect`; no AUR packages required)

## Installation

1. Install the Fortinet SSL-VPN backend packages on Arch / Omarchy:

```sh
yay -S --needed networkmanager networkmanager-openconnect
```

2. Add the plugin to Omarchy:

```sh
omarchy plugin add https://github.com/gbordiga/fortivpn
omarchy bar put io.github.gbordiga.forti-vpn-panel --section right
```

## Removal

```sh
omarchy plugin remove io.github.gbordiga.forti-vpn-panel
```

Removing the plugin does not delete your NetworkManager VPN connections.

## Security Notes

- This plugin does not require sudo and does not use pkexec or any privilege-elevation wrapper; NetworkManager handles VPN interface and routing privileges via polkit.
- VPN passwords, OTP codes, and SAML session cookies are passed only over a PTY or in-memory `/dev/fd/...` pipe and are never placed in command-line arguments, disk files, JSON output, or logs.
- Server certificates are never auto-trusted: optional pinning uses the exact 64-character SHA-256 certificate digest after explicit user confirmation.

## License

MIT — see [LICENSE](LICENSE).
