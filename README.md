# FortiVPN (`forti-vpn-panel`)

Unofficial Omarchy bar widget for Fortinet SSL-VPN backed by NetworkManager (`networkmanager-fortisslvpn`, `openfortivpn`, and `networkmanager-openconnect` for Browser SSO / SAML).

## Features

- Live VPN status indicator in the Omarchy bar with virtual IP, gateway, interface, DNS, routes, duration, and traffic counters.
- Create, edit, and remove NetworkManager `fortisslvpn` VPN profiles directly from the panel.
- Explicit SHA-256 server certificate pinning (`trusted-cert`): inspect a gateway's TLS certificate fingerprint, subject, issuer, and expiry before choosing to pin it.
- Interactive sign-in prompt for VPN password and OTP / 2FA codes via `nmcli --ask` over a PTY, with clean cancellation (`Cancel`, `Esc`, closing the panel, or toggling the header switch).
- Passwordless Browser SSO (SAML / Microsoft 365 / Entra ID) login via `networkmanager-openconnect` (`protocol=fortinet`): opens your browser on `/remote/saml/start?redirect=1`, captures the local `127.0.0.1:8020` redirect, exchanges `SVPNCOOKIE`, and passes it to NetworkManager in memory via `passwd-file /dev/fd/...`.
- English and Italian translations (`i18n/en.json`, `i18n/it.json`).

## Requirements

- [Omarchy](https://omarchy.org) desktop shell (`Quickshell`)
- `NetworkManager` (`nmcli`)
- For Password / OTP profiles: `openfortivpn` and `networkmanager-fortisslvpn` (AUR: `yay -S networkmanager-fortisslvpn`)
- For Browser SSO (SAML / M365) profiles: `networkmanager-openconnect` (`pacman -S networkmanager-openconnect`)

## Installation

1. Install the Fortinet SSL-VPN backend packages on Arch / Omarchy:

```sh
yay -S --needed networkmanager openfortivpn networkmanager-openconnect networkmanager-fortisslvpn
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
- VPN passwords and OTP codes are passed over a pseudo-TTY directly to `nmcli --ask` and are never placed in command-line arguments, JSON output, or logs.
- Server certificates are never auto-trusted: optional pinning uses `openfortivpn`'s exact 64-character SHA-256 `trusted-cert` digest after explicit user confirmation.

## License

MIT — see [LICENSE](LICENSE).
