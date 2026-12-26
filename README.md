# FortiVPN (`forti-vpn-panel`)

Unofficial Omarchy bar widget for Fortinet SSL-VPN backed by NetworkManager (`networkmanager-openconnect` with `protocol=fortinet`). Not affiliated with or endorsed by Fortinet.

![FortiVPN panel preview](preview.png)

## Features

- Live VPN status indicator in the Omarchy bar with virtual IP, DNS suffix, gateway, interface, IPv6, DNS, routes, duration, and tunnel traffic counters.
- Create, edit, and remove NetworkManager Fortinet SSL-VPN (`openconnect`, `protocol=fortinet`) profiles directly from the panel.
- Explicit SHA-256 server certificate pinning (`trusted-cert`): inspect a gateway's TLS certificate fingerprint, subject, issuer, and expiry before choosing to pin it.
- Interactive Password and OTP / 2FA sign-in via `openconnect --protocol=fortinet --authenticate` over a PTY, with clean cancellation (`Cancel`, `Esc`, closing the panel, or toggling the header switch).
- Browser SSO (SAML / Microsoft 365 / Entra ID) opens your system browser for sign-in. Select the matching number in the FortiVPN panel to finish connecting.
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
- **Browser SSO**: FortiVPN reopens after sign-in. Select the number shown on the FortiVPN page in your browser. Use **Cancel** or **Esc** in the panel to stop the pending sign-in.
- **Split DNS**: In the connection form, set DNS domains such as `~office.example.test` and an optional IPv4 DNS priority. A leading `~` routes that domain to the VPN resolver without appending it to short hostnames.
- **Polling**: checks NetworkManager status every `refreshIntervalSec` seconds (default `15`, minimum `5`), and every `2` seconds while the panel is open or connecting.

## Removal

```sh
omarchy plugin remove io.github.gbordiga.forti-vpn-panel
```

Removing the plugin does not delete your NetworkManager VPN connections.

## Security Notes

- This plugin does not require sudo and does not use pkexec or any privilege-elevation wrapper; NetworkManager handles VPN interface and routing privileges via polkit.
- Browser SSO uses a short-lived cookie on `127.0.0.1:8020` to bind the gateway callback to the browser. The browser and the panel show the same number. Only selecting that number in the panel approves the callback and allows FortiVPN to exchange it for a VPN session cookie.
- The helper passes credentials to OpenConnect over a PTY and to NetworkManager over an in-memory pipe. It keeps passwords, OTP codes, and SAML session cookies out of command-line arguments, disk files, JSON output, and logs.
- Server certificates are never auto-trusted: optional pinning uses the exact 64-character SHA-256 certificate digest after explicit user confirmation, verified against OpenConnect's `pin-sha256` SPKI pin.

## Maintenance

Provided as-is on a best-effort basis. Tested with `networkmanager-openconnect 1.2.10` and `openconnect 9.21`; PRs and forks are welcome.

## License

MIT — see [LICENSE](LICENSE).
