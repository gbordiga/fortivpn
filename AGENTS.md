# AGENTS.md

Guidelines for making changes and cutting releases in this repository.

## Identity & Naming

- Plugin ID: `io.github.gbordiga.forti-vpn-panel` (permanent once listed on the Omarchy Plugin Marketplace — do not rename).
- Marketplace listing name: `forti-vpn-panel` (`manifest.json` -> `name`). Keep descriptions explicitly **unofficial** for Fortinet SSL-VPN (`networkmanager-openconnect`, `protocol=fortinet`).
- UI title: `FortiVPN` (`i18n/en.json`, `i18n/it.json`, and `manifest.json` -> `barWidget.displayName`).
- Default branch is `master`. Keep `master` working, because `omarchy plugin add` installs from `master` HEAD.

## Omarchy & QML Rules

- Keep `manifest.json`, `README.md`, `LICENSE`, and `preview.png` at the repository root. Never commit symlinks.
- Use qualified `Commons.Color.*` (`import qs.Commons as Commons`) for Qt 6.12 compatibility.
- Keep `pragma ComponentBehavior: Bound` in `Panel.qml` and declare `required property` on every `Repeater` delegate.
- Never launch a second `quickshell`/`qs` process or call restricted host internals (`pluginRegistry.*`, `serviceFor("omarchy.*")`).
- Keep `i18n/en.json` and `i18n/it.json` key sets identical, and keep `Model.errorKey()` mapped to translation keys for helper error messages.
- Use only dummy data (`vpn.example.test:443`, `office`, `10.8.0.12`, `ada`) in `preview.png` and tests.

## Security & Marketplace Scanner Rules

- Never place VPN passwords, OTP codes, or secrets in helper JSON output, command-line arguments, or logs.
- Never elevate privileges (no root wrappers, no `sudo`/`pkexec`). NetworkManager handles VPN privileges via polkit.
- Never auto-trust or silently pin server certificates: `trusted-cert` must always be an explicit 64-hex SHA-256 digest confirmed by the user.
- Never interpolate user/profile input into a shell; keep strict regex validation in `fortivpn-ctl.py`.
- Avoid pipe-to-shell downloads, unpinned remote builds, and bundled executable binaries.
- When documenting the lack of root privileges in `README.md`, keep exact negation wording (`does not require ...` or `does not use ...`) immediately before any privilege tool name so the marketplace scanner recognizes it as a negation.

## Verification

Always run:

```sh
python3 -m unittest discover -s tests
```

Tests must stay self-contained and pass on machines without `nmcli` or `networkmanager-openconnect` installed.

When working on an Omarchy machine, also run:

```sh
omarchy plugin validate "$PLUGIN_DIR"
/usr/lib/qt6/bin/qmllint -I "${OMARCHY_PATH:-/usr/share/omarchy}/shell" "$PLUGIN_DIR"/*.qml
omarchy-shell shell rescanPlugins && omarchy plugin list --json
```

## Releases

- Versioning follows SemVer in `manifest.json` (`"version"`). Do not maintain a separate `CHANGELOG.md`; put concise notes directly in the GitHub Release.
- For each release:
  1. Ensure `"version"` in `manifest.json` matches the release version.
  2. Commit and push to `master`; wait for `.github/workflows/test.yml` to pass.
  3. Create an annotated tag matching the manifest version (`git tag -a vX.Y.Z -m "forti-vpn-panel vX.Y.Z"`) and push it.
  4. Publish a GitHub Release `vX.Y.Z` with short bullet notes, including the tested `openconnect` / `networkmanager-openconnect` versions.
- Do not move a published `vX.Y.Z` tag.
- To submit or update the verified snapshot on `plugins.omarchy.org`, use the **Plugin verification** issue form on `omacom/omarchy-plugin-marketplace` with the exact full 40-character commit SHA.
