#!/usr/bin/env python3
"""Collect and manage Fortinet SSL-VPN state via NetworkManager (openconnect).

Wraps `nmcli` and `openconnect --protocol=fortinet` for
`org.freedesktop.NetworkManager.openconnect` connections (`protocol=fortinet`).
Supports both interactive Password/OTP authentication (`openconnect --authenticate`)
and passwordless Browser SSO / SAML (e.g. Microsoft 365 / Entra ID).
No elevated privileges are used; NetworkManager handles VPN privileges via polkit.
Passwords, OTP codes, and session cookies are never placed in JSON output, logs,
disk files, or CLI argv.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

NMCLI = "/usr/bin/nmcli"
OPENCONNECT = "/usr/bin/openconnect"
OPENSSL = "/usr/bin/openssl"
XDG_OPEN = "/usr/bin/xdg-open"
NM_OPENCONNECT_SERVICE = Path("/usr/lib/NetworkManager/VPN/nm-openconnect-service.name")
OPENCONNECT_SERVICE_TYPE = "org.freedesktop.NetworkManager.openconnect"
SAML_PORT = 8020

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_USER = re.compile(r"^[A-Za-z0-9._@+-]{0,64}$")
SAFE_REALM = re.compile(r"^[A-Za-z0-9._ -]{0,64}$")
SAFE_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
SAFE_ANSWER = re.compile(r"^[^\x00-\x08\x0b\x0c\x0e-\x1f]{0,128}$")
HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$"
)
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
SAFE_DEV = re.compile(r"^[A-Za-z0-9._-]{1,32}$")

MAX_TEXT = 160
MAX_PROFILES = 32
MAX_OUTPUT = 65536
CMD_TIMEOUT = 10
DISCONNECT_TIMEOUT = 20
LOGIN_TIMEOUT = 180
PROBE_TIMEOUT = 6


def find_binary(preferred, name):
    if preferred and os.path.isfile(preferred):
        return preferred
    return shutil.which(name) or ""


def strip_term(text):
    cleaned = ANSI.sub("", text or "")
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def clip(value, limit=MAX_TEXT):
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or ""))
    text = re.sub(r"<[^>]*>", "", text).replace("<", "").replace(">", "")
    text = re.sub(r"\s+", " ", text).strip()
    if limit and len(text) > limit:
        return text[: limit - 1].rstrip() + "…"
    return text


def valid_ipv4(value):
    if not IPV4.match(value or ""):
        return False
    return all(0 <= int(part) <= 255 for part in value.split("."))


def split_gateway(value):
    text = str(value or "").strip()
    if not text or text.startswith("[") or "/" in text or " " in text:
        return "", ""
    host, port = text, "443"
    if text.count(":") == 1:
        host, port = text.split(":", 1)
    elif ":" in text:
        return "", ""
    if not port.isdigit() or not (1 <= int(port) <= 65535):
        return "", ""
    if valid_ipv4(host) or HOSTNAME.match(host):
        return host, port
    return "", ""


def run_nmcli(args, timeout=CMD_TIMEOUT):
    binary = find_binary(NMCLI, "nmcli")
    if not binary:
        return 127, "", "NetworkManager (nmcli) is not installed"
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        proc = subprocess.run(
            [binary, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return 124, "", "nmcli timed out"
    except OSError as exc:
        return 127, "", clip(str(exc), 160)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def split_terse(line):
    """Split a `nmcli -t` colon-delimited line honoring `\\:` escapes."""
    fields = []
    buf = []
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    fields.append("".join(buf))
    return fields


def parse_vpn_data(raw):
    """Parse NetworkManager `vpn.data` comma-separated `k = v` string."""
    result = {}
    for item in str(raw or "").split(","):
        if "=" not in item:
            continue
        key, val = item.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key:
            result[key] = val
    return result


def parse_nmcli_show(raw):
    """Parse `nmcli -t connection show` key:value output into a dict."""
    info = {}
    for line in (raw or "").splitlines():
        if ":" not in line:
            continue
        parts = split_terse(line)
        if len(parts) < 2:
            continue
        key = parts[0].strip()
        val = ":".join(parts[1:]).strip()
        if key in info:
            if isinstance(info[key], list):
                info[key].append(val)
            else:
                info[key] = [info[key], val]
        else:
            info[key] = val
    return info


def read_dev_stats(dev):
    if not SAFE_DEV.match(dev or ""):
        return 0, 0
    base = Path("/sys/class/net") / dev / "statistics"
    try:
        rx = int((base / "rx_bytes").read_text(encoding="utf-8").strip())
        tx = int((base / "tx_bytes").read_text(encoding="utf-8").strip())
        return max(0, rx), max(0, tx)
    except (OSError, ValueError):
        return 0, 0


def list_forti_profiles():
    code, out, err = run_nmcli(
        ["-t", "-f", "NAME,UUID,TYPE,ACTIVE,DEVICE", "connection", "show"],
        CMD_TIMEOUT,
    )
    if code != 0:
        return [], clip(err or out or "Status error", 200)
    profiles = []
    active_info = None
    for line in out.splitlines():
        if not line.strip():
            continue
        cols = split_terse(line)
        if len(cols) < 5:
            continue
        name, uuid, conn_type, active, device = cols[:5]
        if conn_type != "vpn":
            continue
        d_code, d_out, _ = run_nmcli(
            [
                "-t",
                "-f",
                "connection.id,connection.uuid,connection.timestamp,vpn.service-type,vpn.data,IP4.ADDRESS,IP6.ADDRESS,IP4.DNS,IP4.ROUTE",
                "connection",
                "show",
                "uuid",
                uuid,
            ],
            CMD_TIMEOUT,
        )
        if d_code != 0:
            continue
        details = parse_nmcli_show(d_out)
        if details.get("vpn.service-type") != OPENCONNECT_SERVICE_TYPE:
            continue
        vpn_data = parse_vpn_data(details.get("vpn.data", ""))
        if vpn_data.get("protocol") != "fortinet":
            continue
        raw_auth = str(vpn_data.get("forti-auth", "")).strip().lower()
        if raw_auth in ("password", "saml"):
            auth_mode = raw_auth
        else:
            auth_mode = "password" if vpn_data.get("user") else "saml"
        gateway = clip(vpn_data.get("gateway", ""), 128)
        username = clip(vpn_data.get("user", ""), 64) if auth_mode == "password" else ""
        realm = clip(vpn_data.get("realm", ""), 64)
        trusted_cert = str(vpn_data.get("trusted-cert", "")).strip().lower()
        if not SAFE_SHA256.match(trusted_cert):
            trusted_cert = ""
        profile = {
            "name": clip(name, 64),
            "uuid": clip(uuid, 64),
            "authMode": auth_mode,
            "gateway": gateway,
            "username": username,
            "realm": realm,
            "trustedCert": trusted_cert,
            "safe": bool(SAFE_NAME.match(name)),
            "active": active == "yes",
        }
        profiles.append(profile)
        if active == "yes" and active_info is None:
            ip4 = details.get("IP4.ADDRESS", "")
            if isinstance(ip4, list):
                ip4 = ip4[0]
            ip6 = details.get("IP6.ADDRESS", "")
            if isinstance(ip6, list):
                ip6 = ip6[0]
            dns_val = details.get("IP4.DNS", "")
            if isinstance(dns_val, list):
                dns_val = ", ".join(dns_val)
            routes_val = details.get("IP4.ROUTE", "")
            if isinstance(routes_val, list):
                routes_val = ", ".join(routes_val)
            ts = 0
            try:
                ts = int(details.get("connection.timestamp", "0") or "0")
            except ValueError:
                ts = 0
            connected_seconds = max(0, int(time.time()) - ts) if ts > 0 else 0
            rx, tx = read_dev_stats(device)
            active_info = {
                "connection": profile["name"],
                "gateway": gateway,
                "device": clip(device, 32),
                "virtualIp": clip(str(ip4).split("/")[0], 64),
                "virtualIp6": clip(str(ip6).split("/")[0], 80),
                "dns": clip(dns_val, 128),
                "routes": clip(routes_val, 200),
                "connectedSeconds": connected_seconds,
                "recvBytes": rx,
                "sentBytes": tx,
            }
        if len(profiles) >= MAX_PROFILES:
            break
    return profiles, "", active_info


def snapshot():
    nmcli_ok = bool(find_binary(NMCLI, "nmcli"))
    openconnect_ok = NM_OPENCONNECT_SERVICE.is_file() and bool(find_binary(OPENCONNECT, "openconnect"))
    installed = nmcli_ok and openconnect_ok
    base = {
        "ok": True,
        "installed": installed,
        "nmcliInstalled": nmcli_ok,
        "openconnectInstalled": openconnect_ok,
        "connected": False,
        "connection": "",
        "gateway": "",
        "device": "",
        "virtualIp": "",
        "virtualIp6": "",
        "dns": "",
        "routes": "",
        "connectedSeconds": 0,
        "sentBytes": 0,
        "recvBytes": 0,
        "profiles": [],
        "error": "",
    }
    if not nmcli_ok:
        base["error"] = "NetworkManager (nmcli) is not installed"
        return base
    res = list_forti_profiles()
    if len(res) == 2:
        profiles, err = res
        active_info = None
    else:
        profiles, err, active_info = res
    base["profiles"] = profiles
    if err:
        base["error"] = err
    if active_info:
        base["connected"] = True
        base.update(active_info)
    if not openconnect_ok and not base["error"]:
        base["error"] = "networkmanager-openconnect is not installed"
    return base


def validate_profile(payload):
    data = payload if isinstance(payload, dict) else {}
    name = str(data.get("name") or "").strip()
    auth_mode = str(data.get("authMode") or "password").strip().lower()
    if auth_mode not in ("password", "saml"):
        auth_mode = "password"
    gateway_raw = str(data.get("gateway") or "").strip()
    username = "" if auth_mode == "saml" else str(data.get("username") or "").strip()
    realm = str(data.get("realm") or "").strip()
    trusted_cert = str(data.get("trustedCert") or "").strip().lower().replace(":", "")

    if not name:
        return None, "Connection name is required"
    if not SAFE_NAME.match(name):
        return None, "Connection name must use letters, digits, ., _, or -"
    if not gateway_raw:
        return None, "Gateway address is required"
    host, port = split_gateway(gateway_raw)
    if not host:
        return None, "Invalid gateway address"
    if not SAFE_USER.match(username):
        return None, "Username contains unsupported characters"
    if not SAFE_REALM.match(realm):
        return None, "Realm contains unsupported characters"
    if trusted_cert and not SAFE_SHA256.match(trusted_cert):
        return None, "Trusted certificate must be a 64-character SHA-256 hex digest"

    return {
        "name": name,
        "authMode": auth_mode,
        "gateway": f"{host}:{port}",
        "username": username,
        "realm": realm,
        "trustedCert": trusted_cert,
    }, ""


def build_vpn_data_string(cleaned):
    pairs = [
        "protocol=fortinet",
        f"gateway={cleaned['gateway']}",
        f"forti-auth={cleaned['authMode']}",
        "cookie-flags=2",
        "gateway-flags=2",
        "gwcert-flags=2",
    ]
    if cleaned["authMode"] == "password" and cleaned["username"]:
        pairs.append(f"user={cleaned['username']}")
    if cleaned["realm"]:
        pairs.append(f"realm={cleaned['realm']}")
    if cleaned["trustedCert"]:
        pairs.append(f"trusted-cert={cleaned['trustedCert']}")
    return ",".join(pairs)


def find_profile(name):
    state = snapshot()
    for item in state.get("profiles") or []:
        if item.get("name") == name:
            return item, state
    return None, state


def add_connection(payload):
    cleaned, error = validate_profile(payload)
    if error:
        return {"ok": False, "message": error}
    existing, state = find_profile(cleaned["name"])
    if not state.get("installed"):
        return {"ok": False, "message": state.get("error") or "networkmanager-openconnect is not installed"}
    if existing:
        return {"ok": False, "message": "That connection name already exists"}
    args = [
        "connection",
        "add",
        "type",
        "vpn",
        "con-name",
        cleaned["name"],
        "vpn-type",
        "openconnect",
        "vpn.data",
        build_vpn_data_string(cleaned),
    ]
    code, out, err = run_nmcli(args, CMD_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": clip(err or out or "Could not add the connection", 200)}
    return {"ok": True, "message": "Connection added"}


def edit_connection(payload):
    cleaned, error = validate_profile(payload)
    if error:
        return {"ok": False, "message": error}
    existing, state = find_profile(cleaned["name"])
    if not state.get("installed"):
        return {"ok": False, "message": state.get("error") or "networkmanager-openconnect is not installed"}
    if state.get("connected") and state.get("connection") == cleaned["name"]:
        return {"ok": False, "message": "Disconnect FortiVPN before changing a connection"}
    if not existing:
        return {"ok": False, "message": "That connection does not exist"}
    args = [
        "connection",
        "modify",
        "uuid",
        existing["uuid"],
        "vpn.data",
        build_vpn_data_string(cleaned),
    ]
    code, out, err = run_nmcli(args, CMD_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": clip(err or out or "Could not update the connection", 200)}
    return {"ok": True, "message": "Connection updated"}


def delete_connection(name):
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "message": "Unsafe connection name"}
    existing, state = find_profile(name)
    if state.get("connected") and state.get("connection") == name:
        return {"ok": False, "message": "Disconnect FortiVPN before changing a connection"}
    if not existing:
        return {"ok": False, "message": "That connection does not exist"}
    code, out, err = run_nmcli(["connection", "delete", "uuid", existing["uuid"]], DISCONNECT_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": clip(err or out or "Could not delete the connection", 200)}
    return {"ok": True, "message": "Connection removed"}


def disconnect(name=""):
    state = snapshot()
    target = name or state.get("connection") or ""
    if not target:
        return {"ok": True, "message": "Disconnected"}
    if not SAFE_NAME.match(target):
        return {"ok": False, "message": "Unsafe connection name"}
    existing, _ = find_profile(target)
    if not existing:
        return {"ok": True, "message": "Disconnected"}
    code, out, err = run_nmcli(["connection", "down", "uuid", existing["uuid"]], DISCONNECT_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": clip(err or out or "Disconnect failed", 200)}
    return {"ok": True, "message": "Disconnected"}


def probe_cert(payload):
    gateway_raw = str((payload or {}).get("gateway") or "").strip()
    host, port = split_gateway(gateway_raw)
    if not host:
        return {"ok": False, "message": "Invalid gateway address"}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, int(port)), timeout=PROBE_TIMEOUT) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
    except OSError:
        return {"ok": False, "message": "Could not inspect the server certificate"}
    if not der:
        return {"ok": False, "message": "Could not inspect the server certificate"}
    digest = hashlib.sha256(der).hexdigest()
    subject = ""
    issuer = ""
    not_after = ""
    openssl_bin = find_binary(OPENSSL, "openssl")
    if openssl_bin:
        try:
            proc = subprocess.run(
                [openssl_bin, "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-enddate"],
                input=der,
                capture_output=True,
                timeout=4,
            )
            if proc.returncode == 0:
                for line in proc.stdout.decode("utf-8", "replace").splitlines():
                    if line.startswith("subject="):
                        subject = clip(line.split("=", 1)[1], 120)
                    elif line.startswith("issuer="):
                        issuer = clip(line.split("=", 1)[1], 120)
                    elif line.startswith("notAfter="):
                        not_after = clip(line.split("=", 1)[1], 60)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return {
        "ok": True,
        "sha256": digest,
        "subject": subject,
        "issuer": issuer,
        "notAfter": not_after,
    }


def compute_pin_sha256(der):
    """Compute OpenConnect `pin-sha256:<base64(SHA-256(SPKI))>` from a DER cert."""
    openssl_bin = find_binary(OPENSSL, "openssl")
    if not openssl_bin or not der:
        return ""
    try:
        p1 = subprocess.run(
            [openssl_bin, "x509", "-inform", "DER", "-pubkey", "-noout"],
            input=der,
            capture_output=True,
            timeout=4,
        )
        if p1.returncode != 0 or not p1.stdout:
            return ""
        p2 = subprocess.run(
            [openssl_bin, "pkey", "-pubin", "-outform", "DER"],
            input=p1.stdout,
            capture_output=True,
            timeout=4,
        )
        if p2.returncode != 0 or not p2.stdout:
            return ""
        return "pin-sha256:" + base64.b64encode(hashlib.sha256(p2.stdout).digest()).decode("ascii")
    except (OSError, subprocess.TimeoutExpired):
        return ""


def probe_verified_pin(gateway, trusted_cert):
    """Connect to gateway, verify DER SHA-256 equals trusted_cert, return pin-sha256."""
    host, port = split_gateway(gateway)
    if not host:
        raise ValueError("Invalid gateway address")
    pinned = str(trusted_cert or "").strip().lower()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, int(port)), timeout=PROBE_TIMEOUT) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
    except OSError as exc:
        raise ValueError("Could not inspect the server certificate") from exc
    if not der:
        raise ValueError("Could not inspect the server certificate")
    digest = hashlib.sha256(der).hexdigest().lower()
    if digest != pinned:
        raise ValueError("Server certificate does not match pinned SHA-256")
    pin = compute_pin_sha256(der)
    if not pin:
        raise ValueError("Could not inspect the server certificate")
    return pin


def kill_and_reap(pid):
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return
        except ChildProcessError:
            return
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass


def cancel_pty(pid, fd):
    try:
        os.write(fd, b"\x03")
    except OSError:
        pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return
        except ChildProcessError:
            return
        time.sleep(0.05)
    kill_and_reap(pid)


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def activate_openconnect_with_cookie(uuid, gateway, cookie_pair, gwcert, scrub_values=()):
    binary = find_binary(NMCLI, "nmcli")
    if not binary:
        emit({"event": "done", "ok": False, "message": "NetworkManager (nmcli) is not installed"})
        return 2
    secrets_blob = (
        f"vpn.secrets.gateway:{gateway}\n"
        f"vpn.secrets.cookie:{cookie_pair}\n"
        f"vpn.secrets.gwcert:{gwcert}\n"
    ).encode("utf-8")

    r_fd, w_fd = os.pipe()
    os.write(w_fd, secrets_blob)
    os.close(w_fd)
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        proc = subprocess.run(
            [binary, "connection", "up", "uuid", uuid, "passwd-file", f"/dev/fd/{r_fd}"],
            pass_fds=(r_fd,),
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
    except subprocess.TimeoutExpired:
        emit({"event": "done", "ok": False, "message": "Login timed out"})
        return 2
    except OSError as exc:
        emit({"event": "done", "ok": False, "message": clip(str(exc), 200)})
        return 2
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass

    if proc.returncode == 0:
        emit({"event": "done", "ok": True, "message": "Connected"})
        return 0
    raw_err = proc.stderr or proc.stdout or "Login failed"
    for val in (cookie_pair, *scrub_values):
        if val:
            raw_err = raw_err.replace(val, "")
    err_lines = [
        ln.strip()
        for ln in raw_err.splitlines()
        if ln.strip() and not ln.strip().lower().startswith("hint:")
    ]
    last_line = err_lines[-1] if err_lines else "Login failed"
    emit({"event": "done", "ok": False, "message": clip(last_line, 200) or "Login failed"})
    return 2


def parse_openconnect_auth_output(text):
    """Parse `COOKIE=...`, `HOST=...`, `FINGERPRINT=...` from `openconnect --authenticate`."""
    values = {}
    for line in (text or "").splitlines():
        line = line.strip()
        for key in ("COOKIE", "HOST", "FINGERPRINT"):
            prefix = key + "="
            if line.startswith(prefix):
                raw_val = line[len(prefix) :].strip()
                try:
                    parts = shlex.split(raw_val)
                    values[key] = parts[0] if parts else raw_val.strip("'\"")
                except ValueError:
                    values[key] = raw_val.strip("'\"")
    return values


def classify_openconnect_prompt(text):
    chunk = (text or "").strip()
    if not chunk:
        return None
    lower_all = chunk.lower()
    if "enter 'yes' to accept" in lower_all or "server certificate verify failed" in lower_all:
        return {"event": "cert_error"}
    last_line = chunk.splitlines()[-1].strip()
    lower = last_line.lower()
    if not last_line.endswith(":"):
        return None
    if any(tok in lower for tok in ("otp", "token", "passcode", "two-factor", "2fa", "verification", "code", "fortitoken")):
        return {"event": "prompt", "kind": "passcode", "secret": False, "prompt": clip(last_line, 160)}
    if "password" in lower:
        return {"event": "prompt", "kind": "password", "secret": True, "prompt": clip(last_line, 160)}
    if "username" in lower or lower == "user:":
        return {"event": "prompt", "kind": "username", "secret": False, "prompt": clip(last_line, 160)}
    return None


class ReusableHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def fetch_saml_cookie(gateway, session_id, trusted_cert=""):
    host, port = split_gateway(gateway)
    if not host:
        raise ValueError("Invalid gateway address")
    sid = str(session_id or "").strip()
    if not sid or len(sid) > 512 or any(ord(ch) < 32 for ch in sid):
        raise ValueError("Browser SSO sign-in did not return a VPN session cookie")
    pinned = str(trusted_cert or "").strip().lower()
    if pinned:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, int(port)), timeout=15) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                if not der:
                    raise ValueError("Server certificate could not be verified")
                digest = hashlib.sha256(der).hexdigest().lower()
                if pinned and digest != pinned:
                    raise ValueError("Server certificate does not match pinned SHA-256")
                pin_sha256 = compute_pin_sha256(der)
                if not pin_sha256:
                    raise ValueError("Server certificate could not be verified")
                path = f"/remote/saml/auth_id?id={urllib.parse.quote(sid, safe='')}"
                req = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"User-Agent: FortiVPN\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                tls_sock.sendall(req)
                resp = http.client.HTTPResponse(tls_sock)
                resp.begin()
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                resp.read(4096)
    except ssl.SSLCertVerificationError as exc:
        raise ValueError("Server certificate could not be verified") from exc
    except OSError as exc:
        raise ValueError("Browser SSO sign-in did not return a VPN session cookie") from exc

    for item in set_cookies:
        token = str(item or "").split(";", 1)[0].strip()
        if "=" not in token:
            continue
        cname, cval = token.split("=", 1)
        if cname.strip() == "SVPNCOOKIE" and cval.strip():
            return f"SVPNCOOKIE={cval.strip()}", pin_sha256
    raise ValueError("Browser SSO sign-in did not return a VPN session cookie")


def connect_saml_session(existing):
    host, port = split_gateway(existing.get("gateway", ""))
    if not host:
        emit({"event": "done", "ok": False, "message": "Invalid gateway address"})
        return 2

    done_event = threading.Event()
    captured = {"id": ""}

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            sid = (qs.get("id") or [""])[0].strip()
            if sid:
                captured["id"] = sid
                done_event.set()
                body = (
                    b"<!doctype html><html><head><meta charset='utf-8'><title>FortiVPN</title></head>"
                    b"<body style='font-family:sans-serif;padding:2rem;'>"
                    b"<h3>FortiVPN</h3><p>Sign-in received. You can close this tab.</p></body></html>"
                )
                self.send_response(200)
            else:
                body = b"<!doctype html><html><body><p>Missing session id.</p></body></html>"
                self.send_response(400)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt, *_args):
            pass

    try:
        server = ReusableHTTPServer(("127.0.0.1", SAML_PORT), CallbackHandler)
    except OSError:
        emit({"event": "done", "ok": False, "message": "Local SAML port 8020 is already in use"})
        return 2

    server_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    server_thread.start()

    def stop(_signum=None, _frame=None):
        try:
            server.shutdown()
            server.server_close()
        except OSError:
            pass
        raise SystemExit(1)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    saml_url = f"https://{host}:{port}/remote/saml/start?redirect=1"
    realm = str(existing.get("realm") or "").strip()
    if realm:
        saml_url += f"&realm={urllib.parse.quote(realm, safe='')}"

    emit({"event": "browser", "message": "Complete sign-in in your browser"})
    xdg_bin = find_binary(XDG_OPEN, "xdg-open")
    if xdg_bin:
        try:
            subprocess.Popen(
                [xdg_bin, saml_url],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            pass

    deadline = time.monotonic() + LOGIN_TIMEOUT
    try:
        while not done_event.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                emit({"event": "done", "ok": False, "message": "Login timed out"})
                return 2
            ready, _, _ = select.select([sys.stdin], [], [], min(0.25, remaining))
            if sys.stdin in ready:
                line = sys.stdin.readline()
                if not line:
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    payload = {"cancel": True}
                if payload.get("cancel"):
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
    finally:
        try:
            server.shutdown()
            server.server_close()
        except OSError:
            pass

    session_id = captured["id"]
    emit({"event": "status", "message": "Connecting"})
    try:
        cookie_pair, pin_sha256 = fetch_saml_cookie(
            existing.get("gateway", ""),
            session_id,
            existing.get("trustedCert", ""),
        )
    except ValueError as exc:
        emit({"event": "done", "ok": False, "message": clip(str(exc), 200)})
        return 2

    return activate_openconnect_with_cookie(
        existing["uuid"],
        f"{host}:{port}",
        cookie_pair,
        pin_sha256,
        scrub_values=(session_id,),
    )


def connect_password_session(existing):
    oc_bin = find_binary(OPENCONNECT, "openconnect")
    if not oc_bin:
        emit({"event": "done", "ok": False, "message": "networkmanager-openconnect is not installed"})
        return 2
    host, port = split_gateway(existing.get("gateway", ""))
    if not host:
        emit({"event": "done", "ok": False, "message": "Invalid gateway address"})
        return 2

    cmd = [oc_bin, "--protocol=fortinet", "--authenticate"]
    username = str(existing.get("username") or "").strip()
    realm = str(existing.get("realm") or "").strip()
    trusted_cert = str(existing.get("trustedCert") or "").strip().lower()
    if username:
        cmd.extend(["--user", username])
    if realm:
        cmd.extend(["--authgroup", realm])
    pinned_spki = ""
    if trusted_cert and SAFE_SHA256.match(trusted_cert):
        try:
            pinned_spki = probe_verified_pin(existing.get("gateway", ""), trusted_cert)
        except ValueError as exc:
            emit({"event": "done", "ok": False, "message": clip(str(exc), 200)})
            return 2
        cmd.append(f"--servercert={pinned_spki}")
    cmd.append(f"https://{host}:{port}")

    pid, fd = pty.fork()
    if pid == 0:
        env = os.environ.copy()
        env["TERM"] = "dumb"
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        try:
            os.execve(oc_bin, cmd, env)
        except OSError:
            os._exit(127)

    output = bytearray()
    sent_answers = []

    def stop(_signum=None, _frame=None):
        cancel_pty(pid, fd)
        raise SystemExit(1)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    deadline = time.monotonic() + LOGIN_TIMEOUT
    answered_at = 0
    last_prompt = ""
    status = None
    emit({"event": "status", "message": "Connecting"})
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                cancel_pty(pid, fd)
                emit({"event": "done", "ok": False, "message": "Login timed out"})
                return 2
            ready, _, _ = select.select([fd, sys.stdin], [], [], min(0.25, remaining))
            if fd in ready:
                try:
                    chunk = os.read(fd, 8192)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > MAX_OUTPUT:
                    output = output[-MAX_OUTPUT:]
            text = strip_term(bytes(output).decode("utf-8", "replace"))
            prompt = classify_openconnect_prompt(text[answered_at:])
            if prompt and prompt.get("event") == "cert_error":
                cancel_pty(pid, fd)
                emit({"event": "done", "ok": False, "message": "Server certificate could not be verified"})
                return 2
            if prompt and prompt["prompt"] != last_prompt:
                last_prompt = prompt["prompt"]
                emit(prompt)
                deadline = time.monotonic() + LOGIN_TIMEOUT
            if sys.stdin in ready:
                line = sys.stdin.readline()
                if not line:
                    cancel_pty(pid, fd)
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    payload = {"cancel": True}
                if payload.get("cancel"):
                    cancel_pty(pid, fd)
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
                answer = str(payload.get("answer") or "")
                if not SAFE_ANSWER.match(answer):
                    cancel_pty(pid, fd)
                    emit({"event": "done", "ok": False, "message": "Login answer contains unsupported characters"})
                    return 2
                if answer:
                    sent_answers.append(answer)
                os.write(fd, (answer + "\n").encode("utf-8"))
                answered_at = len(text)
                last_prompt = ""
                deadline = time.monotonic() + LOGIN_TIMEOUT
            waited = os.waitpid(pid, os.WNOHANG)
            if waited[0]:
                status = waited[1]
                break
        if status is None:
            try:
                _, status = os.waitpid(pid, 0)
            except ChildProcessError:
                status = None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    text = strip_term(bytes(output[-MAX_OUTPUT:]).decode("utf-8", "replace"))
    exit_ok = status is not None and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    parsed = parse_openconnect_auth_output(text)
    cookie_val = parsed.get("COOKIE", "")
    fingerprint = parsed.get("FINGERPRINT", "") or pinned_spki
    if exit_ok and cookie_val:
        cookie_pair = cookie_val if cookie_val.startswith("SVPNCOOKIE=") else f"SVPNCOOKIE={cookie_val}"
        return activate_openconnect_with_cookie(
            existing["uuid"],
            f"{host}:{port}",
            cookie_pair,
            fingerprint,
            scrub_values=tuple(sent_answers),
        )

    scrubbed = text
    for secret in (*sent_answers, cookie_val):
        if secret:
            scrubbed = scrubbed.replace(secret, "")
    last_line = scrubbed.strip().splitlines()[-1] if scrubbed.strip() else "Login failed"
    emit({"event": "done", "ok": False, "message": clip(last_line, 200) or "Login failed"})
    return 2


def connect_session(name):
    if not SAFE_NAME.match(name or ""):
        emit({"event": "done", "ok": False, "message": "Unsafe connection name"})
        return 2
    existing, state = find_profile(name)
    if not state.get("installed"):
        emit({"event": "done", "ok": False, "message": state.get("error") or "networkmanager-openconnect is not installed"})
        return 2
    if state.get("connected"):
        emit({"event": "done", "ok": False, "message": "Disconnect FortiVPN before starting another connection"})
        return 2
    if not existing:
        emit({"event": "done", "ok": False, "message": "That connection does not exist"})
        return 2
    if existing.get("authMode") == "saml":
        return connect_saml_session(existing)
    return connect_password_session(existing)


def read_json_line():
    raw = sys.stdin.readline()
    if not raw.strip():
        return {}
    return json.loads(raw)


def main(argv):
    command = argv[1] if len(argv) > 1 else "status"
    if command == "status":
        emit(snapshot())
        return 0
    if command == "disconnect":
        name = argv[2] if len(argv) > 2 else ""
        res = disconnect(name)
        emit(res)
        return 0 if res.get("ok") else 2
    if command in ("connect", "connect-session"):
        name = argv[2] if len(argv) > 2 else ""
        return connect_session(name)
    if command == "add":
        res = add_connection(read_json_line())
        emit(res)
        return 0 if res.get("ok") else 2
    if command == "edit":
        res = edit_connection(read_json_line())
        emit(res)
        return 0 if res.get("ok") else 2
    if command == "delete":
        name = argv[2] if len(argv) > 2 else ""
        res = delete_connection(name)
        emit(res)
        return 0 if res.get("ok") else 2
    if command == "probe-cert":
        res = probe_cert(read_json_line())
        emit(res)
        return 0 if res.get("ok") else 2
    emit({"ok": False, "message": "Unknown command"})
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
