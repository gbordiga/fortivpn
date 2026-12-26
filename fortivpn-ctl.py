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
import html
import http.client
import http.server
import json
import os
import pty
import re
import secrets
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
from http.cookies import CookieError, SimpleCookie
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
SAFE_ANSWER = re.compile(r"[^\x00-\x08\x0a-\x1f\x7f]{0,128}")
SAFE_SESSION_ID = re.compile(r"[\x21-\x7e]{1,512}")
SAFE_SECRET_LINE = re.compile(r"[ -~]+")
HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$"
)
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
SAFE_DEV = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
INDEXED_KEY = re.compile(r"\[\d+\]$")
ROUTE_DST = re.compile(r"\bdst\s*=\s*([^\s,]+)")

MAX_TEXT = 160
MAX_PROFILES = 32
MAX_OUTPUT = 65536
MAX_CALLBACK_PATH = 2048
MAX_COOKIE_LEN = 4096
MAX_GWCERT_LEN = 256
MAX_SECRETS_BLOB = 8192
SAML_MAX_CONNECTIONS = 4
SAML_REQUEST_TIMEOUT = 5
SAML_MAX_PENDING = 16
SAML_BIND_COOKIE = "fortivpn_bind"
VPN_COOKIE_PREFIX = "SVPNCOOKIE="
CMD_TIMEOUT = 10
DISCONNECT_TIMEOUT = 20
ACTIVATE_TIMEOUT = 35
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
    if not (port.isascii() and port.isdigit() and len(port) <= 5 and 1 <= int(port) <= 65535):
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
    """Parse `nmcli -t connection show` key:value output into a dict.

    Normalizes indexed NetworkManager keys such as `IP4.ADDRESS[1]` and
    `IP4.DNS[1]` into `IP4.ADDRESS` and `IP4.DNS`.
    """
    info = {}
    for line in (raw or "").splitlines():
        if ":" not in line:
            continue
        parts = split_terse(line)
        if len(parts) < 2:
            continue
        key = INDEXED_KEY.sub("", parts[0].strip())
        val = ":".join(parts[1:]).strip()
        if key in info:
            if isinstance(info[key], list):
                info[key].append(val)
            else:
                info[key] = [info[key], val]
        else:
            info[key] = val
    return info


def as_list(value):
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value).strip()]


def format_routes(raw_routes):
    """Extract clean destination CIDRs from `nmcli` `IP4.ROUTE` values."""
    seen = []
    for item in as_list(raw_routes):
        match = ROUTE_DST.search(item)
        dest = match.group(1).strip() if match else item
        if dest and dest not in seen:
            seen.append(dest)
    return clip(", ".join(seen), 200)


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


def normalize_nmcli_error(err, fallback):
    text = str(err or "")
    if "networkmanager is not running" in text.lower():
        return "NetworkManager is not running"
    lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.strip().lower().startswith("hint:")
    ]
    return clip(lines[-1], 200) if lines else fallback


def list_forti_profiles():
    code, out, err = run_nmcli(
        ["-t", "-f", "NAME,UUID,TYPE,ACTIVE,DEVICE", "connection", "show"],
        CMD_TIMEOUT,
    )
    if code != 0:
        return [], normalize_nmcli_error(err or out, "Status error")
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
                "connection.id,connection.uuid,connection.timestamp,vpn.service-type,vpn.data,"
                "ipv4.dns-search,ipv4.dns-priority,GENERAL.STATE,GENERAL.IP-IFACE,"
                "IP4.ADDRESS,IP6.ADDRESS,IP4.DNS,IP4.DOMAIN,IP4.ROUTE",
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
        general_state = str(details.get("GENERAL.STATE", "")).strip().lower()
        is_activated = active == "yes" and (general_state == "" or general_state == "activated")
        profile = {
            "name": clip(name, 64),
            "uuid": clip(uuid, 64),
            "authMode": auth_mode,
            "gateway": gateway,
            "username": username,
            "realm": realm,
            "dnsSearch": details.get("ipv4.dns-search", ""),
            "dnsPriority": details.get("ipv4.dns-priority", "0"),
            "trustedCert": trusted_cert,
            "safe": bool(SAFE_NAME.match(name)),
            "active": is_activated,
        }
        profiles.append(profile)
        if is_activated and active_info is None:
            ip4_list = as_list(details.get("IP4.ADDRESS", ""))
            ip6_list = as_list(details.get("IP6.ADDRESS", ""))
            dns_list = as_list(details.get("IP4.DNS", ""))
            domain_list = as_list(details.get("IP4.DOMAIN", ""))
            ip4 = ip4_list[0] if ip4_list else ""
            ip6 = ip6_list[0] if ip6_list else ""
            ip_iface = str(details.get("GENERAL.IP-IFACE", "")).strip()
            vpn_dev = ip_iface if SAFE_DEV.match(ip_iface) else (device if SAFE_DEV.match(device) else "")
            ts = 0
            try:
                ts = int(details.get("connection.timestamp", "0") or "0")
            except ValueError:
                ts = 0
            connected_seconds = max(0, int(time.time()) - ts) if ts > 0 else 0
            rx, tx = read_dev_stats(vpn_dev)
            active_info = {
                "connection": profile["name"],
                "gateway": gateway,
                "device": clip(vpn_dev, 32),
                "virtualIp": clip(str(ip4).split("/")[0], 64),
                "virtualIp6": clip(str(ip6).split("/")[0], 80),
                "dns": clip(", ".join(dns_list), 128),
                "dnsSuffix": clip(", ".join(domain_list), 128),
                "routes": format_routes(details.get("IP4.ROUTE", "")),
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
        "dnsSuffix": "",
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
    trusted_cert = re.sub(r"[:\s]+", "", str(data.get("trustedCert") or "")).lower()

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


def dns_profile_args(payload):
    args = []
    if "dnsSearch" in payload:
        value = payload["dnsSearch"]
        if not isinstance(value, str) or len(value) > 4096:
            return [], "Invalid DNS search domains"
        domains = re.split(r"[, ]+", value.strip(" ,")) if value.strip(" ,") else []
        if any(domain != "~." and not HOSTNAME.fullmatch(domain.removeprefix("~").removesuffix("."))
               for domain in domains):
            return [], "Invalid DNS search domains"
        args.extend(["ipv4.dns-search", ",".join(domains)])
    if "dnsPriority" in payload:
        value = str(payload["dnsPriority"]).strip() or "0"
        if not re.fullmatch(r"-?[0-9]{1,10}", value) or not -(2**31) <= int(value) < 2**31:
            return [], "Invalid DNS priority"
        args.extend(["ipv4.dns-priority", str(int(value))])
    return args, ""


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
    dns_args, error = dns_profile_args(payload)
    if error:
        return {"ok": False, "message": error}
    existing, state = find_profile(cleaned["name"])
    if not state.get("installed"):
        return {"ok": False, "message": state.get("error") or "networkmanager-openconnect is not installed"}
    if state.get("connected"):
        return {"ok": False, "message": "Disconnect FortiVPN before adding a connection"}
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
    code, out, err = run_nmcli(args + dns_args, CMD_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": normalize_nmcli_error(err or out, "Could not add the connection")}
    return {"ok": True, "message": "Connection added"}


def edit_connection(payload):
    cleaned, error = validate_profile(payload)
    if error:
        return {"ok": False, "message": error}
    dns_args, error = dns_profile_args(payload)
    if error:
        return {"ok": False, "message": error}
    existing, state = find_profile(cleaned["name"])
    if not state.get("installed"):
        return {"ok": False, "message": state.get("error") or "networkmanager-openconnect is not installed"}
    if state.get("connected"):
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
    code, out, err = run_nmcli(args + dns_args, CMD_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": normalize_nmcli_error(err or out, "Could not update the connection")}
    return {"ok": True, "message": "Connection updated"}


def delete_connection(name):
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "message": "Unsafe connection name"}
    existing, state = find_profile(name)
    if state.get("connected"):
        return {"ok": False, "message": "Disconnect FortiVPN before changing a connection"}
    if not existing:
        return {"ok": False, "message": "That connection does not exist"}
    code, out, err = run_nmcli(["connection", "delete", "uuid", existing["uuid"]], DISCONNECT_TIMEOUT)
    if code != 0:
        return {"ok": False, "message": normalize_nmcli_error(err or out, "Could not delete the connection")}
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
        return {"ok": False, "message": normalize_nmcli_error(err or out, "Disconnect failed")}
    return {"ok": True, "message": "Disconnected"}


def make_tls_context(verify=True):
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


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


def probe_cert(payload):
    gateway_raw = str((payload or {}).get("gateway") or "").strip()
    host, port = split_gateway(gateway_raw)
    if not host:
        return {"ok": False, "message": "Invalid gateway address"}
    ctx = make_tls_context(verify=False)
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


def probe_verified_pin(gateway, trusted_cert):
    """Connect to gateway, verify DER SHA-256 equals trusted_cert, return pin-sha256."""
    host, port = split_gateway(gateway)
    if not host:
        raise ValueError("Invalid gateway address")
    pinned = str(trusted_cert or "").strip().lower()
    ctx = make_tls_context(verify=False)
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


class LoginInput:
    """Keep partial UI messages from blocking the login deadlines."""

    def __init__(self):
        self.fd = sys.stdin.fileno()
        self.pending = b""

    def has_line(self):
        return b"\n" in self.pending

    def read(self):
        if not self.has_line():
            chunk = os.read(self.fd, 4096)
            if not chunk:
                return {"cancel": True}
            self.pending += chunk
        line, newline, remaining = self.pending.partition(b"\n")
        if len(line) > 4096:
            return {"cancel": True}
        if not newline:
            return {}
        self.pending = remaining
        try:
            payload = json.loads(line)
        except ValueError:
            payload = None
        return payload if isinstance(payload, dict) else {"cancel": True}


def terminate_proc(proc):
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass


def activate_openconnect_with_cookie(uuid, gateway, cookie_pair, gwcert, scrub_values=(), login_input=None):
    binary = find_binary(NMCLI, "nmcli")
    if not binary:
        emit({"event": "done", "ok": False, "message": "NetworkManager (nmcli) is not installed"})
        return 2
    host, port = split_gateway(gateway)
    cookie = cookie_pair.removeprefix(VPN_COOKIE_PREFIX)
    if not (
        host
        and cookie_pair.startswith(VPN_COOKIE_PREFIX)
        and valid_secret(cookie, MAX_COOKIE_LEN)
        and valid_secret(gwcert, MAX_GWCERT_LEN)
    ):
        emit({"event": "done", "ok": False, "message": "Login failed"})
        return 2

    secrets_blob = (
        f"vpn.secrets.gateway:{host}:{port}\n"
        f"vpn.secrets.cookie:{cookie_pair}\n"
        f"vpn.secrets.gwcert:{gwcert}\n"
    ).encode("ascii")
    if len(secrets_blob) > MAX_SECRETS_BLOB:
        emit({"event": "done", "ok": False, "message": "Login failed"})
        return 2
    pending = memoryview(secrets_blob)

    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    r_fd = w_fd = None
    proc = None
    output = bytearray()
    login_input = login_input or LoginInput()
    deadline = time.monotonic() + ACTIVATE_TIMEOUT
    try:
        r_fd, w_fd = os.pipe()
        os.set_blocking(w_fd, False)
        proc = subprocess.Popen(
            [binary, "connection", "up", "uuid", uuid, "passwd-file", f"/dev/fd/{r_fd}"],
            pass_fds=(r_fd,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
        )
        os.close(r_fd)
        r_fd = None
        while proc.poll() is None or not proc.stdout.closed:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                emit({"event": "done", "ok": False, "message": "Login timed out"})
                return 2
            readers = [login_input.fd]
            if not proc.stdout.closed:
                readers.append(proc.stdout)
            writers = [w_fd] if w_fd is not None and proc.returncode is None else []
            delay = 0 if login_input.has_line() else min(0.2, remaining)
            readable, writable, _ = select.select(readers, writers, [], delay)
            if login_input.has_line() or login_input.fd in readable:
                if login_input.read().get("cancel"):
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
            if w_fd in writable:
                try:
                    pending = pending[os.write(w_fd, pending):]
                except BlockingIOError:
                    pass
                except BrokenPipeError:
                    # Preserve the child's diagnostic if it exited before reading.
                    os.close(w_fd)
                    w_fd = None
                if w_fd is not None and not pending:
                    os.close(w_fd)
                    w_fd = None
            if proc.stdout in readable:
                chunk = os.read(proc.stdout.fileno(), 8192)
                if not chunk:
                    proc.stdout.close()
                elif len(output) <= MAX_OUTPUT:
                    output.extend(chunk)
    except OSError:
        emit({"event": "done", "ok": False, "message": "Login failed"})
        return 2
    finally:
        for fd in (r_fd, w_fd):
            if fd is not None:
                os.close(fd)
        if proc is not None:
            proc.stdout.close()
            terminate_proc(proc)

    if proc.returncode == 0 and not pending:
        emit({"event": "done", "ok": True, "message": "Connected"})
        return 0
    raw_err = strip_term(output.decode("utf-8", "replace")) if len(output) <= MAX_OUTPUT else ""
    raw_err = redact_login_text(raw_err, (cookie_pair, cookie, gwcert, *scrub_values))
    emit({"event": "done", "ok": False, "message": normalize_nmcli_error(raw_err, "Login failed")})
    return 2


def valid_secret(value, limit):
    return 0 < len(value) <= limit and SAFE_SECRET_LINE.fullmatch(value) is not None


def redact_login_text(text, values):
    for value in values:
        if value:
            text = text.replace(value, "")
    return text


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
                except ValueError:
                    parts = []
                value = parts[0] if len(parts) == 1 else ""
                checked = value.removeprefix(VPN_COOKIE_PREFIX) if key == "COOKIE" else value
                limit = MAX_COOKIE_LEN if key == "COOKIE" else MAX_GWCERT_LEN
                values[key] = value if valid_secret(checked, limit) else ""
    return values


def classify_openconnect_prompt(text):
    chunk = (text or "").strip()
    if not chunk:
        return None
    lower_all = chunk.lower()
    if any(
        marker in lower_all
        for marker in (
            "enter 'yes' to accept",
            "server certificate verify failed",
            "certificate from vpn server",
            "failed verification",
            "certificate does not match",
        )
    ):
        return {"event": "cert_error"}
    last_line = chunk.splitlines()[-1].strip()
    lower = last_line.lower()
    if not last_line.endswith(":"):
        return None
    if any(
        tok in lower
        for tok in (
            "otp",
            "token",
            "passcode",
            "two-factor",
            "2fa",
            "verification",
            "code",
            "fortitoken",
            "challenge",
            "response",
        )
    ):
        return {"event": "prompt", "kind": "passcode", "secret": False, "prompt": clip(last_line, 160)}
    if "password" in lower:
        return {"event": "prompt", "kind": "password", "secret": True, "prompt": clip(last_line, 160)}
    if "username" in lower or lower == "user:":
        return {"event": "prompt", "kind": "username", "secret": False, "prompt": clip(last_line, 160)}
    return None


def shutdown_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class SamlCallbackServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = SAML_MAX_CONNECTIONS

    def __init__(self, port, gateway_url, profile_name, gateway):
        super().__init__(("127.0.0.1", port), SamlCallbackHandler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.gateway_url = gateway_url
        self.profile_name = profile_name
        self.gateway = gateway
        self._slots = threading.BoundedSemaphore(SAML_MAX_CONNECTIONS)
        self._lock = threading.Lock()
        self._bindings = set()
        self._pending = {}
        self._displayed = set()
        self._confirmed = False

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        # A socket timeout alone allows a client to trickle request bytes indefinitely.
        timer = threading.Timer(SAML_REQUEST_TIMEOUT, shutdown_socket, args=(request,))
        try:
            timer.start()
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self._slots.release()

    def handle_error(self, _request, _client_address):
        # Aborted HTTP requests should never log callback data.
        pass

    def bind_browser(self):
        with self._lock:
            if self._confirmed or len(self._bindings) >= SAML_MAX_PENDING:
                return ""
            binding = secrets.token_urlsafe(32)
            self._bindings.add(binding)
            return binding

    def callback_number(self, binding, session_id):
        with self._lock:
            if self._confirmed or binding not in self._bindings:
                return 403, ""
            candidate = (binding, session_id)
            for number, saved in self._pending.items():
                if saved == candidate:
                    return 200, number
            if len(self._pending) >= SAML_MAX_PENDING:
                return 429, ""
            while True:
                number = f"{secrets.randbelow(10_000):04d}"
                if number not in self._pending:
                    self._pending[number] = candidate
                    return 200, number

    def mark_displayed(self, number):
        with self._lock:
            if number in self._pending:
                self._displayed.add(number)

    def approval_numbers(self):
        with self._lock:
            return [number for number in self._pending if number in self._displayed]

    def take_session(self, number):
        # The number is a comparison label. Only an explicit panel action on
        # the helper's private stdin authorizes exchanging the selected session.
        with self._lock:
            if self._confirmed or number not in self._displayed:
                return ""
            _, session_id = self._pending[number]
            self._confirmed = True
            self._pending.clear()
            self._displayed.clear()
            self._bindings.clear()
            return session_id


class SamlCallbackHandler(http.server.BaseHTTPRequestHandler):
    def send_page(self, status_code, content, headers=()):
        body = (
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>FortiVPN</title><style>:root{color-scheme:light dark}'
            'body{font:1.125rem system-ui;max-width:42rem;margin:20vh auto 0;padding:0 1.5rem}'
            'strong.comparison{font-size:2.5rem;letter-spacing:.15em}</style>'
            f"<h1>FortiVPN</h1>{content}</html>"
        ).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get_all("Host") != [self.server.authority]:
            self.send_page(403, "<p>Open Browser SSO from the FortiVPN panel.</p>")
            return
        if len(self.path) > MAX_CALLBACK_PATH:
            self.send_page(414, "<p>Callback URL is too long.</p>")
            return
        if self.headers.get("Sec-Fetch-Mode", "navigate") != "navigate" or self.headers.get(
            "Sec-Fetch-Dest", "document"
        ) != "document":
            self.send_page(403, "<p>Open Browser SSO in a browser tab.</p>")
            return
        if self.path == "/start":
            if self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin"):
                self.send_page(403, "<p>Open Browser SSO from the FortiVPN panel.</p>")
                return
            binding = self.server.bind_browser()
            if not binding:
                self.send_page(429, "<p>Restart Browser SSO in the FortiVPN panel.</p>")
                return
            self.send_page(302, "<p>Continue sign-in at your VPN gateway.</p>", (
                ("Location", self.server.gateway_url),
                ("Set-Cookie", f"{SAML_BIND_COOKIE}={binding}; Path=/; HttpOnly; SameSite=Lax; Max-Age={LOGIN_TIMEOUT}"),
            ))
            return
        path, _, query = self.path.partition("?")
        if path != "/":
            self.send_page(404, "<p>Page not found.</p>")
            return
        try:
            fields = urllib.parse.parse_qsl(query, strict_parsing=True, max_num_fields=1)
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except (ValueError, CookieError):
            fields, cookie = [], {}
        if len(fields) != 1 or fields[0][0] != "id" or not SAFE_SESSION_ID.fullmatch(fields[0][1]):
            self.send_page(400, "<p>Invalid VPN sign-in callback.</p>")
            return
        binding = cookie[SAML_BIND_COOKIE].value if SAML_BIND_COOKIE in cookie else ""
        status, number = self.server.callback_number(binding, fields[0][1])
        if not number:
            self.send_page(status, "<p>Restart Browser SSO in the FortiVPN panel.</p>")
            return
        name = html.escape(self.server.profile_name)
        gateway = html.escape(self.server.gateway)
        self.send_page(
            200,
            f"<p>To connect to <strong>{name}</strong> ({gateway}), select this number in the FortiVPN panel.</p>"
            f'<p><strong class="comparison"><code>{number}</code></strong></p>'
            "<p>If the panel is closed, click FortiVPN in the Omarchy bar to reopen it.</p>",
        )
        self.server.mark_displayed(number)

    def log_message(self, _fmt, *_args):
        pass


def fetch_saml_cookie(gateway, session_id, trusted_cert=""):
    host, port = split_gateway(gateway)
    if not host:
        raise ValueError("Invalid gateway address")
    sid = str(session_id or "")
    if not SAFE_SESSION_ID.fullmatch(sid):
        raise ValueError("Browser SSO sign-in did not return a VPN session cookie")
    pinned = str(trusted_cert or "").strip().lower()
    if pinned and not SAFE_SHA256.fullmatch(pinned):
        raise ValueError("Pinned certificate must be a 64-character SHA-256 hex digest")
    ctx = make_tls_context(verify=not bool(pinned))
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
                with http.client.HTTPResponse(tls_sock) as resp:
                    resp.begin()
                    set_cookies = resp.headers.get_all("Set-Cookie") or []
    except ssl.SSLCertVerificationError as exc:
        raise ValueError("Server certificate could not be verified") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("Browser SSO sign-in did not return a VPN session cookie") from exc

    for item in set_cookies:
        token = str(item or "").split(";", 1)[0].strip()
        if "=" not in token:
            continue
        cname, cval = token.split("=", 1)
        cval = cval.strip()
        if (
            cname.strip() == "SVPNCOOKIE"
            and cval not in ("0", "deleted")
            and valid_secret(cval, MAX_COOKIE_LEN)
        ):
            return VPN_COOKIE_PREFIX + cval, pin_sha256
    raise ValueError("Browser SSO sign-in did not return a VPN session cookie")


def connect_saml_session(existing):
    host, port = split_gateway(existing.get("gateway", ""))
    if not host:
        emit({"event": "done", "ok": False, "message": "Invalid gateway address"})
        return 2

    xdg_bin = find_binary(XDG_OPEN, "xdg-open")
    if not xdg_bin:
        emit({"event": "done", "ok": False, "message": "Could not open the browser"})
        return 2
    gateway = f"{host}:{port}"
    saml_url = f"https://{gateway}/remote/saml/start?redirect=1"
    realm = str(existing.get("realm") or "").strip()
    if realm:
        saml_url += f"&realm={urllib.parse.quote(realm, safe='')}"
    try:
        server = SamlCallbackServer(SAML_PORT, saml_url, existing["name"], gateway)
    except OSError:
        emit({"event": "done", "ok": False, "message": "Local SAML port 8020 is already in use"})
        return 2

    with server:
        server_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        server_thread.start()
        try:
            try:
                browser = subprocess.Popen(
                    [xdg_bin, f"http://{server.authority}/start"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except OSError:
                emit({"event": "done", "ok": False, "message": "Could not open the browser"})
                return 2

            emit({"event": "browser"})
            login_input = LoginInput()
            session_id = ""
            approvals = []
            deadline = time.monotonic() + LOGIN_TIMEOUT
            while not session_id:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    emit({"event": "done", "ok": False, "message": "Login timed out"})
                    return 2
                if browser.poll() not in (None, 0):
                    emit({"event": "done", "ok": False, "message": "Could not open the browser"})
                    return 2
                available = server.approval_numbers()
                if available != approvals:
                    approvals = available
                    emit({"event": "browserApproval", "numbers": approvals})
                if not login_input.has_line():
                    ready, _, _ = select.select([login_input.fd], [], [], min(0.2, remaining))
                    if not ready:
                        continue
                payload = login_input.read()
                if not payload:
                    continue
                if payload.get("cancel"):
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
                number = payload.get("approveBrowser")
                if not isinstance(number, str) or number not in approvals:
                    continue
                session_id = server.take_session(number)
                if not session_id:
                    emit({"event": "done", "ok": False, "message": "Browser SSO confirmation failed"})
                    return 2
        finally:
            server.shutdown()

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
        login_input=login_input,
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

    login_input = LoginInput()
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
    prompt_output = bytearray()
    truncated = False
    sent_answers = []
    deadline = time.monotonic() + LOGIN_TIMEOUT
    last_prompt = ""
    status = None
    pty_open = True
    try:
        emit({"event": "status", "message": "Connecting"})
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                emit({"event": "done", "ok": False, "message": "Login timed out"})
                return 2
            readers = [login_input.fd, fd] if pty_open else [login_input.fd]
            delay = 0 if login_input.has_line() else min(0.25, remaining)
            ready, _, _ = select.select(readers, [], [], delay)
            if fd in ready:
                try:
                    chunk = os.read(fd, 8192)
                except OSError:
                    chunk = b""
                pty_open = bool(chunk)
                if pty_open:
                    output.extend(chunk)
                    prompt_output.extend(chunk)
                    if len(output) > MAX_OUTPUT:
                        truncated = True
                        del output[:-MAX_OUTPUT]
                    del prompt_output[:-MAX_OUTPUT]
                    prompt = classify_openconnect_prompt(strip_term(prompt_output.decode("utf-8", "replace")))
                    if prompt and prompt["event"] == "cert_error":
                        msg = (
                            "Server certificate does not match pinned SHA-256"
                            if trusted_cert
                            else "Server certificate could not be verified"
                        )
                        emit({"event": "done", "ok": False, "message": msg})
                        return 2
                    if prompt and prompt["prompt"] != last_prompt:
                        last_prompt = prompt.pop("prompt")
                        emit(prompt)
                        deadline = time.monotonic() + LOGIN_TIMEOUT
            if login_input.has_line() or login_input.fd in ready:
                payload = login_input.read()
                if payload.get("cancel"):
                    emit({"event": "done", "ok": False, "message": "Login canceled"})
                    return 2
                if "answer" in payload and pty_open:
                    answer = payload["answer"]
                    if not isinstance(answer, str) or not SAFE_ANSWER.fullmatch(answer):
                        emit({"event": "done", "ok": False, "message": "Login answer contains unsupported characters"})
                        return 2
                    try:
                        os.write(fd, (answer + "\n").encode("utf-8"))
                    except (OSError, UnicodeError):
                        emit({"event": "done", "ok": False, "message": "Login failed"})
                        return 2
                    if answer:
                        sent_answers.append(answer)
                    prompt_output.clear()
                    last_prompt = ""
                    deadline = time.monotonic() + LOGIN_TIMEOUT
            if not pty_open:
                waited = os.waitpid(pid, os.WNOHANG)
                if waited[0]:
                    status = waited[1]
                    break
    finally:
        if status is None:
            cancel_pty(pid, fd)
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
        cookie_pair = VPN_COOKIE_PREFIX + cookie_val.removeprefix(VPN_COOKIE_PREFIX)
        return activate_openconnect_with_cookie(
            existing["uuid"],
            f"{host}:{port}",
            cookie_pair,
            fingerprint,
            scrub_values=tuple(sent_answers),
            login_input=login_input,
        )

    scrubbed = ""
    if not truncated and "COOKIE" not in parsed:
        scrubbed = redact_login_text(text, (*sent_answers, fingerprint))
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


def stop_login(_signum, _frame):
    raise SystemExit(1)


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
        signal.signal(signal.SIGTERM, stop_login)
        signal.signal(signal.SIGINT, stop_login)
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
