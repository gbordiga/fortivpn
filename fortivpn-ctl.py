#!/usr/bin/env python3
"""Collect and manage Fortinet SSL-VPN state via NetworkManager (nmcli).

Wraps `nmcli` for `org.freedesktop.NetworkManager.fortisslvpn` connections
backed by `networkmanager-fortisslvpn` and `openfortivpn`. No elevated
privileges are used; NetworkManager handles VPN privileges via polkit.
Passwords and OTP codes are never placed in JSON output, logs, or CLI argv.
"""

from __future__ import annotations

import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import termios
import time
from pathlib import Path

NMCLI = "/usr/bin/nmcli"
OPENFORTIVPN = "/usr/bin/openfortivpn"
OPENSSL = "/usr/bin/openssl"
NM_FORTI_SERVICE = Path("/usr/lib/NetworkManager/VPN/nm-fortisslvpn-service.name")
FORTI_SERVICE_TYPE = "org.freedesktop.NetworkManager.fortisslvpn"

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
        if details.get("vpn.service-type") != FORTI_SERVICE_TYPE:
            continue
        vpn_data = parse_vpn_data(details.get("vpn.data", ""))
        gateway = clip(vpn_data.get("gateway", ""), 128)
        username = clip(vpn_data.get("user", ""), 64)
        realm = clip(vpn_data.get("realm", ""), 64)
        trusted_cert = str(vpn_data.get("trusted-cert", "")).strip().lower()
        if not SAFE_SHA256.match(trusted_cert):
            trusted_cert = ""
        otp_flags = str(vpn_data.get("otp-flags", "")).strip()
        otp = otp_flags in ("1", "2")
        profile = {
            "name": clip(name, 64),
            "uuid": clip(uuid, 64),
            "gateway": gateway,
            "username": username,
            "realm": realm,
            "trustedCert": trusted_cert,
            "otp": otp,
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
    plugin_ok = NM_FORTI_SERVICE.is_file()
    openforti_ok = bool(find_binary(OPENFORTIVPN, "openfortivpn"))
    installed = nmcli_ok and plugin_ok and openforti_ok
    base = {
        "ok": True,
        "installed": installed,
        "nmcliInstalled": nmcli_ok,
        "pluginInstalled": plugin_ok,
        "openfortivpnInstalled": openforti_ok,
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
    if not plugin_ok and not base["error"]:
        base["error"] = "networkmanager-fortisslvpn is not installed"
    elif not openforti_ok and not base["error"]:
        base["error"] = "openfortivpn is not installed"
    return base


def validate_profile(payload):
    data = payload if isinstance(payload, dict) else {}
    name = str(data.get("name") or "").strip()
    gateway_raw = str(data.get("gateway") or "").strip()
    username = str(data.get("username") or "").strip()
    realm = str(data.get("realm") or "").strip()
    trusted_cert = str(data.get("trustedCert") or "").strip().lower().replace(":", "")
    otp = data.get("otp") is True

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
        "gateway": f"{host}:{port}",
        "username": username,
        "realm": realm,
        "trustedCert": trusted_cert,
        "otp": otp,
    }, ""


def build_vpn_data_string(cleaned):
    pairs = [
        f"gateway={cleaned['gateway']}",
        "password-flags=2",
    ]
    if cleaned["username"]:
        pairs.append(f"user={cleaned['username']}")
    if cleaned["realm"]:
        pairs.append(f"realm={cleaned['realm']}")
    if cleaned["trustedCert"]:
        pairs.append(f"trusted-cert={cleaned['trustedCert']}")
    if cleaned["otp"]:
        pairs.append("otp-flags=2")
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
        return {"ok": False, "message": state.get("error") or "networkmanager-fortisslvpn is not installed"}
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
        "fortisslvpn",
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
        return {"ok": False, "message": state.get("error") or "networkmanager-fortisslvpn is not installed"}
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


def hide_pty_echo(fd):
    try:
        attrs = termios.tcgetattr(fd)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    except termios.error:
        pass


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


def classify_nmcli_prompt(text):
    chunk = (text or "").strip()
    if not chunk:
        return None
    last_line = chunk.splitlines()[-1].strip()
    lower = last_line.lower()
    if not last_line.endswith(":"):
        return None
    if any(tok in lower for tok in ("otp", "token", "passcode", "two-factor", "2fa", "verification")):
        return {"event": "prompt", "kind": "passcode", "secret": False, "prompt": clip(last_line, 160)}
    if "password" in lower:
        return {"event": "prompt", "kind": "password", "secret": True, "prompt": clip(last_line, 160)}
    if "username" in lower or "user (" in lower:
        return {"event": "prompt", "kind": "username", "secret": False, "prompt": clip(last_line, 160)}
    return None


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def connect_session(name):
    if not SAFE_NAME.match(name or ""):
        emit({"event": "done", "ok": False, "message": "Unsafe connection name"})
        return 2
    existing, state = find_profile(name)
    if not state.get("installed"):
        emit({"event": "done", "ok": False, "message": state.get("error") or "networkmanager-fortisslvpn is not installed"})
        return 2
    if state.get("connected"):
        emit({"event": "done", "ok": False, "message": "Disconnect FortiVPN before starting another connection"})
        return 2
    if not existing:
        emit({"event": "done", "ok": False, "message": "That connection does not exist"})
        return 2
    binary = find_binary(NMCLI, "nmcli")
    if not binary:
        emit({"event": "done", "ok": False, "message": "NetworkManager (nmcli) is not installed"})
        return 2

    pid, fd = pty.fork()
    if pid == 0:
        env = os.environ.copy()
        env["TERM"] = "dumb"
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        try:
            os.execve(binary, [binary, "connection", "up", "uuid", existing["uuid"], "--ask"], env)
        except OSError:
            os._exit(127)

    hide_pty_echo(fd)
    output = bytearray()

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
            prompt = classify_nmcli_prompt(text[answered_at:])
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
    ok = exit_ok or ("successfully activated" in text.lower())
    if ok:
        emit({"event": "done", "ok": True, "message": "Connected"})
        return 0
    last_line = text.strip().splitlines()[-1] if text.strip() else "Login failed"
    emit({"event": "done", "ok": False, "message": clip(last_line, 200) or "Login failed"})
    return 2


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
