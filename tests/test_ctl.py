import http.client
import importlib.util
import json
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("fortivpn_ctl", ROOT / "fortivpn-ctl.py")
ctl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ctl)


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def callback_get(port, path, headers=None):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
        conn.request("GET", path, headers=headers or {})
        with conn.getresponse() as response:
            return response.status, response.headers, response.read().decode("utf-8")


def make_self_signed_cert(tmp_dir: Path):
    openssl = shutil.which("openssl")
    if not openssl:
        return None, None, ""
    key_path = tmp_dir / "key.pem"
    cert_path = tmp_dir / "cert.pem"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=vpn.example.test",
        ],
        check=True,
        capture_output=True,
    )
    der = subprocess.check_output([openssl, "x509", "-in", str(cert_path), "-outform", "DER"])
    import hashlib

    return cert_path, key_path, hashlib.sha256(der).hexdigest()


class ParserAndValidationTest(unittest.TestCase):
    def test_split_gateway(self):
        self.assertEqual(ctl.split_gateway("vpn.example.test"), ("vpn.example.test", "443"))
        self.assertEqual(ctl.split_gateway("vpn.example.test:10443"), ("vpn.example.test", "10443"))
        self.assertEqual(ctl.split_gateway("10.8.0.1:443"), ("10.8.0.1", "443"))
        self.assertEqual(ctl.split_gateway("vpn.example.test:0"), ("", ""))
        self.assertEqual(ctl.split_gateway("vpn.example.test:99999"), ("", ""))
        self.assertEqual(ctl.split_gateway("https://vpn.example.test"), ("", ""))
        self.assertEqual(ctl.split_gateway("bad host"), ("", ""))
        self.assertEqual(ctl.split_gateway("[::1]:443"), ("", ""))
        self.assertEqual(ctl.split_gateway("vpn.example.test;id"), ("", ""))
        self.assertEqual(ctl.split_gateway("vpn.example.test:²"), ("", ""))

    def test_validate_password_profile(self):
        cleaned, err = ctl.validate_profile({
            "name": "office",
            "authMode": "password",
            "gateway": "vpn.example.test:10443",
            "username": "ada",
            "realm": "corp",
            "trustedCert": ":".join(["AA"] * 32),
        })
        self.assertEqual(err, "")
        self.assertEqual(cleaned["authMode"], "password")
        self.assertEqual(cleaned["gateway"], "vpn.example.test:10443")
        self.assertEqual(cleaned["trustedCert"], "a" * 64)
        vpn_data = ctl.build_vpn_data_string(cleaned)
        self.assertIn("protocol=fortinet", vpn_data)
        self.assertIn("forti-auth=password", vpn_data)
        self.assertIn("gateway=vpn.example.test:10443", vpn_data)
        self.assertIn("cookie-flags=2", vpn_data)
        self.assertIn("gateway-flags=2", vpn_data)
        self.assertIn("gwcert-flags=2", vpn_data)
        self.assertIn("user=ada", vpn_data)
        self.assertIn("realm=corp", vpn_data)
        self.assertIn("trusted-cert=" + "a" * 64, vpn_data)

    def test_validate_saml_profile(self):
        cleaned, err = ctl.validate_profile({
            "name": "corp-sso",
            "authMode": "saml",
            "gateway": "vpn.example.test:8443",
            "username": "ignored",
            "realm": "m365",
            "trustedCert": "b" * 64,
        })
        self.assertEqual(err, "")
        self.assertEqual(cleaned["authMode"], "saml")
        self.assertEqual(cleaned["username"], "")
        vpn_data = ctl.build_vpn_data_string(cleaned)
        self.assertIn("protocol=fortinet", vpn_data)
        self.assertIn("forti-auth=saml", vpn_data)
        self.assertIn("gateway=vpn.example.test:8443", vpn_data)
        self.assertIn("realm=m365", vpn_data)
        self.assertIn("trusted-cert=" + "b" * 64, vpn_data)
        self.assertNotIn("user=", vpn_data)

    def test_validate_profile_rejects_bad_inputs(self):
        _, err = ctl.validate_profile({"name": "", "gateway": "vpn.example.test"})
        self.assertEqual(err, "Connection name is required")
        _, err = ctl.validate_profile({"name": "bad name", "gateway": "vpn.example.test"})
        self.assertIn("letters", err)
        _, err = ctl.validate_profile({"name": "office", "gateway": "vpn.example.test", "trustedCert": "not-sha256"})
        self.assertIn("64-character", err)
        _, err = ctl.validate_profile({"name": "office", "gateway": ""})
        self.assertEqual(err, "Gateway address is required")
        _, err = ctl.validate_profile({"name": "office", "gateway": "vpn.example.test", "username": "ada,evil=1"})
        self.assertEqual(err, "Username contains unsupported characters")
        _, err = ctl.validate_profile({"name": "office", "gateway": "vpn.example.test", "realm": "corp=bad"})
        self.assertEqual(err, "Realm contains unsupported characters")

    def test_split_terse_and_indexed_nmcli_show(self):
        cols = ctl.split_terse(r"my\:vpn:1111-2222:vpn:yes:vpn0")
        self.assertEqual(cols, ["my:vpn", "1111-2222", "vpn", "yes", "vpn0"])
        parsed = ctl.parse_nmcli_show(
            "IP4.ADDRESS[1]:10.8.0.12/32\n"
            "IP4.DNS[1]:10.8.0.1\n"
            "IP4.DNS[2]:10.8.0.2\n"
            "IP4.DOMAIN[1]:office.example.test\n"
            "IP4.ROUTE[1]:dst = 10.8.0.0/24, nh = 0.0.0.0, mt = 50\n"
            "IP4.ROUTE[2]:dst = 10.9.0.0/24, nh = 0.0.0.0, mt = 50\n"
        )
        self.assertEqual(parsed["IP4.ADDRESS"], "10.8.0.12/32")
        self.assertEqual(parsed["IP4.DNS"], ["10.8.0.1", "10.8.0.2"])
        self.assertEqual(parsed["IP4.DOMAIN"], "office.example.test")
        self.assertEqual(ctl.format_routes(parsed["IP4.ROUTE"]), "10.8.0.0/24, 10.9.0.0/24")

    def test_normalize_nmcli_error_filters_hints(self):
        err = "Error: Connection activation failed: no valid secrets\nHint: use 'journalctl -xe' for details.\n"
        self.assertEqual(ctl.normalize_nmcli_error(err, "Fallback"), "Error: Connection activation failed: no valid secrets")
        self.assertEqual(
            ctl.normalize_nmcli_error("Error: NetworkManager is not running.\n", "Fallback"),
            "NetworkManager is not running",
        )

    def test_parse_openconnect_auth_and_prompts(self):
        parsed = ctl.parse_openconnect_auth_output(
            "COOKIE='SVPNCOOKIE=secret-token'\nHOST='10.0.0.1'\nFINGERPRINT='pin-sha256:abc123'\n"
        )
        self.assertEqual(parsed["COOKIE"], "SVPNCOOKIE=secret-token")
        self.assertEqual(parsed["FINGERPRINT"], "pin-sha256:abc123")
        self.assertEqual(ctl.classify_openconnect_prompt("Username:")["kind"], "username")
        self.assertEqual(ctl.classify_openconnect_prompt("Password:")["kind"], "password")
        self.assertEqual(ctl.classify_openconnect_prompt("FortiToken:")["kind"], "passcode")
        self.assertEqual(ctl.classify_openconnect_prompt("Challenge:")["kind"], "passcode")
        self.assertEqual(ctl.classify_openconnect_prompt("Enter 'yes' to accept")["event"], "cert_error")
        self.assertEqual(ctl.classify_openconnect_prompt("Server certificate verify failed: signer not found")["event"], "cert_error")

    def test_password_auth_rejects_oversized_secrets_and_multiline_answers(self):
        long_cookie = "x" * (ctl.MAX_COOKIE_LEN + 1)
        long_pin = "x" * (ctl.MAX_GWCERT_LEN + 1)
        self.assertEqual(ctl.parse_openconnect_auth_output(f"COOKIE='SVPNCOOKIE={long_cookie}'")["COOKIE"], "")
        self.assertEqual(ctl.parse_openconnect_auth_output(f"FINGERPRINT='{long_pin}'")["FINGERPRINT"], "")
        self.assertIsNone(ctl.SAFE_ANSWER.fullmatch("ada\nnext"))
        self.assertIsNone(ctl.SAFE_ANSWER.fullmatch("ada\r"))

    def test_clip_strips_markup_and_controls(self):
        self.assertEqual(ctl.clip("<img src='https://example.invalid/x'>hello<b>world</b>\x00\n!"), "helloworld !")


class HelperOperationsTest(unittest.TestCase):
    def test_snapshot_parses_active_openconnect_fortinet_with_indexed_fields(self):
        old_find = ctl.find_binary
        old_oc_service = ctl.NM_OPENCONNECT_SERVICE
        old_run = ctl.run_nmcli
        old_stats = ctl.read_dev_stats
        with tempfile.TemporaryDirectory() as tmp:
            fake_oc = Path(tmp) / "nm-openconnect-service.name"
            fake_oc.write_text("[VPN Connection]\nname=openconnect\n", encoding="utf-8")
            ctl.NM_OPENCONNECT_SERVICE = fake_oc
            ctl.find_binary = lambda pref, name: f"/usr/bin/{name}"
            stats_called_for = []

            def fake_stats(dev):
                stats_called_for.append(dev)
                return (8847360, 1258291)

            ctl.read_dev_stats = fake_stats

            def fake_run(args, timeout=10):
                if args[:3] == ["-t", "-f", "NAME,UUID,TYPE,ACTIVE,DEVICE"]:
                    return 0, "office:uuid-1:vpn:yes:wlp0s20f3\nother-oc:uuid-2:vpn:no:--\n", ""
                if "uuid-1" in args:
                    return 0, (
                        "connection.id:office\n"
                        "connection.uuid:uuid-1\n"
                        "connection.timestamp:0\n"
                        "ipv4.dns-search:~office.example.test\n"
                        "ipv4.dns-priority:200\n"
                        "vpn.service-type:org.freedesktop.NetworkManager.openconnect\n"
                        "vpn.data:protocol = fortinet, forti-auth = password, gateway = vpn.example.test\\:443, user = ada, realm = corp\n"
                        "GENERAL.STATE:activated\n"
                        "GENERAL.IP-IFACE:vpn0\n"
                        "IP4.ADDRESS[1]:10.8.0.12/32\n"
                        "IP4.DNS[1]:10.8.0.1\n"
                        "IP4.DOMAIN[1]:office.example.test\n"
                        "IP4.ROUTE[1]:dst = 10.8.0.0/24, nh = 0.0.0.0, mt = 50\n"
                    ), ""
                if "uuid-2" in args:
                    return 0, (
                        "connection.id:other-oc\n"
                        "connection.uuid:uuid-2\n"
                        "vpn.service-type:org.freedesktop.NetworkManager.openconnect\n"
                        "vpn.data:protocol = anyconnect, gateway = cisco.example.test\n"
                    ), ""
                return 1, "", "unknown"

            ctl.run_nmcli = fake_run
            try:
                snap = ctl.snapshot()
            finally:
                ctl.find_binary = old_find
                ctl.NM_OPENCONNECT_SERVICE = old_oc_service
                ctl.run_nmcli = old_run
                ctl.read_dev_stats = old_stats

        self.assertTrue(snap["installed"])
        self.assertTrue(snap["openconnectInstalled"])
        self.assertTrue(snap["connected"])
        self.assertEqual(snap["connection"], "office")
        self.assertEqual(snap["device"], "vpn0")
        self.assertEqual(stats_called_for, ["vpn0"])
        self.assertEqual(snap["virtualIp"], "10.8.0.12")
        self.assertEqual(snap["dns"], "10.8.0.1")
        self.assertEqual(snap["dnsSuffix"], "office.example.test")
        self.assertEqual(snap["routes"], "10.8.0.0/24")
        self.assertEqual(snap["recvBytes"], 8847360)
        self.assertEqual(snap["sentBytes"], 1258291)
        self.assertEqual(len(snap["profiles"]), 1)
        self.assertEqual(snap["profiles"][0]["authMode"], "password")
        self.assertEqual(snap["profiles"][0]["dnsSearch"], "~office.example.test")
        self.assertEqual(snap["profiles"][0]["dnsPriority"], "200")

    def test_profile_saves_and_clears_split_dns(self):
        profile = {"name": "office", "gateway": "vpn.example.test:443"}
        state = {"installed": True, "connected": False}
        with patch.object(ctl, "find_profile", return_value=(None, state)), patch.object(
            ctl, "run_nmcli", return_value=(0, "", "")
        ) as nmcli:
            result = ctl.add_connection({**profile, "dnsSearch": "~office.example.test example.test", "dnsPriority": "200"})
            self.assertTrue(result["ok"])
            self.assertEqual(nmcli.call_args.args[0][-4:], [
                "ipv4.dns-search", "~office.example.test,example.test", "ipv4.dns-priority", "200",
            ])
        with patch.object(ctl, "find_profile", return_value=({"uuid": "uuid-1"}, state)), patch.object(
            ctl, "run_nmcli", return_value=(0, "", "")
        ) as nmcli:
            self.assertTrue(ctl.edit_connection(profile)["ok"])
            self.assertNotIn("ipv4.dns-search", nmcli.call_args.args[0])
            self.assertNotIn("ipv4.dns-priority", nmcli.call_args.args[0])
            self.assertTrue(ctl.edit_connection({**profile, "dnsSearch": "", "dnsPriority": ""})["ok"])
            self.assertEqual(nmcli.call_args.args[0][-4:], ["ipv4.dns-search", "", "ipv4.dns-priority", "0"])
            nmcli.reset_mock()
            self.assertFalse(ctl.edit_connection({**profile, "dnsSearch": "https://vpn.example.test/"})["ok"])
            self.assertFalse(ctl.edit_connection({**profile, "dnsPriority": "2147483648"})["ok"])
            nmcli.assert_not_called()

    def test_snapshot_ignores_activating_vpn_as_connected(self):
        old_find = ctl.find_binary
        old_oc_service = ctl.NM_OPENCONNECT_SERVICE
        old_run = ctl.run_nmcli
        with tempfile.TemporaryDirectory() as tmp:
            fake_oc = Path(tmp) / "nm-openconnect-service.name"
            fake_oc.write_text("[VPN Connection]\nname=openconnect\n", encoding="utf-8")
            ctl.NM_OPENCONNECT_SERVICE = fake_oc
            ctl.find_binary = lambda pref, name: f"/usr/bin/{name}"

            def fake_run(args, timeout=10):
                if args[:3] == ["-t", "-f", "NAME,UUID,TYPE,ACTIVE,DEVICE"]:
                    return 0, "office:uuid-1:vpn:yes:wlp0s20f3\n", ""
                if "uuid-1" in args:
                    return 0, (
                        "connection.id:office\n"
                        "connection.uuid:uuid-1\n"
                        "vpn.service-type:org.freedesktop.NetworkManager.openconnect\n"
                        "vpn.data:protocol = fortinet, gateway = vpn.example.test\\:443\n"
                        "GENERAL.STATE:activating\n"
                    ), ""
                return 1, "", ""

            ctl.run_nmcli = fake_run
            try:
                snap = ctl.snapshot()
            finally:
                ctl.find_binary = old_find
                ctl.NM_OPENCONNECT_SERVICE = old_oc_service
                ctl.run_nmcli = old_run

        self.assertFalse(snap["connected"])
        self.assertFalse(snap["profiles"][0]["active"])

    def test_crud_guards_while_connected(self):
        old_find_profile = ctl.find_profile
        ctl.find_profile = lambda name: (
            {"name": "office", "uuid": "uuid-1"} if name == "office" else None,
            {"installed": True, "connected": True, "connection": "office", "profiles": [{"name": "office", "uuid": "uuid-1"}]},
        )
        try:
            self.assertEqual(
                ctl.add_connection({"name": "other", "gateway": "vpn.example.test"})["message"],
                "Disconnect FortiVPN before adding a connection",
            )
            self.assertEqual(
                ctl.edit_connection({"name": "office", "gateway": "vpn.example.test"})["message"],
                "Disconnect FortiVPN before changing a connection",
            )
            self.assertEqual(
                ctl.delete_connection("office")["message"],
                "Disconnect FortiVPN before changing a connection",
            )
        finally:
            ctl.find_profile = old_find_profile

    def test_connect_password_session_interactive_prompts_and_no_secret_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_oc = Path(tmp) / "openconnect"
            fake_oc.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stdout.write('Password: ')\n"
                "sys.stdout.flush()\n"
                "pw = sys.stdin.readline().strip()\n"
                "if pw != 'my-super-pw-99':\n"
                "    sys.exit(1)\n"
                "sys.stdout.write('FortiToken: ')\n"
                "sys.stdout.flush()\n"
                "otp = sys.stdin.readline().strip()\n"
                "if otp != '123456':\n"
                "    sys.exit(1)\n"
                "sys.stdout.write(\"COOKIE='SVPNCOOKIE=topsecretcookie'\\nFINGERPRINT='pin-sha256:xyz'\\n\")\n"
                "sys.stdout.flush()\n",
                encoding="utf-8",
            )
            fake_oc.chmod(0o755)
            fake_nmcli = Path(tmp) / "nmcli"
            fake_nmcli.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "if 'passwd-file' in sys.argv:\n"
                "    idx = sys.argv.index('passwd-file')\n"
                "    data = open(sys.argv[idx + 1]).read()\n"
                "    if 'SVPNCOOKIE=topsecretcookie' in data and 'pin-sha256:xyz' in data:\n"
                "        sys.exit(0)\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_nmcli.chmod(0o755)
            source = (
                (ROOT / "fortivpn-ctl.py")
                .read_text(encoding="utf-8")
                .replace('NMCLI = "/usr/bin/nmcli"', f'NMCLI = "{fake_nmcli}"')
                .replace('OPENCONNECT = "/usr/bin/openconnect"', f'OPENCONNECT = "{fake_oc}"')
                .replace(
                    "def find_profile(name):",
                    'def find_profile(name):\n    return ({"name": name, "uuid": "uuid-1", "authMode": "password", "gateway": "vpn.example.test:443", "username": "ada", "realm": "", "trustedCert": ""}, {"installed": True, "nmcliInstalled": True, "openconnectInstalled": True, "connected": False})\n\ndef _orig_find_profile(name):',
                )
            )
            helper = Path(tmp) / "helper.py"
            helper.write_text(source, encoding="utf-8")
            proc = subprocess.Popen(
                ["python3", "-I", str(helper), "connect-session", "office"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            events = []
            try:
                deadline = time.monotonic() + 8
                step = 0
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    ev = json.loads(line)
                    events.append(ev)
                    if ev.get("event") == "prompt" and step == 0:
                        self.assertEqual(ev["kind"], "password")
                        self.assertTrue(ev["secret"])
                        proc.stdin.write(json.dumps({"answer": "my-super-pw-99"}) + "\n")
                        proc.stdin.flush()
                        step = 1
                    elif ev.get("event") == "prompt" and step == 1:
                        self.assertEqual(ev["kind"], "passcode")
                        proc.stdin.write(json.dumps({"answer": "123456"}) + "\n")
                        proc.stdin.flush()
                        step = 2
                    elif ev.get("event") == "done":
                        break
                proc.wait(timeout=3)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=2)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream and not stream.closed:
                        stream.close()

            done = [ev for ev in events if ev.get("event") == "done"]
            self.assertTrue(done, events)
            self.assertTrue(done[-1]["ok"], done[-1])
            blob = json.dumps(events)
            self.assertNotIn("my-super-pw-99", blob)
            self.assertNotIn("123456", blob)
            self.assertNotIn("topsecretcookie", blob)

    def test_connect_password_session_refuses_untrusted_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_oc = Path(tmp) / "openconnect"
            fake_oc.write_text(
                "#!/usr/bin/env python3\n"
                "import sys, time\n"
                "sys.stdout.write(\"Server certificate verify failed: signer not found\\nEnter 'yes' to accept, 'no' to abort: \")\n"
                "sys.stdout.flush()\n"
                "time.sleep(5)\n",
                encoding="utf-8",
            )
            fake_oc.chmod(0o755)
            source = (
                (ROOT / "fortivpn-ctl.py")
                .read_text(encoding="utf-8")
                .replace('OPENCONNECT = "/usr/bin/openconnect"', f'OPENCONNECT = "{fake_oc}"')
                .replace(
                    "def find_profile(name):",
                    'def find_profile(name):\n    return ({"name": name, "uuid": "uuid-1", "authMode": "password", "gateway": "vpn.example.test:443", "username": "ada", "realm": "", "trustedCert": ""}, {"installed": True, "nmcliInstalled": True, "openconnectInstalled": True, "connected": False})\n\ndef _orig_find_profile(name):',
                )
            )
            helper = Path(tmp) / "helper.py"
            helper.write_text(source, encoding="utf-8")
            proc = subprocess.Popen(
                ["python3", "-I", str(helper), "connect-session", "office"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            events = []
            try:
                deadline = time.monotonic() + 6
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    ev = json.loads(line)
                    events.append(ev)
                    if ev.get("event") == "done":
                        break
                proc.wait(timeout=3)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=2)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream and not stream.closed:
                        stream.close()
            done = [ev for ev in events if ev.get("event") == "done"]
            self.assertTrue(done, events)
            self.assertFalse(done[-1]["ok"])
            self.assertEqual(done[-1]["message"], "Server certificate could not be verified")

    def test_tls_probe_and_saml_cookie_pinning_and_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path, expected_sha = make_self_signed_cert(Path(tmp))
            if not cert_path:
                self.skipTest("openssl not available")

            tls_port = find_free_port()
            saml_port = find_free_port()

            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

            stop_tls = threading.Event()
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", tls_port))
            srv_sock.listen(5)
            srv_sock.settimeout(0.2)

            def serve_tls():
                while not stop_tls.is_set():
                    try:
                        conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        with conn:
                            with server_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                                tls_conn.settimeout(1.0)
                                req = tls_conn.recv(4096).decode("ascii", "replace")
                                if "/remote/saml/auth_id?id=sess-abc-123" in req:
                                    tls_conn.sendall(
                                        b"HTTP/1.1 200 OK\r\n"
                                        b"Set-Cookie: SVPNCOOKIE=saml-secret-xyz; path=/; secure; httponly\r\n"
                                        b"Content-Length: 2\r\n\r\nOK"
                                    )
                                elif "/remote/saml/auth_id?id=sess-large" in req:
                                    tls_conn.sendall(
                                        b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE="
                                        + b"x" * (ctl.MAX_COOKIE_LEN + 1)
                                        + b"; path=/\r\nContent-Length: 0\r\n\r\n"
                                    )
                    except OSError:
                        pass

            t = threading.Thread(target=serve_tls, daemon=True)
            t.start()
            try:
                # 1. probe_cert succeeds and reports exact SHA-256 and subject
                probed = ctl.probe_cert({"gateway": f"127.0.0.1:{tls_port}"})
                self.assertTrue(probed["ok"], probed)
                self.assertEqual(probed["sha256"], expected_sha)
                self.assertIn("vpn.example.test", probed["subject"])

                # 2. Unpinned self-signed cert MUST fail verification (never auto-trust)
                with self.assertRaisesRegex(ValueError, "Server certificate could not be verified"):
                    ctl.fetch_saml_cookie(f"127.0.0.1:{tls_port}", "sess-abc-123", "")

                # 3. Wrong pinned SHA-256 MUST fail
                with self.assertRaisesRegex(ValueError, "Server certificate does not match pinned SHA-256"):
                    ctl.fetch_saml_cookie(f"127.0.0.1:{tls_port}", "sess-abc-123", "0" * 64)

                # 4. Exact pinned SHA-256 succeeds and returns SVPNCOOKIE + pin-sha256
                cookie_pair, pin = ctl.fetch_saml_cookie(f"127.0.0.1:{tls_port}", "sess-abc-123", expected_sha)
                self.assertEqual(cookie_pair, "SVPNCOOKIE=saml-secret-xyz")
                self.assertTrue(pin.startswith("pin-sha256:"), pin)
                with self.assertRaisesRegex(ValueError, "did not return a VPN session cookie"):
                    ctl.fetch_saml_cookie(f"127.0.0.1:{tls_port}", "sess-large", expected_sha)

                # 5. Full connect_saml_session end-to-end with loopback callback + nmcli mock
                fake_nmcli = Path(tmp) / "nmcli"
                fake_nmcli.write_text(
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "if 'passwd-file' in sys.argv:\n"
                    "    idx = sys.argv.index('passwd-file')\n"
                    "    data = open(sys.argv[idx + 1]).read()\n"
                    "    if 'SVPNCOOKIE=saml-secret-xyz' in data and 'pin-sha256:' in data:\n"
                    "        sys.exit(0)\n"
                    "sys.exit(1)\n",
                    encoding="utf-8",
                )
                fake_nmcli.chmod(0o755)
                fake_xdg = Path(tmp) / "xdg-open"
                fake_xdg.write_text(
                    "#!/usr/bin/env python3\nimport sys\n"
                    f"sys.exit(sys.argv[1:] != ['http://127.0.0.1:{saml_port}/start'])\n",
                    encoding="utf-8",
                )
                fake_xdg.chmod(0o755)
                source = (
                    (ROOT / "fortivpn-ctl.py")
                    .read_text(encoding="utf-8")
                    .replace('NMCLI = "/usr/bin/nmcli"', f'NMCLI = "{fake_nmcli}"')
                    .replace('XDG_OPEN = "/usr/bin/xdg-open"', f'XDG_OPEN = "{fake_xdg}"')
                    .replace("SAML_PORT = 8020", f"SAML_PORT = {saml_port}")
                    .replace(
                        "def find_profile(name):",
                        f'def find_profile(name):\n    return ({{"name": name, "uuid": "uuid-sso", "authMode": "saml", "gateway": "127.0.0.1:{tls_port}", "username": "", "realm": "", "trustedCert": "{expected_sha}"}}, {{"installed": True, "nmcliInstalled": True, "openconnectInstalled": True, "connected": False}})\n\ndef _orig_find_profile(name):',
                    )
                )
                helper = Path(tmp) / "helper_saml.py"
                helper.write_text(source, encoding="utf-8")
                proc = subprocess.Popen(
                    ["python3", "-I", str(helper), "connect-session", "office"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                events = []
                try:
                    line = proc.stdout.readline()
                    ev = json.loads(line)
                    events.append(ev)
                    self.assertEqual(ev["event"], "browser")
                    self.assertEqual(callback_get(saml_port, "/other")[0], 404)
                    callback = "/?id=sess-abc-123"
                    self.assertEqual(callback_get(saml_port, callback)[0], 403)
                    self.assertEqual(callback_get(saml_port, "/start", {"Host": "vpn.example.test"})[0], 403)
                    status, headers, _ = callback_get(saml_port, "/start")
                    self.assertEqual(status, 302)
                    self.assertEqual(headers["Location"], f"https://127.0.0.1:{tls_port}/remote/saml/start?redirect=1")
                    self.assertIn("HttpOnly; SameSite=Lax", headers["Set-Cookie"])
                    browser_headers = {
                        "Cookie": headers["Set-Cookie"].split(";", 1)[0],
                        "Sec-Fetch-Mode": "navigate",
                        "Sec-Fetch-Dest": "document",
                        "Sec-Fetch-Site": "cross-site",
                    }
                    self.assertEqual(callback_get(saml_port, callback + "&id=sess-other", browser_headers)[0], 400)
                    status, headers, body = callback_get(saml_port, callback, browser_headers)
                    self.assertEqual(status, 200)
                    self.assertEqual(headers["Cache-Control"], "no-store")
                    self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                    self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
                    number = re.search(r"<code>([0-9]{4})</code>", body)[1]
                    self.assertNotIn("sess-abc-123", body)
                    ready, _, _ = select.select([proc.stdout], [], [], 3)
                    self.assertTrue(ready, "callback was not offered in the panel")
                    events.append(json.loads(proc.stdout.readline()))
                    self.assertEqual(events[-1], {"event": "browserApproval", "numbers": [number]})
                    _, _, other_body = callback_get(saml_port, "/?id=sess-other", browser_headers)
                    other_number = re.search(r"<code>([0-9]{4})</code>", other_body)[1]
                    self.assertNotEqual(other_number, number)
                    ready, _, _ = select.select([proc.stdout], [], [], 3)
                    self.assertTrue(ready, "second callback was not offered in the panel")
                    events.append(json.loads(proc.stdout.readline()))
                    self.assertEqual(events[-1], {"event": "browserApproval", "numbers": [number, other_number]})
                    wrong_number = next(candidate for candidate in ("1111", "2222", "3333")
                                        if candidate not in (number, other_number))
                    proc.stdin.write(json.dumps({"approveBrowser": wrong_number}) + "\n")
                    proc.stdin.flush()
                    ready, _, _ = select.select([proc.stdout], [], [], 0.3)
                    self.assertFalse(ready, "the connection started without a matching panel approval")
                    proc.stdin.write(json.dumps({"approveBrowser": number}) + "\n")
                    proc.stdin.flush()
                    for rest in proc.stdout:
                        if rest.strip():
                            events.append(json.loads(rest))
                    proc.wait(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate(timeout=2)
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        if stream and not stream.closed:
                            stream.close()

                done = [ev for ev in events if ev.get("event") == "done"]
                self.assertTrue(done, events)
                self.assertTrue(done[-1]["ok"], done[-1])
                blob = json.dumps(events)
                self.assertNotIn("saml-secret-xyz", blob)
                self.assertNotIn("sess-abc-123", blob)
            finally:
                stop_tls.set()
                srv_sock.close()
                t.join(timeout=2)

    def test_connect_saml_session_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            saml_port = find_free_port()
            fake_xdg = Path(tmp) / "xdg-open"
            fake_xdg.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_xdg.chmod(0o755)
            source = (
                (ROOT / "fortivpn-ctl.py")
                .read_text(encoding="utf-8")
                .replace('XDG_OPEN = "/usr/bin/xdg-open"', f'XDG_OPEN = "{fake_xdg}"')
                .replace("SAML_PORT = 8020", f"SAML_PORT = {saml_port}")
                .replace(
                    "def find_profile(name):",
                    'def find_profile(name):\n    return ({"name": name, "uuid": "uuid-sso", "authMode": "saml", "gateway": "vpn.example.test:443", "username": "", "realm": "", "trustedCert": ""}, {"installed": True, "nmcliInstalled": True, "openconnectInstalled": True, "connected": False})\n\ndef _orig_find_profile(name):',
                )
            )
            helper = Path(tmp) / "helper_cancel.py"
            helper.write_text(source, encoding="utf-8")
            proc = subprocess.Popen(
                ["python3", "-I", str(helper), "connect-session", "office"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            events = []
            try:
                ev = json.loads(proc.stdout.readline())
                events.append(ev)
                self.assertEqual(ev["event"], "browser")
                proc.stdin.write(json.dumps({"cancel": True}) + "\n")
                proc.stdin.flush()
                for rest in proc.stdout:
                    if rest.strip():
                        events.append(json.loads(rest))
                proc.wait(timeout=4)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=2)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream and not stream.closed:
                        stream.close()
            done = [e for e in events if e.get("event") == "done"]
            self.assertTrue(done, events)
            self.assertFalse(done[-1]["ok"])
            self.assertEqual(done[-1]["message"], "Login canceled")

    def test_activate_openconnect_rejects_newline_injection(self):
        emitted = []
        old_emit = ctl.emit
        old_find = ctl.find_binary
        ctl.emit = emitted.append
        ctl.find_binary = lambda pref, name: "/usr/bin/nmcli"
        try:
            rc = ctl.activate_openconnect_with_cookie("uuid-1", "vpn.example.test:443", "SVPNCOOKIE=bad\nevil:1", "pin-sha256:abc")
        finally:
            ctl.emit = old_emit
            ctl.find_binary = old_find
        self.assertEqual(rc, 2)
        self.assertEqual(emitted[-1], {"event": "done", "ok": False, "message": "Login failed"})

    def test_saml_callback_connection_limit_and_deadline(self):
        with patch.object(ctl, "SAML_REQUEST_TIMEOUT", 0.6):
            with ctl.SamlCallbackServer(0, "https://vpn.example.test:443", "office", "vpn.example.test:443") as server:
                # Drive accepts synchronously so the test knows exactly when slots are occupied.
                server.timeout = 1
                connections = []
                try:
                    for _ in range(ctl.SAML_MAX_CONNECTIONS):
                        conn = socket.create_connection(server.server_address, timeout=2)
                        connections.append(conn)
                        conn.sendall(b"GET /start HTTP/1.1\r\n")
                        server.handle_request()
                    with socket.create_connection(server.server_address, timeout=2) as extra:
                        server.handle_request()
                        self.assertEqual(extra.recv(1), b"")
                    for conn in connections:
                        self.assertEqual(conn.recv(1), b"")
                finally:
                    for conn in connections:
                        conn.close()

    def test_saml_confirmation_consumes_exactly_one_callback(self):
        with ctl.SamlCallbackServer(0, "https://vpn.example.test:443", "office", "vpn.example.test:443") as server:
            binding = server.bind_browser()
            status, number = server.callback_number(binding, "sess-office")
            self.assertEqual(status, 200)
            self.assertEqual(server.callback_number(binding, "sess-office"), (200, number))
            self.assertEqual(server.take_session(number), "")
            self.assertEqual(server.approval_numbers(), [])
            server.mark_displayed(number)
            self.assertEqual(server.approval_numbers(), [number])
            self.assertEqual(server.take_session(number), "sess-office")
            self.assertEqual(server.take_session(number), "")
            self.assertEqual(server.callback_number(binding, "sess-other"), (403, ""))

    def test_activation_with_full_pipe_handles_transfer_cancel_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_nmcli = Path(tmp) / "nmcli"
            fake_nmcli.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys, time\n"
                "mode = os.environ['FORTIVPN_TEST_READER']\n"
                "if mode in ('read', 'diagnostic'):\n"
                "    with open(sys.argv[-1]) as pipe:\n"
                "        data = pipe.read()\n"
                f"    assert data.splitlines()[1] == 'vpn.secrets.cookie:SVPNCOOKIE=' + 'x' * {ctl.MAX_COOKIE_LEN}\n"
                "    if mode == 'diagnostic':\n"
                "        print('Login failed for ' + data.splitlines()[1].partition('=')[2], file=sys.stderr)\n"
                "        sys.exit(1)\n"
                "else:\n"
                "    time.sleep(8)\n",
                encoding="utf-8",
            )
            fake_nmcli.chmod(0o755)
            runner = (
                "import fcntl, os, runpy\n"
                f"scope = runpy.run_path({str(ROOT / 'fortivpn-ctl.py')!r})\n"
                "activate = scope['activate_openconnect_with_cookie']\n"
                f"activate.__globals__.update(NMCLI={str(fake_nmcli)!r}, ACTIVATE_TIMEOUT=0.8)\n"
                "original_pipe = os.pipe\n"
                "def small_pipe():\n"
                "    rfd, wfd = original_pipe()\n"
                "    fcntl.fcntl(wfd, fcntl.F_SETPIPE_SZ, 4096)\n"
                "    return rfd, wfd\n"
                "os.pipe = small_pipe\n"
                f"cookie = 'SVPNCOOKIE=' + 'x' * {ctl.MAX_COOKIE_LEN}\n"
                "raise SystemExit(activate('uuid-1', 'vpn.example.test:443', cookie, 'pin-sha256:abc'))\n"
            )
            for mode, payload, expected in (
                ("read", "", "Connected"),
                ("diagnostic", "", "Login failed for"),
                ("wait", '{"cancel": true}\n', "Login canceled"),
                ("wait", '{"answer":', "Login timed out"),
            ):
                with self.subTest(mode=mode, expected=expected):
                    with subprocess.Popen(
                        ["python3", "-c", runner],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, env={**os.environ, "FORTIVPN_TEST_READER": mode},
                    ) as proc:
                        try:
                            if payload:
                                proc.stdin.write(payload)
                                proc.stdin.flush()
                            proc.wait(timeout=4)
                            result = json.loads(proc.stdout.read())
                            self.assertEqual(result["message"], expected)
                            self.assertEqual(proc.returncode, 0 if expected == "Connected" else 2)
                            self.assertEqual(proc.stderr.read(), "")
                        finally:
                            if proc.poll() is None:
                                proc.kill()


class TranslationAndQmlSafetyTest(unittest.TestCase):
    def test_manifest_schema_and_no_symlinks(self):
        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schemaVersion"], 1)
        self.assertEqual(manifest["id"], "io.github.gbordiga.forti-vpn-panel")
        self.assertEqual(manifest["name"], "forti-vpn-panel")
        self.assertIn("unofficial", manifest["description"].lower())
        for ep in manifest["entryPoints"].values():
            self.assertFalse(ep.startswith("/"))
            self.assertNotIn("..", ep)
            self.assertTrue((ROOT / ep).is_file())
        for path in ROOT.rglob("*"):
            if ".git" in path.parts:
                continue
            self.assertFalse(path.is_symlink(), f"Symlink not allowed: {path}")

    def test_i18n_keys_match_and_fully_used(self):
        en = json.loads((ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
        it = json.loads((ROOT / "i18n" / "it.json").read_text(encoding="utf-8"))
        self.assertEqual(set(en.keys()), set(it.keys()))

        panel = (ROOT / "Panel.qml").read_text(encoding="utf-8")
        model = (ROOT / "Model.js").read_text(encoding="utf-8")
        used_in_panel = set(re.findall(r'strings\.t\("([^"]+)"\)', panel))
        used_in_model = set(re.findall(r'"(error\.[A-Za-z0-9_]+)"', model))
        all_used = used_in_panel | used_in_model
        for key in all_used:
            self.assertIn(key, en, f"Missing i18n key {key}")
        unused = set(en.keys()) - all_used
        self.assertEqual(unused, set(), f"Unused i18n keys: {unused}")

    def test_qml_rules_ui_safety_and_security(self):
        panel = (ROOT / "Panel.qml").read_text(encoding="utf-8")
        self.assertIn("pragma ComponentBehavior: Bound", panel)
        self.assertIn("import qs.Commons as Commons", panel)
        self.assertIn("Commons.ShellIpc", panel)
        self.assertNotRegex(panel, r"(?<![A-Za-z0-9_.])Color\.")
        self.assertNotIn("pluginRegistry.", panel)
        self.assertNotIn('serviceFor("omarchy.', panel)

        # Every Text { ... } block in Panel.qml must declare textFormat: Text.PlainText
        text_blocks = list(re.finditer(r"(?m)^\s*Text\s*\{", panel))
        self.assertTrue(text_blocks)
        for match in text_blocks:
            snippet = panel[match.start() : match.start() + 450]
            self.assertIn("textFormat: Text.PlainText", snippet, f"Text without PlainText near offset {match.start()}")

        # Every Repeater must declare required property on its delegate
        for match in re.finditer(r"Repeater\s*\{", panel):
            snippet = panel[match.start() : match.start() + 300]
            self.assertIn("required property", snippet)

        # No privilege escalation in helper
        helper = (ROOT / "fortivpn-ctl.py").read_text(encoding="utf-8")
        self.assertNotIn("sudo", helper)
        self.assertNotIn("pkexec", helper)

        # README negation wording for marketplace scanner
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("does not require sudo", readme)
        self.assertIn("does not use pkexec", readme)

    def test_missing_backend_copy_and_error_suppression(self):
        panel = (ROOT / "Panel.qml").read_text(encoding="utf-8")
        service = (ROOT / "Service.qml").read_text(encoding="utf-8")
        self.assertIn('strings.t("action.copy")', panel)
        self.assertIn('strings.t("action.copied")', panel)
        self.assertIn('strings.t("error.copy")', panel)
        self.assertIn("onClicked: forti.copyText(root.missingInstallCommand)", panel)
        self.assertIn('copyProcess.command = ["wl-copy"]', service)
        self.assertIn("signal copied(bool ok)", service)
        self.assertIn("!(root.missingBackendVisible && root.isMissingDependencyError)", panel)

    def test_model_js_markup_neutralization(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        model_src = (ROOT / "Model.js").read_text(encoding="utf-8").replace(".pragma library", "")
        script = (
            model_src
            + "\nconst assert = require('assert');\n"
            + "assert.strictEqual(plainText('<img src=\"https://evil.test/x\">office<b>1</b>'), 'office1');\n"
            + "const tip = tooltip({installed:true, connected:true, connection:'<b>office</b>', virtualIp:'10.8.0.12'}, 'FortiVPN: Connected', 'FortiVPN: Disconnected');\n"
            + "assert.strictEqual(tip, 'FortiVPN: Connected · office · 10.8.0.12');\n"
            + "assert.strictEqual(isValidSha256('AA:'.repeat(31) + 'AA'), true);\n"
            + "assert.strictEqual(isValidSha256('not-hex'), false);\n"
            + "assert.strictEqual(formatDuration(754), '12:34');\n"
            + "assert.strictEqual(profileMeta({gateway:'vpn.example.test:443', authMode:'saml', realm:'corp'}), 'vpn.example.test:443 · SSO · corp');\n"
        )
        res = subprocess.run([node, "-e", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
