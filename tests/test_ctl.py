import importlib.util
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("fortivpn_ctl", ROOT / "fortivpn-ctl.py")
ctl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ctl)


class ParserAndValidationTest(unittest.TestCase):
    def test_split_gateway(self):
        self.assertEqual(ctl.split_gateway("vpn.example.test"), ("vpn.example.test", "443"))
        self.assertEqual(ctl.split_gateway("vpn.example.test:10443"), ("vpn.example.test", "10443"))
        self.assertEqual(ctl.split_gateway("10.8.0.1:443"), ("10.8.0.1", "443"))
        self.assertEqual(ctl.split_gateway("vpn.example.test:0"), ("", ""))
        self.assertEqual(ctl.split_gateway("vpn.example.test:99999"), ("", ""))
        self.assertEqual(ctl.split_gateway("https://vpn.example.test"), ("", ""))
        self.assertEqual(ctl.split_gateway("bad host"), ("", ""))

    def test_validate_password_profile(self):
        cleaned, err = ctl.validate_profile({
            "name": "office",
            "authMode": "password",
            "gateway": "vpn.example.test:10443",
            "username": "ada",
            "realm": "corp",
            "trustedCert": "a" * 64,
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
        _, err = ctl.validate_profile({"name": "bad name", "gateway": "vpn.example.test"})
        self.assertIn("letters", err)
        _, err = ctl.validate_profile({"name": "office", "gateway": "vpn.example.test", "trustedCert": "not-sha256"})
        self.assertIn("64-character", err)
        _, err = ctl.validate_profile({"name": "office", "gateway": ""})
        self.assertEqual(err, "Gateway address is required")

    def test_split_terse_and_vpn_data(self):
        cols = ctl.split_terse(r"my\:vpn:1111-2222:vpn:yes:vpn0")
        self.assertEqual(cols, ["my:vpn", "1111-2222", "vpn", "yes", "vpn0"])
        data = ctl.parse_vpn_data("protocol = fortinet, gateway = vpn.example.test:443, user = ada, trusted-cert = " + "b" * 64)
        self.assertEqual(data["protocol"], "fortinet")
        self.assertEqual(data["gateway"], "vpn.example.test:443")
        self.assertEqual(data["user"], "ada")
        self.assertEqual(data["trusted-cert"], "b" * 64)

    def test_parse_openconnect_auth_and_prompts(self):
        parsed = ctl.parse_openconnect_auth_output(
            "COOKIE='SVPNCOOKIE=secret-token'\nHOST='10.0.0.1'\nFINGERPRINT='pin-sha256:abc123'\n"
        )
        self.assertEqual(parsed["COOKIE"], "SVPNCOOKIE=secret-token")
        self.assertEqual(parsed["FINGERPRINT"], "pin-sha256:abc123")
        self.assertEqual(ctl.classify_openconnect_prompt("Password:")["kind"], "password")
        self.assertEqual(ctl.classify_openconnect_prompt("FortiToken:")["kind"], "passcode")
        self.assertEqual(ctl.classify_openconnect_prompt("Enter 'yes' to accept")["event"], "cert_error")

    def test_clip_strips_markup(self):
        self.assertEqual(ctl.clip("<img src='https://example.invalid/x'>hello<b>world</b>"), "helloworld")


class HelperOperationsTest(unittest.TestCase):
    def test_snapshot_parses_active_openconnect_fortinet(self):
        old_find = ctl.find_binary
        old_oc_service = ctl.NM_OPENCONNECT_SERVICE
        old_run = ctl.run_nmcli
        old_stats = ctl.read_dev_stats
        with tempfile.TemporaryDirectory() as tmp:
            fake_oc = Path(tmp) / "nm-openconnect-service.name"
            fake_oc.write_text("[VPN Connection]\nname=openconnect\n", encoding="utf-8")
            ctl.NM_OPENCONNECT_SERVICE = fake_oc
            ctl.find_binary = lambda pref, name: f"/usr/bin/{name}"
            ctl.read_dev_stats = lambda dev: (1234, 5678)

            def fake_run(args, timeout=10):
                if args[:3] == ["-t", "-f", "NAME,UUID,TYPE,ACTIVE,DEVICE"]:
                    return 0, "office:uuid-1:vpn:yes:vpn0\nother-oc:uuid-2:vpn:no:--\n", ""
                if "uuid-1" in args:
                    return 0, (
                        "connection.id:office\n"
                        "connection.uuid:uuid-1\n"
                        "connection.timestamp:0\n"
                        "vpn.service-type:org.freedesktop.NetworkManager.openconnect\n"
                        "vpn.data:protocol = fortinet, forti-auth = password, gateway = vpn.example.test\\:443, user = ada, realm = corp\n"
                        "IP4.ADDRESS:10.8.0.12/32\n"
                        "IP4.DNS:10.8.0.1\n"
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
        self.assertEqual(snap["virtualIp"], "10.8.0.12")
        self.assertEqual(snap["recvBytes"], 1234)
        self.assertEqual(snap["sentBytes"], 5678)
        self.assertEqual(len(snap["profiles"]), 1)
        self.assertEqual(snap["profiles"][0]["authMode"], "password")

    def test_connect_password_session_interactive_prompts(self):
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


class TranslationAndQmlSafetyTest(unittest.TestCase):
    def test_i18n_keys_match(self):
        en = json.loads((ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
        it = json.loads((ROOT / "i18n" / "it.json").read_text(encoding="utf-8"))
        self.assertEqual(set(en.keys()), set(it.keys()))

    def test_model_error_keys_exist_in_i18n(self):
        en = json.loads((ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
        model = (ROOT / "Model.js").read_text(encoding="utf-8")
        keys = re.findall(r'"(error\.[A-Za-z0-9_]+)"', model)
        self.assertTrue(keys)
        for key in keys:
            self.assertIn(key, en, f"Missing i18n key {key}")

    def test_qml_rules_and_security(self):
        panel = (ROOT / "Panel.qml").read_text(encoding="utf-8")
        self.assertIn("pragma ComponentBehavior: Bound", panel)
        self.assertIn("import qs.Commons as Commons", panel)
        self.assertNotRegex(panel, r"(?<![A-Za-z0-9_.])Color\.")
        self.assertNotIn("pluginRegistry.", panel)
        helper = (ROOT / "fortivpn-ctl.py").read_text(encoding="utf-8")
        self.assertNotIn("sudo", helper)
        self.assertNotIn("pkexec", helper)


if __name__ == "__main__":
    unittest.main()
