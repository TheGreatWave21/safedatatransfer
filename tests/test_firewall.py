"""Firewall check: a once-denied Windows Firewall prompt leaves Block rules that make the
sender time out silently. sdt reads them (read-only) and says so before waiting."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from safedatatransfer.common import firewall
from safedatatransfer.local_drop import commands, protocol

PY = r"C:\Users\someone\AppData\Local\Python\pythoncore-3.14-64\python.exe"
PROGS = {firewall._norm(PY)}
PORT = protocol.TCP_PORT

# What Windows writes when its prompt is denied / allowed (seen on a real PC; path changed).
DENIED_TCP = (r"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=6|Profile=Public|"
              rf"App={PY.lower()}|Name=python.exe|Desc=python.exe|")
DENIED_UDP = DENIED_TCP.replace("Protocol=6", "Protocol=17")
ALLOWED = DENIED_TCP.replace("Action=Block", "Action=Allow")


def check(rule: str, profile: str | None = "Public"):
    return firewall.blocking(firewall.parse_rule(rule), PROGS, PORT, profile)


class RuleTests(unittest.TestCase):
    def test_denied_prompt_rule_is_found(self):
        rule = check(DENIED_TCP)
        self.assertIsNotNone(rule)
        self.assertEqual(rule.profiles, ("Public",))

    def test_rules_that_do_not_block_us(self):
        self.assertIsNone(check(ALLOWED))
        self.assertIsNone(check(DENIED_UDP))                                   # UDP only
        self.assertIsNone(check(DENIED_TCP.replace("Active=TRUE", "Active=FALSE")))
        self.assertIsNone(check(DENIED_TCP.replace("Dir=In", "Dir=Out")))
        self.assertIsNone(check(DENIED_TCP.replace(PY.lower(), r"C:\other\app.exe")))
        self.assertIsNone(check(DENIED_TCP + "LPort=443|"))                    # another port
        self.assertIsNone(check(DENIED_TCP + "RA4=10.0.0.0/8|"))               # some addresses
        self.assertIsNone(check(DENIED_TCP.replace(f"App={PY.lower()}|", "")))  # all programs
        self.assertIsNone(check(DENIED_TCP, profile="Private"))                # Public only

    def test_rules_that_do_block_us(self):
        self.assertIsNotNone(check(DENIED_TCP.replace("Protocol=6|", "")))     # any protocol
        self.assertIsNotNone(check(DENIED_TCP + f"LPort={PORT}|"))
        self.assertIsNotNone(check(DENIED_TCP + "LPort=47000-48000|"))
        all_profiles = DENIED_TCP.replace("Profile=Public|", "")
        self.assertEqual(check(all_profiles, profile="Private").profiles,
                         ("Domain", "Private", "Public"))
        self.assertIsNotNone(check(DENIED_TCP, profile=None))                  # any profile

    def test_program_path_matching_ignores_case_and_env_vars(self):
        with mock.patch.dict("os.environ", {"PYHOME": r"C:\Users\someone\AppData\Local\Python"}):
            rule = DENIED_TCP.replace(PY.lower(), r"%PYHOME%\PYTHONCORE-3.14-64\python.exe")
            self.assertIsNotNone(check(rule))

    def test_message_says_what_and_how(self):
        msg = firewall.explain([check(DENIED_TCP)], "a Wi-Fi Direct link is a Public network")
        self.assertIn("python.exe", msg)
        self.assertIn("Public", msg)
        self.assertIn("Allow an app through firewall", msg)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_reading_the_real_rules_works_without_admin(self):
        self.assertIsInstance(firewall.find_block_rules(PORT), list)


class ReceiveTests(unittest.TestCase):
    def _rules(self, *rules):
        return mock.patch.object(firewall, "find_block_rules", return_value=list(rules))

    def test_wifi_direct_receive_stops_before_advertising(self):
        rule = check(DENIED_TCP)
        with tempfile.TemporaryDirectory() as t, self._rules(rule), \
                mock.patch.object(commands.wifidirect, "Advertiser") as adv:
            with self.assertRaises(commands.FirewallBlocked) as cm:
                commands.receive(Path(t), "wifi-direct", False, None,
                                 commands.Hooks(log=lambda m: None))
            adv.assert_not_called()  # never visible nearby while it could not work
        self.assertIn("python.exe", str(cm.exception))

    def test_wifi_direct_checks_the_public_profile(self):
        with self._rules() as find:
            commands.check_firewall("wifi-direct")
        find.assert_called_once_with(PORT, profile="Public")

    def test_lan_only_warns(self):
        logged = []
        with self._rules(check(DENIED_TCP)):
            commands.check_firewall("lan", logged.append)
        self.assertTrue(logged and logged[0].startswith("WARNING"))

    def test_no_rules_no_message(self):
        logged = []
        with self._rules():
            commands.check_firewall("wifi-direct", logged.append)
            commands.check_firewall("lan", logged.append)
        self.assertEqual(logged, [])


if __name__ == "__main__":
    unittest.main()
