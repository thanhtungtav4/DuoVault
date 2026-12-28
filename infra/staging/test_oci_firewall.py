"""OCI firewall fixtures. Never invoke host iptables, systemd, or SSH."""
import ipaddress
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import oci_firewall as fw

# Representative OCI Ubuntu rules.v4 including the default broad SSH rule
# and essential iSCSI link-local paths. Test-only addresses, not a VPS dump.
V4 = """# OCI-style fixture
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:InstanceServices - [0:0]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
-A OUTPUT -d 169.254.0.0/16 -j InstanceServices
-A InstanceServices -d 169.254.0.2/32 -p tcp -m owner --uid-owner 0 -m tcp --dport 3260 -j ACCEPT
-A InstanceServices -d 169.254.2.0/24 -p tcp -m owner --uid-owner 0 -m tcp --dport 3260 -j ACCEPT
-A InstanceServices -d 169.254.0.0/16 -j REJECT --reject-with icmp-host-prohibited
COMMIT
"""
V6 = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p ipv6-icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp6-adm-prohibited
COMMIT
"""
DOCKER = V4.replace(":InstanceServices -", ":DOCKER - [0:0]\n:InstanceServices -").replace("-A FORWARD -j REJECT", "-A FORWARD -j DOCKER\n-A FORWARD -j REJECT")
NET = ipaddress.ip_network("192.0.2.9/32")
SSH1 = ["192.0.2.9", 41000, "192.0.2.10", 22]
SSH2 = ["192.0.2.9", 41001, "192.0.2.10", 22]


class RuleTest(unittest.TestCase):
    def test_v4_preserves_every_original_line_and_boot_volume_path(self):
        desired, steps = fw.transform(V4, NET, 4, persistent=True)
        self.assertEqual("".join(line for line in desired.splitlines(keepends=True) if fw.PREFIX not in line), V4)
        self.assertEqual([x[0] for x in steps], [1, 2, 7, 8])
        _, inputs, _ = fw.parse(desired)
        self.assertIn("ssh-allow", inputs[0][1][inputs[0][1].index("--comment") + 1])
        self.assertIn("ssh-deny", inputs[1][1][inputs[1][1].index("--comment") + 1])
        self.assertEqual(inputs[-3][1][inputs[-3][1].index("--dport") + 1], "80")
        self.assertEqual(inputs[-2][1][inputs[-2][1].index("--dport") + 1], "443")
        self.assertEqual(fw.transform(desired, NET, 4, persistent=True), (desired, []))

    def test_ipv6_restricts_opposite_family_and_preserves_icmp(self):
        desired, _ = fw.transform(V6, NET, 6, persistent=True)
        self.assertNotIn(fw.PREFIX + "ssh-allow", desired)
        self.assertIn(fw.PREFIX + "ssh-deny", desired)
        self.assertEqual("".join(line for line in desired.splitlines(keepends=True) if fw.PREFIX not in line), V6)
        v6net = ipaddress.ip_network("2001:db8:1::/64")
        desired, _ = fw.transform(V6, v6net, 6, persistent=True)
        self.assertIn("-s 2001:db8:1::/64", desired)
        opposite, _ = fw.transform(V4, v6net, 4, persistent=True)
        self.assertNotIn(fw.PREFIX + "ssh-allow", opposite)

    def test_refuses_missing_vendor_path_unknown_layout_and_docker_saved_rules(self):
        for raw in [V4.replace("169.254.2.0/24", "192.0.2.0/24"), V4.replace("-A INPUT -j REJECT --reject-with icmp-host-prohibited\n", ""),
                    V4.replace("*filter", "*nat"), DOCKER, V4.replace(":InstanceServices -", ":ufw-user-input - [0:0]\n:InstanceServices -"), V4 + "*nat\n:DOCKER - [0:0]\nCOMMIT\n"]:
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                fw.transform(raw, NET, 4, persistent=True)
        live, steps = fw.transform(DOCKER, NET, 4, persistent=False)
        self.assertIn("-A FORWARD -j DOCKER", live)
        self.assertTrue(steps)

    def test_refuses_moved_partial_duplicate_marker_and_cidr_change(self):
        desired, _ = fw.transform(V4, NET, 4, persistent=True)
        rules = desired.splitlines(keepends=True)
        allow = next(line for line in rules if fw.PREFIX + "ssh-allow" in line)
        for raw in [desired.replace(allow, ""), desired.replace(allow, allow * 2), desired.replace(allow, "").replace("-A INPUT -j REJECT", allow + "-A INPUT -j REJECT")]:
            with self.assertRaises(ValueError): fw.transform(raw, NET, 4, persistent=True)
        with self.assertRaises(ValueError): fw.transform(desired, ipaddress.ip_network("192.0.2.8/32"), 4, persistent=True)

    def test_normalizes_live_implicit_reject_and_host_mask(self):
        desired, _ = fw.transform(V4, NET, 4, persistent=True)
        saved = desired.replace("-s 192.0.2.9/32", "-s 192.0.2.9").replace(f"--comment {fw.PREFIX}ssh-deny -j REJECT", f'--comment "{fw.PREFIX}ssh-deny" -j REJECT --reject-with icmp-port-unreachable')
        self.assertEqual(fw.transform(saved, NET, 4, persistent=False), (saved, []))

    def test_ssh_scope_and_ports(self):
        self.assertEqual(fw.connection("192.0.2.9 41000 192.0.2.10 22", NET), SSH1)
        for value in ("", "192.0.2.8 41000 192.0.2.10 22", "192.0.2.9 0 192.0.2.10 22", "192.0.2.9 41000 192.0.2.10 443"):
            with self.assertRaises(ValueError): fw.connection(value, NET)


class FakeHostTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.rules = root / "rules"; self.rules.mkdir()
        self.state = root / "state"; self.state.mkdir()
        self.ssh = root / "ssh.conf"
        (self.rules / "rules.v4").write_text(V4); (self.rules / "rules.v6").write_text(V6)
        self.live = {4: DOCKER, 6: V6}
        self.events = []; self.timer = False; self.fail_v6 = False; self.fail_persist = False
        self.real_atomic = fw.atomic
        for key, value in dict(RULES=self.rules, STATE=self.state, SSH_CONFIG=self.ssh,
                               read_rules=self.read_rules, live=lambda version: self.live[version],
                               run=self.run_fake, live_edit=self.edit, boot_id=lambda: "fixture-boot",
                               ssh_original=self.ssh_original, atomic=self.atomic).items():
            p = patch.object(fw, key, value); p.start(); self.addCleanup(p.stop)

    def read_rules(self, version): return (self.rules / f"rules.v{version}").read_text(), 0o600
    def ssh_original(self): return self.ssh.read_text() if self.ssh.exists() else None

    def atomic(self, path, text, mode=0o600):
        if self.fail_persist and path == self.rules / "rules.v6":
            self.fail_persist = False
            raise OSError("fixture persist failure")
        self.real_atomic(path, text, mode)

    def run_fake(self, args, *, data=None, check=True):
        self.events.append(tuple(args))
        if args[0] == "systemd-run":
            self.timer = True
            self.assertEqual(args[-2], "rollback")
            self.assertEqual(args[-1], fw.get_journal()["unit"])
        if args[:2] == ["systemctl", "is-active"]: self.assertTrue(self.timer)
        if args[:2] == ["systemctl", "stop"]: self.timer = False
        if args[0].endswith("-restore"):
            self.assertEqual(args[1:], ["--wait", "10", "--test"]); self.assertIsNotNone(data)
        stdout = fw.SSH_POLICY.lower() if "-T" in args else ""
        return subprocess.CompletedProcess(args, 0, stdout, "")

    def edit(self, version, action, *args):
        self.assertTrue(self.timer, "no firewall edit before rollback timer")
        self.events.append((version, action, *args))
        lines, inputs, _ = fw.parse(self.live[version], require_terminal=False)
        if action == "-I":
            if self.fail_v6 and version == 6:
                self.fail_v6 = False
                raise subprocess.CalledProcessError(1, "fixture insert")
            idx = int(args[0]); line_i = inputs[idx-1][0]
            lines.insert(line_i, "-A INPUT " + " ".join(args[1:]) + "\n")
        else:
            self.assertEqual(action, "-D")
            line_i = next(i for i, rule in inputs if rule[2:] == list(args))
            del lines[line_i]
        self.live[version] = "".join(lines)

    def test_confirm_new_connection_persist_only_vendor_then_idempotent(self):
        fw.prepare(NET, SSH1, "ubuntu")
        pending = fw.get_journal(); self.assertEqual(pending["state"], "pending")
        self.assertTrue(self.ssh.exists()); self.assertTrue(self.timer)
        self.assertEqual(self.read_rules(4)[0], V4); self.assertEqual(self.read_rules(6)[0], V6)
        with self.assertRaises(ValueError): fw.confirm(NET, SSH1, "ubuntu")
        fw.confirm(NET, SSH2, "ubuntu")
        self.assertEqual(fw.get_journal()["state"], "confirmed")
        self.assertFalse(self.timer)
        self.assertNotIn("DOCKER", self.read_rules(4)[0]); self.assertIn("DOCKER", self.live[4])
        self.assertEqual(self.read_rules(4)[0], fw.transform(V4, NET, 4, persistent=True)[0])
        count = len([event for event in self.events if isinstance(event[0], int)])
        fw.prepare(NET, SSH2, "ubuntu")
        self.assertEqual(count, len([event for event in self.events if isinstance(event[0], int)]))

    def test_unconfirmed_timer_rolls_back_both_families_and_ssh(self):
        fw.prepare(NET, SSH1, "ubuntu")
        data = fw.get_journal(); self.assertTrue(self.timer)
        fw.rollback(data)
        self.assertEqual(fw.get_journal()["state"], "rolled_back")
        self.assertEqual(self.live, {4: DOCKER, 6: V6})
        self.assertEqual(self.read_rules(4)[0], V4); self.assertEqual(self.read_rules(6)[0], V6)
        self.assertFalse(self.ssh.exists())

    def test_partial_live_failure_reverts_exactly(self):
        self.fail_v6 = True
        with self.assertRaises(subprocess.CalledProcessError): fw.prepare(NET, SSH1, "ubuntu")
        self.assertEqual(self.live, {4: DOCKER, 6: V6}); self.assertFalse(self.ssh.exists())
        self.assertEqual(fw.get_journal()["state"], "rolled_back")

    def test_partial_persistence_failure_reverts_both_files_and_live(self):
        fw.prepare(NET, SSH1, "ubuntu"); self.fail_persist = True
        with self.assertRaises(OSError): fw.confirm(NET, SSH2, "ubuntu")
        self.assertEqual(self.read_rules(4)[0], V4); self.assertEqual(self.read_rules(6)[0], V6)
        self.assertEqual(self.live, {4: DOCKER, 6: V6}); self.assertFalse(self.ssh.exists())
        self.assertEqual(fw.get_journal()["state"], "rolled_back")

    def test_expired_confirmation_denied_and_old_timer_fenced(self):
        fw.prepare(NET, SSH1, "ubuntu"); old = fw.get_journal()
        old["deadline"] = 0; fw.journal(old)
        with self.assertRaises(ValueError): fw.confirm(NET, SSH2, "ubuntu")
        fw.rollback(old)
        fw.prepare(NET, SSH1, "ubuntu"); new = fw.get_journal()
        self.assertNotEqual(old["unit"], new["unit"])
        # Simulate the old unit's callback: it must not touch the new trial.
        with patch.object(fw, "rollback") as callback:
            fw.rollback_for_unit(old["unit"])
            callback.assert_not_called()
        self.assertEqual(fw.get_journal()["state"], "pending")
        fw.rollback(new)


if __name__ == "__main__": unittest.main()
