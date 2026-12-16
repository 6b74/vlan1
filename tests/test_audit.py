"""Run from the project root: python3 -m unittest -v tests.test_audit"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import audit  # noqa: E402

DOC = audit.load_rules(ROOT / "rules" / "ios_xe.json")
HEAD, TAIL = "hostname T1\nversion 17.9\nip cef\nservice nagle\n", "end\n"


def cfg(body, name="t.cfg", host=None):
    text = HEAD + body + TAIL
    return audit.parse(name, (text.replace("T1", host) if host else text).encode())


def ids(body):
    return {f.rule_id for f in audit.evaluate(cfg(body), DOC)}


def route_loops(*bodies):
    cfgs = [cfg(b, f"r{n}.cfg", f"R{n}") for n, b in enumerate(bodies, 1)]
    rule = next(r for r in DOC["rules"] if r["check_type"] == "static_route_loop")
    return audit.static_route_loops(cfgs, rule)


def link(addr, *routes):
    return f"interface Gi0/0\n ip address {addr} 255.255.255.252\n" + "".join(f"ip route {r}\n" for r in routes)


ACCESS = "interface Gi1/0/1\n switchport mode access\n"
TRUNK = "interface Gi1/0/1\n switchport mode trunk\n"
# One config per rule that must trigger it. A rule nobody can trigger is a rule that does nothing.
FIRES = {
    "CRED-001": "enable password 7 0822455D0A16\n", "CRED-002": "username bob password Zx9-long\n",
    "CRED-003": "enable secret 5 $1$aaaa$bbbbbbbbbbbb\n", "CRED-004": "tacacs server A\n key 7 0822455D0A16\n",
    "CRED-006": "", "MGMT-001": "ip http server\n", "MGMT-002": "ip http secure-server\n",
    "MGMT-003": "line vty 0 4\n transport input all\n", "MGMT-004": "line vty 5 15\n login\n",
    "MGMT-005": "line vty 0 4\n transport input ssh\n", "MGMT-006": "line vty 0 4\n no login\n",
    "MGMT-007": "line vty 0 4\n privilege level 15\n", "MGMT-008": "line con 0\n exec-timeout 0 0\n",
    "MGMT-009": "", "MGMT-010": "snmp-server community abc view V RW 10\n",
    "MGMT-011": "snmp-server community abc RO\n", "MGMT-012": ACCESS, "MGMT-013": "tftp-server flash:x\n",
    "MGMT-014": "service tcp-small-servers\n", "L2-001": TRUNK, "L2-002": TRUNK,
    "L2-003": "interface Gi1/0/1\n switchport mode dynamic auto\n", "L2-004": ACCESS, "L2-005": ACCESS,
    "LOOP-001": "no spanning-tree vlan 10\n", "LOOP-002": ACCESS + " spanning-tree bpdufilter enable\n",
    "LOOP-003": ACCESS, "LOOP-004": TRUNK + " spanning-tree portfast trunk\n",
    "LOOP-005": TRUNK + " channel-group 1 mode on\n", "LOOP-006": TRUNK, "LOOP-007": ACCESS,
    "LOOP-008": "router ospf 1\n redistribute eigrp 10 subnets\n",
    "LOOP-009": "interface Tunnel1\n no ip split-horizon eigrp 10\n",
    "LOG-001": "", "LOG-002": "no logging on\n", "LOG-003": "", "LOG-004": "", "LOG-005": "",
    "CRED-007": "username bob nopassword\n", "MGMT-015": "line vty 0 4\n access-class NOPE in\n",
    "L2-006": ACCESS + "interface Gi1/0/2\n description spare\n",
    "LOOP-011": ACCESS + " spanning-tree bpduguard disable\n", "LOG-006": "logging trap critical\n", "LOG-007": "",
    "LOG-008": "archive\n log config\n  logging enable\n  notify syslog\n",
    "HUNT-001": "username cisco_tac_admin privilege 15 secret 9 $9$x\n",
    "HUNT-002": "username bob privilege 15 secret 9 $9$x\n",
    "HUNT-003": "monitor session 1 type erspan-source\n destination\n  erspan-id 10\n  ip address 198.51.100.9\n", "HUNT-004": "interface Tunnel0\n ip address 10.1.1.1 255.255.255.0\n",
    "HUNT-005": "iox\napp-hosting appid guestshell\n", "HUNT-006": "ip ssh port 2222 rotary 1\n",
    "HUNT-007": "ip http secure-port 18443\n", "HUNT-008": "event manager applet X\n",
    "HUNT-009": "boot system tftp://10.0.0.1/x.bin\n",
    "HUNT-010": "ip access-list extended A\n 10 permit ip any any\n", "HUNT-011": "access-list 20 permit 10.0.0.1\n",
    "HUNT-012": "ip nat inside source static 10.0.0.5 203.0.113.5\n",
}


class Rules(unittest.TestCase):
    def test_every_rule_fires(self):
        fleet = {"IOS-CRED-005", "IOS-LOOP-010", "IOS-NET-001", "IOS-NET-002", "IOS-NET-003"}   # covered in Fleet below
        self.assertEqual({"IOS-" + k for k in FIRES} | fleet, {r["rule_id"] for r in DOC["rules"]})
        for rid, body in FIRES.items():
            with self.subTest(rid):
                self.assertIn("IOS-" + rid, ids(body))

    def test_hardened_config_has_no_misconfigs(self):
        c = audit.parse("h", (ROOT / "tests" / "hardened.cfg").read_bytes())
        self.assertEqual([(f.rule_id, f.evidence) for f in audit.evaluate(c, DOC) if f.kind == "misconfig"], [])

    def test_global_bpduguard_only_covers_portfast_ports(self):
        g = "spanning-tree portfast bpduguard default\n"
        self.assertIn("IOS-LOOP-003", ids(g + ACCESS))
        self.assertNotIn("IOS-LOOP-003", ids(g + ACCESS + " spanning-tree portfast\n"))

    def test_bad_rules_rejected(self):
        good = {"rule_id": "X", "title": "t", "kind": "lead", "category": "c", "severity": "LOW", "mitre": [],
                "check_type": "line", "pattern": "^x", "remediation": "r", "fix_tier": "investigate"}
        for change in ({"pattern": "("}, {"severity": "BAD"}, {"patern": "x"}, {"pattern": r"^\s+x"},
                       {"check_type": "nope"}, {"mitre": ["1234"]}, {"fix_tier": "safe"}, {"fix_tier": "verify", "fix": [{"lines": ["x"]}]},
                       {"fix_tier": "safe", "kind": "misconfig", "fix": [{"lines": ["x <Y>"]}]}, {"fix_tier": "safe", "fix": [{"lines": ["x"]}]}):
            with self.subTest(change), tempfile.TemporaryDirectory() as d:
                p = Path(d) / "r.json"
                p.write_text(json.dumps({"rules": [{**good, **change}]}))
                self.assertRaises(ValueError, audit.load_rules, p)


class Parsing(unittest.TestCase):
    def test_banner_text_is_not_config(self):
        for b in ("banner motd ^C\nip http server\n^C\n", "banner motd #\nip http server\n#\n", "banner motd # ip http server #\n"):
            self.assertNotIn("IOS-MGMT-001", ids(b))
            self.assertIn("IOS-MGMT-001", ids(b + "ip http server\n"))

    def test_unclosed_banner_does_not_hide_the_rest(self):
        self.assertIn("IOS-MGMT-001", ids("banner motd ^C\nhello\nip http server\n"))

    def test_encodings_and_terminal_junk(self):
        base = HEAD + "ip http server\n" + TAIL
        for raw in (base.replace("\n", "\r\n").encode(), base.encode("utf-16"), b"\xef\xbb\xbf" + base.encode(),
                    base.encode() + b"\xe9",
                    base.replace("ip http", " --More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08        \x08\x08\x08\x08\x08\x08\x08\x08\x08ip http").encode()):
            c = audit.parse("x", raw)
            self.assertIn("IOS-MGMT-001", {f.rule_id for f in audit.evaluate(c, DOC)})

    def test_refuses_what_it_cannot_audit(self):
        for raw in (b"", b"hello\n", b"a\x00b", b"!! IOS XR Configuration 7.5\nhostname x\ninterface y\n",
                    b"hostname n\nfeature telnet\nvlan 1\n",
                    b"hostname a\ninterface Gi1/0/1\nswitchport mode access\nend\n"):
            with self.subTest(raw):
                self.assertRaises(audit.InputError, audit.parse, "x", raw)

    def test_truncated_capture_warns(self):
        self.assertTrue(any("truncated" in w for w in audit.parse("x", HEAD.encode()).warnings))


class Secrets(unittest.TestCase):
    S = "Zq7SecretZq7"

    def test_type7(self):
        self.assertEqual(audit.decode_type7("0822455D0A16"), "cisco")
        self.assertIsNone(audit.decode_type7("nothex"))

    def test_nothing_leaks(self):
        s = self.S
        lines = [f"enable password {s}", f"enable secret level 5 0 {s}", f"username a privilege 15 password 0 {s}",
                 f"username a password {s} with spaces", f"snmp-server community {s} RO 5", f"snmp-server host 10.1.1.1 {s}",
                 f"snmp-server host 10.1.1.1 vrf M version 2c {s} udp-port 99", f"snmp-server host 10.1.1.1 traps version 2c {s}",
                 f"tacacs-server host 10.1.1.1 key 7 {s}", f"radius-server key {s}", f"key {s}", f"key-string 0 {s}",
                 f"server-private 10.1.1.1 timeout 5 key {s}", f"ip ospf message-digest-key 1 md5 {s}",
                 f"ip ospf authentication-key {s}", f"neighbor 10.1.1.1 password 7 {s}", f"standby 1 authentication md5 key-string {s}",
                 f"crypto isakmp key {s} address 0.0.0.0", f"pre-shared-key local {s}", f"pre-shared-key {s}",
                 f"pre-shared-key address 10.0.0.1 255.255.255.0 key {s}",
                 f"ntp authentication-key 1 md5 {s} 7", f"client 10.1.1.1 server-key 7 {s}", f"ip nhrp authentication {s}",
                 f"standby 1 authentication {s}", f"vrrp 1 authentication {s}", f"address ipv4 10.1.1.1 key {s}", f"ip ftp password {s}", f"ppp chap password 0 {s}", f"area 0 virtual-link 1.1.1.1 authentication-key {s}",
                 f"snmp-server user u g v3 auth sha {s} priv aes 128 {s}", f"boot network ftp://u:{s}@10.0.0.1/x", f"some new thing password {s}"]
        for ln in lines:
            with self.subTest(ln):
                self.assertNotIn(s, audit.redact(ln))
        a, b = cfg("".join(ln + "\n" for ln in lines)), cfg("")
        for fmt in (json.dumps, audit.render_text, audit.render_csv, lambda r: audit.render_fixes(r, DOC)):
            self.assertNotIn(s, fmt(audit.build_report([a], DOC, [b])))
            self.assertNotIn(s, fmt(audit.build_report([b], DOC, [a])))

    def test_redaction_leaves_ordinary_lines_alone(self):
        for ln in ("service password-encryption", "key chain OSPF", "key 1", "standby 1 authentication md5 key-chain K", "login authentication default", "authentication pre-share", "aaa authentication login default group tacacs+ local",
                   "snmp-server host 10.1.1.1 version 3 priv bob", "no ip http server", "login local"):
            self.assertEqual(audit.redact(ln), ln)


class Fleet(unittest.TestCase):
    def test_default_vs_aggregate_loop(self):
        a = link("10.0.0.1", "10.0.0.0 255.0.0.0 10.0.0.2")
        b = link("10.0.0.2", "0.0.0.0 0.0.0.0 10.0.0.1")
        self.assertEqual(len(route_loops(a, b)), 1)
        self.assertEqual(route_loops(a, b + "ip route 10.0.0.0 255.0.0.0 Null0\n"), [])

    def test_three_router_loop_and_floating_static(self):
        def r(a, b, route):
            return (f"interface Gi0/0\n ip address {a} 255.255.255.252\ninterface Gi0/1\n ip address {b} 255.255.255.252\n"
                    f"ip route {route}\n")
        dst = "172.16.0.0 255.255.0.0 "
        ring = [r("10.0.12.1", "10.0.13.1", dst + "10.0.12.2"), r("10.0.12.2", "10.0.23.1", dst + "10.0.23.2"),
                r("10.0.23.2", "10.0.13.2", dst + "10.0.13.1")]
        self.assertEqual(len(route_loops(*ring)), 1)
        ring[2] = r("10.0.23.2", "10.0.13.2", dst + "10.0.13.1 250") + f"ip route {dst}Null0\n"
        self.assertEqual(route_loops(*ring), [])

    def test_vrfs_kept_apart(self):
        a = link("10.0.0.1", "vrf RED 10.0.0.0 255.0.0.0 10.0.0.2")
        self.assertEqual(route_loops(a, link("10.0.0.2", "0.0.0.0 0.0.0.0 10.0.0.1")), [])

    def test_secret_reuse_sees_through_type7(self):
        a, b = cfg("enable password cisco\n", "a", "A"), cfg("enable password 7 0822455D0A16\n", "b", "B")
        rep = audit.build_report([a, b], DOC)
        hits = [f for f in rep["findings"] if f["rule_id"] == "IOS-CRED-005"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["detail"], "A:5 (login), B:5 (login)")   # locations must survive redaction


    def fleet_ids(self, *bodies):
        cfgs = [cfg(b, f"r{n}.cfg", f"R{n}") for n, b in enumerate(bodies, 1)]
        return {f["rule_id"]: f for f in audit.build_report(cfgs, DOC)["findings"] if f["device"] == "(fleet)"}

    def test_addresses(self):
        def vlan(addr, mask, extra=""):
            return f"interface Vlan20\n{extra} ip address {addr} {mask}\n"
        a = vlan("10.2.0.1", "255.255.255.0")
        self.assertIn("IOS-NET-001", self.fleet_ids(a, a))
        self.assertNotIn("IOS-NET-002", self.fleet_ids(a, a))
        self.assertEqual(self.fleet_ids(a, vlan("10.2.0.2", "255.255.255.0")), {})
        self.assertEqual(self.fleet_ids(a, vlan("10.2.0.1", "255.255.255.0", " vrf forwarding RED\n")), {})
        self.assertEqual(self.fleet_ids(a, a + " shutdown\n"), {})
        self.assertEqual(self.fleet_ids(a, vlan("10.2.0.9", "255.255.255.255")), {})
        self.assertIn("IOS-NET-002", self.fleet_ids(a, vlan("10.2.0.2", "255.255.255.128")))

    def test_trunks(self):
        def trunk(peer, vlans, port=1):
            return f"interface Te1/{port}\n description to {peer}\n switchport mode trunk\n switchport trunk allowed vlan {vlans}\n"
        a = trunk("R2", "10,20-22")
        self.assertEqual(self.fleet_ids(a, trunk("R1", "10,20,21,22")), {})
        self.assertEqual(self.fleet_ids(a, trunk("R1", "10,20") + " switchport trunk allowed vlan add 21-22\n"), {})
        self.assertEqual(self.fleet_ids(a, trunk("R1", "10,20,30"))["IOS-NET-003"]["detail"], "only R1 allows 21-22; only R2 allows 30")
        self.assertIn("native", self.fleet_ids(a, trunk("R1", "10,20-22") + " switchport trunk native vlan 9\n")["IOS-NET-003"]["detail"])
        self.assertEqual(self.fleet_ids(a, trunk("R1", "5") + trunk("R1", "6", 2)), {}, "two candidates: do not guess")

    def test_parallel_trunks(self):
        def trunk(port, text, vlans):
            return f"interface GigabitEthernet1/0/{port}\n description {text}\n switchport mode trunk\n switchport trunk allowed vlan {vlans}\n"
        a = trunk(1, "to R2", 10) + trunk(2, "to R2", 20)
        self.assertEqual(self.fleet_ids(a, trunk(1, "to R1", 20) + trunk(2, "to R1", 10)), {}, "same order would call this two mismatches")
        got = self.fleet_ids(a, trunk(1, "to R1", 20) + trunk(2, "to R1", 99))["IOS-NET-003"]
        self.assertIn("GigabitEthernet1/0/1 to R2", got["evidence"])
        self.assertEqual(got["detail"], "only R1 allows 10; only R2 allows 99")
        got = self.fleet_ids(a, trunk(1, "to R1 Gi1/0/2", 30) + trunk(2, "to R1 Gi1/0/1", 10))["IOS-NET-003"]
        self.assertEqual(got["detail"], "only R1 allows 20; only R2 allows 30", "the named port wins")
        warn = [w for d in audit.build_report([cfg(a, "r1.cfg", "R1"), cfg(trunk(1, "to R1", 5) + trunk(2, "to R1", 6), "r2.cfg", "R2")], DOC)["devices"] for w in d["warnings"]]
        self.assertEqual(len([w for w in warn if "2 trunks between R1 and R2 could not be matched" in w]), 1)


class Fixes(unittest.TestCase):
    def fixes(self, body, show=False):
        return audit.render_fixes(audit.build_report([cfg(body)], DOC, show_secrets=show), DOC)

    @staticmethod
    def live(text):
        return [ln for ln in text.splitlines() if ln and not ln.startswith("!")]

    def test_ready_block_is_only_safe_commands(self):
        allowed = ("configure terminal", "end", "line ", " exec-timeout", "no service ", "spanning-tree loopguard default",
                   "logging ", "service timestamps ", "archive", " log config", "  hidekeys")
        for rid, body in FIRES.items():
            with self.subTest(rid):
                for show in (False, True):
                    for ln in self.live(self.fixes(body, show)):
                        self.assertTrue(ln.startswith(allowed), ln)
                        self.assertNotIn("<", ln)

    def test_hunt_evidence_is_never_removed(self):
        text = self.fixes("username cisco_support privilege 15 secret 9 $9$x\ninterface Tunnel7\n ip address 10.7.7.1 255.255.255.252\n")
        self.assertNotIn("no username", text)
        self.assertNotIn("no interface", text)
        self.assertIn("INVESTIGATE", text)

    def test_masked_secret_is_held_and_unmasked_is_filled(self):
        self.assertNotIn("sekrit", self.fixes("snmp-server community sekrit RO\n"))
        self.assertIn("! no snmp-server community sekrit", self.fixes("snmp-server community sekrit RO\n", True))

    def test_lockout_rules_are_verify_with_check_and_risk(self):
        tier = {r["rule_id"][4:]: r["fix_tier"] for r in DOC["rules"]}
        for rid in ("CRED-001", "CRED-002", "CRED-003", "CRED-006", "MGMT-003", "MGMT-004", "MGMT-005", "MGMT-010", "MGMT-011",
                    "L2-001", "L2-002", "LOOP-003"):
            self.assertEqual(tier[rid], "verify", rid)
        text = self.fixes("line vty 0 4\n transport input telnet\n")
        self.assertIn("! CHECK: show ip ssh\n! RISK: Locks you out", text)
        self.assertTrue(all(tier[r["rule_id"][4:]] == "investigate" for r in DOC["rules"] if r["category"] == "hunt"))

    def test_fixing_the_ready_block_clears_those_findings(self):
        self.assertNotIn("IOS-MGMT-008", ids("line con 0\n exec-timeout 10 0\n"))

    def test_decoded_only_when_shown(self):
        body = "enable password 7 0822455D0A16\n"
        for show, want in ((False, None), (True, "cisco")):
            rep = audit.build_report([cfg(body)], DOC, show_secrets=show)
            self.assertEqual(next(f["decoded"] for f in rep["findings"] if f["rule_id"] == "IOS-CRED-001"), want)
            self.assertEqual("cisco" in audit.render_text(rep), show)


class Hunt(unittest.TestCase):
    def hunt(self, body, rid):
        return next(f for f in audit.evaluate(cfg(body), DOC) if f.rule_id == "IOS-" + rid)

    def test_tunnel_names_its_peer_and_the_device(self):
        body = "interface Gi0/0\n ip address 10.9.0.1 255.255.255.0\ninterface Gi0/1\n ip address 10.9.1.1 255.255.255.0\n shutdown\ninterface Tunnel7\n"
        f = self.hunt(body + " tunnel destination 203.0.113.7\n", "HUNT-004")
        self.assertIn("203.0.113.7", f.hunt_for)
        self.assertEqual(f.hunt_addresses, ["10.9.0.1"])
        self.assertTrue(f.hunt_url.endswith("c2.html#T1572"))
        self.assertIn("does not name", self.hunt(body + " ip mtu 1400\n", "HUNT-004").hunt_for)
        for enc in (" tunnel mode ipsec ipv4\n", " tunnel mode gre multipoint\n tunnel protection ipsec profile P\n"):
            f = self.hunt(body + enc, "HUNT-004")
            self.assertIn("ESP", f.hunt_for)
            self.assertIsNone(f.hunt_url, "the GRE row cannot see inside IPsec")

    def test_erspan_peer_is_nested_and_local_span_has_no_wire_lead(self):
        self.assertIn("198.51.100.9", self.hunt(FIRES["HUNT-003"], "HUNT-003").hunt_for)
        self.assertIsNone(self.hunt("monitor session 1 source interface Gi1/0/1\n", "HUNT-003").hunt_for)

    def test_odd_ports_link_the_inbound_row(self):
        # T1571 in NET only searches outbound traffic, so a link there would give a false all-clear.
        for body, rid, port in (("ip ssh port 22122 rotary 1\n", "HUNT-006", "22122"), ("ip http secure-port 18443\n", "HUNT-007", "18443")):
            f = self.hunt(body, rid)
            self.assertIn(port, f.hunt_for)
            self.assertTrue(f.hunt_url.endswith("lateral.html#T1021.004_6"))

    def test_rogue_account_is_named_but_not_its_secret(self):
        f = self.hunt("username cisco_support privilege 15 secret 9 $9$hashhash\n", "HUNT-001")
        self.assertIn("naming cisco_support:", f.hunt_for)
        self.assertNotIn("$9$", f.hunt_for)
        self.assertTrue(f.hunt_url.endswith("lateral.html#T1059.008"))

    def test_cross_device_findings_name_every_device_involved(self):
        def r(n, secret, extra=""):
            return cfg(f"interface Gi0/0\n ip address 10.{n}.0.1 255.255.255.0\n{extra}{secret}\n", f"r{n}.cfg", f"R{n}")

        def fleet(rid, *cfgs):
            return next(f for f in audit.build_report(list(cfgs), DOC)["findings"] if f["rule_id"] == rid)
        login, other = "enable password Zx9-shared", r(3, "enable password Qq4-alone")
        f = fleet("IOS-CRED-005", r(1, login), r(2, login), other)
        self.assertIn("T1021.004", f["hunt_url"])
        self.assertEqual(f["hunt_addresses"], ["10.1.0.1", "10.2.0.1"], "R3 is not involved")
        comm = "snmp-server community Zx9-shared RO"
        self.assertEqual(fleet("IOS-CRED-005", r(1, comm), r(2, comm))["hunt_url"].rsplit("/", 1)[1], "discovery.html#T1046_5")
        dup = "interface Vlan5\n ip address 10.5.0.1 255.255.255.0\n"
        self.assertIn("ARP for 10.5.0.1", fleet("IOS-NET-001", r(1, login, dup), r(2, login, dup))["hunt_for"])

    def test_hunt_text_never_carries_the_secret(self):
        for f in audit.evaluate(cfg("snmp-server community public RW\nusername bob password cisco\n"), DOC):
            for word in ("public", "cisco"):
                self.assertNotIn(word, (f.hunt_for or "").lower())


class Regressions(unittest.TestCase):
    """Each of these was once wrong."""
    def test_rw_in_an_acl_name_is_not_write_access(self):
        self.assertNotIn("IOS-MGMT-010", ids("snmp-server community x RO RW-ACL\n"))
        self.assertIn("IOS-MGMT-010", ids("snmp-server community x view V RW 10\n"))

    def test_snooping_needs_a_vlan_list(self):
        self.assertIn("IOS-L2-005", ids(ACCESS + "ip dhcp snooping\n"))
        self.assertNotIn("IOS-L2-005", ids(ACCESS + "ip dhcp snooping\nip dhcp snooping vlan 10\n"))

    def test_undefined_and_empty_acls(self):
        vty = "line vty 0 4\n access-class MGMT in vrf-also\n"
        self.assertIn("IOS-MGMT-015", ids(vty))
        self.assertIn("IOS-MGMT-015", ids("ip access-list standard MGMT\n remark todo\n" + vty))
        for acl in ("ip access-list standard MGMT\n 10 permit 10.0.0.0 0.0.0.255\n", "ip access-list extended MGMT\n permit tcp any any eq 22\n"):
            self.assertNotIn("IOS-MGMT-015", ids(acl + vty))
        num = "access-list 10 permit 10.0.0.1\n"
        for ref in ("snmp-server community x RO 10\n", "snmp-server community x view V RO 10\n", "ip http access-class ipv4 10\n",
                    "interface Gi0/0\n ip access-group 10 in\n"):
            self.assertIn("IOS-MGMT-015", ids(ref), ref)
            self.assertNotIn("IOS-MGMT-015", ids(num + ref), ref)
        v6 = "ipv6 access-list V6\n permit ipv6 2001:DB8::/64 any\n"
        for ref in ("snmp-server community x RO ipv6 V6 10\n", "snmp-server group G v3 priv access ipv6 V6 10\n"):
            for acls, want in (("", 2), (num, 1), (v6, 1), (num + v6, 0)):
                self.assertEqual(sum(f.rule_id == "IOS-MGMT-015" for f in audit.evaluate(cfg(acls + ref), DOC)), want, acls + ref)
        for ref in ("ntp access-group peer 10\n", "ntp access-group ipv4 serve-only 10 kod\n", "snmp-server group G v3 priv read V access 10\n"):
            self.assertIn("IOS-MGMT-015", ids(ref), ref)
            self.assertNotIn("IOS-MGMT-015", ids(num + ref), ref)
        for ref in ("snmp-server community x RO\n", "snmp-server community x\n", "snmp-server community x view V\n"):
            self.assertNotIn("IOS-MGMT-015", ids(ref), ref)

    def test_modeless_port_only_on_switches(self):
        port = "interface Gi1/0/2\n description spare\n"
        self.assertNotIn("IOS-L2-006", ids(port), "a router")
        for body in (" no switchport\n", " no ip address\n", " shutdown\n", " channel-group 1 mode active\n", " source template T\n"):
            self.assertNotIn("IOS-L2-006", ids(ACCESS + port + body), body)

    def test_password_outside_a_line_is_a_key(self):
        got = ids("crypto pki trustpoint T\n password 7 0822455D0A16\n")
        self.assertNotIn("IOS-CRED-002", got)
        self.assertIn("IOS-CRED-004", got)

    def test_console_findings_have_no_network_hunt(self):
        for body in ("line con 0\n privilege level 15\n", "line con 0\n password cisco\n"):
            for f in audit.evaluate(cfg(body), DOC):
                if f.rule_id in ("IOS-MGMT-007", "IOS-CRED-001"):
                    self.assertIsNone(f.hunt_for)

    def test_syslog_hunt_admits_when_it_cannot_see_the_device(self):
        user, host = "username bob privilege 15 secret 9 $9$x\n", "logging host 10.0.0.5\n"
        text = lambda b: next(f.hunt_for for f in audit.evaluate(cfg(b), DOC) if f.rule_id == "IOS-HUNT-002")  # noqa: E731
        self.assertIn("no remote syslog", text(user))
        self.assertIn("too low", text(user + host + "logging trap critical\n"))
        self.assertTrue(text(user + host).endswith("changed."))


class ShowTech(unittest.TestCase):
    @staticmethod
    def wrap(config, after="------------------ show stacks ------------------\n\nip http server\nend\n"):
        return ("SW1#show tech-support\n\n------------------ show version ------------------\n\nCisco IOS Software\nusername fake privilege 15\n"
                "------------------ show running-config ------------------\n\nBuilding configuration...\n\n" + config + "\n" + after)

    def test_only_the_running_config_is_read(self):
        plain = HEAD + "enable secret 9 $9$x\n" + TAIL
        a, b = audit.parse("a", plain.encode()), audit.parse("b", self.wrap(plain).encode())
        self.assertEqual([ln.text for ln in a.lines], [ln.text for ln in b.lines])
        self.assertEqual(self.wrap(plain).split("\n")[b.lines[0].num - 1], a.lines[0].text, "line numbers are the file's own")

    def test_a_truncated_config_stops_at_the_next_section(self):
        c = audit.parse("b", self.wrap(HEAD).encode())
        self.assertNotIn("ip http server", [ln.text for ln in c.lines])
        self.assertTrue(any("truncated" in w for w in c.warnings))

    def test_a_banner_cannot_end_the_config_early(self):
        c = audit.parse("b", self.wrap(HEAD + "banner motd #\n------------------ show stacks ------------------\n#\nip http server\n" + TAIL).encode())
        self.assertIn("ip http server", [ln.text for ln in c.lines])

    def test_no_running_config(self):
        head = "------------------ show {} ------------------\n\nx\n"
        with self.assertRaisesRegex(audit.InputError, "no 'show running-config' section"):
            audit.parse("b", (head.format("clock") + head.format("version") + "hostname x\nvlan 1\n").encode())

    def test_removed_secrets_are_not_compared_or_guessed(self):
        body = "username bob privilege 1 password 7 <removed>\nsnmp-server community <removed> RO\nenable password <removed>\n"
        rep = audit.build_report([audit.parse(n, f"hostname {n}\n{body}vlan 5\nend\n".encode()) for n in ("A", "B")], DOC)
        got = {f["rule_id"] for f in rep["findings"]}
        self.assertNotIn("IOS-CRED-005", got, "<removed> is not a shared password")
        self.assertNotIn("IOS-CRED-001", got)
        self.assertIn("IOS-CRED-002", got, "the type is still visible")
        self.assertTrue(any("3 lines have a placeholder" in w for w in rep["devices"][0]["warnings"]))
        self.assertNotIn("\nno snmp-server community <removed>", audit.render_fixes(rep, DOC))


class Placeholders(unittest.TestCase):
    def test_cleaned_configs_do_not_share_a_password(self):
        for s in ("*", "********", "xxxxxxxx", "XXXX", "REDACTED", "<redacted>", "<hidden>", "<removed>"):
            for text in (f"username admin secret 5 {s}", f"username {s} password {s}", f"enable secret 9 {s}", f"snmp-server community {s} RO", f"password 7 {s}"):
                with self.subTest(text):
                    rep = audit.build_report([cfg(text + "\n", n, n) for n in ("A", "B")], DOC)
                    self.assertFalse({"IOS-CRED-001", "IOS-CRED-005"} & {f["rule_id"] for f in rep["findings"]})
                    self.assertTrue(any("placeholder" in w for w in rep["devices"][0]["warnings"]))

    def test_real_values_still_compared(self):
        for s in ("xxx", "a****", "Redacted1", "$1$abcd$efgh"):
            self.assertIn("IOS-CRED-005", {f["rule_id"] for f in audit.build_report(
                [cfg(f"enable secret 5 {s}\n", n, n) for n in ("A", "B")], DOC)["findings"]}, s)


class Intrusion(unittest.TestCase):
    """A clean border router and the same one after a made-up intrusion. See samples/compromised."""
    def setUp(self):
        good, bad = (audit.parse(f"{d}.cfg", (ROOT / "samples" / d / "BORDER-RTR-07.cfg").read_bytes()) for d in ("known-good", "compromised"))
        self.good = audit.build_report([good], DOC)
        self.bad = audit.build_report([bad], DOC, [good])

    def test_clean_router_has_no_misconfigs(self):
        self.assertEqual([f["rule_id"] for f in self.good["findings"] if f["kind"] == "misconfig"], [])

    def test_planted_changes_are_found(self):
        self.assertEqual({f["rule_id"][4:] for f in self.bad["findings"] if f["new"]}, {
            "MGMT-001", "MGMT-010", "MGMT-013", "LOG-003", "LOG-006", "LOG-007", "HUNT-002", "HUNT-003", "HUNT-004",
            "HUNT-005", "HUNT-006", "HUNT-007", "HUNT-011"})

    def test_changes_no_rule_can_judge_are_in_the_drift(self):
        # Valid syntax with a wrong value. Only a known-good copy shows these.
        hit = {f["line"] for f in self.bad["findings"]}
        added = {d["text"]: d["line"] for d in self.bad["drift"] if d["change"] == "added"}
        for text in ("address ipv4 203.0.113.49", "ip address 10.20.0.99 255.255.255.255", "5 permit 203.0.113.18",
                     "5 permit tcp host 203.0.113.18 any", "ip route 10.20.0.49 255.255.255.255 Tunnel18"):
            self.assertIn(text, added)
            self.assertNotIn(added[text], hit)


class PublicConfigs(unittest.TestCase):
    """Problems found by running vlan1 over public config collections."""
    def test_other_vendors_are_refused(self):
        for text in ("! device: leaf1 (DCS-7050TX, EOS-4.20.1F)", "transceiver qsfp default-mode 4x10G", "username a role network-admin secret 5 x",
                     "#TMSH-VERSION: 15.1", "ltm pool /Common/P {", "snmp-agent community read x", "!RANCID-CONTENT-TYPE: arista", "!RANCID-CONTENT-TYPE: cisco-nx"):
            with self.subTest(text), self.assertRaisesRegex(audit.InputError, "only covers IOS"):
                audit.parse("x", (text + "\n" + HEAD + TAIL).encode())
        audit.parse("x", ("!RANCID-CONTENT-TYPE: cisco\n!\n" + HEAD + TAIL).encode())

    def test_ospfv3_ipsec_keys_are_masked(self):
        for text in ("ipv6 ospf authentication ipsec spi 256 sha1 KEYA", "ospfv3 authentication ipsec spi 256 md5 0 KEYA", "area 1 authentication ipsec spi 256 sha1 7 KEYA",
                     "ospfv3 encryption ipsec spi 1001 esp null md5 0 KEYA", "ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 0 KEYA sha1 0 KEYB",
                     "ospfv3 1 ipv6 encryption ipsec spi 1001 esp 3des KEYA md5 KEYB", "area 0 virtual-link 1.1.1.1 encryption ipsec spi 300 esp null sha1 KEYA"):
            self.assertNotIn("KEY", audit.redact(text), text)
            self.assertIn("IOS-CRED-004", ids(f"interface Gi0/0\n {text}\n"), text)

    def test_only_ethernet_ports_are_switch_ports(self):
        for name in ("Dot11Radio0", "Serial0/0/0", "Wideband-Cable1/2/3:4", "Wlan-GigabitEthernet0", "BVI1", "Cellular0/1/0", "Virtual-Template1", "Tunnel1"):
            self.assertNotIn("IOS-L2-006", ids(ACCESS + f"interface {name}\n description x\n"), name)
        for name in ("GigabitEthernet1/0/2", "TenGigabitEthernet1/1/1", "TwentyFiveGigE1/0/1", "HundredGigE1/0/1", "FastEthernet0/2", "TwoGigabitEthernet1/0/3"):
            self.assertIn("IOS-L2-006", ids(ACCESS + f"interface {name}\n description x\n"), name)


class Baseline(unittest.TestCase):
    def test_drift_marks_new(self):
        old, new = cfg("ip http server\n"), cfg("ip http server\nip ssh port 2222 rotary 1\n")
        rep = audit.build_report([new], DOC, [old])
        self.assertEqual([(r["change"], r["text"]) for r in rep["drift"]], [("added", "ip ssh port 2222 rotary 1")])
        new_by_id = {f["rule_id"]: f["new"] for f in rep["findings"]}
        self.assertTrue(new_by_id["IOS-HUNT-006"])
        self.assertFalse(new_by_id["IOS-MGMT-001"])

    def test_acl_reorder(self):
        a = "ip access-list extended A\n deny ip host 1.1.1.1 any\n permit ip any any\n"
        b = "ip access-list extended A\n permit ip any any\n deny ip host 1.1.1.1 any\n"
        self.assertEqual([r["change"] for r in audit.drift(cfg(a), cfg(b))], ["reordered"])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "audit.py"), *map(str, args)], capture_output=True, text=True)

    def test_exit_codes_and_output_mode(self):
        sample = ROOT / "samples" / "sample_router.cfg"
        self.assertEqual(self.run_cli(sample).returncode, 0)
        self.assertEqual(self.run_cli(sample, "--fail-on", "high").returncode, 1)
        self.assertEqual(self.run_cli(ROOT / "nope.cfg").returncode, 2)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o.json"
            self.run_cli(sample, "-f", "json", "-o", out)
            self.assertEqual(json.loads(out.read_text())["schema_version"], 1)
            if os.name == "posix":
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
