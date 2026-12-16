"""The CLI and the web page must give the same answer. Needs Node 18+ (skipped without it)."""
import base64
import json
import random
import shutil
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import audit  # noqa: E402
from test_audit import DOC, FIRES, HEAD, TAIL, ShowTech  # noqa: E402


def python_report(files, base, show):
    errors = []

    def load(items):
        out = []
        for n, raw in items:
            try:
                out.append(audit.parse(n, raw))
            except audit.InputError as e:
                errors.append({"file": n, "error": str(e)})
        return out
    cfgs, b = load(files), None if base is None else load(base)
    rep = json.loads(json.dumps(audit.build_report(cfgs, DOC, b, errors, "ios_xe.json", show)))
    return {"rep": rep, "fixes": audit.render_fixes(rep, DOC)}


def fuzz(seed):
    """Random fleets stitched from known-interesting lines, so both engines see odd combinations."""
    r = random.Random(seed)
    blocks = [b for b in FIRES.values() if b]
    secret = ["username u{0} secret 5 $1$x$y{0}\n", "enable password cisco\n", "snmp-server host 10.1.1.{0} traps version 2c pub{0}\n",
              "radius-server host 1.1.1.1 key 7 0822455D0A16\n", "router bgp 1\n neighbor 10.0.0.1 password 7 0822455D0A16\n",
              "banner motd #\nip http server\n#\n", "interface Gi9/{0}\n\tswitchport mode trunk\n\tshutdown\n"]

    def device(n):
        body = [f"hostname R{n}\n", "ip cef\n"]
        for _ in range(r.randint(3, 14)):
            body.append(r.choice(blocks + secret).format(r.randint(0, 3)))
        for k in range(3):
            vrf = r.choice(["", "", " vrf forwarding RED\n"])
            body.append(f"interface Vlan{k}\n{vrf} ip address 10.0.{k}.{r.choice([n, n, n, 1])} 255.255.{r.choice(['255.0', '255.0', '255.128', '0.0'])}\n")
        for k, peer in enumerate(r.choices(range(1, 5), k=r.randint(2, 5))):
            vlans = r.choice(["", " switchport trunk allowed vlan 10,20-30\n switchport trunk allowed vlan add 99\n",
                              " switchport trunk allowed vlan except 5\n", " switchport trunk allowed vlan none\n", " switchport trunk allowed vlan 20\n"])
            body.append(f"interface Te1/1/{k}\n description to R{peer}{r.choice(['.', '.', f' TenGigabitEthernet1/1/{r.randint(0, 4)}', f' te1/1/{r.randint(0, 4)}'])}\n{vlans} switchport mode trunk\n"
                        + r.choice(["", " switchport trunk native vlan 99\n"]))
        for _ in range(r.randint(1, 5)):
            net = r.choice(["0.0.0.0 0.0.0.0", "10.0.0.0 255.0.0.0", "10.0.1.128 255.255.255.128", "172.16.0.0 255.240.0.0",
                            "172.16.0.0 255.248.0.0", "10.9.9.9 255.0.255.0"])
            hop = r.choice([f"10.0.{r.randint(0, 2)}.{r.randint(1, 4)}", "Null0", f"Vlan1 10.0.1.{r.randint(1, 4)} 200"])
            body.append(f"ip route {r.choice(['', '', 'vrf RED '])}{net} {hop}\n")
        head, rest = body[:2], body[2:]
        r.shuffle(rest)
        text = "".join(head + rest) + r.choice(["end\n", ""])
        if r.random() < .25:
            text = ShowTech.wrap(text.replace("0822455D0A16", r.choice(["<removed>", "****", "XXXX"])))
        return (f"r{n}.cfg", text.encode())
    fleet = [device(n) for n in range(1, r.randint(2, 5))]
    return fleet, (None if r.random() < .4 else [(n, device(int(n[1]))[1]) for n, _ in fleet[:2]]), r.random() < .5


@unittest.skipUnless(shutil.which("node"), "node not installed")
class Parity(unittest.TestCase):
    maxDiff = 3000

    def test_same_report(self):
        def rd(p):
            return [(f.name, f.read_bytes()) for f in sorted(p)]
        s = ROOT / "samples"
        cases = [(rd(s.glob("*.cfg")) + rd((s / "fleet").glob("*.cfg")), rd((s / "baseline").glob("*.cfg")), show) for show in (False, True)]
        cases += [([("h.cfg", (ROOT / "tests" / "hardened.cfg").read_bytes())], None, False)]
        cases += [([("t.cfg", (HEAD + b + TAIL).encode())], None, False) for b in FIRES.values()]
        cases += [(rd(s.glob("*.cfg")), None, False)]
        cases += [(rd((s / "compromised").glob("*.cfg")), rd((s / "known-good").glob("*.cfg")), False)]
        ok = HEAD + "ip http server\n" + TAIL
        odd = [b"", b"junk\n", b"a\x00b", ok.encode("utf-16"), ok.encode() + b"\xe9", ok.replace("\n", "\r\n").encode(),
               b"hostname x\nfeature telnet\nvlan 1\n", (HEAD + "banner motd ^C\nnever closed\n").encode()]
        cases += [([("o.cfg", raw)], None, False) for raw in odd] + [fuzz(n) for n in range(400)]

        def enc(items):
            return None if items is None else [[n, base64.b64encode(raw).decode()] for n, raw in items]
        payload = json.dumps([{"files": enc(f), "base": enc(b), "show": show} for f, b, show in cases])
        res = subprocess.run(["node", str(ROOT / "tests" / "parity.js")], input=payload, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(res.returncode, 0, res.stderr)
        seen = Counter()
        for n, (case, js) in enumerate(zip(cases, json.loads(res.stdout))):
            with self.subTest(case=n):
                py = python_report(*case)
                seen.update(f["rule_id"] for f in py["rep"]["findings"])
                self.assertEqual(py, js)
        for rid in ("IOS-LOOP-010", "IOS-CRED-005", "IOS-NET-001", "IOS-NET-002", "IOS-NET-003"):
            self.assertGreater(seen[rid], 40, f"fuzzer stopped producing {rid}, so parity is not testing it")

    def test_version_bumped_everywhere(self):
        # The ?v= tags stop browsers pairing a cached script with a newer page.
        self.assertEqual((ROOT / "index.html").read_text(encoding="utf-8").count(f"?v={audit.VERSION}\""), 4)
        self.assertIn(f'VERSION = "{audit.VERSION}"', (ROOT / "engine.js").read_text(encoding="utf-8"))

    def test_data_js_is_current(self):
        ns = {"__name__": "build"}
        src = ROOT / "tools" / "build-data.py"
        ns["__file__"] = str(src)
        exec(compile(src.read_text(), str(src), "exec"), ns)
        self.assertEqual((ROOT / "data.js").read_text(encoding="utf-8"), ns["render"](), "run tools/build-data.py")


if __name__ == "__main__":
    unittest.main()
