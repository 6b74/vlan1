#!/usr/bin/env python3
"""Check that every hunt link still lands on the NET row it names.

    python3 tools/check-hunt-links.py ../hunt-reference

Links like #T1602.002_1 count rows within a technique, so adding a row in TONK can shift them.
Run this after changing a hunt entry here, or those rows there. Needs Node and a hunt-reference checkout."""
import json
import re
import subprocess
import sys
from pathlib import Path

READ = """const fs=require('fs');const w={};
const D=new Function('window', fs.readFileSync(process.argv[1],'utf8')+';return typeof DATA!=="undefined"?DATA:window.DATA')(w);
console.log(JSON.stringify(D.map(t=>[t.id,t.rows.map(r=>r.sub||'')])))"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tonk, bad, seen = Path(sys.argv[1]), 0, set()
    for rule in json.loads((Path(__file__).resolve().parent.parent / "rules" / "ios_xe.json").read_text())["rules"]:
        for h in rule.get("hunt", []):
            if "url" not in h or (h["url"], h["row"]) in seen:
                continue
            seen.add((h["url"], h["row"]))
            page, tid, n = re.search(r"/net/(\w+)\.html#(T[\d.]+)(?:_(\d+))?$", h["url"]).groups()
            data = json.loads(subprocess.run(["node", "-e", READ, str(tonk / "net" / "js" / "data" / f"{page}.js")],
                                             check=True, capture_output=True, text=True).stdout)
            if n:   # an exact row: technique id plus position
                subs = next((rows for t, rows in data if t == tid), [])
                got = subs[int(n)] if int(n) < len(subs) else "(no such row)"
            else:   # same order as TONK: first row with this sub-technique, then this technique
                rows = [(t, s) for t, subs in data for s in subs]
                got = next((s for _, s in rows if re.match(re.escape(tid) + r"(?![.\d])", s)), None) \
                    or next((s for t, s in rows if t == tid), "(no such technique)")
            ok = got.split(" - ", 1)[-1] == h["row"]
            bad += not ok
            print("ok    " if ok else "WRONG ", h["url"].rsplit("/", 1)[-1], "->", got, "" if ok else f"(expected {h['row']})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
