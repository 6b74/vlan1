#!/usr/bin/env python3
"""vlan1: offline auditor for Cisco IOS / IOS-XE running-configs.

Standard library only, Python 3.9+. Reads files, never touches a device.

  audit.py sw1.cfg                          one device, text report
  audit.py configs/ -f json -o out.json     whole folder, plus cross-device checks
  audit.py configs/ --baseline known_good/  what changed since the last good copy
  audit.py sw1.cfg -f fixes                 remediation commands, risky ones commented out

Exit codes: 0 finished, 1 finding at or above --fail-on, 2 an input could not be audited.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

VERSION = "0.6.0"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
CONFIG_SUFFIXES = {".cfg", ".txt", ".conf", ".config", ".log"}


class InputError(Exception):
    """The file cannot be audited. Never silently treated as a clean device."""


def rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

@dataclass(eq=False)
class Line:
    num: int
    text: str
    indent: int = 0
    parent: Optional["Line"] = None
    children: list["Line"] = field(default_factory=list)

    def path(self) -> tuple[str, ...]:
        return (self.parent.path() if self.parent else ()) + (self.text,)

    def has(self, pattern: str) -> bool:
        return any(re.search(pattern, c.text, re.I) for c in self.children)


@dataclass(eq=False)
class Config:
    file: str
    sha256: str
    hostname: str
    lines: list[Line]
    warnings: list[str] = field(default_factory=list)
    last_change: Optional[str] = None
    nvram_saved: Optional[str] = None

    @property
    def top(self) -> list[Line]:
        return [ln for ln in self.lines if ln.parent is None]


UNSUPPORTED = [
    ("IOS-XR", rx(r"^!! IOS XR|^RP/\d+/")),
    ("NX-OS", rx(r"^feature (?!set)\S+|^vdc \S+ id \d|^!Command: show running")),
    ("ASA/FTD", rx(r"^:? ?(ASA|NGFW|FTD) Version|^: Saved")),
    ("Arista EOS", rx(r"^! device: .*EOS-|^transceiver qsfp default-mode ")),
    ("NX-OS or Arista EOS", rx(r"^username .* role network-(admin|operator)\b")),
    ("F5 BIG-IP", rx(r"^#TMSH-VERSION|^(ltm|sys|net|cm) \S.*\{$")),
    ("Huawei or HPE Comware", rx(r"^(sysname|snmp-agent|user-interface) ")),
    ("another platform", rx(r"^!RANCID-CONTENT-TYPE: (?!(cisco|ios|ios-xe)\s*$)\S")),
    ("JunOS", rx(r"^(system|interfaces) \{|^set (system|interfaces) ")),
]
IOS_HINT = rx(
    r"^(hostname|interface|line (con|vty|aux)|ip (route|http|ssh|access-list)|router|"
    r"snmp-server|enable (secret|password)|username|service|aaa|vlan|spanning-tree|logging|access-list) ?"
)
SECTION = rx(r"^-{5,} show (.+?) -{5,}$")   # how show tech titles each command
# What show tech, TAC and cleanup scripts leave in place of a secret. Never a value to compare or guess.
PLACEHOLDER = rx(r"^(\*+|x{4,}|redacted|removed|sanitized|<[^<>\s]+>)$")
NOISE = rx(r"^(Building configuration|Current configuration|Using \d+ out of|ntp clock-period)")
BANNER = rx(r"^banner (?:motd|login|exec|incoming|prompt-timeout|slip-ppp)\s+(\^C|\S)(.*)$")


def decode(raw: bytes) -> tuple[str, Optional[str]]:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace"), None
    if b"\x00" in raw:
        raise InputError("binary data, not a text config")
    try:
        return raw.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "not valid UTF-8, read as latin-1"


def parse(name: str, raw: bytes) -> Config:
    text, note = decode(raw)
    warnings = [note] if note else []
    if not text.strip():
        raise InputError("file is empty")

    # Terminal captures: drop pager prompts, then any control byte except tab. This also
    # stops a hostile config from driving the analyst's terminal with escape codes.
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x03", "^C")
    text = re.sub(r"[ \t]*-+ ?More ?-+[ \t]*(?:\x08+[ \t]*\x08*)?", "", text)
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", text)
    src = text.split("\n")

    # A show tech is many commands in one file. Read only its running-config, and keep the file's line numbers.
    heads = [(n, m[1].lower()) for n, s in enumerate(src) if (m := SECTION.match(s.strip()))]
    start = next((n + 1 for n, cmd in heads if cmd == "running-config"), 0)
    if len(heads) > 1 and not start:
        raise InputError("a show tech with no 'show running-config' section, so there is no config to read")
    stop = next((n for n in range(start, len(src)) if src[n].rstrip() == "end"), len(src)) if start else len(src)

    for platform, pattern in UNSUPPORTED:
        if any(pattern.search(s) for s in src[start:stop]):
            raise InputError(f"looks like {platform}; this ruleset only covers IOS and IOS-XE")

    lines: list[Line] = []
    stack: list[Line] = []
    meta: dict[str, str] = {}
    ended = False
    i = start
    while i < len(src):
        num, rawline = i + 1, src[i].expandtabs().rstrip()
        i += 1
        stripped = rawline.strip()
        if not stripped or NOISE.search(stripped):
            continue
        if stripped.startswith("!"):
            m = re.match(r"! (Last configuration change|NVRAM config last updated) at (.+)", stripped)
            if m:
                meta["change" if m[1].startswith("Last") else "nvram"] = m[2]
            continue
        if start and SECTION.match(stripped):
            break
        if rawline == "end":
            ended = True
            break

        banner = BANNER.match(stripped)
        if banner:
            # Banner bodies are free text. They must never be matched as config.
            delim, rest = banner[1], banner[2]
            if delim not in rest:
                close = next((j for j in range(i, len(src)) if delim in src[j]), None)
                if close is None:
                    warnings.append(f"line {num}: banner never closes, its text may be read as config")
                else:
                    i = close + 1
            stripped = stripped.split(delim)[0].strip()

        node = Line(num, stripped, len(rawline) - len(rawline.lstrip()))
        while stack and stack[-1].indent >= node.indent:
            stack.pop()
        if stack:
            node.parent = stack[-1]
            stack[-1].children.append(node)
        stack.append(node)
        lines.append(node)

    if sum(bool(IOS_HINT.match(ln.text)) for ln in lines) < 2:
        raise InputError("not recognisable as an IOS/IOS-XE config")
    if any(ln.text.startswith("interface ") for ln in lines) and not any(ln.parent for ln in lines):
        raise InputError("indentation is gone, so interface and line blocks cannot be read; re-export it")
    if not ended:
        warnings.append("no 'end' line, capture may be truncated; treat 'missing' findings with care")

    if any(ln.text.startswith("source template ") for ln in lines):
        warnings.append("interface templates are in use and are not expanded; check ports that use one by hand")
    host = next((ln.text.split()[1] for ln in lines if re.match(r"hostname \S", ln.text)), None)
    cfg = Config(name, hashlib.sha256(raw).hexdigest(), host or Path(name).stem, lines, warnings,
                 meta.get("change"), meta.get("nvram"))
    gone = blanked(cfg)
    if gone:
        warnings.append(f"{gone} line{'s have' if gone > 1 else ' has'} a placeholder where the secret was (show tech does this by default); "
                        "default, guessable and reused passwords were not checked there")
    return cfg


# --------------------------------------------------------------------------
# Secrets: one extractor feeds type checks, default checks, reuse and redaction
# --------------------------------------------------------------------------

@dataclass
class Secret:
    kind: str            # login | key | community
    type: str            # "0" covers untyped, i.e. cleartext
    value: str
    line: Line
    user: Optional[str] = None


_TV = r"(?:(?P<t>\d{1,2})\s+)?(?P<v>\S.*?)"
SECRET_PATTERNS = [(k, rx(p)) for k, p in [
    ("login", rf"^enable (?:password|secret)\s+(?:level \d+\s+)?{_TV}$"),
    ("login", rf"^username (?P<u>\S+)\s(?:.*\s)?(?:password|secret)\s+{_TV}$"),
    ("login", rf"^password\s+{_TV}$"),
    ("community", r"^snmp-server community (?P<v>\S+)"),
    ("community", r"^snmp-server host \S+\s+(?:vrf \S+\s+)?(?:(?:traps|informs)\s+)?"
                  r"(?:version\s+(?:1|2c)\s+)?(?!(?:version|vrf|traps|informs)\b)(?P<v>\S+)"),
    ("key", rf"^(?:tacacs-server|radius-server)\s(?:.*\s)?key\s+{_TV}$"),
    ("key", rf"^server-private\s.*\skey\s+{_TV}$"),
    ("key", rf"^(?:server-)?key\s+(?!chain\b|config-key\b|\d+$){_TV}$"),
    # OSPFv3 IPsec keys. With encryption the line holds two, so everything from the first is one value.
    ("key", rf"^(?:ipv6 ospf|ospfv3|area)\s.*\bipsec spi \d+ (?:esp null )?(?:md5|sha1)\s+{_TV}$"),
    ("key", rf"^(?:ipv6 ospf|ospfv3|area)\s.*\bipsec spi \d+ esp (?!null\b)\S+(?: (?:128|192|256))?\s+{_TV}$"),
    ("key", rf"^client \S+ (?:vrf \S+ )?server-key\s+{_TV}$"),
    ("key", rf"^ip nhrp authentication\s+{_TV}$"),
    ("key", rf"^(?:standby|vrrp|glbp)\s(?:.*\s)?authentication\s+(?!md5\b|text\b){_TV}$"),
    ("key", rf"^(?:key-string|pac key|ppp (?:chap|pap sent-username \S+) password)\s+{_TV}$"),
    ("key", rf"^ip ospf (?:message-digest-key \d+ md5|authentication-key)\s+{_TV}$"),
    ("key", rf"^area \S+ virtual-link .*(?:message-digest-key \d+ md5|authentication-key)\s+{_TV}$"),
    ("key", rf"^neighbor \S+ password\s+{_TV}$"),
    ("key", rf"^(?:standby|vrrp|glbp)\s(?:.*\s)?authentication\s+(?:md5 key-string|text)\s+{_TV}(?:\s+timeout \d+)?$"),
    ("key", r"^crypto isakmp key\s+(?:(?P<t>[06])\s+)?(?P<v>\S+)\s+(?:address|hostname)\b"),
    ("key", rf"^pre-shared-key\s+(?:(?:local|remote)\s+)?(?!address\b|hostname\b){_TV}$"),
    ("key", rf"^pre-shared-key (?:address|hostname) .*?\skey\s+{_TV}$"),
    ("key", r"^ntp authentication-key \d+ \S+\s+(?P<v>\S+)(?:\s+(?P<t>\d))?$"),
    ("key", rf"^ip (?:ftp|http client) password\s+{_TV}$"),
    ("key", rf"^wpa-psk (?:ascii|hex)\s+{_TV}$"),
]]
# Anything the extractor does not know but that still smells like a secret gets masked too.
FALLBACK = rx(r"^(?P<pre>(?!(?:no|service|aaa|key chain|crypto key)\b|key \d+$).*?\b(?:password|(?:server-)?key|passphrase|secret|"
              r"key-string|pre-shared-key|psk|auth (?:md5|sha\S*)|priv (?:des|3des|aes)(?: \d+)?)\s+(?:\d\s+)?)\S.*$")
URL_CREDS = re.compile(r"(\w+://[^\s:/@]+:)[^\s@]+@")

_XLAT = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"


def decode_type7(value: str) -> Optional[str]:
    """Type 7 is obfuscation with a published fixed key, not encryption."""
    if not re.fullmatch(r"\d\d(?:[0-9A-Fa-f]{2})+", value):
        return None
    seed = int(value[:2])
    data = bytes.fromhex(value[2:])
    return bytes(b ^ _XLAT[(seed + n) % len(_XLAT)] for n, b in enumerate(data)).decode("latin-1")


def match_secret(text: str) -> Optional[tuple[str, re.Match[str]]]:
    for kind, pattern in SECRET_PATTERNS:
        m = pattern.match(text)
        if m:
            return kind, m
    return None


def secrets(cfg: Config) -> Iterator[Secret]:
    for ln in cfg.lines:
        hit = match_secret(ln.text)
        if hit:
            g = hit[1].groupdict()
            # A bare 'password' is a login only on a line; under a trustpoint or dot1x profile it is a key.
            kind = "key" if ln.text.startswith("password ") and not (ln.parent and ln.parent.text.startswith("line ")) else hit[0]
            yield Secret(kind, g.get("t") or "0", g["v"], ln, g.get("u"))


def blanked(cfg: Config) -> int:
    """How many secrets were replaced before this config was captured."""
    return sum(bool(PLACEHOLDER.match(s.value)) for s in secrets(cfg))


def plaintext(s: Secret) -> Optional[str]:
    if PLACEHOLDER.match(s.value):
        return None
    return s.value if s.type == "0" else decode_type7(s.value) if s.type == "7" else None


def redact(text: str) -> str:
    hit = match_secret(text)
    if hit:
        if PLACEHOLDER.match(hit[1]["v"]):
            return text
        start, end = hit[1].span("v")
        return text[:start] + "<redacted>" + text[end:]
    return URL_CREDS.sub(r"\1<redacted>@", FALLBACK.sub(r"\g<pre><redacted>", text))


def decoded(text: str) -> Optional[str]:
    """What a type 7 value on this line says, if it says anything printable."""
    hit = match_secret(text)
    if not hit or hit[1].groupdict().get("t") != "7":
        return None
    plain = decode_type7(hit[1]["v"])
    return plain if plain and re.fullmatch(r"[ -~]+", plain) else None


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    title: str
    kind: str            # misconfig = wrong as written, lead = needs an analyst
    category: str
    severity: str
    mitre: list[str]
    device: str
    file: str
    line: Optional[int]
    parent: Optional[str]
    evidence: str
    detail: Optional[str]
    remediation: str
    decoded: Optional[str] = None   # type 7 plaintext, only when secrets are shown
    new: Optional[bool] = None   # set only when a baseline was supplied
    hunt_url: Optional[str] = None   # the TONK NET row that shows whether this was used
    hunt_row: Optional[str] = None
    hunt_for: Optional[str] = None
    hunt_addresses: list[str] = field(default_factory=list)   # this device, for $NETWORK_DEVICES


COMMON = {"rule_id", "title", "kind", "category", "severity", "mitre", "check_type", "remediation", "when", "unless",
          "fix", "fix_tier", "precheck", "risk_note", "hunt"}
OPTIONAL = {"when", "unless", "fix", "precheck", "risk_note", "hunt"}
CHECKS = {   # check_type: (required keys, optional keys)
    "line": ({"pattern"}, {"parent", "any_depth"}),
    "missing": ({"pattern"}, set()),
    "child_missing": ({"parent", "pattern"}, set()),
    "secret_type": ({"secret_kinds", "secret_types"}, set()),
    "secret_known": (set(), set()),
    "secret_reuse": (set(), set()),
    "static_route_loop": (set(), set()),
    "duplicate_ip": (set(), set()),
    "subnet_overlap": (set(), set()),
    "trunk_mismatch": (set(), set()),
    "acl_undefined": ({"refs"}, set()),
}


def load_rules(path: Path) -> dict[str, Any]:
    """Validate up front. A typo in a rule must fail loudly, not quietly never match."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    errors: list[str] = []
    seen: set[str] = set()
    for n, r in enumerate(doc["rules"]):
        rid = r.get("rule_id", f"rule #{n}")
        if rid in seen:
            errors.append(f"{rid}: duplicate rule_id")
        seen.add(rid)
        if r.get("check_type") not in CHECKS:
            errors.append(f"{rid}: unknown check_type {r.get('check_type')!r}")
            continue
        need, optional = CHECKS[r["check_type"]]
        missing = (COMMON - OPTIONAL | need) - r.keys()
        extra = r.keys() - COMMON - need - optional
        if missing:
            errors.append(f"{rid}: missing {sorted(missing)}")
        if extra:
            errors.append(f"{rid}: unknown keys {sorted(extra)}")
        if r.get("severity") not in SEVERITIES:
            errors.append(f"{rid}: bad severity {r.get('severity')!r}")
        if r.get("kind") not in ("misconfig", "lead"):
            errors.append(f"{rid}: kind must be misconfig or lead")
        errors += [f"{rid}: bad ATT&CK ID {t}" for t in r.get("mitre", []) if not re.fullmatch(r"T\d{4}(\.\d{3})?", t)]
        pats = [r[k] for k in ("pattern", "parent") if k in r] + r.get("refs", [])
        for clause in [r.get("when", {})] + r.get("unless", []):
            if clause.keys() - {"global", "child", "any"}:
                errors.append(f"{rid}: unknown clause keys {sorted(clause)}")
            pats += [p for group in clause.values() for p in group]
        tier, fixes = r.get("fix_tier"), r.get("fix", [])
        if tier not in ("safe", "verify", "investigate") or bool(fixes) == (tier == "investigate"):
            errors.append(f"{rid}: fix_tier must be safe or verify with a fix, or investigate without one")
        if tier == "safe" and r.get("kind") == "lead":
            errors.append(f"{rid}: a lead needs an analyst first, so its fix cannot be safe")
        for fix in fixes:
            if fix.keys() - {"match", "lines", "precheck", "risk_note"} or not fix.get("lines"):
                errors.append(f"{rid}: fix needs lines, and only takes match, precheck and risk_note besides")
            check, risk = (fix.get(k) or r.get(k) for k in ("precheck", "risk_note"))
            if tier == "verify" and not (risk and (check or "").startswith("show ")):
                errors.append(f"{rid}: a verify fix needs a precheck show command and a risk_note")
            if tier == "safe" and (check or risk or any("<" in ln for ln in fix.get("lines", []))):
                errors.append(f"{rid}: a safe fix cannot carry a precheck, a risk_note or a <PLACEHOLDER>")
            pats += [fix["match"]] if "match" in fix else []
        for h in r.get("hunt", []):
            if h.keys() - {"match", "match_detail", "match_parent", "match_child", "url", "row", "look", "peer", "skip_child"} or not h.get("look"):
                errors.append(f"{rid}: hunt needs look, and has a key it does not take")
            if bool(h.get("url")) != bool(h.get("row")) or not re.fullmatch(
                    r"https://tonk\.6b74\.dev/net/\w+\.html#T\d{4}(\.\d{3})?(_\d+)?", h.get("url", "https://tonk.6b74.dev/net/x.html#T0000")):
                errors.append(f"{rid}: hunt url must be a TONK NET technique link, given together with row")
            if "{0}" in h.get("look", ""):
                errors.append(f"{rid}: hunt look cannot quote the whole line, which may hold a secret")
            pats += [h[k] for k in ("match", "match_detail", "match_parent", "match_child", "peer", "skip_child") if k in h]
        for p in pats:
            if p.startswith(r"^\s"):
                errors.append(f"{rid}: {p!r} expects leading whitespace, but text is matched already stripped")
            try:
                re.compile(p)
            except re.error as e:
                errors.append(f"{rid}: {p!r}: {e}")
    if errors:
        raise ValueError("invalid rules file:\n  " + "\n  ".join(errors))
    return doc


def clause_true(clause: dict[str, list[str]], cfg: Config, block: Optional[Line]) -> bool:
    """Every pattern must match: global = top level, child = same block, any = anywhere."""
    return (all(any(re.search(p, ln.text, re.I) for ln in cfg.top) for p in clause.get("global", []))
            and all(any(re.search(p, ln.text, re.I) for ln in cfg.lines) for p in clause.get("any", []))
            and all(block is not None and block.has(p) for p in clause.get("child", [])))


def applies(rule: dict[str, Any], cfg: Config, block: Optional[Line]) -> bool:
    if block is not None and block.text.startswith("interface ") and block.has(r"^shutdown$"):
        return False
    return (clause_true(rule.get("when", {}), cfg, block)
            and not any(clause_true(c, cfg, block) for c in rule.get("unless", [])))


def defined_acls(cfg: Config) -> set[str]:
    """Access lists with at least one permit or deny. A header alone filters nothing."""
    out = set()
    for ln in cfg.top:
        m = re.match(r"access-list (\S+) (?:(?:dynamic \S+ )?(?:permit|deny))\b", ln.text)
        if not m and ln.has(r"^(\d+ |sequence \d+ )?(permit|deny)\b"):
            m = re.match(r"(?:ip|ipv6) access-list (?:(?:standard|extended) )?(\S+)$", ln.text)
        if m:
            out.add(m[1])
    return out


def descendants(ln: Line) -> Iterator[Line]:
    for c in ln.children:
        yield c
        yield from descendants(c)


def device_addresses(cfg: Config) -> list[str]:
    found = (re.match(r"ip address (\d+(?:\.\d+){3}) \d", ln.text) for ln in cfg.lines
             if ln.parent and ln.parent.text.startswith("interface ") and not ln.parent.has(r"^shutdown$"))
    return list(dict.fromkeys(m[1] for m in found if m))


def add_hunt(f: Finding, rule: dict[str, Any], cfgs: list[Config], ln: Optional[Line], doc: dict[str, Any]) -> None:
    """Where to look on the wire. A config shows what was possible, traffic shows whether anyone did it."""
    for h in rule.get("hunt", []):
        m = re.search(h.get("match", "^"), f.evidence, re.I)
        if not m or not re.search(h.get("match_detail", ""), f.detail or "") or (ln and "skip_child" in h and ln.has(h["skip_child"])):
            continue
        if "match_parent" in h and not re.search(h["match_parent"], f.parent or "", re.I):
            continue
        if "match_child" in h and not (ln and ln.has(h["match_child"])):
            continue
        peer = next((p[1] for c in (descendants(ln) if ln and "peer" in h else ()) if (p := re.search(h["peer"], c.text, re.I))), None)
        vals = {"peer": peer or "a peer this config does not name", **{str(n): m[n] or "" for n in range(1, m.re.groups + 1)}}
        f.hunt_url, f.hunt_row = h.get("url"), h.get("row")
        f.hunt_for = re.sub(r"\{(\w+)\}", lambda k: vals[k[1]], h["look"])
        for c in doc.get("hunt_caveats", {}).get(h.get("url"), []):   # when the row cannot see this device, say so
            if len(cfgs) == 1 and clause_true(c.get("when", {}), cfgs[0], None) and not (
                    "unless" in c and clause_true(c["unless"], cfgs[0], None)):
                f.hunt_for += " " + c["text"]
                break
        f.hunt_addresses = list(dict.fromkeys(a for c in cfgs for a in device_addresses(c)))
        return


def evaluate(cfg: Config, doc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    found = list(secrets(cfg))
    known = {v.casefold() for v in doc["known_values"]}

    def add(rule: dict[str, Any], ln: Optional[Line], detail: Optional[str] = None) -> None:
        out.append(make_finding(rule, cfg.hostname, cfg.file, ln, detail))
        add_hunt(out[-1], rule, [cfg], ln, doc)

    for rule in doc["rules"]:
        check = rule["check_type"]
        if check == "line":
            for ln in cfg.lines:
                if rule.get("parent"):
                    if not (ln.parent and re.search(rule["parent"], ln.parent.text, re.I)):
                        continue
                elif ln.parent and not rule.get("any_depth"):
                    continue
                if re.search(rule["pattern"], ln.text, re.I) and applies(rule, cfg, ln.parent or ln):
                    add(rule, ln)
        elif check == "missing":
            if applies(rule, cfg, None) and not any(re.search(rule["pattern"], ln.text, re.I) for ln in cfg.top):
                add(rule, None)
        elif check == "child_missing":
            for ln in cfg.top:
                if re.search(rule["parent"], ln.text, re.I) and applies(rule, cfg, ln) and not ln.has(rule["pattern"]):
                    add(rule, ln)
        elif check == "acl_undefined":
            have = defined_acls(cfg)
            for ln in cfg.lines:
                for m in (re.search(p, ln.text, re.I) for p in rule["refs"]):   # one line can name an IPv4 and an IPv6 list
                    if m and m[1] not in have and applies(rule, cfg, ln.parent or ln):
                        add(rule, ln, f"no access list {m[1]} with any entries")
        elif check == "secret_type":
            for s in found:
                if s.kind in rule["secret_kinds"] and s.type in rule["secret_types"]:
                    add(rule, s.line, "cleartext" if s.type == "0" else f"type {s.type}")
        elif check == "secret_known":
            for s in found:
                plain = plaintext(s)
                if plain is None:
                    continue
                how = "type 7 value decodes to" if s.type == "7" else "value is"
                if plain.casefold() in known:
                    add(rule, s.line, f"{how} a default or commonly guessed string")
                elif plain.casefold() in {(s.user or "").casefold(), cfg.hostname.casefold()} - {""}:
                    add(rule, s.line, f"{how} the username or hostname")
    return out


def make_finding(rule: dict[str, Any], device: str, file: str, ln: Optional[Line], detail: Optional[str],
                 evidence: Optional[str] = None) -> Finding:
    return Finding(rule["rule_id"], rule["title"], rule["kind"], rule["category"], rule["severity"], rule["mitre"],
                   device, file, ln.num if ln else None,
                   ln.parent.text if ln and ln.parent else None,
                   evidence or (ln.text if ln else "(not present in config)"), detail, rule["remediation"])


# --------------------------------------------------------------------------
# Cross-device checks
# --------------------------------------------------------------------------

def secret_reuse(cfgs: list[Config], rule: dict[str, Any]) -> list[Finding]:
    seen: dict[str, list[tuple[Config, Secret]]] = defaultdict(list)
    for cfg in cfgs:
        for s in (s for s in secrets(cfg) if not PLACEHOLDER.match(s.value)):
            seen[plaintext(s) or f"{s.type}:{s.value}"].append((cfg, s))
    out = []
    for uses in seen.values():
        devices = sorted({c.hostname for c, _ in uses})
        if len(devices) > 1:
            where = ", ".join(f"{c.hostname}:{s.line.num} ({s.kind})" for c, s in uses)
            out.append(make_finding(rule, "(fleet)", "", None, where, f"shared by {len(devices)} devices"))
    return out


Net = ipaddress.IPv4Network


@dataclass
class Route:
    net: Net
    hop: Optional[ipaddress.IPv4Address]   # None = connected, Null0 or interface-only: the walk stops
    distance: int
    line: Line


ROUTE = rx(r"^ip route (?:vrf (?P<vrf>\S+) )?(?P<net>[\d.]+) (?P<mask>[\d.]+) (?P<rest>.+)$")


def routing_table(cfg: Config) -> dict[str, list[Route]]:
    """Connected and static IPv4 routes per VRF. All a config can prove on its own."""
    tables: dict[str, list[Route]] = defaultdict(list)
    for ln in cfg.lines:
        try:
            m = ROUTE.match(ln.text)
            if m and ln.parent is None:
                words = m["rest"].split()
                if "global" in words:
                    continue
                hop = next((w for w in words[:2] if re.fullmatch(r"\d+(\.\d+){3}", w)), None)
                after = words[words.index(hop) + 1:] if hop else words[1:]
                dist = int(after[0]) if after and after[0].isdigit() else 1
                tables[m["vrf"] or ""].append(Route(Net(f"{m['net']}/{m['mask']}", strict=False),
                                                    ipaddress.IPv4Address(hop) if hop else None, dist, ln))
            m = re.match(r"ip address ([\d.]+) ([\d.]+)", ln.text)
            if m and ln.parent and not ln.parent.has(r"^shutdown$"):
                tables[vrf_of(ln.parent)].append(Route(Net(f"{m[1]}/{m[2]}", strict=False), None, 0, ln))
        except ValueError:
            cfg.warnings.append(f"line {ln.num}: unreadable address, ignored for loop analysis")
    return tables


def vrf_of(intf: Line) -> str:
    return next((m[1] for c in intf.children if (m := re.match(r"(?:ip )?vrf forwarding (\S+)", c.text))), "")


def probe_address(net: Net, others: set[Net]) -> Optional[ipaddress.IPv4Address]:
    """An address inside net that no more-specific known prefix covers."""
    inner = sorted(n for n in others if n != net and n.subnet_of(net))
    edges = [int(net.broadcast_address), int(net.network_address)]
    edges += [e for n in inner for e in (int(n.broadcast_address) + 1, int(n.network_address) - 1)]
    for e in edges:
        if int(net.network_address) <= e <= int(net.broadcast_address):
            addr = ipaddress.IPv4Address(e)
            if not any(addr in n for n in inner):
                return addr
    return None


def static_route_loops(cfgs: list[Config], rule: dict[str, Any]) -> list[Finding]:
    tables = {c: routing_table(c) for c in cfgs}
    owner: dict[tuple[str, ipaddress.IPv4Address], set[Config]] = defaultdict(set)
    nets: dict[str, set[Net]] = defaultdict(set)
    for cfg, by_vrf in tables.items():
        for vrf, routes in by_vrf.items():
            nets[vrf] |= {r.net for r in routes}
        for ln in cfg.lines:
            m = re.match(r"ip address ([\d.]+) [\d.]+", ln.text)
            if m and ln.parent and not ln.parent.has(r"^shutdown$"):
                try:
                    owner[vrf_of(ln.parent), ipaddress.IPv4Address(m[1])].add(cfg)
                except ValueError:
                    pass

    def best(cfg: Config, vrf: str, dst: ipaddress.IPv4Address) -> list[Route]:
        hits = [r for r in tables[cfg].get(vrf, []) if dst in r.net]
        if not hits:
            return []
        rank = min((-r.net.prefixlen, r.distance) for r in hits)
        return [r for r in hits if (-r.net.prefixlen, r.distance) == rank]

    loops: dict[tuple[str, frozenset[str]], Finding] = {}

    def walk(cfg: Config, vrf: str, dst: ipaddress.IPv4Address, trail: list[tuple[Config, Route]],
             done: set[Config]) -> None:
        for route in best(cfg, vrf, dst):
            if route.hop is None:
                continue
            owners = owner.get((vrf, route.hop), set())
            if len(owners) != 1:     # next hop unknown, or duplicated address: prove nothing
                continue
            nxt = next(iter(owners))
            steps = trail + [(cfg, route)]
            names = [c for c, _ in steps]
            if nxt in names:
                cycle = steps[names.index(nxt):]
                key = (vrf, frozenset(f"{c.file}:{r.line.num}" for c, r in cycle))
                if key not in loops:
                    first = cycle[0]
                    shown = " -> ".join([c.hostname for c, _ in cycle] + [nxt.hostname])
                    why = "; ".join(f"{c.hostname}:{r.line.num} {r.line.text}" for c, r in cycle)
                    loops[key] = make_finding(rule, first[0].hostname, first[0].file, first[1].line,
                                              f"{shown} for e.g. {dst}" + (f" in vrf {vrf}" if vrf else "")
                                              + f" [{why}]")
            elif nxt not in done:
                walk(nxt, vrf, dst, steps, done)
        done.add(cfg)

    for cfg, by_vrf in tables.items():
        for vrf, routes in by_vrf.items():
            for r in routes:
                if r.hop is not None:
                    dst = probe_address(r.net, nets[vrf])
                    if dst is not None:
                        walk(cfg, vrf, dst, [], set())
    return list(loops.values())


@dataclass
class Addr:
    cfg: Config
    vrf: str
    ip: ipaddress.IPv4Address
    net: Net
    line: Line

    def where(self) -> str:
        return f"{self.cfg.hostname}:{self.line.num} {self.line.parent.text.split(' ', 1)[-1]}"


def addresses(cfgs: list[Config]) -> list[Addr]:
    out = []
    for cfg in cfgs:
        for ln in cfg.lines:
            m = re.match(r"ip address ([\d.]+) ([\d.]+)", ln.text)
            if m and ln.parent and not ln.parent.has(r"^shutdown$"):
                try:
                    out.append(Addr(cfg, vrf_of(ln.parent), ipaddress.IPv4Address(m[1]), Net(f"{m[1]}/{m[2]}", strict=False), ln))
                except ValueError:
                    pass
    return out


def in_vrf(vrf: str) -> str:
    return f" in vrf {vrf}" if vrf else ""


def duplicate_ips(cfgs: list[Config], rule: dict[str, Any]) -> list[Finding]:
    seen: dict[tuple[str, int], list[Addr]] = defaultdict(list)
    for a in addresses(cfgs):
        seen[a.vrf, int(a.ip)].append(a)
    return [make_finding(rule, "(fleet)", "", None, ", ".join(a.where() for a in uses), f"{uses[0].ip}{in_vrf(vrf)}")
            for (vrf, _), uses in sorted(seen.items()) if len({a.cfg.hostname for a in uses}) > 1]


def subnet_overlaps(cfgs: list[Config], rule: dict[str, Any]) -> list[Finding]:
    groups: dict[tuple[str, int, int], list[Addr]] = defaultdict(list)
    for a in addresses(cfgs):
        if a.net.prefixlen < 32:   # a loopback inside a larger range is normal
            groups[a.vrf, int(a.net.network_address), a.net.prefixlen].append(a)
    out, outer = [], []
    for key in sorted(groups):
        uses = groups[key]
        net = uses[0].net
        outer = [o for o in outer if o[0] == key[0] and net.subnet_of(o[1])]
        for _, big, theirs in outer:
            if len({a.cfg.hostname for a in theirs + uses}) > 1:
                out.append(make_finding(rule, "(fleet)", "", None, ", ".join(a.where() for a in theirs + uses),
                                        f"{net} sits inside {big}{in_vrf(key[0])}"))
        outer.append((key[0], net, uses))
    return out


def vlan_set(intf: Line) -> set[int]:
    """VLANs a trunk carries. No statement means all of them."""
    every = set(range(1, 4095))
    stated, out = False, set()
    for c in intf.children:
        m = re.match(r"switchport trunk allowed vlan (?:(add|except) )?(\S+)$", c.text)
        if not m:
            continue
        stated = True
        if m[2] in ("all", "none"):
            out = set(every) if m[2] == "all" else set()
            continue
        ids: set[int] = set()
        for part in m[2].split(","):
            r = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", part)
            if r:
                ids |= set(range(int(r[1]), int(r[2] or r[1]) + 1))
        out = out | ids if m[1] == "add" else every - ids if m[1] == "except" else ids
    return out & every if stated else every


def vlan_text(ids: set[int]) -> str:
    runs: list[list[int]] = []
    for v in sorted(ids):
        if runs and v == runs[-1][1] + 1:
            runs[-1][1] = v
        else:
            runs.append([v, v])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def names_port(a: Line, b: Line) -> bool:
    """Does a's description name b's port? Gi1/0/1 and GigabitEthernet1/0/1 are the same port."""
    port = re.match(r"interface ([a-z]{2})[a-z-]* ?([0-9/]+)$", b.text.lower())
    said = (re.findall(r"(?<![a-z0-9])([a-z]{2})[a-z-]* ?([0-9]+(?:/[0-9]+)*)", c.text[12:].lower())
            for c in a.children if c.text.startswith("description "))
    return bool(port) and any((port[1], port[2]) in s for s in said)


def trunk_pairs(cfgs: list[Config]) -> tuple[list[tuple[Config, Line, Config, Line]], list[tuple[Config, Config, int]]]:
    """Trunks whose descriptions name each other's hostname, and the ones that cannot be matched port to port.

    Parallel links are matched by the port each description names, then by identical VLAN settings, then by
    being the only ones left. Never by port order: cabling does not follow it, and a wrong pair is a false finding.
    """
    names: dict[tuple[str, str], list[tuple[Config, Line]]] = defaultdict(list)
    hosts = {c.hostname.lower(): c for c in cfgs}
    if len(hosts) != len(cfgs):
        return [], []
    for cfg in cfgs:
        for ln in cfg.top:
            if not ln.text.startswith("interface ") or ln.has(r"^shutdown$") or ln.has(r"^channel-group ") \
                    or not ln.has(r"^switchport mode trunk$"):
                continue
            words: set[str] = set()
            for c in ln.children:
                if c.text.startswith("description "):
                    words |= {w.strip(".-_") for w in re.findall(r"[a-z0-9_.-]+", c.text[12:].lower())}
            for peer in sorted(words & hosts.keys() - {cfg.hostname.lower()}):
                names[cfg.hostname.lower(), peer].append((cfg, ln))
    tests = (lambda x, y: names_port(x[1], y[1]) and names_port(y[1], x[1]), lambda x, y: names_port(x[1], y[1]) or names_port(y[1], x[1]),
             lambda x, y: not trunk_diff(*x, *y))
    pairs, loose = [], []
    for (a, b), ends in sorted(names.items()):
        if a > b or (b, a) not in names:
            continue
        left, right, got = list(ends), list(names[b, a]), []
        for same in tests:
            for x in list(left):
                y = next((y for y in right if same(x, y)), None)
                if y:
                    got.append((*x, *y))
                    left.remove(x)
                    right.remove(y)
        if len(left) == len(right) == 1:
            got.append((*left.pop(), *right.pop()))
        pairs += sorted(got, key=lambda p: p[1].num)
        if left or right:
            loose.append((ends[0][0], names[b, a][0][0], max(len(left), len(right))))
    return pairs, loose


def trunk_diff(ca: Config, la: Line, cb: Config, lb: Line) -> str:
    a, b = vlan_set(la), vlan_set(lb)
    na, nb = (next((m[1] for c in ln.children if (m := re.match(r"switchport trunk native vlan (\d+)$", c.text))), "1")
              for ln in (la, lb))
    diff = [f"only {c.hostname} allows {vlan_text(x)}" for c, x in ((ca, a - b), (cb, b - a)) if x]
    if na != nb:
        diff.append(f"native VLAN {na} on {ca.hostname}, {nb} on {cb.hostname}")
    return "; ".join(diff)


def trunk_mismatches(cfgs: list[Config], rule: dict[str, Any]) -> list[Finding]:
    out = []
    pairs, loose = trunk_pairs(cfgs)
    for ca, cb, n in loose:
        ca.warnings.append(f"{n} trunk{'s' if n > 1 else ''} between {ca.hostname} and {cb.hostname} could not be matched port to port, "
                           "so VLANs were not compared; name the far port in each description")
    for ca, la, cb, lb in pairs:
        diff = trunk_diff(ca, la, cb, lb)
        if diff:
            ends = " to ".join(f"{c.hostname}:{ln.num} {ln.text.split(' ', 1)[-1]}" for c, ln in ((ca, la), (cb, lb)))
            out.append(make_finding(rule, "(fleet)", "", None, diff, ends))
    return out


FLEET_CHECKS = {"secret_reuse": secret_reuse, "static_route_loop": static_route_loops, "duplicate_ip": duplicate_ips,
                "subnet_overlap": subnet_overlaps, "trunk_mismatch": trunk_mismatches}


# --------------------------------------------------------------------------
# Baseline drift
# --------------------------------------------------------------------------

def drift(old: Config, new: Config) -> list[dict[str, Any]]:
    a, b = {ln.path(): ln for ln in old.lines}, {ln.path(): ln for ln in new.lines}
    rows = [{"device": new.hostname, "change": sign, "line": ln.num,
             "parent": ln.parent.text if ln.parent else None, "text": ln.text}
            for sign, src, other in (("removed", a, b), ("added", b, a))
            for path, ln in src.items() if path not in other]
    # First match wins in an ACL, so the same entries in a new order is a real change.
    for path, ln in b.items():
        if re.match(r"ip(v6)? access-list ", ln.text) and path in a:
            was, now = [c.text for c in a[path].children], [c.text for c in ln.children]
            if was != now and sorted(was) == sorted(now):
                rows.append({"device": new.hostname, "change": "reordered", "line": ln.num,
                             "parent": None, "text": ln.text})
    return sorted(rows, key=lambda r: r["line"])


def find_baseline(cfg: Config, base: list[Config], single: bool) -> Optional[Config]:
    match = [b for b in base if b.hostname == cfg.hostname]
    return match[0] if match else base[0] if single and len(base) == 1 else None


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

def render_text(rep: dict[str, Any]) -> str:
    out = [f"vlan1 {VERSION}  rules: {rep['rules_file']} (ATT&CK v{rep['attack_version']})", ""]
    for d in rep["devices"]:
        out.append(f"{d['hostname']}  ({d['file']}, sha256 {d['sha256'][:12]})")
        if d["last_change"]:
            out.append(f"  last change: {d['last_change']}")
        if d["nvram_saved"]:
            out.append(f"  last saved:  {d['nvram_saved']}")
        out += [f"  warning: {w}" for w in d["warnings"]]
    for e in rep["errors"]:
        out.append(f"NOT AUDITED  {e['file']}: {e['error']}")

    for kind, heading in (("misconfig", "MISCONFIGURATIONS"),
                          ("lead", "LEADS: legitimate on some networks, check against what you expect")):
        items = [f for f in rep["findings"] if f["kind"] == kind]
        out += ["", f"{heading} ({len(items)})"]
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for f in items:
            groups[f["device"], f["rule_id"]].append(f)
        for (device, rid), fs in groups.items():
            f0 = fs[0]
            out += ["", f"[{f0['severity']}] {device}  {rid}  {f0['title']}" + (f"  x{len(fs)}" if len(fs) > 1 else "")]
            for f in fs[:8]:
                mark = "NEW " if f["new"] else ""
                where = f"line {f['line']}: " if f["line"] else ""
                ctx = f"{f['parent']} / " if f["parent"] else ""
                out.append(f"    {mark}{where}{ctx}{f['evidence']}" + (f'  (decoded: "{f["decoded"]}")' if f["decoded"] else "")
                           + (f"  ({f['detail']})" if f["detail"] else ""))
            if len(fs) > 8:
                out.append(f"    ... {len(fs) - 8} more, see json or csv output")
            out.append(f"    fix: {f0['remediation']}" if kind == "misconfig" else f"    check: {f0['remediation']}")
            for look in dict.fromkeys((f["hunt_for"], f["hunt_row"], f["hunt_url"]) for f in fs if f["hunt_for"]):
                out.append(f"    hunt: {look[0]}" + (f"\n          TONK NET, {look[1]}: {look[2]}" if look[2] else ""))
            if any(f["hunt_for"] for f in fs) and f0["hunt_addresses"]:
                out.append(f"          device addresses: {', '.join(f0['hunt_addresses'])}")
            out.append(f"    att&ck: {', '.join(f0['mitre'])}" if f0["mitre"] else "    att&ck: none, resilience issue")

    if rep["drift"] is not None:
        out += ["", f"CHANGES SINCE BASELINE ({len(rep['drift'])})"]
        sign = {"added": "+", "removed": "-", "reordered": "~"}
        out += [f"  {sign[r['change']]} {r['device']}:{r['line']}  " + (f"{r['parent']} / " if r["parent"] else "")
                + r["text"] + ("  (entries reordered)" if r["change"] == "reordered" else "") for r in rep["drift"]]
    return "\n".join(out) + "\n"


def fix_lines(f: dict[str, Any], rule: dict[str, Any]) -> Optional[dict[str, Any]]:
    """The commands for one finding with their tier, or None when the answer is to investigate."""
    for fix in rule.get("fix", []):
        m = re.search(fix.get("match", "^.*"), f["evidence"], re.I)
        if m:
            vals = {"block": f["parent"] or f["evidence"], **{str(n): m[n] or "" for n in range(m.re.groups + 1)}}
            text = "\n".join(re.sub(r"\{(\w+)\}", lambda k: vals[k[1]], ln) for ln in fix["lines"])
            check, risk = (fix.get(k) or rule.get(k) or "" for k in ("precheck", "risk_note"))
            if "<redacted>" in text:
                risk = "Secrets are masked, so unmask them to fill this in. " + risk
            blank = any(w != "<redacted>" and PLACEHOLDER.match(w) and w in text.split() for w in f["evidence"].split())
            if blank:
                risk = "This capture has its secrets removed, so fill this in from the device. " + risk
            ready = rule["fix_tier"] == "safe" and "<redacted>" not in text and not blank
            return {"text": text, "tier": rule["fix_tier"], "check": check, "risk": risk, "ready": ready}
    return None


def render_fixes(rep: dict[str, Any], doc: dict[str, Any]) -> str:
    """Per-device paste block. Only tier 1 is live. Tier 2 stays commented out next to its check and risk."""
    rules = {r["rule_id"]: r for r in doc["rules"]}
    out: list[str] = []
    for device in dict.fromkeys(d["hostname"] for d in rep["devices"]):
        safe: dict[str, None] = {}
        verify: dict[tuple[str, str, str], dict[str, Any]] = {}
        look: list[str] = []
        done: set[str] = set()
        for f in (f for f in rep["findings"] if f["device"] == device):
            fix = fix_lines(f, rules[f["rule_id"]])
            if fix is None:
                where = f"line {f['line']}, " if f["line"] else ""
                look.append(f"! [{f['severity']}] {f['title']} ({where}{f['rule_id']})")
            elif fix["ready"]:
                safe[fix["text"]] = None
            elif fix["text"] not in done:
                done.add(fix["text"])
                g = verify.setdefault((f["rule_id"], fix["check"], fix["risk"]), {"title": f"[{f['severity']}] {f['title']}", "blocks": []})
                g["blocks"].append(fix["text"])
        out += [f"! vlan1 fixes for {device}", "! Review every line. Nothing here saves the config.", "!",
                "! TIER 1: SAFE / NON-DISRUPTIVE"]
        out += ["configure terminal", *"\n".join(safe).split("\n"), "end"] if safe else ["! None for this device."]
        if verify:
            out += ["!", "! TIER 2: CHECK FIRST (commented out: can cut access, drop traffic or needs a value from you)"]
            for (_, check, risk), g in verify.items():
                out += ["!", f"! {g['title']}", f"! CHECK: {check}", f"! RISK: {risk}"]
                out += ["! " + ln for b in g["blocks"] for ln in b.split("\n")]
        if look:
            out += ["!", "! INVESTIGATE: no command offered, because it needs a decision or removing it can destroy evidence", *look]
        out.append("")
    return "\n".join(out)


def render_csv(rep: dict[str, Any]) -> str:
    def safe(v: Any) -> Any:   # config text is attacker-influenced; do not let Excel run it
        v = ";".join(v) if isinstance(v, list) else v
        return "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v else v

    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(Finding.__dataclass_fields__), lineterminator="\n")
    w.writeheader()
    for f in rep["findings"]:
        w.writerow({k: safe(v) for k, v in f.items()})
    return buf.getvalue()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def collect(paths: list[Path], errors: list[dict[str, str]]) -> list[Config]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            hits = sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in CONFIG_SUFFIXES)
            if not hits:
                errors.append({"file": str(p), "error": "no .cfg, .txt, .conf, .config or .log files in folder"})
            files += hits
        else:
            files.append(p)
    out = []
    for f in dict.fromkeys(files):
        try:
            out.append(parse(str(f), f.read_bytes()))
        except (InputError, OSError) as e:
            errors.append({"file": str(f), "error": str(e)})
    return out


def build_report(cfgs: list[Config], doc: dict[str, Any], base: Optional[list[Config]] = None,
                 errors: Optional[list[dict[str, str]]] = None, rules_file: str = "",
                 show_secrets: bool = False) -> dict[str, Any]:
    findings: list[Finding] = []
    changes: Optional[list[dict[str, Any]]] = None if base is None else []

    names = [c.hostname for c in cfgs]
    for c in cfgs:
        mine = evaluate(c, doc)
        if base is not None:
            old = find_baseline(c, base, len(cfgs) == 1)
            if old is None:
                c.warnings.append("no baseline for this hostname, drift not checked")
            else:
                if old.hostname != c.hostname:
                    c.warnings.append(f"baseline hostname is {old.hostname}, compared anyway")
                if bool(blanked(c)) != bool(blanked(old)):
                    c.warnings.append("only one of this config and its baseline has placeholders where its secrets were, so those lines show as changed")
                before = {(f.rule_id, f.parent, f.evidence) for f in evaluate(old, doc)}
                for f in mine:
                    f.new = (f.rule_id, f.parent, f.evidence) not in before
                changes += drift(old, c)
        findings += mine
        if names.count(c.hostname) > 1:
            c.warnings.append("hostname appears in more than one file; cross-device results may be wrong")

    for rule in doc["rules"]:
        if len(cfgs) > 1 and rule["check_type"] in FLEET_CHECKS:
            for f in FLEET_CHECKS[rule["check_type"]](cfgs, rule):
                named = set(re.findall(r"(\S+?):\d+\b", f"{f.evidence} {f.detail or ''}"))   # HOST:line
                add_hunt(f, rule, [c for c in cfgs if c.hostname in named], None, doc)
                findings.append(f)

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.device, f.rule_id, f.line or 0))
    rows = [asdict(f) for f in findings]
    if show_secrets:
        for r in rows:
            r["decoded"] = decoded(r["evidence"])
    else:
        for r in rows:
            r["evidence"] = redact(r["evidence"])
            r["parent"] = redact(r["parent"]) if r["parent"] else None
        for r in changes or []:
            r["text"] = redact(r["text"])
            r["parent"] = redact(r["parent"]) if r["parent"] else None
    return {
        "schema_version": 1, "tool": f"vlan1 {VERSION}", "rules_file": rules_file,
        "attack_version": doc["attack_version"], "secrets_shown": show_secrets,
        "devices": [{k: getattr(c, k) for k in ("hostname", "file", "sha256", "last_change", "nvram_saved", "warnings")}
                    for c in cfgs],
        "errors": errors or [], "findings": rows, "drift": changes,
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Audit Cisco IOS/IOS-XE running-configs offline.")
    ap.add_argument("config", type=Path, nargs="+", help="config file(s) or folder(s)")
    ap.add_argument("-r", "--rules", type=Path, default=Path(__file__).resolve().parent / "rules" / "ios_xe.json")
    ap.add_argument("-b", "--baseline", type=Path, help="known-good config or folder, matched by hostname")
    ap.add_argument("-f", "--format", choices=["text", "json", "csv", "fixes"], default="text")
    ap.add_argument("-o", "--output", type=Path, help="write here instead of stdout (created owner-only)")
    ap.add_argument("--min-severity", type=str.upper, choices=SEVERITIES, default="LOW")
    ap.add_argument("--fail-on", type=str.upper, choices=SEVERITIES, help="exit 1 if a misconfig is this bad or worse")
    ap.add_argument("--show-secrets", action="store_true", help="do not mask passwords, keys and communities")
    args = ap.parse_args(argv)

    try:
        doc = load_rules(args.rules)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    errors: list[dict[str, str]] = []
    cfgs = collect(args.config, errors)
    base = collect([args.baseline], errors) if args.baseline else None
    rep = build_report(cfgs, doc, base, errors, args.rules.name, args.show_secrets)
    cut = SEVERITIES.index(args.min_severity)
    rep["findings"] = [f for f in rep["findings"] if SEVERITIES.index(f["severity"]) <= cut]

    text = {"text": render_text, "csv": render_csv, "fixes": lambda r: render_fixes(r, doc), "json": lambda r: json.dumps(r, indent=2) + "\n"}[args.format](rep)
    if args.output:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    for e in errors:
        print(f"not audited: {e['file']}: {e['error']}", file=sys.stderr)
    if errors:
        return 2
    if args.fail_on and any(f["kind"] == "misconfig" and SEVERITIES.index(f["severity"]) <= SEVERITIES.index(args.fail_on)
                            for f in rep["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
