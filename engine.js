/* vlan1 audit engine, browser side. A straight port of audit.py: change one, change both.
   tests/test_parity.py fails if the two ever disagree. No DOM, no network. */
(function (root) {
"use strict";

const VERSION = "0.6.0";
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
class InputError extends Error {}
const cache = new Map();
const rx = p => { if (!cache.has(p)) cache.set(p, new RegExp(p, "i")); return cache.get(p); };

// ---- parsing ---------------------------------------------------------------
class Line {
  constructor(num, text, indent) { this.num = num; this.text = text; this.indent = indent; this.parent = null; this.children = []; }
  path() { return (this.parent ? this.parent.path() : []).concat(this.text); }
  key() { return JSON.stringify(this.path()); }
  has(p) { return this.children.some(c => rx(p).test(c.text)); }
}

const UNSUPPORTED = [
  ["IOS-XR", /^!! IOS XR|^RP\/\d+\//i],
  ["NX-OS", /^feature (?!set)\S+|^vdc \S+ id \d|^!Command: show running/i],
  ["ASA/FTD", /^:? ?(ASA|NGFW|FTD) Version|^: Saved/i],
  ["Arista EOS", /^! device: .*EOS-|^transceiver qsfp default-mode /i],
  ["NX-OS or Arista EOS", /^username .* role network-(admin|operator)\b/i],
  ["F5 BIG-IP", /^#TMSH-VERSION|^(ltm|sys|net|cm) \S.*\{$/i],
  ["Huawei or HPE Comware", /^(sysname|snmp-agent|user-interface) /i],
  ["another platform", /^!RANCID-CONTENT-TYPE: (?!(cisco|ios|ios-xe)\s*$)\S/i],
  ["JunOS", /^(system|interfaces) \{|^set (system|interfaces) /i],
];
const IOS_HINT = /^(hostname|interface|line (con|vty|aux)|ip (route|http|ssh|access-list)|router|snmp-server|enable (secret|password)|username|service|aaa|vlan|spanning-tree|logging|access-list) ?/i;
const SECTION = /^-{5,} show (.+?) -{5,}$/i;   // how show tech titles each command
// What show tech, TAC and cleanup scripts leave in place of a secret. Never a value to compare or guess.
const PLACEHOLDER = /^(\*+|x{4,}|redacted|removed|sanitized|<[^<>\s]+>)$/i;
const NOISE = /^(Building configuration|Current configuration|Using \d+ out of|ntp clock-period)/i;
const BANNER = /^banner (?:motd|login|exec|incoming|prompt-timeout|slip-ppp)\s+(\^C|\S)(.*)$/i;

function decode(bytes) {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return [new TextDecoder("utf-16le").decode(bytes), null];
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return [new TextDecoder("utf-16be").decode(bytes), null];
  if (bytes.includes(0)) throw new InputError("binary data, not a text config");
  try { return [new TextDecoder("utf-8", { fatal: true }).decode(bytes), null]; }
  catch (e) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return [s, "not valid UTF-8, read as latin-1"];
  }
}

function expandTabs(s) {
  if (!s.includes("\t")) return s;
  let out = "";
  for (const ch of s) out += ch === "\t" ? " ".repeat(8 - out.length % 8) : ch;
  return out;
}

function parse(file, bytes, sha256) {
  let [text, note] = decode(bytes);
  const warnings = note ? [note] : [];
  if (!text.trim()) throw new InputError("file is empty");
  text = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\x03/g, "^C");
  text = text.replace(/[ \t]*-+ ?More ?-+[ \t]*(?:\x08+[ \t]*\x08*)?/g, "");
  text = text.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "");
  const src = text.split("\n");
  // A show tech is many commands in one file. Read only its running-config, and keep the file's line numbers.
  const heads = src.flatMap((s, n) => { const m = SECTION.exec(s.trim()); return m ? [[n, m[1].toLowerCase()]] : []; });
  const start = (heads.find(([, cmd]) => cmd === "running-config") || [-1])[0] + 1;
  if (heads.length > 1 && !start) throw new InputError("a show tech with no 'show running-config' section, so there is no config to read");
  let stop = start ? src.findIndex((s, n) => n >= start && s.trimEnd() === "end") : -1;
  if (stop < 0) stop = src.length;
  for (const [platform, p] of UNSUPPORTED)
    if (src.slice(start, stop).some(s => p.test(s))) throw new InputError(`looks like ${platform}; this ruleset only covers IOS and IOS-XE`);

  const lines = [], stack = [];
  let change = null, nvram = null, ended = false, i = start, last = src.length - (src[src.length - 1] === "" ? 1 : 0);
  while (i < src.length) {
    const num = i + 1, raw = expandTabs(src[i]).trimEnd();
    i++;
    let stripped = raw.trim();
    if (!stripped || NOISE.test(stripped)) continue;
    if (stripped.startsWith("!")) {
      const m = /^! (Last configuration change|NVRAM config last updated) at (.+)/.exec(stripped);
      if (m) { if (m[1].startsWith("Last")) change = m[2]; else nvram = m[2]; }
      continue;
    }
    if (start && SECTION.test(stripped)) { last = num - 1; break; }
    if (raw === "end") { ended = true; if (start) last = num; break; }
    const b = BANNER.exec(stripped);
    if (b) {   // banner bodies are free text, never config
      const delim = b[1];
      if (!b[2].includes(delim)) {
        let close = -1;
        for (let j = i; j < src.length; j++) if (src[j].includes(delim)) { close = j; break; }
        if (close < 0) warnings.push(`line ${num}: banner never closes, its text may be read as config`);
        else i = close + 1;
      }
      stripped = stripped.split(delim)[0].trim();
    }
    const node = new Line(num, stripped, raw.length - raw.trimStart().length);
    while (stack.length && stack[stack.length - 1].indent >= node.indent) stack.pop();
    if (stack.length) { node.parent = stack[stack.length - 1]; node.parent.children.push(node); }
    stack.push(node);
    lines.push(node);
  }
  if (lines.filter(l => IOS_HINT.test(l.text)).length < 2) throw new InputError("not recognisable as an IOS/IOS-XE config");
  if (lines.some(l => l.text.startsWith("interface ")) && !lines.some(l => l.parent))
    throw new InputError("indentation is gone, so interface and line blocks cannot be read; re-export it");
  if (!ended) warnings.push("no 'end' line, capture may be truncated; treat 'missing' findings with care");
  if (lines.some(l => l.text.startsWith("source template "))) warnings.push("interface templates are in use and are not expanded; check ports that use one by hand");
  const gone = blanked({ lines });
  if (gone) warnings.push(`${gone} line${gone > 1 ? "s have" : " has"} a placeholder where the secret was (show tech does this by default); default, guessable and reused passwords were not checked there`);
  const h = lines.find(l => /^hostname \S/.test(l.text));
  const stem = file.split("/").pop().replace(/(.)\.[^.]*$/, "$1");
  return { file, sha256: sha256 || null, hostname: h ? h.text.split(/\s+/)[1] : stem, lines, src, first: start + 1, last, warnings,
           last_change: change, nvram_saved: nvram, top: lines.filter(l => !l.parent) };
}

// ---- secrets ---------------------------------------------------------------
const TV = "(?:(?<t>\\d{1,2})\\s+)?(?<v>\\S.*?)";
const SECRET_PATTERNS = [
  ["login", `^enable (?:password|secret)\\s+(?:level \\d+\\s+)?${TV}$`],
  ["login", `^username (?<u>\\S+)\\s(?:.*\\s)?(?:password|secret)\\s+${TV}$`],
  ["login", `^password\\s+${TV}$`],
  ["community", "^snmp-server community (?<v>\\S+)"],
  ["community", "^snmp-server host \\S+\\s+(?:vrf \\S+\\s+)?(?:(?:traps|informs)\\s+)?(?:version\\s+(?:1|2c)\\s+)?(?!(?:version|vrf|traps|informs)\\b)(?<v>\\S+)"],
  ["key", `^(?:tacacs-server|radius-server)\\s(?:.*\\s)?key\\s+${TV}$`],
  ["key", `^server-private\\s.*\\skey\\s+${TV}$`],
  ["key", `^(?:server-)?key\\s+(?!chain\\b|config-key\\b|\\d+$)${TV}$`],
  // OSPFv3 IPsec keys. With encryption the line holds two, so everything from the first is one value.
  ["key", `^(?:ipv6 ospf|ospfv3|area)\\s.*\\bipsec spi \\d+ (?:esp null )?(?:md5|sha1)\\s+${TV}$`],
  ["key", `^(?:ipv6 ospf|ospfv3|area)\\s.*\\bipsec spi \\d+ esp (?!null\\b)\\S+(?: (?:128|192|256))?\\s+${TV}$`],
  ["key", `^client \\S+ (?:vrf \\S+ )?server-key\\s+${TV}$`],
  ["key", `^ip nhrp authentication\\s+${TV}$`],
  ["key", `^(?:standby|vrrp|glbp)\\s(?:.*\\s)?authentication\\s+(?!md5\\b|text\\b)${TV}$`],
  ["key", `^(?:key-string|pac key|ppp (?:chap|pap sent-username \\S+) password)\\s+${TV}$`],
  ["key", `^ip ospf (?:message-digest-key \\d+ md5|authentication-key)\\s+${TV}$`],
  ["key", `^area \\S+ virtual-link .*(?:message-digest-key \\d+ md5|authentication-key)\\s+${TV}$`],
  ["key", `^neighbor \\S+ password\\s+${TV}$`],
  ["key", `^(?:standby|vrrp|glbp)\\s(?:.*\\s)?authentication\\s+(?:md5 key-string|text)\\s+${TV}(?:\\s+timeout \\d+)?$`],
  ["key", "^crypto isakmp key\\s+(?:(?<t>[06])\\s+)?(?<v>\\S+)\\s+(?:address|hostname)\\b"],
  ["key", `^pre-shared-key\\s+(?:(?:local|remote)\\s+)?(?!address\\b|hostname\\b)${TV}$`],
  ["key", `^pre-shared-key (?:address|hostname) .*?\\skey\\s+${TV}$`],
  ["key", "^ntp authentication-key \\d+ \\S+\\s+(?<v>\\S+)(?:\\s+(?<t>\\d))?$"],
  ["key", `^ip (?:ftp|http client) password\\s+${TV}$`],
  ["key", `^wpa-psk (?:ascii|hex)\\s+${TV}$`],
].map(([k, p]) => [k, new RegExp(p, "id")]);
const FALLBACK = /^((?!(?:no|service|aaa|key chain|crypto key)\b|key \d+$).*?\b(?:password|(?:server-)?key|passphrase|secret|key-string|pre-shared-key|psk|auth (?:md5|sha\S*)|priv (?:des|3des|aes)(?: \d+)?)\s+(?:\d\s+)?)\S.*$/i;
const URL_CREDS = /(\w+:\/\/[^\s:\/@]+:)[^\s@]+@/g;
const XLAT = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";

function decodeType7(v) {
  if (!/^\d\d(?:[0-9A-Fa-f]{2})+$/.test(v)) return null;
  const seed = +v.slice(0, 2);
  let out = "";
  for (let n = 0; 2 + n * 2 < v.length; n++)
    out += String.fromCharCode(parseInt(v.slice(2 + n * 2, 4 + n * 2), 16) ^ XLAT.charCodeAt((seed + n) % XLAT.length));
  return out;
}
function matchSecret(text) {
  for (const [kind, p] of SECRET_PATTERNS) { const m = p.exec(text); if (m) return [kind, m]; }
  return null;
}
function secrets(cfg) {
  const out = [];
  for (const line of cfg.lines) {
    const hit = matchSecret(line.text);
    // A bare 'password' is a login only on a line; under a trustpoint or dot1x profile it is a key.
    if (hit) out.push({ kind: line.text.startsWith("password ") && !(line.parent && line.parent.text.startsWith("line ")) ? "key" : hit[0], type: hit[1].groups.t || "0", value: hit[1].groups.v, line, user: hit[1].groups.u || "" });
  }
  return out;
}
const blanked = cfg => secrets(cfg).filter(s => PLACEHOLDER.test(s.value)).length;   // secrets replaced before capture
const plaintext = s => PLACEHOLDER.test(s.value) ? null : s.type === "0" ? s.value : s.type === "7" ? decodeType7(s.value) : null;
function redact(text) {
  const hit = matchSecret(text);
  if (hit && PLACEHOLDER.test(hit[1].groups.v)) return text;
  if (hit) { const [a, b] = hit[1].indices.groups.v; return text.slice(0, a) + "<redacted>" + text.slice(b); }
  return text.replace(FALLBACK, "$1<redacted>").replace(URL_CREDS, "$1<redacted>@");
}

function decoded(text) {   // what a type 7 value on this line says, if printable
  const hit = matchSecret(text);
  if (!hit || hit[1].groups.t !== "7") return null;
  const plain = decodeType7(hit[1].groups.v);
  return plain && /^[ -~]+$/.test(plain) ? plain : null;
}

// ---- rules -----------------------------------------------------------------
const any = (lines, p) => lines.some(l => rx(p).test(l.text));
const clauseTrue = (c, cfg, block) =>
  (c.global || []).every(p => any(cfg.top, p)) && (c.any || []).every(p => any(cfg.lines, p))
  && (c.child || []).every(p => block !== null && block.has(p));
function applies(rule, cfg, block) {
  if (block && block.text.startsWith("interface ") && block.has("^shutdown$")) return false;
  return clauseTrue(rule.when || {}, cfg, block) && !(rule.unless || []).some(c => clauseTrue(c, cfg, block));
}
function finding(rule, device, file, ln, detail, evidence) {
  return { rule_id: rule.rule_id, title: rule.title, kind: rule.kind, category: rule.category, severity: rule.severity,
    mitre: rule.mitre, device, file, line: ln ? ln.num : null, parent: ln && ln.parent ? ln.parent.text : null,
    evidence: evidence || (ln ? ln.text : "(not present in config)"), detail: detail || null,
    remediation: rule.remediation, decoded: null, new: null,
    hunt_url: null, hunt_row: null, hunt_for: null, hunt_addresses: [] };
}
function definedAcls(cfg) {   // lists with at least one permit or deny: a header alone filters nothing
  const out = new Set();
  for (const ln of cfg.top) {
    let m = /^access-list (\S+) (?:(?:dynamic \S+ )?(?:permit|deny))\b/.exec(ln.text);
    if (!m && ln.has("^(\\d+ |sequence \\d+ )?(permit|deny)\\b")) m = /^(?:ip|ipv6) access-list (?:(?:standard|extended) )?(\S+)$/.exec(ln.text);
    if (m) out.add(m[1]);
  }
  return out;
}
const descendants = ln => ln.children.flatMap(c => [c, ...descendants(c)]);
function deviceAddresses(cfg) {
  const out = new Set();
  for (const ln of cfg.lines) {
    const m = ln.parent && ln.parent.text.startsWith("interface ") && !ln.parent.has("^shutdown$") && /^ip address (\d+(?:\.\d+){3}) \d/.exec(ln.text);
    if (m) out.add(m[1]);
  }
  return [...out];
}
// Where to look on the wire. A config shows what was possible, traffic shows whether anyone did it.
function addHunt(f, rule, cfgs, ln, doc) {
  for (const h of rule.hunt || []) {
    const m = rx(h.match || "^").exec(f.evidence);
    if (!m || !new RegExp(h.match_detail || "").test(f.detail || "") || (ln && h.skip_child && ln.has(h.skip_child))) continue;
    if (h.match_parent && !rx(h.match_parent).test(f.parent || "")) continue;
    if (h.match_child && !(ln && ln.has(h.match_child))) continue;
    let peer = null;
    if (ln && h.peer) for (const c of descendants(ln)) { const p = rx(h.peer).exec(c.text); if (p) { peer = p[1]; break; } }
    f.hunt_url = h.url || null; f.hunt_row = h.row || null;
    f.hunt_for = h.look.replace(/\{(\w+)\}/g, (_, k) => k === "peer" ? peer || "a peer this config does not name" : m[+k] || "");
    for (const c of (doc.hunt_caveats || {})[h.url] || [])   // when the row cannot see this device, say so
      if (cfgs.length === 1 && clauseTrue(c.when || {}, cfgs[0], null) && !(c.unless && clauseTrue(c.unless, cfgs[0], null))) { f.hunt_for += " " + c.text; break; }
    f.hunt_addresses = [...new Set(cfgs.flatMap(deviceAddresses))];
    return;
  }
}
function evaluate(cfg, doc) {
  const out = [], found = secrets(cfg), known = new Set(doc.known_values.map(v => v.toLowerCase()));
  const add = (rule, ln, detail) => { const f = finding(rule, cfg.hostname, cfg.file, ln, detail); addHunt(f, rule, [cfg], ln, doc); out.push(f); };
  for (const rule of doc.rules) {
    const check = rule.check_type;
    if (check === "line") {
      for (const ln of cfg.lines) {
        if (rule.parent) { if (!(ln.parent && rx(rule.parent).test(ln.parent.text))) continue; }
        else if (ln.parent && !rule.any_depth) continue;
        if (rx(rule.pattern).test(ln.text) && applies(rule, cfg, ln.parent || ln)) add(rule, ln);
      }
    } else if (check === "missing") {
      if (applies(rule, cfg, null) && !any(cfg.top, rule.pattern)) add(rule, null);
    } else if (check === "child_missing") {
      for (const ln of cfg.top)
        if (rx(rule.parent).test(ln.text) && applies(rule, cfg, ln) && !ln.has(rule.pattern)) add(rule, ln);
    } else if (check === "acl_undefined") {
      const have = definedAcls(cfg);
      for (const ln of cfg.lines) {
        for (const p of rule.refs) {   // one line can name an IPv4 and an IPv6 list
          const m = rx(p).exec(ln.text);
          if (m && !have.has(m[1]) && applies(rule, cfg, ln.parent || ln)) add(rule, ln, `no access list ${m[1]} with any entries`);
        }
      }
    } else if (check === "secret_type") {
      for (const s of found)
        if (rule.secret_kinds.includes(s.kind) && rule.secret_types.includes(s.type))
          add(rule, s.line, s.type === "0" ? "cleartext" : `type ${s.type}`);
    } else if (check === "secret_known") {
      for (const s of found) {
        const plain = plaintext(s);
        if (plain === null) continue;
        const how = s.type === "7" ? "type 7 value decodes to" : "value is", p = plain.toLowerCase();
        if (known.has(p)) add(rule, s.line, `${how} a default or commonly guessed string`);
        else if (p && (p === s.user.toLowerCase() || p === cfg.hostname.toLowerCase())) add(rule, s.line, `${how} the username or hostname`);
      }
    }
  }
  return out;
}

// ---- cross-device ----------------------------------------------------------
function secretReuse(cfgs, rule) {
  const seen = new Map();
  for (const c of cfgs) for (const s of secrets(c)) if (!PLACEHOLDER.test(s.value)) {
    const k = plaintext(s) || `${s.type}:${s.value}`;
    if (!seen.has(k)) seen.set(k, []);
    seen.get(k).push([c, s]);
  }
  const out = [];
  for (const uses of seen.values()) {
    const n = new Set(uses.map(([c]) => c.hostname)).size;
    if (n > 1) out.push(finding(rule, "(fleet)", "", null,
      uses.map(([c, s]) => `${c.hostname}:${s.line.num} (${s.kind})`).join(", "), `shared by ${n} devices`));
  }
  return out;
}

function ip(s) {
  const p = s.split(".");
  if (p.length !== 4 || p.some(o => !/^(0|[1-9]\d{0,2})$/.test(o) || +o > 255)) throw new RangeError(s);
  return p.reduce((n, o) => n * 256 + +o, 0);
}
const ipStr = n => [24, 16, 8, 0].map(b => Math.floor(n / 2 ** b) % 256).join(".");
function network(addr, mask) {
  const a = ip(addr), m = ip(mask);
  let len = -1;
  for (let l = 0; l <= 32; l++) if (m === 2 ** 32 - 2 ** (32 - l)) len = l;
  if (len < 0) for (let l = 0; l <= 32; l++) if (m === 2 ** (32 - l) - 1) len = l;
  if (len < 0) throw new RangeError(mask);
  const size = 2 ** (32 - len), lo = a - a % size;
  return { lo, hi: lo + size - 1, len };
}
const vrfOf = intf => { for (const c of intf.children) { const m = /^(?:ip )?vrf forwarding (\S+)/.exec(c.text); if (m) return m[1]; } return ""; };
const ROUTE = /^ip route (?:vrf (\S+) )?([\d.]+) ([\d.]+) (.+)$/i;

function routingTable(cfg) {
  const t = new Map();
  const put = (vrf, r) => { if (!t.has(vrf)) t.set(vrf, []); t.get(vrf).push(r); };
  for (const ln of cfg.lines) {
    try {
      let m = ROUTE.exec(ln.text);
      if (m && !ln.parent) {
        const w = m[4].split(/\s+/).filter(Boolean);
        if (w.includes("global")) continue;
        const hop = w.slice(0, 2).find(x => /^\d+(\.\d+){3}$/.test(x));
        const after = hop ? w.slice(w.indexOf(hop) + 1) : w.slice(1);
        put(m[1] || "", { net: network(m[2], m[3]), hop: hop ? ip(hop) : null, distance: /^\d+$/.test(after[0] || "") ? +after[0] : 1, line: ln });
      }
      m = /^ip address ([\d.]+) ([\d.]+)/.exec(ln.text);
      if (m && ln.parent && !ln.parent.has("^shutdown$")) put(vrfOf(ln.parent), { net: network(m[1], m[2]), hop: null, distance: 0, line: ln });
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      cfg.warnings.push(`line ${ln.num}: unreadable address, ignored for loop analysis`);
    }
  }
  return t;
}
function probeAddress(net, others) {
  const inner = others.filter(n => n.len > net.len && n.lo >= net.lo && n.hi <= net.hi).sort((a, b) => a.lo - b.lo || a.len - b.len);
  const edges = [net.hi, net.lo];
  for (const n of inner) edges.push(n.hi + 1, n.lo - 1);
  for (const e of edges) if (e >= net.lo && e <= net.hi && !inner.some(n => e >= n.lo && e <= n.hi)) return e;
  return null;
}
function staticRouteLoops(cfgs, rule) {
  const tables = new Map(cfgs.map(c => [c, routingTable(c)])), owner = new Map(), nets = new Map();
  for (const [cfg, byVrf] of tables) {
    for (const [vrf, routes] of byVrf) nets.set(vrf, (nets.get(vrf) || []).concat(routes.map(r => r.net)));
    for (const ln of cfg.lines) {
      const m = /^ip address ([\d.]+) [\d.]+/.exec(ln.text);
      if (!(m && ln.parent && !ln.parent.has("^shutdown$"))) continue;
      try { const k = vrfOf(ln.parent) + "|" + ip(m[1]); if (!owner.has(k)) owner.set(k, new Set()); owner.get(k).add(cfg); }
      catch (e) { if (!(e instanceof RangeError)) throw e; }
    }
  }
  const best = (cfg, vrf, dst) => {
    const hits = (tables.get(cfg).get(vrf) || []).filter(r => dst >= r.net.lo && dst <= r.net.hi);
    if (!hits.length) return [];
    const len = Math.max(...hits.map(r => r.net.len)), dist = Math.min(...hits.filter(r => r.net.len === len).map(r => r.distance));
    return hits.filter(r => r.net.len === len && r.distance === dist);
  };
  const loops = new Map();
  const walk = (cfg, vrf, dst, trail, done) => {
    for (const route of best(cfg, vrf, dst)) {
      if (route.hop === null) continue;
      const owners = owner.get(vrf + "|" + route.hop);
      if (!owners || owners.size !== 1) continue;
      const nxt = [...owners][0], steps = trail.concat([[cfg, route]]), at = steps.findIndex(([c]) => c === nxt);
      if (at >= 0) {
        const cycle = steps.slice(at), key = vrf + "|" + cycle.map(([c, r]) => `${c.file}:${r.line.num}`).sort().join();
        if (!loops.has(key)) {
          const [c0, r0] = cycle[0];
          loops.set(key, finding(rule, c0.hostname, c0.file, r0.line,
            cycle.map(([c]) => c.hostname).concat(nxt.hostname).join(" -> ") + ` for e.g. ${ipStr(dst)}` + (vrf ? ` in vrf ${vrf}` : "")
            + ` [${cycle.map(([c, r]) => `${c.hostname}:${r.line.num} ${r.line.text}`).join("; ")}]`));
        }
      } else if (!done.has(nxt)) walk(nxt, vrf, dst, steps, done);
    }
    done.add(cfg);
  };
  for (const [cfg, byVrf] of tables) for (const [vrf, routes] of byVrf) for (const r of routes) {
    if (r.hop === null) continue;
    const dst = probeAddress(r.net, nets.get(vrf));
    if (dst !== null) walk(cfg, vrf, dst, [], new Set());
  }
  return [...loops.values()];
}

function addresses(cfgs) {
  const out = [];
  for (const cfg of cfgs) for (const line of cfg.lines) {
    const m = /^ip address ([\d.]+) ([\d.]+)/.exec(line.text);
    if (!(m && line.parent && !line.parent.has("^shutdown$"))) continue;
    try { out.push({ cfg, vrf: vrfOf(line.parent), ip: ip(m[1]), net: network(m[1], m[2]), line, intf: after1(line.parent.text) }); }
    catch (e) { if (!(e instanceof RangeError)) throw e; }
  }
  return out;
}
const after1 = t => t.slice(t.indexOf(" ") + 1);
const where = a => `${a.cfg.hostname}:${a.line.num} ${a.intf}`;
const inVrf = v => v ? ` in vrf ${v}` : "";
const netStr = n => `${ipStr(n.lo)}/${n.len}`;
const hostCount = list => new Set(list.map(a => a.cfg.hostname)).size;
function group(list, key) {
  const m = new Map();
  for (const x of list) { const k = key(x); if (!m.has(k)) m.set(k, []); m.get(k).push(x); }
  return [...m.values()];
}
const fleet = (rule, detail, evidence) => finding(rule, "(fleet)", "", null, detail, evidence);

function duplicateIps(cfgs, rule) {
  return group(addresses(cfgs), a => a.vrf + "|" + a.ip).filter(u => hostCount(u) > 1)
    .sort((a, b) => cmp(a[0].vrf, b[0].vrf) || a[0].ip - b[0].ip)
    .map(u => fleet(rule, u.map(where).join(", "), ipStr(u[0].ip) + inVrf(u[0].vrf)));
}
function subnetOverlaps(cfgs, rule) {
  const out = [];
  let outer = [];
  for (const uses of group(addresses(cfgs).filter(a => a.net.len < 32), a => `${a.vrf}|${a.net.lo}|${a.net.len}`)
    .sort(([a], [b]) => cmp(a.vrf, b.vrf) || a.net.lo - b.net.lo || a.net.len - b.net.len)) {
    const { vrf, net } = uses[0];
    outer = outer.filter(([o]) => o.vrf === vrf && net.lo >= o.net.lo && net.hi <= o.net.hi);
    for (const theirs of outer) if (hostCount(theirs.concat(uses)) > 1)
      out.push(fleet(rule, theirs.concat(uses).map(where).join(", "), `${netStr(net)} sits inside ${netStr(theirs[0].net)}${inVrf(vrf)}`));
    outer.push(uses);
  }
  return out;
}

function vlanSet(intf) {   // no statement means every VLAN
  const range = (a, b) => { const s = new Set(); for (let v = Math.max(a, 1); v <= Math.min(b, 4094); v++) s.add(v); return s; };
  let out = null;
  for (const c of intf.children) {
    const m = /^switchport trunk allowed vlan (?:(add|except) )?(\S+)$/.exec(c.text);
    if (!m) continue;
    if (m[2] === "all" || m[2] === "none") { out = m[2] === "all" ? range(1, 4094) : new Set(); continue; }
    const ids = new Set();
    for (const part of m[2].split(",")) { const r = /^(\d{1,4})(?:-(\d{1,4}))?$/.exec(part); if (r) for (const v of range(+r[1], +(r[2] || r[1]))) ids.add(v); }
    out = m[1] === "add" ? new Set([...(out || []), ...ids]) : m[1] === "except" ? minus(range(1, 4094), ids) : ids;
  }
  return out || range(1, 4094);
}
const minus = (a, b) => new Set([...a].filter(v => !b.has(v)));
function vlanText(ids) {
  const runs = [];
  for (const v of [...ids].sort((a, b) => a - b)) { const l = runs[runs.length - 1]; if (l && v === l[1] + 1) l[1] = v; else runs.push([v, v]); }
  return runs.map(([a, b]) => a === b ? `${a}` : `${a}-${b}`).join(",");
}
function namesPort(a, b) {   // does a's description name b's port? Gi1/0/1 and GigabitEthernet1/0/1 are the same port
  const port = /^interface ([a-z]{2})[a-z-]* ?([0-9/]+)$/.exec(b.text.toLowerCase());
  return !!port && a.children.some(c => c.text.startsWith("description ")
    && [...c.text.slice(12).toLowerCase().matchAll(/(?<![a-z0-9])([a-z]{2})[a-z-]* ?([0-9]+(?:\/[0-9]+)*)/g)].some(m => m[1] === port[1] && m[2] === port[2]));
}
// Trunks whose descriptions name each other, and the ones that cannot be matched port to port. Parallel links are
// matched by the port named, then identical VLAN settings, then being the only ones left. Never by port order:
// cabling does not follow it, and a wrong pair is a false finding.
function trunkPairs(cfgs) {
  const names = new Map(), hosts = new Set(cfgs.map(c => c.hostname.toLowerCase()));
  if (hosts.size !== cfgs.length) return { pairs: [], loose: [] };
  for (const cfg of cfgs) for (const ln of cfg.top) {
    if (!ln.text.startsWith("interface ") || ln.has("^shutdown$") || ln.has("^channel-group ") || !ln.has("^switchport mode trunk$")) continue;
    const words = new Set(), me = cfg.hostname.toLowerCase();
    for (const c of ln.children) if (c.text.startsWith("description "))
      for (const w of c.text.slice(12).toLowerCase().match(/[a-z0-9_.-]+/g) || []) words.add(w.replace(/^[._-]+|[._-]+$/g, ""));
    for (const peer of words) if (hosts.has(peer) && peer !== me) {
      const k = JSON.stringify([me, peer]);
      if (!names.has(k)) names.set(k, { a: me, b: peer, ends: [] });
      names.get(k).ends.push([cfg, ln]);
    }
  }
  const tests = [(x, y) => namesPort(x[1], y[1]) && namesPort(y[1], x[1]), (x, y) => namesPort(x[1], y[1]) || namesPort(y[1], x[1]), (x, y) => !trunkDiff(...x, ...y)];
  const pairs = [], loose = [];
  for (const { a, b, ends } of [...names.values()].sort((x, y) => cmp(x.a, y.a) || cmp(x.b, y.b))) {
    const back = names.get(JSON.stringify([b, a]));
    if (a > b || !back) continue;
    let left = ends.slice();
    const right = back.ends.slice(), got = [];
    for (const same of tests) left = left.filter(x => {
      const i = right.findIndex(y => same(x, y));
      if (i >= 0) got.push([...x, ...right.splice(i, 1)[0]]);
      return i < 0;
    });
    if (left.length === 1 && right.length === 1) got.push([...left.pop(), ...right.pop()]);
    pairs.push(...got.sort((x, y) => x[1].num - y[1].num));
    if (left.length || right.length) loose.push({ ca: ends[0][0], cb: back.ends[0][0], left, right });
  }
  return { pairs, loose };
}
function trunkDiff(ca, la, cb, lb) {
  const a = vlanSet(la), b = vlanSet(lb);
  const native = ln => { for (const c of ln.children) { const m = /^switchport trunk native vlan (\d+)$/.exec(c.text); if (m) return m[1]; } return "1"; };
  const diff = [[ca, minus(a, b)], [cb, minus(b, a)]].filter(([, x]) => x.size).map(([c, x]) => `only ${c.hostname} allows ${vlanText(x)}`);
  if (native(la) !== native(lb)) diff.push(`native VLAN ${native(la)} on ${ca.hostname}, ${native(lb)} on ${cb.hostname}`);
  return diff.join("; ");
}
function trunkMismatches(cfgs, rule) {
  const { pairs, loose } = trunkPairs(cfgs);
  for (const { ca, cb, left, right } of loose) {
    const n = Math.max(left.length, right.length);
    ca.warnings.push(`${n} trunk${n > 1 ? "s" : ""} between ${ca.hostname} and ${cb.hostname} could not be matched port to port, so VLANs were not compared; name the far port in each description`);
  }
  return pairs.map(p => [trunkDiff(...p), p]).filter(([d]) => d)
    .map(([d, [ca, la, cb, lb]]) => fleet(rule, d, `${ca.hostname}:${la.num} ${after1(la.text)} to ${cb.hostname}:${lb.num} ${after1(lb.text)}`));
}

const FLEET_CHECKS = { secret_reuse: secretReuse, static_route_loop: staticRouteLoops, duplicate_ip: duplicateIps,
  subnet_overlap: subnetOverlaps, trunk_mismatch: trunkMismatches };

// Links the configs imply: shared subnets, and trunks that name each other. Browser only, used by show topology.
function topology(cfgs) {
  const { pairs, loose } = trunkPairs(cfgs), ports = (c, ends) => [c.hostname, ends.map(([, ln]) => after1(ln.text)).join(", ") || "(no port left)"];
  const links = pairs.map(([ca, la, cb, lb]) =>
    ({ ends: [[ca.hostname, after1(la.text)], [cb.hostname, after1(lb.text)]], via: "trunk", issue: trunkDiff(ca, la, cb, lb) ? "VLAN mismatch" : "" }));
  for (const { ca, cb, left, right } of loose) links.push({ ends: [ports(ca, left), ports(cb, right)], via: "trunks", issue: "name the far port in each description" });
  for (const u of group(addresses(cfgs).filter(a => a.net.len < 32), a => `${a.vrf}|${a.net.lo}|${a.net.len}`).filter(u => hostCount(u) > 1))
    links.push({ ends: u.map(a => [a.cfg.hostname, a.intf]), via: netStr(u[0].net) + inVrf(u[0].vrf), issue: new Set(u.map(a => a.ip)).size < u.length ? "duplicate IP" : "" });
  return links;
}

// ---- baseline --------------------------------------------------------------
function drift(oldC, newC) {
  const a = new Map(oldC.lines.map(l => [l.key(), l])), b = new Map(newC.lines.map(l => [l.key(), l])), rows = [];
  const row = (change, ln, parent) => ({ device: newC.hostname, change, line: ln.num, parent, text: ln.text });
  for (const [sign, src, other] of [["removed", a, b], ["added", b, a]])
    for (const [k, ln] of src) if (!other.has(k)) rows.push(row(sign, ln, ln.parent ? ln.parent.text : null));
  for (const [k, ln] of b) if (/^ip(v6)? access-list /.test(ln.text) && a.has(k)) {
    const was = a.get(k).children.map(c => c.text), now = ln.children.map(c => c.text);
    if (was.join("\n") !== now.join("\n") && was.slice().sort().join("\n") === now.slice().sort().join("\n")) rows.push(row("reordered", ln, null));
  }
  return rows.sort((x, y) => x.line - y.line);
}

const cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0;
function buildReport(cfgs, doc, base, errors, rulesFile, showSecrets) {
  for (const c of cfgs) { c.parseWarnings = c.parseWarnings || c.warnings.slice(); c.warnings = c.parseWarnings.slice(); }
  let findings = [];
  const changes = base ? [] : null, names = cfgs.map(c => c.hostname);
  for (const c of cfgs) {
    const mine = evaluate(c, doc);
    if (base) {
      const old = base.find(b => b.hostname === c.hostname) || (cfgs.length === 1 && base.length === 1 ? base[0] : null);
      if (!old) c.warnings.push("no baseline for this hostname, drift not checked");
      else {
        if (old.hostname !== c.hostname) c.warnings.push(`baseline hostname is ${old.hostname}, compared anyway`);
        if (!blanked(c) !== !blanked(old)) c.warnings.push(`only one of this config and its baseline has placeholders where its secrets were, so those lines show as changed`);
        const id = f => JSON.stringify([f.rule_id, f.parent, f.evidence]), before = new Set(evaluate(old, doc).map(id));
        for (const f of mine) f.new = !before.has(id(f));
        changes.push(...drift(old, c));
      }
    }
    findings.push(...mine);
    if (names.filter(n => n === c.hostname).length > 1) c.warnings.push("hostname appears in more than one file; cross-device results may be wrong");
  }
  if (cfgs.length > 1) for (const rule of doc.rules)
    if (FLEET_CHECKS[rule.check_type]) for (const f of FLEET_CHECKS[rule.check_type](cfgs, rule)) {
      const named = new Set([...`${f.evidence} ${f.detail || ""}`.matchAll(/(\S+?):\d+\b/g)].map(m => m[1]));   // HOST:line
      addHunt(f, rule, cfgs.filter(c => named.has(c.hostname)), null, doc);
      findings.push(f);
    }
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || cmp(a.device, b.device) || cmp(a.rule_id, b.rule_id) || (a.line || 0) - (b.line || 0));
  if (showSecrets) for (const f of findings) f.decoded = decoded(f.evidence);
  else {
    for (const f of findings) { f.evidence = redact(f.evidence); f.parent = f.parent && redact(f.parent); }
    for (const r of changes || []) { r.text = redact(r.text); r.parent = r.parent && redact(r.parent); }
  }
  return { schema_version: 1, tool: `vlan1 ${VERSION}`, rules_file: rulesFile || "", attack_version: doc.attack_version,
    secrets_shown: !!showSecrets,
    devices: cfgs.map(({ hostname, file, sha256, last_change, nvram_saved, warnings }) => ({ hostname, file, sha256, last_change, nvram_saved, warnings })),
    errors: errors || [], findings, drift: changes };
}

// ---- fixes -----------------------------------------------------------------
function fixLines(f, rule) {   // {text, tier, check, risk}, or null when the answer is to investigate
  for (const fix of rule.fix || []) {
    const m = rx(fix.match || "^.*").exec(f.evidence);
    if (!m) continue;
    const text = fix.lines.map(l => l.replace(/\{(\w+)\}/g, (_, k) => k === "block" ? f.parent || f.evidence : m[+k] || "")).join("\n");
    const check = fix.precheck || rule.precheck || "", risk = fix.risk_note || rule.risk_note || "";
    const masked = text.includes("<redacted>"), words = text.split(/\s+/), removed = f.evidence.split(/\s+/).some(w => w !== "<redacted>" && PLACEHOLDER.test(w) && words.includes(w));
    return { text, tier: rule.fix_tier, check, ready: rule.fix_tier === "safe" && !masked && !removed,
      risk: (removed ? "This capture has its secrets removed, so fill this in from the device. " : "") + (masked ? "Secrets are masked, so unmask them to fill this in. " : "") + risk };
  }
  return null;
}
function renderFixes(rep, doc) {
  const rules = new Map(doc.rules.map(r => [r.rule_id, r])), out = [];
  for (const device of new Set(rep.devices.map(d => d.hostname))) {
    const safe = new Set(), verify = new Map(), look = [], done = new Set();
    for (const f of rep.findings.filter(f => f.device === device)) {
      const fix = fixLines(f, rules.get(f.rule_id));
      if (!fix) look.push(`! [${f.severity}] ${f.title} (${f.line ? `line ${f.line}, ` : ""}${f.rule_id})`);
      else if (fix.ready) safe.add(fix.text);
      else if (!done.has(fix.text)) {
        done.add(fix.text);
        const k = JSON.stringify([f.rule_id, fix.check, fix.risk]);
        if (!verify.has(k)) verify.set(k, { title: `[${f.severity}] ${f.title}`, check: fix.check, risk: fix.risk, blocks: [] });
        verify.get(k).blocks.push(fix.text);
      }
    }
    out.push(`! vlan1 fixes for ${device}`, "! Review every line. Nothing here saves the config.", "!", "! TIER 1: SAFE / NON-DISRUPTIVE");
    if (safe.size) out.push("configure terminal", ...[...safe].join("\n").split("\n"), "end");
    else out.push("! None for this device.");
    if (verify.size) {
      out.push("!", "! TIER 2: CHECK FIRST (commented out: can cut access, drop traffic or needs a value from you)");
      for (const g of verify.values()) out.push("!", `! ${g.title}`, `! CHECK: ${g.check}`, `! RISK: ${g.risk}`, ...g.blocks.join("\n").split("\n").map(l => "! " + l));
    }
    if (look.length) out.push("!", "! INVESTIGATE: no command offered, because it needs a decision or removing it can destroy evidence", ...look);
    out.push("");
  }
  return out.join("\n");
}

const api = { VERSION, SEVERITIES, InputError, parse, redact, decoded, buildReport, topology, deviceAddresses, fixLines, renderFixes };
if (typeof module !== "undefined" && module.exports) module.exports = api; else root.Vlan1 = api;
})(this);
