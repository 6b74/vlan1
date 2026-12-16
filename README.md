# vlan1

Where every port ends up when nobody is paying attention.

Offline auditor for Cisco IOS and IOS-XE running-configs. It finds weak and default credentials, exposed management, loop risks, logging gaps, and config changes worth hunting. It reads files only and never connects to a device.

There are two ways in, with the same rules and the same answers:

- **The terminal** (`index.html`): a web page that behaves like a switch console. Host it or open it straight from disk. Configs stay in the tab, and the page's security policy blocks all network requests.
- **The CLI** (`audit.py`): Python 3.9+ and nothing else, so it runs on a stock RHEL 9 box with no internet.

## Terminal

Drop, paste or `load` a running-config or a `show tech-support`. Click a finding and it opens beside the list with its fix and the config around it. Everything blue is clickable, and every click has a command. Commands can be shortened the IOS way, `?` helps, Tab completes, Esc closes a finding. Esc again moves between the prompt and the list, where arrows or `j` and `k` walk the rows and Enter opens one.

| Command | Does |
|---|---|
| `load`, `load baseline`, `load sample` | Bring in configs |
| `load compromised` | A made-up router after an intrusion, compared with its clean config |
| `sh fin`, `sh fin high`, `sh fin 3` | List, filter or open findings |
| `no finding 3 approved by KT` | Mark reviewed, with a reason. Reopens itself if the evidence changes. |
| `sh run` | The config with findings marked in place |
| `sh drift` | What changed since the baseline |
| `sh topo` | Links between the loaded devices, and where they disagree |
| `sh rem`, `copy rem SW1 clipboard` | Fix commands for open findings |
| `sh fin huntable` | Findings you can chase in traffic, with a link to the matching TONK NET row |
| `copy addresses SW1` | A device's IPs, for `$NETWORK_DEVICES` in TONK |
| `copy fix 3` | One finding's commands to the clipboard. Tier 2 copies commented out. |
| `copy findings csv` or `json` | Export findings with review status |
| `enable` / `disable` | Show secrets, with type 7 decoded, or mask them again |

Output can be filtered with `| include`, `exclude`, `begin`, `section` and `count`. Nothing is saved, so export before closing the tab.

## CLI

```
python3 audit.py samples/sample_router.cfg                  # one device
python3 audit.py configs/ -f json -o out/audit.json         # folder, adds cross-device checks
python3 audit.py configs/ --baseline baselines/             # what changed since known-good
python3 audit.py samples/fleet --baseline samples/baseline  # demo of everything
python3 audit.py samples/compromised --baseline samples/known-good  # one router, before and after an intrusion
```

| Option | Does |
|---|---|
| `-f text\|json\|csv\|fixes` | Report format. Default is text. |
| `-b, --baseline` | Known-good file or folder, matched by hostname. New findings are marked `NEW`. |
| `--min-severity` | Hide anything lower. |
| `--fail-on` | Exit 1 if a misconfiguration is this severe or worse. |
| `--show-secrets` | Turn off masking. |

Exit codes: 0 finished, 1 `--fail-on` was hit, 2 something could not be audited.

Capture with `terminal length 0`, then `show running-config`, through to the `end` line.

A `show tech-support` works too. Only its `show running-config` section is read, and line numbers match the file. By default the device replaces secrets with `<removed>`, so default, guessable and reused passwords cannot be checked, and the report says so. The same goes for configs cleaned with `****`, `xxxx`, `REDACTED` or anything in `< >`. `show tech-support password` keeps them in, which makes that file as sensitive as the config.

## Reading the results

- **Misconfiguration**: wrong as written.
- **Lead**: normal on some networks. Check it against what you expect. It is not a verdict.
- **Change**: only shown with a baseline. Some tampering is valid syntax with a wrong value, such as a TACACS+ server moved to another address or one extra ACL line. No rule can judge that, so without a known-good copy it will not be reported. `samples/compromised` has five examples.

## Fix commands

Fixes come in three groups, because a blind paste can lock you out of the device you are fixing:

- **Tier 1, safe** (`fix_tier: "safe"`): live commands that cannot cut access or drop a port.
- **Tier 2, check first** (`"verify"`): commented out, with a `CHECK:` command to run and the `RISK:` if you skip it.
- **Investigate** (`"investigate"`): no command. Covers findings that need a decision, and hunt findings, where removing a rogue account or tunnel destroys evidence.

Nothing in the output saves the config.

## From a finding to a hunt

A config shows what a device allows. Traffic shows whether anyone used it. Where the two meet, a finding has a **Hunt it on TONK** section with what to look for, filled in with the tunnel peer or port from the config, the device's addresses, and a link to the matching NET row. The link carries only the technique ID, never anything from the config.

Findings with nothing to see on the wire have no section. If the traffic matters but NET has no row that covers it, the finding says so instead of linking a near match.

## Limits

- Trunks are paired only when each end's description names the other's hostname. Parallel links are matched by the port the description names, then by identical VLAN settings. Any that are still unclear are listed as a warning, not guessed.
- From a `show tech-support`, only the running-config is used. State such as `show spanning-tree` or the log buffer is not read.
- A config shows intent, not state. Loop findings are risks, not proof of a live loop. Confirm with `show spanning-tree` and `show ip route`.
- The static route check sees IPv4 connected and static routes only, not OSPF, EIGRP or BGP, and it needs the config of every router in the loop.
- IOS hides many defaults, and they vary by release. Rules that depend on a hidden default are leads.
- Types 5, 8 and 9 are hashes, so they are not checked against the default password list.
- NX-OS, IOS-XR, ASA, JunOS, Arista EOS, F5 and Huawei or HPE Comware are detected and refused, not half-audited.
- Masking covers known secret syntax plus a general fallback. Secrets typed into descriptions are not caught, so handle reports as sensitive.
- Interface templates (`source template`) are not expanded. The report warns when a config uses them.

## Adding a rule

Rules live in `rules/ios_xe.json`. Patterns are case-insensitive and match text with the indentation already removed.

| check_type | Fires when |
|---|---|
| `line` | A line matches `pattern`. Add `parent` for lines inside a block, or `any_depth`. |
| `missing` | No top-level line matches `pattern`. |
| `child_missing` | A block matching `parent` has no line matching `pattern`. Shut interfaces are skipped. |
| `acl_undefined` | A line matching one of `refs` names an access list with no entries in the config. |
| `secret_type` | A secret of the listed kind is stored as one of the listed types. |

`fix` gives the commands, filled in from the finding with `{block}` (the parent line), `{0}` (the evidence) or `{1}` (a group in `match`). `hunt` gives the TONK link: `look` (what to search for), `url` and `row` together if NET covers it, plus `peer` to pull an address from the block and `match_detail`, `match_parent`, `match_child` and `skip_child` to pick by the finding or its block. `hunt_caveats` adds a warning when a device cannot show up in a row, such as a syslog row for a device that sends none. Check links with `python3 tools/check-hunt-links.py ../hunt-reference`. `fix_tier` is required on every rule. A `verify` fix also needs a `precheck` (a `show` command) and a `risk_note`, set on the rule or on one fix. `when` limits where a rule applies and `unless` suppresses it. Both take `global`, `child` and `any` pattern lists. Add a triggering config to `FIRES` in the tests; the suite fails if a rule has none.

```
python3 tools/build-data.py               # after any change to rules/ or samples/
python3 -m unittest discover -s tests
```

`engine.js` is a port of the engine in `audit.py`. Change one, change both. `tests/test_parity.py` runs both over 400+ configs and fails on any difference (needs Node 18+).

ATT&CK IDs were checked against Enterprise v20.1. An empty `mitre` list means a resilience issue with no honest technique mapping.
