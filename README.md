# KC7 Investigations

Four investigations from the KC7 Security Analyst I path, written up the way I actually worked them. What I expected to find, which query tested it, what came back, and where I was wrong.

The queries are the easy part. Anyone can copy `Email | take 10` out of a cheat sheet. What I wanted to record was the reasoning between the queries, because that is the part you cannot look up when a real alert lands in front of you.

83 queries across four cases, mapped to 38 MITRE ATT&CK techniques, roughly five and a half hours of investigation time.

---

## Layout

```
kc7-investigations/
├── README.md
├── docs/
│   ├── README.md
│   ├── mitre attack index.md
│   └── sentinel table reference.md
└── investigations/
    ├── README.md
    ├── rap beef -phisihing account & take over.md
    ├── clouthaus - socialmedia leads to compromise.md
    ├── a scandal in valdoria - a political mystery.md
    └── Jojo's hospital - a ransomware investigation.md
```

---

## The investigations

| # | Case | Queries | Entry vector | Outcome |
|---|---|---|---|---|
| 01 | [A Rap Beef](investigations/rap%20beef%20-phisihing%20account%20&%20take%20over.md) | 10 | OSINT against password recovery questions | Artist account takeover, no malware |
| 02 | [CloutHaus](investigations/clouthaus%20-%20socialmedia%20leads%20to%20compromise.md) | 15 | Fake Dior brand partnership | Passport, bank and payment data forwarded off-domain |
| 03 | [A Scandal in Valdoria](investigations/a%20scandal%20in%20valdoria%20-%20a%20political%20mystery.md) | 31 | Fake job offer to newsroom staff | Forged article pushed into the print pipeline |
| 04 | [JoJo's Hospital](investigations/Jojo's%20hospital%20-%20a%20ransomware%20investigation.md) | 23 + 4 | SEO poisoning on a restaurant typosquat | 6,420 files encrypted across 321 hosts |

Read them in order if you are new to KQL. The tables build on each other. Rap Beef and CloutHaus have no endpoint telemetry at all, Valdoria introduces process and file events, and JoJo uses everything.

If you only read one, read JoJo. It has the longest chain, the biggest blast radius, and the section where I argue with my own conclusion.

Folder index and cross-case notes: [investigations/README.md](investigations/README.md)

---

## Reference docs

| File | What it is for |
|---|---|
| [mitre attack index.md](docs/mitre%20attack%20index.md) | Every technique I can evidence, with the log row that earns the mapping, plus six corrections to the source material |
| [sentinel table reference.md](docs/sentinel%20table%20reference.md) | KC7 tables to Sentinel and Defender equivalents, column by column, with the gotchas that break lab queries in production |

Folder index: [docs/README.md](docs/README.md)

---

## How each writeup is built

Same shape every time, so you can navigate any of them without reading the whole thing.

1. **The brief.** What I was told, which is usually less than you would want.
2. **How I thought about it before querying.** Hypotheses written down first, so I could falsify them later instead of quietly forgetting them.
3. **Numbered steps.** Each one has the question, the KQL, the finding, and the ATT&CK mapping where the evidence supports one.
4. **Timeline.** Anchored to timestamps, not to a narrative.
5. **Indicator table.** Copy-pasteable.
6. **Detections I would ship.** Ordered by fidelity, not by how interesting the technique is.
7. **Root cause and recommendations.** The control that would actually have stopped it, which is rarely the one the alert was about.
8. **Things I got wrong.** Kept in every file. This is the section I would want to read if I were hiring.

---

## Running these yourself

KC7 is free and runs on Azure Data Explorer. Start at [kc7cyber.com](https://kc7cyber.com), pick the module, and the tables are already loaded.

Two things that will save you time:

- KC7 grades on exact strings. Copy answers out of your own query output rather than typing them from a writeup, including mine.
- Run `TableName | take 1` or `| getschema` before you filter on a column you have not confirmed. A typo returns zero rows, and zero rows feels like good news when it is actually a broken query.

Every query in this repo runs against the standard KC7 schema as written. The Sentinel translations in `docs/` are a separate thing and need the connectors listed there.

---

## Corrections I made to the reference material

I worked from a public query collection and did not take it at face value. Six things did not survive review:

1. **T1584 used for every attacker domain.** Fresh registrations are T1583.001. T1584 needs a displaced legitimate owner.
2. **Cobalt Strike filed under T1219.** That technique is for abuse of legitimate remote access software. Beacon is custom malware.
3. **Port 50050 treated as the beacon port.** It is the team server management port. Beacon listeners normally sit on 80, 443 or 8443. A detection built on 50050 catches almost nothing real.
4. **`-ExecutionPolicy Bypass` mapped to T1562.** Execution policy is not a security boundary. That is T1059.001.
5. **The Valdoria influence operation mapped only to T1491.** Planting content that a legitimate process then publishes is T1565.001.
6. **Two queries that did not test their own claim.** The JoJo exfiltration query was a copy of the tool-download query, and the CloutHaus lure query referenced a column that does not exist. Both rewritten.

Detail in the two docs files.

---

## What this repo does not claim

Worth stating plainly, because a writeup that overstates its evidence is worse than no writeup.

- **All the data is synthetic.** Hostnames, users, domains and hashes are generated for training. Nothing here targets real infrastructure.
- **Some IPs are documentation ranges.** `198.51.100.0/24` and `203.0.113.0/24` are reserved under RFC 5737 and are not routable. Do not waste time on live whois for those.
- **The telemetry is scoped.** JoJo shows exactly 20 encrypted files per host across 321 hosts. Real encryption produces thousands per host. Those counts are a floor, not a total.
- **The JoJo broker attribution is moderate confidence, not a finding.** The tradecraft fits an access handoff. A single slow-moving group fits the same evidence. The file says what would settle it.
- **No coverage of credential dumping, privilege escalation, Kerberos abuse or log clearing.** None of these four modules gave me the telemetry. That gap is my study plan, not something I papered over.

---

## Progress

| Path | Status |
|---|---|
| Security Analyst I | Four investigations complete, documented here |
| Security Analyst II | Pending. Encryptodera, ValdoriaVotes, Whiskers and Wonders, Solvi Systems |
| Security Analyst III | Not started |

---

## About

SOC analyst in training, building threat hunting and incident response skills through KC7, KQL and MITRE ATT&CK. Target environment is Microsoft Sentinel and Azure Data Explorer.

If you reuse something here, credit [KC7 Cyber](https://kc7cyber.com) for the dataset. Corrections and arguments welcome, especially on the mappings I changed.
