# Investigations

Four cases from KC7 Security Analyst I. Each file is a full writeup, not a query list.

---

## Index

| # | Case | Queries | Tables used | Time |
|---|---|---|---|---|
| 01 | [A Rap Beef: phishing and account takeover](rap-beef-phisihing-account&take-over.md) | 10 | 6 | ~1 hr |
| 02 | [CloutHaus: social media leads to compromise](clouthaus-socialmedia-leads-to-compromise.md) | 15 | 6 | ~1 hr |
| 03 | [A Scandal in Valdoria: a political mystery](a-scandal-in-valdoria-a-political-mystery.md) | 31 | 8 | ~1.5 hrs |
| 04 | [JoJo's Hospital: a ransomware investigation](Jojo's-hospital-a-ransomware-investigation.md) | 23 + 4 | 8 | ~2 hrs |

---

## Why this order

The modules add telemetry as you go, and the difficulty is mostly about how many tables you have to hold in your head at once.

| Table | 01 | 02 | 03 | 04 |
|---|:---:|:---:|:---:|:---:|
| `Employees` | yes | yes | yes | yes |
| `Email` | yes | yes | yes | no |
| `InboundNetworkEvents` | yes | yes | yes | yes |
| `OutboundNetworkEvents` | yes | yes | yes | yes |
| `PassiveDns` | yes | yes | yes | yes |
| `AuthenticationEvents` | yes | yes | yes | yes |
| `ProcessEvents` | no | no | yes | yes |
| `FileCreationEvents` | no | no | yes | yes |

The first two cases are solved entirely with network, mail and identity logs. There is no endpoint data and there is no malware to find. That is deliberate and it is the lesson: two of these four intrusions never dropped a binary, so every control that hunts for malicious files would have stayed silent through both.

Valdoria is where `process_commandline` shows up, and it changes what you can prove. A file on disk is delivery. A command line is execution. Those are different findings and different confidence levels.

JoJo uses everything and adds the problem of scale. Three hundred and twenty one hosts is not a bigger version of one host, it is a different kind of incident.

---

## The one join that unlocks the dataset

`OutboundNetworkEvents.src_ip` maps to `Employees.ip_addr`.

Network tables have no username. `Employees` is how you put a person on a packet. Every case in this folder uses that pivot, and the key changes by table: `ip_addr` for network, `username` for auth, `email_addr` for mail, `hostname` for endpoint.

Learn those four and most of the KQL writes itself.

---

## Structure of each file

1. The brief, which is always less than you want
2. Hypotheses written down before the first query
3. Numbered steps: question, KQL, finding, mapping
4. Timeline
5. Indicators
6. Detections ranked by fidelity
7. Root cause and fixes
8. Things I got wrong

Section 2 and section 8 are the ones I would keep if I had to cut the rest. Writing the hypothesis down first is what makes it possible to notice you were wrong. In three of these four cases I was.

---

## Patterns that showed up across cases

Things I only noticed after finishing more than one.

**Lookalike domains in all four.** `betterlyrics4u.com`, `dior-partners.com`, six `hire` variants, `raisinkanes.com` against the real `raisingcanes.com`. Cheapest detection in the whole set, catches all four at the delivery stage, and it needs no threat intel feed. One letter of edit distance against a list of brands your staff actually visit.

**Dwell time is measured in days, not minutes.** Rap Beef went recon to takeover in two days. Valdoria sat on access for 26 days before delivering the payload. JoJo ran 47 days from patient zero to detonation. In every case the detection window was wide open long before anything broke.

**Loudness is not severity.** Only one of these four encrypted anything. CloutHaus produced no alert at all and ended with a passport scan, a direct deposit form and bank statements in attacker hands. That is a notifiable breach with a fraud clock running, and it looked like nothing.

**Credentials outlast infrastructure.** The Valdoria operator used two different C2 servers but the same password, `thruthW!llS3tUfree`, three separate times across tunnelling and archive staging. Hunting that one string finds every beachhead. Blocking one IP finds half of them.

**Human timing is evidence.** 28 seconds between a document landing and a script appearing is machine time. 41 minutes between an email arriving and a link being fetched is a person reading their inbox. 44 minutes between a file rename and it being emailed to a printer is someone reviewing their work. Those gaps tell you whether you are looking at automation or an operator, and they are free.

**Pivoting through passive DNS paid every time.** One domain is an indicator. The cluster behind it is intelligence, and in two of these cases it surfaced infrastructure I would not otherwise have found.

---

## Mistakes worth reading before you start

Collected from the last section of each file, because they repeat.

- **Assuming the entry vector.** I went into JoJo expecting phishing or VPN credential stuffing. It was a poisoned search result for a fast food chain. There is no lure email in that chain at all.
- **Assuming the objective.** I spent the first third of Valdoria hunting data theft. The theft is real but it is the smaller half. The point was getting a forged article published, and I only found it when I looked for a file moving toward the printer instead of data moving toward the internet.
- **Assuming the loudest host is patient zero.** The machine with the ransom note is the detonation host. JoJo's patient zero is a different machine, a different person, 13 days earlier. Getting that wrong cuts the reported dwell from 47 days to a fraction of it.
- **Filtering on a column name you have not confirmed.** Zero rows is not evidence of absence. It is usually a typo.
- **Carrying a date filter between modules.** CloutHaus data is dated 2025. The other three are 2024.

---

## Running the queries

Everything here runs as written against the standard KC7 schema at [kc7cyber.com](https://kc7cyber.com). Free platform, tables preloaded, no setup.

KC7 grades on exact strings, so copy answers from your own output rather than from these files.

For running the same logic in a real tenant, see [../docs/sentinel table reference.md](../docs/sentinel%20table%20reference.md). Several of these queries need rewriting for production and that file explains which ones and why.

Technique mappings and the evidence behind each one: [../docs/mitre attack index.md](../docs/mitre%20attack%20index.md)

---

## Not in this folder yet

Security Analyst II is pending: Encryptodera, ValdoriaVotes, Whiskers and Wonders, Solvi Systems. Those add network flow analysis, beacon detection, supply chain and ICS targeting.

Known coverage gaps across the current four: no credential dumping, no privilege escalation, no Kerberos abuse, no log clearing, no registry persistence. The modules did not provide that telemetry. Listed here so nobody reads these files as a complete coverage claim.

---

All data is synthetic and generated for training by KC7 Cyber. Nothing in this folder targets real infrastructure.
