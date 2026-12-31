# MITRE ATT&CK Index

Every technique I can actually evidence from the four Security Analyst I investigations, with the log row that earns the mapping.

This is not a checklist. A technique goes in this table only when I can point at a specific event and say "this row is that technique." Tool reputation is not evidence. Cobalt Strike being famous for process injection does not mean I get to claim T1055 on a host where I only saw a file land.

Investigation codes used throughout:

| Code | Module |
|---|---|
| RB | A Rap Beef: phishing and account takeover |
| CH | CloutHaus: social media leads to compromise |
| VAL | A Scandal in Valdoria: a political mystery |
| JJ | JoJo's Hospital: a ransomware investigation |

---

## How I decide a mapping

Three rules, applied in order.

1. **Map the behaviour, not the tool.** `plink.exe` is an SSH client. What makes it T1572 is the tunnel it built, not the binary name. If a sysadmin runs the same binary for legitimate remote support, the technique does not apply.
2. **Map what the log proves.** A file on disk proves delivery. A process command line proves execution. Those are different techniques and different confidence levels. I keep them separate.
3. **Say when it is inference.** If I am claiming a broker sold access, that is an assessment built from a dwell gap and a tooling change, not a logged event. It gets labelled as such and it does not get a technique ID it cannot support.

---

## Master index

### Reconnaissance (TA0043)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Search Open Websites/Domains | T1593 | RB, JJ | Inbound requests to public sites carrying personal keywords (`washington`, `fluffy`) and `patient records` |
| Search Open Websites/Domains: Search Engines | T1593.002 | JJ | Poisoned sponsored result for a restaurant brand reaching 24 internal hosts |
| Gather Victim Identity Information | T1589 | RB, CH | Target selection by name and role before the lure was sent |
| Gather Victim Identity Information: Email Addresses | T1589.002 | RB, CH | Recipient addresses matched to role records, CEO and Influencer Partner |
| Gather Victim Network Information | T1590 | RB | URL paths probing exposed web content from a single external IP |
| Gather Victim Org Information | T1591 | VAL | Editorial Director and Editorial Intern identified, i.e. the publication chain mapped |

### Resource Development (TA0042)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Acquire Infrastructure: Domains | T1583.001 | RB, CH, VAL, JJ | Fresh lookalike registrations: `betterlyrics4u.com`, `dior-partners.com`, six `hire` variants, `raisinkanes.com` |
| Compromise Infrastructure | T1584 | CH (assessment) | Shared hosting cluster reused across lure and exfil roles |

Note the split. Registering a new domain is T1583.001. Taking over someone else's server or site is T1584. The source repo filed all domain activity under T1584, which is the single most common mapping error I see in junior writeups. Nothing in these datasets shows a compromised legitimate host, so most of it belongs under T1583.001.

### Initial Access (TA0001)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Drive-by Compromise | T1189 | JJ | Traffic arriving at the typosquat from a search result, no email involved |
| Phishing: Spearphishing Link | T1566.002 | RB, CH, VAL | Email row with attacker sender plus link, confirmed fetched in outbound logs |
| Valid Accounts | T1078 | RB, CH, JJ | Successful auth from attacker IP using the victim's own username |

T1189 caveat for JJ: no browser exploit is in evidence. The user downloaded and opened a document. The honest chain is poisoned search result (T1593.002 for the setup, T1189 for the delivery path) followed by T1204.002 for execution. Calling it a pure drive-by overstates what the logs show.

### Execution (TA0002)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| User Execution: Malicious Link | T1204.001 | RB, CH | Outbound GET to the phishing URL from the victim's internal IP |
| User Execution: Malicious File | T1204.002 | VAL, JJ | `WINWORD.EXE` command line naming the lure document |
| Command and Scripting Interpreter | T1059 | JJ | `cmd.exe /c del ...` and tool execution on the staging host |
| Command and Scripting Interpreter: PowerShell | T1059.001 | VAL | `hacktivist_manifesto.ps1` executed with policy bypass |
| Command and Scripting Interpreter: Windows Command Shell | T1059.003 | JJ | Wildcard deletion of staged archives |

### Persistence (TA0003)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Scheduled Task/Job: Scheduled Task | T1053.005 | VAL | Task created by the backdoor script |
| External Remote Services | T1133 | RB | Continued inbound access referencing the victim username after takeover |
| Valid Accounts | T1078 | RB, CH, JJ | Attacker keeps working credentials, no malware needed to return |

CH is the one worth remembering here. A forwarding rule survives a password reset. That is persistence dressed up as collection.

### Defense Evasion (TA0005)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Masquerading | T1036 | CH, VAL, JJ | Fake brand sender, `Editorial_J0b_Openings_2024.docx` with a zero for an o, `emr-help.net`, `nothing-to-see-here.net` |
| Indicator Removal: File Deletion | T1070.004 | JJ | `del C:\Users\andavis\Documents\patient_data_*.zip` |
| Impair Defenses | T1562 | VAL (weak) | `-ExecutionPolicy Bypass` only, see correction below |

### Credential Access (TA0006)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Input Capture: Web Portal Capture | T1056.003 | CH | Credentials submitted to `https://super-brand-offer.com/login` |

The repo calls this "Phishing for Credentials." The actual technique name at that ID is [Input Capture: Web Portal Capture](https://attack.mitre.org/techniques/T1056/003/). Phishing for Information is a different family (T1598) and it sits under Reconnaissance. Getting the name right matters when you search a detection library for coverage.

### Discovery (TA0007)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| System Information Discovery | T1082 | JJ | `systeminfo` as the first command after the implant landed |
| System Owner/User Discovery | T1033 | VAL | `whoami` plus four more, same five-command set on both hosts |
| Network Service Discovery | T1046 | JJ | `advanced-ip-scanner.exe` sweep preceding the 321-host spread |
| Remote System Discovery | T1018 | VAL, JJ | `arp`, `ping`, `route print` used to find neighbours |

T1046 is [Network Service Discovery](https://attack.mitre.org/techniques/T1046/) in current ATT&CK, not "Network Service Scanning." Old name, still floating around in blog posts.

### Lateral Movement (TA0008)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Lateral Tool Transfer | T1570 | JJ | Implant appears on a second host 13 days after patient zero; `spread_ransomware.exe` pushed to a share |
| Remote Services: SMB/Windows Admin Shares | T1021.002 | JJ (inferred) | Share-based spread implied by the renamed copy, no explicit `net use` in my output |

### Collection (TA0009)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Data from Local System | T1005 | VAL, JJ | Documents and Desktop contents swept into archives |
| Email Collection: Email Forwarding Rule | T1114.003 | CH | Payment form, passport scan, bank statement forwarded off-domain |
| Data from Cloud Storage | T1530 | CH | Payment-platform URLs accessed from the attacker IP |
| Archive Collected Data: Archive via Utility | T1560.001 | VAL, JJ | Password-protected `.7z`, plus `patient_data_1..3.zip` and `important_network_info.zip` |

### Command and Control (TA0011)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Application Layer Protocol: Web Protocols | T1071.001 | RB, JJ | HTTP beaconing and payload fetches to attacker hosts |
| Protocol Tunneling | T1572 | VAL | `plink.exe` SSH tunnel with hardcoded credentials |
| Ingress Tool Transfer | T1105 | VAL, JJ | Second-stage binaries pulled to the endpoint after access |
| Remote Access Software | T1219 | JJ (see correction) | Repo maps Cobalt Strike here |

### Exfiltration (TA0010)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Exfiltration Over Web Service | T1567 | CH, VAL, JJ | `curl -F file=@...` to an upload endpoint, archives to `secure-health-access.com` |
| Exfiltration Over C2 Channel | T1041 | VAL, JJ (alternative) | Same channel used for C2 and for the upload |

If the upload goes to the same host that was already beaconing, T1041 is the tighter call. T1567 fits when the destination is a separate web service. I record whichever the evidence supports and note the other.

### Impact (TA0040)

| Technique | ID | Seen in | Evidence I hold |
|---|---|---|---|
| Data Encrypted for Impact | T1486 | JJ | 6,420 files with `.encrypted` across 321 hosts, ransom note dropped |
| Data Manipulation: Stored Data Manipulation | T1565.001 | VAL | Forged article inserted into the editorial pipeline |
| Defacement: Internal Defacement | T1491.001 | VAL | Repo's mapping for the planted story |

---

## Mapping corrections I made to the source repo

These are the ones I would raise in a peer review.

**1. T1584 everywhere.** Fresh attacker registrations are T1583.001. Reserve T1584 for infrastructure the attacker took from someone else.

**2. Cobalt Strike filed under T1219.** T1219 is abuse of legitimate remote access software such as AnyDesk or ScreenConnect. Cobalt Strike Beacon is custom malware. The defensible mappings are T1071.001 for the C2 channel and T1105 for the implant download. I keep T1219 in the table only because the repo used it, flagged.

Related, and this one matters operationally: port 50050 is the Cobalt Strike [team server management port](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-client.htm) that operators connect their client to. Beacon listeners normally sit on [80, 443 or 8443](https://hunt.io/malware-families/cobalt-strike). A victim endpoint talking to 50050 is unusual in a real intrusion. In this dataset it is a lab fingerprint. Do not build a production detection that assumes 50050 is the beacon port, you will miss almost every real case.

**3. `-ExecutionPolicy Bypass` mapped to T1562.** Execution policy is not a security boundary and bypassing it does not disable a defence product. The clean mapping is T1059.001. T1562.001 belongs here only if AMSI, script block logging, or AV actually got tampered with, which I cannot show.

**4. Influence operation mapped only to T1491.** Defacement is about changing what a viewer sees on a system the attacker controls. Planting a forged article that a legitimate editorial process then publishes is stored data manipulation, T1565.001. I list both and lead with T1565.001.

**5. "Phishing for Credentials" at T1056.003.** Correct name is Input Capture: Web Portal Capture.

**6. "Network Service Scanning" at T1046.** Current name is Network Service Discovery.

---

## Coverage by investigation

| Investigation | Techniques |
|---|---|
| RB | T1593, T1589.002, T1590, T1583.001, T1566.002, T1204.001, T1078, T1133, T1071.001 |
| CH | T1589, T1583.001, T1584, T1566.002, T1204.001, T1056.003, T1078, T1036, T1114.003, T1530, T1567 |
| VAL | T1591, T1583.001, T1566.002, T1204.002, T1059.001, T1053.005, T1036, T1033, T1018, T1005, T1560.001, T1572, T1105, T1567, T1041, T1565.001, T1491.001 |
| JJ | T1593, T1593.002, T1583.001, T1189, T1204.002, T1059, T1059.003, T1071.001, T1105, T1082, T1046, T1018, T1078, T1570, T1021.002, T1005, T1560.001, T1567, T1070.004, T1486 |

Unique techniques evidenced: 38.

---

## Gaps I know about

None of these four modules gave me telemetry for the following, so I cannot claim coverage and I am not going to pretend otherwise:

- Credential dumping (T1003.001). No LSASS access shown anywhere.
- Privilege escalation. Every account used was already valid at the privilege level needed.
- Kerberos abuse (T1558, T1550).
- Log clearing (T1070.001). JJ deletes staged files, not event logs.
- Registry or startup persistence (T1547.001).
- Encrypted channel inspection (T1573). The tunnel is visible through process logs, not through payload analysis.

That list is my study plan for Security Analyst II, not a criticism of the modules.

---

## What this index tells me to build first

Ranked by fidelity times coverage, not by how interesting the technique is.

1. **T1070.004 plus T1486 together.** Wildcard deletion of archives followed by mass file writes. Near zero false positives.
2. **T1114.003.** External auto-forwarding rule created on a mailbox. One rule catches the entire CH outcome.
3. **T1572.** `plink.exe` with `-pw` on the command line. Legitimate use is rare and always documented.
4. **T1059.001.** Unsigned `.ps1` written to a user profile then executed within minutes.
5. **T1046.** A network scanner binary running on a host that has never run one.
6. **T1583.001.** Newly registered domain resembling a brand your staff interact with. Cheap to detect at the proxy, catches RB, CH, VAL and JJ at the delivery stage.

Four of those six fire before encryption, before exfil, or before publication. That is the point of building the index rather than just listing IDs at the end of a report.

---

References: [attack.mitre.org](https://attack.mitre.org) technique pages, [KC7 Cyber](https://kc7cyber.com) modules, Microsoft Defender XDR advanced hunting schema, query reference collection at [mohsinnazir967/kc7-kql-queries](https://github.com/mohsinnazir967/kc7-kql-queries).
