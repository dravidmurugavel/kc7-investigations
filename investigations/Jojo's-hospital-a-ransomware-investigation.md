# JoJo's Hospital: A Ransomware Investigation

KC7, Security Analyst I, module 04
Tables used: `FileCreationEvents`, `ProcessEvents`, `OutboundNetworkEvents`, `InboundNetworkEvents`, `PassiveDns`, `AuthenticationEvents`, `Employees`
Sentinel equivalents: `DeviceFileEvents`, `DeviceProcessEvents`, `DeviceNetworkEvents`, `CommonSecurityLog`, `DnsEvents`, `SigninLogs`, `IdentityInfo`
Time spent: about 2 hours
Queries: 23, plus four I added
Difficulty: easy to medium

---

## The brief

A hospital is encrypted. Files end in `.encrypted` and there is a ransom note. I am asked to work out how it happened.

This module is often labelled RaaS and initial access broker, so I went in expecting two actors. I have kept that framing, but I want to be straight about what the data supports and what remains an assessment. That distinction is at the end of this file and it is the most important part of it.

---

## How I thought about it before querying

Starting from the encryption is a trap. The impact is the loudest thing in the dataset and it is the last thing that happened. If I begin there and work backwards through whatever is nearest, I will end up with a pile of true statements and no causal chain.

So I set myself a rule: measure the impact first because that is what management needs, then immediately jump to the earliest artefact I can find and work forwards. Two passes, opposite directions.

Second, healthcare changes the tradecraft I expect:

- Clinical staff open attachments and downloads from strangers all day. Referrals, results, faxes, promos.
- Shared workstations mean one username on six hosts is normal, not lateral movement.
- Imaging and biomedical devices often have no endpoint agent. Missing telemetry is not a clean bill of health.
- Downtime is a patient safety event, which is why the ransom demand is calibrated to pain rather than to the value of the data.
- The data itself is regulated. Exfil is a breach notification with a legal clock, independent of whether the ransom gets paid.

Third, if this really is a broker and an affiliate, the signature is not a single IOC. It is a change: different tooling, different infrastructure, and a quiet band between them. I wrote down what would count as evidence for that before I looked, so I could not just pattern-match my way to a conclusion I already liked.

Fourth, and this one saved me time: I had assumed phishing or credential stuffing as the entry vector, because that is the usual healthcare story. The data says otherwise. More on that below.

---

## Step 1: how many files

Impact first, because someone is going to ask me this in the first five minutes.

```kql
FileCreationEvents
| where filename endswith ".encrypted"
| count
```

**Finding:** 6,420 encrypted files.

MITRE: T1486.

---

## Step 2: how many machines

File count on its own does not tell you whether this is one bad laptop or an enterprise event. Host count does.

```kql
FileCreationEvents
| where filename endswith ".encrypted"
| distinct hostname
| count
```

**Finding:** 321 hosts.

That number changes the response completely. One host is isolate and rebuild. Three hundred and twenty one is network-wide isolation, clinical downtime procedures, and diverted ambulances. It is a hospital incident, not an IT incident.

Sanity check on the arithmetic: 6,420 divided by 321 is exactly 20 files per host. Real encryption events produce thousands of files per host. So this is scoped lab telemetry, not a full picture, and I would say so rather than presenting 6,420 as the true total. Knowing when a number is a floor rather than a total is part of the job.

---

## Step 3: the ransom note

The note is the highest value single artefact in a ransomware case. It gives me a hash for intelligence sharing, a path that names the executing account, and a host that anchors the timeline.

```kql
FileCreationEvents
| where filename == "We_Have_Your_Data_Pay_Up.txt"
```

**Finding:**
- Note `We_Have_Your_Data_Pay_Up.txt`
- SHA256 `97c348e95c8a8aeb8808f76434d73a92bbcb6b4586788365762b22624990b018`
- Path `C:\Users\andavis\Documents\We_Have_Your_Data_Pay_Up.txt`
- Host `AMFB-MACHINE`

The note title says "we have your data," which is a claim of theft, not just encryption. I treat that as a lead to verify, not as a fact. Actors lie in ransom notes. Step 22 is where I check it.

---

## Step 4: whose machine is that

```kql
Employees
| where hostname == "AMFB-MACHINE"
```

**Finding:** Anthony Davis, username `andavis`.

Now I have the account to lock, the person to interview, and the identity key for the auth logs. Note carefully: this is the ransomware execution host. It is not necessarily patient zero, and assuming it is would cut weeks off the front of my timeline.

---

## Step 5: what ran on that host

```kql
ProcessEvents
| where hostname == "AMFB-MACHINE"
| where timestamp between (datetime(2024-06-17) .. datetime(2024-06-18))
```

**Finding:** 14 process events, including three that matter:
- `lockbyte_ransomer.exe`, the encryptor
- `spread_ransomware.exe`, a renamed copy pushed to a share for propagation
- `patient_data_exporter.exe`, theft tooling run before encryption

MITRE: T1059 for the interpreter activity, T1570 for the share-based spread, T1486 for the encryptor.

Three tools, three purposes, one window. Theft, propagation, encryption, in that order. The order is the finding. It tells me this is double extortion and that a good backup does not make the breach go away.

`lockbyte_ransomer.exe` is the lab's stand-in for a LockBit-style operation. I am not going to claim family attribution from a filename. The hash is what earns that, and only if it matches known samples.

---

## Step 6: where did the theft tool come from

The download timestamp is my pivot point. Everything before it is staging, everything after is impact.

```kql
OutboundNetworkEvents
| where url has "patient_data_exporter.exe"
```

**Finding:** fetched from `secure-health-access.com` at `2024-06-17T14:22:29Z`.

MITRE: T1105, Ingress Tool Transfer, on the way to T1567.

`secure-health-access.com` is a healthcare-themed name designed to look like it belongs in a hospital's proxy logs. That is deliberate cover, T1036, and it is aimed at exactly the analyst who skims a domain list at 3am.

---

## Step 7: what is behind that domain

```kql
PassiveDns
| where domain == "secure-health-access.com"
| distinct ip
```

**Finding:** `203.0.113.1` and `203.0.113.2`.

Two addresses for one name means redundancy. Block both or you have blocked nothing.

Both sit in `203.0.113.0/24`, which is TEST-NET-3, reserved for documentation under RFC 5737. Not routable, so no live whois or VirusTotal pivot will help here. Recognising that immediately saved me a detour.

---

## Step 8: what else is on that infrastructure

```kql
PassiveDns
| where ip in ("203.0.113.1", "203.0.113.2")
| distinct domain
```

**Finding:** `emr-help.net`.

EMR is Electronic Medical Records. Whoever named this domain knew the vocabulary of the target. That is targeting evidence, not just infrastructure, and it goes in the report as such.

MITRE: T1583.001 for the registrations. The repo uses T1584, which would require a compromised legitimate owner, and I have no evidence of that.

---

## Step 9: how long have they been looking at us

Now I start the backwards pass. This is where the timeline gets its real left edge.

```kql
InboundNetworkEvents
| where src_ip in ("203.0.113.1", "203.0.113.2")
```

**Finding:** 37 inbound requests to the hospital's public site, including searches for how to bypass security and for patient records. First patient-records URL: `https://jojoshospital.org/search=JoJo%27s+Hospital+patient+records`.

MITRE: T1593, Search Open Websites/Domains.

Thirty seven requests is sustained interest, not a drive-by scan. And the content of the searches tells me the objective was patient data before any access existed. That is intent, established from public traffic, weeks before the encryption.

This is my earliest attacker activity, which means it, not the ransom note, is where the incident actually starts.

---

## Step 10: when did they get credentials

```kql
AuthenticationEvents
| where src_ip in ("203.0.113.1", "203.0.113.2")
```

**Finding:** `2024-05-20T00:00:00Z`, from `203.0.113.1`, account `andavis`.

MITRE: T1078, Valid Accounts.

Two things I take from this row.

The date. 20 May, which is 28 days before detonation. The attacker had authenticated external access for four weeks and did nothing visible with it.

The IP. This is the exfil and recon cluster, not the Cobalt Strike C2 I find in step 18. Two separate infrastructure sets are in play, and that is the first hard evidence for the two-actor reading.

---

## Step 11: who is that account

```kql
Employees
| where username == "andavis"
```

**Finding:** Anthony Davis. Same person as the ransomware execution host.

So the credentials used for external access and the endpoint used for detonation belong to one identity. That is a scoping fact: everything Anthony could reach, I have to assume the attacker could reach.

---

## Step 12: how did they get in, and how many people were exposed

This is the query that broke my opening assumption.

```kql
OutboundNetworkEvents
| where url contains "raisinkanes.com"
| distinct src_ip
| count
```

**Finding:** 24 unique internal IPs, 26 requests total.

`raisinkanes.com` against the real `raisingcanes.com`. One letter. A poisoned sponsored search result for a fast food chain, reached by hospital staff searching for lunch.

MITRE: T1189 for the delivery path, T1593.002 for the search engine manipulation.

I had expected phishing or VPN credential stuffing. There is no phishing email in this chain at all. Twenty four people arrived at attacker infrastructure by searching for something completely legitimate. Every one of those endpoints needs independent investigation, because exposure is not the same as compromise and I cannot tell which from a request count.

This is why I write hypotheses down instead of trusting them. It makes the falsification obvious rather than something I quietly forget.

---

## Step 13: follow the redirect chain

Blocking the typosquat alone leaves the payload path open. I need every hop.

```kql
OutboundNetworkEvents
| where url has_any ("nothing-to-see-here.net", "totally-legit-domain.com")
| project timestamp, src_ip, url
| order by timestamp asc
```

**Finding:** `nothing-to-see-here.net` and `totally-legit-domain.com`.

MITRE: T1189 with T1036 for the naming.

Fix applied: the repo version filters for a single URL containing both `raisinkanes.com` and `nothing`. A URL only contains both if the redirector passes the origin as a parameter. Filtering for each hop directly is more reliable and it is what actually produced the answer.

Multi-hop redirects exist to keep the final payload domain away from URL reputation checks. Both names are jokes aimed at a human reviewer. That is a personality marker, and it matches the taunt I saw in the Valdoria module.

---

## Step 14: what was the payload

```kql
OutboundNetworkEvents
| where url has_any (".docx", ".pdf")
| where url has_any ("nothing-to-see-here.net", "totally-legit-domain.com", "raisinkanes.com")
| project timestamp, src_ip, url
```

**Finding:**
- `Raisin_Kane_Promo_Offer.docx`
- `Raisin_Kane_Free_Meal_Voucher.pdf`

MITRE: T1204.002.

A promo offer and a free meal voucher. Non-technical staff, lunchtime, low friction. The lure is not sophisticated, it is well-aimed, which is a different and more dangerous thing.

Now I have filenames I can hunt across every endpoint, which is how I find patient zero rather than assuming it is the machine with the ransom note.

---

## Step 15: patient zero

```kql
FileCreationEvents
| where filename == "Raisin_Kane_Promo_Offer.docx"
```

**Finding:**
- Host `RQJQ-MACHINE`, a different machine from the detonation host
- `2024-05-01T09:56:50Z`
- SHA256 `bd886046266b909a8ca5f19f16e5606baf73194a70632c81fdc44ef39ba29712`
- Written by `chrome.exe`

The browser matters. Chrome writing the file is consistent with a search-driven download. An Outlook process writing it would have meant email. That single column is what confirms the SEO poisoning vector independently of the domain name.

Patient zero has the longest dwell and the most complete attacker footprint on disk. It is the priority for forensics, and it is 47 days ahead of the encryption, not the same day.

---

## Step 16: what came with the document

```kql
FileCreationEvents
| where hostname == "RQJQ-MACHINE"
```

**Finding:** `cobaltstrike.exe` on the same host.

MITRE: the repo maps this to T1219. I use T1105 for the implant delivery and T1071.001 for the C2 channel. T1219 is for abuse of legitimate remote access software like AnyDesk, and Cobalt Strike Beacon is custom malware. The distinction matters when you go looking for detection coverage, because the rules for those two things are completely different.

Cobalt Strike means hands-on-keyboard. Nothing about the rest of this intrusion is automated after this point, and I should expect deliberate, slow, human-paced activity.

---

## Step 17: prove the document ran

```kql
ProcessEvents
| where hostname == "RQJQ-MACHINE"
| where timestamp between (datetime(2024-05-01) .. datetime(2024-05-02))
| where process_commandline contains "Raisin_Kane_Promo_Offer.docx"
```

**Finding:**

```
"C:\Program Files\Microsoft Office\Office16\WINWORD.EXE" "C:\Users\evbrowne\Downloads\Raisin_Kane_Promo_Offer.docx"
```

Execution proven, and it names a second account: `evbrowne`. Patient zero and the detonation host are different people. That is two victims, not one, and both need containment.

The command line is the artefact that goes in the report verbatim. It is the difference between "we believe the document was opened" and "the document was opened, here is the process."

---

## Step 18: where is it calling home

```kql
ProcessEvents
| where hostname == "RQJQ-MACHINE"
| where timestamp between (datetime(2024-05-01) .. datetime(2024-05-02))
| where process_commandline contains "cobalt"
```

**Finding:** C2 `93.238.22.122`, port `50050`.

50050 is the Cobalt Strike [team server default](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-client.htm). One correction that matters for anyone turning this into a production rule: 50050 is the **management port operators connect their client to**, not the port beacons call home on. Beacon listeners normally sit on [80, 443 or 8443](https://hunt.io/malware-families/cobalt-strike). A victim endpoint talking to 50050 is unusual in a real intrusion. It is a lab fingerprint here. If I wrote a detection that assumed 50050 was the beacon port, I would miss nearly every real case.

Note the infrastructure split now visible: `93.238.22.122` for the implant, `203.0.113.1` and `.2` for recon, authenticated access and exfil. Two clusters, two roles.

---

## Step 19: what did they do first

```kql
ProcessEvents
| where hostname == "RQJQ-MACHINE"
| where timestamp between (datetime(2024-05-01) .. datetime(2024-05-04))
| where process_commandline contains "systeminfo"
```

**Finding:** `systeminfo` first, six short discovery commands over three days.

MITRE: T1082.

Six commands across three days is not a scripted payload. That is a person checking in, looking around, and going away. The pacing is the evidence for hands-on operation, and it also tells me the detection window was days wide, not seconds.

---

## Step 20: how did they reach the second host

```kql
ProcessEvents
| where hostname == "AMFB-MACHINE"
| where process_commandline contains "cobalt"
```

**Finding:** `2024-05-14T12:24:45Z`, 13 days and 2 hours after patient zero.

MITRE: T1570.

Thirteen days to move one hop. Slow, deliberate, and quiet. This is pre-ransomware staging behaviour, and it is the single best detection opportunity in the whole incident. Nothing was encrypted, nothing was stolen yet, and there was an implant beaconing from a second host for weeks.

---

## Step 21: how did they find 321 machines

```kql
ProcessEvents
| where hostname == "AMFB-MACHINE"
| where timestamp between (datetime(2024-05-13) .. datetime(2024-05-17))
```

**Finding:** `advanced-ip-scanner.exe`.

MITRE: T1046, [Network Service Discovery](https://attack.mitre.org/techniques/T1046/).

A free, legitimate, signed network scanner. No malware detection will ever flag it. What makes it malicious is context: a scanning tool running on a clinical workstation, in the days before a 321-host encryption event.

This is the clearest example in the whole module of why behaviour beats reputation. The binary is clean. The behaviour is a countdown.

One inconsistency I noted rather than smoothed over: the repo's scan window starts 13 May while the lateral movement lands 14 May. Either the window is wider than the activity, or there was activity on the second host before the implant arrived. I record the discrepancy and flag it for follow-up instead of quietly picking the version that fits my narrative.

---

## Step 22: prove the data actually left

The ransom note claims theft. Step 5 shows a tool named for theft. Neither is proof. This is where I earn the breach notification.

```kql
OutboundNetworkEvents
| where url has_any ("secure-health-access.com", "emr-help.net")
| project timestamp, src_ip, url, method, status_code
| order by timestamp asc
```

```kql
FileCreationEvents
| where filename has_any ("patient_data", "important_network_info",
                          "network_diagrams", "credentials.txt")
| project timestamp, hostname, username, filename, sha256, process_name
| order by timestamp asc
```

**Finding:** three patient archives staged and sent to `secure-health-access.com`:
- `patient_data_1.zip` from `jojos-hospital-server\important_data\patient_records`
- `patient_data_2.zip` from `jojos-hospital-server\important_data\archive\patient-records`
- `patient_data_3.zip` from `jojos-hospital-server\important_data\old-patient-data`

Also taken: `network_diagrams.pdf`, `credentials.txt`, bundled as `important_network_info.zip`.

MITRE: T1005, T1560.001, T1567.

Fix applied: the repo's query 22 is a copy of query 6, filtering for `patient_data_exporter.exe`. That finds the tool download, which was already established. It does not prove exfiltration. I rewrote it to hunt the destination domains and the archive filenames, which is what the description claimed it did. A query that does not test the claim is not evidence, and this is the finding that carries legal consequences, so it needs to be the strongest one in the file.

Three separate archive paths including `old-patient-data` tells me the actor went looking through the file server rather than grabbing one obvious folder. That is a thorough collection, and the notification scope has to include legacy records.

PHI leaving a hospital is a HIPAA breach event with its own clock, independent of the ransomware. And `credentials.txt` plus a network diagram is a persistence and re-entry problem: rebuilding the estate without rotating everything in that file just hands it back.

---

## Step 23: covering tracks

```kql
ProcessEvents
| where hostname == "AMFB-MACHINE"
| where timestamp between (datetime(2024-06-17) .. datetime(2024-06-18))
| where process_commandline contains "del"
```

**Finding:**

```
cmd.exe /c del C:\Users\andavis\Documents\patient_data_*.zip
```

MITRE: T1070.004, Indicator Removal: File Deletion.

Wildcard deletion of the staged archives, immediately before detonation. This is the row that proves the sequence: stage, upload, delete, encrypt. You do not delete what you never took.

It is also the highest fidelity detection in the entire investigation. A wildcard delete of zip files in a user's Documents folder, followed minutes later by mass file writes, is not something any legitimate process does.

---

## Four queries I added

The repo stops at 23. These are the ones I wanted before I would sign the report.

**A. Encryption rate, to scope the impact window**

```kql
FileCreationEvents
| where filename endswith ".encrypted"
| summarize files = count(), hosts = dcount(hostname)
        by bin(timestamp, 1h)
| order by timestamp asc
```

Tells me whether this ran in minutes or hours, which determines whether anyone had a chance to intervene.

**B. The propagation mechanism**

```kql
ProcessEvents
| where process_commandline has_any ("spread_ransomware", "\\\\", "net use",
                                     "copy ", "admin$", "psexec", "sc create")
| project timestamp, hostname, username, parent_process_name,
          process_name, process_commandline
| order by timestamp asc
```

Three hundred and twenty one hosts did not encrypt themselves. I want the mechanism, not just the renamed binary.

**C. Every host that touched any of the infrastructure**

```kql
let bad = dynamic(["raisinkanes.com","nothing-to-see-here.net",
                   "totally-legit-domain.com","secure-health-access.com",
                   "emr-help.net","93.238.22.122"]);
OutboundNetworkEvents
| where url has_any (bad)
| distinct src_ip
```

Then join to `Employees`. Twenty four were exposed in step 12. I need to know how many were actually compromised, and this is how I find the ones that never generated an alert.

**D. Was there a second operator**

```kql
ProcessEvents
| where hostname in ("RQJQ-MACHINE", "AMFB-MACHINE")
| summarize events = count(), tools = make_set(process_name)
        by bin(timestamp, 1d)
| order by timestamp asc
```

Activity density by day. If there is a quiet band between the access phase and the impact phase, this shows it.

---

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| Pre-attack | 37 recon requests to `jojoshospital.org`, including patient records searches | InboundNetworkEvents |
| 2024-05-01T09:56:50Z | Patient zero `RQJQ-MACHINE` downloads the lure via Chrome (`evbrowne`) | FileCreationEvents |
| 2024-05-01 | Document opened in Word, `cobaltstrike.exe` dropped | ProcessEvents |
| 2024-05-01 | C2 established to `93.238.22.122:50050` | ProcessEvents |
| 2024-05-01 to 05-04 | Six discovery commands, starting with `systeminfo` | ProcessEvents |
| 2024-05-13 to 05-17 | `advanced-ip-scanner.exe` sweep from `AMFB-MACHINE` | ProcessEvents |
| 2024-05-14T12:24:45Z | Implant on `AMFB-MACHINE`, 13 days after patient zero | ProcessEvents |
| 2024-05-20T00:00:00Z | External auth as `andavis` from `203.0.113.1` | AuthenticationEvents |
| 2024-06-17T14:22:29Z | `patient_data_exporter.exe` fetched from `secure-health-access.com` | OutboundNetworkEvents |
| 2024-06-17 | Three patient archives exfiltrated, plus network diagrams and credentials | OutboundNetworkEvents, FileCreationEvents |
| 2024-06-17 | `del ...patient_data_*.zip` | ProcessEvents |
| 2024-06-17 | `lockbyte_ransomer.exe` runs, `spread_ransomware.exe` pushed to share | ProcessEvents |
| 2024-06-17 to 06-18 | 6,420 files encrypted across 321 hosts | FileCreationEvents |

Two dwell numbers, and the difference matters:

- **47 days** from patient zero to detonation. That is the true intrusion duration.
- **28 days** from the first authenticated external access to detonation. That is the window the repo quotes.

Both are correct with different anchors. For breach notification and for "how long did they have access to patient data," 47 days is the number I lead with, because access began at the implant, not at the login. Quoting only 28 understates the exposure by nearly three weeks.

---

## Indicators

| Indicator | Value | Type |
|---|---|---|
| Patient zero | `RQJQ-MACHINE`, account `evbrowne` | Host, identity |
| Detonation host | `AMFB-MACHINE`, Anthony Davis, `andavis`, `10.10.0.1` | Host, identity |
| Typosquat | `raisinkanes.com` (real: `raisingcanes.com`) | Domain |
| Redirect 1 | `nothing-to-see-here.net` | Domain |
| Redirect 2 | `totally-legit-domain.com` | Domain |
| Lure document | `Raisin_Kane_Promo_Offer.docx` | File |
| Lure SHA256 | `bd886046266b909a8ca5f19f16e5606baf73194a70632c81fdc44ef39ba29712` | Hash |
| Secondary lure | `Raisin_Kane_Free_Meal_Voucher.pdf` | File |
| Implant | `cobaltstrike.exe` | File |
| C2 | `93.238.22.122:50050` | Network |
| Scanner | `advanced-ip-scanner.exe` | Tool |
| Exfil tool | `patient_data_exporter.exe` | File |
| Exfil domain | `secure-health-access.com` | Domain |
| Exfil IPs | `203.0.113.1`, `203.0.113.2` | Network (documentation range) |
| Related domain | `emr-help.net` | Domain |
| Encryptor | `lockbyte_ransomer.exe` | File |
| Propagation copy | `spread_ransomware.exe` | File |
| Ransom note | `We_Have_Your_Data_Pay_Up.txt` | File |
| Note SHA256 | `97c348e95c8a8aeb8808f76434d73a92bbcb6b4586788365762b22624990b018` | Hash |
| Track clearing | `cmd.exe /c del C:\Users\andavis\Documents\patient_data_*.zip` | Command |
| Stolen data | `patient_data_1..3.zip`, `network_diagrams.pdf`, `credentials.txt`, `important_network_info.zip` | Breach scope |
| Impact | 6,420 files, 321 hosts | Metrics |
| Exposure | 24 internal IPs reached the typosquat | Metrics |
| Recon | 37 inbound requests | Metrics |

---

## Where the broker fits, honestly

The module is framed as RaaS and initial access broker. Here is what the data supports and what it does not.

**Evidence consistent with an access handoff:**

1. Two distinct infrastructure clusters with different roles. `93.238.22.122` serves the implant. `203.0.113.1` and `.2` serve recon, authenticated access and exfil. Different hosting, different purpose.
2. Exactly the package an access listing needs was stolen: `credentials.txt`, `network_diagrams.pdf`, and a bundled `important_network_info.zip`. That is not patient data. That is a product description for selling entry.
3. A long quiet period. Access established 1 May, authenticated external login 20 May, nothing destructive until 17 June.
4. A tooling change at the end. Discovery and scanning give way to a purpose-built exporter, an encryptor, and a propagation copy, all inside one day.

**What I cannot show:**

- No forum listing, no negotiation, no transaction. Nothing in these tables records a sale.
- No second implant or second C2 family that I can prove belongs to a different operator.
- No working-hours analysis normalised to local time, so I cannot claim two operators from timing.
- One account, `andavis`, spans both phases, which is equally consistent with a single group.

**My assessment:** the tradecraft is consistent with an access broker packaging and selling entry to a ransomware affiliate, at moderate confidence. A single group running a slow pre-ransomware operation fits the same evidence. I would write it that way in a report and I would not upgrade it to a fact without external intelligence.

What would settle it: the ransom note's affiliate or victim ID, a second C2 configuration, threat intel on `93.238.22.122` versus the `203.0.113` cluster, or a listing on an access market matching the hospital's profile.

Saying "moderate confidence, here is what would confirm it" is more useful to a reader than a confident story I cannot back. It is also the difference between an analyst and a narrator.

---

## Detections I would ship

Ordered by what I would deploy first if I could only have one.

**1. Wildcard archive deletion followed by mass writes.** The double extortion signature.

```kql
ProcessEvents
| where process_commandline has "del" and process_commandline has ".zip"
| project delTime = timestamp, hostname, username;
```

Chain to a mass-write rule on the same host within 30 minutes. Near zero false positives.

**2. Recovery inhibition.** Not observed in this dataset, but it is the standard next step and the cheapest high fidelity rule in any ransomware programme.

```kql
ProcessEvents
| where process_commandline has_any ("delete shadows", "resize shadowstorage",
                                     "delete catalog", "recoveryenabled no")
```

**3. Network scanner on a clinical endpoint.** Context, not reputation.

```kql
ProcessEvents
| where process_name has_any ("advanced-ip-scanner", "nmap", "masscan", "softperfect")
| join kind=inner (Employees | project hostname, role) on hostname
| where role !has "IT"
```

**4. Office spawning an implant.** The patient zero chain.

```kql
ProcessEvents
| where parent_process_name =~ "WINWORD.EXE"
| where process_name !in~ ("splwow64.exe","ai.exe")
```

**5. Lookalike domain at the proxy.** `raisinkanes.com` versus `raisingcanes.com`. Edit distance against a list of brands your staff actually visit catches this before the download, and it costs nothing to run.

**6. Beaconing by interval regularity.** For the 13 days between hops, when nothing else was happening.

```kql
OutboundNetworkEvents
| extend dest = tostring(parse_url(url).Host)
| order by src_ip asc, dest asc, timestamp asc
| serialize
| extend gap = datetime_diff('second', timestamp, prev(timestamp))
| where src_ip == prev(src_ip) and dest == prev(dest) and gap > 0
| summarize beacons = count(), avg_gap = avg(gap), jitter = stdev(gap)
        by src_ip, dest
| where beacons > 50 and jitter < (avg_gap * 0.15)
```

---

## Root cause and recommendations

Root cause is not the ransomware. It is a flat network where one lunchtime download on a clinical workstation could reach 321 hosts, plus 47 days of unmonitored dwell.

1. **Segment the network.** Clinical workstations do not need SMB to every server. This is the control that turns 321 hosts into one.
2. **Protect the backups.** Offline or immutable copies, separate credentials, and an actual tested restore. Then verify, because an untested backup is a rumour.
3. **Rotate everything in `credentials.txt`.** Rebuilding without that hands the estate straight back.
4. **Egress filtering.** Clinical endpoints have no reason to reach arbitrary VPS hosts or file sharing sites. Default deny breaks C2 and exfil together.
5. **Application allowlisting on servers and clinical workstations.** A signed network scanner is not malware and will never be detected as such. Only allowlisting stops it.
6. **Deploy the deletion plus mass-write rule, then the scanner rule, then the beaconing rule.** In that order.
7. **Notify on the PHI breach, not just the outage.** Three patient archives including legacy records left the building. That clock runs separately from the ransomware.
8. **Tabletop clinical downtime.** Paper charting, diverted ambulances, cancelled electives. In a hospital the IR plan is a clinical continuity plan with an IT annex.
9. **Close the telemetry gap.** Find out how many of those 321 hosts had no endpoint agent, and say the number out loud in the report.

---

## Things I got wrong

I went in expecting phishing or VPN credential stuffing because that is the standard healthcare story, and I spent early queries looking for a lure email that does not exist. The entry was a poisoned search result for a fast food chain. Writing the hypothesis down is what made the falsification obvious instead of something I quietly abandoned.

I initially treated `AMFB-MACHINE` as patient zero because it had the ransom note. It is the detonation host. Patient zero is `RQJQ-MACHINE`, a different person, 13 days earlier. That mistake would have cut the reported dwell time from 47 days to a fraction of it, which is exactly the kind of error that gets a report sent back.

I nearly filed the Cobalt Strike port as a detection opportunity. 50050 is the [operator management port](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-client.htm), not the [beacon listener port](https://hunt.io/malware-families/cobalt-strike). Building a rule on it would have produced a control that looks good on a coverage chart and catches nothing.

And I copied the repo's exfiltration query before noticing it was identical to the tool-download query and did not prove exfiltration at all. The finding that carries the legal weight needs the strongest evidence in the file, not a recycled filter.

---

References: KC7 Cyber, JoJo's Hospital module. [MITRE T1486](https://attack.mitre.org/techniques/T1486/), [T1189](https://attack.mitre.org/techniques/T1189/), [T1070.004](https://attack.mitre.org/techniques/T1070/004/), [CISA StopRansomware guidance](https://www.cisa.gov/stopransomware). Query reference collection: [mohsinnazir967/kc7-kql-queries](https://github.com/mohsinnazir967/kc7-kql-queries).
