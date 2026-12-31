# KC7 to Microsoft Sentinel Table Reference

How I translate a lab query into something that runs on a real tenant, and where the translation breaks.

The reason this file exists: KC7 hands you clean, complete, uniformly named tables. Sentinel hands you whatever the connectors happened to collect, with different column names, different time fields, and gaps where a licence or a policy stopped the data. A query that works perfectly in the lab can return zero rows in production for reasons that have nothing to do with the attack.

---

## Table mapping

| KC7 table | Sentinel / Defender table | What you need turned on | Confidence |
|---|---|---|---|
| `Employees` | `IdentityInfo` | Sentinel UEBA, or Entra ID connector | Approximate. Not an HR record. |
| `Email` | `EmailEvents` plus `EmailUrlInfo` | Defender for Office 365 | Good, but split across two tables |
| `InboundNetworkEvents` | `CommonSecurityLog`, `W3CIISLog`, `AzureDiagnostics` (AppGW / FrontDoor) | Firewall, WAF or web server logs | Depends entirely on what is exposed |
| `OutboundNetworkEvents` | `DeviceNetworkEvents` (MDE) or proxy `CommonSecurityLog` | MDE onboarding, or proxy integration | Good for URL hunting |
| `OutboundNetworkEvents` | `AzureNetworkAnalytics_CL` | NSG flow logs plus Traffic Analytics | **No URLs.** Five-tuple only |
| `AuthenticationEvents` | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | Entra ID diagnostic settings | Good for cloud, blind for on-prem |
| `PassiveDns` | `DnsEvents`, `DeviceNetworkEvents` (port 53) | DNS agent or MDE | No historical ownership data |
| `ProcessEvents` | `DeviceProcessEvents` | MDE onboarding | Best fidelity in the set |
| `FileCreationEvents` | `DeviceFileEvents` | MDE onboarding | Filter on `ActionType` |

### The mapping error worth fixing first

The source repo maps `OutboundNetworkEvents` to `AzureNetworkAnalytics_CL` and then runs `where url contains "..."` against it. That cannot work. NSG flow log analytics gives you source IP, destination IP, port, protocol, allow or deny, and byte counts. There is no URL field, no host header, no path.

If your query needs a URL, you need one of:

- `DeviceNetworkEvents` from MDE (`RemoteUrl` in some schemas, otherwise `RemoteIP` plus a DNS join)
- proxy or secure web gateway logs in `CommonSecurityLog` (`RequestURL`, `RequestClientApplication`)
- `AzureDiagnostics` for Application Gateway or Front Door, if the traffic crosses those

Flow logs are still useful, just for a different question: volume, destination port, and beacon timing. Use them for the beacon hunt, not the phishing hunt.

---

## Column level translation

This is the part that actually costs you time. Keep it open next to the query editor.

### Employees to IdentityInfo

| KC7 | Sentinel | Note |
|---|---|---|
| `name` | `AccountDisplayName` | |
| `username` | `AccountName` | On-prem samAccountName style |
| `email_addr` | `AccountUPN` | Often differs from the mail address |
| `role` | `JobTitle`, `Department` | Free text, not a clean role enum |
| `hostname` | join via `DeviceInfo` | Not in `IdentityInfo` |
| `ip_addr` | not present | Resolve through `DeviceInfo` or `DeviceNetworkEvents` |
| `mfa_enabled` | not reliably present | See below |

MFA posture is the one people get wrong. Do not assume `IdentityInfo` carries a trustworthy boolean. Confirm the field with `getschema` in your own workspace, and where it is absent pull the posture from Entra sign-in context (`AuthenticationRequirement`, `ConditionalAccessStatus`) or from Graph authentication methods. In the CloutHaus investigation the whole outcome hinges on that single field, so in production I would verify it against the directory rather than a SIEM copy of it.

### Email to EmailEvents plus EmailUrlInfo

| KC7 | Sentinel |
|---|---|
| `timestamp` | `Timestamp` |
| `sender` | `SenderFromAddress` (and check `SenderMailFromAddress`) |
| `reply_to` | `ReplyToAddress` |
| `recipient` | `RecipientEmailAddress` |
| `subject` | `Subject` |
| `link` | `EmailUrlInfo.Url`, joined on `NetworkMessageId` |
| `accept_language` | not exposed, use `AdditionalFields` |

The link is not a column on `EmailEvents`. That single fact breaks most lab-to-prod phishing queries.

```kql
// Phishing hunt that actually works in a Defender XDR tenant
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromAddress endswith "@dior-partners.com"
     or SenderFromAddress has "super-brand-offer.com"
| join kind=leftouter EmailUrlInfo on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject,
          Url, UrlDomain, DeliveryAction, DeliveryLocation, ThreatTypes
```

`SenderFromAddress` and `SenderMailFromAddress` being different is a tell worth its own detection. The lab does not surface that cleanly, production does.

### AuthenticationEvents to SigninLogs

| KC7 | Sentinel |
|---|---|
| `timestamp` | `TimeGenerated` |
| `username` | `UserPrincipalName` |
| `src_ip` | `IPAddress` |
| `result` | `ResultType` (0 is success) and `ResultDescription` |
| `user_agent` | `UserAgent` |
| `hostname` | `DeviceDetail` |

`ResultType == 0` is success. Everything else is a failure code and the codes matter: 50126 is bad credentials, 50053 is lockout, 53003 is blocked by conditional access. A spray shows 50126 across many accounts. A conditional access block shows 53003, which means a control worked, not that you were attacked harder.

On-prem AD logons are not in `SigninLogs`. For those you need `SecurityEvent` (4624, 4625) or `IdentityLogonEvents` from Defender for Identity. If you only hunt `SigninLogs` you will miss lateral movement entirely.

### ProcessEvents to DeviceProcessEvents

| KC7 | Sentinel |
|---|---|
| `timestamp` | `Timestamp` |
| `hostname` | `DeviceName` |
| `username` | `AccountName` |
| `process_name` | `FileName` |
| `parent_process_name` | `InitiatingProcessFileName` |
| `process_commandline` | `ProcessCommandLine` |
| not present | `SHA256`, `InitiatingProcessCommandLine`, `ProcessVersionInfoCompanyName` |

Production gives you more than the lab here. The initiating process chain and the binary's signing metadata are both available and both are stronger signals than a filename.

### FileCreationEvents to DeviceFileEvents

| KC7 | Sentinel |
|---|---|
| `timestamp` | `Timestamp` |
| `hostname` | `DeviceName` |
| `filename` | `FileName` (name only) plus `FolderPath` (full path) |
| `sha256` | `SHA256` |
| `process_name` | `InitiatingProcessFileName` |
| not present | `ActionType` |

The biggest gotcha in this whole file: KC7 `filename` holds a full path, Defender `FileName` holds only the leaf name. `where FileName endswith ".encrypted"` works. `where FileName contains "C:\\Users"` returns nothing. Use `FolderPath` for path logic.

Also filter `ActionType`. `DeviceFileEvents` includes created, modified, deleted, renamed. Counting all of them as "files created" inflates your impact numbers.

### PassiveDns to DnsEvents

| KC7 | Sentinel |
|---|---|
| `domain` | `Name` |
| `ip` | `IPAddresses` (a list, so use `has` not `==`) |
| `timestamp` | `TimeGenerated` |

`IPAddresses` is multi-valued. `where IPAddresses == "203.0.113.1"` will miss rows where the answer contained two addresses. Use `has`.

Sentinel also has no passive DNS history in the threat intel sense. You see what your own clients resolved, not everything the domain ever pointed at. For real pivoting you need an external passive DNS service. Say so in the report instead of implying you enumerated the actor's whole estate.

---

## Starter queries

Each of these is a direct translation of something I ran in the lab.

**Successful sign-in from a known bad IP**

```kql
SigninLogs
| where TimeGenerated between (datetime(2024-04-10) .. datetime(2024-04-13))
| where IPAddress == "18.66.52.227"
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          AppDisplayName, UserAgent, ConditionalAccessStatus
```

**Spray then success, the pattern that found the CloutHaus takeover**

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| summarize failures = countif(ResultType == 50126),
            successes = countif(ResultType == 0),
            accounts = dcount(UserPrincipalName)
        by IPAddress, bin(TimeGenerated, 1h)
| where failures > 20 and accounts > 5 and successes > 0
```

**Mailbox auto-forwarding, the CloutHaus outcome**

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("Set-Mailbox", "New-InboxRule", "Set-InboxRule")
| where RawEventData has_any ("ForwardingSmtpAddress", "ForwardingAsAttachment", "DeliverToMailboxAndForward")
| project Timestamp, AccountDisplayName, ActionType, IPAddress, RawEventData
```

This is the query I would deploy first out of everything in this repo. In production the forwarded messages do not politely arrive with `[FORWARD]` in the subject the way the lab data does. The rule creation is the reliable artefact.

**Office spawning a shell, the Valdoria execution**

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","outlook.exe")
| where FileName in~ ("powershell.exe","cmd.exe","wscript.exe","mshta.exe","rundll32.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine
```

**Script dropped then run inside five minutes**

```kql
let drops = DeviceFileEvents
| where Timestamp > ago(30d) and FileName endswith ".ps1"
| where FolderPath has_any ("\\Downloads\\","\\Temp\\","\\AppData\\")
| project dropTime = Timestamp, DeviceName, ScriptName = FileName;
DeviceProcessEvents
| where Timestamp > ago(30d) and FileName =~ "powershell.exe"
| join kind=inner drops on DeviceName
| where ProcessCommandLine has ScriptName
| where Timestamp between (dropTime .. (dropTime + 5m))
| project dropTime, execTime = Timestamp, DeviceName, ScriptName, ProcessCommandLine
```

**plink tunnel with credentials on the command line**

```kql
DeviceProcessEvents
| where FileName =~ "plink.exe"
| where ProcessCommandLine has_any ("-pw", "-ssh", "-R ", "-L ", "-N")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine,
          InitiatingProcessFileName
```

**Discovery burst, five or more distinct commands in ten minutes**

```kql
DeviceProcessEvents
| where Timestamp > ago(14d)
| extend cmd = tostring(split(ProcessCommandLine, " ")[0])
| where cmd in~ ("whoami","hostname","ipconfig","systeminfo","tasklist",
                 "net","net1","arp","route","nslookup","ping","quser","nltest")
| summarize distinct_cmds = dcount(cmd), cmds = make_set(cmd)
        by DeviceName, AccountName, bin(Timestamp, 10m)
| where distinct_cmds >= 5
```

**Archive then upload, the Valdoria and JoJo exfil chain**

```kql
DeviceProcessEvents
| where FileName in~ ("curl.exe","7z.exe","rar.exe","rclone.exe","robocopy.exe")
| where ProcessCommandLine has_any ("-F ", "--upload", ".7z", ".zip", "http")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

**Ransom note and encryption, JoJo impact**

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".encrypted" or FileName has "Pay_Up"
| summarize files = count(), hosts = dcount(DeviceName),
            first_seen = min(Timestamp), last_seen = max(Timestamp)
        by InitiatingProcessFileName
```

**Recovery inhibition, highest fidelity rule in the set**

```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("delete shadows","resize shadowstorage",
                                    "delete catalog","recoveryenabled no",
                                    "wbadmin delete")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

---

## Worked translation

Lab query, JoJo step 15, find patient zero:

```kql
FileCreationEvents
| where filename == "Raisin_Kane_Promo_Offer.docx"
```

Production version:

```kql
DeviceFileEvents
| where Timestamp > ago(60d)
| where ActionType == "FileCreated"
| where FileName =~ "Raisin_Kane_Promo_Offer.docx"
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, FolderPath, SHA256
| order by Timestamp asc
```

Five changes, each for a reason. Bounded time so the query does not scan the whole table. `ActionType` so a later rename does not masquerade as the original drop. Case insensitive match because Windows filenames are not case sensitive and the lab string might not match exactly. `FolderPath` because `FileName` no longer holds the path. Initiating process added because "Chrome wrote this file" is the evidence that ties it to a search-driven download rather than an email attachment.

That last addition is the whole difference between a lab answer and an incident finding.

---

## Habits that keep production queries honest

1. Time filter on the first line, always. Cost and latency both depend on it.
2. `has` before `contains`. `has` matches whole tokens and uses the index. `contains` scans.
3. `getschema` on any table you have not queried before. Column availability varies by connector version and licence.
4. Confirm the table has data at all before concluding an attack did not happen. `TableName | take 1` costs nothing and has saved me from writing "no evidence of lateral movement" when the real answer was "Defender for Identity is not deployed."
5. `=~` and `in~` for anything a user can type, including filenames and account names.
6. Filter on `DeviceName` or `AccountName` early when you already know the scope. It shrinks the scan dramatically.
7. Record which table produced each finding. When someone asks "how do you know", the answer needs to be a table name and a timestamp, not a vibe.

---

## Coverage checklist before you trust a negative result

| Question | If no, your blind spot is |
|---|---|
| MDE on every endpoint in scope? | Process and file activity on unmanaged and biomedical devices |
| Defender for Office 365 connected? | URL and attachment detail, post-delivery verdicts |
| Entra diagnostic settings sending SigninLogs? | Cloud authentication |
| Defender for Identity or SecurityEvent collected? | On-prem logons and lateral movement |
| Proxy or SWG logs collected? | URL level outbound visibility |
| Mailbox audit logging enabled? | Forwarding rule creation |
| DNS logs collected? | Domain pivoting |

In the JoJo scenario the hospital had 321 hosts in the blast radius. In a real hospital I would expect a chunk of those to have no endpoint agent at all. The absence of process events on an imaging workstation is not evidence that it was clean, and the report has to say that out loud.

---

Mappings are approximate and vary by connector, normalisation settings, and Defender XDR integration. Verify against your own workspace before reusing anything here. Query reference collection: [mohsinnazir967/kc7-kql-queries](https://github.com/mohsinnazir967/kc7-kql-queries).
