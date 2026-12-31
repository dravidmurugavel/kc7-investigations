# Reference Docs

Two files. One tells you what a technique mapping is worth, the other tells you where a lab query breaks when you point it at a real tenant.

---

## Files

| File | Use it when |
|---|---|
| [mitre-attack-index.md](mitre%20attack%20index.md) | You are writing a report and need to justify a technique ID, or you are planning detection coverage and want to know what you can actually evidence |
| [sentinel-table-reference.md](sentinel%20table%20reference.md) | You are translating a KC7 query into Sentinel or Defender advanced hunting, or a production query returned zero rows and you suspect the schema rather than the attacker |

---

## mitre-attack-index.md

38 techniques across the four Security Analyst I investigations, each with the specific log row that earns the mapping.

The rule I applied: a technique goes in the table only when I can point at an event and say "this row is that technique." Tool reputation is not evidence. Cobalt Strike being famous for process injection does not let me claim T1055 on a host where I only saw a file land.

Contains:

- Full index grouped by tactic, with an evidence column
- Six mapping corrections to the source material, with reasons
- Coverage per investigation
- Gaps I know about and cannot claim
- A ranked list of what to build first, based on fidelity rather than how interesting the technique is

The corrections are the part worth reading even if you skip the index. Two of them change what a detection would actually catch.

---

## sentinel-table-reference.md

KC7 gives you clean, complete, uniformly named tables. Sentinel gives you whatever the connectors collected, with different column names and gaps where a licence stopped the data.

Contains:

- Table mapping with the connector each one depends on
- Column level translation for all eight KC7 tables
- Ten starter queries, each a direct translation of something in the investigations
- A worked before and after translation
- A coverage checklist to run before you trust a negative result

---

## Quick mapping

| KC7 | Sentinel / Defender |
|---|---|
| `Employees` | `IdentityInfo` |
| `Email` | `EmailEvents` plus `EmailUrlInfo` |
| `InboundNetworkEvents` | `CommonSecurityLog`, `W3CIISLog` |
| `OutboundNetworkEvents` | `DeviceNetworkEvents` or proxy `CommonSecurityLog` |
| `AuthenticationEvents` | `SigninLogs` |
| `PassiveDns` | `DnsEvents` |
| `ProcessEvents` | `DeviceProcessEvents` |
| `FileCreationEvents` | `DeviceFileEvents` |

Full version with caveats in the reference file.

---

## Five gotchas that cost me time

Short version. Each one is expanded in the reference file.

**1. `AzureNetworkAnalytics_CL` has no URL field.** NSG flow analytics gives you five-tuple and byte counts. `where url contains "..."` against it cannot work. Use `DeviceNetworkEvents` or proxy logs for URL hunting, and keep flow logs for volume and beacon timing.

**2. Email links are not on `EmailEvents`.** They live in `EmailUrlInfo`, joined on `NetworkMessageId`. This breaks most lab-to-production phishing queries on the first run.

**3. `FileName` is the leaf name, `FolderPath` is the path.** KC7's `filename` holds a full path. Defender's does not. `where FileName contains "C:\\Users"` returns nothing and looks like a clean environment.

**4. `ResultType == 0` is success, and the failure codes matter.** 50126 is bad credentials, 50053 is lockout, 53003 is conditional access blocking. That last one means a control worked, not that you were attacked harder.

**5. `DnsEvents.IPAddresses` is multi-valued.** Use `has`, not `==`, or you miss every row where the answer contained more than one address.

---

## The habit that matters more than any of these

Confirm the table has data before you conclude an attack did not happen.

`TableName | take 1` costs nothing. It has saved me from writing "no evidence of lateral movement" when the real answer was that Defender for Identity was not deployed. Absence of telemetry is not absence of activity, and in a hospital with 321 hosts in scope there will be machines with no endpoint agent at all.

Say that out loud in the report.

---

## Related

The investigations these docs were built from: [../investigations/README.md](../investigations/README.md)

Repo overview: [../README.md](../README.md)

---

Mappings are approximate and vary by connector, normalisation settings and Defender XDR integration. Verify against your own workspace with `getschema` before reusing anything here. Technique names and IDs checked against [attack.mitre.org](https://attack.mitre.org).
