# A Rap Beef: Phishing and Account Takeover

KC7, Security Analyst I, module 01
Tables used: `Employees`, `InboundNetworkEvents`, `OutboundNetworkEvents`, `Email`, `PassiveDns`, `AuthenticationEvents`
Sentinel equivalents: `IdentityInfo`, `CommonSecurityLog`, `EmailEvents`, `DnsEvents`, `SigninLogs`
Time spent: about 1 hour
Difficulty: beginner

---

## The brief

A threat intel contact tells the OWL Records SOC that an attacker at `18.66.52.227` was hired by a rival label, Dollar Currency Records, and has been poking at company infrastructure. That is all I get. One IP and an accusation.

---

## How I thought about it before touching the keyboard

An IP address on its own is a weak starting point. It tells me nothing about motive, method, or blast radius. So the first thing I did was write down what I would need to turn "someone says this IP is bad" into an incident I could defend in a meeting:

1. What did that IP actually do to us, and when.
2. Whether it was browsing or targeting. Random scanning looks different from someone who knows what they are looking for.
3. What infrastructure sits behind the IP, because blocking one address is not blocking a campaign.
4. Whether anyone inside responded to it.
5. Whether anyone inside authenticated as a result.

That list is my whole investigation. Ten queries, but five questions.

The second thing I thought about was the industry. A record label's crown jewels are unreleased audio, contracts, and the artists' personal accounts. An artist is also a person with a public life, which means their password reset answers are probably public too. I wrote that down as a hypothesis before I had any evidence for it, because I wanted to be able to falsify it later rather than congratulate myself for guessing.

It turned out to be the entire root cause.

---

## Step 0: check the schema

I do not filter on column names I have not confirmed. A typo in a field name returns zero rows, and zero rows feels like good news when it is actually a broken query.

```kql
Employees
| take 5
```

```kql
Email
| take 10
```

What I confirmed: `Employees` carries `name`, `username`, `role`, `email_addr`, `hostname`, `ip_addr`. `Email` carries `sender`, `recipient`, `subject`, `link`. The link column is `link`, singular. That matters later.

The join that unlocks everything: `OutboundNetworkEvents.src_ip` maps to `Employees.ip_addr`. Network logs have no username. `Employees` is how I put a person on a packet.

---

## Step 1: who is the highest value target

If someone is paying for access to a label, the CEO's mailbox is the obvious product. I want that name in my head before I start triaging, so that when I see suspicious mail I immediately know whether it landed on a VIP.

```kql
Employees
| where role == "CEO"
```

**Finding:** the CEO record. Name and address noted in my ledger as a priority watch account.

MITRE: T1589.002, Gather Victim Identity Information: Email Addresses. This is the attacker's activity, not mine. I am reconstructing their targeting logic.

---

## Step 2: what did the known bad IP do to us

Scope by time first, then by IP. The intel tip came with an approximate date, so I give myself a full day either side rather than trusting a single date.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where src_ip has "18.66.52.227"
```

**Finding:** inbound requests from the attacker IP on 10 April 2024. This is my earliest confirmed attacker activity, so it becomes the left edge of my timeline.

MITRE: T1590, Gather Victim Network Information.

Analyst note: I used `has` rather than `==` here because I did not yet know whether the field held a bare IP or something with a port appended. Once I confirmed the format I switched later queries to `==`. Starting loose and tightening is safer than starting strict and silently missing rows.

---

## Step 3: was it browsing or targeting

This is the query that changed the investigation from "some guy scanned us" to "some guy did his homework."

If the attacker is spraying generic paths, I will see `/admin`, `/wp-login`, `/.env`. If they know the victim personally, I will see their personal details in the query strings. So I filtered for words that would only appear if the attacker had read the artist's public material.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where url has_any ("washington", "fluffy")
| where src_ip has "18.66.52.227"
```

**Finding:** hits on `washington` and `fluffy`.

Those are the childhood street and the pet name that the artist Dwake put in his own lyrics. They are also, verbatim, two of OWL Records' password reset challenge answers.

That is the moment the hypothesis from my opening notes stopped being a guess. The attacker was not looking for a vulnerability. They were reading the answers to the security questions off a public webpage.

MITRE: T1593, Search Open Websites/Domains.

What I wrote in my notes at this point: the vulnerability is not in the web server. It is in the recovery process. Anything I recommend at the end has to address that, or I have solved the wrong problem.

---

## Step 4: what is behind the IP

One IP is a block rule. A domain is an indicator I can hunt across email, proxy and DNS. Pivoting is cheap and it always pays.

```kql
PassiveDns
| where ip == "18.66.52.227"
```

**Finding:** `betterlyrics4u.com`. A lyrics site, which is exactly the kind of thing an artist would click without thinking.

MITRE: T1583.001, Acquire Infrastructure: Domains. The source repo files this under T1584. Nothing here shows a compromised legitimate site, so a fresh attacker registration is the accurate call.

One caution I would raise before anyone blocks this at the firewall: `18.66.52.0/24` is announced by Amazon and mostly serves [CloudFront](https://ipinfo.io/ips/18.66.52.0/24). A blanket block on that address, or worse on the /24, risks collateral damage to unrelated services. Block the domain and the full URL, and treat the IP as a scoped indicator with an expiry date.

---

## Step 5: baseline the email table

Already done in step 0, but worth stating as a discipline. I never hunt a new log source before I have looked at ten rows of it.

```kql
Email
| take 10
```

---

## Step 6: did that domain reach anyone's inbox

Now I take the domain from passive DNS and hunt it in mail. This is the pivot that turns infrastructure intelligence into a delivery finding.

```kql
Email
| where link has "betterlyrics4u.com"
```

**Finding:** the phishing email. Sender, subject, recipients and the full link all captured.

MITRE: T1566.002, Phishing: Spearphishing Link.

Note what I did not do: I did not search for keywords like "urgent" or "verify". Keyword hunting finds the phishing you already imagined. Pivoting on confirmed infrastructure finds the phishing that actually happened.

---

## Step 7: who received it, in human terms

An email address is not a person and not a risk level. I need role and department to know how bad this is. A phishing mail to a marketing intern and the same mail to the CFO are different incidents.

```kql
let _target = Email
| where link has "betterlyrics4u.com"
| distinct recipient;
Employees
| where email_addr in (_target)
```

**Finding:** the full employee profiles of everyone targeted. This is my containment list: who needs a reset, who needs a call, who needs their mailbox reviewed.

The `let` pattern is the reusable part. Swap the domain and the same query scopes any campaign.

---

## Step 8: did anyone actually click

Receiving a phishing email is exposure. Fetching the URL is an incident. Those are different severities and different response paths, and I do not escalate until I can prove the second one.

```kql
OutboundNetworkEvents
| where url == "http://betterlyrics4u.com/share/online/published/enter"
| where src_ip == "10.10.0.5"
```

**Finding:** the victim workstation `10.10.0.5` fetched the full phishing URL. Execution confirmed.

MITRE: T1204.001, User Execution: Malicious Link.

I used the exact URL here rather than the domain, because at this stage I want the specific artefact for the report, not a family of matches.

---

## Step 9: did the attacker get in

This is the query the whole investigation was building toward. Valid credentials plus a known bad source IP is about as high confidence as account takeover evidence gets.

```kql
AuthenticationEvents
| where username == "dwaudrey"
| where src_ip == "18.66.52.227"
```

**Finding:** authentication events on Dwake's account, username `dwaudrey`, sourced from the attacker IP. Compromise confirmed 12 April 2024.

MITRE: T1078, Valid Accounts.

Two days from recon to takeover. No malware, no exploit, no brute force. The attacker read lyrics, answered security questions, and logged in as the artist.

Worth sitting with that. Every control that looks for malicious binaries would have been silent through this entire intrusion.

---

## Step 10: are they still in

Containment is not just resetting a password. I need to know the dwell time and whether access continued after the confirmed compromise, because that determines how much data I have to assume was read.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-12T00:00:00") .. datetime("2024-05-01T00:00:00"))
| where url has "dwaudrey"
| where src_ip has "18.66.52.227"
```

**Finding:** continued attacker access referencing the victim's username in the URL path, past the compromise date. Persistent access, not a one-off login.

MITRE: T1133, External Remote Services, with T1071.001 for the application layer channel.

The username appearing in the path is the detail that makes this session hijacking or authenticated browsing rather than anonymous scanning. That is what turns "someone logged in once" into "someone has been living in the account."

---

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| 2024-04-10 | Attacker probes public site for `washington` and `fluffy` | InboundNetworkEvents |
| 2024-04-10 | Phishing mail carrying `betterlyrics4u.com` delivered | Email |
| 2024-04-10 to 04-12 | Victim workstation `10.10.0.5` fetches the phishing URL | OutboundNetworkEvents |
| 2024-04-12 | Attacker authenticates as `dwaudrey` from `18.66.52.227` | AuthenticationEvents |
| 2024-04-12 onward | Continued access referencing the victim username | InboundNetworkEvents |

Dwell from first recon to confirmed takeover: two days. That is faster than most organisations' mean time to detect, which is the uncomfortable part of this module.

---

## Indicators

| Indicator | Value | Type |
|---|---|---|
| Attacker IP | `18.66.52.227` | Network (cloud hosted, see caution) |
| Phishing domain | `betterlyrics4u.com` | Domain |
| Phishing URL | `http://betterlyrics4u.com/share/online/published/enter` | URL |
| Victim username | `dwaudrey` (Dwake) | Identity |
| Victim workstation | `10.10.0.5` | Internal host |
| Recon start | 2024-04-10 | Timeline |
| Takeover confirmed | 2024-04-12 | Timeline |
| OSINT keys abused | `washington` (childhood street), `fluffy` (pet) | Recovery answers |

---

## Detections I would ship

**Auth from an IP already seen doing recon.** The correlation is the detection. Neither event alone is alarming.

```kql
let recon_ips = InboundNetworkEvents
| where url has_any ("washington", "fluffy")
| distinct src_ip;
AuthenticationEvents
| where src_ip in (recon_ips)
| project timestamp, username, src_ip, result, user_agent
```

**Password reset followed by a new source IP.** In production this is the Entra SSPR audit trail joined to `SigninLogs`. Reset then login from an address never seen for that account is a high fidelity takeover signal.

**Recipient scoping as an automatic action.** Any confirmed phishing domain should immediately produce a recipient list with roles attached, not a ticket asking someone to go find it.

---

## Root cause, stated plainly

Knowledge-based account recovery. The answers were in the artist's published lyrics. The phishing link was a convenience, not the vulnerability.

Fixes in order of effect:

1. Remove security questions from the recovery flow. Replace with a verified second factor.
2. MFA on artist and executive accounts, enforced, no exceptions for touring schedules.
3. Alert on recovery attempts, not just on logins. The reset is the attack.
4. Tell the artists what they are publishing. A public figure's biography is an authentication surface.
5. Block the domain and the full URL, not the CloudFront IP range.

---

## Things I got wrong

I initially assumed the phishing link dropped a credential harvester and went looking for a fake login page. There isn't one in the data. The link's role was to establish contact and cover, while the actual access came through the recovery questions. I had built a story before reading the evidence, which is the exact failure mode I keep notes to prevent.

I also nearly reported the attacker IP as a bulletproof hosting provider out of habit. It is [Amazon space](https://ipinfo.io/ips/18.66.52.0/24). Ownership checks belong in the report, not in an assumption.

---

References: KC7 Cyber, A Rap Beef module. [MITRE T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1078](https://attack.mitre.org/techniques/T1078/). Query reference collection: [mohsinnazir967/kc7-kql-queries](https://github.com/mohsinnazir967/kc7-kql-queries).
