# CloutHaus: Social Media Leads to Compromise

KC7, Security Analyst I, module 02
Tables used: `Employees`, `Email`, `OutboundNetworkEvents`, `InboundNetworkEvents`, `PassiveDns`, `AuthenticationEvents`
Sentinel equivalents: `IdentityInfo`, `EmailEvents`, `DeviceNetworkEvents`, `CommonSecurityLog`, `DnsEvents`, `SigninLogs`
Time spent: about 1 hour
Difficulty: easy

---

## The brief

An influencer at CloutHaus is reporting strange activity on her account. Nothing technical, no alert, no IOC. A person saying something feels wrong.

---

## How I thought about it before querying

A vague user report is a different starting point from a threat intel tip, and it needs a different first move. With an IP I can scope outward. With a person I have to build the identity record first, because every other table keys off something in it: username for auth, email address for mail, internal IP for network.

So my opening sequence was fixed before I wrote anything: who is she, what is her role, what does she have access to, and what security controls are actually on her account.

That last question is the one most people skip, and here it is the whole story. If MFA is off, then a single stolen password is a complete compromise and my severity assessment changes immediately. If MFA is on, I am looking for token theft or session hijacking instead, which is a completely different hunt. I refuse to guess which one I am dealing with.

Second thing I wrote down: influencers are targeted for what their accounts can move, not for corporate secrets. Brand relationships, payment details, identity documents, and an audience that trusts them. So my expectation was financial and PII theft rather than espionage, and my exfil hunt should look for documents rather than databases.

Third: a brand deal is the perfect lure for this victim because it is what she wants to receive. The best phishing does not create urgency out of nothing, it arrives dressed as an opportunity the target was already hoping for.

---

## Step 1: build the identity record

```kql
Employees
| where name contains "Afomiya"
```

**Finding:** Afomiya Storm, `afomiya_storm@clouthaus.com`, username `afstorm`.

Now I have keys for every other table. MITRE: T1589, Gather Victim Identity Information, from the attacker's side of the ledger.

---

## Step 2: what is her role

Role tells me what the attacker gets when they win, and it tells me which lure would be plausible to her.

```kql
Employees
| where name contains "Afomiya"
| distinct role
```

**Finding:** Influencer Partner.

That single string explains the lure before I have read the email. A fake brand partnership offer to an Influencer Partner is not a suspicious message, it is Tuesday.

---

## Step 3: is MFA on

The most important query in this investigation, and it is three lines.

```kql
Employees
| where name contains "Afomiya Storm"
| distinct mfa_enabled
```

**Finding:** `False`.

Severity just changed. With no second factor, credential theft equals full account access. There is no "but the attacker would still need the phone" comfort available to me. I write this into the report early because it reframes everything downstream, and because it is the finding that will actually get budget approved.

MITRE: T1078, Valid Accounts.

Production note: do not trust a SIEM copy of an MFA flag without verifying it. In a real tenant I would confirm against the directory or the sign-in context before putting "MFA disabled" in an incident report. Being wrong about that in either direction is expensive.

---

## Step 4: find the lure

I search her inbox for the thing I predicted: a brand deal.

```kql
Email
| where recipient == "afomiya_storm@clouthaus.com"
| where subject contains "exclusive" or link contains "dior"
```

**Finding:**
- Sender `collabs@dior-partners.com`
- Subject `[EXTERNAL] Exclusive Partnership Opportunity with Dior`
- Link `https://super-brand-offer.com/login`

MITRE: T1566.002, Spearphishing Link.

Two fixes I made to the version in the source repo. It used `links`, and the column in this module is `link`. It also mixed the recipient filter and an `or` condition in one line without parentheses. `and` binds tighter than `or` in KQL, so an unparenthesised mixed condition can quietly widen your result set to the entire table. I keep the recipient filter on its own line and parenthesise anything with an `or` in it.

The tell that would have caught this without any keyword hunting: `dior-partners.com` is not `dior.com`. A luxury brand does not run collaborations from a hyphenated lookalike. Sender domain versus the brand's real domain is a detection, not an intuition.

Note also the mismatch between the sender's brand story and the link's domain. The email says Dior, the link goes to `super-brand-offer.com`. That gap is the highest fidelity signal in the whole message and it needs no threat intel at all.

---

## Step 5: did she go there

```kql
OutboundNetworkEvents
| where url contains "super-brand-offer.com"
```

**Finding:** connection at `2025-04-03T11:20:00Z`, user `afstorm`. The link was clicked.

MITRE: T1204.001, User Execution: Malicious Link.

The URL path ends in `/login`. Combined with step 3, my working conclusion at this point is credential capture with no second factor to stop the replay. I have not proven the theft yet, but I know exactly which query will prove it.

One practical note: this module's data is dated 2025 while the neighbouring modules are dated 2024. Never carry a date filter from one KC7 module into another. I lost a few minutes to an empty result before I noticed.

---

## Step 6: where is that page hosted

```kql
PassiveDns
| where domain contains "super-brand-offer.com"
```

**Finding:** `198.51.100.12`.

Worth knowing: `198.51.100.0/24` is TEST-NET-2, reserved for documentation under RFC 5737. It is not routable on the real internet. That tells me KC7 sanitises its infrastructure, which is sensible, and it tells me not to waste time on VirusTotal or a live whois for this address. Recognising documentation ranges saves real minutes.

---

## Step 7: what else lives on that host

Actors reuse servers. One domain is an indicator, the cluster is intelligence.

```kql
PassiveDns
| where ip contains "198.51.100.12"
| distinct domain
```

**Finding:** three domains on the same infrastructure.

MITRE: T1584 as filed in the repo, though for freshly registered campaign domains T1583.001 is the more accurate mapping. I only claim compromise of infrastructure when I can show a legitimate owner was displaced.

---

## Step 8: how did the attacker log in

This is where the takeover becomes provable, and where I get a fingerprint I can reuse.

```kql
AuthenticationEvents
| where username == "afstorm"
```

**Finding:**
- Source IP `182.45.67.89`
- User agent `Mozilla/5.0 (compatible; MSIE 5.0; Windows NT 5.2; Trident/4.1)`

MITRE: T1078, Valid Accounts.

Read that user agent properly. Internet Explorer 5 on Windows Server 2003 era strings, in 2025, against an influencer's account. That is not a browser, that is a script with a lazily copied header. Two independent anomalies stack here: a source address that is new for this account, and a client string that no legitimate user in this organisation could produce.

I add the user agent to my indicator list immediately. It is a better retro-hunt key than the IP, because IPs rotate and tooling defaults do not.

---

## Step 9: what else does that login IP touch

```kql
PassiveDns
| where ip contains "182.45.67.89"
```

**Finding:**
- `dior-partners.com`, the fake sender domain
- `influencer-deals.net`, the data receipt domain

This closes the loop. The same infrastructure sent the lure and received the stolen data. That is a single operation, not two unrelated events, and it is the sentence that makes the report coherent.

On attribution: the repo records the attacker's country as China based on IP geolocation. I would soften that in anything I published. Geolocation tells you where an address is registered or announced, not who typed the commands. Proxies, VPNs and rented VPS instances exist. I record the geolocation as an observation and leave attribution alone unless there is corroborating evidence.

---

## Step 10: what was the attacker after

Now I test my opening hypothesis about financial motive rather than just asserting it.

```kql
InboundNetworkEvents
| where src_ip == "182.45.67.89"
| where url has_any ("venmo", "paypal", "cashapp", "zelle", "stripe", "square", "bank")
```

**Finding:** `venmo` in the accessed URLs.

MITRE: T1530, Data from Cloud Storage.

Hypothesis confirmed with evidence rather than vibes. The attacker went looking for the money path. For an influencer, redirecting a payout is often more valuable than selling the account.

---

## Step 11: what else did they do

I always sweep the full attacker activity, not just the parts that fit my theory. Secondary actions get missed when you only query for what you expect.

```kql
InboundNetworkEvents
| where src_ip == "182.45.67.89"
| where url contains "fake"
```

**Finding:** references to a birthday party. Consistent with social engineering pretext material or a decoy.

MITRE: T1036, Masquerading.

Low severity on its own, useful in the narrative. It shows the attacker building believable context around the victim rather than just grabbing and running.

---

## Step 12: what left the building

```kql
Email
| where sender contains "afomiya_storm@clouthaus.com"
| where subject contains "FORWARD"
```

**Finding:** messages forwarded from her account to `noreply@influencer-deals.net`, the domain from step 9.

MITRE: T1114.003, Email Collection: Email Forwarding Rule.

This is the finding I would put at the top of the executive summary, ahead of the phishing. A forwarding rule is persistence. It keeps delivering after the password reset. If the response to this incident is "we reset her password and closed the ticket," the attacker keeps receiving her mail.

Production caveat that matters a lot here: the lab shows forwarded messages with `[FORWARD]` in the subject, which is a convenience of the dataset. Real Exchange auto-forwarding does not label itself. In a tenant you find this in mailbox audit and `CloudAppEvents` on `Set-Mailbox` or `New-InboxRule`, not by searching subjects. I would never ship a detection that relied on the subject string.

---

## Step 13: was it payment data

```kql
Email
| where sender contains "afomiya_storm@clouthaus.com"
| where subject contains "FORWARD"
| where subject contains "payment"
```

**Finding:** `[EXTERNAL] [FORWARD] Afomiya's payment details - direct deposit form`, to `noreply@influencer-deals.net`.

A direct deposit form is the instrument for redirecting income. This is not just a privacy problem, it is an active financial fraud risk with a clock on it.

---

## Step 14: was it identity data

```kql
Email
| where sender contains "afomiya_storm@clouthaus.com"
| where subject contains "FORWARD"
| where subject contains "passport"
```

**Finding:** `[EXTERNAL] [FORWARD] Afomiya's passport scan - confidential`.

Passport scan plus payment details is a complete identity fraud kit. This is the point where the incident becomes a notifiable breach in most jurisdictions and legal needs to be in the room.

---

## Step 15: how complete is the package

```kql
Email
| where sender contains "afomiya_storm@clouthaus.com"
| where subject contains "FORWARD"
| where subject contains "bank"
```

**Finding:** `[EXTERNAL] [FORWARD] Re: Re: Re: Afomiya's bank statement - confidential`.

Three document types together: how to pay her, who she is, and what her finances look like. That combination is not opportunistic. Somebody chose this victim and knew what to look for.

The `Re: Re: Re:` prefix is a small detail I would keep in the report. It suggests the attacker replied into an existing thread to make the forward look like normal correspondence.

---

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| Pre-attack | Influencer Partner identified, MFA absent | Employees |
| Before 2025-04-03 | Fake Dior partnership offer delivered | Email |
| 2025-04-03T11:20:00Z | Victim visits `super-brand-offer.com/login` | OutboundNetworkEvents |
| After the click | Auth as `afstorm` from `182.45.67.89`, IE5 user agent | AuthenticationEvents |
| Post-takeover | Payment platform browsing, `venmo` | InboundNetworkEvents |
| Post-takeover | Payment form, passport scan, bank statement forwarded to `influencer-deals.net` | Email |

---

## Indicators

| Indicator | Value | Type |
|---|---|---|
| Victim | `afstorm`, Afomiya Storm | Identity |
| Victim email | `afomiya_storm@clouthaus.com` | Identity |
| MFA | `False` | Control gap |
| Phishing sender | `collabs@dior-partners.com` | Email |
| Subject | `[EXTERNAL] Exclusive Partnership Opportunity with Dior` | Email |
| Harvesting URL | `https://super-brand-offer.com/login` | URL |
| Phishing host IP | `198.51.100.12` | Network (documentation range) |
| Attacker login IP | `182.45.67.89` | Network |
| Attacker user agent | `Mozilla/5.0 (compatible; MSIE 5.0; Windows NT 5.2; Trident/4.1)` | Fingerprint |
| Attacker domains | `dior-partners.com`, `influencer-deals.net` | Domain |
| Exfil recipient | `noreply@influencer-deals.net` | Email |
| Data taken | Direct deposit form, passport scan, bank statements | PII breach |
| Click time | `2025-04-03T11:20:00Z` | Timeline |

---

## Detections I would ship

**1. External auto-forwarding rule created.** Highest value rule in this file.

```kql
CloudAppEvents
| where ActionType in ("Set-Mailbox","New-InboxRule","Set-InboxRule")
| where RawEventData has_any ("ForwardingSmtpAddress","DeliverToMailboxAndForward")
| project Timestamp, AccountDisplayName, ActionType, IPAddress, RawEventData
```

**2. Impossible user agent for the estate.**

```kql
AuthenticationEvents
| where user_agent has_any ("MSIE 5.", "MSIE 6.", "MSIE 7.")
| project timestamp, username, src_ip, user_agent
```

**3. Sender domain does not match the brand it claims.** Build a short list of brands your staff actually deal with, then alert on lookalikes. `dior-partners.com`, `diorbrand.co`, `dior-collabs.net`. This catches the lure before anyone clicks.

**4. First-seen source IP for an account, on an account with no MFA.** Join the auth log to the identity record and prioritise the accounts where a stolen password is sufficient. That is risk-based alerting rather than alerting on everything equally.

---

## Root cause and recommendations

Root cause: MFA disabled on an account whose holder is publicly identifiable and financially active. Everything else follows from that.

1. Enforce MFA on every account, and treat public-facing staff as the highest priority rather than the last, because they are the most targetable.
2. Block external auto-forwarding at the tenant level. There are very few legitimate uses and the control is a single setting.
3. Alert on inbox rule creation as a first class security event.
4. Verify brand partnerships through a known channel. A real brand will not mind a phone call.
5. Move identity documents out of the mailbox. A passport scan sitting in an inbox is a breach waiting for a password.
6. Notify the victim's bank and the relevant regulator. Payment details plus passport plus statements is fraud in progress, not a hypothetical.

---

## Things I got wrong

I searched subjects for the word "Dior" first and got a wider result set than I wanted, because the brand name appears in the sender domain and not always in the subject. Pivoting on the sender domain was cleaner and I should have started there.

I also spent a query looking for malware on her workstation. There is none. This entire intrusion is a password and a mailbox rule. Not every compromise involves a binary, and hunting for one out of habit wastes time you could spend on the audit log.

---

References: KC7 Cyber, CloutHaus module. [MITRE T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1114.003](https://attack.mitre.org/techniques/T1114/003/), [T1078](https://attack.mitre.org/techniques/T1078/). Query reference collection: [mohsinnazir967/kc7-kql-queries](https://github.com/mohsinnazir967/kc7-kql-queries).
