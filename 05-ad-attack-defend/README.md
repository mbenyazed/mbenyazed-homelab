# Lab 05: Active Directory Attack & Defend

**Goal:** Plant common Active Directory weaknesses, attack them the way a real intruder would, build SIEM detections that catch each attack, then contain the incident and harden the domain. I measured the result with PingCastle before and after.

**Result:** The PingCastle domain risk score went from **70 to 10**, and every attack I ran was detected by a rule I wrote or by a built-in rule I confirmed. Along the way I found a default Wazuh rule that was hiding Kerberoasting.

**Skills:** Wazuh rule writing and correlation · Windows Security event analysis · Kerberos & NTLM attacks (MITRE ATT&CK) · Sysmon · Advanced Audit Policy & Group Policy · alert tuning · incident containment · AD hardening (LAPS, NTLMv1, delegation, backups) · patch management · PowerShell

![PingCastle domain risk after hardening: 10/100](images/26-domain-risk-after.png)

---

## Lab environment

| Machine | Role | OS | IP |
|---|---|---|---|
| DC01 | Domain controller + DNS for `lab.local` | Windows Server 2022 | 192.168.64.10 |
| WAZUH02 | SIEM (Wazuh 4.14 manager + dashboard) | Ubuntu Server 24.04 | 192.168.64.20 |
| CLIENT01 | Domain-joined workstation (the "attacker's" foothold) | Windows 11 Pro (ARM) | 192.168.64.30 |

All three run in UTM on a MacBook (Apple M1 Pro). DC01 runs a Wazuh agent with Sysmon (SwiftOnSecurity config).

## Results at a glance

| PingCastle category | Before | After |
|---|---|---|
| Stale Objects | 40 | 10 |
| Privileged Accounts | 40 | **0** |
| Trusts | 0 | 0 |
| Anomalies | 70 | **5** |
| **Domain Risk Level** | **70** | **10** |

| Attack | MITRE | Detected by |
|---|---|---|
| Password spray over Kerberos | T1110.003 | Custom rules **100201 / 100203** (spray, then spray *succeeded*) |
| Password spray over NTLM | T1110.003 | Custom rules **100205 / 100207** (built after finding a gap) |
| Kerberoasting | T1558.003 | Custom rule **100210** (after finding a built-in rule silencing it) |
| AS-REP roasting | T1558.004 | Custom rule **100211** |
| User added to Domain Admins | T1098 / T1484 | Built-in rule **60159** (confirmed, no custom rule needed) |

---

## Part 1: Baseline

### PingCastle before
![PingCastle before: domain risk 70](images/01-pingcastle-before.png)

![Anomalies before](images/02-anomalies-before.png)

The fresh domain scored **70/100**. The big items: no LAPS, no recent AD backup, the Print Spooler running on the DC, a weak DC audit policy, and a password policy that allowed short passwords.

### Turning on the logs that detections need
Default Windows logging misses most of what these attacks leave behind, so I built a **"DC - Advanced Audit Policy"** GPO linked to the Domain Controllers OU:
- 14 advanced audit subcategories, including Credential Validation and Kerberos Service Ticket Operations (success and failure) and Process Creation
- Command line in process creation events (4688)
- PowerShell script block and module logging
- A centralized Wazuh `agent.conf` so every Windows agent ships the Sysmon and PowerShell Operational logs

![auditpol confirming the policy applied](images/03-audit-policy-applied.png)

### Tuning out the noise first
As soon as Sysmon was on, Wazuh filled up with medium-severity alerts (PowerShell creating files, `SecEdit.exe` exporting security policy, "discovery activity"). Before writing any attack detections, I needed to know whether this was an attack or something normal.

![Sysmon alert noise](images/04-sysmon-noise.png)

I pivoted on the Sysmon `ProcessGuid` to trace the process tree. Every alert came from processes started by the **Wazuh agent itself**, running as SYSTEM from `C:\Program Files (x86)\ossec-agent\`. It was the agent's own CIS benchmark (SCA) scan.

![Process tree pivot showing the Wazuh agent as parent](images/05-process-guid-pivot.png)

I wrote two level-0 tuning rules (**100100, 100101**) that silence only that exact pattern: the specific file name, the specific folder, **and** the SYSTEM account. Anything else that matches the parent rules still alerts. To verify, I forced a new SCA scan. It ran from 14:32 to 14:35 and produced **zero alerts**.

![Zero alerts during the scan window](images/06-tuning-zero-alerts.png)
![Agent log proving the scan ran](images/07-sca-scan-ran.png)

**Lesson:** Wazuh stores Windows paths with doubled backslashes, so my first rules didn't match. Using `[\\]+` in the regex handles both forms.

### Planting weaknesses
A setup script created a `Lab05` OU of test users plus three deliberate weaknesses:
1. A user with a weak, seasonal password
2. A service account (`svc_sql`) with an SPN that only supports RC4 encryption (Kerberoastable)
3. An account (`kiosk01`) with Kerberos pre-authentication disabled (AS-REP roastable)

---

## Part 2: Attack and detect

### Attack 1: Password spray (Kerberos)
A password spray tries **one** common password against **many** accounts, staying under the lockout threshold. Each failure shows up on the DC as event **4771** (Kerberos pre-authentication failed).

- **100200** tags each 4771 (building block)
- **100201** fires when **5+ different accounts** fail from **one IP** within 5 minutes
- **100203** fires when that same IP then **gets a Kerberos ticket** (4768) within 10 minutes, meaning the spray probably **worked**

![Kerberos spray detected, including the success correlation](images/08-kerberos-spray-detected.png)

Rule 100203 named the compromised account and the source (CLIENT01). "Someone is spraying" is useful; "the spray worked, and this is the account" is what an analyst actually needs.

### Attack 1b: The same spray over NTLM, and a detection gap
My second spray tool authenticated with **NTLM** instead of Kerberos. NTLM failures create events **4776/4625**, not 4771, so my Kerberos rules stayed silent. Wazuh's built-in "multiple logon failures" rule fired, but it can't tell a spray apart from one user mistyping, and it says nothing about success.

![NTLM spray: generic alerts only](images/09-ntlm-spray-gap.png)

I added a parallel NTLM chain:
- **100205:** logon failures (4625) for 5+ different accounts from one IP in 5 minutes
- **100206:** successful network logon (4624, type 3) by a user (computer accounts excluded)
- **100207:** a success from the same IP within 10 minutes of a spray

![NTLM spray and success detected](images/10-ntlm-spray-detected.png)

**Lesson:** Attackers pick the protocol. A detection that only watches Kerberos misses a whole class of tools.

### Attack 2: Kerberoasting, and a built-in rule that hid it
Any domain user can request a service ticket for an account with an SPN. If the ticket uses **RC4** (`0x17`), it can be cracked offline to recover the service account's password. I requested one for `svc_sql`.

The DC logged it (event **4769**, encryption `0x17`), but **nothing showed up in Wazuh**:

![The 4769 event exists on the DC](images/11-kerberoast-event-on-dc.png)
![Wazuh shows no Kerberoasting event](images/12-kerberoast-hidden-in-wazuh.png)

`wazuh-logtest` couldn't reproduce it, because pasted JSON doesn't go through the Windows EventChannel decoder. So I read the ruleset instead. Built-in rule **92651** (level 0) matches 4769 events from IPv4 clients and **silences them**. In Wazuh, the first matching child rule wins, so my rule under the same parent never got a chance to run.

**Fix:** I made my rule a child of 92651 as well (`<if_sid>60106, 92651</if_sid>`). Rule **100210** fires on RC4 service tickets for user accounts and ignores computer accounts and krbtgt.

![Kerberoasting detected](images/13-kerberoast-detected.png)

**Lesson:** "No alerts" doesn't mean "nothing happened." Check the raw event at the source, then trace the rule chain.

### Attack 3: AS-REP roasting
`kiosk01` had pre-authentication disabled, so the DC handed out a ticket encrypted with the account's password **without checking anything**, even when I supplied a wrong password. Event 4768 showed `preAuthType 0` with status `0x0` (success).

Rule **100211** catches exactly that combination.

![AS-REP roasting detected](images/14-asrep-detected.png)

The ticket used AES rather than RC4. That's slower to crack, but still crackable offline, so the real fix is turning pre-authentication back on.

### Attack 4: Privilege escalation to Domain Admins
Simulating an attacker using elevated access, I added the compromised user to **Domain Admins** (event 4728). This time I checked built-in coverage **first**. Wazuh rule **60159** ("Domain Admins Group Changed", level 12) fired and named the actor, the member and the group, so no custom rule was needed.

![Built-in rule caught the Domain Admins change](images/15-domain-admins-builtin-rule.png)

**Lesson:** Part of detection engineering is confirming what's already covered so you don't build duplicates.

---

## Part 3: Contain

- Removed the compromised user from Domain Admins and reset its password
- Re-enabled Kerberos pre-authentication on `kiosk01`
- Gave `svc_sql` a long random password and set it to **AES only** (`msDS-SupportedEncryptionTypes = 24`), so it can no longer be issued RC4 tickets. In production I'd convert it to a group Managed Service Account (gMSA), whose password Windows rotates automatically.

![Containment verified](images/16-containment-verified.png)

---

## Part 4: Harden and measure

| Finding | Points | Fix |
|---|---|---|
| Passwords shorter than 8 allowed | 10 | Minimum length **14** in the Default Domain Policy |
| Print Spooler running on the DC | 10 | Stopped and disabled |
| DC accepts NTLMv1 / LM | 15 | LAN Manager authentication level set to *NTLMv2 only, refuse LM & NTLM* in the Default Domain Controllers Policy |
| Any user can join 10 computers | 10 | `ms-DS-MachineAccountQuota` set to 0 |
| DC IPs not in a declared subnet | 5 | Declared the IPv4 and IPv6 subnets in AD Sites |
| Admin account can be delegated | 20 | Administrator marked *sensitive and cannot be delegated* |
| Schema Admins not empty | 10 | Emptied; membership is now just-in-time only |
| AD Recycle Bin off | 10 | Enabled |
| No LAPS | 15 | Deployed Windows LAPS (below) |
| DC audit policy gaps | 10 | Added 4 missing subcategories (below) |
| Hardened UNC paths not set | 5 | Required mutual auth, signing and encryption for SYSVOL and NETLOGON |
| Accounts without AES keys | 10 | Reset passwords, deleted a stale computer object (below) |
| No recent AD backup | 15 | System state backup (below) |

### The DC was almost five years unpatched
My LAPS script's pre-check failed: Windows LAPS needs the April 2023 update, and DC01 was still on **build 20348.587 (March 2022)**. I patched it to **20348.5622** before continuing.

![DC01 before patching](images/17-dc01-unpatched.png)
![DC01 after patching, LAPS cmdlets available](images/18-dc01-patched.png)

### Windows LAPS
- Extending the schema needs Schema Admins, which I had just emptied. I added myself **only for that task** and removed myself right after (just-in-time admin).
- Created a **Workstations** OU, moved CLIENT01 into it, granted computers permission to write their own password, and linked a **LAPS - Workstations** GPO (15-character complex passwords, 30-day rotation, backed up to AD). Script: [`scripts/lab05-laps.ps1`](scripts/lab05-laps.ps1)

![LAPS setup script output](images/19-laps-setup.png)

- The first run "succeeded" but stored nothing. Event **10067** showed LAPS was skipping the built-in Administrator account because Windows 11 disables it by default. I enabled it so LAPS could manage it, and the rotated password then appeared in AD (`Get-LapsADPassword`).
- Event **10108** warned that one newer schema attribute was missing. That's a version mismatch between the newer Windows 11 client and Server 2022's schema update. Microsoft documents it as harmless for normal use, so I recorded it rather than chasing it.

![LAPS event 10067: managed account disabled](images/20-laps-skipped-disabled-account.png)

### Audit policy gaps
PingCastle compares the DC audit policy to Sean Metcalf's recommended baseline (adsecurity.org). Four subcategories were missing:

![The four missing subcategories](images/21-audit-gaps-found.png)

I added them to the DC audit GPO. **Security System Extension** also logs event **4697 (a service was installed)**, a common persistence technique.

![All four now Success](images/22-audit-policy-fixed.png)

### Hardened UNC paths
A new **Hardened UNC Paths** GPO requires mutual authentication, signing and encryption whenever computers read SYSVOL and NETLOGON, so a machine in the middle can't serve fake policies or logon scripts. Script: [`scripts/lab05-hardenedpaths.ps1`](scripts/lab05-hardenedpaths.ps1)

My first test failed because I ran it as a **local** account, which can't do domain authentication. The correct test is `gpresult`, which uses the computer's own domain identity. It showed CLIENT01 still applying policy from SYSVOL with the new rules.

![gpresult showing policies applied over hardened paths](images/23-hardened-paths.png)

### Accounts without AES keys
PingCastle flagged five accounts. CLIENT01 had the same encryption setting as two of them but wasn't flagged, so the setting itself wasn't the cause. My conclusion was that those accounts had **no AES keys yet**: the built-in Administrator was carried over from the server's local account when it was promoted to a DC, and `ACCT-LT01` was a computer object that had **never logged on** (I checked `LastLogonDate` before deleting it). Resetting the user passwords generated fresh AES keys, and the rescan cleared everything except DC01's own computer account.

### AD backup
I installed Windows Server Backup, created a dedicated backup volume and ran a **system state backup**, which includes the AD database. `repadmin /showbackup` confirmed a fresh backup on all five AD partitions. Script: [`scripts/lab05-backup.ps1`](scripts/lab05-backup.ps1)

![AD backup verified](images/24-ad-backup-verified.png)

In this lab the backup volume sits on the same virtual disk. In production, backups belong on separate storage, ideally offline or immutable.

### PingCastle after
![PingCastle after](images/25-pingcastle-after.png)

### What's left, and why
| Remaining | Points | Decision |
|---|---|---|
| Only one domain controller | 5 | **Accepted** for a lab. PingCastle itself says this rule can be ignored in labs; production needs at least two DCs. |
| DC01's computer account flagged for AES | 10 | **Accepted for now.** It should clear when DC01 rotates its machine password (automatic, every 30 days). Forcing a reset on the only DC isn't worth the risk. |

PingCastle also lists informational items (no points) that I'd handle next in a real environment: Kerberos armoring, Defender ASR rules, LLMNR and NetBIOS name resolution, and the Pre-Windows 2000 Compatible Access group.

---

## Key lessons
1. **Tune before you detect.** Understanding the baseline noise (here, the SIEM's own scan) made the real detections trustworthy.
2. **Correlate failure with success.** A spray alert is good; "the spray worked, and here is the account" is what drives a response.
3. **Silence can be a configuration problem.** A default level-0 rule hid Kerberoasting completely until I traced the rule chain.
4. **Attackers choose the protocol.** Kerberos-only detections missed the NTLM version of the same attack.
5. **Measure the fix.** PingCastle before and after turned "I hardened it" into 70 → 10, with every remaining point explained.

## Files
- [`detections/lab05_local_rules.xml`](detections/lab05_local_rules.xml): all custom Wazuh rules from this lab (tuning, spray, NTLM spray, Kerberoasting, AS-REP)
- [`scripts/`](scripts/): the defensive scripts (LAPS deployment, hardened UNC paths, AD backup)

Attack scripts, planted passwords and password hashes are intentionally left out of this repo.

## Windows event IDs used
| Event | Meaning |
|---|---|
| 4768 | Kerberos ticket-granting ticket (TGT) requested |
| 4769 | Kerberos service ticket requested (`0x17` = RC4, `0x12` = AES) |
| 4771 | Kerberos pre-authentication failed |
| 4776 | NTLM credential validation |
| 4624 / 4625 | Logon success / failure (type 3 = network) |
| 4728 | Member added to a security-enabled global group |
| 4697 | A service was installed |
| LAPS 10067 / 10108 / 10004 | Managed account disabled / schema attribute missing / policy processing succeeded |
