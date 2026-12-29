# Home Lab: Active Directory, SIEM & Network Analysis

Hands-on IT and security practice on a MacBook (Apple M1 Pro) using UTM virtual machines. Each lab is written up as real troubleshooting: what I built, what broke, how I found the cause, and how I fixed it.

## Environment

| Machine | Role | OS |
|---|---|---|
| DC01 | Domain controller + DNS (`lab.local`) | Windows Server 2022 |
| CLIENT01 | Domain-joined workstation | Windows 11 Pro (ARM) |
| WAZUH02 | SIEM server (Wazuh 4.14) | Ubuntu Server 24.04 |

## Labs

| # | Lab | Skills |
|---|---|---|
| 05 | [Active Directory attack & defend](05-ad-attack-defend/) | Wazuh detection engineering, Kerberos/NTLM attacks (MITRE ATT&CK), Sysmon, alert tuning, incident containment, AD hardening (LAPS, NTLMv1, backups), PingCastle risk 70 → 10 |
| 03 | [Reading Active Directory traffic in Wireshark](03-wireshark-ad-traffic/) | Wireshark, DNS SRV records, Kerberos, LDAP, break/fix troubleshooting |
| 01 | Active Directory help desk tickets *(write-up coming)* | Users, OUs, groups, domain join, Group Policy drive maps, account lockouts |
| 02 | Wazuh SIEM *(write-up coming)* | Agent deployment, Windows event detection mapped to MITRE ATT&CK, CIS benchmark scanning |

## Coming next
- Hybrid identity: syncing on-prem AD to Microsoft Entra ID, MFA, Conditional Access and Microsoft Defender
- Microsoft Sentinel: KQL detections for the same attacks in the cloud
- PowerShell automation for user onboarding and offboarding
