# Home Lab: Active Directory, SIEM & Network Analysis

Hands-on IT and security practice on a MacBook (Apple M1 Pro) using UTM virtual machines. Each lab is written up as real troubleshooting: what I built, what broke, how I found the cause, and how I fixed it.

## Environment

| Machine | Role | OS |
|---|---|---|
| DC01 | Domain controller + DNS (`lab.local`) | Windows Server 2022 |
| CLIENT01 | Domain-joined workstation | Windows 11 Pro (ARM) |
| WAZUH02 | SIEM server | Ubuntu Server 24.04 |

## Labs

| # | Lab | Skills |
|---|---|---|
| 03 | [Reading Active Directory traffic in Wireshark](03-wireshark-ad-traffic/) | Wireshark, DNS SRV records, Kerberos, LDAP, break/fix troubleshooting |
| 01 | Active Directory help desk tickets *(write-up coming)* | Users, OUs, groups, domain join, Group Policy drive maps, account lockouts |
| 02 | Wazuh SIEM *(write-up coming)* | Agent deployment, Windows event detection mapped to MITRE ATT&CK, CIS benchmark scanning |

## Coming next
- Microsoft Entra ID: cloud users, MFA, Conditional Access, syncing on-prem AD
- Layer 1–2 network troubleshooting in Cisco Packet Tracer
- Planting and detecting common Active Directory misconfigurations
