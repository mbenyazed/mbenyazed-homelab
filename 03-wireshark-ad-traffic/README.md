# Lab 03: Reading Active Directory Traffic in Wireshark

**Goal:** See what actually happens on the network when a Windows PC finds its domain controller and a user logs in, then break it on purpose to learn what each failure looks like in the packets.

**Skills:** Wireshark capture and display filters · DNS SRV records · Kerberos authentication · LDAP · break/fix troubleshooting · Windows networking in PowerShell

---

## Lab environment

| Machine | Role | OS | IP |
|---|---|---|---|
| DC01 | Domain controller + DNS for `lab.local` | Windows Server 2022 | 192.168.64.10 |
| CLIENT01 | Domain-joined workstation | Windows 11 Pro (ARM) | 192.168.64.30 |
| Host | Runs the VMs (UTM) and Wireshark | macOS (Apple M1 Pro) | 192.168.64.1 |

DC01 forwards DNS for names it doesn't own (anything outside `lab.local`) to the host at 192.168.64.1.

### Building CLIENT01
- Created a Windows 11 Pro ARM VM in UTM on the same virtual network as DC01
- Set a static IP and pointed DNS at DC01:
  ```powershell
  New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.168.64.30 -PrefixLength 24 -DefaultGateway 192.168.64.1
  Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 192.168.64.10
  ```
- Joined the domain from PowerShell:
  ```powershell
  Add-Computer -DomainName lab.local -Credential lab\Administrator -Restart
  ```

---

## Part 1: A normal domain login, packet by packet

I captured CLIENT01 restarting and a domain user (`lab\dlee`) logging in, then forced fresh Kerberos tickets with `klist purge` and `gpupdate /force` so the whole exchange happened while recording.

### Step 1: Finding the domain controller (DNS)
![DC locator DNS queries](images/01-dc-locator-dns.png)

CLIENT01 asks DNS for the SRV record **`_ldap._tcp.dc._msdcs.lab.local`**, which means "which servers are domain controllers for lab.local?" DC01 answers with its own name, and CLIENT01 then looks up `dc01.lab.local` to get its IP. Every domain-joined Windows PC does this. If it fails, nothing domain-related works.

### Step 2: Logging in (Kerberos)
![Kerberos login exchange](images/02-kerberos-login.png)

| Packet | What it means |
|---|---|
| AS-REQ | "I'm dlee, give me a ticket" |
| KRB Error: **PREAUTH_REQUIRED** | DC01: "Prove it first." Normal on every login. |
| AS-REQ | Client sends a timestamp encrypted with the user's password |
| AS-REP | DC01 accepts it and issues a Ticket Granting Ticket (TGT) |
| TGS-REQ / TGS-REP | Client trades the TGT for a service ticket (e.g., LDAP on DC01) |
| LDAP bindRequest (sasl) → success | Client signs in to the directory with that ticket. No password is sent. |

`klist` on CLIENT01 confirmed the tickets: issued by `DC01.lab.local`, AES-256 encryption, including a ticket for `LDAP/DC01.lab.local`.

**Observation:** usernames and computer names (`dlee`, `CLIENT01`) are readable in plain text in Kerberos packets. Only the password proof is encrypted.

---

## Part 2: Break/fix scenarios

### Scenario 1: Wrong DNS server on the client
**Break:** pointed CLIENT01's DNS at the host (192.168.64.1) instead of DC01, a common real-world mistake when a PC gets its DNS from the router.

**Symptom:** `nltest /dsgetdc:lab.local /force` failed with **Status = 1355 (ERROR_NO_SUCH_DOMAIN)**.
![Scenario 1 error](images/03-scenario1-nltest-error.png)

**In Wireshark:**
![Scenario 1 DNS](images/04-scenario1-wrong-dns.png)
- Queries go to **192.168.64.1**, not the DC
- CLIENT01 tries three ways to find a DC: by site (`_sites`), by domain name, and by domain GUID
- Every answer is **No such name (NXDOMAIN)**, because the host has never heard of `lab.local`

**Fix:** set DNS back to 192.168.64.10, then `ipconfig /flushdns`.

### Scenario 2: Wrong password
**Break:** `runas /user:lab\dlee cmd` with a wrong password, then again with the correct one.

**In Wireshark:**
![Scenario 2 Kerberos](images/05-scenario2-preauth-failed.png)
- Wrong password: AS-REQ → PREAUTH_REQUIRED → AS-REQ → **KRB5KDC_ERR_PREAUTH_FAILED**
- Correct password: the same start, but ending in **AS-REP** and service tickets

**Why it matters:** one PREAUTH_FAILED is a typo. Many in a short time against one account suggests brute force; one each across many accounts suggests password spraying.

### Scenario 3: DNS service stopped on the DC
**Break:** `Stop-Service DNS` on DC01.

**Symptom:** `nltest /dsgetdc:lab.local /force` returned **Status = 1355** (domain does not exist or could not be contacted), and `nslookup` timed out.

**In Wireshark:**
![Scenario 3 unanswered queries](images/06-scenario3-unanswered.png)
- Queries go to the **correct** server (DC01) but **get no reply at all**
- The same query ID repeats with growing gaps (about 1s → 1s → 2s → 4s → 4s) as the Windows DNS client backs off, then gives up
- No ICMP "port unreachable" comes back, because Windows Firewall suppresses those replies

Filter that isolates queries that never got an answer:
```
dns.flags.response == 0 and not dns.response_in
```

**Fix:** `Start-Service DNS` on DC01.

**Takeaway:** Scenarios 1 and 3 produce the **exact same error, Status = 1355**, but the fixes are on different machines. The packets show which one: the **wrong server answering "No such name"** points to the client's settings, while the **right server not answering** points to the server.

---

## Troubleshooting cheat sheet

| Symptom | Wireshark signature | Likely fix |
|---|---|---|
| Error 1355 / can't find the domain, but the DC pings by IP | `_msdcs` SRV queries go to a **non-DC** server → **No such name** | Point the client's DNS at the DC |
| "User name or password is incorrect" | **KRB5KDC_ERR_PREAUTH_FAILED** | Correct password, or reset and unlock the account |
| Error 1355 / "DNS request timed out" | Queries go to the **correct DC** with **no reply**, retrying with backoff | Check and restart the DNS service on the DC |

| Useful display filters | Shows |
|---|---|
| `dns` | All DNS |
| `kerberos` | Login and ticket traffic |
| `ldap \|\| cldap` | Directory queries and DC check-ins |
| `smb2` | File shares, Group Policy downloads |
| `dns.flags.response == 0 and not dns.response_in` | DNS questions that never got an answer |

---

## Problems I hit (and fixed)

**1. The client couldn't find the domain even though its DNS was set correctly.**
`Get-DnsClientServerAddress` showed DC01 for IPv4, but the virtual network also handed out an **IPv6 DNS server**: the host's link-local address, which I matched to the host's MAC address from `arp -a`. Windows asked that server first, and it didn't know `lab.local`. I disabled IPv6 on the lab client's adapter (`Disable-NetAdapterBinding -ComponentID ms_tcpip6`). In a real network, the better fix is to correct what the network advertises, not to turn off IPv6.

**2. Wireshark showed no traffic between the two VMs.**
Capturing on the host's virtual bridge only showed traffic to and from the host and the internet. VM-to-VM traffic only appeared when I captured on each VM's own virtual interface (`vmenet`). Capturing on several interfaces at once shows each packet twice (leaving one VM and arriving at the other), which shows up as duplicate packets and "Dup ACK" warnings.

---

## Next steps
- Alert on failed Kerberos pre-authentication (DC Event ID 4771) in Wazuh to detect password spraying
- Plant common AD misconfigurations (e.g., an account that doesn't require Kerberos pre-auth) and detect them on the wire and in logs
- Revisit clock-skew behavior: moving the client's clock 15 minutes ahead didn't produce the expected `KRB_AP_ERR_SKEW` error. Still investigating why.

*Capture files are not included in this repo because they contain account names and authentication data.*
