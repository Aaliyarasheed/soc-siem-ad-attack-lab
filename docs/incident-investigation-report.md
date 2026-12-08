# SOC Incident Investigation Report — INC-2026-0412

> **Classification:** Lab Simulation / Blue-Team Portfolio Case Study  
> **Severity:** Critical (P1)  
> **Analyst:** Alia Rasheed  
> **Detection Stack:** Wazuh SIEM 4.x, Sysmon v15 (Schema 4.90), Windows Server 2022 Active Directory  
> **Simulation Framework:** Atomic Red Team (`T1059.001`, `T1087.002`, `T1558.003`, `T1003.001`)

---

## 1. Executive Summary

At **14:22 UTC**, custom Wazuh detection rules fired a **Level 15 Critical Multi-Stage Intrusion Alert (`Rule 100107`)** correlating suspicious endpoint activity on workstation `WS01.corp.local` (`10.10.20.20`) with anomalous Kerberos service ticket requests on Domain Controller `DC01.corp.local` (`10.10.20.10`).

Investigation confirmed a simulated adversary operating under compromised standard domain account `CORP\j.doe` executed a Base64-encoded PowerShell payload, enumerated Active Directory Service Principal Names (SPNs), requested a downgrade **RC4 (`0x17`) Kerberos TGS ticket** for privileged service account `svc_sql_backup` (**Kerberoasting**), and attempted to read `lsass.exe` memory via a binary staged in `C:\Users\Public\procdump64.exe`.

All four attack phases were detected in real time with **zero missed telemetry** and **< 4 seconds Mean Time to Detect (MTTD)**.

---

## 2. Attack Timeline & MITRE ATT&CK Mapping

| Timestamp (UTC) | Host | Observed Activity | Event Source | Custom Rule | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `14:22:10` | `WS01.corp.local` | `cmd.exe` spawned hidden Base64-encoded `powershell.exe` | Sysmon Event ID `1` | `100101` (Lvl 10) | `T1059.001` PowerShell, `T1027` Obfuscation |
| `14:22:34` | `WS01.corp.local` | Executed `nltest /domain_trusts` and `setspn -T corp.local -Q */*` | Sysmon Event ID `1` | `100106` (Lvl 8) | `T1087.002` Domain Account Discovery |
| `14:23:04` | `DC01.corp.local` | `j.doe@CORP.LOCAL` requested RC4 (`0x17`) TGS for `svc_sql_backup` | Windows Security `4769` | `100104` (Lvl 12) | `T1558.003` Kerberoasting |
| `14:24:19` | `WS01.corp.local` | `C:\Users\Public\procdump64.exe` accessed `lsass.exe` (`0x1010`) | Sysmon Event ID `10` | `100103` (Lvl 14) | `T1003.001` LSASS Memory |
| `14:24:20` | `SIEM01.soc.local` | Correlated PowerShell + Credential Access chain from `10.10.20.20` | Wazuh Correlation | `100107` (Lvl 15) | `TA0002` -> `TA0006` |

---

## 3. Forensic Evidence & Custom Rule Breakdown

### Phase 1 — Encoded PowerShell Execution (`T1059.001`)

#### Raw Sysmon Event ID 1 Telemetry (`telemetry/sample-logs/sysmon-encoded-powershell.json`)
```json
{
  "computer": "WS01.corp.local",
  "eventID": "1",
  "user": "CORP\\j.doe",
  "parentImage": "C:\\Windows\\System32\\cmd.exe",
  "parentCommandLine": "cmd.exe /c update_check.bat",
  "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "commandLine": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAEEAdABvAG0AaQBjAFIAZQBkAFQAZQBhAG0ALQBTAE8AQwAtAEwAYQBiAC0AVABlAGwAZQBtAGUAdAByAHkALQBDAGgAZQBjAGsAIgA7ACAAdwBoAG8AYQBtAGkAIAAvAGEAbABsAA=="
}
```

#### Decoded Payload (UTF-16LE Base64)
```powershell
Write-Output "AtomicRedTeam-SOC-Lab-Telemetry-Check"; whoami /all
```

#### Why Rule `100101` Caught It
- Built on parent Sysmon process-creation rule `61603`.
- Matched `win.eventdata.image` ending in `powershell.exe` AND PCRE2 regex `\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}`.
- **Why this avoids false positives:** Requiring at least 20 Base64 characters following an encoding flag filters out benign short switches while catching obfuscated payloads.

---

### Phase 2 — Kerberoasting Attack (`T1558.003`)

#### Raw Windows Security Event ID 4769 Telemetry (`telemetry/sample-logs/windows-4769-kerberoasting.json`)
```json
{
  "computer": "DC01.corp.local",
  "eventID": "4769",
  "targetUserName": "j.doe@CORP.LOCAL",
  "serviceName": "svc_sql_backup",
  "ticketEncryptionType": "0x17",
  "ipAddress": "::ffff:10.10.20.20",
  "status": "0x0"
}
```

#### Why Rule `100104` Caught It
- Modern Windows Server 2022 environments default to **AES-256 (`0x12`)** Kerberos encryption.
- Attackers performing Kerberoasting deliberately request **RC4-HMAC (`0x17`)** tickets because RC4 hashes crack orders of magnitude faster offline in Hashcat (`-m 13100`).
- Rule `100104` inspects Event `4769` with `ticketEncryptionType = 0x17` while excluding machine accounts (`$`), `krbtgt`, and `kadmin` to eliminate routine Active Directory noise.

---

### Phase 3 — LSASS Credential Dumping Attempt (`T1003.001`)

#### Raw Sysmon Event ID 10 Telemetry (`telemetry/sample-logs/sysmon-lsass-access.json`)
```json
{
  "computer": "WS01.corp.local",
  "eventID": "10",
  "sourceImage": "C:\\Users\\Public\\procdump64.exe",
  "targetImage": "C:\\Windows\\system32\\lsass.exe",
  "grantedAccess": "0x1010",
  "sourceUser": "CORP\\j.doe"
}
```

#### Why Rule `100103` Caught It
- Hardened `sysmon-config.xml` captures all `ProcessAccess` events targeting `lsass.exe` while excluding legitimate OS/AV processes (`csrss.exe`, `MsMpEng.exe`, `wininit.exe`).
- Access mask `0x1010` (`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`) requested by an untrusted binary in `C:\Users\Public\` is a textbook signature of credential dumping.

---

## 4. Containment, Eradication & Hardening Recommendations

1. **Immediate Containment**
   - Isolate `WS01.corp.local` at the network switch / firewall layer (or trigger Wazuh Active Response host isolation).
   - Disable compromised account `CORP\j.doe` and revoke active Kerberos TGTs.
   - Rotate the password for targeted service account `svc_sql_backup` (twice if KRBTGT compromise is suspected).
2. **Active Directory Hardening**
   - Migrate `svc_sql_backup` to a **Group Managed Service Account (gMSA)** with automatic 120-character password rotation to neutralize Kerberoasting.
   - Enforce **AES-256-only Kerberos encryption** via Group Policy and disable RC4 (`0x17`).
   - Enable **Credential Guard** and **Protected Process Light (RunAsPPL)** on `lsass.exe` to block user-mode memory reads.
3. **Detection Engineering Improvements**
   - Add Sigma-to-Wazuh CI validation (`tests/validate_rules.py`) before deploying rule changes.
   - Integrate Wazuh Active Response to automatically quarantine binaries executed from `C:\Users\Public\`.
