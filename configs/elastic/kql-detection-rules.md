# Equivalent Elastic Security (KQL / EQL) Detection Rules

To demonstrate SIEM portability beyond Wazuh, below are the equivalent **Elastic Security** KQL and EQL detection queries corresponding to rules `100101`–`100107`.

---

## 1. Encoded PowerShell Execution (`T1059.001`)
```kql
event.code: "1" and
process.name: ("powershell.exe" or "pwsh.exe") and
process.command_line: (*-enc* or *-EncodedCommand* or *-ec*)
```

## 2. Kerberoasting — RC4 (`0x17`) Service Ticket Request (`T1558.003`)
```kql
event.code: "4769" and
winlog.event_data.TicketEncryptionType: "0x17" and
not winlog.event_data.ServiceName: ("krbtgt" or *$)
```

## 3. LSASS Credential Dumping Access (`T1003.001`)
```kql
event.code: "10" and
winlog.event_data.TargetImage: "*\\lsass.exe" and
winlog.event_data.GrantedAccess: ("0x1010" or "0x1410" or "0x1438" or "0x143a" or "0x1fffff") and
not winlog.event_data.SourceImage: ("*\\MsMpEng.exe" or "*\\csrss.exe" or "*\\wininit.exe")
```

## 4. Pass-the-Hash — NTLM Type 3/9 Logon Anomaly (`T1550.002`)
```kql
event.code: "4624" and
winlog.event_data.LogonType: ("3" or "9") and
winlog.event_data.AuthenticationPackageName: "NTLM" and
winlog.event_data.KeyLength: "0" and
not winlog.event_data.TargetUserName: ("ANONYMOUS LOGON" or *$)
```

## 5. Multi-Stage Intrusion Chain (Elastic EQL Sequence)
```eql
sequence by host.name with maxspan=5m
  [process where event.code == "1" and
    process.name : ("powershell.exe", "pwsh.exe") and
    process.command_line : ("*-enc*", "*-EncodedCommand*", "*IEX*")]
  [any where (event.code == "4769" and winlog.event_data.TicketEncryptionType == "0x17") or
             (event.code == "10" and winlog.event_data.TargetImage : "*\\lsass.exe")]
```
