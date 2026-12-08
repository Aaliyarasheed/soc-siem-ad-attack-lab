# Home Lab SOC with SIEM & Active Directory Attack Simulation

A blue-team detection engineering lab demonstrating end-to-end enterprise telemetry collection, adversary emulation with **Atomic Red Team**, custom **Wazuh SIEM** and **Elastic KQL** detection engineering, and structured **MITRE ATT&CK** incident investigation.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph CorpNet["Corporate VLAN (10.10.20.0/24)"]
        DC01["DC01.corp.local\nWindows Server 2022\nActive Directory + DNS\n10.10.20.10"]
        WS01["WS01.corp.local\nWindows 11 Enterprise\nSysmon + Wazuh Agent\nAtomic Red Team\n10.10.20.20"]
    end

    subgraph SecNet["SOC Management VLAN (10.10.30.0/24)"]
        SIEM["SIEM01.soc.local\nUbuntu 24.04 LTS\nWazuh Manager + Indexer + Dashboard\n10.10.30.10"]
    end

    WS01 -- "LDAP / Kerberos / SMB\n(Simulated AD Attacks)" --> DC01
    WS01 -- "TLS 1514/TCP\nSysmon + Security + PS Logs" --> SIEM
    DC01 -- "TLS 1514/TCP\nAD Security 4769 / 4624 Logs" --> SIEM
```

### Lab Topology

| Hostname | Role | OS | IP Address | Key Security Components |
| :--- | :--- | :--- | :--- | :--- |
| `DC01.corp.local` | Active Directory Domain Controller | Windows Server 2022 | `10.10.20.10` | AD DS, DNS, Advanced Audit Policy, Wazuh Agent |
| `WS01.corp.local` | Corporate Endpoint / Attack Host | Windows 11 Enterprise | `10.10.20.20` | Hardened Sysmon v15, Wazuh Agent, Atomic Red Team |
| `SIEM01.soc.local` | SIEM & Detection Engine | Ubuntu Server 24.04 LTS | `10.10.30.10` | Wazuh 4.x Manager, Indexer, OpenSearch Dashboard |

---

## Repository Structure

```text
soc-siem-ad-attack-lab/
├── configs/
│   ├── sysmon/
│   │   └── sysmon-config.xml               # Hardened Sysmon telemetry configuration
│   ├── wazuh/
│   │   ├── local_rules.xml                 # Custom Wazuh XML detection rules (100101–100107)
│   │   └── ossec-agent-windows.conf        # Windows eventchannel forwarding config
│   └── elastic/
│       └── kql-detection-rules.md          # Equivalent Elastic Security KQL/EQL rules
├── dashboards/
│   └── wazuh-soc-executive-dashboard.json  # Executive SOC incident dashboard definition
├── docs/
│   └── incident-investigation-report.md    # Full MITRE ATT&CK Incident Write-Up (LinkedIn Highlight)
├── scripts/
│   ├── setup/
│   │   └── Deploy-SysmonAndAgent.ps1       # Automated Sysmon + Audit Policy hardening
│   └── attack-simulation/
│       └── Run-AtomicSimulations.ps1       # Controlled Atomic Red Team adversary emulation
├── telemetry/
│   └── sample-logs/
│       ├── sysmon-encoded-powershell.json  # Raw Sysmon Event ID 1 telemetry
│       ├── windows-4769-kerberoasting.json # Raw Windows Security Event ID 4769 telemetry
│       └── sysmon-lsass-access.json        # Raw Sysmon Event ID 10 telemetry
└── tests/
    └── validate_rules.py                   # Automated XML/rule & telemetry detection test suite
```

---

## MITRE ATT&CK Detection Coverage

| Rule ID | Detection Name | MITRE ATT&CK Technique | Log Source | Severity |
| :--- | :--- | :--- | :--- | :--- |
| `100101` | Suspicious Encoded PowerShell Execution | `T1059.001` PowerShell | Sysmon Event ID 1 | High (Level 10) |
| `100102` | PowerShell Download Cradle (`IEX`/`Net.WebClient`) | `T1059.001`, `T1105` | Sysmon Event ID 1 | High (Level 12) |
| `100103` | LSASS Process Memory Access (`0x1010`/`0x1410`) | `T1003.001` LSASS Memory | Sysmon Event ID 10 | Critical (Level 14) |
| `100104` | Kerberoasting — RC4 (`0x17`) Service Ticket Request | `T1558.003` Kerberoasting | Windows Security `4769` | High (Level 12) |
| `100105` | Pass-the-Hash — NTLM Type 3 Logon Anomaly | `T1550.002` Pass the Hash | Windows Security `4624` | High (Level 11) |
| `100106` | Active Directory Domain Reconnaissance | `T1087.002` Domain Account | Sysmon Event ID 1 | Medium (Level 8) |
| `100107` | Correlated Multi-Stage AD Intrusion Chain | `TA0006`, `TA0007` | Wazuh Correlation | Critical (Level 15) |

---

## Quick Start

### 1. Provision the Virtualized Lab
1. Create an isolated Host-Only / Internal Network (`10.10.20.0/24`) in **VirtualBox** or **Proxmox**.
2. Deploy **Windows Server 2022** (`DC01`) promoted as `corp.local` with a kerberoastable test service account (`svc_sql_backup` with SPN `MSSQLSvc/DC01.corp.local:1433`).
3. Join **Windows 11** (`WS01`) to `corp.local`.
4. Deploy **Wazuh All-in-One** on Ubuntu Server (`SIEM01`).

### 2. Harden Endpoint Telemetry
Run on `WS01` and `DC01` from an elevated PowerShell prompt:
```powershell
.\scripts\setup\Deploy-SysmonAndAgent.ps1 -SysmonConfigPath .\configs\sysmon\sysmon-config.xml
```

### 3. Deploy Custom Detection Rules
Copy [`configs/wazuh/local_rules.xml`](configs/wazuh/local_rules.xml) to `/var/ossec/etc/rules/local_rules.xml` on `SIEM01` and restart the manager:
```bash
sudo cp configs/wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-logtest -t
sudo systemctl restart wazuh-manager
```

### 4. Execute Adversary Emulation (Lab Only)
```powershell
.\scripts\attack-simulation\Run-AtomicSimulations.ps1 -ConfirmLabEnvironment
```

### 5. Validate Rules & Telemetry Locally
Run the automated verification suite (requires Python 3.9+):
```bash
python tests/validate_rules.py
```

---

## Featured Incident Investigation Write-Up (LinkedIn Highlight)

Read the complete SOC analyst investigation report in **[`docs/incident-investigation-report.md`](docs/incident-investigation-report.md)**, which walks through:
- Full attack timeline from initial encoded PowerShell execution to Kerberoasting and LSASS credential access
- Raw Sysmon XML/JSON and Windows Event 4769 artifacts
- Exact Wazuh rule evaluation logic and MITRE ATT&CK mapping
- Containment, eradication, and hardening recommendations

---

## Disclaimer
All attack simulations and tooling in this repository are strictly for **authorized blue-team training and isolated home lab testing**. Never execute Atomic Red Team tests against production or unauthorized environments.
