# Lab 01: Initial Access (TA0001)

## Objective
Simulate behavior consistent with the initial-access phase of an intrusion (malicious script execution following a phishing-style download, and anomalous cloud sign-in activity), then detect, investigate, and respond to both using Microsoft Sentinel and Defender for Endpoint.

**Note on scope:** Reconnaissance (TA0043) and Resource Development (TA0042) precede Initial Access in the MITRE matrix but are numbered higher. This lab series starts at TA0001 because those two earlier tactics happen largely outside SOC-visible telemetry (attacker infrastructure setup, OSINT, etc.) and are a deliberate scoping choice rather than an oversight.

## MITRE ATT&CK Mapping
- **TA0001 – Initial Access**
- **T1059.001** – Command and Scripting Interpreter: PowerShell (confirmed by Defender's own technique tag on the alert)
- **T1105** – Ingress Tool Transfer (the `DownloadFile` call)
- **T1078.004** – Valid Accounts: Cloud Accounts (Scenario B)

## Environment
- VMware Workstation host, 16 GB RAM
- Kali Linux VM + Windows 10 22H2 VM, isolated network segment
- Microsoft 365 E5 tenant, Defender for Endpoint onboarded, Sentinel workspace (`la-soc-lab`) with Entra ID + Defender XDR connectors
- Dedicated least-privilege test account (`test_env` / `lab.victim`)

---

## Scenario A: Suspicious PowerShell download-and-execute

### Initial attempt — EICAR over HTTP (negative result, documented)
First attempt served an EICAR test file from a local Python HTTP server and browsed to it from the Windows VM. This generated local antivirus telemetry but **no alert or incident**. Root cause: EICAR is a low-severity signature-only detection; Defender's cloud/behavioral alerting pipeline doesn't escalate it to an alert by design. This confirmed the sensor and AV engine were healthy — the gap was in alert *severity*, not visibility. (Device timeline and raw telemetry were confirmed present via Advanced Hunting before moving to a different test method.)

### Working test — PowerShell/WebClient download-and-execute
Used Microsoft's documented Defender for Endpoint detection test, which simulates a download-and-execute chain:

```powershell
powershell.exe -NoExit -ExecutionPolicy Bypass -WindowStyle Hidden $ErrorActionPreference = 'silentlycontinue';(New-Object System.Net.WebClient).DownloadFile('http://127.0.0.1/1.exe', 'C:\test-MDATP-test\invoice.exe');Start-Process 'C:\test-MDATP-test\invoice.exe'
```

This generated a real alert: **"[Test Alert] Suspicious Powershell commandline"** — informational severity, detected via behavioral analysis, correctly tagged with MITRE technique **T1059.001**.

### Investigation

**1. Triage.** Process tree confirmed lineage `userinit.exe → explorer.exe → cmd.exe → powershell.exe`, executed under the test user context (`test_env`), not SYSTEM.

**2. Technique confirmation.** Alert details showed Detection source: EDR, Detection technology: Behavior, MITRE technique **T1059.001** pre-tagged by Defender — no custom mapping required.

**3. File reputation check.** Image file SHA1 `801262e122db6a2e758962896f260b55bbd0136a`, VirusTotal detection ratio **0/69**. Expected for a benign test binary; documented here explicitly so it reads as a confirmed-benign check rather than an overlooked red flag.

**4. Independent hunting query** (Advanced Hunting, not relying solely on the built-in alert):

```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName == "powershell.exe"
| where ProcessCommandLine has "DownloadFile" and ProcessCommandLine has "WebClient"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessParentFileName
```

Returned the same single event — independent confirmation of the built-in alert.

**5. Scoping.** Reviewed every process event on the host in the ±10 minute window around the alert, to check whether the activity spread or chained into anything else:

```kql
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-18T15:01:00Z) .. datetime(2026-12-18T15:21:00Z))
| where DeviceName == "desktop-8rb40k5"
| project Timestamp, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName
| order by Timestamp asc
```

29 events returned, all ordinary OS/background activity (Microsoft Edge Update, Copilot setup, `rundll32.exe`, `TrustedInstaller.exe` servicing, etc.) — nothing attributable to the test payload beyond the expected `invoice.exe` launch.

**6. Persistence and lateral-movement check:**

```kql
DeviceRegistryEvents
| where Timestamp > ago(1h)
| where DeviceName == "desktop-8rb40k5"
| where RegistryKey has_any ("Run", "RunOnce")

DeviceNetworkEvents
| where Timestamp > ago(1h)
| where DeviceName == "desktop-8rb40k5"
| where RemoteIP != "127.0.0.1"
```

**0 results for both.** No Run-key persistence, no outbound connections beyond loopback. Confirms the test activity stayed fully contained.

**7. Custom detection rule.** Promoted the hunting query from step 4 (generalized to catch broader variants) into a saved detection rule, rather than relying solely on the built-in Microsoft test alert:

```kql
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| where ProcessCommandLine has_any ("DownloadFile", "DownloadString", "WebClient", "Invoke-WebRequest", "IEX")
| where ProcessCommandLine has_any ("-WindowStyle Hidden", "-ExecutionPolicy Bypass", "-NoExit")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessAccountName
```

- Rule type: Scheduled
- Frequency: every 15 minutes, lookback 1 hour
- Tactic: Initial Access | Technique: T1059.001
- Entity mapping: Device (`DeviceName`), Account (`AccountName`)

### Response actions
- Reviewed case artifacts: 1 alert, 2 assets, 2 evidence items, 5 activities
- Classified the case as **True Positive – Other** (the detection logic worked correctly — it identified real suspicious behavior that happened to be a controlled test, not a false alarm)
- Added closing notes documenting the investigation: process lineage verified (userinit → explorer → cmd → powershell), 20-minute scoping window checked for lateral activity, no persistence or outbound C2 found, no remediation required beyond test file cleanup
- Status set to **Closed**, severity confirmed as Informational

---
