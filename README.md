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

## Scenario B: Valid account abuse via sign-in pattern (T1078.004)

*Status: planned / not yet executed in this environment — steps below are the intended procedure.*

**1. Generate the activity.** From an InPrivate browser window, attempt sign-in to the Microsoft 365 sign-in page as the test account with an incorrect password 6–7 times, then sign in successfully — ideally from a different IP (VPN or mobile hotspot) for realism. Manual only; no credential-stuffing tools against Entra ID.

**2. Confirm log ingestion:**

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where UserPrincipalName =~ "lab.victim@yourtenant.onmicrosoft.com"
| project TimeGenerated, UserPrincipalName, ResultType, ResultDescription,
          IPAddress, Location, AppDisplayName, ClientAppUsed
| order by TimeGenerated desc
```

**3. Detection logic** — multiple failures followed by a success from the same IP:

```kql
let lookback = 1h;
let failThreshold = 5;
let fails = SigninLogs
    | where TimeGenerated > ago(lookback)
    | where ResultType == "50126"
    | summarize FailCount = count(), LastFail = max(TimeGenerated)
        by UserPrincipalName, IPAddress
    | where FailCount >= failThreshold;
SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0"
| join kind=inner fails on UserPrincipalName, IPAddress
| where TimeGenerated > LastFail
| project TimeGenerated, UserPrincipalName, IPAddress, Location, FailCount, AppDisplayName
```

**4. Analytics rule:** Scheduled, every 15 minutes, 1-hour lookback. Tactic: Initial Access, Technique T1078.004. Entity mapping: Account (`UserPrincipalName`), IP (`IPAddress`). Alert grouping: one incident per account.

**5. Response.** Work the resulting incident to closure: check other sign-ins for the account, review MFA status, check for new mailbox rules or app consents, revoke sessions / reset password / enforce MFA as needed, classify and close.

---

## Findings
- Low-severity signature detections (e.g. EICAR) do not always escalate to an alert/incident even when AV correctly identifies and blocks the file — an important distinction between *detection* and *alerting* when setting SOC expectations.
- Defender's built-in behavioral detection correctly identified and tagged the PowerShell download-and-execute pattern to T1059.001 without any custom logic.
- Independent KQL hunting and the built-in alert agreed exactly (1 matching event), increasing confidence in both.
- Scoping and persistence/network checks confirmed the test activity stayed fully contained — no spread, no persistence, no C2.

## False positives and tuning
Legitimate IT/admin scripting, software deployment tools, and some logon scripts use `-WindowStyle Hidden` or `-ExecutionPolicy Bypass` for benign reasons. In production, this detection rule should be tuned by excluding known-good signed deployment tools (filtering `InitiatingProcessFileName` for RMM/patch-management binaries) and by correlating `AccountName` against a list of expected automation accounts, rather than alerting on the command-line pattern alone.

## Cleanup
- Deleted `C:\test-MDATP-test\invoice.exe` from the Windows VM
- Disabled/removed the custom analytics rule created for this lab
- Reset test account (`test_env`) password
- Case closed with documented rationale (see Response actions)

## Lessons learned
Distinguishing "no alert" from "no detection" was the central troubleshooting thread in this lab. Confirming sensor health and raw telemetry first — before assuming a configuration or scope problem — avoided chasing the wrong fix, and is the same first step a real SOC triage would take when a detection doesn't fire as expected.

## Screenshots
See `/screenshots` — process tree and alert story, alert details with MITRE technique tag, Advanced Hunting query/results, detection rule creation, scoping query results, persistence/network check (0 results), case classification, and case closure with notes.

