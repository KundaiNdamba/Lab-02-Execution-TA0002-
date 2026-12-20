# Lab 02: Execution (TA0002)

## Objective
Simulate two distinct execution techniques, then detect, investigate, and build custom detection rules for both using Microsoft Defender for Endpoint and Advanced Hunting.

## MITRE ATT&CK Mapping
- **TA0002 – Execution**
- **T1059.005** – Command and Scripting Interpreter: Visual Basic (Office macro)
- **T1204.002** – User Execution: Malicious File
- **T1053.005** – Scheduled Task/Job: Scheduled Task

## Environment
- VMware Workstation host
- Windows 10 22H2 VM, onboarded to Defender for Endpoint
- Microsoft 365 E5 tenant with Microsoft Word installed, default macro security settings (not deliberately weakened)
- Sentinel workspace (`la-soc-lab`)
- Dedicated least-privilege test account (`test_env`)

---

## Scenario A: Macro execution (T1059.005 / T1204.002)

### Setup
Built a macro-enabled Word document (`.docm`) with an `AutoOpen` macro — the same mechanism real phishing macros use to execute on document open without further user action:

```vb
Sub AutoOpen()
    Shell "calc.exe", vbNormalFocus
End Sub
```

`calc.exe` was used as a harmless stand-in payload. The document was closed and reopened, enabling content when prompted — this click stands in for the social-engineering step in a real phishing scenario (the "user execution" half of T1204.002).

### Investigation

**1. Broad hunting query** — all processes spawned by Office applications in the last hour:

```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("winword.exe")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName
```

Returned 6 events — mostly background Copilot/`ai.exe` activity triggered by Word's own startup, plus one clearly anomalous result: **`calc.exe` launched with `winword.exe` as the initiating process**, under the `test_env` account.

**2. Process tree confirmation.** Inspected the record directly: process tree shows `winword.exe → calc.exe`, confirming the parent-child relationship — Word spawning any child process at all is the actual anomaly here, not the specific payload.

**3. Narrowed detection query**, filtering to the pattern that matters (Office apps spawning scripting interpreters or unexpected binaries):

```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "calc.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

1 matching event — isolates the macro-triggered launch cleanly from the surrounding noise.

**4. Custom detection rule.** Built and submitted as a standing rule rather than a one-off query:

- **Rule name:** Suspicious Process Execution
- **Rule description:** Detects any suspicious processes spawned by Office apps
- **Alert title:** Suspicious Office Execution
- **Frequency:** Continuous (NRT) — no lookback period, evaluated as events arrive
- **Tactic/Technique:** Execution, T1059.005 / T1204.002

This is a well-established, high-value detection pattern in practice: Office applications should essentially never spawn a scripting interpreter or unrelated binary during normal use, which keeps the false-positive surface low.

### Result: automated response (Attack Disruption)
The custom rule did not just generate an alert — it triggered Microsoft Defender's **Attack Disruption** capability, which automatically isolated the affected device as a containment action.

- **Incident:** "Multi-asset attack involving compromised device triggered by custom detection (attack disruption)"
- **Severity:** Medium | **Status:** New
- **Device:** `desktop-8rb40k5` — automatically isolated
- **MITRE techniques auto-tagged by Defender:** T1059.005 (Visual Basic), T1204 (User Execution), T1059 (Command and Scripting Interpreter), TA0002 (Execution)

This confirms the custom detection rule was treated as high-confidence enough for Defender to take automated protective action rather than rely solely on manual analyst response — a meaningfully stronger outcome than a standard alert, and worth calling out as a deliberate result of rule design (Continuous/NRT frequency, tight scope on Office→interpreter child processes) rather than a fluke.

**Follow-up investigation performed:**
1. Confirmed the isolation in the attack graph and incident details
2. Reviewed the single active alert ("Suspicious Office Execution") tied to the incident
3. Un-isolated the device once the finding was confirmed benign (test activity)
4. Classified and closed the incident with notes referencing the controlled nature of the test

---

## Scenario B: Scheduled task execution (T1053.005)

### Setup
Created a scheduled task under the test user context (not admin, to keep the simulation realistic and least-privilege), disguised with an innocuous name mimicking a legitimate update process:

```powershell
schtasks /create /tn "UpdateCheckHelper" /tr "powershell.exe -WindowStyle Hidden -Command Write-Output 'lab-test'" /sc once /st 00:00 /f
schtasks /run /tn "UpdateCheckHelper"
```

The `UpdateCheckHelper` name mirrors how real attackers disguise scheduled tasks as routine system processes to evade casual review — worth noting since the task name itself, not just its action, is part of what a real analyst would flag.

### Investigation

**1. Hunting query** — scheduled-task-initiated PowerShell execution via `svchost.exe`:

```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName =~ "svchost.exe"
| where FileName =~ "powershell.exe"
| where InitiatingProcessCommandLine has "Schedule"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

1 matching event: `powershell.exe -WindowStyle Hidden -Command Write-Output "lab-test"`, initiated via the Task Scheduler service (`svchost.exe`), under `test_env`.

**2. Custom detection rule:**

- **Rule name:** Scheduled Task Detected
- **Rule description:** Detects scheduled tasks executed in the PowerShell command line
- **Alert title:** Scheduled Task Created
- **Frequency:** Continuous (NRT)
- **Severity:** Medium
- **Tactic/Technique:** Execution, T1053.005

---

## Findings
- The custom detection rule for Scenario A triggered Defender's **Attack Disruption** feature, automatically isolating the device — demonstrating that well-scoped custom rules can drive automated response, not just alerting.
- Office macro execution left a clean, isolatable signal once filtered: of 6 raw Word-initiated events, only 1 matched the suspicious-child-process pattern — the rest were ordinary Copilot/AI background activity, underscoring the value of a narrowed query over trusting a broad one at face value.
- Scheduled task execution via `svchost.exe` was the key pivot for detection — the task name alone (`UpdateCheckHelper`) would not have been suspicious without correlating the actual command line it ran.
- Both scenarios were built as standing custom detection rules (Continuous/NRT) rather than one-off hunting queries, so they'll fire on any future occurrence rather than requiring a manual re-run.
- Scheduled task execution (T1053.005) is a reminder that real techniques often map to more than one tactic — this same task could equally be documented under Persistence (TA0003), since a scheduled task is also a persistence mechanism. Flagged here for the next lab.

## False positives and tuning
- **Scenario A:** Legitimate Office-based automation (VBA-driven reporting tools, mail-merge scripts, some helpdesk macros) can spawn child processes for valid business reasons. Tuning should exclude known signed internal macro tools and correlate against a list of documents/templates approved for macro use.
- **Scenario B:** Many legitimate scheduled tasks run PowerShell (software updaters, backup scripts, monitoring agents). Tuning should correlate task names/publishers against an approved list and deprioritize tasks created by trusted management tools (SCCM, Intune, RMM agents) rather than alerting on the command-line pattern alone.

## Cleanup
- Deleted the macro-enabled `.docm` test document
- Removed the scheduled task: `schtasks /delete /tn "UpdateCheckHelper" /f`
- Disabled/removed both custom detection rules after lab completion (or left disabled, per repo policy)

## Lessons learned
Filtering noisy, legitimate background activity (Copilot/AI helper processes under Word) out of a broad hunting query before trusting the result mattered as much as writing the detection logic itself — a wide net surfaces real findings alongside noise, and distinguishing the two is the actual analyst skill being demonstrated.

## Screenshots
See `/screenshots`:
- `01-winword-child-processes-broad-query.png` — unfiltered hunt on all Word-initiated processes
- `02-process-tree-winword-calc.png` — confirmed parent-child relationship and account context
- `03-hunting-query-office-child-process-match.png` — narrowed query isolating the suspicious event
- `04-detection-rule-office-execution-review.png` — Scenario A custom detection rule, review and create
- `05-hunting-query-scheduled-task-execution.png` — scheduled task → PowerShell execution hunt
- `06-detection-rule-scheduled-task-review.png` — Scenario B custom detection rule, review and create
- `07-attack-disruption-incident-graph.png` — incident triggered by the custom rule, device auto-isolated via Attack Disruption
