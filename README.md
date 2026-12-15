# Cyber Operator Proficiency: Socratic Scrimmage Pack

## Facilitator Quick-Start Guide
**Objective:** Maintain post-training technical fluency, CLI syntax recall, and analytical thinking in a "no-tech / no-range" environment.

**How to Lead a Session (10-Minute Prep):**
1. **Claim a Session** from the modules below.
2. **Build a 3-Slide Deck:**
   * **Slide 1 (The Artifact):** Paste the code snippet, log, or scenario in a large monospace font (minimum 20pt). Do not include the answers.
   * **Slide 2 (The Socratic Prompts):** Display the 3 prompts one at a time. Call on specific operators by name to walk through the logic.
   * **Slide 3 (Ground Truth & Debrief):** Reveal the answer key and ask: "What flag, Event ID, or forensic path from today had you forgotten since training?"
3. **The 20/80 Rule:** As the facilitator, you should only talk 20% of the time. Force the room to debate, dissect, and defend their technical conclusions.

---

## Module 1: Windows CLI and "Living off the Land" (LOTL)
*Focus: Preventing command-line syntax atrophy and mastering native OS binaries.*

### Session 1: Native Remote Execution and WMI
* **Slide Visual / Artifact:**
  ```cmd
  wmic /node:"192.168.1.50" process call create "cmd.exe /c net localgroup administrators > C:\Temp\admins.txt"
  ```
* **Socratic Prompts:**
  1. Walk through this command left-to-right. Why would an operator use "wmic" here instead of "PsExec"?
  2. What specific network ports must be open on "192.168.1.50" for this command to succeed, and what happens to the redirected output?
  3. On the remote target "192.168.1.50", what parent-child process relationship is created in the event logs?
* **Facilitator Ground Truth:**
  1. **Why WMI:** Executes reconnaissance remotely using native binaries without dropping a third-party executable to disk or installing a noisy Windows service (unlike PsExec, which drops PSEXESVC.exe and logs Event ID 7045).
  2. **Ports and Output:** Requires TCP Port 135 (RPC Endpoint Mapper) and high-range dynamic RPC ports (49152 to 65535). Note that "wmic process call create" is blind; stdout is not returned to the attacker's console, which is why the output is redirected to a local file to be retrieved later via SMB.
  3. **Process Tree:** WmiPrvSE.exe (running under NETWORK SERVICE or SYSTEM) spawns cmd.exe. Alerting on WmiPrvSE.exe spawning command interpreters (cmd.exe, powershell.exe) is a primary defender heuristic.

---

### Session 2: Scheduled Task Persistence and Masquerading
* **Slide Visual / Artifact:**
  ```cmd
  schtasks /create /tn "Microsoft\Windows\OneDrive\Standalone Update" /tr "C:\ProgramData\updater.bat" /sc onlogon /ru SYSTEM
  ```
* **Socratic Prompts:**
  1. Why did the operator choose that specific task name (/tn) and file path (/tr)?
  2. What is the operational impact of combining "/sc onlogon" with "/ru SYSTEM"?
  3. If you are performing dead-box disk forensics (no live OS), what two places on the file system/registry prove this task existed?
* **Facilitator Ground Truth:**
  1. **Masquerading:** The task blends into the legitimate Microsoft task library hierarchy. C:\ProgramData is hidden by default and is writable by standard, non-admin users.
  2. **Privilege and Trigger:** Every time any user logs into the host, updater.bat executes with NT AUTHORITY\SYSTEM privileges. (Note: Creating a task as SYSTEM requires local administrator rights initially).
  3. **Forensic Artifacts:**
     * **Disk:** XML task definition files located in C:\Windows\System32\Tasks\Microsoft\Windows\OneDrive\Standalone Update.
     * **Registry:** HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree and \Tasks.
     * **Logs:** Windows Security Event ID 4698 (Scheduled Task Created) and Microsoft-Windows-TaskScheduler/Operational Event ID 106.

---

## Module 2: Host Forensics and Event Log Triage
*Focus: Reconstructing attacker timelines from raw telemetry and disk artifacts.*

### Session 3: Windows Logon Type and Authentication Triage
* **Slide Visual / Artifact:**
  ```text
  Event ID: 4624 (An account was successfully logged on)
  Logon Type: 3
  Account Name: svc_sql_prod
  Workstation Name: WKSTN-HR-09
  Source Network Address: 10.20.4.115
  Authentication Package: NTLM
  ```
* **Socratic Prompts:**
  1. Differentiate Logon Type 3 from Type 2, Type 7, and Type 10.
  2. Look at the Account Name, Workstation Name, and Authentication Package. Name two major anomalies that indicate lateral movement.
  3. If an attacker performs a Pass-the-Hash (PtH) attack from a compromised host, what Logon Type is recorded on the source host versus the target host?
* **Facilitator Ground Truth:**
  1. **Logon Types:** Type 3 is a Network logon (accessing shared folders, printers, or IIS). Type 2 is Interactive (local keyboard/screen). Type 7 is Unlock (workstation unlocked). Type 10 is RemoteInteractive (RDP).
  2. **Anomalies:**
     * **Account/Host Mismatch:** A database service account (svc_sql_prod) should not be logging into an HR workstation (WKSTN-HR-09).
     * **NTLM Protocol:** In modern domains, Kerberos is the default. NTLM usage across internal subnets indicates either a legacy misconfiguration or an active Pass-the-Hash attack.
  3. **Pass-the-Hash:** On the target host, it shows as a Logon Type 3 (Network) using NTLM. On the source host, it typically generates a Logon Type 9 (NewCredentials) if using tools like Mimikatz or Impacket.

---

### Session 4: Execution Artifacts and File Deletion
* **Slide Visual / Artifact:**
  ```text
  Scenario: A host-based security alert fires on C:\Temp\mim.exe, but by the time you isolate the workstation, C:\Temp is empty.
  ```
* **Socratic Prompts:**
  1. Name three specific Windows artifacts on disk that prove "mim.exe" was executed, even after its deletion.
  2. How can you tell how many times the binary was executed and the exact last execution timestamp?
  3. Which artifact tells you if the binary was launched via the GUI (Explorer) versus the Command Line (CLI)?
* **Facilitator Ground Truth:**
  1. **Key Artifacts:** Prefetch, Shimcache (AppCompatCache), and Amcache.hve.
  2. **Execution Count and Time:** Prefetch files (C:\Windows\Prefetch\MIM.EXE-[HASH].pf) store the execution count and up to 8 last execution timestamps (on Windows 10/11).
  3. **GUI vs CLI:** UserAssist (Registry: NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist) tracks GUI-launched programs. If it ran via command line, it will not appear in UserAssist, but it will appear in Console Host history (ConsoleHost_history.txt) or Shimcache.

---

## Module 3: Active Directory and Privilege Escalation
*Focus: Attack path mapping, credential access mechanics, and Linux/Windows escalation.*

### Session 5: Unquoted Service Paths
* **Slide Visual / Artifact:**
  ```text
  Output of "sc qc VulnAppService":
  BINARY_PATH_NAME : C:\Program Files\Sub Folder\App Service\service.exe
  SERVICE_START_NAME : LocalSystem
  ```
* **Socratic Prompts:**
  1. Walk through the exact order Windows will search for an executable when starting this service.
  2. What second condition must exist on the file system for a low-privilege user to exploit this?
  3. Once exploited, what privilege level do you inherit, and how do you trigger the payload if you do not have permission to restart the service?
* **Facilitator Ground Truth:**
  1. **Search Order:** Windows reads space-delimited paths sequentially unless enclosed in quotation marks. It searches:
     * C:\Program.exe
     * C:\Program Files\Sub.exe
     * C:\Program Files\Sub Folder\App.exe
     * C:\Program Files\Sub Folder\App Service\service.exe
  2. **Permissions:** The low-privilege user must have write/modify permissions (check via "icacls") to one of the parent directories (like "C:\Program Files\Sub Folder\") to write their malicious "App.exe".
  3. **Trigger:** You inherit LocalSystem privileges. If the service start type is "AUTO_START", you can trigger execution by causing a system reboot if you cannot restart the service manually.

---

### Session 6: Linux SUID and GTFOBins
* **Slide Visual / Artifact:**
  ```text
  Output of "find / -perm -4000 2>/dev/null":
  /usr/bin/passwd
  /usr/bin/sudo
  /usr/bin/find
  /usr/bin/python3
  ```
* **Socratic Prompts:**
  1. What does "-perm -4000" filter for, and why is "2>/dev/null" appended?
  2. Which two binaries in that output list do not belong there by default, and why are they dangerous?
  3. How would an attacker use "/usr/bin/find" right now to elevate to root?
* **Facilitator Ground Truth:**
  1. **Command Syntax:** "-perm -4000" searches for files with the SUID (Set Owner User ID) bit set, meaning they execute with the privileges of the file owner (usually root). "2>/dev/null" redirects stderr to suppress access denied errors.
  2. **Anomalies:** "/usr/bin/find" and "/usr/bin/python3" are not supposed to have the SUID bit set. They are dangerous because they allow execution of arbitrary commands or code with root privileges.
  3. **Exploitation:** By executing: `find . -exec /bin/sh -p \; -quit`. The "-p" flag is critical on modern shells to preserve the effective user ID (euid) of root.

---

## Module 4: Network Triage and Detection Engineering
*Focus: Packet-level analysis, C2 hunting, and writing resilient detection logic.*

### Session 7: C2 Beaconing and DNS Triage
* **Slide Visual / Artifact:**
  ```text
  DNS Query Log Snippet:
  14:01:05 -> a8f9d01c.update.badcorp.com
  14:02:11 -> 99b1e44a.update.badcorp.com
  14:03:02 -> 7c3d110f.update.badcorp.com
  ```
* **Socratic Prompts:**
  1. What specific technique is being used here, and why is the subdomain changing on every query?
  2. Why aren't the timestamps exactly 60 seconds apart?
  3. How do you detect this in a SIEM without knowing that "badcorp.com" is malicious ahead of time?
* **Facilitator Ground Truth:**
  1. **DNS Tunneling / DNS C2:** The subdomain is hex-encoded data being exfiltrated or signaling a command. The subdomain changes constantly to bypass DNS caching on intermediate servers.
  2. **Jitter:** The Command and Control agent has a "jitter" percentage configured (e.g., 60-second sleep with 20% jitter) to randomize intervals, making simple static threshold alerts useless.
  3. **Behavioral Detection:** Look for high volume of unique subdomains queried per apex domain (high domain cardinality), calculate the Shannon Entropy (randomness) of subdomains, or alert on anomalous volumes of TXT/NULL DNS records.

---

### Session 8: Sigma Rule Hardening
* **Slide Visual / Artifact:**
  ```yaml
  detection:
    selection:
      TargetFilename: '*\mimikatz.exe'
    selection2:
      CommandLine: '*sekurlsa::logonpasswords*'
    condition: selection or selection2
  ```
* **Socratic Prompts:**
  1. Why is this detection rule fragile, and how can an operator bypass it in under 10 seconds?
  2. What is the actual, unalterable operating system behavior that occurs when "sekurlsa::logonpasswords" runs?
  3. How would you rewrite this detection using Sysmon Event IDs instead of filenames or string matching?
* **Facilitator Ground Truth:**
  1. **Bypasses:** Renaming the binary (e.g., "notmimi.exe") evades the first check. Running the command using alternative syntaxes or using LSASS memory dumps (e.g., via comsvcs.dll) evades the command-line string check.
  2. **OS Behavior:** The tool must open a process handle to lsass.exe (Local Security Authority Subsystem Service) to read its virtual memory space.
  3. **Resilient Detection:** Detect Sysmon Event ID 10 (Process Access) where the "TargetImage" is C:\Windows\System32\lsass.exe and the "GrantedAccess" mask contains the rights required for memory reading (specifically 0x1010 or 0x1410), particularly when initiated by unusual source images.
