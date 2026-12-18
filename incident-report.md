SOC Investigation Report 1

Potential Unauthorized Remote Desktop Access – WORKSTATION-01
Case Reference:         SOC-CASE-001
Alert Name:             KCD – Identity – Potential RDP Login Detected
Source:                 Splunk
Original Severity:      Medium
Investigation Status:   Completed – Authorization Unverified
Incident Date:          December 13, 2026
Time Standard:          UTC  

Anonymization Notice:   IP addresses, hostnames, usernames, and other identifying details have been replaced with fictional placeholders for privacy. These placeholders do not represent actual 
indicators of compromise (IOCs).

1. Executive Summary
On December 13, 2026, a security alert was generated for a successful RemoteInteractive logon (Windows Event ID 4624, Logon Type 10) involving the ADMIN_USER account on the WORKSTATION-01 endpoint.
The original alert identified the source IP address 203.0.113.10. Splunk confirmed a corresponding Type 10 logon at approximately 11:23:54 UTC. The alert itself was raised at 12:00 UTC.

Further investigation identified a subsequent RemoteInteractive logon using the PRIVILEGED_USER account from the same source IP address. Process execution telemetry associated with that session
showed the execution of patched.exe and NLBrute.exe. The patched.exe command lines referenced username, password, and target lists. Sysmon network telemetry also recorded a substantial volume of 
outbound TCP connection events initiated by this process against numerous destination IP addresses.
The endpoint subsequently experienced a restart. The available evidence also showed RDP session disconnection and reconnection activity associated with the PRIVILEGED_USER session.
A separate source IP, 198.51.100.20, generated repeated failed network logon attempts against the TEST_USER and ADMIN_USER accounts. No successful logon from this supplementary source 
IP was identified in the selected full-day Security log search.
The investigation establishes suspicious remote access and process/network activity. However, the available evidence does not establish whether the initial remote access was authorized, 
who operated the sessions, or whether the attempted connections to external systems were successful.

Overall assessment: The observed activity is consistent with potentially unauthorized remote access followed by automated authentication-testing or scanning activity. Authorization remains unverified.

2. Investigation Objectives
The investigation aimed to:
1. Validate the original RDP-related alert.
2. Identify the accounts and source IP addresses involved.
3. Examine successful and failed authentication activity.
4. Correlate authentication events with Windows and Sysmon telemetry.
5. Identify suspicious process execution and associated network activity.
6. Establish the endpoint's relevant session and restart timeline.
7. Determine what can and cannot be concluded from the available evidence.

3. 5W1H Analysis
WHO – Who was involved?
The affected endpoint was WORKSTATION-01.example.local.

The observed accounts included:
- ADMIN_USER – involved in the initial successful RemoteInteractive logon.
- PRIVILEGED_USER – involved in a subsequent successful RemoteInteractive logon from the same source IP.
- TEST_USER and ADMIN_USER – targeted by failed authentication attempts originating from a separate source IP.
The primary source IP was 203.0.113.10, associated with the initial ADMIN_USER and subsequent PRIVILEGED_USER remote sessions.
The supplementary source IP was 198.51.100.20, associated with repeated failed authentication attempts.
The available telemetry does not identify the human operator behind these accounts or establish whether the access originated from an approved ADMIN_USER, contractor, VPN, or other authorized service.

WHAT – What happened?
A successful RemoteInteractive authentication event was recorded for the ADMIN_USER account.
Further investigation identified another successful RemoteInteractive logon using the PRIVILEGED_USER account from the same source IP.
During the PRIVILEGED_USER session, Sysmon recorded execution of patched.exe with command-line arguments referencing username, password, and target lists. The same process was associated with a 
large volume of outbound TCP connection events to numerous destination IP addresses.
The investigation also identified execution of NLBrute.exe during the PRIVILEGED_USER session.
The endpoint subsequently underwent a restart, and RDP session disconnection and reconnection events were recorded for the PRIVILEGED_USER session.
Separately, another source IP generated repeated failed network authentication attempts against two account names.

WHEN – When did it happen?
All timestamps below are in UTC on December 13, 2026.
Time	Observed activity
11:23:45	Administrator Type 3 successful logon
11:23:50	Additional ADMIN_USER Type 3 successful logon record
11:23:54	Administrator Type 10 RemoteInteractive logon
11:24:51	shutdown.exe -unexpected process execution
11:55:50	Windows Event ID 1074 recorded a restart initiated by shutdown.exe on behalf of ADMIN_USER
11:55:52	Event ID 4647 recorded user-initiated logoff for the ADMIN_USER session
11:56:10–11:56:30	Windows shutdown and startup-related events recorded
12:13:33–12:13:40	Successful PRIVILEGED_USER Type 3 and Type 10 logon records
12:18:46	cmd.exe executed during the PRIVILEGED_USER session
12:19:07 onward	Multiple executions of patched.exe
13:37:29	NLBrute.exe execution recorded
13:38:58	Root RDP session disconnected
13:49:18	Root RDP session reconnected
The original alert was raised at 12:00 UTC. Its event time was displayed as 11:23 UTC, which aligns with the Splunk Event ID 4624 record at 11:23:54 UTC.

WHERE – Where did it happen?
The activity was observed on the Windows endpoint:

WORKSTATION-01.example.local
The primary source IP was:
203.0.113.10

Threat-intelligence lookups provided the following information:
- VirusTotal: 0 of 92 security vendors flagged the IP.
- GreyNoise: Classified the IP as suspicious.
- AbuseIPDB: 0% abuse confidence and no reported abuse in the lookup.
- ASN: AS-REDACTED.
- Provider: DATA-CENTER-PROVIDER.
- Usage type: Data Center / Web Hosting / Transit.
- Reported location: REPORTED-LOCATION-REDACTED.
These results are mixed and do not establish whether the source was legitimate or malicious.

The supplementary failed authentication activity originated from 198.51.100.20.
WHY – Why did it happen?
The exact motivation and purpose of the activity cannot be established from the available logs.
However, the execution of patched.exe with username, password, and target list arguments, together with its extensive outbound connection activity, is consistent with automated authentication 
testing or remote-service scanning.
The execution of NLBrute.exe during the same PRIVILEGED_USER session adds further concern.
The possibility of unauthorized access must be considered, but the investigation cannot definitively establish the operator's intent or confirm that the initial access was malicious.

HOW – How did it happen?
The available evidence indicates the following sequence:
1. A successful ADMIN_USER RemoteInteractive logon was recorded from 203.0.113.10.
2. Additional ADMIN_USER network logon records were observed from the same IP.
3. The ADMIN_USER session was followed by process activity and a subsequent endpoint restart.
4. After the restart, a successful PRIVILEGED_USER RemoteInteractive logon was recorded from the same source IP.
5. During the PRIVILEGED_USER session, cmd.exe, multiple instances of patched.exe, and NLBrute.exe were executed.
6. Sysmon recorded extensive outbound TCP connection activity associated with patched.exe.
7. The PRIVILEGED_USER RDP session disconnected and later reconnected.
This sequence demonstrates successful remote authentication and suspicious subsequent activity. It does not, by itself, establish the initial access method, the identity of the operator,
or whether any external authentication attempts succeeded.

4. Detailed Technical Findings
4.1 Initial Administrator Remote Logon
Source IP: 203.0.113.10
Account: ADMIN_USER
Splunk identified successful Event ID 4624 records, including:
- Logon Type 3 – Network
- Logon Type 10 – RemoteInteractive
The raw Type 10 event recorded:
- Timestamp: 11:23:54 UTC
- Source IP: 203.0.113.10
- Account: ADMIN_USER
- Logon Process: User32
- Authentication Package: Negotiate
- Process: C:\Windows\System32\svchost.exe
- Process ID: PID-REDACTED-01
- Logon ID: LOGON-ID-REDACTED-01
The Type 3 and Type 10 records had different Logon IDs. They should therefore not be treated as a single confirmed session based solely on their close timestamps.

Two Type 10 records appeared with the same timestamp and Logon ID. They are treated as duplicate-looking records rather than two independently confirmed sessions.
4.2 Administrator Session and Endpoint Restart
The investigation identified an ADMIN_USER session termination event:
- Event ID: 4647
- Timestamp: 11:55:52 UTC
- Account: ADMIN_USER
- Logon ID: LOGON-ID-REDACTED-01
A process creation event was also identified:
- Timestamp: 11:24:51 UTC
- Process: shutdown.exe
- User: WORKSTATION-01\ADMIN_USER
- Parent process: explorer.exe
- Command line: C:\Windows\system32\shutdown.exe -unexpected
Windows System logs recorded:
- Event ID 1074 at 11:55:50 UTC – restart initiated by shutdown.exe on behalf of the ADMIN_USER.
- Event ID 6006 at 11:56:10 UTC – Event Log service stopped.
- Event ID 13 at 11:56:16 UTC – OS shutdown event.
- Event ID 12 at 11:56:18 UTC – OS started event.
- Event ID 6005 at 11:56:30 UTC – Event Log service started.
The restart occurred after the suspicious process execution. However, the available evidence does not establish that the specific shutdown.exe -unexpected execution at 11:24:51 directly caused the
restart recorded at 11:55:50.
4.3 Subsequent Root Remote Logon
Following the endpoint restart, another successful RemoteInteractive logon was identified.
Source IP: 203.0.113.10
Account: PRIVILEGED_USER

The raw Type 10 event recorded:
- Timestamp: 12:13:40 UTC
- Logon Type: 10
- Logon Process: User32
- Authentication Package: Negotiate
- Process: C:\Windows\System32\svchost.exe
- Process ID: PID-REDACTED-02
- Logon ID: LOGON-ID-REDACTED-02
- Elevated Token: Yes
Two records appeared with the same timestamp and Logon ID. These are treated as duplicate-looking records, not separate confirmed sessions.

The Type 3 PRIVILEGED_USER logon had a different Logon ID (LOGON-ID-REDACTED-03) from the Type 10 session (LOGON-ID-REDACTED-02).
4.4 Root Session Process Execution
Sysmon Event ID 1 process-creation telemetry identified 37 process events during the investigated PRIVILEGED_USER session.

Notable executions included:
Timestamp (UTC)	Process	Parent process
12:18:46	cmd.exe	explorer.exe
12:19:07	patched.exe	cmd.exe
12:19:17	patched.exe	cmd.exe
12:20:12	patched.exe	cmd.exe
12:22:54	patched.exe	cmd.exe
13:37:29	NLBrute.exe	explorer.exe
The patched.exe command lines referenced:
- --users user.txt
- --passwords pass.txt
- --targets ip.txt
Different execution records included thread-related arguments such as -T 250, -T 5000, and -T 50.

The process events showed Logon ID LOGON-ID-REDACTED-02, linking these executions to the observed PRIVILEGED_USER RemoteInteractive session.
The command-line arguments and execution context are consistent with automated authentication testing or scanning. The exact tool functionality and whether any authentication attempts succeeded 
were not established.

4.5 Root Session Network Activity
Sysmon Event ID 3 network telemetry was examined for connections associated with patched.exe.

The search returned approximately 113,930 matching outbound TCP connection events during the selected period.
Destination port	Connection events	Unique destination IPs
33389	30,716	26,044
3391	29,090	24,524
3390	27,321	23,077
3388	26,803	22,729
Total	113,930	Not additive
The observed events included connections initiated by patched.exe under the PRIVILEGED_USER account.
The destination ports included 3388, 3390, 3391, and 33389. These are not the standard RDP port 3389, although they are in a nearby port range.
The volume and distribution of outbound connections, when considered alongside the process command lines, are consistent with automated remote-service scanning or authentication testing.

Sysmon connection events do not establish that the destination systems accepted connections or that authentication was successful.
4.6 RDP Session Disconnection and Reconnection
The following events were identified for the PRIVILEGED_USER session:
Event ID	Timestamp (UTC)	Description
4779	13:38:58	RDP session disconnected
4778	13:49:18	RDP session reconnected
Both events referenced:
- Account: PRIVILEGED_USER
- Logon ID: LOGON-ID-REDACTED-02
- Client name: REMOTE-CLIENT-01
- Client IP: 203.0.113.10
- Session: RDP-SESSION-01
These records indicate that the existing RDP session disconnected and subsequently reconnected. They do not represent a separately confirmed new authentication.
4.7 Supplementary Failed Authentication Activity
A separate source IP, 198.51.100.20, was identified in failed authentication telemetry on the same endpoint.

The investigation identified 172 failed Event ID 4625 records in the examined results:
Target account	SubStatus	Meaning	Count
TEST_USER	0xC0000064	User does not exist	86
ADMIN_USER	0xC000006A	Incorrect password	86
The events used Logon Type 3 (Network).

A full-day search for successful Event ID 4624 records from this supplementary IP returned no matching results.
The pattern is consistent with automated username and password guessing activity. However, the evidence does not establish a successful login from this IP in the selected full-day Security telemetry.
This is a supplementary finding and has not been proven to be connected to the primary source IP 203.0.113.10.

5. Threat Intelligence Assessment
The reputation results for 203.0.113.10 were mixed.
Source	Result
VirusTotal	0/92 vendors flagged the IP
GreyNoise	Suspicious
AbuseIPDB	0% abuse confidence
ASN	AS-REDACTED
Provider	DATA-CENTER-PROVIDER
Usage	Data Center / Web Hosting / Transit
A lack of detections in VirusTotal and AbuseIPDB does not establish that the IP is safe. Likewise, a suspicious GreyNoise classification is not proof that the activity was malicious.
The IP's legitimacy remains unverified because no approved ADMIN_USER, contractor, VPN, or remote-access allowlist information was available for comparison.

6. MITRE ATT&CK Mapping
The following mappings are potential technique alignments based on observed behavior. They should not be treated as proof of a specific threat actor or malware family.
Technique	ID	Supporting observation
Remote Services: Remote Desktop Protocol	T1021.001	Successful Type 10 RemoteInteractive logons
Command and Scripting Interpreter: Windows Command Shell	T1059.003	cmd.exe execution
Network Service Scanning	T1046	Large volume of outbound connections to numerous destination IPs
Brute Force	T1110	Authentication-testing indicators and repeated failed login attempts
The Brute Force mapping is a behavioral assessment. The exact purpose of the tools and the success of any external authentication attempts remain unconfirmed.

7. Key Findings
1. A successful ADMIN_USER RemoteInteractive logon was recorded from 203.0.113.10.
2. A subsequent successful PRIVILEGED_USER RemoteInteractive logon was recorded from the same source IP.
3. The PRIVILEGED_USER session executed patched.exe with username, password, and target list arguments.
4. NLBrute.exe was also executed during the PRIVILEGED_USER session.
5. Sysmon recorded approximately 113,930 outbound TCP connection events associated with patched.exe in the selected search period.
6. The endpoint underwent a restart, with Windows System events documenting the shutdown and startup sequence.
7. The PRIVILEGED_USER RDP session disconnected and later reconnected.
8. A separate IP, 198.51.100.20, generated 172 failed network authentication events against TEST_USER and ADMIN_USER in the examined results.
9. The authorization status of the primary source IP and remote sessions could not be verified.
10. The available evidence does not establish the identity of the operator or prove successful access to the external destinations.

8. Impact Assessment
The investigation confirmed successful remote authentication to the endpoint using ADMIN_USER and PRIVILEGED_USER accounts.
It also identified suspicious process execution and extensive outbound network connection activity during the PRIVILEGED_USER session.
These observations raise concerns about possible unauthorized TEST_USERistrative access and potential use of the endpoint for remote-service scanning or authentication testing.
However, the available evidence does not establish:
- Whether the initial remote access was authorized.
- Whether any external target systems were successfully accessed.
- Whether data was exfiltrated.
- Whether additional persistence mechanisms were installed.
- Whether the endpoint was used to compromise other systems.
- The identity or intent of the individual operating the sessions.
The actual scope of compromise therefore remains undetermined.

9. Recommendations
1. Validate remote access authorization. Confirm whether 203.0.113.10 belongs to an approved ADMIN_USER, contractor, VPN, or remote management service.
2. Review privileged accounts. Verify the legitimacy of the ADMIN_USER and PRIVILEGED_USER accounts, their access requirements, and their credentials.
3. Contain if unauthorized. If the activity cannot be validated, follow the organization's incident response procedures to isolate the endpoint and restrict suspicious remote access.
4. Investigate suspicious executables. Preserve and examine patched.exe and NLBrute.exe, including their hashes, file paths, signatures, and associated metadata.
5. Review outbound connections. Investigate the destination IPs and determine whether any remote connections or authentication attempts were successful.
6. Examine persistence and lateral movement. Review scheduled tasks, services, registry autoruns, new accounts, firewall changes, and other endpoints for related activity.
7. Review authentication exposure. Investigate the repeated failed logons from 198.51.100.20 and assess whether additional systems were targeted.
8. Strengthen remote access controls. Restrict RDP exposure, use VPN or an approved remote-access gateway, enforce MFA, and limit privileged access to authorized sources.
9. Preserve evidence. Retain relevant Security, System, and Sysmon logs, executable samples, hashes, and network telemetry for further analysis.

10. Investigation Limitations
The findings are based on the telemetry and threat-intelligence results available during this investigation.
The following limitations apply:
- No approved remote-access inventory or allowlist was available to validate the primary source IP.
- The exact identity of the operator is unknown.
- The exact functionality of patched.exe and NLBrute.exe was not independently verified.
- Outbound connection events do not prove successful remote authentication.
- No confirmed data exfiltration or lateral movement was established.
- The supplementary failed authentication activity has not been linked to the primary source IP.
- A zero-result search means no matching events were returned for the selected index, time range, and search conditions; it does not independently prove that an activity never occurred.

11. Final Assessment
The investigation confirmed successful RemoteInteractive logons to the WORKSTATION-01 endpoint using the ADMIN_USER and PRIVILEGED_USER accounts from the same source IP address, 203.0.113.10.
The subsequent PRIVILEGED_USER session contained suspicious process execution and extensive outbound network connection activity consistent with automated remote-service scanning or authentication testing.
The endpoint also experienced a restart, and the PRIVILEGED_USER RDP session later disconnected and reconnected.
A separate source IP generated repeated failed authentication attempts against TEST_USERistrative account names. No successful authentication from that supplementary IP was identified in the selected
full-day Security log search.
Final conclusion: The observed activity is suspicious and warrants treatment as a potential security incident. The available evidence supports concerns about potentially unauthorized remote access and subsequent automated network activity. However, because the legitimacy of the primary source IP and remote sessions could not be verified, the investigation cannot conclusively determine whether the access was
authorized or confirm the full extent of compromise.

Recommended disposition: Escalate for authorization validation and incident response review. If the remote sessions cannot be verified as legitimate, proceed with containment and deeper forensic analysis.
Report prepared for: SOC Investigation / MYDFIR SOC Accelerator
Case Reference: SOC-CASE-001
Evidence basis: Splunk Security logs, Windows System events, Sysmon process and network telemetry, original alert details, and external IP reputation lookups.
