# SOC Investigation Overview
## Potential Unauthorized Remote Desktop Access

**Case Reference:** SOC-CASE-001  
**Platform:** Splunk SIEM  
**Endpoint:** WORKSTATION-01  
**Incident Date:** December 13, 2026  
**Original Alert Severity:** Medium  
**Investigation Focus:** Windows Authentication, Remote Desktop Activity, Process Execution, and Network Connections

### Overview

This investigation examines a security alert involving a potential Remote Desktop Protocol (RDP) login to a Windows endpoint.

The investigation began with a successful Windows RemoteInteractive logon (Event ID 4624, Logon Type 10) involving an administrative account. Further analysis of Windows Security logs, System events, and Sysmon telemetry identified another successful remote session, suspicious executable activity, and extensive outbound network connections.

Particular attention was given to process execution involving `patched.exe` and `NLBrute.exe`, as well as their relationship to the observed remote session. The investigation also examined endpoint restart activity, RDP session disconnection and reconnection, and a separate pattern of failed authentication attempts.

### Investigation Objectives

- Validate the original security alert.
- Correlate Windows authentication events and session activity.
- Investigate suspicious process execution using Sysmon.
- Examine outbound network connections associated with suspicious processes.
- Review failed authentication attempts and supporting threat intelligence.
- Establish an evidence-based assessment and recommend appropriate response actions.

### Tools and Data Sources

- **Splunk Enterprise** – SIEM log searching and event correlation.
- **Windows Security Logs** – Authentication and session events.
- **Windows System Logs** – Shutdown and startup activity.
- **Sysmon** – Process creation and network connection telemetry.
- **VirusTotal, GreyNoise, and AbuseIPDB** – External IP reputation checks.
- **MITRE ATT&CK** – Behavioral technique mapping.

### Key Findings

The investigation identified:

1. Successful RemoteInteractive logons involving administrative accounts.
2. Suspicious process execution during a subsequent remote session.
3. Command-line arguments referencing username, password, and target lists.
4. A substantial volume of outbound TCP connection events associated with a suspicious process.
5. Endpoint restart and RDP session reconnection activity.
6. Separate repeated failed authentication attempts against administrative account names.

### Conclusion

The observed activity is consistent with potentially unauthorized remote access followed by automated authentication testing or remote-service scanning.

Although the investigation established suspicious authentication, process, and network activity, the authorization of the remote sessions and the full extent of potential compromise could not be conclusively determined from the available telemetry.

The case demonstrates an evidence-driven SOC investigation workflow, progressing from initial alert validation to authentication analysis, process investigation, network correlation, threat intelligence assessment, and final reporting.

**Investigation status:** Completed – Authorization Unverified.

*Note: This case study uses anonymized identifiers for portfolio and educational purposes. Original evidence is retained separately.*
