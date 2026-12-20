# SOC Home Lab

A self-built Security Operations Center lab for practicing detection, investigation, and incident response. This repo documents each exercise: the attack, the detection in Splunk, and a written incident report, the same way I'd document a real alert as an analyst.

## Goal

I'm a final-year B.Tech CSE student targeting entry-level SOC Analyst (L1) / Security Analyst roles. This lab exists to turn theory and certifications (Google Cybersecurity Professional Certificate, Microsoft SC-900, TryHackMe SOC Level 1) into hands-on, demonstrable experience I can walk a recruiter through.

## Architecture

![Lab Architecture](architecture/lab-architecture.png)

Three machines on an isolated VirtualBox host-only network (`192.168.51.0/24`):

| Machine | Role | IP | Key software |
|---|---|---|---|
| Kali Linux | Attacker | 192.168.51.3 | Hydra, Metasploit, custom scripts |
| Windows 10 Pro (VM) | Target | 192.168.51.10 | Sysmon (SwiftOnSecurity config), Splunk Universal Forwarder |
| Host laptop | SIEM | 192.168.51.1 | Splunk Enterprise (index: `windows`, receiving on TCP 9997) |

**Data flow:** Kali attacks the Windows VM → Sysmon and Windows Event Logs (Security, System) capture the activity → Universal Forwarder ships logs over TCP 9997 → Splunk Enterprise on the host indexes and makes them searchable → I build detections and write up the investigation.

Each attack is run against a clean VM snapshot (`win10-lab-ready`), so every exercise starts from the same known-good state.

## Tools used

- **Hypervisor:** VirtualBox
- **SIEM:** Splunk Enterprise (trial) / Splunk Free
- **Endpoint telemetry:** Sysmon, SwiftOnSecurity config
- **Attacker toolkit:** Kali Linux
- **Reference:** MITRE ATT&CK

## Exercises

| # | Exercise | Technique | ATT&CK ID | Status |
|---|---|---|---|---|
| 01 | [Brute Force](01-brute-force/) | RDP/SMB brute force | T1110 | Complete |
| 02 | [Phishing Payload](02-phishing-payload/) | Malicious execution | T1059.001 | Complete |
| 03 | Privilege Escalation | TBD | TBD | Planned |

Each exercise folder contains:
- `README.md` — the incident report (what happened, how it was found, IOCs, recommendation)
- `screenshots/` — the attack, the raw logs, the Splunk search/alert, the detection firing
- A short write-up in plain language, the way I'd explain it in an interview

## About me

Manojkumar — final-year B.Tech CSE student, focused on cybersecurity, targeting SOC Analyst (L1) roles. 
