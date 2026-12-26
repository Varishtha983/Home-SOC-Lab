# Home SOC Lab: Suricata + Zeek Detection Lab

**Author:** Varishtha Joshi

A home SOC lab built in VirtualBox to practice the SOC analyst workflow: an alert fires, then the analyst pivots into network logs, decides on a verdict, and writes an incident report. Three simulated attacks were run between lab VMs only, and each one was detected, investigated and documented.

## Lab architecture

```
Windows host (attacker, 192[.]168[.]56[.]1) ---+
                                                |    VirtualBox host-only network
Ubuntu Server (target, Apache, 192[.]168[.]56[.]20) --+    192[.]168[.]56[.]0/24
                                                |
Kali Linux (sensor, 192[.]168[.]56[.]10) -------+  <- Suricata (alerts) + Zeek (logs) on eth1
```

| Machine | Role | Notes |
|---|---|---|
| Windows 11 host | Attacker | Nmap 7.93, curl |
| Ubuntu Server 24.04 | Target | Apache 2.4.58, iodine server |
| Kali Linux 2026.3 | Passive network sensor | Suricata 8.0.8 (Emerging Threats Open rules), Zeek 9.0.2, jq |

- Kali has two adapters: NAT for internet access, host-only for the isolated lab network.
- The host-only adapter runs in promiscuous mode, so the sensor sees traffic between the other two machines, like a SPAN port in a real network.
- Suricata runs in IDS mode (detection only). Zeek provides the protocol logs used for investigation.

## Scenarios and incident reports

| # | Scenario | Detection | Report | MITRE ATT&CK |
|---|---|---|---|---|
| 1 | TCP SYN port scan (Nmap) | Default rules missed it. Custom threshold rule written (SID 1000002) | [IR-LAB-001](reports/01-syn-port-scan/Incident-Report-01-SYN-Port-Scan.md) | T1046 |
| 2 | DNS tunneling (iodine) | Default ET rules caught it (SIDs 2029994, 2029995). Zeek `dns.log` used for context | [IR-LAB-002](reports/02-dns-tunneling/Incident-Report-02-DNS-Tunneling.md) | T1071.004, T1572 |
| 3 | Suspicious HTTP requests (SQLi, path traversal, XSS, sqlmap User-Agent) | Default rules missed all four. Four custom rules written (SIDs 1000003 to 1000006) | [IR-LAB-003](reports/03-http-payload/Incident-Report-03-HTTP-Payload.md) | T1190, T1595.002 |

Each report has a summary, detection logic, evidence tables with screenshots, a timeline (IST), analysis, response recommendations, MITRE mapping and lessons learned.

## Custom detection rules

All custom Suricata rules are in [`rules/local.rules`](rules/local.rules).

## Key lessons

- **Default rules do not cover everything.** Always test before assuming a gap, and check that the sensor saw the traffic before blaming the ruleset.
- **Know which buffer a rule inspects.** A path traversal rule failed on `http.uri` (normalized) and worked on `http.uri.raw`.
- **A missing log is not "no activity".** iodine's raw UDP mode produced no `dns.log`, so `conn.log` had to be checked too.
- **Check that the sensor is writing logs.** Log rotation left Suricata writing to detached files and made the first attack run look like "no alerts".
- **A 200 response does not mean an attack worked.** Response size and content were compared against a baseline.

## Repository layout

```
Home-SOC-Lab/
├── README.md
├── docs/
│   └── Home-SOC-Lab-Setup.md
├── rules/
│   └── local.rules
└── reports/
    ├── 01-syn-port-scan/        report + screenshots/
    ├── 02-dns-tunneling/        report + screenshots/
    └── 03-http-payload/         report + screenshots/
```

## Skills demonstrated

Network security monitoring, IDS rule writing (Suricata), network log analysis (Zeek), alert triage, incident reporting, MITRE ATT&CK mapping, Linux administration, virtual lab design.

## Safety note

All attack traffic was generated between VMs on an isolated host-only network. Nothing in this repository targets real systems. IPs are lab RFC1918 addresses, defanged in reports as a reporting habit.
