# Incident Report IR-LAB-001: TCP SYN Port Scan

| Field | Value |
|---|---|
| Report ID | IR-LAB-001 |
| Date and time detected | 2026-12-16 18:17:44 IST (+0530) |
| Analyst | Varishtha Joshi |
| Environment | Home SOC lab (isolated VirtualBox host-only network) |
| Detection sources | Suricata 8.0.8 (alert), Zeek 9.0.2 (conn.log) |
| Alert | LAB TCP SYN port scan detected (SID 1000002, severity 2) |
| Category | Reconnaissance / Network Service Discovery |
| Verdict | **True positive** (simulated attack) |
| Impact | None. No open ports found, no data exchanged |
| Status | Closed |

*Note: IPs below are lab RFC1918 addresses, defanged as a reporting habit.*

---

## 1. Summary

At 18:17:44 IST, Suricata alerted on a burst of TCP SYN packets from 192[.]168[.]56[.]1 to 192[.]168[.]56[.]10. Zeek's connection log confirms the source probed 1,000 distinct destination ports in about 0.13 seconds. Every probe was refused with a TCP reset. This matches a SYN (half-open) scan, as run by Nmap with `-sS`. The activity was reconnaissance only, with no follow-on traffic.

## 2. Detection

Default Emerging Threats Open rules (53,670 loaded) produced **no alert** for this scan, and Zeek raised no scan notice. This was a detection gap, so a custom rule was written:

```
alert tcp any any -> $HOME_NET any (msg:"LAB TCP SYN port scan detected"; flags:S,12; threshold: type both, track by_src, count 20, seconds 5; classtype:attempted-recon; sid:1000002; rev:1;)
```

- `flags:S,12` matches packets with the SYN flag set.
- `track by_src, count 20, seconds 5` fires when one source sends 20 SYNs within 5 seconds.
- `type both` alerts once per window instead of once per packet.

The alert shows destination port 609. That is just the port being probed when the threshold of 20 was reached, not the first port scanned.

## 3. Evidence

**Suricata (eve.json alert)**

| Field | Value |
|---|---|
| timestamp | 2026-12-16T18:17:44.598075+0530 |
| in_iface | eth1 |
| src_ip : src_port | 192[.]168[.]56[.]1 : 36546 |
| dest_ip : dest_port | 192[.]168[.]56[.]10 : 609 |
| proto | TCP |
| signature_id / rev | 1000002 / 1 |
| category / severity | Attempted Information Leak / 2 |
| alert action | allowed (IDS mode, detection only) |
| flow | 1 packet to server, 60 bytes, 0 packets back |

**Zeek (conn.log, filtered for conn_state REJ)**

| Item | Value |
|---|---|
| First REJ | 1797425264.591247 (18:17:44 IST), dest port 110 |
| Last REJ | 1797425264.720868 (18:17:44 IST), dest port 157 |
| Duration | about 0.13 seconds |
| Unique destination ports | 1,000 (matches `-p 1-1000`) |
| Source / destination | one source, one target |
| Port order | randomized (Nmap default) |

Commands used:
```
sudo jq 'select(.alert.signature_id==1000002)' /var/log/suricata/eve.json
sudo cat /opt/zeek/logs/current/conn.log | /opt/zeek/bin/zeek-cut ts id.orig_h id.resp_p conn_state | grep REJ | sort -n | sed -n '1p;$p'
sudo cat /opt/zeek/logs/current/conn.log | /opt/zeek/bin/zeek-cut id.resp_p conn_state | grep REJ | sort -u | wc -l
```

**Screenshots** (save each image in a `screenshots` folder next to this file)

| # | Screenshot | What it shows |
|---|---|---|
| 1 | ![Nmap scan from Windows](screenshots/01-nmap-scan.png) | Nmap `-sS -p 1-1000` run from Windows, 1000 closed ports (reset) |
| 2 | ![Suricata fast.log alert](screenshots/02-suricata-fast-log.png) | `fast.log` with the LAB TCP SYN port scan detected alert |
| 3 | ![Suricata eve.json alert](screenshots/03-suricata-eve-json.png) | Full alert JSON from `jq`: timestamp, ports, SID 1000002, severity 2 |
| 4 | ![Zeek conn.log REJ entries](screenshots/04-zeek-conn-log.png) | First and last REJ connection and the unique port count (1000) |

## 4. Timeline (IST)

| Time | Event |
|---|---|
| 18:17:44.591 | Zeek logs first rejected connection (port 110) |
| 18:17:44.598 | Suricata alert fires after 20 SYNs from the same source (port 609) |
| 18:17:44.721 | Zeek logs last rejected connection (port 157) |

## 5. Analysis

Why this is a true positive:
- One source contacted 1,000 different ports on one host in a fraction of a second. No normal client does this.
- Only SYN packets were sent (60 bytes, one packet, no payload). The handshake was never completed, which is the half-open signature of `nmap -sS`.
- Ports were hit in random order, which is Nmap's default behavior.
- Every attempt ended in `REJ`: the target answered SYN with RST because nothing listens on those ports.

Impact assessment: none. No port was open, so the scanner learned only that the host is up and has no services in the 1-1000 range. No exploitation, authentication attempts or data transfer followed.

Source attribution: the source is the lab Windows host running Nmap 7.93, which is expected. In a production environment this step would involve identifying the asset owner and checking whether the scan came from an authorized scanner.

## 6. Response and recommendations

In a real SOC:
1. Identify the source host and owner. Check whether it is an approved vulnerability scanner (possible false positive) or an unknown host.
2. If unauthorized, isolate or block the source and escalate.
3. Search for follow-on activity from the same source: connections to any open service, login attempts, or exploit traffic.
4. If the source is external, check its reputation and add it to the blocklist.

Detection improvements made or recommended:
- Keep custom rule SID 1000002 and tune the threshold (count and window) against normal traffic to reduce false positives from legitimate scanners.
- Consider enabling Zeek's scan-detection notices for a second detection layer.
- Suricata runs in IDS mode here, so it only alerts. Blocking would need IPS mode or a firewall rule.

## 7. Mapping

- MITRE ATT&CK: T1046 Network Service Discovery (T1595 Active Scanning if the scan came from outside the network).

## 8. Lessons learned

- A default ruleset does not cover everything. Zeek logs showed the scan clearly while Suricata stayed silent until a custom rule was added.
- Correlating two tools (alert from Suricata, context from Zeek) gives a complete picture.
- All sensor clocks must use one timezone, or the timeline is hard to build. Kali's timezone was unset at first and was corrected before the final evidence was collected.
