# Incident Report IR-LAB-002: DNS Tunneling (iodine)

| Field | Value |
|---|---|
| Report ID | IR-LAB-002 |
| Date and time detected | 2026-12-19 01:14:02 IST (+0530), first Priority 1 alert. Earliest related alert: 00:52:48 IST |
| Analyst | Varishtha Joshi |
| Environment | Home SOC lab (isolated VirtualBox host-only network) |
| Detection sources | Suricata 8.0.8 (alerts), Zeek 9.0.2 (dns.log) |
| Alerts | ET MALWARE Suspicious Long NULL DNS Request - Possible DNS Tunneling (SID 2029995, priority 1); ET HUNTING Suspicious NULL DNS Request (SID 2029994, priority 3) |
| Category | Command and Control / Exfiltration over DNS (protocol tunneling) |
| Verdict | **True positive** (simulated attack) |
| Impact | None. Lab-only test files sent between two lab VMs; no real data or infrastructure involved |
| Status | Closed |

*Note: IPs and domains below are lab values, defanged as a reporting habit.*

---

## 1. Summary

At 01:14:02 IST, Suricata alerted on DNS requests from 192[.]168[.]56[.]10 (Kali) to 192[.]168[.]56[.]20 (Ubuntu target) on UDP port 53. The requests used the unusual NULL record type with very long, encoded subdomains of `t[.]lab`. Zeek's `dns.log` shows the same pattern: hundreds of queries to one domain, with the longest logged names reaching 790 characters. This matches DNS tunneling, here generated with iodine. A small test file was copied through the tunnel. The activity was a controlled simulation.

## 2. Detection

Unlike Scenario 1, the default Emerging Threats Open rules **did detect this activity**, so no custom rule was needed (next free custom SID is still 1000003). Two default signatures fired:

- **SID 2029994, ET HUNTING Suspicious NULL DNS Request** (priority 3): flags DNS queries using the NULL record type, which normal clients almost never use.
- **SID 2029995, ET MALWARE Suspicious Long NULL DNS Request - Possible DNS Tunneling** (priority 1): flags NULL queries with unusually long names.

Zeek provided the context: query names, volume, and length in `dns.log`.

Detection gap found along the way: the first tunnel attempt ran in iodine's **raw UDP mode**. After the DNS handshake, iodine sent data directly to the server as raw UDP instead of real DNS packets. Suricata still alerted on the handshake (00:52:48), but Zeek wrote **no `dns.log`** for the data phase. The tunnel was re-run with the client option `-r` (forces data through real DNS queries) so that the DNS-based detections could be tested. Lesson: a missing `dns.log` does not mean no tunnel. Check `conn.log` for unusual UDP volume to port 53 as well.

## 3. Evidence

**Suricata (eve.json alert, SID 2029995)**

| Field | Value |
|---|---|
| src_ip : src_port | 192[.]168[.]56[.]10 : 45947 |
| dest_ip : dest_port | 192[.]168[.]56[.]20 : 53 |
| proto / app_proto | UDP / dns |
| direction | to_server |
| dns.type | request |
| dns.rrtype | NULL |
| dns.rcode | NOERROR |
| dns.rrname | long encoded label ending in `t[.]lab` (e.g. `0edbn82\xca2hb...faF8.t[.]lab`, shortened) |
| flow start | 2026-12-19T01:14:02.407992+0530 |
| flow size at time of record | 388 packets / 105,978 bytes to server, 378 packets / 118,501 bytes to client |
| first priority 1 alert (fast.log) | 2026-12-19 01:14:02.464510 |
| alert action | allowed (IDS mode, detection only) |

**Zeek (dns.log)**

| Item | Value |
|---|---|
| Lines in dns.log when checked | 467 (includes Zeek header lines) |
| Longest query names (logged characters) | 664, 667, 670, 700, 790 |
| Query pattern | long encoded labels, all under one parent domain `t[.]lab` |
| Source / resolver | 192[.]168[.]56[.]10 asking 192[.]168[.]56[.]20 directly |
| qtype_name field | shown as `-` (unset) in Zeek; Suricata reports NULL |

Note on length: Zeek writes each non-printable byte as a four-character escape such as `\xe9`. The 790 figure is the logged length. The real on-the-wire name is shorter (DNS names are limited to 255 bytes), but still far above normal, where queries are typically well under 50 characters.

Commands used:
```
cat /var/log/suricata/fast.log
sudo jq 'select(.alert.signature_id==2029995)' /var/log/suricata/eve.json | tail -40
/opt/zeek/bin/zeek-cut -d ts query qtype_name < dns.log | tail -30
wc -l dns.log
/opt/zeek/bin/zeek-cut query < dns.log | awk '{print length}' | sort -n | tail -5
```

Tunnel setup (lab VMs only):
```
Ubuntu: sudo iodined -f -P labtunnel 10.0.0.1 t.lab
Kali:   sudo iodine -f -r -P labtunnel 192.168.56.20 t.lab
Kali:   ping -c 4 10.0.0.1
Kali:   scp /tmp/testfile2 ubuntu@10.0.0.1:/tmp/   (50 KB test file)
```

**Screenshots** (save each image in a `screenshots` folder next to this file)

| # | Screenshot | What it shows |
|---|---|---|
| 1 | ![Tunnel traffic](screenshots/01-iodine-tunnel-traffic.png) | Ping to the tunnel address 10[.]0[.]0[.]1 (4 of 4 replies) and the 50 KB test file created with `dd` and copied through the tunnel with `scp` |
| 2 | ![Suricata fast.log alerts](screenshots/02-suricata-fast-log.png) | `fast.log` with SID 2029994 and SID 2029995 alerts |
| 3 | ![Suricata eve.json alert](screenshots/03-suricata-eve-json.png) | Full alert JSON: rrname, rrtype NULL, ports, flow bytes |
| 4 | ![Zeek dns.log entries](screenshots/04-zeek-dns-log.png) | Long encoded query names under t[.]lab |
| 5 | ![Zeek dns.log summary](screenshots/05-zeek-dns-summary.png) | Line count (467) and five longest query lengths (up to 790) |

## 4. Timeline (IST)

| Time | Event |
|---|---|
| 00:52:48 | First Suricata alert, ET HUNTING Suspicious NULL DNS Request, during iodine handshake (first run, raw UDP mode) |
| about 00:53 | Tunnel up (`dns0`, 10.0.0.2 to 10.0.0.1). Data then moves as raw UDP, so Zeek logs no `dns.log` |
| about 00:59 | 200 KB test file copied through the tunnel in raw mode, no DNS-based detail logged |
| 01:14:02.408 | Second run with `-r`: flow starts, NULL DNS requests begin |
| 01:14:02.465 | First SID 2029995 alert (long NULL DNS request, priority 1) |
| about 01:15 | 50 KB test file copied through the tunnel; queries visible in Zeek `dns.log` |
| 01:20 to 01:23 | Idle tunnel: SID 2029994 alerts continue about every 4 seconds from iodine keepalive queries |
| about 01:21 | Zeek summary taken: 467 lines, longest query 790 logged characters |

## 5. Analysis

Why this is a true positive:
- The NULL record type is almost never used by normal clients, and it carries arbitrary binary data, which is why tunneling tools choose it.
- Query names were long, random-looking encoded strings, not human-readable hostnames.
- Hundreds of queries went to one parent domain (`t[.]lab`) in minutes, each with a different subdomain, so every query was unique and could not be cached.
- The client talked directly to one server on port 53 instead of using a normal resolver.
- Flow size (about 106 KB out, 118 KB back) is far more than ordinary DNS lookups.
- A tunnel keepalive kept producing queries every few seconds even when no file was moving.

Impact assessment: none. Only lab-generated test files were sent between two lab VMs. In a real incident, the same pattern would mean data could be leaving the network, or an attacker could be controlling a host, through a channel that firewalls usually allow.

Source attribution: both ends are lab VMs under my control (Kali is the client, Ubuntu is the server). In production, identify the internal host making the queries first, then find the process responsible.

## 6. Response and recommendations

In a real SOC:
1. Identify the source host and its owner from the alert (here 192[.]168[.]56[.]10).
2. Isolate the host if the domain is unknown or untrusted, and escalate.
3. Find the process making the queries (endpoint logs or EDR), and collect the queried domain for threat intel lookups.
4. Search DNS logs for the same parent domain from other hosts to find the scope.
5. Block the domain, and check whether the host could reach external resolvers directly.

Detection improvements recommended:
- Keep default ET rules enabled; they caught this one. Test again with other record types (TXT, CNAME) and other tools such as dnscat2, since signatures tied to NULL queries may miss them.
- Add a Zeek-based check on query length and per-domain query count, so detection does not rely only on Suricata signatures.
- The SID 2029994 alerts repeat every few seconds. Add a threshold or suppression so repeated alerts do not bury other work.
- Watch `conn.log` for high-volume UDP port 53 flows, to cover cases where `dns.log` is empty (raw mode).
- Force clients to use an internal resolver and block outbound port 53 to everything else.
- Suricata runs in IDS mode here, so it only alerts. Blocking would need IPS mode or a firewall rule.

## 7. Mapping

- MITRE ATT&CK: T1071.004 Application Layer Protocol: DNS; T1572 Protocol Tunneling (T1048 Exfiltration Over Alternative Protocol if data were leaving the network).

## 8. Lessons learned

- Default rules do not always miss. This time the ET ruleset caught the tunnel, while Scenario 1 needed a custom rule. Always test before assuming a gap.
- No `dns.log` does not mean no DNS activity. The first run bypassed DNS parsing with raw UDP and left only the handshake alerts. Cross-check `conn.log`.
- Use the log timestamp, not a noted clock time, for the timeline. A noted time of 01:16 was off from the real first alert at 01:14:02.
- Zeek escapes binary bytes, so logged length is larger than wire length. State that when quoting query lengths.
- An idle tunnel still produces steady alerts. Tuning matters to avoid alert fatigue.
