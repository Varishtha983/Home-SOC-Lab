# Incident Report IR-LAB-003: Suspicious HTTP Requests (SQLi, Path Traversal, XSS, Scanner User-Agent)

| Field | Value |
|---|---|
| Report ID | IR-LAB-003 |
| Date and time detected | 2026-12-20 01:27:31 IST (+0530), first alert of the final evidence run. Earliest related alert: 01:20:54 IST |
| Analyst | Varishtha Joshi |
| Environment | Home SOC lab (isolated VirtualBox host-only network) |
| Detection sources | Suricata 8.0.8 (alerts, `eve.json`), Zeek 9.0.2 (`http.log`), Apache 2.4.58 (`access.log`) |
| Alerts | LAB WEB SQLi UNION SELECT in URI (SID 1000003); LAB WEB Path traversal in URI (SID 1000004, rev 2); LAB WEB Script tag in URI (SID 1000005); LAB WEB sqlmap scanner User-Agent (SID 1000006). All priority 1 |
| Category | Initial Access / Exploit Public-Facing Application (web attack attempts), plus scanner reconnaissance |
| Verdict | **True positive** (simulated attack) |
| Impact | None. The target serves a static Apache default page, so query strings and the User-Agent had no effect, and the traversal request was rejected with 400 |
| Status | Closed |

*Note: IPs below are lab RFC1918 addresses, defanged as a reporting habit.*

---

## 1. Summary

Between 01:27:31 and 01:28:09 IST, Suricata raised four priority 1 alerts for HTTP requests from 192[.]168[.]56[.]1 (Windows attacker) to the Apache server at 192[.]168[.]56[.]20 (Ubuntu target). The requests contained a SQL injection style `UNION SELECT` query string, a `../` path traversal, a `<script>` tag in a parameter, and the scanner User-Agent `sqlmap/1.7`. Zeek's `http.log` and Apache's `access.log` record the same four requests. Three returned 200 and one returned 400. None of the attacks worked, because the server only serves a static page and ignores the query string. The activity was a controlled simulation.

## 2. Detection

Default Emerging Threats Open rules **produced no alert** for any of the four requests. This was confirmed in the second attack run (01:11 to 01:13 IST): Suricata's `eve.json` contained `http` events for all four requests, so it saw and parsed them, but `fast.log` had no alerts. That is a true detection gap (rules missing), not a visibility gap. Four custom rules were written (next free SID is now 1000007):

```
alert http any any -> $HOME_NET any (msg:"LAB WEB SQLi UNION SELECT in URI"; flow:established,to_server; http.uri; content:"union"; nocase; content:"select"; nocase; distance:0; classtype:web-application-attack; sid:1000003; rev:1;)
alert http any any -> $HOME_NET any (msg:"LAB WEB Path traversal in URI"; flow:established,to_server; http.uri.raw; content:"../"; classtype:web-application-attack; sid:1000004; rev:2;)
alert http any any -> $HOME_NET any (msg:"LAB WEB Script tag in URI"; flow:established,to_server; http.uri; content:"<script"; nocase; classtype:web-application-attack; sid:1000005; rev:1;)
alert http any any -> $HOME_NET any (msg:"LAB WEB sqlmap scanner User-Agent"; flow:established,to_server; http.user_agent; content:"sqlmap"; nocase; classtype:web-application-attack; sid:1000006; rev:1;)
```

- `flow:established,to_server` matches only client requests, not server responses.
- `http.uri` and `http.user_agent` are sticky buffers: the `content` after them searches only that part of the request.
- `nocase` ignores upper and lower case, since attackers vary case to evade rules.
- `distance:0` in the SQLi rule requires "select" to appear after "union".
- The config test loaded 53,676 rules with 0 failed (53,670 ET Open plus the 6 local rules).

**Rule fix (SID 1000004, rev 1 to rev 2):** the first version used `http.uri`, which is the *normalized* URI. Suricata collapses `/../../../../etc/passwd` to `/etc/passwd` before matching, so `../` was gone and the rule stayed silent (the first custom run alerted on 1000003, 1000005 and 1000006 only). Switching to `http.uri.raw`, which matches the URI as sent, fixed it. Attackers use normalization differences to slip past rules, so an analyst has to know which buffer a rule inspects.

**Sensor problem found along the way:** all Suricata logs were rotated at 00:43 IST. Suricata kept writing to the old, detached files, so the live `eve.json` and `fast.log` stayed empty and the first attack run left no usable Suricata record. Sending `kill -HUP` to the Suricata process made it reopen its logs. Lesson: an empty result is only meaningful if the sensor is actually writing logs.

## 3. Evidence

**Suricata (eve.json alerts, final run)**

| Time (IST) | SID / rev | Signature | Source port | URL / User-Agent | Action |
|---|---|---|---|---|---|
| 01:27:31.097073 | 1000003 / 1 | LAB WEB SQLi UNION SELECT in URI | 35328 | `/index.html?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--`, curl/8.23.0 | allowed |
| 01:27:43.145919 | 1000004 / 2 | LAB WEB Path traversal in URI | 35329 | `/../../../../etc/passwd`, curl/8.23.0 | allowed |
| 01:27:55.557712 | 1000005 / 1 | LAB WEB Script tag in URI | 12762 | `/index.html?q=%3Cscript%3Ealert(1)%3C/script%3E`, curl/8.23.0 | allowed |
| 01:28:09.375386 | 1000006 / 1 | LAB WEB sqlmap scanner User-Agent | 12763 | `/`, sqlmap/1.7 | allowed |

Common fields: in_iface `eth1`, src_ip 192[.]168[.]56[.]1, dest_ip 192[.]168[.]56[.]20, dest_port 80, proto TCP, app_proto http, direction to_server, category Web Application Attack, severity 1, action `allowed` (IDS mode, detection only).

**Full alert detail, SID 1000004 (path traversal)**

| Field | Value |
|---|---|
| timestamp | 2026-12-20T01:27:43.145919+0530 |
| flow start | 2026-12-20T01:27:43.138879+0530 |
| http | GET `/../../../../etc/passwd`, hostname 192[.]168[.]56[.]20, HTTP/1.1, status **400** |
| flow size | 4 packets / 339 bytes to server, 4 packets / 727 bytes to client |
| ts_progress / tc_progress | request_complete / response_complete |

**Zeek (http.log, from `current/`, official timestamps)**

| Time (IST) | Method | URI as logged | User-Agent | Status |
|---|---|---|---|---|
| 01:27:31 | GET | `/index.html?id=1' UNION SELECT username,password FROM users--` | curl/8.23.0 | 200 |
| 01:27:43 | GET | `/../../../../etc/passwd` | curl/8.23.0 | 400 |
| 01:27:55 | GET | `/index.html?q=<script>alert(1)</script>` | curl/8.23.0 | 200 |
| 01:28:09 | GET | `/` | sqlmap/1.7 | 200 |

Note: Zeek logs the URI **URL-decoded** (`'`, spaces, `<script>`), while Suricata and Apache show the encoded form (`%27`, `%20`, `%3Cscript%3E`). They are the same request. Searching for the wrong form is an easy way to miss an event.

**Apache (access.log on Ubuntu)**

| Time (IST) | Request | Status | Bytes |
|---|---|---|---|
| 01:27:31 | `GET /index.html?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--` | 200 | 10926 |
| 01:27:43 | `GET /../../../../etc/passwd` | 400 | 487 |
| 01:27:55 | `GET /index.html?q=%3Cscript%3Ealert(1)%3C/script%3E` | 200 | 10926 |
| 01:28:09 | `GET /` (User-Agent sqlmap/1.7) | 200 | 10926 |

Timestamps from Suricata, Zeek and Apache agree to the second in this run. In the baseline run Apache was about 1 second later than Zeek, probably a small clock difference between the VMs. Zeek and Suricata timestamps are used as the official times.

**Baseline (normal traffic, for comparison)**

| Time (IST) | Request | Status |
|---|---|---|
| 00:51:23 | `GET /` | 200 (10926 bytes) |
| 00:51:36 | `GET /index.html` | 200 (10926 bytes) |
| 00:51:43 | `GET /about.html` | 404 |

All three used User-Agent curl/8.23.0 from 192[.]168[.]56[.]1.

Commands used:
```
Windows (PowerShell):
curl.exe -s -o NUL -w "%{http_code}\n" "http://192.168.56.20/index.html?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
curl.exe --path-as-is -s -o NUL -w "%{http_code}\n" "http://192.168.56.20/../../../../etc/passwd"
curl.exe -s -o NUL -w "%{http_code}\n" "http://192.168.56.20/index.html?q=%3Cscript%3Ealert(1)%3C/script%3E"
curl.exe -s -o NUL -w "%{http_code}\n" -A "sqlmap/1.7" http://192.168.56.20/

Kali:
sudo tail -4 /var/log/suricata/fast.log
sudo jq -c 'select(.event_type=="alert" and .alert.signature_id>=1000003) | {t:.timestamp, sid:.alert.signature_id, rev:.alert.rev, sig:.alert.signature, url:.http.url, ua:.http.http_user_agent, action:.alert.action}' /var/log/suricata/eve.json | tail -4
sudo jq 'select(.event_type=="alert" and .alert.signature_id==1000004)' /var/log/suricata/eve.json
cat http.log | /opt/zeek/bin/zeek-cut -d ts id.orig_h method uri user_agent status_code | grep "T01:2[78]" | grep 192.168.56.1
grep -E "1000003|1000004|1000005|1000006" /var/lib/suricata/rules/local.rules

Ubuntu:
sudo tail -4 /var/log/apache2/access.log
```

**Screenshots** (save each image in a `screenshots` folder next to this file)

| # | Screenshot | What it shows |
|---|---|---|
| 1 | ![Attack requests](screenshots/01-attack-requests.png) | The four `curl.exe` requests from Windows and their status codes (200, 400, 200, 200) |
| 2 | ![Suricata fast.log alerts](screenshots/02-suricata-fast-log.png) | `fast.log` with the four custom-rule alerts, 01:27:31 to 01:28:09 |
| 3a | ![Suricata eve.json summary](screenshots/03a-suricata-eve-json-summary.png) | Compact alert summary: SID, rev, URL, User-Agent, action |
| 3b | ![Suricata eve.json full alert](screenshots/03b-suricata-eve-json-1000004.png) | Full JSON for the path traversal alert (SID 1000004 rev 2, status 400, flow bytes) |
| 4 | ![Zeek http.log](screenshots/04-zeek-http-log.png) | Zeek `http.log` entries for the four suspicious requests |
| 5 | ![Apache access.log](screenshots/05-apache-access-log.png) | Apache `access.log` showing the same four requests and status codes |
| 6 | ![Custom rules](screenshots/06-custom-rules.png) | The four custom rules, with SID 1000004 on `http.uri.raw` and rev 2 |

## 4. Timeline (IST)

| Time | Event |
|---|---|
| 00:43 | Suricata logs (`eve.json`, `fast.log`, `stats.log`) rotated. Suricata keeps writing to the old detached files |
| 00:44:05 | Zeek logs a first normal request from Windows to the target. Visibility test passed: the sensor sees Windows-to-Ubuntu traffic |
| 00:51:23 to 00:51:43 | Baseline: `/` (200), `/index.html` (200), `/about.html` (404) |
| about 01:00 | First attack run. Requests are served, but Suricata's output is empty because of the rotation problem |
| 01:08:50 | After `kill -HUP`, a normal request appears in the live `eve.json`. Logging is fixed |
| 01:11:51 to 01:13:19 | Second attack run. All four requests appear as `http` events in `eve.json`, but `fast.log` has no alerts. Detection gap confirmed |
| about 01:20 | Custom rules SID 1000003 to 1000006 added and Suricata restarted |
| 01:20:54 to 01:21:46 | Third run. Alerts for 1000003, 1000005 and 1000006. No alert for 1000004 (normalized URI problem) |
| about 01:27 | Rule 1000004 changed to `http.uri.raw` (rev 2) and Suricata restarted |
| 01:27:31 | Final run, SID 1000003 fires (SQLi) |
| 01:27:43 | SID 1000004 rev 2 fires (path traversal, server returns 400) |
| 01:27:55 | SID 1000005 fires (script tag) |
| 01:28:09 | SID 1000006 fires (sqlmap User-Agent) |

Times before 01:08 marked "about" are approximate. Alert times are from the logs.

## 5. Analysis

Why this is a true positive (a real attack attempt, here simulated):
- `UNION SELECT username,password FROM users--` is a classic SQL injection pattern for pulling credentials out of a database.
- `../` sequences aimed at `/etc/passwd` are a path traversal attempt to read system files.
- `<script>alert(1)</script>` in a parameter is the standard XSS probe.
- The User-Agent `sqlmap/1.7` identifies an automated SQL injection tool. Real users do not send it.
- All four came from one source within about 40 seconds, and each hit a different weakness class.

Why the attacks did not succeed:
- The SQLi, XSS and sqlmap requests returned **200**, but each response was 10,926 bytes, the same size as the normal homepage in the baseline. The server returned its usual static page, so the query string and User-Agent changed nothing. A 200 only means the request was served, not that the attack worked.
- The traversal request returned **400** (487 bytes). Apache rejected the malformed path, so no file was read.
- No follow-on activity: no further requests, no unusual response sizes, no new connections.

Analyst verdict: attack attempts, no compromise. In a real SOC the response size and status check is what separates "attempted" from "possible compromise". A traversal or injection that returns 200 with a different body size would need escalation.

Noise to expect: the Spotify desktop app on the Windows host broadcast on the lab network and triggered "ET INFO Spotify P2P Client" (priority 3, Not Suspicious Traffic). This is a benign true positive. It was filtered out before the evidence run.

Source attribution: the source is the lab Windows host (curl 8.23.0), which is expected. In production, identify the client, check whether it is an authorized scanner, and check the User-Agent and source reputation.

## 6. Response and recommendations

In a real SOC:
1. Identify the source IP and whether it is internal or external. Check reputation and whether it is an approved scanner or tester.
2. Check the server response for each request (status code and response size) to decide whether any attempt succeeded.
3. Search web logs for other requests from the same source and for the same patterns from other sources, to find the scope.
4. If the source is unauthorized, block it at the firewall or WAF and escalate. If any request succeeded, treat the host as compromised and start incident response.
5. Check the application for the targeted weaknesses (input validation, directory access) even if these attempts failed.

Detection improvements made or recommended:
- Keep the four custom rules, but treat them as lab-grade. Simple string matches can be evaded by double URL encoding, SQL comments (`UN/**/ION`), or changing the User-Agent. The sqlmap User-Agent rule is the easiest to bypass.
- Add status code awareness: alert at higher severity when a suspicious request gets a 200 with an unusual response size.
- Add a threshold or suppression so repeated scanner traffic does not flood the alert queue.
- Add a web application firewall (for example ModSecurity with the OWASP Core Rule Set) in front of the web server for real blocking.
- Monitor sensor health. Alert if `eve.json` stops growing, and use `tail -F` or log rotation settings that make Suricata reopen its files.
- Suricata runs in IDS mode here, so it only alerts. Blocking would need IPS mode, a WAF, or a firewall rule.

## 7. Mapping

- MITRE ATT&CK: T1190 Exploit Public-Facing Application (SQL injection, path traversal and XSS attempts); T1595.002 Active Scanning: Vulnerability Scanning (sqlmap User-Agent).

## 8. Lessons learned

- A default ruleset does not cover everything. The ET rules missed all four requests, even though Suricata parsed them correctly. Check `eve.json` for the `http` events first, to tell "no rule" apart from "no visibility".
- Rules depend on the buffer they inspect. `http.uri` is normalized and `http.uri.raw` is not, so the first path traversal rule silently failed.
- Check that a sensor is writing logs before trusting an empty result. Log rotation left Suricata writing to detached files and made the first run look like "no alerts".
- The same request looks different across tools: Zeek shows the URI decoded, while Suricata and Apache show it encoded.
- A 200 response does not mean an attack worked. Compare response size and content with the baseline.
- A passive sensor can see traffic between two other machines when the interface is in promiscuous mode, which makes this lab close to a real SPAN-port setup.
- Using three independent sources (Suricata alert, Zeek log, Apache log) for the same events gives strong evidence.
