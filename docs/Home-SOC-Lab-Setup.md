# Home SOC Lab Setup: Suricata + Zeek on Kali (VirtualBox)

Date built: 6 Dec 2026
Purpose: Detection lab for SOC L1 portfolio. Planned scenarios: port scan, DNS tunneling, suspicious HTTP payload, each documented as an incident report.

---

## 1. Architecture

| Component | Details |
|---|---|
| Host | Windows 11, ~15 GB RAM (about 6 GB free during build) |
| Hypervisor | VirtualBox |
| Sensor VM | Kali Linux 2026.3 (pre-built VirtualBox image), 3 GB RAM, 2 CPUs |
| Attacker (for now) | Windows host, using Nmap |
| Target (planned) | Ubuntu Server VM with Apache, 1.5 GB RAM, IP 192.168.56.20 |
| Lab network | VirtualBox Host-Only network, 192.168.56.0/24, DHCP disabled |

```
Windows host (192.168.56.1) ----\
                                 [Host-only network 192.168.56.0/24]
Kali sensor  (192.168.56.10) ---/   <- Suricata + Zeek watch eth1
(also has eth0 = NAT 10.0.2.15 for internet)
```

---

## 2. Network configuration

### 2.1 VirtualBox host-only network
- Existing adapter "VirtualBox Host-Only Ethernet Adapter" at 192.168.56.1/24.
- DHCP server **disabled**, so every VM needs a static IP.

### 2.2 Kali VM adapters
| Adapter | Mode | Purpose |
|---|---|---|
| Adapter 1 | NAT | Internet access (apt installs, rule downloads). Shows as `eth0`, IP 10.0.2.15 |
| Adapter 2 | Host-only | Isolated lab network. Shows as `eth1` |

- Adapter 2 **Promiscuous Mode = Allow All**. This lets the sensor see packets not addressed to it.

### 2.3 Static IP on eth1
```
sudo nmcli con add type ethernet ifname eth1 con-name labnet ipv4.method manual ipv4.addresses 192.168.56.10/24
sudo nmcli con up labnet
```
- No gateway was set on purpose. Internet traffic keeps going through eth0 (NAT).
- Verified with `ip a show eth1` and `ping 192.168.56.1` (0% loss).

---

## 3. Suricata (alerting / IDS)

### 3.1 Install and rules
```
sudo apt update
sudo apt install suricata -y
sudo suricata-update
```
- Installed version: Suricata 8.0.8.
- `suricata-update` downloaded the Emerging Threats Open ruleset into `/var/lib/suricata/rules/suricata.rules` (~45 MB, 53,670 rules).

### 3.2 Config changes in `/etc/suricata/suricata.yaml`
```
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
sudo sed -i 's|^\(\s*HOME_NET:\).*|\1 "[192.168.56.0/24]"|' /etc/suricata/suricata.yaml
sudo sed -i '0,/- interface: eth0/s//- interface: eth1/' /etc/suricata/suricata.yaml
```
- `HOME_NET` = the lab subnet, so rules can tell "our" network from "external".
- af-packet capture interface changed from `eth0` to `eth1`.

### 3.3 Custom test rule
File: `/var/lib/suricata/rules/local.rules`
```
alert icmp any any -> $HOME_NET any (msg:"LAB ICMP test"; sid:1000001; rev:1;)
```
Rule anatomy: action (`alert`), protocol (`icmp`), source (`any any`), direction (`->`), destination (`$HOME_NET any`), options in parentheses (message, unique signature ID, revision).

Added to the config so Suricata loads it:
```
sudo sed -i '/- suricata.rules/a\  - local.rules' /etc/suricata/suricata.yaml
```

### 3.4 Test and run
```
sudo suricata -T -c /etc/suricata/suricata.yaml -v     # config test: 53,671 rules loaded, 0 failed
sudo suricata -c /etc/suricata/suricata.yaml -i eth1   # run (stays in the terminal)
sudo tail -f /var/log/suricata/fast.log                # live alerts
```
- Test: `ping 192.168.56.10` from Windows produced two "LAB ICMP test" alerts (request and reply), because both IPs are inside HOME_NET.

Log files:
- `/var/log/suricata/fast.log`: one-line alerts
- `/var/log/suricata/eve.json`: detailed JSON events (alerts plus protocol metadata)

---

## 4. Zeek (traffic logging / investigation)

### 4.1 Install
The Kali repo package failed with a dependency error: `zeek` required `libc6 (< 2.38)` but the system has 2.43. So the official Zeek repo for Debian Testing (Kali is based on it) was used:
```
echo 'deb http://download.opensuse.org/repositories/security:/zeek/Debian_Testing/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/Debian_Testing/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update
sudo apt install zeek -y
```
- The installer asked mail-agent (`dma`) questions: mail name left as `kali`, smarthost left empty. Not needed for the lab.
- Installed version: Zeek 9.0.2, in `/opt/zeek`.
- PATH: `echo 'export PATH=/opt/zeek/bin:$PATH' >> ~/.zshrc`

### 4.2 Config
```
sudo sed -i 's/^interface=.*/interface=eth1/' /opt/zeek/etc/node.cfg
echo '192.168.56.0/24    Lab network' | sudo tee -a /opt/zeek/etc/networks.cfg
```
- `node.cfg`: standalone node, `interface=eth1`.
- `networks.cfg`: tells Zeek which ranges are local.

### 4.3 Run
```
sudo /opt/zeek/bin/zeekctl deploy    # start (or restart with new config)
sudo /opt/zeek/bin/zeekctl status
sudo /opt/zeek/bin/zeekctl stop
```
Logs are in `/opt/zeek/logs/current/`: `conn.log` (all connections), `dns.log`, `notice.log`, and later `http.log` and others as traffic appears.

- Verified: `conn.log` showed normal Windows background traffic (mDNS to 224.0.0.251, LLMNR to 224.0.0.252, NetBIOS port 137, SSDP to 239.255.255.250), and the 10-packet ping appeared as an ICMP entry.

---

## 5. Why two tools

| Tool | Role |
|---|---|
| Suricata | Rule-based detection. Generates **alerts** ("something suspicious matched a signature"). |
| Zeek | Rich protocol **logs**. Used to investigate what actually happened around an alert. |

This mirrors a real SOC workflow: an alert fires, then the analyst pivots into logs for context.

---

## 6. Session startup checklist (nothing auto-starts after boot)

1. `sudo /opt/zeek/bin/zeekctl deploy`
2. `sudo suricata -c /etc/suricata/suricata.yaml -i eth1` (leave running)
3. `sudo tail -f /var/log/suricata/fast.log` (second terminal)
4. Generate traffic from Windows (for example `ping -n 10 192.168.56.10`)

---

## 7. Snapshot

VirtualBox snapshot **"Clean Lab (Zeek+Suricata)"** taken on 6 Dec 2026, 19:19. Restore it if a simulation breaks something.

---

## 8. Problems hit and fixed (good interview material)

| Problem | Cause | Fix |
|---|---|---|
| `apt install zeek` failed with unsatisfied dependencies | Kali repo's Zeek build needed an older libc6 than the system has | Added the official Zeek repo for Debian Testing |
| `zsh: bad pattern: ^[[200~sudo` | Paste glitch (bracketed paste characters) | Ctrl+C and re-run the command |
| Only 6 GB free RAM on host | Windows plus browser usage | Reduced the plan to Kali only for now, Ubuntu target later |

---

## 9. Next steps
- Install Nmap on Windows and run **Scenario 1: port scan** against 192.168.56.10.
- Build the Ubuntu Server target (Apache) at 192.168.56.20.
- Scenario 2: DNS tunneling (lab VMs only). Scenario 3: suspicious HTTP payload.
- Write one incident report per scenario using the report template. Defang any IOCs in the reports.

---

## 10. Concepts to be able to explain
- Why two adapters (NAT for internet, host-only for isolation)
- What promiscuous mode does and why a sensor needs it
- Why a static IP is needed when DHCP is off
- What `HOME_NET` means and how rules use it
- How to read a Suricata rule, field by field
- Difference between an IDS alert (Suricata) and network metadata logs (Zeek)
- Why the Zeek install failed and how it was fixed
