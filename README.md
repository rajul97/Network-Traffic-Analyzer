# Network Traffic Analyzer

**A lightweight Python network intrusion detector that sniffs live TCP traffic with Scapy and raises alerts for SYN floods and port scans.**

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-packet_capture-1f6feb?style=flat-square)
![MITRE](https://img.shields.io/badge/MITRE-T1046_%7C_T1498-E20000?style=flat-square)

---

## What it detects

| Detection | Logic | Default threshold | MITRE ATT&CK |
|---|---|---|---|
| **SYN flood** | Counts packets with only the SYN flag set, per source IP | > 100 SYNs | [T1498](https://attack.mitre.org/techniques/T1498/) Network Denial of Service |
| **Port scan** | Tracks the set of distinct destination ports touched by each source IP | > 10 ports | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery |

Each alert is printed to the console and appended to `logs/suspicious_activity.log`:

```
[ALERT] 2025-03-18 10:14:02 - Possible Port Scanning detected from 192.168.56.101
[ALERT] 2025-03-18 10:14:09 - Possible SYN Flood attack from 192.168.56.101
```

## How it works

```
 network interface ──► scapy.sniff(filter="tcp") ──► detect_suspicious_activity(packet)
                                                        ├── SYN counter per src IP
                                                        ├── distinct dst ports per src IP
                                                        └── threshold hit → console + log file
```

## Getting started

```bash
git clone https://github.com/rajul97/Network-Traffic-Analyzer.git
cd Network-Traffic-Analyzer
pip install -r requirements.txt

cd src
sudo python analyzer.py        # packet capture needs root / admin
```

On Windows, install [Npcap](https://npcap.com/) and run the terminal as Administrator.

**Try it in a lab:** from a second VM run `nmap -sS <analyzer-host>` and watch the port-scan alert fire.

Tune thresholds in `src/config.py`:

```python
SYN_THRESHOLD = 100
PORT_SCAN_THRESHOLD = 10
```

## Tests

```bash
cd src && python -m unittest discover -s ../tests
```

## Project structure

```
Network-Traffic-Analyzer/
├── src/
│   ├── analyzer.py   capture loop and detection logic
│   ├── config.py     thresholds
│   └── logger.py     writes logs/suspicious_activity.log
├── tests/test_analyzer.py
└── logs/
```

## Limitations and roadmap

- Counters never reset, so a busy legitimate host will eventually trip the thresholds. Next step: sliding time windows.
- Only TCP is inspected. Planned: UDP and ICMP sweep detection, ARP-spoofing detection.
- Planned: JSON output so alerts can be shipped to Wazuh or Splunk.

## Ethical use

Only capture traffic on networks you own or are authorised to monitor.

---

**[Rajul Gupta](https://github.com/rajul97)** · SOC Analyst · London
