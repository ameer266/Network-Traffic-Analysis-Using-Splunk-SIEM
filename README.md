# Network-Traffic-Analysis-Using-Splunk
SOC lab capturing network packets in Wireshark and analyzing traffic in Splunk Enterprise
# Network Traffic Analysis Using Splunk SIEM
Recently, I completed a hands-on SOC project on my Windows 11 lab environment (**X-Alpha**) to understand how raw network packets are collected, parsed, and analyzed for security monitoring.

## Workflow
* **Packet Capture:** Captured live network traffic on the `Ethernet0` interface using Wireshark and exported the packet logs into a CSV file.
* **SIEM Ingestion:** Uploaded the CSV dataset into Splunk Enterprise to centralize the logs for analysis.
* **Field Extraction:** Faced unindexed raw CSV lines initially, so I wrote custom regular expressions (`rex`) to extract key fields like Source IP, Destination IP, Protocol, and Packet Length.
* **Threat Hunting & Baseline Queries:** Ran multiple SPL queries to check top talking IPs, traffic volume spikes, unusual protocols, and connection timelines.

---

## SPL Queries & Results

### 1. Connection Timeline by Protocol
Extracted the raw CSV fields using `rex` and tracked protocol distribution across 5-second intervals to inspect connection spikes.

```spl
index="main"
| rex field=_raw "\"(?<no>\d+)\",\"(?<time>[^\"]+)\",\"(?<source>[^\"]+)\",\"(?<destination>[^\"]+)\",\"(?<protocol>[^\"]+)\",\"(?<length>[^\"]+)\""
| timechart span=5s count by protocol
```
![Connection Timeline by Protocol](screenshots/01-connection-timeline.png)

### 2. Traffic Volume & Payload Spikes
Calculated total bytes, megabytes, and average packet sizes per source and destination pair to check for potential data exfiltration.

```spl
index="main"
| rex field=_raw "\"(?<no>\d+)\",\"(?<time>[^\"]+)\",\"(?<source>[^\"]+)\",\"(?<destination>[^\"]+)\",\"(?<protocol>[^\"]+)\",\"(?<length>[^\"]+)\""
| eval length_num = tonumber(length)
| stats sum(length_num) as total_bytes, avg(length_num) as avg_packet_size, count by source, destination
| eval total_mb = round(total_bytes / (1024*1024), 2)
| where total_mb > 1 OR avg_packet_size > 1000
| sort -total_bytes
```
![Traffic Volume and Payload Spikes](screenshots/02-traffic-volume-spikes.png)

### 3. Unusual / Non-Standard Protocol Check
Filtered out standard network protocols (`TCP`, `UDP`, `TLSv1.2`, `TLSv1.3`, `DNS`, `ARP`, `HTTP`) to inspect remaining traffic for anomalies.

```spl
index="main"
| rex field=_raw "\"(?<no>\d+)\",\"(?<time>[^\"]+)\",\"(?<source>[^\"]+)\",\"(?<destination>[^\"]+)\",\"(?<protocol>[^\"]+)\",\"(?<length>[^\"]+)\""
| stats count by protocol
| where NOT protocol IN ("TCP", "UDP", "TLSv1.2", "TLSv1.3", "DNS", "ARP", "HTTP")
| sort -count
```
![Unusual Protocol Check](screenshots/03-unusual-protocols.png)

---

## Key Findings
Identified normal web traffic (**QUIC**, **TLS**) and standard Windows background discovery protocols (**DNS**, **mDNS**, **LLMNR**), confirming baseline network behavior with no signs of data exfiltration or malicious C2 activity.

Working through raw packet logs and fixing field extraction issues gave me solid practical exposure to L1 SOC triage and log analysis.
