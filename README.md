# Network Traffic Analyzer

Summarize packet metadata from a PCAP file using Scapy.

## Features
- Counts packets by protocol.
- Lists the most frequent source and destination IP addresses.
- Reads an existing PCAP; it does not capture traffic or scan networks.

## Setup and run
```bash
python -m pip install scapy
python traffic_summary.py sample.pcap
```

Place a PCAP you are authorized to analyze in this folder. A sample PCAP is not bundled; you can create one in your own lab with Wireshark.

## Safe use
Analyze only traffic you own or have permission to inspect. Remove personal IPs, hostnames, tokens, and payload data before publishing evidence.
