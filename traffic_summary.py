#!/usr/bin/env python3
"""Summarize protocol and IP metadata from an authorized PCAP file."""
import argparse
from collections import Counter
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path, help="Path to a PCAP/PCAPNG file")
    args = parser.parse_args()
    if not args.pcap.is_file():
        parser.error(f"File not found: {args.pcap}")

    try:
        from scapy.all import rdpcap, IP, IPv6, TCP, UDP, DNS, ICMP
    except ImportError:
        parser.error("Scapy is required. Install it with: python -m pip install scapy")

    packets = rdpcap(str(args.pcap))
    protocols, sources, destinations = Counter(), Counter(), Counter()

    for packet in packets:
        if packet.haslayer(TCP):
            protocols["TCP"] += 1
        elif packet.haslayer(UDP):
            protocols["UDP"] += 1
        elif packet.haslayer(ICMP):
            protocols["ICMP"] += 1
        else:
            protocols["Other"] += 1
        if packet.haslayer(DNS):
            protocols["DNS"] += 1
        if packet.haslayer(IP):
            sources[packet[IP].src] += 1
            destinations[packet[IP].dst] += 1
        elif packet.haslayer(IPv6):
            sources[packet[IPv6].src] += 1
            destinations[packet[IPv6].dst] += 1

    print(f"Packets analyzed: {len(packets)}")
    print("\nProtocol counts:")
    for name, count in protocols.most_common():
        print(f"  {name}: {count}")
    print("\nTop source addresses:")
    for address, count in sources.most_common(10):
        print(f"  {address}: {count}")
    print("\nTop destination addresses:")
    for address, count in destinations.most_common(10):
        print(f"  {address}: {count}")

if __name__ == "__main__":
    main()
