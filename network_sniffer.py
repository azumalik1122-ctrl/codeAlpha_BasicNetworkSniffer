from scapy.all import *

def process_packet(packet):

    if packet.haslayer(IP):

        print("=" * 50)

        print(f"Source IP      : {packet[IP].src}")
        print(f"Destination IP : {packet[IP].dst}")
        print(f"Protocol       : {packet[IP].proto}")

        if packet.haslayer(TCP):
            print("Protocol Name  : TCP")

        elif packet.haslayer(UDP):
            print("Protocol Name  : UDP")

        elif packet.haslayer(ICMP):
            print("Protocol Name  : ICMP")

print("Starting Packet Sniffer...")

sniff(prn=process_packet, store=False)
