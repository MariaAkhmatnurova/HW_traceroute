import argparse
import ipaddress
import re
import socket

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, ICMPv6DestUnreach, ICMPv6EchoRequest
from scapy.sendrecv import sr1

import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

conf.verb = 0


def whois(server, query):
    try:
        with socket.create_connection((server, 43), timeout=3) as s:
            s.sendall((query + "\r\n").encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
        return data.decode(errors="ignore")
    except OSError:
        return ""


def get_as(ip):
    m = re.search(r"^(?:refer|whois):\s*(\S+)", whois("whois.iana.org", ip), re.M | re.I)
    if not m:
        return "-"
    server = m.group(1)
    query = f"n + {ip}" if "arin" in server else ip
    m = re.search(r"^(?:origin|originas|aut-num):\s*(AS\d+)",
                  whois(server, query), re.M | re.I)
    if m:
        return m.group(1)
    m = re.search(r"^\s*(\d+)\s*\|", whois("whois.cymru.com", f"-v {ip}"), re.M)
    return f"AS{m.group(1)}" if m else "-"


def build_packet(dst, ttl, proto, port):
    v6 = ":" in dst
    ip = IPv6(dst=dst, hlim=ttl) if v6 else IP(dst=dst, ttl=ttl)
    if proto == "icmp":
        return ip / (ICMPv6EchoRequest() if v6 else ICMP())
    if proto == "tcp":
        return ip / TCP(dport=port, flags="S")
    return ip / UDP(dport=port)


def reached(resp, dst):
    if ipaddress.ip_address(resp.src) == ipaddress.ip_address(dst):
        return True
    return (resp.haslayer(ICMP) and resp[ICMP].type == 3) or resp.haslayer(ICMPv6DestUnreach)


def main():
    p = argparse.ArgumentParser(usage="traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}")
    p.add_argument("-t", type=float, default=2, help="таймаут ответа, с (по умолчанию 2)")
    p.add_argument("-p", type=int, help="порт (для tcp/udp)")
    p.add_argument("-n", type=int, default=30, help="максимальное количество запросов")
    p.add_argument("-v", action="store_true", help="номер AS")
    p.add_argument("ip")
    p.add_argument("proto", choices=["tcp", "udp", "icmp"])
    a = p.parse_args()

    port = a.p or (80 if a.proto == "tcp" else 33434)

    for ttl in range(1, a.n + 1):
        pkt = build_packet(a.ip, ttl, a.proto, port)
        resp = sr1(pkt, timeout=a.t)
        if resp is None:
            print(f"{ttl} *")
            continue
        ms = (resp.time - pkt.sent_time) * 1000
        line = f"{ttl} {resp.src} {ms:.2f}ms"
        if a.v:
            line += f" {get_as(resp.src)}"
        print(line)
        if reached(resp, a.ip):
            break


if __name__ == "__main__":
    main()