#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  RIPv1 — Route Update Sender                                        ║
║                                                                      ║
║  Key RIPv1 Characteristics:                                          ║
║    • Classful routing only — mask is NEVER sent in packet            ║
║    • Destination: 255.255.255.255 (limited broadcast only)           ║
║    • No next-hop, no route-tag, no authentication support            ║
║    • Subnet routes auto-summarised at classful network boundaries    ║
║    • UDP 520 → 520                                                   ║
║                                                                      ║
║  Library : Scapy ≥ 2.5  |  Run as root/sudo                         ║
║  Install : pip install scapy                                         ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import sys, time
from scapy.all import IP, UDP, send
from scapy.layers.rip import RIP, RIPEntry
from igp_utils import require_admin, get_iface_ip, list_interfaces, check_scapy, OS, IS_WINDOWS  # built-in Scapy layer, no load_contrib needed

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — INTERFACE & ADDRESS CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

INTERFACE = "eth0"            # Hint: Outgoing interface name (eth0 / ens33 / wlan0 …).

SRC_IP    = "10.219.18.5"                # Hint: Sender's IP address (the RIPv1 router interface IP).
                              #       Leave as "" to auto-detect from INTERFACE.
                              #       Must be a real unicast IP — RIPv1 receivers check this.

DST_IP    = "10.200.112.87" # Hint: RIPv1 ALWAYS uses limited broadcast.
                              #       Sent to all hosts on the directly connected segment.
                              #       Routers do NOT forward broadcast — link-local only.
                              #       RIPv1 never uses multicast (that is a RIPv2 feature).

SRC_PORT  = 520               # Hint: UDP source port.
                              #       RFC 1058 §3.4 requires the source port to be 520.
                              #       Non-520 source ports cause many routers to silently drop.

DST_PORT  = 520               # Hint: UDP destination port — always 520 for RIP (both v1 & v2).

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — PACKET CONTROL PARAMETERS
# ═══════════════════════════════════════════════════════════════════════

TTL_VALUES   = [6,7]  # Hint: Array of IP TTL values — cycled per packet.
                                       #       RIPv1 standard TTL = 1 (broadcast is link-local).
                                       #       Raising TTL is non-standard but useful in labs/pentest
                                       #       to send updates across router hops.

PACKET_COUNT = 6                       # Hint: Total number of RIPv1 Update packets to transmit.
                                       #       In production, routers send updates every 30 seconds.

INTER_PACKET_DELAY = 0.5               # Hint: Seconds to wait between packets (0 = burst mode).
                                       #       Helps avoid overwhelming slow interfaces in labs.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — NEW ROUTE ADVERTISEMENTS
#
#  ⚠ RIPv1 CLASSFUL RULES (enforced by real routers, not Scapy):
#    • Class A : first octet 1–126   → implicit mask /8
#    • Class B : first octet 128–191 → implicit mask /16
#    • Class C : first octet 192–223 → implicit mask /24
#    • 'mask' key below is used ONLY for display — it is NOT sent in the packet.
#    • 'nexthop' and 'tag' are RIPv2 features — silently ignored here.
#    • Subnets of the same major network are carried ONLY within that
#      major network; they are summarised (dropped) at classful boundaries.
# ═══════════════════════════════════════════════════════════════════════

ROUTES = [
    {
        "network": "10.0.0.0",    # Hint: Class A — first octet 1–126; implied mask = /8.
                                   #       Receivers infer 255.0.0.0 from the first octet.
        "metric":  1,             # Hint: Hop count. 1 = directly connected / one hop away.
                                   #       Valid range: 1–15. 16 = infinity (poison/withdraw).
        "_class":  "A (/8)",      # display only
    },
    {
        "network": "172.16.0.0",  # Hint: Class B — first octet 128–191; implied mask = /16.
        "metric":  3,             # Hint: 3 hops to reach this network.
        "_class":  "B (/16)",
    },
    {
        "network": "192.168.10.0", # Hint: Class C — first octet 192–223; implied mask = /24.
        "metric":  2,
        "_class":  "C (/24)",
    },
    {
        "network": "192.168.20.0",
        "metric":  5,
        "_class":  "C (/24)",
    },
    {
        "network": "10.0.0.0",    # Hint: Poison-reverse example — same network with metric 16.
        "metric":  16,            # Hint: Metric 16 = infinity → signals this route is unreachable.
                                   #       Used in split-horizon with poison-reverse to speed convergence.
        "_class":  "A POISON",
    },
]

# ═══════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════

def get_iface_ip(iface: str) -> str:
    """Return the IPv4 address of *iface*, or raise if unavailable."""
    ip = get_if_addr(iface)
    if ip and ip != "0.0.0.0":
        return ip
    raise RuntimeError(
        f"[!] Cannot auto-detect IP for interface '{iface}'. "
        "Set SRC_IP manually."
    )


def build_ripv1_payload() -> RIP:
    """
    Construct a RIPv1 Response packet with all configured route entries.
    RIPv1 entries: only AF + addr + metric are meaningful.
    mask / nextHop / RouteTag must be zero — receivers expect zeros
    in those fields; non-zero values in a v1 packet cause discard.
    """
    pkt = RIP(
        cmd     = 2,  # Hint: Command — 1 = Request (ask a neighbour for its routing table).
                      #                 2 = Response (send routing table / unsolicited update).
                      #       Periodic updates always use cmd=2.

        version = 1,  # Hint: RIP version field — always 1 for RIPv1.
                      #       Receiving routers running RIPv2 still accept v1 packets
                      #       but treat them as classful (no mask/tag/nexthop).
    )
    for r in ROUTES:
        pkt /= RIPEntry(
            AF       = 2,            # Hint: Address Family Identifier (AFI).
                                     #       2 = IPv4 (the only valid value in RIPv1).
                                     #       0xFFFF would be an auth entry — illegal in v1.

            RouteTag = 0,            # Hint: Route Tag — MUST be 0 in RIPv1.
                                     #       Non-zero values are reserved; v1 receivers
                                     #       that check this field may discard the entry.

            addr     = r["network"], # Hint: Destination network address (classful — no mask).
                                     #       Must be a valid classful network address.
                                     #       Subnet addresses within the same major network
                                     #       ARE allowed when the sender interface shares
                                     #       the same major network.

            mask     = "0.0.0.0",   # Hint: Subnet mask — MUST be 0.0.0.0 in RIPv1.
                                     #       Receivers derive the mask from the address class.
                                     #       Non-zero mask in v1 is a protocol violation.

            nextHop  = "0.0.0.0",  # Hint: Next-Hop — MUST be 0.0.0.0 in RIPv1.
                                     #       Next-hop override is a RIPv2 extension only.

            metric   = r["metric"],  # Hint: Hop count distance.
                                     #       1  = this router is directly connected.
                                     #       2–15 = reachable at that many hops.
                                     #       16 = infinity / unreachable (poison).
                                     #       RIPv1 max diameter = 15 hops.
        )
    return pkt


# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    src_ip      = SRC_IP if SRC_IP else get_iface_ip(INTERFACE)
    rip_payload = build_ripv1_payload()

    print(f"\n{'━' * 68}")
    print(f"  RIPv1 Route Update Sender")
    print(f"{'━' * 68}")
    print(f"  Interface : {INTERFACE}")
    print(f"  SRC IP    : {src_ip}  (port {SRC_PORT})")
    print(f"  DST IP    : {DST_IP}  (port {DST_PORT})  [broadcast]")
    print(f"  TTL Array : {TTL_VALUES}")
    print(f"  Packets   : {PACKET_COUNT}  |  Delay : {INTER_PACKET_DELAY}s")
    print(f"  Routes    : {len(ROUTES)}")
    print(f"{'━' * 68}")
    print(f"  {'Network':<22} {'Class':<10} {'Metric':<8} {'Note'}")
    print(f"  {'─'*22} {'─'*10} {'─'*8} {'─'*20}")
    for r in ROUTES:
        note = "POISON (withdraw)" if r["metric"] == 16 else "new advertisement"
        print(f"  {r['network']:<22} {r['_class']:<10} {r['metric']:<8} {note}")
    print(f"{'━' * 68}\n")
    print(f"  ⚠ mask / nextHop / RouteTag = 0x00 in every entry (RIPv1 requirement)\n")

    for i in range(PACKET_COUNT):
        ttl = TTL_VALUES[i % len(TTL_VALUES)]  # Hint: Cycle through TTL array

        frame = (
            IP(
                src   = src_ip,     # Hint: Sending router's interface IP address.
                                    #       Must be a unicast IP on the outgoing interface.

                dst   = DST_IP,     # Hint: 255.255.255.255 — limited broadcast.
                                    #       Received by all hosts on the local segment.
                                    #       Routers do NOT forward — strictly link-local.

                ttl   = ttl,        # Hint: IP Time-To-Live.
                                    #       Standard = 1 for broadcast updates (link-local).
                                    #       Higher values used in labs / pentest scenarios.

                proto = 17,         # Hint: IP Protocol Number 17 = UDP.
                                    #       RIP is carried over UDP (not TCP).
            ) /
            UDP(
                sport = SRC_PORT,   # Hint: UDP source port — RFC 1058 mandates 520.
                                    #       Many Cisco/Juniper implementations reject
                                    #       RIP packets with non-520 source ports.

                dport = DST_PORT,   # Hint: UDP destination port — always 520 for RIP.
            ) /
            rip_payload
        )

        send(frame, iface=INTERFACE, verbose=False)

        bar  = "▓" * (i + 1) + "░" * (PACKET_COUNT - i - 1)
        note = f"TTL={ttl:<3}  Routes={len(ROUTES)}  {len(frame)}B"
        print(f"  [{bar}] {i+1:>2}/{PACKET_COUNT}  {note}")

        if INTER_PACKET_DELAY > 0 and i < PACKET_COUNT - 1:
            time.sleep(INTER_PACKET_DELAY)

    print(f"\n  ✓ Done — {PACKET_COUNT} RIPv1 Update packet(s) sent.\n")


if __name__ == "__main__":
    require_admin('ripv1_sender.py')
    check_scapy()
    main()
