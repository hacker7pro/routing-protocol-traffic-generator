#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  IGP Script 3 of 4 — EIGRP Route Update Sender                     ║
║  Sends EIGRP Update packets advertising internal and external routes ║
║  Protocol : EIGRP (IP Protocol 88 — no TCP/UDP header)             ║
║  Library  : Scapy ≥ 2.5  ·  Run as root/sudo                       ║
║  Install  : pip install scapy                                       ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import sys
from scapy.all import IP, send, load_contrib
from igp_utils import require_admin, get_iface_ip, list_interfaces, check_scapy, OS, IS_WINDOWS

load_contrib("eigrp")  # loads scapy.contrib.eigrp
from scapy.contrib.eigrp import (
    EIGRP,
    EIGRPParam,     # TLV 0x0001 — metric parameters K-values
    EIGRPSwVer,     # TLV 0x0004 — software version
    EIGRPIntRoute,  # TLV 0x0102 — internal (native EIGRP) route
    EIGRPExtRoute,  # TLV 0x0103 — external (redistributed) route
)

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — INTERFACE & ADDRESS CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

INTERFACE  = "eth0"        # Hint: Outgoing interface name.
SRC_IP     = ""            # Hint: Source IP of this EIGRP router.
                           #       "" = auto-detect from INTERFACE.

DST_IP     = "224.0.0.10"  # Hint: EIGRP All-Routers multicast group (IANA assigned).
                            #       All EIGRP-enabled routers on the segment join this group.
                            #       Can also be a unicast neighbor IP for P2P/manual sessions.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — EIGRP PROCESS CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

AS_NUMBER  = 100          # Hint: EIGRP Autonomous System Number.
                          #       Neighbors must share the same ASN to form adjacency.
                          #       Range: 1–65535.

ROUTER_ID  = "2.2.2.2"   # Hint: EIGRP Router ID — 32-bit unique ID, dotted-decimal.
                          #       Used to prevent routing loops (highest loopback or manual).
                          #       Becomes the originrouter field in external routes.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — PACKET CONTROL PARAMETERS
# ═══════════════════════════════════════════════════════════════════════

TTL_VALUES   = [1, 2, 4, 8, 16, 32]  # Hint: Array of IP TTL values — cycled per packet.
                                       #       EIGRP multicast standard TTL = 2.
                                       #       TTL > 1 allows crossing router hops in labs.

PACKET_COUNT = 6                       # Hint: Total number of EIGRP Update packets to send.
SEQ_START    = 100                     # Hint: Starting EIGRP sequence number.
                                       #       Used for reliable transport (acknowledgment).
                                       #       Incremented per packet.

# ══════════════════════════════════════════════════════════════════════
#  SECTION 4 — EIGRP COMPOSITE METRIC PRIMER
#  EIGRP metric = 256 × [ (K1 × BW) + (K3 × Delay) ]   (default K1=K3=1, rest=0)
#  BW    = 10^7 / bandwidth_kbps    (inverse bandwidth, normalised)
#  Delay = delay_tens_of_microseconds / 10
# ══════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 5 — NEW ROUTE ADVERTISEMENTS
#  "internal" → native EIGRP route (TLV 0x0102)
#  "external" → redistributed from another protocol (TLV 0x0103)
# ═══════════════════════════════════════════════════════════════════════

ROUTES = [
    {
        "type":        "internal",     # Hint: Originated within EIGRP AS (not redistributed).
        "network":     "10.10.10.0",   # Hint: Destination network being advertised.
        "mask":        24,             # Hint: Prefix length in bits (EIGRP uses prefix, not mask).
        "nexthop":     "0.0.0.0",      # Hint: Next-hop. 0.0.0.0 = use the sender's source IP.
        "delay":       128000,         # Hint: Delay in tens-of-microseconds (10µs units).
                                       #       T1/serial default = 20000; Ethernet = 100; lo = 5000.
                                       #       128000 ≈ 1.28 s (old high-delay link).
        "bandwidth":   10000000,       # Hint: Inverse-bandwidth in Kbps.
                                       #       10000000 = 10 Gbps; 1544 = T1; 64 = 64Kbps.
                                       #       Smaller value → higher metric → less preferred.
        "mtu":         1500,           # Hint: MTU in bytes — smallest MTU along the path.
        "hopcount":    1,              # Hint: Hop count. EIGRP drops routes at max-hops (default 100).
        "reliability": 255,            # Hint: Reliability — 255/255 = 100% reliable link.
                                       #       Affects metric when K5 (reliability) K-value ≠ 0.
        "load":        1,              # Hint: Link load — 1/255 = unloaded (best).
                                       #       255 = fully loaded. Affects metric when K2 ≠ 0.
    },
    {
        "type":        "internal",
        "network":     "192.168.100.0",
        "mask":        24,
        "nexthop":     "0.0.0.0",
        "delay":       5000,
        "bandwidth":   1000000,
        "mtu":         1500,
        "hopcount":    2,
        "reliability": 255,
        "load":        1,
    },
    {
        "type":        "internal",
        "network":     "172.31.0.0",
        "mask":        16,
        "nexthop":     "0.0.0.0",
        "delay":       25600,
        "bandwidth":   1544,          # Hint: T1 bandwidth (1.544 Mbps ≈ 1544 Kbps).
        "mtu":         1500,
        "hopcount":    3,
        "reliability": 220,
        "load":        10,
    },
    {
        "type":          "external",    # Hint: Route redistributed into EIGRP from another protocol.
        "network":       "8.8.8.0",    # Hint: External network being injected.
        "mask":          24,
        "nexthop":       "0.0.0.0",
        "delay":         5000,
        "bandwidth":     10000000,
        "mtu":           1500,
        "hopcount":      1,
        "reliability":   255,
        "load":          1,
        "ext_proto":     9,            # Hint: External protocol code.
                                       #       1=IGRP  2=EIGRP  4=BGP  8=ISIS  9=OSPF  13=RIP  17=Static.
        "ext_metric":    100,          # Hint: Metric of this route in the source protocol.
                                       #       e.g., OSPF cost=100 before redistribution.
        "ext_asn":       65001,        # Hint: AS number of the source routing protocol instance.
        "ext_tag":       0,            # Hint: Route tag inherited from source protocol.
        "ext_flags":     0,            # Hint: External flags — 0x01=candidate default route.
    },
]

# ═══════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════

def get_iface_ip(iface: str) -> str:
    ip = get_if_addr(iface)
    if ip and ip != "0.0.0.0":
        return ip
    raise RuntimeError(
        f"[!] Cannot auto-detect IP for '{iface}'. Set SRC_IP manually."
    )


def build_route_tlvs() -> list:
    """Return a list of EIGRP route TLV objects."""
    tlvs = []
    for r in ROUTES:
        if r["type"] == "internal":
            tlv = EIGRPIntRoute(
                nexthop     = r["nexthop"],     # Hint: Next-hop IP. 0.0.0.0 = originator is next-hop.
                delay       = r["delay"],        # Hint: Delay component of composite metric (10µs units).
                bandwidth   = r["bandwidth"],    # Hint: Bandwidth component (inverse-Kbps; lower = faster).
                mtu         = r["mtu"],          # Hint: Smallest MTU in the path (3-byte field).
                hopcount    = r["hopcount"],     # Hint: Hop count — EIGRP discards at configured max.
                reliability = r["reliability"],  # Hint: Link reliability (255 = 100%). K5-weighted.
                load        = r["load"],         # Hint: Link utilisation (1=min, 255=max). K2-weighted.
                mask        = r["mask"],         # Hint: Prefix length in bits (e.g., 24 for a /24).
                dst         = r["network"],      # Hint: Destination network address.
            )
        else:  # external
            tlv = EIGRPExtRoute(
                nexthop        = r["nexthop"],
                originrouter   = ROUTER_ID,       # Hint: Router-ID of the ASBR redistributing this route.
                originasn      = r["ext_asn"],    # Hint: AS number of the source routing protocol.
                tag            = r["ext_tag"],    # Hint: 32-bit route tag from the source protocol.
                externalMetric = r["ext_metric"], # Hint: Metric value inside the source protocol.
                reserved       = 0,              # Hint: Reserved field — always 0.
                externalProto  = r["ext_proto"],  # Hint: Source protocol identifier (see ROUTES above).
                flagsdst       = r["ext_flags"],  # Hint: Flags — 0x01=candidate default route.
                delay          = r["delay"],
                bandwidth      = r["bandwidth"],
                mtu            = r["mtu"],
                hopcount       = r["hopcount"],
                reliability    = r["reliability"],
                load           = r["load"],
                mask           = r["mask"],
                dst            = r["network"],
            )
        tlvs.append(tlv)
    return tlvs


# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    src_ip = SRC_IP if SRC_IP else get_iface_ip(INTERFACE)
    tlvs   = build_route_tlvs()

    print(f"\n{'━' * 65}")
    print(f"  EIGRP Route Update — New Route Advertisement Sender")
    print(f"{'━' * 65}")
    print(f"  Interface : {INTERFACE}")
    print(f"  SRC IP    : {src_ip}  →  DST IP : {DST_IP}")
    print(f"  AS Number : {AS_NUMBER}  |  Router ID : {ROUTER_ID}")
    print(f"  IP Proto  : 88 (EIGRP — no UDP/TCP header)")
    print(f"  TTL Array : {TTL_VALUES}")
    print(f"  Packets   : {PACKET_COUNT}  |  Routes advertised : {len(ROUTES)}")
    print(f"{'━' * 65}")
    for r in ROUTES:
        rtype = "INT" if r["type"] == "internal" else "EXT"
        print(f"  [{rtype}]  {r['network']:<20}/{r['mask']:<4}  "
              f"delay={r['delay']:<8}  bw={r['bandwidth']}")
    print(f"{'━' * 65}\n")

    for i in range(PACKET_COUNT):
        ttl = TTL_VALUES[i % len(TTL_VALUES)]  # Hint: Cycle through TTL array
        seq = SEQ_START + i                     # Hint: Increment sequence number per packet

        # ── EIGRP Packet ─────────────────────────────────────────────
        eigrp_pkt = EIGRP(
            ver    = 2,         # Hint: EIGRP version — always 2 for EIGRP (not IGRP).
            opcode = 1,         # Hint: Opcode identifies packet function.
                                #       1=Update  2=Request  3=Query  4=Reply  5=Hello  6=SIA-Query  7=SIA-Reply
            flags  = 0x00,      # Hint: Flags (32-bit).
                                #       Bit 0 (0x01) = Init — first Update in a new adjacency.
                                #       Bit 1 (0x02) = EOT  — last Update (end of table sync).
                                #       Bit 2 (0x04) = CR   — Conditional Receive mode.
            seq    = seq,       # Hint: Sequence number for EIGRP Reliable Transport Protocol (RTP).
                                #       Recipient must ACK Update/Query/Reply with this number.
            ack    = 0,         # Hint: Acknowledgment number. 0 = not ACKing anything in this packet.
                                #       Non-zero when piggybacking an ACK onto a data packet.
            vrid   = 0,         # Hint: Virtual Router ID.
                                #       0 = unicast IPv4 address family. 1+ for EIGRP Named Mode VRFs.
            asn    = AS_NUMBER, # Hint: Autonomous System Number — must match the neighbor's ASN.
                                #       Mismatch = no adjacency formed.
        )

        # Append K-values TLV (optional but expected by real routers)
        eigrp_pkt /= EIGRPParam(
            k1 = 1,  # Hint: K1 — Bandwidth weight. 1=enabled (default). Affects metric formula.
            k2 = 0,  # Hint: K2 — Load weight. 0=disabled (default).
            k3 = 1,  # Hint: K3 — Delay weight. 1=enabled (default).
            k4 = 0,  # Hint: K4 — Reliability numerator weight. 0=disabled (default).
            k5 = 0,  # Hint: K5 — Reliability denominator weight. 0=disabled (default).
            holdtime = 15,  # Hint: Hold time in seconds (3× Hello interval = 15s for LAN).
                            #       Neighbor removed if no Hello received within hold time.
        )

        # Append route TLVs
        for tlv in tlvs:
            eigrp_pkt /= tlv

        # ── IP Header ────────────────────────────────────────────────
        frame = IP(
            src   = src_ip,  # Hint: Sending EIGRP router's interface IP.
            dst   = DST_IP,  # Hint: 224.0.0.10 = All EIGRP Routers multicast;
                             #       or unicast IP for specific neighbor.
            ttl   = ttl,     # Hint: TTL. EIGRP multicast standard = 2 (can cross one router).
            proto = 88,      # Hint: IP Protocol 88 = EIGRP. Sits directly above IP.
                             #       No UDP/TCP header — EIGRP uses its own reliable transport.
        ) / eigrp_pkt

        send(frame, iface=INTERFACE, verbose=False)
        print(f"  → [{i+1:>2}/{PACKET_COUNT}]  TTL={ttl:<3}  SEQ={seq}  "
              f"Routes={len(ROUTES)}  ASN={AS_NUMBER}  Bytes={len(frame)}")

    print(f"\n  ✓ Done — {PACKET_COUNT} EIGRP Update(s) sent "
          f"with {len(ROUTES)} route(s).\n")


if __name__ == "__main__":
    require_admin('eigrp_update_sender.py')
    check_scapy()
    main()
