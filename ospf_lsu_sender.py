#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  IGP Script 2 of 4 — OSPF LSU (Link State Update) Sender           ║
║  Advertises new routes via Type-3 Summary LSA and                   ║
║  Type-5 AS External LSA inside OSPF LSU packets.                   ║
║  Protocol : OSPF (IP Protocol 89 — no TCP/UDP header)              ║
║  Library  : Scapy ≥ 2.5  ·  Run as root/sudo                       ║
║  Install  : pip install scapy                                       ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import sys
from scapy.all import IP, send, load_contrib
from igp_utils import require_admin, get_iface_ip, list_interfaces, check_scapy, OS, IS_WINDOWS

load_contrib("ospf")   # loads scapy.contrib.ospf — must be called before import
from scapy.contrib.ospf import (
    OSPF_Hdr,
    OSPF_LSUpd,
    OSPF_SummaryLSA,
    OSPF_AS_External_LSA,
    OSPF_External_LSA_Route,
)

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — INTERFACE & ADDRESS CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

INTERFACE  = "eth0"       # Hint: Outgoing network interface name.
SRC_IP     = ""           # Hint: This router's IP on the outgoing interface.
                          #       Leave "" to auto-detect from INTERFACE.

DST_IP     = "224.0.0.5" # Hint: AllSPFRouters multicast (224.0.0.5) — all OSPF routers.
                          #       Use 224.0.0.6 (AllDRouters) to target only DR/BDR.
                          #       Can also be a unicast neighbor IP for P2P links.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — OSPF ROUTER IDENTITY
# ═══════════════════════════════════════════════════════════════════════

ROUTER_ID  = "1.1.1.1"   # Hint: OSPF Router ID — 32-bit unique identifier
                          #       formatted as a dotted-decimal IP. Typically the
                          #       highest or loopback IP of the router. Must be unique
                          #       in the OSPF domain.

AREA_ID    = "0.0.0.0"   # Hint: OSPF Area ID — 0.0.0.0 = backbone area (Area 0).
                          #       Non-backbone areas use e.g. 0.0.0.1, 0.0.0.2.
                          #       Area ID is dotted-decimal but represents a 32-bit integer.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — PACKET CONTROL PARAMETERS
# ═══════════════════════════════════════════════════════════════════════

TTL_VALUES   = [1, 2, 4, 8] # Hint: Array of IP TTL values — cycled per packet.
                             #       OSPF standard TTL = 1 for multicast (link-scoped).
                             #       Higher values useful in testing/non-standard topologies.

PACKET_COUNT = 4            # Hint: Total OSPF LSU packets to send.
                             #       In a real network, LSUs are retransmitted until acked.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 4 — NEW ROUTE ADVERTISEMENTS
#  "summary"  → Type-3 Summary LSA  (inter-area routes, originated by ABR)
#  "external" → Type-5 AS Ext. LSA (redistributed routes, originated by ASBR)
# ═══════════════════════════════════════════════════════════════════════

ROUTES = [
    {
        "lsa_type":  "summary",       # Hint: Type-3 = inter-area route from an ABR.
        "network":   "10.20.30.0",    # Hint: Network address being advertised (Link State ID).
        "mask":      "255.255.255.0", # Hint: Subnet mask of the summarized prefix.
        "metric":    100,             # Hint: OSPF cost to reach this network from the ABR.
        "seq":       0x80000001,      # Hint: LSA sequence number — 0x80000001 is the first valid.
                                      #       Higher sequence = newer LSA wins (wraps at 0x7FFFFFFF).
        "ext_ebit":  0,               # (unused for summary)
        "fwdaddr":   "0.0.0.0",
        "ext_tag":   0,
    },
    {
        "lsa_type":  "summary",
        "network":   "172.16.5.0",
        "mask":      "255.255.255.0",
        "metric":    50,
        "seq":       0x80000002,
        "ext_ebit":  0,
        "fwdaddr":   "0.0.0.0",
        "ext_tag":   0,
    },
    {
        "lsa_type":  "external",      # Hint: Type-5 = route redistributed into OSPF (ASBR).
        "network":   "8.8.0.0",       # Hint: External network being injected into OSPF.
        "mask":      "255.255.0.0",
        "metric":    20,              # Hint: External metric from the source protocol.
        "seq":       0x80000001,
        "ext_ebit":  1,               # Hint: E-bit — 0 = Type 1 (adds OSPF cost per hop, comparable).
                                      #                1 = Type 2 (fixed/flat metric, most common).
        "fwdaddr":   "0.0.0.0",       # Hint: Forwarding address. 0.0.0.0 = send traffic to ASBR.
                                      #       Non-zero redirects traffic directly to that IP.
        "ext_tag":   65001,           # Hint: External route tag — arbitrary 32-bit policy value.
    },
    {
        "lsa_type":  "external",
        "network":   "203.0.113.0",   # Hint: Documentation-range prefix (RFC 5737).
        "mask":      "255.255.255.0",
        "metric":    10,
        "seq":       0x80000002,
        "ext_ebit":  0,               # Hint: Type 1 — metric accumulates per hop.
        "fwdaddr":   "0.0.0.0",
        "ext_tag":   0,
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


def build_lsa(r: dict):
    """Return one OSPF LSA object (Summary or AS External)."""
    if r["lsa_type"] == "summary":
        return OSPF_SummaryLSA(
            age      = 1,              # Hint: LSA age in seconds since origination.
                                       #       0 = just originated; 3600 = MaxAge (purge).
            options  = 0x02,           # Hint: Options bits (1-byte).
                                       #       Bit 1 (E=0x02) = router can flood Type-5 LSAs.
                                       #       Bit 5 (O=0x20) = Opaque LSA support.
            type     = 3,             # Hint: LSA type. 3 = Summary LSA (inter-area network).
                                       #       Injected by an Area Border Router (ABR).
            id       = r["network"],  # Hint: Link State ID — for Type-3: the network address.
            adrouter = ROUTER_ID,     # Hint: Advertising Router — this router's Router-ID.
                                       #       Uniquely identifies the originator of this LSA.
            seq      = r["seq"],      # Hint: LSA sequence number. Higher = newer LSA wins.
                                       #       Starts at 0x80000001; wraps to 0x80000001 at max.
            chksum   = None,          # Hint: Fletcher checksum — None = Scapy auto-computes.
            len      = None,          # Hint: Total LSA length in bytes — None = auto.
            mask     = r["mask"],     # Hint: Network mask of the summarized prefix.
            tos      = 0,             # Hint: TOS metric pair. Always 0 for standard routing.
            metric   = r["metric"],   # Hint: Cost to reach this network from the ABR.
                                       #       OSPF uses a 24-bit metric (1–16777214).
        )
    else:  # external
        return OSPF_AS_External_LSA(
            age      = 1,
            options  = 0x02,
            type     = 5,            # Hint: LSA type. 5 = AS External LSA.
                                      #       Flooded throughout the entire OSPF domain.
                                      #       Originated by an AS Boundary Router (ASBR).
            id       = r["network"], # Hint: Link State ID — for Type-5: the external network.
            adrouter = ROUTER_ID,
            seq      = r["seq"],
            chksum   = None,
            len      = None,
            mask     = r["mask"],    # Hint: Mask of the external network.
            externalroutes = [
                OSPF_External_LSA_Route(
                    ebit    = r["ext_ebit"],  # Hint: E-bit in metric field.
                                              #       0 = Type 1 (comparable w/ internal cost).
                                              #       1 = Type 2 (fixed; ignores internal cost).
                    metric  = r["metric"],    # Hint: External cost — from the source protocol.
                    fwdaddr = r["fwdaddr"],   # Hint: Forwarding address (usually 0.0.0.0).
                    tag     = r["ext_tag"],   # Hint: Arbitrary 32-bit tag for routing policy.
                )
            ],
        )


# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    src_ip = SRC_IP if SRC_IP else get_iface_ip(INTERFACE)
    lsas   = [build_lsa(r) for r in ROUTES]

    print(f"\n{'━' * 65}")
    print(f"  OSPF LSU (Link State Update) — Route Advertisement Sender")
    print(f"{'━' * 65}")
    print(f"  Interface : {INTERFACE}")
    print(f"  SRC IP    : {src_ip}  →  DST IP : {DST_IP}")
    print(f"  Router ID : {ROUTER_ID}  |  Area : {AREA_ID}")
    print(f"  IP Proto  : 89 (OSPF — no UDP/TCP header)")
    print(f"  TTL Array : {TTL_VALUES}")
    print(f"  Packets   : {PACKET_COUNT}  |  LSAs in each : {len(lsas)}")
    print(f"{'━' * 65}")
    for r in ROUTES:
        print(f"  [LSA-{3 if r['lsa_type']=='summary' else 5}]  "
              f"{r['network']:<18} {r['mask']:<18}  metric={r['metric']}")
    print(f"{'━' * 65}\n")

    for i in range(PACKET_COUNT):
        ttl = TTL_VALUES[i % len(TTL_VALUES)]  # Hint: Cycle through TTL array

        # ── OSPF Header ──────────────────────────────────────────────
        ospf_hdr = OSPF_Hdr(
            version  = 2,          # Hint: OSPF version. 2 = OSPFv2 (IPv4); 3 = OSPFv3 (IPv6).
            type     = 4,          # Hint: Packet type.
                                   #       1=Hello  2=DBDesc  3=LSReq  4=LSUpdate  5=LSAck
            src      = ROUTER_ID,  # Hint: Originating Router-ID (looks like IP, not necessarily one).
            area     = AREA_ID,    # Hint: Area this OSPF packet belongs to.
            chksum   = None,       # Hint: OSPF checksum — None = Scapy auto-computes.
            authtype = 0,          # Hint: Auth type. 0=None  1=Cleartext  2=MD5 (RFC 2328).
            authdata = 0,          # Hint: Auth data — password hash or 0 if authtype=0.
        )

        # ── OSPF LSU Wrapper ─────────────────────────────────────────
        ospf_lsu = OSPF_LSUpd(
            lsacount = len(lsas),  # Hint: Number of LSAs carried in this Update packet.
        )

        # Stack all LSAs onto the LSU
        frame_ospf = ospf_hdr / ospf_lsu
        for lsa in lsas:
            frame_ospf /= lsa

        # ── IP Header ────────────────────────────────────────────────
        frame = IP(
            src   = src_ip,  # Hint: IP address of the outgoing OSPF interface.
            dst   = DST_IP,  # Hint: 224.0.0.5 = AllSPFRouters (all OSPF routers on segment).
            ttl   = ttl,     # Hint: IP TTL. OSPF multicast standard = 1 (link-local scope).
            proto = 89,      # Hint: IP Protocol 89 = OSPF. OSPF sits directly above IP.
                             #       No UDP or TCP wrapper — OSPF has its own reliability.
        ) / frame_ospf

        send(frame, iface=INTERFACE, verbose=False)
        print(f"  → [{i+1:>2}/{PACKET_COUNT}]  TTL={ttl:<3}  "
              f"LSAs={len(lsas)}  RouterID={ROUTER_ID}  Bytes={len(frame)}")

    print(f"\n  ✓ Done — {PACKET_COUNT} OSPF LSU packet(s) sent "
          f"with {len(ROUTES)} LSA(s).\n")


if __name__ == "__main__":
    require_admin('ospf_lsu_sender.py')
    check_scapy()
    main()
