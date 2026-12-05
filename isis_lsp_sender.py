#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  IGP Script 4 of 4 — IS-IS LSP (Link State PDU) Sender            ║
║  Advertises new IP prefixes via IS-IS L1/L2 LSPs (TLV-135)        ║
║                                                                    ║
║  Protocol : IS-IS runs directly over Ethernet (IEEE 802.3 + LLC)   ║
║             — NO IP header. DSAP = SSAP = 0xFE.                   ║
║                                                                    ║
║  ⚠ TTL Note: IS-IS has NO IP TTL.                                  ║
║    TTL_VALUES here controls "Remaining Lifetime" — how long (in s) ║
║    neighbours consider this LSP valid before it expires.           ║
║    Setting Remaining Lifetime = 0 purges/withdraws the LSP.       ║
║                                                                    ║
║  Library  : Scapy ≥ 2.5  ·  Run as root/sudo                       ║
║  Install  : pip install scapy                                       ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import sys
from scapy.all import Dot3, LLC, sendp, load_contrib
from igp_utils import require_admin, get_iface_ip, get_iface_mac, list_interfaces, check_scapy, OS, IS_WINDOWS

load_contrib("isis")  # loads scapy.contrib.isis
from scapy.contrib.isis import (
    ISIS_L1_LSP,
    ISIS_L2_LSP,
    ISIS_NLPIDTlv,
    ISIS_AreaTlv,
    ISIS_IPInterfaceAddressesTlv,
    ISIS_ExtendedIPReachabilityTlv,
    ISIS_ExtendedIPPrefix,
)

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — INTERFACE & ADDRESS CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

INTERFACE   = "eth0"            # Windows: use adapter friendly name, e.g. "Ethernet"
#                                 Run: python -c "from igp_utils import list_interfaces; list_interfaces()"              # Hint: Outgoing interface name.
SRC_MAC     = ""                  # Hint: Source MAC address.
                                  #       "" = auto-detect from INTERFACE.

# IS-IS multicast destination MACs (standardised by IEEE/ISO):
DST_MAC_L1  = "01:80:c2:00:00:14"  # Hint: AllL1ISs — all Level-1 IS-IS routers on segment.
DST_MAC_L2  = "01:80:c2:00:00:15"  # Hint: AllL2ISs — all Level-2 IS-IS routers on segment.
# Alternative Cisco MACs (also valid): 09:00:2b:00:00:05 (L1), 09:00:2b:00:00:06 (L2)

ISIS_LEVEL  = 1                   # Hint: IS-IS level. 1 = intra-area (L1 router).
                                  #                    2 = inter-area/backbone (L2 router).

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — IS-IS ROUTER IDENTITY
# ═══════════════════════════════════════════════════════════════════════

SYSTEM_ID   = "0100.5e00.0001"   # Hint: 6-byte IS-IS System ID, written in 4-hex.4-hex.4-hex.
                                  #       Analogous to Router-ID in OSPF. Must be unique in area.
                                  #       Commonly derived from router's MAC or loopback.

PSEUDONODE  = "00"               # Hint: Pseudonode ID. 00 = real router (non-DIS LSP).
                                  #       Non-zero = LAN pseudonode originated by the DIS.

FRAGMENT    = "00"               # Hint: Fragment number. 00 = first (and usually only) fragment.
                                  #       Used when LSP exceeds the PDU size limit.

# Full LSP-ID = SystemID.PN-Frag
LSP_ID      = f"{SYSTEM_ID}.{PSEUDONODE}-{FRAGMENT}"

AREA_ADDR   = "49.0001"          # Hint: IS-IS Area Address (NET prefix, excluding System-ID/NSEL).
                                  #       "49" = private area (like RFC 1918). Format: xx.xxxx[.xxxx...].

IFACE_IP    = "10.0.0.1"         # Hint: IP address of this router's IS-IS interface.
                                  #       Included in TLV 132 (IP Interface Addresses).

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — PACKET CONTROL PARAMETERS
# ═══════════════════════════════════════════════════════════════════════

TTL_VALUES   = [1200, 900, 600, 300]  # Hint: IS-IS Remaining Lifetime values in seconds.
                                       #       IS-IS has NO IP TTL — this array controls
                                       #       how long each LSP is valid after receipt.
                                       #       MaxAge = 1200 s; below ZeroAge (0 s) = purge.
                                       #       Cycled per packet (like TTL in IP scripts).

PACKET_COUNT = 4                       # Hint: Total LSP packets to send.
SEQ_START    = 1                       # Hint: LSP sequence number starting value.
                                       #       Must increment for newer LSPs to replace older ones.
                                       #       Wraps to 0x00000001 at max (0xFFFFFFFF).

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 4 — NEW ROUTE ADVERTISEMENTS
#  Encoded via TLV-135 (Extended IP Reachability) — the modern standard.
#  TLV-128 (IP Internal Reachability) = legacy; avoid for new deployments.
# ═══════════════════════════════════════════════════════════════════════

ROUTES = [
    {
        "network": "10.30.40.0",    # Hint: IP prefix to advertise into IS-IS.
        "prefix":  24,              # Hint: Prefix length in bits (CIDR notation).
        "metric":  10,              # Hint: IS-IS route metric (narrow: 1–63; wide: 1–16777214).
                                    #       Wide metric (default on modern routers) = 0–16777214.
        "updn":    0,               # Hint: Up/Down bit (bit 7 of prefix length field).
                                    #       0 = route learned from L1 or L2 (normal).
                                    #       1 = down-bit set → prevent re-flooding back up.
        "subtlvs": False,           # Hint: Sub-TLV Present bit. False = no sub-TLVs follow.
                                    #       Sub-TLVs carry TE (Traffic Engineering) extensions.
    },
    {
        "network": "172.31.0.0",
        "prefix":  16,
        "metric":  20,
        "updn":    0,
        "subtlvs": False,
    },
    {
        "network": "192.168.200.0",
        "prefix":  24,
        "metric":  5,               # Hint: Lower metric = more preferred path.
        "updn":    0,
        "subtlvs": False,
    },
    {
        "network": "203.0.113.0",   # Hint: Withdraw this prefix by setting lifetime=0.
        "prefix":  24,              #       Or set metric to max (0xFFFFF or 63 for narrow).
        "metric":  0xFFFFF,         # Hint: 0xFFFFF (wide) or 63 (narrow) = unreachable/poison.
        "updn":    0,
        "subtlvs": False,
    },
]

# ═══════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════

def get_iface_mac(iface: str) -> str:
    """Return hardware MAC of *iface*."""
    try:
        return get_iface_mac(iface)
    except Exception:
        raise RuntimeError(
            f"[!] Cannot get MAC for '{iface}'. Set SRC_MAC manually."
        )


def build_tlvs() -> list:
    """
    Return a list of IS-IS TLV objects to include in the LSP.
    TLV order matters: NLPIDs first, then addresses, then reachability.
    """
    # ── TLV 129 — Protocols Supported ─────────────────────────────────
    nlpid_tlv = ISIS_NLPIDTlv(
        nlpids = [0xcc]  # Hint: Network Layer Protocol IDs this router supports.
                         #       0xcc = IPv4; 0x8e = IPv6.
                         #       Both: nlpids=[0xcc, 0x8e]
    )

    # ── TLV 1 — Area Addresses ─────────────────────────────────────────
    area_tlv = ISIS_AreaTlv(
        areas = [AREA_ADDR]  # Hint: Area addresses this router belongs to (from NET).
                              #       A router can belong to multiple areas (rarely done).
    )

    # ── TLV 132 — IP Interface Addresses ──────────────────────────────
    ip_tlv = ISIS_IPInterfaceAddressesTlv(
        addresses = [IFACE_IP]  # Hint: IPv4 address(es) on this IS-IS interface.
                                 #       Used by neighbours to build adjacency and topology.
    )

    # ── TLV 135 — Extended IP Reachability (new route advertisements) ─
    prefixes = []
    for r in ROUTES:
        # Compute the flags byte: bit7=updn, bit6=subtlv-present, bits5-0=reserved
        flags = (r["updn"] << 7) | (0x40 if r["subtlvs"] else 0x00)

        pfx = ISIS_ExtendedIPPrefix(
            metric  = r["metric"],   # Hint: Wide metric for this prefix (0–16777214).
                                     #       16777215 = unreachable. For narrow: 0–63 (63=unreachable).
            pfxLen  = r["prefix"],   # Hint: Prefix length in bits (the CIDR /xx value).
            upDn    = flags,         # Hint: Combined byte: Up/Down bit + SubTLV-Present bit.
                                     #       Bit 7 = Up/Down (loop prevention in L1-L2 redistribution).
                                     #       Bit 6 = SubTLV present flag (TE extensions).
            pfx     = r["network"],  # Hint: The IP network address being advertised.
        )
        prefixes.append(pfx)

    reach_tlv = ISIS_ExtendedIPReachabilityTlv(
        # Hint: TLV type 135 — modern wide-metric IP prefix advertisement.
        #       Replaces old TLV-128 (IP Internal Reachability).
        #       Supports wide metrics (up to 16777214) and TE sub-TLVs.
        prefixes = prefixes
    )

    return [nlpid_tlv, area_tlv, ip_tlv, reach_tlv]


# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    src_mac  = SRC_MAC if SRC_MAC else get_iface_mac(INTERFACE)
    dst_mac  = DST_MAC_L1 if ISIS_LEVEL == 1 else DST_MAC_L2
    LSPClass = ISIS_L1_LSP if ISIS_LEVEL == 1 else ISIS_L2_LSP
    tlvs     = build_tlvs()

    print(f"\n{'━' * 65}")
    print(f"  IS-IS L{ISIS_LEVEL} LSP — Route Advertisement Sender")
    print(f"{'━' * 65}")
    print(f"  Interface  : {INTERFACE}")
    print(f"  SRC MAC    : {src_mac}  →  DST MAC : {dst_mac}")
    print(f"  System-ID  : {SYSTEM_ID}  |  LSP-ID : {LSP_ID}")
    print(f"  Area       : {AREA_ADDR}")
    print(f"  IS Level   : L{ISIS_LEVEL}  (use L2 for inter-area/backbone routes)")
    print(f"  Encap      : Ethernet 802.3 / LLC (DSAP=SSAP=0xFE) — NO IP header")
    print(f"  Lifetime[] : {TTL_VALUES}  seconds (IS-IS Remaining Lifetime, not IP TTL)")
    print(f"  Packets    : {PACKET_COUNT}")
    print(f"{'━' * 65}")
    for r in ROUTES:
        status = "POISON" if r["metric"] >= 0xFFFFF else "NEW   "
        print(f"  [{status}]  {r['network']:<20}/{r['prefix']:<4}  metric={r['metric']}")
    print(f"{'━' * 65}\n")

    for i in range(PACKET_COUNT):
        # Hint: IS-IS uses Remaining Lifetime where IP uses TTL.
        #       Cycle through TTL_VALUES array — same pattern as IP TTL arrays.
        lifetime = TTL_VALUES[i % len(TTL_VALUES)]
        seq      = SEQ_START + i   # Hint: Increment seq — higher seq = more recent LSP wins.

        # ── IS-IS LSP ────────────────────────────────────────────────
        lsp = LSPClass(
            pduLen      = 0,          # Hint: Total PDU length in bytes — 0 = Scapy auto-calculates.
            remLifetime = lifetime,   # Hint: Remaining Lifetime in seconds.
                                      #       Counts down to 0; at 0 the LSP is purged (withdrawn).
                                      #       MaxAge = 1200 s; ZeroAge = 0 (purge/withdraw).
            lspId       = LSP_ID,     # Hint: Unique LSP identifier.
                                      #       Format: SystemID.PseudoNode-Fragment
                                      #       e.g., 0100.5e00.0001.00-00
            seqNum      = seq,        # Hint: Sequence number. Must be strictly increasing.
                                      #       Receiving routers discard LSPs with lower seq than stored.
                                      #       Wraps: 0xFFFFFFFF → 0x00000001.
            chkSum      = 0,          # Hint: Fletcher checksum over the LSP body.
                                      #       0 = Scapy auto-computes; receivers validate this.
            pduFlags    = 0x0c,       # Hint: IS-IS PDU flags byte.
                                      #       Bit 3 (0x08) = P-bit: Router is L1-capable.
                                      #       Bit 2 (0x04) = E-bit: Router is L2-capable.
                                      #       Bit 1 (0x02) = OL-bit: Overload (topology DB incomplete).
                                      #       Bit 0 (0x01) = IS-type (0=L1-only, 1=L1/L2, 3=L2-only).
                                      #       0x0c = 0b00001100 = L1+L2 capable, no overload.
            tlvs        = tlvs,       # Hint: List of IS-IS TLV objects appended to the LSP.
        )

        # ── Ethernet 802.3 Frame with LLC ────────────────────────────
        # IS-IS does NOT use IP. It encapsulates directly in 802.3 Ethernet
        # using IEEE 802.2 LLC with reserved DSAP/SSAP = 0xFE.
        frame = (
            Dot3(
                src = src_mac,  # Hint: Source MAC — this router's physical interface MAC.
                dst = dst_mac,  # Hint: Multicast destination MAC (AllL1ISs or AllL2ISs).
                                #       IS-IS routers join these multicast groups.
            ) /
            LLC(
                dsap = 0xfe,    # Hint: Destination SAP = 0xFE — IS-IS reserved DSAP (ISO 8473).
                                #       All IS-IS nodes are members of this SAP.
                ssap = 0xfe,    # Hint: Source SAP = 0xFE — same as DSAP for IS-IS.
                ctrl = 0x03,    # Hint: LLC control field. 0x03 = UI (Unnumbered Information).
                                #       IS-IS is connectionless; no LLC-level acknowledgment.
            ) /
            lsp
        )

        sendp(frame, iface=INTERFACE, verbose=False)
        print(f"  → [{i+1:>2}/{PACKET_COUNT}]  "
              f"Lifetime={lifetime:>4}s  SEQ={seq}  "
              f"LSP-ID={LSP_ID}  Bytes={len(frame)}")

    print(f"\n  ✓ Done — {PACKET_COUNT} IS-IS L{ISIS_LEVEL} LSP(s) sent "
          f"with {len(ROUTES)} prefix(es).\n")
    print(f"  Note: IS-IS has no IP TTL. TTL_VALUES controlled 'Remaining Lifetime'")
    print(f"        (how long neighbours hold this LSP as valid).\n")
    print(f"  Note: To WITHDRAW a prefix, resend with Remaining Lifetime = 0,")
    print(f"        or set metric = 0xFFFFF (wide) / 63 (narrow) for poisoning.\n")


if __name__ == "__main__":
    require_admin('isis_lsp_sender.py')
    check_scapy()
    main()
