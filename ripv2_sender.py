#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  RIPv2 — Route Update Sender                                        ║
║                                                                      ║
║  Key RIPv2 Improvements over RIPv1:                                  ║
║    • Classless routing — subnet mask carried in every entry          ║
║    • Multicast 224.0.0.9 (AllRIPRouters) instead of broadcast        ║
║    • Next-hop field — redirect traffic to a better gateway           ║
║    • Route tag — carry external route policy information             ║
║    • Authentication — Simple Password or MD5 (RFC 2082/4822)         ║
║    • UDP 520 → 520                                                   ║
║                                                                      ║
║  Library : Scapy ≥ 2.5  |  Run as root/sudo                         ║
║  Install : pip install scapy                                         ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import sys, time, struct
from scapy.all import IP, UDP, Raw, send
from scapy.layers.rip import RIP, RIPEntry
from igp_utils import require_admin, get_iface_ip, list_interfaces, check_scapy, OS, IS_WINDOWS  # built-in Scapy layer

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — INTERFACE & ADDRESS CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

INTERFACE = "eth0"         # Hint: Outgoing interface name (eth0 / ens33 / wlan0 …).

SRC_IP    = "10.219.18.5"             # Hint: Sender's IP address (the RIPv2 router interface IP).
                           #       Leave as "" to auto-detect from INTERFACE.

DST_IP    = "10.200.112.87"   # Hint: RIPv2 multicast group — AllRIPRouters (IANA assigned).
                           #       Only interfaces that have joined this group receive it.
                           #       Avoids waking every host on the segment (unlike v1 broadcast).
                           #       Can be overridden to 255.255.255.255 for broadcast-mode
                           #       compatibility with RIPv1 listeners — set below if needed.

# DST_IP  = "255.255.255.255"  # Uncomment to send broadcast instead of multicast.
                                # Required when segment has RIPv1-only routers.

SRC_PORT  = 520            # Hint: UDP source port — RFC 2453 §3.4 requires 520.
DST_PORT  = 520            # Hint: UDP destination port — always 520 for RIP.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — PACKET CONTROL PARAMETERS
# ═══════════════════════════════════════════════════════════════════════

TTL_VALUES   = [7,8]  # Hint: Array of IP TTL values — cycled per packet.
                                       #       RIPv2 multicast standard TTL = 1 (link-local).
                                       #       Raising TTL lets updates cross router hops
                                       #       (useful in labs, pentest, topology probing).

PACKET_COUNT = 10                       # Hint: Total number of RIPv2 Update packets to transmit.
                                       #       In production, routers update every 30 seconds.

INTER_PACKET_DELAY = 0.5               # Hint: Seconds between packets (0 = burst).

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — AUTHENTICATION (RIPv2 only feature)
#
#  AUTH_MODE options:
#    "none"      → no authentication (default; most common in labs)
#    "cleartext" → Simple Password (RFC 2453 §4.1) — password in plaintext
#                  First RIPEntry: AF=0xFFFF, RouteTag=1, 16-byte password
#    "md5"       → Keyed MD5 (RFC 2082) — not implemented here (requires
#                  sequence numbers + HMAC-MD5 trailer; use a stub note)
# ═══════════════════════════════════════════════════════════════════════

AUTH_MODE     = "none"      # Hint: "none" | "cleartext" | "md5"
AUTH_PASSWORD = "RIP_SECRET" # Hint: Simple password (up to 16 ASCII chars).
                              #       Padded with \x00 to exactly 16 bytes in the packet.
                              #       Sent in plaintext — easily sniffed; use MD5 in prod.
AUTH_KEY_ID   = 1            # Hint: Key ID (used in MD5 mode) — identifies which key to use.
                              #       Must match the key ID configured on the receiver.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 4 — NEW ROUTE ADVERTISEMENTS
#
#  RIPv2 supports CLASSLESS routing — any prefix length is valid.
#  Every entry carries the explicit subnet mask and optional next-hop.
# ═══════════════════════════════════════════════════════════════════════

ROUTES = [
    {
        "network":  "192.31.242.0",     # Hint: Destination network address to advertise.
        "mask":     "255.255.255.0",  # Hint: Subnet mask — explicitly carried in RIPv2 entry.
                                       #       Enables VLSM (Variable Length Subnet Masking).
                                       #       RIPv2 passes mask as-is; receivers use it directly.
        "nexthop":  "63.218.229.5",        # Hint: Next-hop router IP.
                                       #       0.0.0.0 = use the packet's source IP as next-hop.
                                       #       Non-zero redirects traffic to a third-party gateway
                                       #       (useful when the best next-hop ≠ the advertising router).
        "metric":   15,                # Hint: Hop count. 1–15 valid; 16 = infinity (poison/withdraw).
        "tag":      3491,                # Hint: Route tag — 16-bit policy field.
                                       #       0 = internal EIGRP/OSPF/static origin.
                                       #       Non-zero tags external/redistributed routes
                                       #       (e.g., BGP AS number for redistribution tracking).
    }
]

# ═══════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════

def get_iface_ip(iface: str) -> str:
    """Return IPv4 address of *iface* or raise."""
    ip = get_if_addr(iface)
    if ip and ip != "0.0.0.0":
        return ip
    raise RuntimeError(
        f"[!] Cannot auto-detect IP for interface '{iface}'. "
        "Set SRC_IP manually."
    )


def build_cleartext_auth_entry(password: str) -> bytes:
    """
    Build a RIPv2 Simple Password authentication entry (20 raw bytes).

    Layout (RFC 2453 §4.1):
      Bytes  0–1 : AFI         = 0xFFFF  (auth marker — not an IP prefix)
      Bytes  2–3 : Auth-Type   = 0x0002  (1=simple password, 2=MD5)
      Bytes 4–19 : Password    = 16-byte null-padded ASCII password

    Hint: This entry MUST be the first entry in the RIP message.
          Receivers that don't support auth ignore it (AF=0xFFFF is the cue).
          Max password length = 16 characters.
    """
    pw = password.encode("ascii")[:16].ljust(16, b"\x00")
    return struct.pack("!HH", 0xFFFF, 2) + pw
    #                   ^^^^  ^^^^
    #                   AFI   Auth-Type (2 = simple password)


def build_ripv2_payload(src_ip: str) -> bytes:
    """
    Assemble the complete RIPv2 UDP payload as a Scapy Packet.

    Structure:
      RIP header  (4 bytes)
      [Auth entry] (20 bytes, if auth enabled)
      Route entries (20 bytes each)
    """
    # ── RIPv2 header ──────────────────────────────────────────────────
    hdr = RIP(
        cmd     = 2,  # Hint: 1 = Request (solicit table from neighbour).
                      #       2 = Response (send table update — used for all periodic/triggered).

        version = 2,  # Hint: RIP version — must be 2 for RIPv2.
                      #       Version 1 listeners receiving a v2 packet may still process it
                      #       (backward compatible) but will ignore mask/nexthop/tag/auth.
    )

    # ── Optional authentication entry ─────────────────────────────────
    if AUTH_MODE == "cleartext":
        auth_bytes = build_cleartext_auth_entry(AUTH_PASSWORD)
        payload    = hdr / Raw(auth_bytes)
        auth_note  = f"cleartext auth (password='{AUTH_PASSWORD}')"
    elif AUTH_MODE == "md5":
        # MD5 auth (RFC 2082) requires a sequence number + HMAC-MD5 trailer.
        # Stub: build a cleartext placeholder; replace with full MD5 for production.
        # Hint: Real MD5 auth entry has Auth-Type=0x0003; trailer appended after all entries.
        print("  ⚠ MD5 auth stub only — sending no-auth packet (implement RFC 2082 trailer).")
        payload  = hdr
        auth_note = "none (MD5 stub)"
    else:
        payload   = hdr
        auth_note = "none"

    # ── Route entries ─────────────────────────────────────────────────
    for r in ROUTES:
        payload /= RIPEntry(
            AF       = 2,            # Hint: Address Family Identifier — 2 = IPv4.
                                     #       0xFFFF in the FIRST entry = auth entry marker.
                                     #       All subsequent entries must use AF=2.

            RouteTag = r["tag"],     # Hint: Route tag (16-bit).
                                     #       Carries external route information (BGP AS, policy).
                                     #       0 = internal / no tag. Set non-zero for redistributed
                                     #       routes to track origin across routing domains.

            addr     = r["network"], # Hint: Destination network address.
                                     #       In RIPv2 this need not be a classful boundary —
                                     #       any valid subnet address is acceptable.

            mask     = r["mask"],    # Hint: Explicit subnet mask — the key RIPv2 advantage.
                                     #       Enables VLSM and CIDR in RIP.
                                     #       Receivers use this exact mask (no class inference).

            nextHop  = r["nexthop"], # Hint: Next-hop IP override.
                                     #       0.0.0.0 = receiver should forward to the packet's
                                     #                 source IP (the advertising router).
                                     #       Non-zero = forward to this IP instead (3rd-party NH).
                                     #       Used on multi-access LANs to avoid sub-optimal paths.

            metric   = r["metric"],  # Hint: Hop count distance.
                                     #       1–15 = reachable. 16 = infinity (poison/withdraw).
                                     #       Triggered by route deletion or split-horizon poison-reverse.
        )

    return payload, auth_note


# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    src_ip                = SRC_IP if SRC_IP else get_iface_ip(INTERFACE)
    rip_payload, auth_note = build_ripv2_payload(src_ip)

    print(f"\n{'━' * 70}")
    print(f"  RIPv2 Route Update Sender")
    print(f"{'━' * 70}")
    print(f"  Interface : {INTERFACE}")
    print(f"  SRC IP    : {src_ip}  (port {SRC_PORT})")
    print(f"  DST IP    : {DST_IP}  (port {DST_PORT})")
    print(f"  Multicast : {'224.0.0.9 — AllRIPRouters' if DST_IP == '224.0.0.9' else 'broadcast fallback'}")
    print(f"  Auth      : {auth_note}")
    print(f"  TTL Array : {TTL_VALUES}")
    print(f"  Packets   : {PACKET_COUNT}  |  Delay : {INTER_PACKET_DELAY}s")
    print(f"  Routes    : {len(ROUTES)}")
    print(f"{'━' * 70}")
    print(f"  {'Network':<22} {'Mask':<20} {'NextHop':<16} {'Metric':<8} {'Tag'}")
    print(f"  {'─'*22} {'─'*20} {'─'*16} {'─'*8} {'─'*8}")
    for r in ROUTES:
        note = " ← POISON" if r["metric"] == 16 else ""
        print(f"  {r['network']:<22} {r['mask']:<20} {r['nexthop']:<16} "
              f"{r['metric']:<8} {r['tag']}{note}")
    print(f"{'━' * 70}\n")

    for i in range(PACKET_COUNT):
        ttl = TTL_VALUES[i % len(TTL_VALUES)]  # Hint: Cycle through TTL array

        frame = (
            IP(
                src   = src_ip,   # Hint: Sending RIPv2 router's interface IP.
                                  #       Used as the implicit next-hop when RIPEntry.nextHop = 0.0.0.0.

                dst   = DST_IP,   # Hint: 224.0.0.9 = AllRIPRouters multicast (preferred for RIPv2).
                                  #       Only routers that have joined 224.0.0.9 receive updates.
                                  #       255.255.255.255 for backward compat with RIPv1 routers.

                ttl   = ttl,      # Hint: IP TTL. Standard RIPv2 multicast = 1 (link-local scope).
                                  #       Multicast TTL 1 → packet never crosses a router boundary.

                proto = 17,       # Hint: IP Protocol 17 = UDP. RIP uses UDP, not TCP.
            ) /
            UDP(
                sport = SRC_PORT, # Hint: Source port 520 — required by RFC 2453.
                dport = DST_PORT, # Hint: Destination port 520 — always 520 for RIP.
            ) /
            rip_payload
        )

        send(frame, iface=INTERFACE, verbose=False)

        bar  = "▓" * (i + 1) + "░" * (PACKET_COUNT - i - 1)
        note = f"TTL={ttl:<3}  Routes={len(ROUTES)}  Auth={AUTH_MODE:<9}  {len(frame)}B"
        print(f"  [{bar}] {i+1:>2}/{PACKET_COUNT}  {note}")

        if INTER_PACKET_DELAY > 0 and i < PACKET_COUNT - 1:
            time.sleep(INTER_PACKET_DELAY)

    print(f"\n  ✓ Done — {PACKET_COUNT} RIPv2 Update packet(s) sent.\n")


if __name__ == "__main__":
    require_admin('ripv2_sender.py')
    check_scapy()
    main()
