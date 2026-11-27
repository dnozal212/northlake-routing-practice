"""
generate_configs.py - writes 6 synthetic Cisco IOS-style router configs, one per
Northlake Fiber site, into the configs/ folder.

These are not real devices. All addresses are private (10.0.0.0/8) or
documentation space (192.0.2.0/24, 198.51.100.0/24), all AS numbers are
documentation (64496-64511) or private (64512-65534), and the domain is
northlake.example (reserved by RFC 2606). No passwords or keys are included.

Interface descriptions start with a tag so a checker can tell them apart:
  CUSTOMER-SINGLE  single-homed customer, static route, strict uRPF (rx)
  CUSTOMER-MULTI   multi-homed customer with BGP, loose uRPF (any), since
                   strict uRPF drops legitimate asymmetric traffic
  TRANSIT          upstream provider
  CORE             link to another Northlake site

Problems can be planted for testing with "plant_" keys in SITES (see below).
The output is the same on every run.
"""

import ipaddress
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "configs"
NORTHLAKE_AS = 64500
HUBS = [1, 2]  # hub sites connect to transit and act as iBGP route reflectors

SITES = [
    {"id": 1, "name": "harbor", "transit": 64496,
     "multi": [64512, 64513], "single": 1},
    {"id": 2, "name": "summit", "transit": 64497,
     "multi": [64514], "single": 2},
    {"id": 3, "name": "lakeview",
     "multi": [64515], "single": 1},
    {"id": 4, "name": "pinecrest",
     "multi": [64516, 64517], "single": 1},
    {"id": 5, "name": "riverbend",
     "multi": [64518], "single": 2},
    {"id": 6, "name": "eastgate",
     "multi": [64519], "single": 1},
]
# The planted problems have been fixed. To plant one again for testing, add
# one of these keys to a site above:
#   "plant_telnet": True                          telnet on line vty 0 4
#   "plant_http_server": True                     ip http server
#   "plant_no_urpf_on": "GigabitEthernet0/1/1"    drop uRPF from that port
#   "plant_no_prefix_list_for": 64517             no inbound prefix-list


def hostname(site_id):
    return f"nlf-{SITES[site_id - 1]['name']}-pe1"


def loopback(site_id):
    return ipaddress.ip_address(f"10.0.255.{site_id}")


def customer_block(asn):
    """Same blocks as generate_data.py: AS64512 -> 10.20.0.0/22, AS64513 -> 10.20.4.0/22, ..."""
    return ipaddress.ip_network(f"10.20.{(asn - 64512) * 4}.0/22")


def customer_prefix_list(asn):
    """Exactly what each customer's ROAs authorize."""
    block = customer_block(asn)
    name = f"CUST-AS{asn}-IN"
    if asn == 64512:
        # Matches the RFC 9319 fix: /22 exact, plus one separate /24.
        return [f"ip prefix-list {name} seq 5 permit {block}",
                f"ip prefix-list {name} seq 10 permit 10.20.0.0/24"]
    return [f"ip prefix-list {name} seq 5 permit {block} le 24"]


# Core links: hub-to-hub, plus every other site to both hubs. One /31 each.
CORE_LINKS = [(1, 2)] + [(hub, s) for s in range(3, 7) for hub in HUBS]


def core_interfaces(site_id):
    """Yield (peer_site, my_address, network) for this site's core links."""
    for k, (a, b) in enumerate(CORE_LINKS):
        net = ipaddress.ip_network(f"10.0.254.{2 * k}/31")
        if site_id == a:
            yield b, net[0], net
        elif site_id == b:
            yield a, net[1], net


def transit_link(site_id):
    """Hub 1 uses 198.51.100.0/30, hub 2 uses 198.51.100.4/30. Returns (net, ours, theirs)."""
    net = ipaddress.ip_network(f"198.51.100.{(site_id - 1) * 4}/30")
    return net, net[2], net[1]


def render(site):
    sid = site["id"]
    is_hub = sid in HUBS
    lines = []
    add = lines.extend

    # ---- Header and management ----------------------------------------------
    add([
        "! Synthetic router config for the Northlake Fiber prototype.",
        "! Not a real device: private/documentation addresses and AS numbers only.",
        "!",
        f"hostname {hostname(sid)}",
        "!",
        "service timestamps log datetime msec",
        "service password-encryption",
        "no service pad",
        "!",
        "ip domain name northlake.example",
        "ip ssh version 2",
        "ip http server" if site.get("plant_http_server") else "no ip http server",
        "no ip http secure-server",
        "!",
        "ip access-list standard MGMT-ONLY",
        " permit 10.0.250.0 0.0.0.255",
        " deny   any log",
        "!",
    ])

    # ---- Interfaces ----------------------------------------------------------
    add([
        "interface Loopback0",
        " description ROUTER-ID",
        f" ip address {loopback(sid)} 255.255.255.255",
        "!",
    ])

    port = 0
    if is_hub:
        net, ours, theirs = transit_link(sid)
        add([
            f"interface GigabitEthernet0/0/{port}",
            f" description TRANSIT | AS{site['transit']} | circuit TR-{sid:02d}-01",
            f" ip address {ours} {net.netmask}",
            " no ip redirects",
            " no ip proxy-arp",
            " no shutdown",
            "!",
        ])
        port += 1

    for peer, ours, net in core_interfaces(sid):
        add([
            f"interface GigabitEthernet0/0/{port}",
            f" description CORE | to {hostname(peer)}",
            f" ip address {ours} {net.netmask}",
            " no ip redirects",
            " no shutdown",
            "!",
        ])
        port += 1

    # Customer ports: multi-homed (BGP) first, then single-homed (static).
    customers = ([("multi", asn) for asn in site["multi"]]
                 + [("single", j) for j in range(site["single"])])
    bgp_customers = []     # (neighbor address, asn)
    static_routes = []     # (prefix, next hop, circuit)
    for k, (kind, value) in enumerate(customers):
        iface = f"GigabitEthernet0/1/{k}"
        net = ipaddress.ip_network(f"10.0.{200 + sid}.{4 * k}/30")
        pe, ce = net[1], net[2]
        circuit = f"NLF-C-{sid}{k:02d}"

        if kind == "multi":
            description = f"CUSTOMER-MULTI | AS{value} | circuit {circuit}"
            urpf = " ip verify unicast source reachable-via any"
            bgp_customers.append((ce, value))
        else:
            routed = ipaddress.ip_network(f"10.0.{sid * 10 + value}.0/24")
            description = f"CUSTOMER-SINGLE | circuit {circuit} | routed {routed}"
            urpf = " ip verify unicast source reachable-via rx"
            static_routes.append((routed, ce, circuit))

        add([f"interface {iface}",
             f" description {description}",
             f" ip address {pe} {net.netmask}"])
        if iface != site.get("plant_no_urpf_on"):
            add([urpf])
        add([" no ip redirects",
             " no ip proxy-arp",
             " no shutdown",
             "!"])

    add([
        "interface GigabitEthernet0/2/0",
        " description UNUSED",
        " no ip address",
        " shutdown",
        "!",
    ])

    # ---- Static routes -------------------------------------------------------
    if is_hub:
        add(["ip route 10.0.0.0 255.255.0.0 Null0 name NORTHLAKE-AGGREGATE",
             "ip route 192.0.2.0 255.255.255.0 Null0 name NORTHLAKE-DOC-AGGREGATE"])
    for prefix, next_hop, circuit in static_routes:
        add([f"ip route {prefix.network_address} {prefix.netmask} {next_hop} name {circuit}"])
    add(["!"])

    # ---- Prefix lists --------------------------------------------------------
    for _, asn in bgp_customers:
        add(customer_prefix_list(asn))
    if is_hub:
        add([
            "ip prefix-list TRANSIT-IN seq 5 deny 10.0.0.0/16 le 32",
            "ip prefix-list TRANSIT-IN seq 10 deny 10.20.0.0/16 le 32",
            "ip prefix-list TRANSIT-IN seq 15 deny 192.0.2.0/24 le 32",
            "ip prefix-list TRANSIT-IN seq 100 permit 0.0.0.0/0 le 24",
            "ip prefix-list NORTHLAKE-OUT seq 5 permit 10.0.0.0/16",
            "ip prefix-list NORTHLAKE-OUT seq 10 permit 192.0.2.0/24",
            "ip prefix-list NORTHLAKE-OUT seq 15 permit 10.20.0.0/16 ge 22 le 24",
        ])
    add(["!"])

    # ---- BGP -----------------------------------------------------------------
    if is_hub:
        ibgp_peers = [s["id"] for s in SITES if s["id"] != sid]
    else:
        ibgp_peers = HUBS

    add([f"router bgp {NORTHLAKE_AS}",
         f" bgp router-id {loopback(sid)}",
         " bgp log-neighbor-changes",
         " no bgp default ipv4-unicast"])
    for peer in ibgp_peers:
        add([f" neighbor {loopback(peer)} remote-as {NORTHLAKE_AS}",
             f" neighbor {loopback(peer)} description CORE iBGP {hostname(peer)}",
             f" neighbor {loopback(peer)} update-source Loopback0"])
    if is_hub:
        _, _, transit_peer = transit_link(sid)
        add([f" neighbor {transit_peer} remote-as {site['transit']}",
             f" neighbor {transit_peer} description TRANSIT AS{site['transit']}"])
    for address, asn in bgp_customers:
        add([f" neighbor {address} remote-as {asn}",
             f" neighbor {address} description CUSTOMER-MULTI AS{asn}"])

    add([" !", " address-family ipv4"])
    if is_hub:
        add(["  network 10.0.0.0 mask 255.255.0.0",
             "  network 192.0.2.0 mask 255.255.255.0"])
    for prefix, _, _ in static_routes:
        add([f"  network {prefix.network_address} mask {prefix.netmask}"])
    for peer in ibgp_peers:
        add([f"  neighbor {loopback(peer)} activate",
             f"  neighbor {loopback(peer)} next-hop-self"])
        if is_hub and peer not in HUBS:
            add([f"  neighbor {loopback(peer)} route-reflector-client"])
    if is_hub:
        add([f"  neighbor {transit_peer} activate",
             f"  neighbor {transit_peer} prefix-list TRANSIT-IN in",
             f"  neighbor {transit_peer} prefix-list NORTHLAKE-OUT out"])
    for address, asn in bgp_customers:
        add([f"  neighbor {address} activate"])
        if asn != site.get("plant_no_prefix_list_for"):
            add([f"  neighbor {address} prefix-list CUST-AS{asn}-IN in"])
        add([f"  neighbor {address} maximum-prefix 10"])
    add([" exit-address-family", "!"])

    # ---- Lines ---------------------------------------------------------------
    add([
        "line con 0",
        " exec-timeout 10 0",
        " logging synchronous",
        "line vty 0 4",
        " access-class MGMT-ONLY in",
        " exec-timeout 10 0",
        " login local",
        " transport input telnet ssh" if site.get("plant_telnet") else " transport input ssh",
        "line vty 5 15",
        " access-class MGMT-ONLY in",
        " login local",
        " transport input none",
        "!",
        "end",
    ])
    return "\n".join(lines) + "\n"


def planted_problems(site):
    problems = []
    if site.get("plant_telnet"):
        problems.append("telnet allowed on line vty 0 4")
    if site.get("plant_http_server"):
        problems.append("ip http server enabled")
    if "plant_no_urpf_on" in site:
        problems.append(f"no uRPF on {site['plant_no_urpf_on']}")
    if "plant_no_prefix_list_for" in site:
        problems.append(f"no inbound prefix-list on AS{site['plant_no_prefix_list_for']} neighbor")
    return problems or ["none (clean)"]


def main():
    OUTPUT_DIR.mkdir(exist_ok=True)
    for site in SITES:
        path = OUTPUT_DIR / f"{hostname(site['id'])}.cfg"
        path.write_text(render(site), encoding="utf-8")
        print(f"{path.name:<24} {'; '.join(planted_problems(site))}")


if __name__ == "__main__":
    main()
