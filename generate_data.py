"""
generate_data.py - builds sample routing data for the Northlake Fiber prototype.

It writes two CSV files next to this script:

  roas.csv           - Route Origin Authorizations (ROAs): "this AS may announce
                       this prefix, up to this prefix length".
  announcements.csv  - BGP announcements we "see": which AS announced which
                       prefix, and where we saw it (internet, northlake, customer).

Only safe, non-routable numbers are used:
  * Addresses: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (private, RFC 1918)
               192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (documentation, RFC 5737)
  * AS numbers: 64496-64511 (documentation, RFC 5398 - includes Northlake's AS64500)
                64512-65534 and 4200000000-4294967294 (private, RFC 6996)

The random seed is fixed, so every run produces exactly the same files.
"""

import csv
import ipaddress
import random
from collections import Counter
from pathlib import Path

SEED = 64500
NORTHLAKE_AS = 64500
OUTPUT_DIR = Path(__file__).parent

# How many internet announcements of each kind to create.
INTERNET_VALID = 120
INTERNET_WRONG_ORIGIN = 18   # plus 2 "hijacks" of Northlake/customer space = 20 total
INTERNET_TOO_LONG = 19       # all too-long routes are on the internet side
INTERNET_NO_ROA = 15


def random_private_as(rng):
    """Pick a private AS number (mostly 16-bit, sometimes 32-bit)."""
    if rng.random() < 0.8:
        return rng.randint(65000, 65534)
    return rng.randint(4200000000, 4294967294)


def different_as(rng, avoid):
    """Pick a private AS number that is not `avoid`."""
    while True:
        asn = random_private_as(rng)
        if asn != avoid:
            return asn


def random_subnet(rng, network, new_length):
    """Pick a random smaller piece of `network` with the given prefix length."""
    if new_length == network.prefixlen:
        return network
    return rng.choice(list(network.subnets(new_prefix=new_length)))


def main():
    rng = random.Random(SEED)
    roas = []           # rows for roas.csv
    announcements = []  # rows for announcements.csv
    plan = Counter()    # what we intended each announcement to be (for the summary)

    def add_roa(prefix, max_length, origin_as):
        roas.append({"prefix": str(prefix), "max_length": max_length, "origin_as": origin_as})

    def announce(prefix, origin_as, source, intended):
        announcements.append({"prefix": str(prefix), "origin_as": origin_as, "source": source})
        plan[(source, intended)] += 1

    # ---- 1. Northlake's own address space (all correct) ----------------------
    northlake_block = ipaddress.ip_network("10.0.0.0/16")
    northlake_doc = ipaddress.ip_network("192.0.2.0/24")
    add_roa(northlake_block, 24, NORTHLAKE_AS)
    add_roa(northlake_doc, 24, NORTHLAKE_AS)

    announce(northlake_block, NORTHLAKE_AS, "northlake", "valid")
    announce(northlake_doc, NORTHLAKE_AS, "northlake", "valid")
    for subnet in rng.sample(list(northlake_block.subnets(new_prefix=24)), 8):
        announce(subnet, NORTHLAKE_AS, "northlake", "valid")

    # ---- 2. Customers with their own AS numbers ------------------------------
    # Each customer gets a /22 out of 10.20.0.0/16.
    customer_blocks = list(ipaddress.ip_network("10.20.0.0/16").subnets(new_prefix=22))
    customers = []
    for i in range(8):
        customer_as = 64512 + i
        block = customer_blocks[i]
        customers.append((block, customer_as))

        if i == 0:
            # This customer's /22 ROA only allows the /22 itself (max length 22),
            # but the customer also announces one /24 inside it. That /24 used
            # to be Invalid. Fixed the way RFC 9319 recommends: keep the /22's
            # max length tight and add a separate ROA for exactly that /24,
            # rather than widening the /22 to max length 24 (which would also
            # authorize the three /24s the customer doesn't announce).
            add_roa(block, 22, customer_as)
            announced_24 = random_subnet(rng, block, 24)
            add_roa(announced_24, 24, customer_as)
            announce(block, customer_as, "customer", "valid")
            announce(announced_24, customer_as, "customer", "valid")
        else:
            # Normal customers: ROA allows anything from /22 down to /24.
            add_roa(block, 24, customer_as)
            announce(block, customer_as, "customer", "valid")
            announce(random_subnet(rng, block, 24), customer_as, "customer", "valid")

    # ---- 3. Hijacks seen from the internet -----------------------------------
    # Someone else announcing Northlake's and a customer's space.
    announce(random_subnet(rng, northlake_block, 24), different_as(rng, NORTHLAKE_AS),
             "internet", "wrong_origin")
    hijacked_block, hijacked_as = rng.choice(customers[1:])
    announce(hijacked_block, different_as(rng, hijacked_as), "internet", "wrong_origin")

    # ---- 4. Other internet networks, each with its own ROA -------------------
    # Split 172.16.0.0/12 into /20s; every network gets a different one, so
    # ROAs never overlap by accident.
    pool = list(ipaddress.ip_network("172.16.0.0/12").subnets(new_prefix=20))
    rng.shuffle(pool)

    kinds = (["valid"] * INTERNET_VALID
             + ["wrong_origin"] * INTERNET_WRONG_ORIGIN
             + ["too_long"] * INTERNET_TOO_LONG)
    for kind, block in zip(kinds, pool):
        owner_as = random_private_as(rng)

        if kind == "too_long":
            # Max length must be below /24 so a longer announcement is possible.
            max_length = rng.choice([20, 21, 22])
            add_roa(block, max_length, owner_as)
            length = rng.randint(max_length + 1, 24)
            announce(random_subnet(rng, block, length), owner_as, "internet", "too_long")
        else:
            max_length = rng.choice([20, 22, 24])
            add_roa(block, max_length, owner_as)
            if kind == "valid":
                length = rng.randint(20, max_length)
                announce(random_subnet(rng, block, length), owner_as, "internet", "valid")
            else:  # wrong_origin
                announce(block, different_as(rng, owner_as), "internet", "wrong_origin")

    # ---- 5. Internet announcements with no covering ROA ----------------------
    # Nothing in 192.168.0.0/16, 198.51.100.0/24 or 203.0.113.0/24 has a ROA.
    no_roa_prefixes = [ipaddress.ip_network("198.51.100.0/24"),
                       ipaddress.ip_network("203.0.113.0/24")]
    no_roa_prefixes += rng.sample(list(ipaddress.ip_network("192.168.0.0/16").subnets(new_prefix=24)),
                                  INTERNET_NO_ROA - len(no_roa_prefixes))
    for prefix in no_roa_prefixes:
        announce(prefix, random_private_as(rng), "internet", "no_roa")

    # ---- 6. Write the files --------------------------------------------------
    rng.shuffle(announcements)  # mix sources together, like a real feed
    roas.sort(key=lambda row: ipaddress.ip_network(row["prefix"]))

    write_csv(OUTPUT_DIR / "roas.csv", ["prefix", "max_length", "origin_as"], roas)
    write_csv(OUTPUT_DIR / "announcements.csv", ["prefix", "origin_as", "source"], announcements)

    # ---- 7. Print a summary --------------------------------------------------
    print(f"Wrote {len(roas)} ROAs to roas.csv")
    print(f"Wrote {len(announcements)} announcements to announcements.csv\n")
    print("Planned breakdown (source / intended result):")
    for (source, intended), count in sorted(plan.items()):
        print(f"  {source:<10} {intended:<13} {count:>4}")
    totals = Counter()
    for (_, intended), count in plan.items():
        totals[intended] += count
    print("\nTotals:", dict(sorted(totals.items())))


def write_csv(path, columns, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
