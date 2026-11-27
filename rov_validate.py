"""
rov_validate.py - Route Origin Validation (RFC 6811) for the Northlake Fiber prototype.

Reads roas.csv and announcements.csv (made by generate_data.py) and gives every
announcement one of three states:

  Valid     at least one ROA matches the route
  Invalid   at least one ROA covers the route, but none of them match
  NotFound  no ROA covers the route

  A ROA *covers* a route when the ROA prefix contains the route prefix.
  A ROA *matches* a route when it covers it, the route's prefix length is not
  longer than the ROA's max_length, and the origin AS numbers are the same.

Exit codes:
  0  every northlake and customer announcement is Valid
  1  at least one northlake or customer announcement is not Valid
  2  an input file is missing or has a bad row
"""

import csv
import ipaddress
import sys
from collections import Counter
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).parent
ROAS_FILE = HERE / "roas.csv"
ANNOUNCEMENTS_FILE = HERE / "announcements.csv"

# Sources whose routes we announce ourselves, so they must all be Valid.
OUR_SOURCES = {"northlake", "customer"}
STATES = ["Valid", "Invalid", "NotFound"]


class Roa(NamedTuple):
    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    max_length: int
    origin_as: int


class Announcement(NamedTuple):
    line: int  # line number in announcements.csv, to help find the row
    prefix: ipaddress.IPv4Network | ipaddress.IPv6Network
    origin_as: int
    source: str


def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(2)


def read_rows(path):
    """Yield (line_number, row) for each data row. Line 1 is the header."""
    try:
        with open(path, newline="", encoding="utf-8") as f:
            for line, row in enumerate(csv.DictReader(f), start=2):
                yield line, row
    except FileNotFoundError:
        fail(f"{path.name} not found - run generate_data.py first")


def load_roas(path):
    roas = []
    for line, row in read_rows(path):
        try:
            # ip_network() rejects anything that is not a real network, such
            # as "10.20.1.0/22" (host bits set) or "10.300.0.0/16".
            prefix = ipaddress.ip_network(row["prefix"].strip())
            max_length = int(row["max_length"])
            origin_as = int(row["origin_as"])
        except (ValueError, KeyError, AttributeError) as err:
            fail(f"{path.name} line {line}: {err}")
        # The max length can't be shorter than the ROA prefix itself, or
        # longer than the address size (/32 for IPv4, /128 for IPv6).
        if not prefix.prefixlen <= max_length <= prefix.max_prefixlen:
            fail(f"{path.name} line {line}: max_length {max_length} is not "
                 f"between {prefix.prefixlen} and {prefix.max_prefixlen}")
        roas.append(Roa(prefix, max_length, origin_as))
    return roas


def load_announcements(path):
    announcements = []
    for line, row in read_rows(path):
        try:
            prefix = ipaddress.ip_network(row["prefix"].strip())
            origin_as = int(row["origin_as"])
            source = row["source"].strip()
        except (ValueError, KeyError, AttributeError) as err:
            fail(f"{path.name} line {line}: {err}")
        announcements.append(Announcement(line, prefix, origin_as, source))
    return announcements


def covers(roa, route_prefix):
    """True if the ROA prefix contains the route prefix (same IP version)."""
    return (roa.prefix.version == route_prefix.version
            and route_prefix.subnet_of(roa.prefix))


def classify(announcement, roas):
    """Return (state, reasons). Reasons explain why each covering ROA failed."""
    covering = [roa for roa in roas if covers(roa, announcement.prefix)]
    if not covering:
        return "NotFound", []

    reasons = []
    for roa in covering:
        problems = []
        if roa.origin_as == 0:
            # An AS0 ROA means "nobody may announce this" (RFC 6483/7607).
            problems.append("the ROA is for AS0, which never matches")
        elif announcement.origin_as != roa.origin_as:
            problems.append(f"origin AS{announcement.origin_as} "
                            f"does not match ROA AS{roa.origin_as}")
        if announcement.prefix.prefixlen > roa.max_length:
            problems.append(f"length {announcement.prefix.prefixlen} "
                            f"exceeds max length {roa.max_length}")

        if not problems:
            return "Valid", []  # one matching ROA is enough
        reasons.append(f"covered by {roa.prefix} but " + " and ".join(problems))

    return "Invalid", reasons


def print_summary(results):
    counts = Counter((ann.source, state) for ann, state, _ in results)
    sources = sorted({ann.source for ann, _, _ in results})

    header = f"{'source':<11}" + "".join(f"{s:>10}" for s in STATES) + f"{'total':>10}"
    print(header)
    print("-" * len(header))
    for source in sources + ["ALL"]:
        row = [sum(counts[(src, state)] for src in sources) if source == "ALL"
               else counts[(source, state)] for state in STATES]
        if source == "ALL":
            print("-" * len(header))
        print(f"{source:<11}" + "".join(f"{n:>10}" for n in row) + f"{sum(row):>10}")


def main():
    roas = load_roas(ROAS_FILE)
    announcements = load_announcements(ANNOUNCEMENTS_FILE)
    print(f"Loaded {len(roas)} ROAs and {len(announcements)} announcements.\n")

    results = []
    for ann in announcements:
        state, reasons = classify(ann, roas)
        results.append((ann, state, reasons))

    print_summary(results)

    print("\nInvalid routes:")
    for ann, state, reasons in results:
        if state == "Invalid":
            print(f"  line {ann.line:>3}  {str(ann.prefix):<18} AS{ann.origin_as:<11} {ann.source}")
            for reason in reasons:
                print(f"            - {reason}")

    # The routes we would be announcing ourselves must all be Valid.
    our_problems = [(ann, state) for ann, state, _ in results
                    if ann.source in OUR_SOURCES and state != "Valid"]
    print()
    if our_problems:
        print(f"FAIL: {len(our_problems)} northlake/customer announcement(s) are not Valid:")
        for ann, state in our_problems:
            print(f"  line {ann.line:>3}  {ann.prefix} AS{ann.origin_as} ({ann.source}) is {state}")
        sys.exit(1)
    print("OK: every northlake and customer announcement is Valid.")


if __name__ == "__main__":
    main()
