"""
lint_configs.py - checks the Cisco IOS-style configs in configs/ against
Northlake's rules and prints file, line number and rule for each failure.

Rules:
  1  Every CUSTOMER-SINGLE interface has strict uRPF (reachable-via rx).
  2  Every CUSTOMER-MULTI interface has uRPF or an inbound (source) access-group,
     but not strict uRPF.
  3  No telnet in transport input (including "transport input all"), and no
     ip http server.
  4  The vty lines have an access-class restricting management access.
  5  Every customer BGP neighbor has an inbound prefix-list, and that list does
     not permit 0.0.0.0/0, 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.

The config is split into sections: a line with no leading space starts a
section ("interface ...", "router bgp ...", "line vty ..."), and the indented
lines under it belong to it. Each rule only looks inside the sections it is
about, so a word in one interface can never satisfy a rule for another.

Exit codes: 0 all rules pass, 1 at least one failure, 2 no configs found.
"""

import ipaddress
import re
import sys
from pathlib import Path
from typing import NamedTuple

CONFIG_DIR = Path(__file__).parent / "configs"

# Rule 5: a customer prefix-list must not permit any of these routes.
FORBIDDEN_ROUTES = [ipaddress.ip_network(p) for p in
                    ("0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

STRICT_URPF = re.compile(r"^ip verify unicast (source reachable-via rx|reverse-path)\b")
LOOSE_URPF = re.compile(r"^ip verify unicast source reachable-via any\b")
INBOUND_ACL = re.compile(r"^ip access-group \S+ in$")
PREFIX_LIST_LINE = re.compile(
    r"^ip prefix-list (\S+) (?:seq (\d+) )?(permit|deny) (\S+)"
    r"(?: ge (\d+))?(?: le (\d+))?$")


class Line(NamedTuple):
    number: int
    text: str  # leading/trailing spaces removed


class Section(NamedTuple):
    header: Line
    children: list


class Failure(NamedTuple):
    line: int
    rule: int
    message: str


class PrefixListEntry(NamedTuple):
    seq: int
    action: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    ge: int | None
    le: int | None
    line: int


# ---- Parsing --------------------------------------------------------------------

def parse_sections(text):
    """Group the config into top-level sections with their indented lines."""
    sections = []
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("!"):
            continue  # blank lines and "!" comments
        if raw[0].isspace():
            if sections:
                sections[-1].children.append(Line(number, stripped))
        else:
            sections.append(Section(Line(number, stripped), []))
    return sections


def parse_prefix_lists(sections):
    """Return {name: [entries sorted by seq]} from top-level ip prefix-list lines."""
    lists = {}
    for section in sections:
        match = PREFIX_LIST_LINE.match(section.header.text)
        if not match:
            continue
        name, seq, action, prefix, ge, le = match.groups()
        entries = lists.setdefault(name, [])
        # IOS numbers entries without "seq" as 5 more than the previous one.
        seq = int(seq) if seq else (max((e.seq for e in entries), default=0) + 5)
        entries.append(PrefixListEntry(
            seq, action, ipaddress.ip_network(prefix, strict=False),
            int(ge) if ge else None, int(le) if le else None, section.header.number))
    for entries in lists.values():
        entries.sort(key=lambda e: e.seq)
    return lists


def access_list_entries(sections, name):
    """Return the entry lines of a named or numbered ACL, or None if undefined."""
    found = None
    for section in sections:
        header = section.header.text
        if re.match(rf"^ip access-list (standard|extended) {re.escape(name)}$", header):
            found = (found or []) + section.children
        elif re.match(rf"^access-list {re.escape(name)} ", header):
            found = (found or []) + [section.header]
    return found


def prefix_list_decision(entries, route):
    """Run a route through a prefix-list. Return the matching entry, or None (implicit deny)."""
    for entry in entries:
        if route.version != entry.network.version or not route.subnet_of(entry.network):
            continue
        if entry.ge is None and entry.le is None:
            length_ok = route.prefixlen == entry.network.prefixlen
        else:
            low = entry.ge if entry.ge is not None else entry.network.prefixlen
            high = entry.le if entry.le is not None else route.max_prefixlen
            length_ok = low <= route.prefixlen <= high
        if length_ok:
            return entry  # first match wins
    return None


# ---- Rules ----------------------------------------------------------------------

def check_customer_interfaces(sections):
    """Rules 1 and 2: uRPF on customer-facing interfaces."""
    failures = []
    for section in sections:
        if not section.header.text.startswith("interface "):
            continue
        name = section.header.text.split(maxsplit=1)[1]
        description = next((c.text for c in section.children
                            if c.text.startswith("description ")), "")
        tag = re.match(r"description\s+(CUSTOMER-SINGLE|CUSTOMER-MULTI)\b", description)
        if not tag:
            continue

        strict = [c for c in section.children if STRICT_URPF.match(c.text)]
        loose = [c for c in section.children if LOOSE_URPF.match(c.text)]
        acl = [c for c in section.children if INBOUND_ACL.match(c.text)]

        if tag.group(1) == "CUSTOMER-SINGLE":
            if not strict:
                detail = " (it has loose uRPF instead)" if loose else ""
                failures.append(Failure(section.header.number, 1,
                    f"{name}: CUSTOMER-SINGLE interface has no strict uRPF "
                    f"(ip verify unicast source reachable-via rx){detail}"))
        else:
            for line in strict:
                failures.append(Failure(line.number, 2,
                    f"{name}: CUSTOMER-MULTI interface uses strict uRPF, which drops "
                    f"legitimate asymmetric traffic; use reachable-via any or an inbound ACL"))
            if not strict and not loose and not acl:
                failures.append(Failure(section.header.number, 2,
                    f"{name}: CUSTOMER-MULTI interface has no uRPF and no inbound access-group"))
    return failures


def check_management_services(sections):
    """Rule 3: no telnet on any line, and no plain HTTP server."""
    failures = []
    for section in sections:
        if re.match(r"^ip http server$", section.header.text):
            failures.append(Failure(section.header.number, 3, "ip http server is enabled"))
        if section.header.text.startswith("line "):
            for line in section.children:
                match = re.match(r"^transport input\s+(.*)$", line.text)
                if match and {"telnet", "all"} & set(match.group(1).split()):
                    failures.append(Failure(line.number, 3,
                        f"{section.header.text}: '{line.text}' allows telnet"))
    return failures


def check_vty_access_class(sections):
    """Rule 4: each line vty section has an access-class that really restricts access."""
    failures = []
    for section in sections:
        if not section.header.text.startswith("line vty"):
            continue
        acl_names = [m.group(1) for c in section.children
                     if (m := re.match(r"^access-class (\S+) in$", c.text))]
        if not acl_names:
            failures.append(Failure(section.header.number, 4,
                f"{section.header.text}: no inbound access-class"))
            continue
        for acl in acl_names:
            entries = access_list_entries(sections, acl)
            if entries is None:
                failures.append(Failure(section.header.number, 4,
                    f"{section.header.text}: access-class {acl} is not defined in this file"))
            elif entries and re.search(r"\bpermit (any|0\.0\.0\.0 255\.255\.255\.255)\b",
                                       entries[0].text):
                failures.append(Failure(entries[0].number, 4,
                    f"access list {acl} (used on {section.header.text}) starts with "
                    f"'{entries[0].text}', which restricts nothing"))
    return failures


def check_customer_bgp_neighbors(sections):
    """Rule 5: customer neighbors have a safe inbound prefix-list."""
    failures = []
    prefix_lists = parse_prefix_lists(sections)
    for section in sections:
        if not section.header.text.startswith("router bgp "):
            continue
        children = section.children
        customers = {}  # neighbor -> (first line mentioning it, description)
        for line in children:
            match = re.match(r"^neighbor (\S+) description (CUSTOMER-\S+.*)$", line.text)
            if match:
                neighbor = match.group(1)
                first = next(c for c in children if c.text.startswith(f"neighbor {neighbor} "))
                customers[neighbor] = (first.number, match.group(2))

        for neighbor, (line_number, description) in customers.items():
            inbound = [(c, m.group(1)) for c in children
                       if (m := re.match(rf"^neighbor {re.escape(neighbor)} prefix-list (\S+) in$",
                                         c.text))]
            if not inbound:
                failures.append(Failure(line_number, 5,
                    f"customer neighbor {neighbor} ({description}) has no inbound prefix-list"))
                continue
            for line, list_name in inbound:
                if list_name not in prefix_lists:
                    failures.append(Failure(line.number, 5,
                        f"neighbor {neighbor} uses prefix-list {list_name}, which is not "
                        f"defined (IOS treats a missing prefix-list as permit-all)"))
                    continue
                for route in FORBIDDEN_ROUTES:
                    entry = prefix_list_decision(prefix_lists[list_name], route)
                    if entry and entry.action == "permit":
                        failures.append(Failure(entry.line, 5,
                            f"prefix-list {list_name} (inbound on {neighbor}) permits "
                            f"{route} at seq {entry.seq}"))
    return failures


RULES = [check_customer_interfaces, check_management_services,
         check_vty_access_class, check_customer_bgp_neighbors]


def lint_text(text):
    sections = parse_sections(text)
    failures = [f for rule in RULES for f in rule(sections)]
    return sorted(failures, key=lambda f: (f.line, f.rule))


def main():
    files = sorted(CONFIG_DIR.glob("*.cfg"))
    if not files:
        print(f"ERROR: no .cfg files found in {CONFIG_DIR}", file=sys.stderr)
        sys.exit(2)

    total = 0
    failed_files = 0
    for path in files:
        failures = lint_text(path.read_text(encoding="utf-8"))
        if failures:
            failed_files += 1
        for failure in failures:
            print(f"{path.name}:{failure.line:<4} rule {failure.rule}  {failure.message}")
        total += len(failures)

    print()
    if total:
        print(f"FAIL: {total} failure(s) in {failed_files} of {len(files)} files.")
        sys.exit(1)
    print(f"OK: all {len(files)} files pass every rule.")


if __name__ == "__main__":
    main()
