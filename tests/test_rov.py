"""
Hand-worked test cases for the RFC 6811 classifier in rov_validate.py.

These call classify() directly with small, made-up ROA lists, so they don't
depend on roas.csv or announcements.csv.

Run from the project folder with:  python -m pytest
"""

import ipaddress

import pytest

from rov_validate import Announcement, Roa, classify


def roa(prefix, max_length, origin_as):
    return Roa(ipaddress.ip_network(prefix), max_length, origin_as)


def route(prefix, origin_as):
    # line and source don't affect classification, so any values will do.
    return Announcement(line=0, prefix=ipaddress.ip_network(prefix),
                        origin_as=origin_as, source="test")


# The ROAs from cases 1-3. Case 4 says "only ROAs above", so it uses these.
CASE_1_TO_3_ROAS = [
    roa("203.0.112.0/22", 22, 64500),
    roa("198.51.100.0/24", 24, 64501),
]


@pytest.mark.parametrize(
    "roas, announcement, expected_state, expected_reasons",
    [
        pytest.param(
            [roa("203.0.112.0/22", 22, 64500)],
            route("203.0.112.0/22", 64500),
            "Valid", [],
            id="1-exact-match",
        ),
        pytest.param(
            [roa("203.0.112.0/22", 22, 64500)],
            route("203.0.113.0/24", 64500),
            "Invalid",
            ["covered by 203.0.112.0/22 but length 24 exceeds max length 22"],
            id="2-too-long",
        ),
        pytest.param(
            [roa("198.51.100.0/24", 24, 64501)],
            route("198.51.100.0/24", 64510),
            "Invalid",
            ["covered by 198.51.100.0/24 but origin AS64510 does not match ROA AS64501"],
            id="3-wrong-as",
        ),
        pytest.param(
            CASE_1_TO_3_ROAS,
            route("192.0.2.0/24", 64502),
            "NotFound", [],
            id="4-no-covering-roa",
        ),
        pytest.param(
            [roa("203.0.112.0/22", 22, 64500), roa("203.0.113.0/24", 24, 64500)],
            route("203.0.113.0/24", 64500),
            "Valid", [],
            id="5-separate-roa-for-the-24",
        ),
        pytest.param(
            [roa("203.0.112.0/22", 24, 64500)],
            route("203.0.113.0/24", 64999),
            "Invalid",
            ["covered by 203.0.112.0/22 but origin AS64999 does not match ROA AS64500"],
            id="6-length-ok-but-wrong-as",
        ),
    ],
)
def test_hand_worked_cases(roas, announcement, expected_state, expected_reasons):
    state, reasons = classify(announcement, roas)
    assert state == expected_state
    assert reasons == expected_reasons


def test_case_5_order_of_roas_does_not_matter():
    # Case 5 should be Valid even when the /24 ROA is checked first.
    roas = [roa("203.0.113.0/24", 24, 64500), roa("203.0.112.0/22", 22, 64500)]
    assert classify(route("203.0.113.0/24", 64500), roas) == ("Valid", [])
