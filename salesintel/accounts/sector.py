"""Cheap, deterministic sector from the account's domain suffix (education / government).

Applied to every account so the priority-sector Fit bonus does not depend on which accounts the LLM happened to name.
"""
from __future__ import annotations

import re
from functools import lru_cache

EDU = re.compile(r"(\.edu|\.edu\.[a-z]{2}|\.ac\.[a-z]{2})$")
GOV = re.compile(r"(\.gov|\.gov\.[a-z]{2}|\.gob\.[a-z]{2}|\.gouv\.[a-z]{2}|\.mil|\.mil\.[a-z]{2}|\.jus\.br|\.leg\.br)$")


ISP_LABEL = re.compile(r"^isp|isp$|internet|fib(er|re)|broadband|telecom|telco|wireless", re.I)


@lru_cache(maxsize=1)
def _research_networks() -> frozenset[str]:
    from salesintel.config import load_config
    return load_config().lists.get("research_networks", frozenset())


def rule_sector(account_key: str) -> str | None:
    k = (account_key or "").strip().lower()
    if " " in k or "." not in k:
        return None
    # network operators (audit round 4: ISPs and research networks ranked as customers)
    if k in _research_networks() or ISP_LABEL.search(k.split(".")[0]):
        return "telecom"
    if EDU.search(k):
        return "education"
    if GOV.search(k):
        return "government"
    return None


# Sector from certificate subject O (missed-signals review #4: 25/30 correct on a random sample).
# Accepted only when exactly one sector matches and the account has <= 3 distinct cert orgs.
CERT_SECTORS = {
    "healthcare": re.compile(r"hospital|clinic|medical|health|dental|pharma|klinik|cl[ií]nica|salud|sant[eé]\b|"
                             r"krankenhaus|ziekenhuis|hospice|nursing", re.I),
    "finance": re.compile(r"\bbank|banco|banque|credit union|insurance|seguros|versicher|assurance|"
                          r"sparkasse|savings|financ", re.I),
    "legal": re.compile(r"abogad|avocat|rechtsanw|law firm|\blaw\b|attorneys|solicitors|notar", re.I),
    "manufacturing": re.compile(r"manufactur|industrial|industries|machinery|\bsteel|fabrication|"
                                r"engineering works", re.I),
    "education": re.compile(r"universit|college|school|academy|instituto|hochschule|escuela", re.I),
    "government": re.compile(r"ministry|ministerio|minist[eè]re|municipal|county of|city of|"
                             r"department of|gobierno|government|council\b", re.I),
}


def cert_org_sector(orgs: list[str]) -> str | None:
    distinct = {o.strip().lower() for o in orgs if o and o.strip()}
    if not distinct or len(distinct) > 3:
        return None
    hits = {s for s, rx in CERT_SECTORS.items() for o in distinct if rx.search(o)}
    return hits.pop() if len(hits) == 1 else None
