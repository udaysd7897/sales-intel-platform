"""Cheap, deterministic sector from the account's domain suffix (education / government).

Applied to every account so the priority-sector Fit bonus does not depend on which accounts the LLM happened to name.
"""
from __future__ import annotations

import re

EDU = re.compile(r"(\.edu|\.edu\.[a-z]{2}|\.ac\.[a-z]{2})$")
GOV = re.compile(r"(\.gov|\.gov\.[a-z]{2}|\.gob\.[a-z]{2}|\.gouv\.[a-z]{2}|\.mil|\.mil\.[a-z]{2}|\.jus\.br|\.leg\.br)$")


def rule_sector(account_key: str) -> str | None:
    k = (account_key or "").strip().lower()
    if " " in k or "." not in k:
        return None
    if EDU.search(k):
        return "education"
    if GOV.search(k):
        return "government"
    return None
