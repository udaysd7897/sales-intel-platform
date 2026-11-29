"""Dataclasses and enums shared by every pipeline stage."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from typing import Literal

Strength = Literal["strong", "medium", "weak"]
Confidence = Literal["high", "medium", "low"]


class DropReason(StrEnum):
    SANCTIONED = "sanctioned"
    HONEYPOT = "honeypot"
    INFRA = "infra"
    HOSTILE = "hostile"
    CONSUMER = "consumer"
    RESIDENTIAL = "residential"
    MALFORMED = "malformed"


class DeviceClass(StrEnum):
    EDGE_SECURITY = "edge_security"
    REMOTE_ACCESS = "remote_access"
    DATABASE = "database"
    OT = "ot"
    CCTV = "cctv"
    INFRA_MGMT = "infra_mgmt"   # hypervisor, server BMC, managed file transfer, remote-support portals
    NAS = "nas"
    MAIL = "mail"
    COLLABORATION = "collaboration"
    WEB = "web"
    NETWORK = "network"
    CONSUMER = "consumer"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Identity:
    vendor: str | None
    product: str | None
    version: str | None
    os: str | None
    device_class: DeviceClass
    fw_build_date: date | None = None
    recog_vendors: frozenset[str] = frozenset()
    shodan_product: str | None = None
    sources: tuple[str, ...] = ()
    recog_terms: frozenset[str] = frozenset()   # normalised vendor/product/family words
    class_by_port: bool = False   # device class inferred from the port number alone


@dataclass(frozen=True)
class CveFinding:
    cve: str
    cvss: float | None
    epss: float
    kev: bool
    ransomware: bool
    relevant: bool
    suppressed_by: str | None = None


@dataclass(frozen=True)
class Enrichment:
    eol: bool | None
    eol_date: date | None
    cves: tuple[CveFinding, ...] = ()
    kev_family: bool = False
    eol_subject: str | None = None   # what reached end of life ("Ubuntu 18.04", "nginx 1.24")


@dataclass(frozen=True)
class Clue:
    kind: str
    value: str
    strength: Strength
    field: str


@dataclass(frozen=True)
class Signal:
    name: str
    value: float | bool | int | str
    evidence: str


@dataclass
class Observation:
    """One kept service (spec §6 observations). No banner free text."""
    file_id: str
    host_id: str
    ip: str
    port: int
    transport: str
    scan_ts: str
    country: str | None
    city: str | None
    asn: str | None
    org: str | None
    isp: str | None
    vendor: str | None
    product: str | None
    version: str | None
    os: str | None
    device_class: str
    fw_build_date: str | None
    signals: dict = field(default_factory=dict)          # name -> {"value":..,"evidence":..}
    attribution_clues: list = field(default_factory=list)  # [{"kind","value","strength","field"}]
    account_key: str | None = None
    evidence: dict = field(default_factory=dict)          # whitelisted short strings (title, server, cert O/CN)


@dataclass(frozen=True)
class Reason:
    category: str
    points: float
    text: str
    host_id: str
    field: str


@dataclass(frozen=True)
class AccountScore:
    account_key: str
    need: float
    fit: float
    rank_score: float
    confidence: Confidence
    reasons: tuple[Reason, ...] = ()
