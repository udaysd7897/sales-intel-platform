"""Need x Fit scoring with traceable reasons (spec §5.3). All weights from config/scoring.toml."""
from __future__ import annotations

from dataclasses import dataclass

from salesintel.config import Config
from salesintel.models import AccountScore, Reason, Signal

CATEGORY_ORDER = ("exploitable", "exposure", "staleness", "neglect", "crypto", "urgency")


@dataclass(frozen=True)
class HostView:
    host_id: str
    device_class: str
    signals: dict[str, Signal]


@dataclass(frozen=True)
class FitEvidence:
    own_asn: bool
    org_ne_isp: bool
    ov_ev_cert: bool
    business_device: bool
    attributed_domain: bool
    priority_sector: bool
    large_footprint: bool = False
    provider_sector: bool = False
    not_business: bool = False


def _val(h: HostView, name: str):
    s = h.signals.get(name)
    return s.value if s else None


def _host_contributions(h: HostView, cfg: Config) -> list[tuple[str, str, float, str]]:
    """(category, signal_key, points, evidence) for one host before caps."""
    w, th = cfg.scoring, cfg.scoring["thresholds"]
    out = []

    def ev(name):
        return h.signals[name].evidence if name in h.signals else name

    ex = w["exploitable"]
    if _val(h, "ransomware_kev"):
        out.append(("exploitable", "ransomware_kev", ex["ransomware_kev"], ev("ransomware_kev")))
    elif _val(h, "relevant_kev"):
        out.append(("exploitable", "relevant_kev", ex["relevant_kev"], ev("relevant_kev")))
    elif (_val(h, "max_relevant_epss") or 0) >= th["epss_high"]:
        out.append(("exploitable", "max_relevant_epss", ex["epss_ge_0_5"], ev("max_relevant_epss")))
    elif _val(h, "kev_family"):
        out.append(("exploitable", "kev_family", ex["kev_family"], ev("kev_family")))

    exp = w["exposure"]
    cls = _val(h, "exposure_class")
    if cls in exp:
        out.append(("exposure", f"exposure:{cls}", exp[cls], ev("exposure_class")))
    if _val(h, "rdp_nla_off"):
        out.append(("exposure", "rdp_nla_off", exp["rdp_nla_off_bonus"], ev("rdp_nla_off")))

    st = w["staleness"]
    if _val(h, "eol"):
        out.append(("staleness", "eol", st["eol"], ev("eol")))
    age = _val(h, "firmware_age_years") or 0
    if age > 3:
        out.append(("staleness", "firmware_age", st["fw_gt_3y"], ev("firmware_age_years")))
    elif age > 1.5:
        out.append(("staleness", "firmware_age", st["fw_gt_1_5y"], ev("firmware_age_years")))

    ne = w["neglect"]
    if _val(h, "cert_factory_or_self_signed"):
        out.append(("neglect", "cert_factory_or_self_signed", ne["factory_or_self_signed_cert"],
                    ev("cert_factory_or_self_signed")))
    if _val(h, "cert_expired"):
        out.append(("neglect", "cert_expired", ne["expired_cert"], ev("cert_expired")))
    if (_val(h, "clock_skew_minutes") or 0) >= th["clock_skew_minutes"]:
        out.append(("neglect", "clock_skew", ne["clock_skew"], ev("clock_skew_minutes")))
    if _val(h, "default_page"):
        out.append(("neglect", "default_page", ne["default_page"], ev("default_page")))

    crypto = [n for n in ("tls_legacy", "weak_dh", "ike_aggressive", "plaintext_auth") if _val(h, n)]
    if crypto:
        out.append(("crypto", "crypto", w["crypto"]["any"], ev(crypto[0])))

    days = _val(h, "cert_days_to_expiry")
    if isinstance(days, (int, float)) and not isinstance(days, bool) and 0 <= days <= th["cert_expiring_days"]:
        out.append(("urgency", "cert_expiring", w["urgency"]["cert_expiring"], ev("cert_days_to_expiry")))
    return out


def score_account(hosts: list[HostView], fit_evidence: FitEvidence, cfg: Config,
                  account_key: str = "", confidence: str = "low") -> AccountScore:
    caps = cfg.scoring["caps"]
    best: dict[tuple[str, str], tuple[float, str, str]] = {}   # (cat, signal) -> (points, host_id, evidence)
    risky_hosts = set()
    for h in hosts:
        for cat, key, pts, evidence in _host_contributions(h, cfg):
            if cat in ("exploitable", "exposure"):
                risky_hosts.add(h.host_id)
            if pts > best.get((cat, key), (0,))[0]:
                best[(cat, key)] = (pts, h.host_id, evidence)

    reasons: list[Reason] = []
    for cat in CATEGORY_ORDER:
        if cat == "exploitable":   # one exploitability level per account: the highest
            items = sorted(((k, v) for k, v in best.items() if k[0] == cat), key=lambda kv: -kv[1][0])[:1]
        else:
            items = sorted(((k, v) for k, v in best.items() if k[0] == cat), key=lambda kv: -kv[1][0])
        room = caps[cat]
        for (c, key), (pts, hid, evidence) in items:
            give = min(pts, room)
            if give <= 0:
                break
            reasons.append(Reason(cat, give, evidence, hid, key))
            room -= give
    breadth = min(caps["breadth"], cfg.scoring["breadth"]["per_extra_risky_host"] * max(0, len(risky_hosts) - 1))
    if breadth:
        reasons.append(Reason("breadth", breadth, f"{len(risky_hosts)} exposed or exploitable hosts",
                              sorted(risky_hosts)[0], "breadth"))
    total = sum(r.points for r in reasons)
    if total > 100:
        reasons[-1] = Reason(reasons[-1].category, reasons[-1].points - (total - 100), reasons[-1].text,
                             reasons[-1].host_id, reasons[-1].field)
    need = round(min(100.0, total), 2)

    f = cfg.scoring["fit"]
    fit = min(f["cap"], sum(f[name] for name, on in (
        ("own_asn", fit_evidence.own_asn), ("org_ne_isp", fit_evidence.org_ne_isp),
        ("ov_ev_cert", fit_evidence.ov_ev_cert), ("business_device", fit_evidence.business_device),
        ("attributed_domain", fit_evidence.attributed_domain), ("priority_sector", fit_evidence.priority_sector),
    ) if on))
    if fit_evidence.large_footprint:
        fit -= f["large_footprint_penalty"]
    if fit_evidence.provider_sector:
        fit -= f["provider_sector_penalty"]
    if fit_evidence.not_business:
        fit = 0.0
    fit = round(max(0.0, fit), 4)
    return AccountScore(account_key=account_key, need=need, fit=fit, rank_score=round(need * fit, 2),
                        confidence=confidence, reasons=tuple(reasons))


TEMPLATES = {
    "ransomware_kev": "A server is running software with a flaw ransomware groups actively exploit ({e}).",
    "relevant_kev": "A server has a flaw on CISA's actively-exploited list ({e}).",
    "max_relevant_epss": "A server has a flaw with a high chance of being exploited soon ({e}).",
    "kev_family": "An internet-facing {e}; this product line is regularly targeted.",
    "eol": "Unsupported software is still in use: {e}.",
    "firmware_age": "Device firmware looks old: {e}.",
    "cert_factory_or_self_signed": "A device still uses its factory/self-signed certificate ({e}).",
    "cert_expired": "A certificate has expired ({e}).",
    "clock_skew": "A device's clock is wrong, a sign nobody manages it ({e}).",
    "default_page": "A server shows a default install page ({e}).",
    "crypto": "Outdated encryption is accepted ({e}).",
    "cert_expiring": "A certificate expires within 30 days ({e}).",
    "rdp_nla_off": "Remote Desktop is open without Network Level Authentication ({e}).",
    "breadth": "Several exposed systems: {e}.",
}


def talking_points(score: AccountScore) -> list[str]:
    out = []
    for r in sorted(score.reasons, key=lambda r: -r.points)[:3]:
        key = r.field.split(":")[0]
        if key == "exposure":
            out.append(f"Exposed to the internet: {r.text}.")
        else:
            out.append(TEMPLATES.get(key, "{e}").format(e=r.text))
    return out
