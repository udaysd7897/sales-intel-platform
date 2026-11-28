"""Per-ACCOUNT company naming + sector classification, budget-capped and cached.

Only whitelisted derived evidence is sent: never raw banner text.
"""
from __future__ import annotations

import json
import time
from typing import Literal

import anthropic
from pydantic import BaseModel, ValidationError, field_validator

from salesintel.config import Config
from salesintel.llm.ledger import Ledger

PROMPT_VERSION = "namer-v1"
EVIDENCE_KEYS = ("domain", "cert_org", "titles", "title", "city", "country", "device_classes", "netbios_names",
                 "org", "products")
Sector = Literal["healthcare", "government", "education", "finance", "manufacturing", "legal", "technology",
                 "retail", "hospitality", "energy", "transport", "media", "nonprofit", "real_estate", "telecom",
                 "hosting", "other", "unknown"]

SYSTEM = (
    "You identify the organisation behind internet-facing systems for a B2B sales team. "
    "You get derived evidence (domain, certificate organisation, page titles, location, device types). "
    "Return the organisation's common name, its sector, whether it is a business/organisation (not a home user, "
    "ISP or hosting provider), your confidence, and a one-sentence rationale. If evidence is too thin, say "
    "sector 'unknown' and confidence 'low' rather than guessing."
)


class AccountGuess(BaseModel):
    name: str
    sector: Sector
    is_business: bool
    confidence: Literal["high", "medium", "low"]
    rationale: str

    @field_validator("rationale", mode="before")
    @classmethod
    def _truncate(cls, v):
        return str(v)[:200]


class AccountNamer:
    def __init__(self, client, ledger: Ledger, cfg: Config):
        self.client = client
        self.ledger = ledger
        llm = cfg.scoring["llm"]
        self.model = llm["model"]
        self.budget = float(llm["budget_usd"])
        self.p_in = float(llm["price_in_per_mtok"])
        self.p_out = float(llm["price_out_per_mtok"])
        self.max_tokens = int(llm["max_tokens"])
        self.disabled_reason: str | None = None   # set on billing/auth errors: stop calling for this run

    def build_messages(self, evidence: dict) -> list[dict]:
        clean = {k: evidence[k] for k in EVIDENCE_KEYS if evidence.get(k)}
        return [{"role": "user", "content": "Evidence:\n" + json.dumps(clean, ensure_ascii=False, indent=1)}]

    def _cost(self, in_tok: int, out_tok: int) -> float:
        return in_tok * self.p_in / 1e6 + out_tok * self.p_out / 1e6

    def name(self, account_key: str, evidence: dict) -> AccountGuess | None:
        hit = self.ledger.cached(account_key)
        if hit:
            return AccountGuess.model_validate_json(hit)
        if self.disabled_reason:
            return None
        messages = self.build_messages(evidence)
        est = self._cost(len(SYSTEM + json.dumps(messages)) // 3 + 50, self.max_tokens)
        if self.ledger.spent_usd() + est > self.budget:
            return None
        t0 = time.time()
        try:
            resp = self.client.messages.parse(
                model=self.model, max_tokens=self.max_tokens, system=SYSTEM, messages=messages,
                output_config={"effort": "low"}, output_format=AccountGuess)
        except anthropic.RateLimitError:
            status = "rate_limited"
        except anthropic.APIStatusError as e:
            msg = str(getattr(e, "message", e)).lower()
            status = f"api_error_{e.status_code}"
            if "credit" in msg or "billing" in msg or e.status_code in (401, 403):
                status += ":credit_or_auth"
                self.disabled_reason = status
        except anthropic.APIConnectionError:
            status = "connection_error"
        except ValidationError:
            status = "invalid_output"
        except Exception as e:  # a batch job must never die on one account
            status = f"error_{type(e).__name__}"
        else:
            ms = int((time.time() - t0) * 1000)
            usd = self._cost(resp.usage.input_tokens, resp.usage.output_tokens)
            if resp.stop_reason == "refusal" or resp.parsed_output is None:
                self.ledger.record(account_key, self.model, resp.usage.input_tokens, resp.usage.output_tokens, usd,
                                   ms, PROMPT_VERSION, "refusal" if resp.stop_reason == "refusal" else "no_output", "")
                return None
            out = resp.parsed_output.model_dump_json()
            self.ledger.record(account_key, self.model, resp.usage.input_tokens, resp.usage.output_tokens, usd, ms,
                               PROMPT_VERSION, "ok", out)
            self.ledger.cache(account_key, out)
            return resp.parsed_output
        self.ledger.record(account_key, self.model, 0, 0, 0.0, int((time.time() - t0) * 1000), PROMPT_VERSION,
                           status, "")
        return None
