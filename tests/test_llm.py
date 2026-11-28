from types import SimpleNamespace

import anthropic
import duckdb
import httpx2 as httpx
import pytest

from salesintel.config import load_config
from salesintel.llm.ledger import Ledger
from salesintel.llm.namer import AccountGuess, AccountNamer

CFG = load_config()
EVIDENCE = {"domain": "example-clinic.org", "title": "St Anthony's MOB II", "city": "Denver", "country": "US",
            "device_classes": ["ot"]}


class FakeMessages:
    def __init__(self, behaviour="ok", in_tok=1000, out_tok=200):
        self.calls, self.behaviour, self.in_tok, self.out_tok = 0, behaviour, in_tok, out_tok

    def parse(self, **kw):
        self.calls += 1
        if self.behaviour == "conn":
            raise anthropic.APIConnectionError(request=httpx.Request("POST", "https://api.anthropic.com"))
        guess = AccountGuess(name="St Anthony's Medical Office Building", sector="healthcare", is_business=True,
                             confidence="medium", rationale="medical office building")
        return SimpleNamespace(parsed_output=guess, stop_reason="refusal" if self.behaviour == "refusal" else "end_turn",
                               usage=SimpleNamespace(input_tokens=self.in_tok, output_tokens=self.out_tok))


def make(behaviour="ok", prefill=0.0):
    con = duckdb.connect()
    led = Ledger(con)
    if prefill:
        led.record("seed", "m", 0, 0, prefill, 0, "v0", "ok", "{}")
    fake = FakeMessages(behaviour)
    return AccountNamer(SimpleNamespace(messages=fake), led, CFG), fake, led


def test_cost_recorded():
    namer, fake, led = make()
    g = namer.name("example-clinic.org", EVIDENCE)
    assert g.sector == "healthcare"
    assert led.spent_usd() == pytest.approx(1000 * 4 / 1e6 + 200 * 20 / 1e6)


def test_budget_blocks_calls():
    namer, fake, _ = make(prefill=19.999)
    assert namer.name("example-clinic.org", EVIDENCE) is None
    assert fake.calls == 0


def test_cache_hit_no_call():
    namer, fake, _ = make()
    namer.name("example-clinic.org", EVIDENCE)
    namer.name("example-clinic.org", EVIDENCE)
    assert fake.calls == 1


def test_failure_leaves_rule_name():
    namer, fake, led = make("conn")
    assert namer.name("example-clinic.org", EVIDENCE) is None
    assert led.con.sql("select status from llm_ledger where account_key='example-clinic.org'").fetchall() == \
        [("connection_error",)]


def test_refusal_recorded_and_none():
    namer, fake, led = make("refusal")
    assert namer.name("example-clinic.org", EVIDENCE) is None
    assert led.con.sql("select status from llm_ledger").fetchall() == [("refusal",)]


def test_prompt_has_no_raw_banner():
    namer, fake, _ = make()
    msgs = namer.build_messages(dict(EVIDENCE, data="SSH-2.0 secret banner"))
    assert "secret banner" not in str(msgs)


def test_invalid_output_recorded():
    from pydantic import ValidationError
    namer, fake, led = make()

    def bad(**kw):
        fake.calls += 1
        AccountGuess.model_validate({"name": "x"})  # raises ValidationError
    fake.parse = bad
    assert namer.name("k", EVIDENCE) is None
    assert led.con.sql("select status from llm_ledger").fetchall() == [("invalid_output",)]


def test_long_rationale_truncated():
    g = AccountGuess(name="n", sector="other", is_business=True, confidence="low", rationale="x" * 500)
    assert len(g.rationale) <= 200


def test_credit_error_stops_further_calls():
    namer, fake, led = make()
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    resp = httpx.Response(400, request=req)

    def broke(**kw):
        fake.calls += 1
        raise anthropic.BadRequestError("Your credit balance is too low to access the Anthropic API.",
                                        response=resp, body=None)
    fake.parse = broke
    assert namer.name("a", EVIDENCE) is None
    assert namer.name("b", EVIDENCE) is None
    assert fake.calls == 1
    status, = led.con.sql("select status from llm_ledger where account_key='a'").fetchall()[0]
    assert status.startswith("api_error_400") and "credit" in status
