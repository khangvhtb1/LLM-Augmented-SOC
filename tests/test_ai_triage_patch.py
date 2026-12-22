"""Regression tests for the isolated AI triage JSON contract (no Ollama needed)."""

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ai-engine"))
from analyzer import AlertAnalyzer  # noqa: E402


@pytest.fixture
def analyzer():
    instance = AlertAnalyzer.__new__(AlertAnalyzer)
    instance._stats = {
        "analyzed": 0, "escalated": 0, "closed": 0, "errors": 0,
        "invalid_triage": 0,
    }
    return instance


def test_valid_json_contract(analyzer):
    raw = '{"verdict":"CLOSE","confidence":0.9,"severity":"LOW","reasoning":"Authorized maintenance."}'
    result = analyzer._parse_triage_json(raw)
    assert result["verdict"] == "CLOSE"
    assert result["confidence"] == 0.9
    assert analyzer._stats["invalid_triage"] == 0


def test_old_placeholder_not_accepted(analyzer):
    raw = '{"verdict":"ESCALATE|CLOSE|ENRICH","confidence":0.85,"severity":"HIGH","reasoning":"schema echo"}'
    result = analyzer._parse_triage_json(raw, fallback_severity="CRITICAL")
    assert result["verdict"] == "ENRICH"
    assert result["confidence"] == 0.0
    assert result["severity"] == "CRITICAL"
    assert analyzer._stats["invalid_triage"] == 1


def test_non_json_is_untrusted(analyzer):
    result = analyzer._parse_triage_json("not JSON")
    assert result["verdict"] == "ENRICH"
    assert "manual enrichment" in result["reasoning"]
    assert analyzer._stats["invalid_triage"] == 1


def test_invalid_confidence_is_rejected(analyzer):
    result = analyzer._parse_triage_json(
        '{"verdict":"ESCALATE","confidence":85,"severity":"HIGH","reasoning":"attack"}'
    )
    assert result["verdict"] == "ENRICH"
    assert result["confidence"] == 0.0


def test_triage_only_calls_exactly_one_llm(analyzer):
    class FakeChain:
        def __init__(self, result):
            self.result = result
            self.calls = 0

        async def ainvoke(self, payload):
            self.calls += 1
            return self.result

    analyzer.triage_only = True
    analyzer.model_name = "llama3-test"
    analyzer.triage_chain = FakeChain(
        '{"verdict":"ESCALATE","confidence":0.91,"severity":"HIGH","reasoning":"Successful suspicious login after repeated failures."}'
    )
    analyzer.summary_chain = FakeChain("Must not run")
    analyzer.playbook_chain = FakeChain("Must not run")
    alert = {
        "rule_description": "SSH brute force followed by successful login",
        "severity": 12, "source": "wazuh", "rule_id": "5712",
        "source_ip": "203.0.113.45", "hostname": "host-01",
    }
    result = asyncio.run(analyzer.analyze(alert))
    assert result["verdict"] == "ESCALATE"
    assert result["playbook_steps"] == []
    assert analyzer.triage_chain.calls == 1
    assert analyzer.summary_chain.calls == 0
    assert analyzer.playbook_chain.calls == 0
    assert analyzer._stats["escalated"] == 1


def test_prompt_does_not_suggest_multi_value_enum():
    prompt = (Path(__file__).resolve().parents[1] / "ai-engine/prompts/triage.txt").read_text()
    assert '"ESCALATE|CLOSE|ENRICH"' not in prompt
    assert "untrusted" in prompt
    assert "JSON" in prompt
