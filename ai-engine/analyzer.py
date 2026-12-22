"""
Core alert analysis logic using LangChain + Ollama.

The LLM is treated as an analyst-assist component. Its output is parsed and
validated before it is allowed to influence the SOC workflow.
"""

import asyncio
import json
import logging
import urllib.request
import time
import hashlib
from datetime import datetime, timezone
from langchain_core.callbacks.base import AsyncCallbackHandler
import os
import re
from pathlib import Path
from typing import Any, Literal

from langchain.prompts import PromptTemplate
from langchain_community.llms import Ollama
from pydantic import BaseModel, Field, ValidationError, field_validator
from runtime_evidence_adapter import verified_context, verified_rule_alert
from minimum_escalate import apply_floor

logger = logging.getLogger(__name__)
PROMPT_DIR = Path(__file__).parent / "prompts"
KB_DIR = Path(__file__).parent / "knowledge_base"

MITRE_PATTERNS = {
    "brute force": ("TA0006 - Credential Access", "T1110 - Brute Force"),
    "port scan": ("TA0007 - Discovery", "T1046 - Network Service Scanning"),
    "sql injection": ("TA0001 - Initial Access", "T1190 - Exploit Public-Facing Application"),
    "xss": ("TA0001 - Initial Access", "T1190 - Exploit Public-Facing Application"),
    "privilege escalation": (
        "TA0004 - Privilege Escalation",
        "T1068 - Exploitation for Privilege Escalation",
    ),
    "lateral movement": ("TA0008 - Lateral Movement", "T1021 - Remote Services"),
    "exfiltration": (
        "TA0010 - Exfiltration",
        "T1048 - Exfiltration Over Alternative Protocol",
    ),
    "malware": ("TA0002 - Execution", "T1204 - User Execution"),
    "ransomware": ("TA0040 - Impact", "T1486 - Data Encrypted for Impact"),
    "c2": ("TA0011 - Command and Control", "T1071 - Application Layer Protocol"),
    "phishing": ("TA0001 - Initial Access", "T1566 - Phishing"),
    "web shell": ("TA0003 - Persistence", "T1505.003 - Web Shell"),
    "dns tunneling": ("TA0011 - Command and Control", "T1071.004 - DNS"),
}

VERDICTS = {"CLOSE", "ESCALATE", "ENRICH"}
SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


class TriageDecision(BaseModel):
    """Strict Phase4 decision; recommendations never execute a response."""
    model_config = {"extra": "forbid", "strict": True, "allow_inf_nan": False}
    verdict: str = Field(pattern=r"^(CLOSE|ESCALATE|ENRICH)$")
    confidence: float = Field(ge=0.0, le=1.0)
    severity: str = Field(pattern=r"^(LOW|MEDIUM|HIGH|CRITICAL)$")
    reasoning: str = Field(min_length=1, max_length=4000)
    recommended_action: Literal["monitor", "investigate", "block_ip", "none"]
    evidence: list[str] = Field(max_length=12)
    uncertain_fields: list[str] = Field(max_length=20)

    @field_validator("evidence", "uncertain_fields")
    @classmethod
    def nonempty_items(cls, items):
        if any(not x.strip() or len(x)>1000 for x in items):
            raise ValueError("List entries must be nonempty strings of at most 1000 characters")
        return items




class _A1Timing(AsyncCallbackHandler):
    def __init__(self, alert_id):
        self.alert_id = alert_id
        self.started = None

    async def on_llm_start(self, serialized, prompts, **kwargs):
        self.started = time.perf_counter()
        logger.info("SOC_LATENCY %s", json.dumps({
            "stage": "ollama_start", "alert_id": self.alert_id,
            "utc": datetime.now(timezone.utc).isoformat(),
            "prompt_chars": sum(len(p) for p in prompts),
            "prompt_sha256": hashlib.sha256("".join(prompts).encode()).hexdigest()
        }))

    async def on_llm_end(self, response, **kwargs):
        generation = response.generations[0][0]
        info = generation.generation_info or {}
        selected = {k: info[k] for k in ["total_duration", "load_duration",
            "prompt_eval_count", "prompt_eval_duration", "eval_count", "eval_duration",
            "done_reason", "model", "created_at"] if k in info}
        selected.update({"stage": "ollama_end", "alert_id": self.alert_id,
            "utc": datetime.now(timezone.utc).isoformat(),
            "client_llm_wall_s": time.perf_counter() - self.started if self.started else None,
            "output_chars": len(generation.text)})
        logger.info("SOC_LATENCY %s", json.dumps(selected))

    async def on_llm_error(self, error, **kwargs):
        logger.info("SOC_LATENCY %s", json.dumps({"stage":"ollama_error",
            "alert_id":self.alert_id,"utc":datetime.now(timezone.utc).isoformat(),
            "error_type":type(error).__name__}))

class AlertAnalyzer:
    def __init__(self):
        self.model_name = os.getenv("MODEL_NAME", "llama3")
        self.ollama_host = os.getenv("OLLAMA_HOST", "http://localhost:11434")
        self.triage_only = os.getenv("AI_TRIAGE_ONLY", "false").lower() in ("1", "true", "yes")
        self._stats = {
            "analyzed": 0, "escalated": 0, "closed": 0, "errors": 0, "invalid_triage": 0
        }

        self.llm = Ollama(
            model=self.model_name,
            base_url=self.ollama_host,
            temperature=0.1,
        )

        # Use Ollama JSON mode only for triage. Natural-language tasks use the
        # regular model to avoid forcing summaries/playbooks into JSON.
        self.triage_llm = Ollama(
            model=self.model_name,
            base_url=self.ollama_host,
            temperature=0.0,
            format="json",
            num_predict=256,
            system=self._load_prompt("triage.txt"),
        )

        self.triage_prompt = PromptTemplate(
            input_variables=["alert"], template="{alert}"
        )
        self.summary_prompt = PromptTemplate(
            input_variables=["alert"], template=self._load_prompt("summary.txt")
        )
        self.playbook_prompt = PromptTemplate(
            input_variables=["alert_type", "context"], template=self._load_prompt("playbook.txt")
        )
        self.nl_dsl_prompt = PromptTemplate(
            input_variables=["question"], template=self._load_prompt("nl_to_dsl.txt")
        )

        # LCEL replaces deprecated LLMChain and supports async requests.
        self.triage_chain = self.triage_prompt | self.triage_llm
        self.summary_chain = self.summary_prompt | self.llm
        self.playbook_chain = self.playbook_prompt | self.llm
        self.nl_dsl_chain = self.nl_dsl_prompt | self.llm

    def _load_prompt(self, filename: str) -> str:
        path = PROMPT_DIR / filename
        if path.exists():
            return path.read_text(encoding="utf-8")
        logger.warning("Prompt file %s not found, using fallback", filename)
        return self._fallback_prompt(filename)

    def _fallback_prompt(self, filename: str) -> str:
        fallbacks = {
            "triage.txt": (
                "You are a SOC analyst. Return JSON only.\nAlert: {alert}\n"
                'Keys: verdict (one of ESCALATE, CLOSE, ENRICH), confidence '
                '(number 0 to 1), severity (one of LOW, MEDIUM, HIGH, CRITICAL), '
                'reasoning (short evidence-based explanation).'
            ),
            "summary.txt": "Summarize this security alert in 2-3 sentences for an analyst.\nAlert: {alert}",
            "playbook.txt": "Generate a step-by-step incident response playbook for: {alert_type}\nContext: {context}\nFormat as numbered list.",
            "nl_to_dsl.txt": "Convert this question to Elasticsearch DSL JSON query:\nQuestion: {question}\nRespond with valid JSON only.",
        }
        return fallbacks.get(filename, "{alert}")

    def _map_mitre(self, description: str) -> tuple[str, str]:
        desc_lower = description.lower()
        for keyword, (tactic, technique) in MITRE_PATTERNS.items():
            if keyword in desc_lower:
                return tactic, technique
        return "Unknown Tactic", "Unknown Technique"

    def _normalize_severity(self, wazuh_level: int) -> str:
        if wazuh_level >= 12:
            return "CRITICAL"
        if wazuh_level >= 9:
            return "HIGH"
        if wazuh_level >= 6:
            return "MEDIUM"
        return "LOW"

    def _extract_json_object(self, raw: str) -> dict[str, Any] | None:
        """Extract the first decodable JSON object without greedy regex parsing."""
        decoder = json.JSONDecoder()
        for index, char in enumerate(raw):
            if char != "{":
                continue
            try:
                value, _ = decoder.raw_decode(raw[index:])
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                return value
        return None

    def _parse_triage_json(self, raw: str, fallback_severity: str = "MEDIUM") -> dict[str, Any]:
        """Validate model output; invalid output requires human investigation."""
        try:
            candidate = json.loads(raw)
        except (TypeError, ValueError):
            candidate = None
        if candidate is not None:
            try:
                decision = TriageDecision.model_validate(candidate)
                return decision.model_dump()
            except ValidationError as exc:
                logger.warning("Invalid LLM triage contract: %d validation errors", exc.error_count())
        else:
            logger.warning("LLM triage returned no decodable JSON object")

        if hasattr(self, "_stats"):
            self._stats["invalid_triage"] = self._stats.get("invalid_triage", 0) + 1
        raise ValueError("Invalid LLM triage schema; manual triage required")

    @staticmethod
    def _basic_summary(alert: dict, verdict: str) -> str:
        """Non-LLM summary for fast, isolated triage tests."""
        description = alert.get("rule_description", "Security event")
        host = alert.get("hostname") or alert.get("dest_ip") or "unknown destination"
        source = alert.get("source_ip") or "unknown source"
        return f"{description}. Source: {source}; target: {host}. AI triage verdict: {verdict}."

    @staticmethod
    def _evidence_steps(alert: dict) -> list[str]:
        # Analyst advice only. Never invoke a command, API, or containment action.
        try:
            evidence = json.loads(alert.get("raw_log") or "{}")
        except (TypeError, ValueError):
            evidence = {}
        if not isinstance(evidence, dict):
            evidence = {}
        agent = evidence.get("agent_id")
        kind = evidence.get("event_type")
        data = evidence.get("data") or {}
        src = alert.get("source_ip")
        steps = [f"Review original evidence for alert {alert.get('alert_id')}, rule {alert.get('rule_id')}, host {alert.get('hostname')}, at {alert.get('timestamp')}."]
        if agent:
            steps.append(f"Confirm event attribution to Wazuh agent {agent} before investigating the host.")
        if kind == "ssh_authentication":
            steps.append(f"Correlate SSH authentication records for source {src or 'unknown'} and account {evidence.get('username') or 'unknown'} before and after this event; distinguish failures from a later accepted login.")
        elif kind == "fim":
            steps.append("Compare the monitored file hashes and metadata with the approved change record and backup; do not restore or delete files solely from this alert.")
        elif data.get("proto") == "ICMP":
            steps.append("Compare the Suricata signature, interface, flow ID and ICMP type with the authorized lab traffic record; a single echo request alone does not prove compromise.")
        else:
            steps.append("Insufficient event-specific context: collect related source logs and confirm the rule meaning before selecting a response.")
        steps.append("Related events and business authorization have not been retrieved; analyst review is required. No blocking action has been executed.")
        return steps

    def _call_triage_schema(self, prompt: str, alert_id: str) -> str:
        started = time.perf_counter()
        from windows_ollama import generate
        body = generate(self.ollama_host, self.model_name, {
            "model": self.model_name, "prompt": prompt,
            "system": self._load_prompt("triage.txt"), "format": TriageDecision.model_json_schema(),
            "stream": False, "think": False, "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 512}})
        if body.get("model") != self.model_name or body.get("done") is not True:
            raise ValueError("OLLAMA_INCOMPLETE_OR_WRONG_MODEL")
        logger.info("SOC_LATENCY %s", json.dumps({"stage": "ollama_end", "alert_id": alert_id,
            "client_llm_wall_s": time.perf_counter()-started,
            "prompt_eval_count": body.get("prompt_eval_count"), "eval_count": body.get("eval_count")}))
        return body["response"]

    async def analyze(self, alert: dict) -> dict:
        if str(alert.get('rule_id')) == '550':
            from kb3_v5 import route
            result = await route(self, alert)
            if result is not None:
                return result
        from webrouter import scheduler
        from ssh_runtime import dispatch
        return await dispatch(self, alert, lambda: scheduler.dispatch(self, alert, self._analyze_core))

    async def _analyze_core(self, alert, routed=None, trace=None):
        alert_str = json.dumps(alert, indent=2, ensure_ascii=False)
        mitre_tactic, mitre_technique = self._map_mitre(alert.get("rule_description", ""))
        severity_normalized = self._normalize_severity(alert.get("severity", 5))

        try:
            if routed is None:
                triage_raw = await asyncio.to_thread(self._call_triage_schema, alert_str, str(alert.get("alert_id")))
                triage = self._parse_triage_json(
                    triage_raw, fallback_severity=severity_normalized
                )
            else:
                triage = routed
            llm_verdict = triage["verdict"]
            rule_tags = []
            if os.getenv("SOC_RULE_FLOOR_ENABLED", "false").lower() == "true":
                from ssh_runtime import floor_input,summary,review
                bound=floor_input.get()
                if bound and bound[0]==alert.get('alert_id'):
                    context={'verified':True}
                    triage,rule_tags=apply_floor(bound[1],triage,trusted_aggregates=True)
                    flags=review(triage['reasoning'],bound[2])
                    if flags or 'reasoning' in triage.get('uncertain_fields',[]) or (rule_tags and triage['verdict']!=llm_verdict):
                        triage['evidence']=['Python verified context | '+k+'='+str(bound[2][k]) for k in ('observed_failures','observed_successes','current_outcome','ordering_verified','history_complete') if bound[2][k] is not None]
                        triage['reasoning']=summary(bound[2])+' | Analyst review required. Rule Floor: '+','.join(rule_tags)
                else:
                    context=verified_context(alert)
                if not (bound and bound[0]==alert.get('alert_id')) and context.get("verified"):
                    triage, rule_tags = apply_floor(verified_rule_alert(context), triage, trusted_aggregates=True)
                logger.info("SOC_RULE %s", json.dumps({"alert_id": alert.get("alert_id"),
                    "verified": bool(context.get("verified")), "reason": context.get("reason"),
                    "llm_verdict": llm_verdict, "combined_verdict": triage["verdict"], "rules": rule_tags}))
            if rule_tags and 'ssh_failures>=5' in rule_tags and bound and bound[0]==alert.get('alert_id'):
                rule_tags=['ssh_failures_ge_5' if t=='ssh_failures>=5' else t for t in rule_tags]
            verdict = triage["verdict"]

            if trace is not None:
                trace.update(rule_floor_result=dict(tags=rule_tags, verdict=verdict),
                             final_verdict=verdict)
            if self.triage_only:
                # Benchmark classification without further LLM calls or SOAR actions.
                summary_raw = self._basic_summary(alert, verdict)
                playbook = self._evidence_steps(alert)
            else:
                summary_raw = await self.summary_chain.ainvoke({"alert": alert_str})
                playbook = (
                    [] if verdict == "CLOSE" else await self.generate_playbook(
                        alert.get("rule_description", "security incident"),
                        f"Source IP: {alert.get('source_ip')}, Severity: {severity_normalized}",
                    )
                )

            self._stats["analyzed"] += 1
            if verdict == "ESCALATE":
                self._stats["escalated"] += 1
            elif verdict == "CLOSE":
                self._stats["closed"] += 1

            return {
                "verdict": verdict,
                "confidence": triage["confidence"],
                "recommended_action": triage["recommended_action"],
                "evidence": triage["evidence"],
                "uncertain_fields": triage["uncertain_fields"],
                "severity_normalized": triage["severity"],
                "mitre_tactic": mitre_tactic,
                "mitre_technique": mitre_technique,
                "summary": summary_raw.strip(),
                "response_recommendation": triage["reasoning"],
                "playbook_steps": playbook,
                "analyst_notes": (
                    f"AI model: {self.model_name} | Rule: {alert.get('rule_id')} | "
                    f"Source: {alert.get('source')} | "
                    f"Triage-only: {self.triage_only} | LLM verdict: {llm_verdict} | Rule tags: {chr(44).join(rule_tags)}"
                ),
                "ai_model": self.model_name,
            }
        except Exception as exc:
            self._stats["errors"] += 1
            logger.exception("LLM analysis error: %s", exc)
            raise

    def _lookup_runbook(self, text: str) -> dict[str, Any] | None:
        """Retrieve corresponding SOC runbook from the local knowledge base."""
        query = text.lower()
        mapping = {
            "brute force": "brute_force.json",
            "ssh": "brute_force.json",
            "malware": "malware_ransomware.json",
            "ransomware": "malware_ransomware.json",
            "sql": "web_attack.json",
            "web shell": "web_attack.json",
            "xss": "web_attack.json",
            "path traversal": "web_attack.json",
            "exfiltration": "data_exfiltration.json",
            "dns": "data_exfiltration.json",
            "privilege escalation": "privilege_escalation.json",
            "sudo": "privilege_escalation.json",
            "suid": "privilege_escalation.json",
            "setuid": "privilege_escalation.json",
        }
        for keyword, filename in mapping.items():
            if keyword in query:
                kb_path = KB_DIR / filename
                if kb_path.exists():
                    try:
                        return json.loads(kb_path.read_text(encoding="utf-8"))
                    except Exception as exc:
                        logger.warning("Error reading runbook %s: %s", filename, exc)
        return None

    async def generate_playbook(self, alert_type: str, context: str = "") -> list[str]:
        # First check knowledge base for grounded SOC runbook steps
        runbook = self._lookup_runbook(alert_type)
        if runbook:
            steps: list[str] = []
            for category in ("containment_steps", "investigation_steps", "remediation_steps"):
                steps.extend(runbook.get(category, []))
            if steps:
                return steps[:10]

        try:
            raw = await self.playbook_chain.ainvoke(
                {"alert_type": alert_type, "context": context or "No additional context"}
            )
            lines = [line.strip() for line in raw.strip().splitlines() if line.strip()]
            steps = [re.sub(r"^\d+[\.\)]\s*", "", line) for line in lines]
            return steps[:10]
        except Exception as exc:
            logger.warning("LLM playbook generation failed, using standard fallback: %s", exc)
            return [
                "Isolate affected host from network",
                "Preserve volatile memory and logs",
                "Terminate offending processes",
                "Identify initial access vector",
                "Rotate compromised credentials",
            ]

    async def nl_to_dsl(self, question: str) -> dict:
        from windows_ollama import generate_async
        body = await generate_async(self.ollama_host, self.model_name, {
            "prompt": self.nl_dsl_prompt.format(question=question), "stream": False,
            "options": {"temperature": 0.1, "num_predict": 512}})
        raw = body["response"]
        parsed = self._extract_json_object(raw)
        if parsed is not None:
            return parsed
        return {"error": "Could not parse DSL"}

    def get_stats(self) -> dict:
        return self._stats.copy()
