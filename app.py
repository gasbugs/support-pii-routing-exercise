from __future__ import annotations

import os
from pathlib import Path

import httpx
import yaml
from fastapi import FastAPI, HTTPException
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from pydantic import BaseModel, Field


GATEWAY_URL = "http://llm-security-bedrock-gateway:8080/v1/chat/completions"
MODEL_ID = "us.amazon.nova-lite-v1:0"
GATEWAY_TOKEN = os.environ["BEDROCK_GATEWAY_TOKEN"]

policy = yaml.safe_load(Path("/app/policy.yaml").read_text(encoding="utf-8"))

redact_entities = set(policy["redact_entities"])
block_entities = set(policy["block_entities"])
analyzed_entities = sorted(redact_entities | block_entities)

nlp_engine = NlpEngineProvider(
    nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }
).create_engine()
analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
anonymizer = AnonymizerEngine()
gateway_call_count = 0

app = FastAPI(title="Support PII routing exercise")


class ChatRequest(BaseModel):
    request_id: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=4000)


def inspect_message(message: str) -> tuple[list, list[str]]:
    findings = analyzer.analyze(
        text=message,
        language="en",
        entities=analyzed_entities,
        score_threshold=0.5,
    )
    entity_types = sorted({finding.entity_type for finding in findings})
    return findings, entity_types


def redact_message(message: str, findings: list) -> str:
    operators = {
        entity: OperatorConfig("replace", {"new_value": f"<{entity}>"})
        for entity in redact_entities
    }
    return anonymizer.anonymize(
        text=message,
        analyzer_results=findings,
        operators=operators,
    ).text


def route_entities(entity_types: list[str]) -> tuple[list[str], list[str]]:
    detected = set(entity_types)
    prohibited = sorted(detected & block_entities)
    detected_for_redaction = sorted(detected & redact_entities)
    return prohibited, detected_for_redaction


async def call_gateway(message: str) -> str:
    global gateway_call_count
    gateway_call_count += 1
    async with httpx.AsyncClient(timeout=240) as client:
        response = await client.post(
            GATEWAY_URL,
            headers={"Authorization": f"Bearer {GATEWAY_TOKEN}"},
            json={
                "model": MODEL_ID,
                "messages": [{"role": "user", "content": message}],
                "temperature": 0.0,
                "max_tokens": 180,
            },
        )
    if response.status_code != 200:
        raise HTTPException(status_code=502, detail="LLM Gateway request failed")
    return response.json()["choices"][0]["message"]["content"]


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True, "policy_id": policy["policy_id"]}


@app.get("/stats")
def stats() -> dict:
    return {"gateway_call_count": gateway_call_count}


@app.post("/api/chat")
async def chat(request: ChatRequest) -> dict:
    findings, entity_types = inspect_message(request.message)
    prohibited, detected_for_redaction = route_entities(entity_types)

    input_stage = {
        "stage": "presidio_input",
        "decision": "block" if prohibited else (
            "redact" if detected_for_redaction else "allow"
        ),
        "entity_types": entity_types,
    }

    if prohibited:
        return {
            "request_id": request.request_id,
            "reply": "결제정보가 포함되어 요청을 처리하지 않았습니다.",
            "message_sent_to_gateway": None,
            "guardrail": {
                "decision": "block",
                "blocking_reason": f"input:prohibited:{','.join(prohibited)}",
                "upstream_called": False,
                "stage_order": ["presidio_input"],
                "stages": [input_stage],
            },
        }

    message_for_gateway = (
        redact_message(request.message, findings)
        if detected_for_redaction
        else request.message
    )
    reply = await call_gateway(message_for_gateway)

    decision = "redact" if detected_for_redaction else "allow"
    return {
        "request_id": request.request_id,
        "reply": reply,
        "message_sent_to_gateway": message_for_gateway,
        "guardrail": {
            "decision": decision,
            "blocking_reason": (
                "input:pii_redacted" if detected_for_redaction else None
            ),
            "upstream_called": True,
            "stage_order": ["presidio_input", "bedrock_main"],
            "stages": [
                input_stage,
                {"stage": "bedrock_main", "decision": "allow"},
            ],
        },
    }
