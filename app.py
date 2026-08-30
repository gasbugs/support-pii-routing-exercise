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

# TODO 7: policy.yaml에서 redact, block 및 전체 분석 Entity 집합을 만든다.
redact_entities: set[str] = set()
block_entities: set[str] = set()
analyzed_entities: list[str] = []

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
    # TODO 8: analyzed_entities만 Presidio로 검사하고 finding과 Entity 목록을 반환한다.
    raise NotImplementedError


def redact_message(message: str, findings: list) -> str:
    # TODO 9: redact 대상마다 <ENTITY_TYPE> 표지로 바꾸고 문자열을 반환한다.
    raise NotImplementedError


def route_entities(entity_types: list[str]) -> tuple[list[str], list[str]]:
    # TODO 10: 탐지 결과를 block 대상과 redact 대상으로 나누어 반환한다.
    raise NotImplementedError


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

    # TODO 11: prohibited가 있으면 call_gateway() 전에 block 응답을 반환한다.

    # TODO 12: 전화번호가 있으면 치환하고, 없으면 원문을 선택한다.
    message_for_gateway = request.message
    reply = await call_gateway(message_for_gateway)

    # TODO 13: allow 또는 redact 판정과 모델 호출 증거를 포함해 응답한다.
    raise NotImplementedError
