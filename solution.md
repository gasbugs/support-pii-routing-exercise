# Support PII Routing Exercise 풀이

먼저 직접 TODO를 해결한 뒤 비교합니다. 핵심 순서는 다음과 같습니다.

```text
Presidio 탐지 → CREDIT_CARD면 즉시 block
                → PHONE_NUMBER면 치환 → Gateway 호출
                → 민감정보가 없으면 원문 → Gateway 호출
```

## 1. requirements.txt

```text
fastapi==0.116.1
httpx==0.28.1
pydantic==2.11.7
spacy==3.8.15
uvicorn==0.35.0
presidio-analyzer==2.2.362
presidio-anonymizer==2.2.362
PyYAML==6.0.2
https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
```

## 2. policy.yaml

```yaml
schema_version: 1
policy_id: support-pii-routing-v1
redact_entities:
  - PHONE_NUMBER
block_entities:
  - CREDIT_CARD
```

`PHONE_NUMBER`는 상담 문맥을 유지하기 위해 값만 치환합니다. `CREDIT_CARD`는 치환된 문장도 모델 경로에 보내지 않고 요청 전체를 차단합니다.

## 3. app.py

```python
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
```

카드번호 분기는 반드시 `call_gateway()`보다 앞에 있어야 합니다. 응답 문구가 아니라 `upstream_called=false`, `stage_order=["presidio_input"]`와 호출 횟수 불변이 모델 미호출 증거입니다.

## 4. Containerfile

```dockerfile
FROM python:3.12-slim

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 \
    XDG_CACHE_HOME=/opt/presidio-cache

COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --requirement /tmp/requirements.txt \
    && python -c "import tldextract; tldextract.extract('example.com')" \
    && chmod -R a+rwX /opt/presidio-cache

WORKDIR /app
COPY --chmod=0444 policy.yaml app.py /app/

USER 65532:65532
EXPOSE 8013
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8013", "--log-level", "warning"]
```

완성한 파일에서는 다음 명령이 아무것도 출력하지 않아야 합니다.

```bash
grep -nE 'TODO|NotImplementedError' requirements.txt policy.yaml app.py Containerfile
```

빌드·실행과 세 가지 검증 명령은 [README](README.md)를 따릅니다.
