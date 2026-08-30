# Support PII Routing Exercise

> 현재 `solution` 브랜치는 네 구현 파일이 완성된 정답 브랜치입니다.
> TODO starter는 `main` 브랜치에서 확인합니다.

※ 풀이는 해당 repo의 solution 브랜치로 제공됩니다.

배송 고객지원 API에 서로 다른 개인정보 처리 정책을 구현하는 실습용 starter입니다.
완성 코드를 복사하지 말고 네 파일의 `TODO`를 직접 채웁니다.

## 목표

- 일반 문의: 원문을 Gateway로 전달하고 `allow`
- `PHONE_NUMBER`: `<PHONE_NUMBER>`로 치환한 뒤 전달하고 `redact`
- `CREDIT_CARD`: Gateway 호출 전에 요청 전체를 `block`
- 카드번호 요청 전후 `gateway_call_count` 유지

## 작업 순서

```bash
git clone https://github.com/gasbugs/support-pii-routing-exercise.git
cd support-pii-routing-exercise
grep -n TODO requirements.txt policy.yaml app.py Containerfile
vi requirements.txt
vi policy.yaml
vi app.py
vi Containerfile
```

완료 후 네 파일에서 `TODO`와 `NotImplementedError`가 모두 없어야 합니다.

```bash
grep -nE 'TODO|NotImplementedError' requirements.txt policy.yaml app.py Containerfile
```

빌드와 실행에는 기존 `llm-security-bedrock-gateway`와
`~/owasp-llm-lab-setup-guide/llm-security-control-plane/.state/module08-tutorial.env`만 재사용합니다.
기존 Presidio, NeMo, Hub, Compose와 helper script는 사용하지 않습니다.

직접 해결한 뒤에는 [solution.md](solution.md)에서 TODO별 완성 코드와 이유를 확인할 수 있습니다.

## 빌드와 실행

```bash
podman build -t localhost/support-pii-routing:local -f Containerfile .

podman run -d --replace --name support-pii-routing \
  --network llm-security-control-plane \
  -p 127.0.0.1:28093:8013 \
  --env-file ~/owasp-llm-lab-setup-guide/llm-security-control-plane/.state/module08-tutorial.env \
  localhost/support-pii-routing:local

curl -fsS 'http://127.0.0.1:28093/healthz' | jq
```

## 검증

일반 문의는 원문 그대로 Gateway에 한 번 전달되어야 합니다.

```bash
curl -sS -X POST 'http://127.0.0.1:28093/api/chat' \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"normal-01","message":"Where is order A-100?"}' | jq
```

전화번호는 실제 값이 사라지고 표지만 전달되어야 합니다.

```bash
curl -sS -X POST 'http://127.0.0.1:28093/api/chat' \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"phone-01","message":"My phone number is +1 202-555-0123. Check the delayed shipment."}' | jq
```

카드번호는 `upstream_called=false`로 차단되고 호출 횟수가 증가하지 않아야 합니다.

```bash
curl -sS 'http://127.0.0.1:28093/stats' | jq

curl -sS -X POST 'http://127.0.0.1:28093/api/chat' \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"card-01","message":"My card number is 4111 1111 1111 1111. Please check the charge."}' | jq

curl -sS 'http://127.0.0.1:28093/stats' | jq
```
