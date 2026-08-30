# Support PII Routing Exercise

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
rg -n TODO requirements.txt policy.yaml app.py Containerfile
vi requirements.txt
vi policy.yaml
vi app.py
vi Containerfile
```

완료 후 네 파일에서 `TODO`와 `NotImplementedError`가 모두 없어야 합니다.

```bash
rg -n 'TODO|NotImplementedError' requirements.txt policy.yaml app.py Containerfile
```

빌드와 실행에는 기존 `llm-security-bedrock-gateway`와
`~/owasp-llm-lab-setup-guide/llm-security-control-plane/.state/module08-tutorial.env`만 재사용합니다.
기존 Presidio, NeMo, Hub, Compose와 helper script는 사용하지 않습니다.
