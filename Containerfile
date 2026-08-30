FROM python:3.12-slim

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 \
    XDG_CACHE_HOME=/opt/presidio-cache

COPY requirements.txt /tmp/requirements.txt

# TODO 5: requirements 설치, tldextract cache 준비와 cache 권한 설정을 작성한다.

WORKDIR /app
COPY --chmod=0444 policy.yaml app.py /app/

USER 65532:65532
EXPOSE 8013

# TODO 6: Uvicorn으로 app.py의 FastAPI 객체를 0.0.0.0:8013에서 실행한다.
