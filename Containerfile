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
