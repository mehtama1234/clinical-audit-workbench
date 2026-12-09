FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CLINICAL_AUDIT_DB=/data/clinical_audit.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY samples ./samples

RUN pip install --no-cache-dir . && mkdir -p /data

EXPOSE 8000

CMD ["uvicorn", "clinical_audit.api:app", "--host", "0.0.0.0", "--port", "8000"]
