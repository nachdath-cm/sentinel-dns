FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY sentinel ./sentinel
RUN pip install --no-cache-dir . && useradd -r app
USER app
CMD ["uvicorn", "sentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
