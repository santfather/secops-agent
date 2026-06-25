FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PYTHONPATH=/app/src
ENV OLLAMA_BASE_URL=http://ollama:11434

EXPOSE 8081

CMD ["uvicorn", "secops.api.server:app", "--host", "0.0.0.0", "--port", "8081"]
