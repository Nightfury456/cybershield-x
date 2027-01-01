FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/storage/reports /app/storage/evidence /app/models

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && python -m app.database.seed && python -m app.ml.train_phishing && python -m app.ml.train_transaction && python -m app.ml.train_network && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
