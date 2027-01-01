from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import ai, audit, auth, banks, blockchain, detection, events, incidents, intelligence, system, transactions
from app.core.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "CyberShield X: An AI-Powered Multi-Bank Collaborative Cyber Threat Detection "
        "and Investigation Framework with Blockchain-Based Evidence Integrity."
    ),
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(banks.router)
app.include_router(detection.router)
app.include_router(events.router)
app.include_router(transactions.router)
app.include_router(incidents.incidents_router)
app.include_router(incidents.correlation_router)
app.include_router(ai.router)
app.include_router(blockchain.router)
app.include_router(intelligence.router)
app.include_router(system.router)
app.include_router(audit.router)


@app.get("/api/health", tags=["System"])
def health_check():
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "milestone": 10,
    }
