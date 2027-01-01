from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.blockchain.registry_client import registry_manager
from app.core.config import get_settings
from app.core.deps import get_current_user
from app.database.session import get_db
from app.ml.network_inference import get_network_metrics
from app.ml.phishing_inference import get_phishing_metrics
from app.ml.transaction_inference import get_transaction_metrics
from app.models.entities import User
from app.rag.knowledge_index import list_knowledge_documents
from app.services.evaluator import get_saved_or_run_evaluation, run_all_experiments

router = APIRouter(prefix="/api/system", tags=["System & Evaluation"])


@router.get("/status")
def system_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return safe runtime configuration and module readiness for UI inspection."""
    _ = current_user
    settings = get_settings()
    bc = registry_manager.get_status(db)
    kb = list_knowledge_documents()
    return {
        "app_name": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "database_engine": "sqlite" if settings.DATABASE_URL.startswith("sqlite") else "postgresql",
        "llm_provider": settings.LLM_PROVIDER,
        "llm_configured": bool(settings.LLM_API_KEY and settings.LLM_PROVIDER.lower() != "mock"),
        "blockchain": bc,
        "knowledge_base": kb,
        "models": {
            "phishing": get_phishing_metrics()["selected_model"],
            "transaction": get_transaction_metrics()["selected_model"],
            "network": get_network_metrics()["selected_model"],
        },
    }


@router.get("/evaluation")
def get_research_evaluation(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return measured results for the 5 comparative CyberShield X experiments."""
    _ = current_user
    return get_saved_or_run_evaluation(db)


@router.post("/evaluation/run")
def execute_research_evaluation(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Re-run all 5 comparative experiments live and return updated timings and metrics."""
    _ = current_user
    return run_all_experiments(db)
