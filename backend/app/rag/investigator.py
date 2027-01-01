"""Evidence-grounded RAG investigation assistant and report generator."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    DetectionResult,
    Incident,
    IncidentEvent,
    InvestigationReport,
    SecurityEvent,
    SharedIntelligence,
    ThreatIndicator,
)
from app.rag.knowledge_index import search_knowledge_base


def gather_incident_context(db: Session, incident: Incident) -> dict[str, Any]:
    """Collect verified database evidence and cross-bank indicator matches for an incident."""
    rows = (
        db.query(IncidentEvent, SecurityEvent, DetectionResult)
        .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
        .outerjoin(DetectionResult, DetectionResult.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == incident.id)
        .order_by(IncidentEvent.sequence_order.asc(), SecurityEvent.occurred_at.asc())
        .all()
    )

    events_data: list[dict[str, Any]] = []
    ips: set[str] = set()
    urls: set[str] = set()
    accounts: set[str] = set()
    layers: list[str] = []

    for ie, ev, det in rows:
        if ev.event_type not in layers:
            layers.append(ev.event_type)
        if ev.ip_address:
            ips.add(ev.ip_address)
        if ev.domain_or_url:
            urls.add(ev.domain_or_url)
        if ev.account_id:
            accounts.add(ev.account_id)
        events_data.append(
            {
                "sequence_order": ie.sequence_order,
                "event_id": ev.id,
                "event_type": ev.event_type,
                "source": ev.source,
                "account_id": ev.account_id,
                "ip_address": ev.ip_address,
                "domain_or_url": ev.domain_or_url,
                "occurred_at": ev.occurred_at.isoformat(),
                "model_name": det.model_name if det else None,
                "prediction": det.prediction if det else None,
                "risk_score": det.risk_score if det else None,
                "risk_level": det.risk_level if det else None,
                "feature_attributions": det.feature_attributions if det else {},
                "link_reason": ie.link_reason,
                "link_weight": ie.link_weight,
            }
        )

    # Check if any indicator value in this incident appears in shared cross-bank intelligence
    candidate_values = list(ips | urls)
    cross_bank_matches: list[dict[str, Any]] = []
    if candidate_values:
        intel_rows = (
            db.query(SharedIntelligence, ThreatIndicator)
            .join(ThreatIndicator, ThreatIndicator.id == SharedIntelligence.indicator_id)
            .filter(ThreatIndicator.value.in_(candidate_values))
            .all()
        )
        for shared, ind in intel_rows:
            cross_bank_matches.append(
                {
                    "indicator_value": ind.value,
                    "indicator_type": ind.indicator_type,
                    "source_bank_id": shared.source_bank_id,
                    "confidence": ind.confidence,
                }
            )

    return {
        "incident_id": incident.id,
        "bank_id": incident.bank_id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "correlation_score": incident.correlation_score,
        "correlation_reasons": incident.correlation_reasons,
        "layers": layers,
        "accounts": sorted(accounts),
        "ips": sorted(ips),
        "urls": sorted(urls),
        "events": events_data,
        "cross_bank_matches": cross_bank_matches,
    }


def _build_retrieval_query(ctx: dict[str, Any], user_question: str | None = None) -> str:
    layer_terms = " ".join(ctx["layers"])
    parts = [
        ctx["title"],
        layer_terms,
        "banking phishing valid accounts brute force api abuse financial theft incident response",
    ]
    if user_question:
        parts.append(user_question)
    return " ".join(parts)


def _derive_attack_classifications(ctx: dict[str, Any]) -> list[str]:
    layers = set(ctx["layers"])
    mappings: list[str] = []
    if "phishing" in layers:
        mappings.append("MITRE ATT&CK T1566 (Phishing) — deceptive banking lure or suspicious URL indicator")
    if "auth" in layers:
        mappings.append("MITRE ATT&CK T1078 / T1110 (Valid Accounts / Brute Force) — anomalous authentication activity")
    if "network" in layers:
        mappings.append("OWASP API2 / API6 & MITRE T1098 — unusual API request burst or sensitive endpoint access")
    if "transaction" in layers:
        mappings.append("MITRE ATT&CK T1657 (Financial Theft hypothesis) — high-value or anomalous transfer pattern")
    return mappings or ["General multi-layer banking anomaly requiring triage"]


def _format_grounded_report_sections(
    ctx: dict[str, Any],
    retrieved_chunks: list[dict[str, Any]],
) -> dict[str, Any]:
    event_lines = [
        (
            f"Step {ev['sequence_order']} [{ev['event_type'].upper()}] event_id={ev['event_id']} "
            f"(account={ev['account_id'] or 'N/A'}, ip={ev['ip_address'] or 'N/A'}, "
            f"risk={ev['risk_score'] or 'N/A'}/100, model={ev['model_name'] or 'N/A'}): "
            f"linked via '{ev['link_reason']}'."
        )
        for ev in ctx["events"]
    ]
    cross_bank_note = (
        f"Cross-bank shared intelligence match found for {len(ctx['cross_bank_matches'])} indicator(s)."
        if ctx["cross_bank_matches"]
        else "No matching indicators currently recorded in cross-bank shared intelligence."
    )
    classifications = _derive_attack_classifications(ctx)
    refs = [
        f"{ch['source_file']} :: {ch['section_title']} (similarity={ch['similarity_score']})"
        for ch in retrieved_chunks
    ]

    return {
        "executive_summary": (
            f"Correlated incident '{ctx['title']}' ({ctx['severity'].upper()} severity, "
            f"correlation score {ctx['correlation_score']}/100) links {len(ctx['events'])} observed "
            f"events across {', '.join(ctx['layers'])} layer(s). {cross_bank_note}"
        ),
        "incident_information": {
            "incident_id": ctx["incident_id"],
            "severity": ctx["severity"],
            "status": ctx["status"],
            "correlation_score": ctx["correlation_score"],
            "accounts_observed": ctx["accounts"],
            "ips_observed": ctx["ips"],
            "urls_observed": ctx["urls"],
        },
        "observed_evidence": event_lines,
        "correlated_events": ctx["correlation_reasons"],
        "potential_attack_classification": classifications,
        "risk_assessment": (
            f"Overall severity is {ctx['severity'].upper()} based on correlation score {ctx['correlation_score']}/100 "
            f"and individual ML risk scores up to "
            f"{max((e['risk_score'] or 0.0 for e in ctx['events']), default=0.0)}/100."
        ),
        "retrieved_knowledge_references": refs,
        "recommended_investigation_actions": [
            "Verify out-of-band with the account owner or employee whether authentication and transfer requests were legitimate.",
            "Inspect IAM session logs and API gateway traces for the observed source IP(s) and device identifiers.",
            "Review ML/SHAP feature attributions on each flagged event to confirm key risk drivers.",
            "If indicators are confirmed malicious, propose sanitized STIX 2.1 threat indicators for Bank Administrator sharing approval.",
        ],
        "suggested_mitigation_measures": [
            "Temporarily revoke active access/refresh tokens and enforce step-up MFA for affected account(s).",
            "Place temporary rate-limiting or WAF monitoring on observed suspicious IP address(es).",
            "Apply manual verification holds on newly added beneficiaries or high-value RTGS/IMPS transfers.",
        ],
        "limitations_and_uncertainty": (
            "This report synthesizes observed simulated telemetry, ML anomaly scores, weighted correlation links, "
            "and retrieved RAG references. Correlation and anomaly scores represent investigative hypotheses, "
            "not legal proof of attacker intent or confirmed fraud without human verification."
        ),
    }


def _sections_to_markdown(title: str, sections: dict[str, Any], mode: str) -> str:
    info = sections["incident_information"]
    lines = [
        f"# Investigation Report: {title}",
        f"- **Generated Mode:** `{mode}`",
        f"- **Incident ID:** `{info['incident_id']}`",
        f"- **Severity / Status:** `{info['severity']}` / `{info['status']}`",
        f"- **Correlation Score:** `{info['correlation_score']}/100`",
        "",
        "## 1. Executive Summary",
        sections["executive_summary"],
        "",
        "## 2. Incident Information",
        f"- Accounts Observed: {', '.join(info['accounts_observed']) or 'None'}",
        f"- IPs Observed: {', '.join(info['ips_observed']) or 'None'}",
        f"- URLs Observed: {', '.join(info['urls_observed']) or 'None'}",
        "",
        "## 3. Observed Evidence",
        *[f"- {item}" for item in sections["observed_evidence"]],
        "",
        "## 4. Correlated Events",
        *[f"- {item}" for item in sections["correlated_events"]],
        "",
        "## 5. Potential Attack Classification (Hypothesis)",
        *[f"- {item}" for item in sections["potential_attack_classification"]],
        "",
        "## 6. Risk Assessment",
        sections["risk_assessment"],
        "",
        "## 7. Retrieved Knowledge References (FAISS RAG)",
        *[f"- {item}" for item in sections["retrieved_knowledge_references"]],
        "",
        "## 8. Recommended Investigation Actions",
        *[f"- {item}" for item in sections["recommended_investigation_actions"]],
        "",
        "## 9. Suggested Mitigation Measures",
        *[f"- {item}" for item in sections["suggested_mitigation_measures"]],
        "",
        "## 10. Limitations and Uncertainty",
        sections["limitations_and_uncertainty"],
        "",
    ]
    return "\n".join(lines)


def _try_llm_enhancement(prompt: str) -> str | None:
    """Call OpenAI-compatible chat endpoint if LLM_API_KEY is configured; otherwise return None."""
    settings = get_settings()
    if not settings.LLM_API_KEY or settings.LLM_PROVIDER.lower() == "mock":
        return None
    try:
        model = settings.LLM_MODEL or "gpt-4o-mini"
        resp = httpx.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {settings.LLM_API_KEY}"},
            json={
                "model": model,
                "temperature": 0.1,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a banking SOC assistant. Only cite the exact event IDs, IPs, accounts, "
                            "scores, and knowledge chunks provided. Never invent evidence. Clearly separate "
                            "observed facts from hypotheses."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=20.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            return data["choices"][0]["message"]["content"]
    except Exception:
        return None
    return None


def generate_investigation_report(
    db: Session,
    incident: Incident,
    user_id: str | None,
) -> tuple[InvestigationReport, list[dict[str, Any]]]:
    """Generate an evidence-grounded RAG investigation report, save off-chain, and compute SHA-256."""
    ctx = gather_incident_context(db, incident)
    query = _build_retrieval_query(ctx)
    retrieved = search_knowledge_base(query, top_k=4)

    sections = _format_grounded_report_sections(ctx, retrieved)
    mode = "grounded_mock"

    llm_summary = _try_llm_enhancement(
        f"Summarize this banking incident strictly using these facts:\n{sections['executive_summary']}\n"
        f"Evidence:\n" + "\n".join(sections["observed_evidence"]) + "\n"
        f"Knowledge:\n" + "\n".join(sections["retrieved_knowledge_references"])
    )
    if llm_summary:
        sections["executive_summary"] = llm_summary
        mode = "llm_rag"

    markdown_content = _sections_to_markdown(incident.title, sections, mode)
    report_hash = hashlib.sha256(markdown_content.encode("utf-8")).hexdigest()

    settings = get_settings()
    reports_dir = Path(settings.STORAGE_DIR) / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    report = InvestigationReport(
        bank_id=incident.bank_id,
        incident_id=incident.id,
        created_by=user_id,
        title=f"Investigation Report — {incident.title}",
        content=markdown_content,
        structured_sections=sections,
        storage_path=None,
        report_hash=report_hash,
        generation_mode=mode,
    )
    db.add(report)
    db.flush()

    file_path = reports_dir / f"report_{report.id}.md"
    file_path.write_text(markdown_content, encoding="utf-8")
    report.storage_path = str(file_path)
    db.commit()
    db.refresh(report)
    return report, retrieved


def answer_analyst_question(
    db: Session,
    incident: Incident,
    question: str,
) -> dict[str, Any]:
    """Answer an analyst question strictly grounded in incident evidence and FAISS retrieval."""
    ctx = gather_incident_context(db, incident)
    retrieved = search_knowledge_base(_build_retrieval_query(ctx, question), top_k=4)
    q = question.lower()

    if "another bank" in q or "shared" in q or "cross-bank" in q:
        if ctx["cross_bank_matches"]:
            matches_txt = ", ".join(
                f"{m['indicator_type']}={m['indicator_value']} (confidence {m['confidence']})"
                for m in ctx["cross_bank_matches"]
            )
            answer = f"Observed cross-bank shared intelligence matches: {matches_txt}."
        else:
            answer = (
                "No indicators from this incident currently appear in the cross-bank shared intelligence registry "
                "(only approved STIX 2.1 indicators are shared between banks)."
            )
    elif "connected" in q or "correlat" in q or "timeline" in q:
        reasons = "; ".join(ctx["correlation_reasons"]) or "No link reasons recorded."
        answer = (
            f"Correlation score is {ctx['correlation_score']}/100 across {len(ctx['events'])} events "
            f"({', '.join(ctx['layers'])}). Observed linking attributes: {reasons}."
        )
    elif "technique" in q or "mitre" in q or "owasp" in q or "attack" in q:
        mappings = "; ".join(_derive_attack_classifications(ctx))
        answer = f"Hypothesized framework mappings based on observed layers: {mappings}."
    elif "investigate" in q or "next" in q or "mitigat" in q:
        answer = (
            "Recommended next steps: (1) Verify activity out-of-band for account(s) "
            f"{', '.join(ctx['accounts']) or 'N/A'}, (2) inspect auth/API logs for IP(s) "
            f"{', '.join(ctx['ips']) or 'N/A'}, and (3) review SHAP feature attributions before confirming fraud."
        )
    else:
        top_drivers = []
        for ev in ctx["events"]:
            if ev["feature_attributions"]:
                first_key = next(iter(ev["feature_attributions"]))
                top_drivers.append(f"{ev['event_type']}:{first_key}={ev['feature_attributions'][first_key]}")
        answer = (
            f"Incident '{ctx['title']}' is rated {ctx['severity'].upper()} (correlation {ctx['correlation_score']}/100) "
            f"based on {len(ctx['events'])} observed events across {', '.join(ctx['layers'])}. "
            f"Key observed ML/SHAP drivers: {', '.join(top_drivers) or 'baseline telemetry'}. "
            "Note: correlation indicates a suspected sequence requiring human verification."
        )

    mode = "grounded_mock"
    llm_reply = _try_llm_enhancement(
        f"Question: {question}\nObserved facts: {answer}\nRetrieved docs: "
        + " | ".join(f"[{c['source_file']}] {c['section_title']}: {c['content'][:250]}" for c in retrieved)
    )
    if llm_reply:
        answer = llm_reply
        mode = "llm_rag"

    return {
        "incident_id": incident.id,
        "question": question,
        "answer": answer,
        "mode": mode,
        "observed_event_ids": [ev["event_id"] for ev in ctx["events"]],
        "retrieved_chunks": retrieved,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
