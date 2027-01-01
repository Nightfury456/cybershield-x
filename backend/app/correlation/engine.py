"""Weighted rule-based cross-layer threat correlation engine."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.correlation.rules import CorrelationRuleConfig, DEFAULT_CORRELATION_CONFIG
from app.models.entities import DetectionResult, Incident, IncidentEvent, SecurityEvent


def _pair_link_details(
    ev_a: SecurityEvent,
    ev_b: SecurityEvent,
    cfg: CorrelationRuleConfig,
) -> tuple[float, list[str]]:
    """Evaluate shared correlation attributes and weights between two security events."""
    weight = 0.0
    reasons: list[str] = []

    if ev_a.account_id and ev_b.account_id and ev_a.account_id == ev_b.account_id:
        weight += cfg.weight_same_account
        reasons.append(f"Shared account_id {ev_a.account_id} (+{int(cfg.weight_same_account)})")

    if ev_a.ip_address and ev_b.ip_address and ev_a.ip_address == ev_b.ip_address:
        weight += cfg.weight_same_ip
        reasons.append(f"Shared IP {ev_a.ip_address} (+{int(cfg.weight_same_ip)})")

    if ev_a.device_id and ev_b.device_id and ev_a.device_id == ev_b.device_id:
        weight += cfg.weight_same_device
        reasons.append(f"Shared device_id {ev_a.device_id} (+{int(cfg.weight_same_device)})")

    if ev_a.domain_or_url and ev_b.domain_or_url and ev_a.domain_or_url == ev_b.domain_or_url:
        weight += cfg.weight_same_domain
        reasons.append(f"Shared domain/URL (+{int(cfg.weight_same_domain)})")

    delta = abs((ev_b.occurred_at - ev_a.occurred_at).total_seconds())
    if delta <= cfg.window_minutes * 60:
        weight += cfg.weight_temporal_proximity
        reasons.append(f"Within {cfg.window_minutes}m window (+{int(cfg.weight_temporal_proximity)})")

    return weight, reasons


def run_bank_correlation(
    db: Session,
    bank_id: str,
    config: CorrelationRuleConfig = DEFAULT_CORRELATION_CONFIG,
) -> dict[str, Any]:
    """Cluster suspicious bank events across layers into explainable correlated incidents."""
    rows = (
        db.query(SecurityEvent, DetectionResult)
        .join(DetectionResult, DetectionResult.event_id == SecurityEvent.id)
        .filter(
            SecurityEvent.bank_id == bank_id,
            DetectionResult.prediction == "suspicious",
        )
        .order_by(SecurityEvent.occurred_at.asc())
        .all()
    )

    if len(rows) < 2:
        return {
            "bank_id": bank_id,
            "suspicious_events_evaluated": len(rows),
            "clusters_found": 0,
            "incidents_created": 0,
            "incidents": [],
        }

    # Pre-index existing incident event sets for this bank to avoid duplicate incident creation
    existing_incidents = db.query(Incident).filter(Incident.bank_id == bank_id).all()
    existing_event_sets: list[set[str]] = []
    for inc in existing_incidents:
        ev_ids = {
            ie.event_id
            for ie in db.query(IncidentEvent).filter(IncidentEvent.incident_id == inc.id).all()
        }
        if ev_ids:
            existing_event_sets.append(ev_ids)

    # Connected-component clustering over suspicious events sharing >= 1 strong entity inside window
    n = len(rows)
    visited = [False] * n
    clusters: list[list[tuple[SecurityEvent, DetectionResult]]] = []

    for i in range(n):
        if visited[i]:
            continue
        comp: list[tuple[SecurityEvent, DetectionResult]] = []
        queue = [i]
        visited[i] = True
        while queue:
            idx = queue.pop(0)
            comp.append(rows[idx])
            ev_cur, _ = rows[idx]
            for j in range(n):
                if visited[j]:
                    continue
                ev_other, _ = rows[j]
                if abs(ev_other.occurred_at - ev_cur.occurred_at) > timedelta(minutes=config.window_minutes):
                    continue
                has_shared_entity = any([
                    ev_cur.account_id and ev_cur.account_id == ev_other.account_id,
                    ev_cur.ip_address and ev_cur.ip_address == ev_other.ip_address,
                    ev_cur.device_id and ev_cur.device_id == ev_other.device_id,
                    ev_cur.domain_or_url and ev_cur.domain_or_url == ev_other.domain_or_url,
                ])
                if has_shared_entity:
                    visited[j] = True
                    queue.append(j)
        if len(comp) >= 2:
            clusters.append(sorted(comp, key=lambda pair: pair[0].occurred_at))

    created_incidents: list[Incident] = []
    for cluster in clusters:
        cluster_ids = {ev.id for ev, _ in cluster}
        if any(cluster_ids.issubset(existing) for existing in existing_event_sets):
            continue

        distinct_layers = {ev.event_type for ev, _ in cluster}
        max_pair_weight = 0.0
        reason_set: list[str] = []
        seen_reasons: set[str] = set()

        # Score consecutive chronological links + strongest anchor pair
        link_meta: list[tuple[SecurityEvent, str, float]] = []
        for idx, (ev, det) in enumerate(cluster):
            if idx == 0:
                link_meta.append((ev, f"Initial {ev.event_type} indicator (risk {det.risk_score:.0f}/100)", config.weight_temporal_proximity))
                continue
            prev_ev, _ = cluster[idx - 1]
            w, reasons = _pair_link_details(prev_ev, ev, config)
            # Also check against first event in case intermediate step lacked an attribute
            if idx > 1:
                w0, r0 = _pair_link_details(cluster[0][0], ev, config)
                if w0 > w:
                    w, reasons = w0, r0
            max_pair_weight = max(max_pair_weight, w)
            for r in reasons:
                if r not in seen_reasons:
                    seen_reasons.add(r)
                    reason_set.append(r)
            link_meta.append((ev, "; ".join(reasons) if reasons else "Temporal cluster match", w))

        total_score = max_pair_weight
        if len(distinct_layers) >= 2:
            total_score += config.weight_multi_layer_sequence
            layer_reason = (
                f"Multi-layer progression across {len(distinct_layers)} layers "
                f"({', '.join(sorted(distinct_layers))}) (+{int(config.weight_multi_layer_sequence)})"
            )
            reason_set.append(layer_reason)

        total_score = round(min(100.0, total_score), 1)
        if total_score < config.min_score_threshold:
            continue

        max_event_risk = max(det.risk_score for _, det in cluster)
        if total_score >= 80.0 or max_event_risk >= 85.0:
            severity = "critical"
        elif total_score >= 65.0:
            severity = "high"
        else:
            severity = "medium"

        anchor_account = next((ev.account_id for ev, _ in cluster if ev.account_id), None)
        anchor_ip = next((ev.ip_address for ev, _ in cluster if ev.ip_address), None)
        subject_label = anchor_account or anchor_ip or "Multi-Layer Cluster"
        ordered_layers = " -> ".join(ev.event_type.upper() for ev, _ in cluster)

        incident = Incident(
            bank_id=bank_id,
            title=f"Correlated Suspected Compromise ({subject_label})",
            description=(
                f"Suspected multi-stage sequence ({ordered_layers}) linking {len(cluster)} suspicious events "
                f"within {config.window_minutes} minutes. Correlation provides investigative evidence, not confirmed proof."
            ),
            severity=severity,
            status="open",
            correlation_score=total_score,
            correlation_reasons=reason_set,
        )
        db.add(incident)
        db.flush()

        for order_idx, (ev, link_reason, link_weight) in enumerate(link_meta, start=1):
            db.add(
                IncidentEvent(
                    incident_id=incident.id,
                    event_id=ev.id,
                    link_reason=link_reason,
                    link_weight=link_weight,
                    sequence_order=order_idx,
                )
            )

        existing_event_sets.append(cluster_ids)
        created_incidents.append(incident)

    db.commit()
    for inc in created_incidents:
        db.refresh(inc)

    return {
        "bank_id": bank_id,
        "suspicious_events_evaluated": len(rows),
        "clusters_found": len(clusters),
        "incidents_created": len(created_incidents),
        "incidents": [inc.id for inc in created_incidents],
    }
