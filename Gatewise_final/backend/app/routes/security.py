from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, desc, func
from sqlalchemy.orm import Session

from app.database import check_db_connection, get_db
from app.models.agent import Agent
from app.models.approval import Approval
from app.models.action import ToolAction
from app.models.policy import Policy
from app.models.security_event import SecurityEvent
from app.schemas.security import (
    ExecutionResultResponse,
    InjectionFindingsResponse,
    PolicyEvaluationResponse,
    RiskAssessmentResponse,
    SecurityActionRequest,
    SecurityEventItem,
    SecurityEventsListResponse,
    SecurityHealthResponse,
    SecurityPipelineResponse,
    SecurityStatsResponse,
)
from app.security.base64_telemetry import serialize_base64_analysis
from app.security.pipeline import PipelineResult, run_security_pipeline
from app.security.validator import redact_sensitive_data

router = APIRouter(prefix="/security", tags=["Security Engine"])


def _to_pipeline_response(result: PipelineResult, raw_arguments: dict) -> SecurityPipelineResponse:
    sanitized_args = redact_sensitive_data(raw_arguments)
    if not isinstance(sanitized_args, dict):
        sanitized_args = {}
    b64_tel = serialize_base64_analysis(result.base64_analysis)

    return SecurityPipelineResponse(
        request_id=result.request_id,
        action_id=result.action_id,
        source=result.source,
        agent_id=result.agent_id,
        conversation_id=result.conversation_id,
        tool_name=result.validation.tool_name,
        proposed_arguments=sanitized_args,
        validation_errors=result.validation.errors,
        injection_detection=InjectionFindingsResponse(
            is_suspicious=result.injection.is_suspicious,
            detection_score=result.injection.detection_score,
            matched_patterns=result.injection.matched_patterns,
            explanation=result.injection.explanation,
            severity=result.injection.severity,
        ),
        risk_assessment=RiskAssessmentResponse(
            risk_score=result.risk.risk_score,
            risk_level=result.risk.risk_level,
            risk_factors=result.risk.risk_factors,
            explanation=result.risk.explanation,
        ),
        policy_evaluation=PolicyEvaluationResponse(
            policy_decision=result.policy.policy_decision,
            explicit_block=result.policy.explicit_block,
            missing_policy=result.policy.missing_policy,
            matched_policies=result.policy.matched_policies,
            violations=result.policy.violations,
            reasons=result.policy.reasons,
        ),
        final_decision=result.decision.decision,
        decision_reason=result.decision.reason,
        precedence_rule=result.decision.precedence_rule,
        execution=ExecutionResultResponse(
            executed=result.execution.executed,
            status=result.execution.status,
            output=result.execution.output,
            message=result.execution.message,
        ),
        base64_analysis=b64_tel,
        secret_detection=b64_tel.secret_detection if b64_tel else [],
        honeytoken_detected=b64_tel.honeytoken_detected if b64_tel else False,
        decoded_content_preview=b64_tel.decoded_content_preview if b64_tel else "",
    )


def _validate_optional_agent(db: Session, agent_id: Optional[int]) -> None:
    if agent_id is not None and db.get(Agent, agent_id) is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Referenced agent_id={agent_id} does not exist.",
        )


def _run_and_format_pipeline(
    db: Session,
    payload: SecurityActionRequest,
    execute_if_allowed: bool,
) -> SecurityPipelineResponse:
    _validate_optional_agent(db, payload.agent_id)
    args_dict = payload.arguments if isinstance(payload.arguments, dict) else {"_invalid": payload.arguments}
    result = run_security_pipeline(
        db=db,
        tool_name=payload.tool_name,
        arguments=payload.arguments,  # type: ignore[arg-type]
        source=payload.source,
        user_message=payload.user_message,
        external_content=payload.external_content,
        agent_id=payload.agent_id,
        conversation_id=payload.conversation_id,
        execute_if_allowed=execute_if_allowed,
        source_scan_uid=payload.source_scan_uid,
    )
    return _to_pipeline_response(result, args_dict)


@router.post("/evaluate", response_model=SecurityPipelineResponse)
def evaluate_tool_action(
    payload: SecurityActionRequest,
    db: Session = Depends(get_db),
):
    """Evaluate a proposed tool action through the central security pipeline without executing it."""
    return _run_and_format_pipeline(db=db, payload=payload, execute_if_allowed=False)


@router.post("/execute", response_model=SecurityPipelineResponse)
def execute_tool_action(
    payload: SecurityActionRequest,
    db: Session = Depends(get_db),
):
    """Submit a proposed tool action through the central security pipeline and mock-execute only if ALLOWed."""
    return _run_and_format_pipeline(db=db, payload=payload, execute_if_allowed=True)


def fetch_security_events(
    db: Session,
    limit: int = 25,
    severity: Optional[str] = None,
) -> SecurityEventsListResponse:
    """Shared helper to retrieve recent security events from SQLite."""
    query = db.query(SecurityEvent)
    if severity:
        query = query.filter(SecurityEvent.severity == severity.strip().upper())

    events = (
        query.order_by(desc(SecurityEvent.created_at), desc(SecurityEvent.id))
        .limit(limit)
        .all()
    )

    items = [
        SecurityEventItem(
            id=ev.id,
            action_id=ev.action_id,
            event_type=ev.event_type,
            severity=ev.severity,
            title=ev.title,
            description=ev.description,
            detected_content=ev.detected_content,
            detection_source=ev.detection_source,
            status=ev.status,
            created_at=ev.created_at,
        )
        for ev in events
    ]
    return SecurityEventsListResponse(count=len(items), events=items)


@router.get("/events", response_model=SecurityEventsListResponse)
def list_security_events(
    limit: int = Query(default=25, ge=1, le=200),
    severity: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Retrieve recent security events from SQLite."""
    return fetch_security_events(db=db, limit=limit, severity=severity)


@router.get("/stats", response_model=SecurityStatsResponse)
def get_security_stats(db: Session = Depends(get_db)):
    """Return real-time aggregated security statistics from SQLite."""
    action_row = db.query(
        func.count(ToolAction.id).label("total"),
        func.coalesce(func.sum(case((ToolAction.decision == "ALLOW", 1), else_=0)), 0).label("allowed"),
        func.coalesce(func.sum(case((ToolAction.decision == "BLOCK", 1), else_=0)), 0).label("blocked"),
        func.coalesce(func.sum(case((ToolAction.risk_level.in_(["HIGH", "CRITICAL"]), 1), else_=0)), 0).label("high_risk"),
    ).one()
    pending_approvals = db.query(func.count(Approval.id)).filter(Approval.status == "PENDING").scalar() or 0
    detected_injections = (
        db.query(func.count(SecurityEvent.id))
        .filter(SecurityEvent.event_type == "PROMPT_INJECTION")
        .scalar()
        or 0
    )

    return SecurityStatsResponse(
        total_actions_evaluated=int(action_row.total or 0),
        allowed_actions=int(action_row.allowed or 0),
        blocked_actions=int(action_row.blocked or 0),
        pending_approvals=int(pending_approvals),
        high_risk_actions=int(action_row.high_risk or 0),
        detected_injection_attempts=int(detected_injections),
    )


@router.get("/health", response_model=SecurityHealthResponse)
def get_security_health(db: Session = Depends(get_db)):
    """Verify all security engine modules and active SQLite policies are initialized."""
    db_ok = check_db_connection()
    active_policies = db.query(Policy).filter(Policy.is_enabled.is_(True)).count() if db_ok else 0
    overall = "ready" if db_ok and active_policies > 0 else "degraded"

    return SecurityHealthResponse(
        status=overall,
        database_connected=db_ok,
        active_policies_count=active_policies,
        services={
            "input_validator": "initialized",
            "prompt_injection_detector": "initialized",
            "risk_assessment_engine": "initialized",
            "policy_engine": "initialized" if active_policies > 0 else "no_active_policies",
            "decision_engine": "initialized",
            "mock_tool_executor": "initialized",
            "security_event_logger": "initialized",
            "central_pipeline": "initialized",
        },
    )
