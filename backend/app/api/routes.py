import hashlib
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.security import create_access_token, get_current_user, sanitize_untrusted_text
from app.rag.rbac_search import search_runbooks_rbac

router = APIRouter(prefix="/api/v1", tags=["SecOpsCopilot"])

# In-memory store for fast local testing without Docker (mirrors schema.sql tables)
INCIDENTS: Dict[str, dict] = {}
IDEMPOTENCY_INDEX: Dict[str, str] = {}
PENDING_APPROVALS: Dict[str, dict] = {}
AUDIT_LOGS: List[dict] = []


def write_audit(actor: str, actor_role: str, event_type: str, incident_id: Optional[str] = None,
                cited_chunks: Optional[List[str]] = None, payload: Optional[dict] = None):
    AUDIT_LOGS.append({
        "id": len(AUDIT_LOGS) + 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "incident_id": incident_id,
        "actor": actor,
        "actor_role": actor_role,
        "event_type": event_type,
        "retrieved_chunk_ids": cited_chunks or [],
        "payload": payload or {},
    })


class TokenRequest(BaseModel):
    email: str
    role: str = Field(..., pattern="^(tier1_analyst|tier2_responder|admin)$")


class AlertIngestRequest(BaseModel):
    source: str = "siem"
    external_alert_id: str
    title: str
    description: str
    severity: str = Field(..., pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    source_ip: Optional[str] = None


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVE|REJECT)$")
    review_note: Optional[str] = None


@router.post("/auth/token")
def issue_dev_token(body: TokenRequest):
    user_id = str(uuid.uuid4())
    token = create_access_token(user_id=user_id, email=body.email, role=body.role)
    return {"access_token": token, "token_type": "bearer", "role": body.role}


@router.post("/incidents/ingest")
def ingest_alert(body: AlertIngestRequest, user: dict = Depends(get_current_user)):
    idem_key = hashlib.sha256(f"{body.source}:{body.external_alert_id}".encode()).hexdigest()
    if idem_key in IDEMPOTENCY_INDEX:
        existing_id = IDEMPOTENCY_INDEX[idem_key]
        return {"status": "duplicate_ignored", "incident": INCIDENTS[existing_id]}

    sanitized_desc, injection_detected = sanitize_untrusted_text(body.description)
    incident_id = str(uuid.uuid4())

    incident = {
        "id": incident_id,
        "idempotency_key": idem_key,
        "source": body.source,
        "title": body.title,
        "sanitized_description": sanitized_desc,
        "injection_detected": injection_detected,
        "severity": body.severity,
        "source_ip": body.source_ip,
        "status": "OPEN",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    INCIDENTS[incident_id] = incident
    IDEMPOTENCY_INDEX[idem_key] = incident_id

    write_audit(
        actor=user["email"],
        actor_role=user["role"],
        event_type="ALERT_INGESTED",
        incident_id=incident_id,
        payload={"severity": body.severity, "injection_detected": injection_detected},
    )
    return {"status": "ingested", "incident": incident}


@router.post("/incidents/{incident_id}/triage")
def triage_incident(incident_id: str, user: dict = Depends(get_current_user)):
    if incident_id not in INCIDENTS:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident = INCIDENTS[incident_id]
    query = f"{incident['title']} {incident['sanitized_description']}"
    matches = search_runbooks_rbac(query=query, user_role=user["role"])
    cited_ids = [m["chunk_id"] for m in matches]

    write_audit(
        actor="system_agent",
        actor_role=user["role"],
        event_type="RAG_RETRIEVED",
        incident_id=incident_id,
        cited_chunks=cited_ids,
        payload={"matched_count": len(matches)},
    )

    if not matches:
        incident["status"] = "OPEN"
        return {
            "incident_id": incident_id,
            "status": "escalate_manual_review",
            "summary": "No authorized playbook matched this alert for your role. Escalate to Tier 2/Admin.",
            "citations": [],
            "proposed_action": None,
        }

    # Propose a gated write action (never auto-executed)
    approval_id = str(uuid.uuid4())
    action_type = "block_ip" if incident.get("source_ip") else "create_jira_ticket"
    approval = {
        "id": approval_id,
        "incident_id": incident_id,
        "action_type": action_type,
        "action_payload": {"target_ip": incident.get("source_ip")} if incident.get("source_ip") else {"title": incident["title"]},
        "justification": f"Matched runbook '{matches[0]['runbook_name']}' ({matches[0]['section']}).",
        "cited_chunk_ids": cited_ids,
        "status": "AWAITING_APPROVAL",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    PENDING_APPROVALS[approval_id] = approval
    incident["status"] = "AWAITING_APPROVAL"

    write_audit(
        actor="system_agent",
        actor_role=user["role"],
        event_type="ACTION_PROPOSED",
        incident_id=incident_id,
        cited_chunks=cited_ids,
        payload={"approval_id": approval_id, "action_type": action_type},
    )

    return {
        "incident_id": incident_id,
        "status": "AWAITING_APPROVAL",
        "injection_warning": incident["injection_detected"],
        "citations": matches,
        "proposed_action": approval,
    }


@router.post("/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, body: ApprovalDecisionRequest, user: dict = Depends(get_current_user)):
    if approval_id not in PENDING_APPROVALS:
        raise HTTPException(status_code=404, detail="Approval request not found")

    approval = PENDING_APPROVALS[approval_id]
    incident = INCIDENTS[approval["incident_id"]]

    if body.decision == "APPROVE":
        approval["status"] = "EXECUTED"
        incident["status"] = "RESOLVED"
        event_type = "ACTION_APPROVED_AND_EXECUTED"
    else:
        approval["status"] = "REJECTED"
        incident["status"] = "OPEN"
        event_type = "ACTION_REJECTED"

    approval["reviewed_by"] = user["email"]
    approval["review_note"] = body.review_note
    approval["reviewed_at"] = datetime.now(timezone.utc).isoformat()

    write_audit(
        actor=user["email"],
        actor_role=user["role"],
        event_type=event_type,
        incident_id=approval["incident_id"],
        cited_chunks=approval["cited_chunk_ids"],
        payload={"approval_id": approval_id, "note": body.review_note},
    )
    return {"approval": approval}


@router.get("/audit-logs")
def get_audit_logs(user: dict = Depends(get_current_user)):
    return {"count": len(AUDIT_LOGS), "logs": AUDIT_LOGS}