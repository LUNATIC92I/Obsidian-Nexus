"""Human approval gate for high impact operations."""
from __future__ import annotations

from sqlalchemy.orm import Session

from onx.core import audit
from onx.core.events import hub
from onx.models import Approval, utcnow


def request_approval(db: Session, kind: str, reference: str, summary: str, impact: str, payload: dict,
                     requested_by: str) -> Approval:
    ap = Approval(kind=kind, reference=reference, summary=summary, impact=impact, payload=payload,
                  requested_by=requested_by)
    db.add(ap)
    db.commit()
    audit.record(db, requested_by, "approval.requested", f"approval:{ap.id}", details={"kind": kind, "reference": reference, "impact": impact})
    hub.publish("approvals", {"id": ap.id, "kind": kind, "summary": summary, "impact": impact, "status": "pending"}, tenant=ap.tenant_id)
    return ap


def decide(db: Session, approval: Approval, approve: bool, actor: str, note: str = "") -> Approval:
    if approval.status != "pending":
        raise ValueError(f"approval already {approval.status}")
    if actor == approval.requested_by:
        # four-eyes principle: requester cannot approve own request
        raise PermissionError("the requester cannot approve their own request")
    approval.status = "approved" if approve else "rejected"
    approval.decided_by = actor
    approval.decided_at = utcnow()
    approval.decision_note = note
    db.commit()
    audit.record(db, actor, f"approval.{approval.status}", f"approval:{approval.id}", details={"note": note, "reference": approval.reference})
    hub.publish("approvals", {"id": approval.id, "status": approval.status}, tenant=approval.tenant_id)
    return approval
