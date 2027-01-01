from __future__ import annotations
from .models import AuditEvent
from .security import redact

def audit(session, action, detail="", actor="operator", assessment_id=None):
    ev = AuditEvent(action=action, detail=redact(detail)[:4000], actor=actor, assessment_id=assessment_id)
    session.add(ev); session.flush()
    return ev
# Audit events are append-only: no update/delete service functions exist.
