"""MCP Workload Identity & Scoped OAuth Middleware (WAG-Ready)."""

from .audit import GENESIS_HASH, AuditLogger, verify_audit_chain, verify_audit_jsonl
from .crypto import KeyRing, sign_jwt, verify_jwt
from .exceptions import (
    AudienceMismatchError,
    AuditIntegrityError,
    InvalidTokenError,
    PermissionDeniedError,
    ScopeEscalationError,
    TokenExpiredError,
    TokenRevokedError,
    WAGAuthError,
    WorkloadSuspendedError,
)
from .identity import TokenAuthority, TokenRevocationList, WorkloadRegistry
from .middleware import MCPWAGMiddleware, create_http_handler, extract_bearer_token
from .models import (
    AgentContext,
    AuditEvent,
    AuthorizationDecision,
    ResourceConstraints,
    ToolPolicy,
    WAGClaims,
    WorkloadIdentity,
)
from .policy import ScopePolicyEngine, normalize_posix_path, scope_matches, scopes_cover

__all__ = [
    "AgentContext",
    "AudienceMismatchError",
    "AuditEvent",
    "AuditIntegrityError",
    "AuditLogger",
    "AuthorizationDecision",
    "GENESIS_HASH",
    "InvalidTokenError",
    "KeyRing",
    "MCPWAGMiddleware",
    "PermissionDeniedError",
    "ResourceConstraints",
    "ScopeEscalationError",
    "ScopePolicyEngine",
    "TokenAuthority",
    "TokenExpiredError",
    "TokenRevocationList",
    "TokenRevokedError",
    "ToolPolicy",
    "WAGAuthError",
    "WAGClaims",
    "WorkloadIdentity",
    "WorkloadRegistry",
    "WorkloadSuspendedError",
    "create_http_handler",
    "extract_bearer_token",
    "normalize_posix_path",
    "scope_matches",
    "scopes_cover",
    "sign_jwt",
    "verify_audit_chain",
    "verify_audit_jsonl",
    "verify_jwt",
]
