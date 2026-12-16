"""Core data models for WAG workload identities, scoped tokens, policies, and audit trails."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ResourceConstraints:
    """Fine-grained resource boundaries attached to a workload or token."""

    allowed_paths: tuple[str, ...] = ()
    denied_tools: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if self.allowed_paths:
            payload["allowed_paths"] = list(self.allowed_paths)
        if self.denied_tools:
            payload["denied_tools"] = list(self.denied_tools)
        if self.allowed_domains:
            payload["allowed_domains"] = list(self.allowed_domains)
        if self.extra:
            payload["extra"] = dict(self.extra)
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "ResourceConstraints":
        if not data:
            return cls()
        return cls(
            allowed_paths=tuple(data.get("allowed_paths", ())),
            denied_tools=tuple(data.get("denied_tools", ())),
            allowed_domains=tuple(data.get("allowed_domains", ())),
            extra=dict(data.get("extra", {})),
        )


@dataclass
class WorkloadIdentity:
    """Registered AI agent workload identity and its maximum permission envelope."""

    workload_id: str
    agent_role: str
    tenant_id: str
    allowed_scopes: frozenset[str]
    allowed_audiences: frozenset[str] = field(default_factory=frozenset)
    max_ttl_seconds: int = 300
    active: bool = True
    constraints: ResourceConstraints = field(default_factory=ResourceConstraints)
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class WAGClaims:
    """Verified claims extracted from a short-lived WAG OAuth token."""

    jti: str
    iss: str
    sub: str
    aud: str
    scopes: frozenset[str]
    iat: int
    exp: int
    nbf: int
    tenant_id: str
    agent_role: str
    act: tuple[str, ...] = ()
    constraints: ResourceConstraints = field(default_factory=ResourceConstraints)
    delegation_depth: int = 0

    def to_jwt_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "jti": self.jti,
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "scope": " ".join(sorted(self.scopes)),
            "iat": self.iat,
            "exp": self.exp,
            "nbf": self.nbf,
            "tenant_id": self.tenant_id,
            "agent_role": self.agent_role,
            "delegation_depth": self.delegation_depth,
        }
        if self.act:
            payload["act"] = list(self.act)
        constraints_dict = self.constraints.to_dict()
        if constraints_dict:
            payload["cnf_constraints"] = constraints_dict
        return payload

    @classmethod
    def from_jwt_payload(cls, payload: dict[str, Any]) -> "WAGClaims":
        raw_scope = payload.get("scope", "")
        if isinstance(raw_scope, str):
            scopes = frozenset(s for s in raw_scope.split() if s)
        elif isinstance(raw_scope, list):
            scopes = frozenset(str(s) for s in raw_scope if s)
        else:
            scopes = frozenset()

        return cls(
            jti=str(payload["jti"]),
            iss=str(payload["iss"]),
            sub=str(payload["sub"]),
            aud=str(payload["aud"]),
            scopes=scopes,
            iat=int(payload["iat"]),
            exp=int(payload["exp"]),
            nbf=int(payload.get("nbf", payload["iat"])),
            tenant_id=str(payload["tenant_id"]),
            agent_role=str(payload.get("agent_role", "agent")),
            act=tuple(str(a) for a in payload.get("act", ())),
            constraints=ResourceConstraints.from_dict(payload.get("cnf_constraints")),
            delegation_depth=int(payload.get("delegation_depth", 0)),
        )


@dataclass(frozen=True)
class AgentContext:
    """Isolated runtime authorization context injected into MCP tool handlers."""

    workload_id: str
    tenant_id: str
    agent_role: str
    scopes: frozenset[str]
    token_id: str
    audience: str
    actor_chain: tuple[str, ...]
    constraints: ResourceConstraints
    correlation_id: str
    expires_at: int


@dataclass(frozen=True)
class ToolPolicy:
    """Scope & argument requirements for a specific MCP tool or method."""

    required_scopes: tuple[str, ...]
    path_arg_names: tuple[str, ...] = ("path", "file_path", "uri")
    domain_arg_names: tuple[str, ...] = ("url", "endpoint", "domain")
    require_all_scopes: bool = True


@dataclass(frozen=True)
class AuthorizationDecision:
    """Result of policy evaluation for an MCP request."""

    allowed: bool
    reason: str
    required_scopes: tuple[str, ...] = ()
    matched_scopes: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditEvent:
    """Tamper-evident hash-chained audit record isolated per workload & tenant."""

    seq: int
    timestamp: str
    event_type: str
    decision: str
    workload_id: str
    tenant_id: str
    token_id: str
    audience: str
    mcp_method: str
    tool_name: str | None
    scopes_used: tuple[str, ...]
    actor_chain: tuple[str, ...]
    correlation_id: str
    reason: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "decision": self.decision,
            "workload_id": self.workload_id,
            "tenant_id": self.tenant_id,
            "token_id": self.token_id,
            "audience": self.audience,
            "mcp_method": self.mcp_method,
            "tool_name": self.tool_name,
            "scopes_used": list(self.scopes_used),
            "actor_chain": list(self.actor_chain),
            "correlation_id": self.correlation_id,
            "reason": self.reason,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }
