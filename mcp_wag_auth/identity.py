"""Workload identity registry, short-lived WAG token issuance, attenuation, and verification."""

from __future__ import annotations

import secrets
import threading
import time
from typing import Iterable

from .crypto import KeyRing, sign_jwt, verify_jwt
from .exceptions import (
    AudienceMismatchError,
    InvalidTokenError,
    ScopeEscalationError,
    TokenExpiredError,
    TokenRevokedError,
    WorkloadSuspendedError,
)
from .models import ResourceConstraints, WAGClaims, WorkloadIdentity
from .policy import normalize_posix_path, scopes_cover


class TokenRevocationList:
    """Thread-safe revocation store for short-lived token JTIs and workloads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked_jtis: dict[str, int] = {}
        self._revoked_workloads: set[str] = set()

    def revoke_jti(self, jti: str, expires_at: int | None = None) -> None:
        with self._lock:
            self._prune_locked(int(time.time()))
            self._revoked_jtis[jti] = expires_at if expires_at is not None else int(time.time()) + 3600

    def revoke_workload(self, workload_id: str) -> None:
        with self._lock:
            self._revoked_workloads.add(workload_id)

    def reinstate_workload(self, workload_id: str) -> None:
        with self._lock:
            self._revoked_workloads.discard(workload_id)

    def is_revoked(self, jti: str, workload_id: str, *, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else now
        with self._lock:
            self._prune_locked(current)
            return workload_id in self._revoked_workloads or jti in self._revoked_jtis

    def _prune_locked(self, now: int) -> None:
        expired = [k for k, exp in self._revoked_jtis.items() if exp <= now]
        for k in expired:
            del self._revoked_jtis[k]


class WorkloadRegistry:
    """Registry of authorized AI agent workloads and their permission envelopes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._workloads: dict[str, WorkloadIdentity] = {}

    def register(self, workload: WorkloadIdentity) -> WorkloadIdentity:
        with self._lock:
            self._workloads[workload.workload_id] = workload
            return workload

    def get(self, workload_id: str) -> WorkloadIdentity | None:
        with self._lock:
            return self._workloads.get(workload_id)

    def require_active(self, workload_id: str) -> WorkloadIdentity:
        workload = self.get(workload_id)
        if workload is None or not workload.active:
            raise WorkloadSuspendedError(f"Workload '{workload_id}' is not registered or is suspended")
        return workload

    def suspend(self, workload_id: str) -> None:
        with self._lock:
            if workload_id in self._workloads:
                self._workloads[workload_id].active = False

    def activate(self, workload_id: str) -> None:
        with self._lock:
            if workload_id in self._workloads:
                self._workloads[workload_id].active = True

    def list_workloads(self) -> list[WorkloadIdentity]:
        with self._lock:
            return list(self._workloads.values())


def _attenuate_constraints(
    parent: ResourceConstraints,
    requested: ResourceConstraints | None,
) -> ResourceConstraints:
    """Compute the strictest intersection of parent and requested constraints."""
    if requested is None:
        return parent

    denied_tools = tuple(sorted(set(parent.denied_tools) | set(requested.denied_tools)))

    if parent.allowed_paths and requested.allowed_paths:
        norm_parents = [normalize_posix_path(p).rstrip("/") or "/" for p in parent.allowed_paths]
        narrowed_paths: list[str] = []
        for req in requested.allowed_paths:
            norm_req = normalize_posix_path(req).rstrip("/") or "/"
            if any(
                np == "/" or norm_req == np or norm_req.startswith(np + "/")
                for np in norm_parents
            ):
                narrowed_paths.append(req)
        if not narrowed_paths:
            raise ScopeEscalationError("Delegated allowed_paths cannot widen beyond parent allowed_paths")
        allowed_paths = tuple(narrowed_paths)
    else:
        allowed_paths = parent.allowed_paths or requested.allowed_paths

    if parent.allowed_domains and requested.allowed_domains:
        parent_set = {d.lower() for d in parent.allowed_domains}
        narrowed_domains = [
            d for d in requested.allowed_domains
            if d.lower() in parent_set or any(d.lower().endswith("." + p.lstrip(".")) for p in parent_set)
        ]
        if not narrowed_domains:
            raise ScopeEscalationError("Delegated allowed_domains cannot widen beyond parent allowed_domains")
        allowed_domains = tuple(narrowed_domains)
    else:
        allowed_domains = parent.allowed_domains or requested.allowed_domains

    extra = dict(parent.extra)
    extra.update(requested.extra)
    return ResourceConstraints(
        allowed_paths=allowed_paths,
        denied_tools=denied_tools,
        allowed_domains=allowed_domains,
        extra=extra,
    )


class TokenAuthority:
    """Issues, delegates (attenuates), and verifies short-lived WAG tokens."""

    def __init__(
        self,
        registry: WorkloadRegistry,
        keyring: KeyRing,
        *,
        issuer: str = "https://wag.local.internal",
        default_ttl_seconds: int = 60,
        max_delegation_depth: int = 4,
        clock_skew_seconds: int = 5,
        revocation_list: TokenRevocationList | None = None,
    ) -> None:
        self.registry = registry
        self.keyring = keyring
        self.issuer = issuer
        self.default_ttl_seconds = default_ttl_seconds
        self.max_delegation_depth = max_delegation_depth
        self.clock_skew_seconds = clock_skew_seconds
        self.revocation_list = revocation_list or TokenRevocationList()

    def issue_token(
        self,
        workload_id: str,
        *,
        audience: str,
        scopes: Iterable[str] | None = None,
        ttl_seconds: int | None = None,
        constraints: ResourceConstraints | None = None,
        now: int | None = None,
    ) -> tuple[str, WAGClaims]:
        """Issue a short-lived scoped WAG token for a registered active workload."""
        workload = self.registry.require_active(workload_id)
        if workload.allowed_audiences and audience not in workload.allowed_audiences:
            raise AudienceMismatchError(
                f"Workload '{workload_id}' is not permitted to request tokens for audience '{audience}'"
            )

        requested_scopes = frozenset(scopes) if scopes is not None else workload.allowed_scopes
        if not requested_scopes:
            raise ScopeEscalationError("Token must request at least one scope")

        for req in requested_scopes:
            if not scopes_cover(workload.allowed_scopes, req):
                raise ScopeEscalationError(
                    f"Workload '{workload_id}' is not permitted to hold scope '{req}'"
                )

        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0 or ttl > workload.max_ttl_seconds:
            raise ScopeEscalationError(
                f"Requested TTL {ttl}s violates bounds (1..{workload.max_ttl_seconds}s) for '{workload_id}'"
            )

        effective_constraints = _attenuate_constraints(workload.constraints, constraints)
        issued_at = int(time.time()) if now is None else now
        claims = WAGClaims(
            jti=f"wag_{secrets.token_urlsafe(16)}",
            iss=self.issuer,
            sub=workload.workload_id,
            aud=audience,
            scopes=requested_scopes,
            iat=issued_at,
            exp=issued_at + ttl,
            nbf=issued_at,
            tenant_id=workload.tenant_id,
            agent_role=workload.agent_role,
            act=(),
            constraints=effective_constraints,
            delegation_depth=0,
        )
        token = sign_jwt(claims.to_jwt_payload(), self.keyring)
        return token, claims

    def delegate_token(
        self,
        parent_token: str,
        *,
        parent_audience: str,
        target_workload_id: str,
        target_audience: str,
        scopes: Iterable[str],
        ttl_seconds: int | None = None,
        constraints: ResourceConstraints | None = None,
        now: int | None = None,
    ) -> tuple[str, WAGClaims]:
        """Attenuate a parent agent token into a narrower short-lived token for a subagent."""
        current = int(time.time()) if now is None else now
        parent_claims = self.verify_token(parent_token, expected_audience=parent_audience, now=current)

        next_depth = parent_claims.delegation_depth + 1
        if next_depth > self.max_delegation_depth:
            raise ScopeEscalationError(
                f"Delegation depth {next_depth} exceeds max_delegation_depth ({self.max_delegation_depth})"
            )

        target_workload = self.registry.require_active(target_workload_id)
        if target_workload.tenant_id != parent_claims.tenant_id:
            raise ScopeEscalationError(
                "Cross-tenant delegation is forbidden without explicit federation"
            )
        if target_workload.allowed_audiences and target_audience not in target_workload.allowed_audiences:
            raise AudienceMismatchError(
                f"Target workload '{target_workload_id}' cannot access audience '{target_audience}'"
            )

        requested_scopes = frozenset(scopes)
        if not requested_scopes:
            raise ScopeEscalationError("Delegated token must include at least one scope")

        for req in requested_scopes:
            if not scopes_cover(parent_claims.scopes, req):
                raise ScopeEscalationError(
                    f"Delegated scope '{req}' exceeds parent token grant"
                )
            if not scopes_cover(target_workload.allowed_scopes, req):
                raise ScopeEscalationError(
                    f"Delegated scope '{req}' exceeds target workload '{target_workload_id}' allowed_scopes"
                )

        remaining_parent_ttl = parent_claims.exp - current
        if remaining_parent_ttl <= 0:
            raise TokenExpiredError("Parent token has expired")

        requested_ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if requested_ttl <= 0:
            raise ScopeEscalationError("Delegated TTL must be positive")
        effective_ttl = min(requested_ttl, remaining_parent_ttl, target_workload.max_ttl_seconds)

        merged_constraints = _attenuate_constraints(
            _attenuate_constraints(parent_claims.constraints, target_workload.constraints),
            constraints,
        )

        claims = WAGClaims(
            jti=f"wag_{secrets.token_urlsafe(16)}",
            iss=self.issuer,
            sub=target_workload.workload_id,
            aud=target_audience,
            scopes=requested_scopes,
            iat=current,
            exp=current + effective_ttl,
            nbf=current,
            tenant_id=target_workload.tenant_id,
            agent_role=target_workload.agent_role,
            act=parent_claims.act + (parent_claims.sub,),
            constraints=merged_constraints,
            delegation_depth=next_depth,
        )
        token = sign_jwt(claims.to_jwt_payload(), self.keyring)
        return token, claims

    def verify_token(
        self,
        token: str,
        *,
        expected_audience: str,
        now: int | None = None,
    ) -> WAGClaims:
        """Verify token signature, issuer, audience, timestamps, revocation, and workload status."""
        _, payload = verify_jwt(token, self.keyring)
        try:
            claims = WAGClaims.from_jwt_payload(payload)
        except Exception as exc:
            raise InvalidTokenError(f"Missing or invalid WAG claims: {exc}") from exc

        if claims.iss != self.issuer:
            raise InvalidTokenError(f"Unexpected token issuer: {claims.iss}")

        if claims.aud != expected_audience:
            raise AudienceMismatchError(
                f"Token audience '{claims.aud}' does not match '{expected_audience}'"
            )

        current = int(time.time()) if now is None else now
        if claims.nbf - self.clock_skew_seconds > current:
            raise TokenExpiredError("WAG token is not yet valid (nbf)")
        if current >= claims.exp + self.clock_skew_seconds:
            raise TokenExpiredError("WAG token has expired")

        if self.revocation_list.is_revoked(claims.jti, claims.sub, now=current):
            raise TokenRevokedError(f"Token '{claims.jti}' or workload '{claims.sub}' is revoked")

        # Verify workload is still registered and active at verification time
        self.registry.require_active(claims.sub)
        return claims
