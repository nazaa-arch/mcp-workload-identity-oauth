"""Typed exceptions for MCP Workload Identity & Scoped OAuth Middleware."""


class WAGAuthError(Exception):
    """Base error for all WAG authentication and authorization failures."""

    code: int = -32001

    def __init__(self, message: str, *, reason: str = "auth_error") -> None:
        super().__init__(message)
        self.reason = reason


class InvalidTokenError(WAGAuthError):
    """Raised when a token is malformed, missing, or fails signature validation."""

    code = -32001

    def __init__(self, message: str = "Invalid or malformed WAG token", *, reason: str = "invalid_token") -> None:
        super().__init__(message, reason=reason)


class TokenExpiredError(WAGAuthError):
    """Raised when a short-lived token has expired or is not yet valid."""

    code = -32001

    def __init__(self, message: str = "WAG token has expired", *, reason: str = "token_expired") -> None:
        super().__init__(message, reason=reason)


class TokenRevokedError(WAGAuthError):
    """Raised when a token JTI or workload has been explicitly revoked."""

    code = -32001

    def __init__(self, message: str = "WAG token has been revoked", *, reason: str = "token_revoked") -> None:
        super().__init__(message, reason=reason)


class AudienceMismatchError(WAGAuthError):
    """Raised when token `aud` does not match the target MCP server."""

    code = -32001

    def __init__(self, message: str = "Token audience does not match this MCP server", *, reason: str = "audience_mismatch") -> None:
        super().__init__(message, reason=reason)


class WorkloadSuspendedError(WAGAuthError):
    """Raised when the agent workload is unknown, suspended, or revoked."""

    code = -32001

    def __init__(self, message: str = "Workload identity is suspended or unregistered", *, reason: str = "workload_suspended") -> None:
        super().__init__(message, reason=reason)


class ScopeEscalationError(WAGAuthError):
    """Raised when token issuance or delegation attempts to escalate beyond allowed scopes or TTL."""

    code = -32003

    def __init__(self, message: str = "Requested scopes exceed permitted workload grant", *, reason: str = "scope_escalation") -> None:
        super().__init__(message, reason=reason)


class PermissionDeniedError(WAGAuthError):
    """Raised when a verified workload lacks the required scope or violates resource constraints."""

    code = -32003

    def __init__(self, message: str = "Permission denied for requested MCP operation", *, reason: str = "permission_denied") -> None:
        super().__init__(message, reason=reason)


class AuditIntegrityError(Exception):
    """Raised when the hash-chained audit trail fails tamper verification."""
