"""MCP server middleware enforcing WAG workload identity, scoped OAuth, and isolated audit trails."""

from __future__ import annotations

import json
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Mapping

from .audit import AuditLogger
from .exceptions import InvalidTokenError, PermissionDeniedError, WAGAuthError
from .identity import TokenAuthority
from .models import AgentContext, WAGClaims
from .policy import ScopePolicyEngine


MCPHandler = Callable[[dict[str, Any], AgentContext], Any]


def extract_bearer_token(
    request: Mapping[str, Any],
    headers: Mapping[str, str] | None = None,
) -> str:
    """Extract a Bearer token from HTTP headers or JSON-RPC params._meta.authorization."""
    raw_auth: str | None = None
    if headers:
        for key, value in headers.items():
            if key.lower() == "authorization" and value:
                raw_auth = value
                break

    if raw_auth is None:
        params = request.get("params")
        if isinstance(params, Mapping):
            meta = params.get("_meta")
            if isinstance(meta, Mapping):
                meta_auth = meta.get("authorization")
                if isinstance(meta_auth, str) and meta_auth:
                    raw_auth = meta_auth

    if not raw_auth:
        raise InvalidTokenError("Missing Bearer token in Authorization header or params._meta.authorization")

    parts = raw_auth.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise InvalidTokenError("Authorization value must use 'Bearer <token>' scheme")
    return parts[1].strip()


def _jsonrpc_error(req_id: Any, code: int, message: str, *, reason: str, correlation_id: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message,
            "data": {
                "reason": reason,
                "correlation_id": correlation_id,
            },
        },
    }


class MCPWAGMiddleware:
    """Middleware isolating per-agent permissions and audit trails on MCP servers."""

    def __init__(
        self,
        *,
        server_audience: str,
        authority: TokenAuthority,
        policy_engine: ScopePolicyEngine | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.server_audience = server_audience
        self.authority = authority
        self.policy_engine = policy_engine or ScopePolicyEngine()
        self.audit_logger = audit_logger or AuditLogger()

    def authenticate_and_authorize(
        self,
        request: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
        now: int | None = None,
        correlation_id: str | None = None,
    ) -> AgentContext:
        """Verify WAG token, evaluate MCP scope policy, emit audit event, and return AgentContext."""
        corr_id = correlation_id or f"corr_{secrets.token_hex(8)}"
        method = str(request.get("method", ""))
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        tool_name = params.get("name") if method == "tools/call" and isinstance(params.get("name"), str) else None

        claims: WAGClaims | None = None
        try:
            token = extract_bearer_token(request, headers)
            claims = self.authority.verify_token(token, expected_audience=self.server_audience, now=now)
        except WAGAuthError as exc:
            self.audit_logger.record(
                event_type="mcp.auth",
                decision="DENY",
                workload_id=claims.sub if claims else "unknown",
                tenant_id=claims.tenant_id if claims else "unknown",
                token_id=claims.jti if claims else "none",
                audience=self.server_audience,
                mcp_method=method or "unknown",
                tool_name=tool_name,
                scopes_used=(),
                actor_chain=claims.act if claims else (),
                correlation_id=corr_id,
                reason=f"{exc.reason}: {exc}",
            )
            raise

        decision = self.policy_engine.evaluate(claims, method, params)
        if not decision.allowed:
            self.audit_logger.record(
                event_type="mcp.authorize",
                decision="DENY",
                workload_id=claims.sub,
                tenant_id=claims.tenant_id,
                token_id=claims.jti,
                audience=self.server_audience,
                mcp_method=method,
                tool_name=tool_name,
                scopes_used=decision.matched_scopes,
                actor_chain=claims.act,
                correlation_id=corr_id,
                reason=decision.reason,
            )
            raise PermissionDeniedError(decision.reason)

        self.audit_logger.record(
            event_type="mcp.authorize",
            decision="ALLOW",
            workload_id=claims.sub,
            tenant_id=claims.tenant_id,
            token_id=claims.jti,
            audience=self.server_audience,
            mcp_method=method,
            tool_name=tool_name,
            scopes_used=decision.matched_scopes or tuple(sorted(claims.scopes)),
            actor_chain=claims.act,
            correlation_id=corr_id,
            reason=decision.reason,
        )

        return AgentContext(
            workload_id=claims.sub,
            tenant_id=claims.tenant_id,
            agent_role=claims.agent_role,
            scopes=claims.scopes,
            token_id=claims.jti,
            audience=claims.aud,
            actor_chain=claims.act,
            constraints=claims.constraints,
            correlation_id=corr_id,
            expires_at=claims.exp,
        )

    def handle_jsonrpc(
        self,
        request: dict[str, Any],
        handler: MCPHandler,
        *,
        headers: Mapping[str, str] | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Process a JSON-RPC 2.0 MCP request through WAG auth, scope checks, and audit logging."""
        req_id = request.get("id")
        corr_id = f"corr_{secrets.token_hex(8)}"

        if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            return _jsonrpc_error(
                req_id,
                -32600,
                "Invalid JSON-RPC 2.0 request",
                reason="invalid_request",
                correlation_id=corr_id,
            )

        try:
            ctx = self.authenticate_and_authorize(
                request,
                headers=headers,
                now=now,
                correlation_id=corr_id,
            )
        except WAGAuthError as exc:
            return _jsonrpc_error(
                req_id,
                exc.code,
                str(exc),
                reason=exc.reason,
                correlation_id=corr_id,
            )

        result = handler(request, ctx)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        }


def create_http_handler(middleware: MCPWAGMiddleware, handler: MCPHandler) -> type[BaseHTTPRequestHandler]:
    """Create a stdlib HTTP POST handler wrapping an MCP JSON-RPC handler with WAG middleware."""

    class _MCPWAGHTTPHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return

            body = self.rfile.read(content_length)
            try:
                payload = json.loads(body.decode("utf-8"))
            except Exception:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                )
                return

            headers = {k: v for k, v in self.headers.items()}
            response = middleware.handle_jsonrpc(payload, handler, headers=headers)
            status = HTTPStatus.OK
            if "error" in response:
                code = response["error"].get("code")
                if code == -32001:
                    status = HTTPStatus.UNAUTHORIZED
                elif code == -32003:
                    status = HTTPStatus.FORBIDDEN
            self._send_json(status, response)

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: HTTPStatus, data: dict[str, Any]) -> None:
            encoded = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return _MCPWAGHTTPHandler
