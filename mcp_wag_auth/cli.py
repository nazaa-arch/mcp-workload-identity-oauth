"""Command-line interface for mcp-workload-identity-oauth (WAG-ready MCP middleware)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .audit import AuditLogger, verify_audit_jsonl
from .crypto import KeyRing
from .exceptions import AuditIntegrityError, WAGAuthError
from .identity import TokenAuthority, WorkloadRegistry
from .middleware import MCPWAGMiddleware
from .models import AgentContext, ResourceConstraints, ToolPolicy, WorkloadIdentity
from .policy import ScopePolicyEngine, scopes_cover


def _build_demo_environment(secret: str = "demo-wag-signing-secret-2026") -> tuple[WorkloadRegistry, TokenAuthority, MCPWAGMiddleware]:
    registry = WorkloadRegistry()
    registry.register(
        WorkloadIdentity(
            workload_id="spiffe://cluster.local/ns/agents/sa/orchestrator",
            agent_role="orchestrator",
            tenant_id="tenant-acme",
            allowed_scopes=frozenset({"mcp:tool:*", "mcp:resource:repo/*"}),
            allowed_audiences=frozenset({"mcp://repo-server", "mcp://db-server"}),
            max_ttl_seconds=300,
        )
    )
    registry.register(
        WorkloadIdentity(
            workload_id="spiffe://cluster.local/ns/agents/sa/doc-reader",
            agent_role="researcher",
            tenant_id="tenant-acme",
            allowed_scopes=frozenset({"mcp:tool:read_file", "mcp:tool:search_code"}),
            allowed_audiences=frozenset({"mcp://repo-server"}),
            max_ttl_seconds=120,
            constraints=ResourceConstraints(
                allowed_paths=("/workspace/docs", "/workspace/src"),
                denied_tools=("delete_file", "write_file"),
            ),
        )
    )

    keyring = KeyRing(secret, primary_kid="wag-demo-k1")
    authority = TokenAuthority(registry, keyring, default_ttl_seconds=60)
    policy_engine = ScopePolicyEngine(
        tool_policies={
            "read_file": ToolPolicy(required_scopes=("mcp:tool:read_file",), path_arg_names=("path",)),
            "write_file": ToolPolicy(required_scopes=("mcp:tool:write_file",), path_arg_names=("path",)),
            "delete_file": ToolPolicy(required_scopes=("mcp:tool:delete_file",), path_arg_names=("path",)),
        }
    )
    middleware = MCPWAGMiddleware(
        server_audience="mcp://repo-server",
        authority=authority,
        policy_engine=policy_engine,
        audit_logger=AuditLogger(),
    )
    return registry, authority, middleware


def _cmd_issue(args: argparse.Namespace) -> int:
    registry = WorkloadRegistry()
    scopes = frozenset(args.scope)
    registry.register(
        WorkloadIdentity(
            workload_id=args.workload_id,
            agent_role=args.role,
            tenant_id=args.tenant,
            allowed_scopes=scopes,
            allowed_audiences=frozenset({args.audience}),
            max_ttl_seconds=max(args.ttl, 60),
        )
    )
    authority = TokenAuthority(registry, KeyRing(args.secret, primary_kid=args.kid))
    token, claims = authority.issue_token(
        args.workload_id,
        audience=args.audience,
        scopes=scopes,
        ttl_seconds=args.ttl,
    )
    print(json.dumps({"token": token, "claims": claims.to_jwt_payload()}, indent=2))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    authority = TokenAuthority(WorkloadRegistry(), KeyRing(args.secret, primary_kid=args.kid))
    # Verify signature and claims; if --allow-unregistered is set, inspect JWT claims directly
    try:
        from .crypto import verify_jwt
        from .models import WAGClaims
        import time

        _, payload = verify_jwt(args.token, KeyRing(args.secret, primary_kid=args.kid))
        claims = WAGClaims.from_jwt_payload(payload)
        if claims.aud != args.audience:
            raise WAGAuthError(f"Audience mismatch: expected '{args.audience}', got '{claims.aud}'", reason="audience_mismatch")
        now = int(time.time())
        if now >= claims.exp + authority.clock_skew_seconds:
            raise WAGAuthError("WAG token has expired", reason="token_expired")
        if args.required_scope and not scopes_cover(claims.scopes, args.required_scope):
            raise WAGAuthError(f"Missing required scope '{args.required_scope}'", reason="permission_denied")
    except WAGAuthError as exc:
        print(json.dumps({"valid": False, "reason": exc.reason, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps({"valid": True, "claims": claims.to_jwt_payload()}, indent=2))
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    _, authority, middleware = _build_demo_environment(args.secret)
    token, _ = authority.issue_token(
        args.workload_id,
        audience="mcp://repo-server",
        scopes=args.scope,
        ttl_seconds=60,
    )

    def echo_handler(req: dict, ctx: AgentContext) -> dict:
        return {
            "tool": req["params"]["name"],
            "isolated_workload": ctx.workload_id,
            "tenant_id": ctx.tenant_id,
            "scopes": sorted(ctx.scopes),
            "correlation_id": ctx.correlation_id,
        }

    tool_args = json.loads(args.args_json)
    rpc_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": args.tool,
            "arguments": tool_args,
        },
    }
    resp = middleware.handle_jsonrpc(
        rpc_req,
        echo_handler,
        headers={"Authorization": f"Bearer {token}"},
    )
    events = [e.to_dict() for e in middleware.audit_logger.events()]
    print(json.dumps({"response": resp, "audit_events": events}, indent=2))
    return 0 if "result" in resp else 2


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    path = Path(args.path)
    try:
        count = verify_audit_jsonl(path)
    except (AuditIntegrityError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(json.dumps({"verified": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps({"verified": True, "events_checked": count, "path": str(path)}, indent=2))
    return 0


def _cmd_demo(_args: argparse.Namespace) -> int:
    _, authority, middleware = _build_demo_environment()

    def tool_handler(req: dict, ctx: AgentContext) -> dict:
        return {
            "status": "executed",
            "tool": req["params"]["name"],
            "acting_workload": ctx.workload_id,
            "actor_chain": list(ctx.actor_chain),
            "tenant_id": ctx.tenant_id,
        }

    # 1. Orchestrator receives a short-lived parent token
    parent_token, parent_claims = authority.issue_token(
        "spiffe://cluster.local/ns/agents/sa/orchestrator",
        audience="mcp://repo-server",
        scopes=["mcp:tool:read_file", "mcp:tool:write_file"],
        ttl_seconds=90,
    )

    # 2. Orchestrator delegates a narrower token to doc-reader subagent
    child_token, child_claims = authority.delegate_token(
        parent_token,
        parent_audience="mcp://repo-server",
        target_workload_id="spiffe://cluster.local/ns/agents/sa/doc-reader",
        target_audience="mcp://repo-server",
        scopes=["mcp:tool:read_file"],
        ttl_seconds=45,
    )

    # 3. Allowed call: doc-reader reads /workspace/docs/architecture.md
    allowed_resp = middleware.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/architecture.md"}},
        },
        tool_handler,
        headers={"Authorization": f"Bearer {child_token}"},
    )

    # 4. Denied call (scope isolation): doc-reader tries to call write_file
    denied_scope_resp = middleware.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "/workspace/docs/hack.md"}},
        },
        tool_handler,
        headers={"Authorization": f"Bearer {child_token}"},
    )

    # 5. Denied call (path boundary isolation): doc-reader tries to read /etc/passwd
    denied_path_resp = middleware.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/etc/passwd"}},
        },
        tool_handler,
        headers={"Authorization": f"Bearer {child_token}"},
    )

    chain_ok = middleware.audit_logger.verify_chain()
    summary = {
        "parent_jti": parent_claims.jti,
        "child_jti": child_claims.jti,
        "child_actor_chain": list(child_claims.act),
        "calls": {
            "allowed_read": allowed_resp,
            "blocked_write": denied_scope_resp,
            "blocked_path_escape": denied_path_resp,
        },
        "audit_chain_verified": chain_ok,
        "isolated_audit_events_for_doc_reader": [
            e.to_dict()
            for e in middleware.audit_logger.events(
                workload_id="spiffe://cluster.local/ns/agents/sa/doc-reader"
            )
        ],
    }
    print(json.dumps(summary, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-wag-auth",
        description="WAG-ready Workload Identity & Short-Lived Scoped OAuth Middleware for MCP Servers",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_issue = sub.add_parser("issue", help="Issue a short-lived scoped WAG token")
    p_issue.add_argument("--workload-id", required=True)
    p_issue.add_argument("--audience", required=True)
    p_issue.add_argument("--scope", action="append", required=True)
    p_issue.add_argument("--role", default="agent")
    p_issue.add_argument("--tenant", default="default")
    p_issue.add_argument("--ttl", type=int, default=60)
    p_issue.add_argument("--secret", default="demo-wag-signing-secret-2026")
    p_issue.add_argument("--kid", default="wag-key-1")
    p_issue.set_defaults(func=_cmd_issue)

    p_verify = sub.add_parser("verify", help="Verify a short-lived WAG token")
    p_verify.add_argument("--token", required=True)
    p_verify.add_argument("--audience", required=True)
    p_verify.add_argument("--required-scope", default=None)
    p_verify.add_argument("--secret", default="demo-wag-signing-secret-2026")
    p_verify.add_argument("--kid", default="wag-key-1")
    p_verify.set_defaults(func=_cmd_verify)

    p_sim = sub.add_parser("simulate", help="Simulate an MCP tools/call through WAG middleware")
    p_sim.add_argument("--workload-id", default="spiffe://cluster.local/ns/agents/sa/doc-reader")
    p_sim.add_argument("--scope", action="append", default=["mcp:tool:read_file"])
    p_sim.add_argument("--tool", default="read_file")
    p_sim.add_argument("--args-json", default='{"path": "/workspace/docs/README.md"}')
    p_sim.add_argument("--secret", default="demo-wag-signing-secret-2026")
    p_sim.set_defaults(func=_cmd_simulate)

    p_audit = sub.add_parser("audit-verify", help="Verify a hash-chained JSONL audit log")
    p_audit.add_argument("path", help="Path to audit JSONL file")
    p_audit.set_defaults(func=_cmd_audit_verify)

    p_demo = sub.add_parser("demo", help="Run an end-to-end multi-agent isolation demo")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
