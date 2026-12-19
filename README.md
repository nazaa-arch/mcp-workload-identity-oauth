# MCP Workload Identity & Scoped OAuth Middleware (WAG-Ready)

[![CI](https://github.com/nazaa-arch/mcp-workload-identity-oauth/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/mcp-workload-identity-oauth/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A lightweight, zero-dependency **Workload Authorization Grant (WAG)**-ready workload identity and short-lived scoped OAuth middleware for **Model Context Protocol (MCP)** servers. Inspired by Anthropic's Workload Authorization Grant pattern, it isolates per-agent permissions, prevents confused-deputy token forwarding, enforces subagent scope attenuation, and maintains a tamper-evident hash-chained audit trail.

## Why This Exists

When multiple AI agents (orchestrators, researchers, code writers, DB readers) share access to MCP servers, static API keys or long-lived shared bearer tokens break least-privilege isolation:
- A read-only subagent can accidentally or maliciously invoke destructive tools on the same MCP server.
- A token issued for one MCP server (`mcp://docs`) can be replayed against another (`mcp://prod-db`).
- Logs often fail to distinguish which delegated subagent triggered a tool call on behalf of which parent workload.

`mcp-workload-identity-oauth` solves this with **short-lived, audience-bound, scope-attenuated WAG tokens** and drop-in MCP JSON-RPC / HTTP middleware in both **Python (stdlib-only)** and **TypeScript (Node built-in `node:crypto`)**.

## Key Features

- **Per-Agent Workload Identity (`WorkloadRegistry`)**: Bind each agent (`spiffe://...` or logical workload ID) to a tenant, maximum TTL, allowed audiences, permitted OAuth scopes, and resource boundaries (`allowed_paths`, `denied_tools`, `allowed_domains`).
- **Short-Lived Scoped WAG Tokens (`TokenAuthority`)**: Issues compact HS256 JWTs (`typ: WAG+JWT`) with key rotation (`KeyRing` + `kid`), strict `aud` audience binding, `jti` revocation (`TokenRevocationList`), and short default TTLs (e.g. 60s).
- **Subagent Token Attenuation (`delegate_token`)**: Parent orchestrator agents can delegate tokens to child subagents with **strictly narrower scopes**, **clamped TTL**, **intersected path/domain constraints**, and an immutable **`act` actor chain** (`delegation_depth` enforced).
- **MCP Scope & Resource Policy Engine (`ScopePolicyEngine`)**: Maps `tools/call` and MCP JSON-RPC methods to required scopes (with wildcard matching like `mcp:tool:*`), normalizes paths to block `..` traversal escapes, and enforces domain allowlists.
- **Isolated Tamper-Evident Audit Trail (`AuditLogger`)**: Emits structured JSONL records chained by SHA-256 (`prev_hash` -> `entry_hash`), queryable per `workload_id` or `tenant_id`, with `verify_audit_jsonl()` tamper detection.
- **Python & TypeScript Ready**:
  - `mcp_wag_auth`: Pure Python 3.10+ standard library (zero `pip` dependencies), including an HTTP JSON-RPC adapter (`create_http_handler`) and CLI (`python -m mcp_wag_auth`).
  - `src/lib/wag.ts`: Zero-dependency TypeScript starter module using Node.js `node:crypto`.

## Architecture

```
+--------------------+     1. Issue / Delegate      +-----------------------+
|   Orchestrator     | ---------------------------> |    TokenAuthority     |
| (Parent Workload)  |   (narrow scopes + act[])    |  & WorkloadRegistry   |
+--------------------+                              +-----------------------+
          |                                                     |
          | 2. Short-lived WAG Token (60s, aud=mcp://repo)      | KeyRing (kid)
          v                                                     v
+--------------------+     3. JSON-RPC + Bearer     +-----------------------+
|   Subagent (Bot)   | ---------------------------> |   MCPWAGMiddleware    |
+--------------------+                              | - Verify JWT & aud    |
                                                    | - Check revocation    |
                                                    | - ScopePolicyEngine   |
                                                    | - Hash-chained Audit  |
                                                    +-----------------------+
                                                                |
                                            4. Isolated AgentContext
                                                                v
                                                    +-----------------------+
                                                    |  MCP Tool Handler     |
                                                    +-----------------------+
```

## Project Structure

```text
mcp-workload-identity-oauth/
├── mcp_wag_auth/
│   ├── __init__.py       # Public Python API exports
│   ├── __main__.py       # `python -m mcp_wag_auth` entrypoint
│   ├── audit.py          # SHA-256 hash-chained JSONL audit logger & verifier
│   ├── cli.py            # CLI (`issue`, `verify`, `simulate`, `audit-verify`, `demo`)
│   ├── crypto.py         # Stdlib HS256 JWT signing/verification & KeyRing rotation
│   ├── exceptions.py     # Typed WAG auth & policy exceptions
│   ├── identity.py       # WorkloadRegistry, TokenAuthority, delegation & revocation
│   ├── middleware.py     # MCPWAGMiddleware & stdlib HTTP server adapter
│   ├── models.py         # WorkloadIdentity, WAGClaims, AgentContext, AuditEvent
│   └── policy.py         # ScopePolicyEngine & path/domain constraint guards
├── src/
│   ├── index.ts          # TypeScript public exports
│   └── lib/
│       ├── types.ts      # TypeScript interfaces for WAG tokens, policies & audit
│       └── wag.ts        # Node.js WAGAuthority, HashChainedAuditLog, MCPWAGMiddleware
├── tests/
│   ├── test_audit_and_cli.py
│   ├── test_crypto.py
│   ├── test_identity_and_delegation.py
│   └── test_policy_and_middleware.py
├── LICENSE
├── package.json
├── pyproject.toml
└── tsconfig.json
```

## Installation

### Python (Zero Dependencies)

Requires Python 3.10+. Clone the repo and run directly or install in editable mode:

```bash
pip install -e .
```

### TypeScript / Node.js

Requires Node.js 20+:

```bash
npm install
npm run build
```

## Usage Examples

### 1. Python Middleware & Subagent Delegation

```python
from mcp_wag_auth import (
    AuditLogger,
    KeyRing,
    MCPWAGMiddleware,
    ResourceConstraints,
    ScopePolicyEngine,
    TokenAuthority,
    ToolPolicy,
    WorkloadIdentity,
    WorkloadRegistry,
)

registry = WorkloadRegistry()
registry.register(
    WorkloadIdentity(
        workload_id="spiffe://cluster.local/ns/agents/sa/orchestrator",
        agent_role="orchestrator",
        tenant_id="tenant-acme",
        allowed_scopes=frozenset({"mcp:tool:*"}),
        allowed_audiences=frozenset({"mcp://repo-server"}),
        max_ttl_seconds=300,
    )
)
registry.register(
    WorkloadIdentity(
        workload_id="spiffe://cluster.local/ns/agents/sa/doc-reader",
        agent_role="researcher",
        tenant_id="tenant-acme",
        allowed_scopes=frozenset({"mcp:tool:read_file"}),
        allowed_audiences=frozenset({"mcp://repo-server"}),
        max_ttl_seconds=120,
        constraints=ResourceConstraints(
            allowed_paths=("/workspace/docs",),
            denied_tools=("delete_file", "write_file"),
        ),
    )
)

authority = TokenAuthority(registry, KeyRing("replace-with-32-byte-secret-key"))

# Parent issues token and delegates a strictly narrower token to doc-reader
parent_token, _ = authority.issue_token(
    "spiffe://cluster.local/ns/agents/sa/orchestrator",
    audience="mcp://repo-server",
    scopes=["mcp:tool:read_file", "mcp:tool:write_file"],
    ttl_seconds=90,
)
child_token, _ = authority.delegate_token(
    parent_token,
    parent_audience="mcp://repo-server",
    target_workload_id="spiffe://cluster.local/ns/agents/sa/doc-reader",
    target_audience="mcp://repo-server",
    scopes=["mcp:tool:read_file"],
    ttl_seconds=45,
)

middleware = MCPWAGMiddleware(
    server_audience="mcp://repo-server",
    authority=authority,
    policy_engine=ScopePolicyEngine(
        tool_policies={
            "read_file": ToolPolicy(required_scopes=("mcp:tool:read_file",), path_arg_names=("path",)),
            "write_file": ToolPolicy(required_scopes=("mcp:tool:write_file",), path_arg_names=("path",)),
        }
    ),
    audit_logger=AuditLogger("audit.jsonl"),
)

def tool_handler(request, ctx):
    return {"workload": ctx.workload_id, "actor_chain": ctx.actor_chain, "result": "ok"}

response = middleware.handle_jsonrpc(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/spec.md"}},
    },
    tool_handler,
    headers={"Authorization": f"Bearer {child_token}"},
)
print(response)
```

### 2. CLI Quickstart

```bash
# Run the built-in multi-agent isolation & hash-chain demo
python -m mcp_wag_auth demo

# Issue a 60-second scoped WAG token
python -m mcp_wag_auth issue \
  --workload-id spiffe://cluster.local/ns/agents/sa/doc-reader \
  --audience mcp://repo-server \
  --scope mcp:tool:read_file \
  --ttl 60

# Verify a token against audience & required scope
python -m mcp_wag_auth verify \
  --token "<JWT_TOKEN>" \
  --audience mcp://repo-server \
  --required-scope mcp:tool:read_file

# Simulate an MCP tools/call through middleware
python -m mcp_wag_auth simulate \
  --tool read_file \
  --args-json '{"path": "/workspace/docs/README.md"}'

# Verify a JSONL audit log for tampering
python -m mcp_wag_auth audit-verify audit.jsonl
```

### 3. TypeScript Middleware Usage

```ts
import { MCPWAGMiddleware, WAGAuthority } from "mcp-workload-identity-oauth";

const authority = new WAGAuthority({ secret: "replace-with-32-byte-secret-key" });
authority.registerWorkload({
  workloadId: "spiffe://cluster.local/ns/agents/sa/doc-reader",
  agentRole: "researcher",
  tenantId: "tenant-acme",
  allowedScopes: ["mcp:tool:read_file"],
  allowedAudiences: ["mcp://repo-server"],
});

const { token } = authority.issueToken({
  workloadId: "spiffe://cluster.local/ns/agents/sa/doc-reader",
  audience: "mcp://repo-server",
  ttlSeconds: 60,
});

const middleware = new MCPWAGMiddleware({
  serverAudience: "mcp://repo-server",
  authority,
});

const response = await middleware.handleJsonRpc(
  {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "read_file", arguments: { path: "/workspace/docs/spec.md" } },
  },
  async (_req, ctx) => ({ workload: ctx.workloadId, correlationId: ctx.correlationId }),
  { authorization: `Bearer ${token}` },
);
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](./LICENSE).
