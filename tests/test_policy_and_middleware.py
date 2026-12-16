import json
import threading
import unittest
from http.server import HTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from mcp_wag_auth.audit import AuditLogger
from mcp_wag_auth.crypto import KeyRing
from mcp_wag_auth.identity import TokenAuthority, WorkloadRegistry
from mcp_wag_auth.middleware import MCPWAGMiddleware, create_http_handler
from mcp_wag_auth.models import AgentContext, ResourceConstraints, ToolPolicy, WorkloadIdentity
from mcp_wag_auth.policy import ScopePolicyEngine


class TestPolicyAndMiddleware(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = WorkloadRegistry()
        self.registry.register(
            WorkloadIdentity(
                workload_id="spiffe://cluster/ns/agents/sa/docs-bot",
                agent_role="docs-reader",
                tenant_id="tenant-1",
                allowed_scopes=frozenset({"mcp:tool:read_file", "mcp:tool:fetch_url"}),
                allowed_audiences=frozenset({"mcp://workspace-mcp"}),
                max_ttl_seconds=120,
                constraints=ResourceConstraints(
                    allowed_paths=("/workspace/docs",),
                    denied_tools=("delete_file",),
                    allowed_domains=("docs.python.org",),
                ),
            )
        )
        self.authority = TokenAuthority(
            self.registry,
            KeyRing("middleware-secret-key-2026"),
            default_ttl_seconds=60,
        )
        self.policy_engine = ScopePolicyEngine(
            tool_policies={
                "read_file": ToolPolicy(required_scopes=("mcp:tool:read_file",), path_arg_names=("path",)),
                "write_file": ToolPolicy(required_scopes=("mcp:tool:write_file",), path_arg_names=("path",)),
                "fetch_url": ToolPolicy(required_scopes=("mcp:tool:fetch_url",), domain_arg_names=("url",)),
            }
        )
        self.audit = AuditLogger()
        self.middleware = MCPWAGMiddleware(
            server_audience="mcp://workspace-mcp",
            authority=self.authority,
            policy_engine=self.policy_engine,
            audit_logger=self.audit,
        )

    def test_per_agent_isolation_and_path_traversal_guard(self) -> None:
        now = 1_700_000_000
        token, _ = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/docs-bot",
            audience="mcp://workspace-mcp",
            now=now,
        )

        def handler(req: dict, ctx: AgentContext) -> dict:
            return {"ok": True, "workload": ctx.workload_id, "path": req["params"]["arguments"]["path"]}

        # Allowed read inside /workspace/docs
        ok_resp = self.middleware.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/guide.md"}},
            },
            handler,
            headers={"authorization": f"Bearer {token}"},
            now=now,
        )
        self.assertEqual(ok_resp["result"]["workload"], "spiffe://cluster/ns/agents/sa/docs-bot")

        # Path traversal attempt using .. must be blocked
        traversal_resp = self.middleware.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/../../etc/passwd"}},
            },
            handler,
            headers={"Authorization": f"Bearer {token}"},
            now=now,
        )
        self.assertEqual(traversal_resp["error"]["code"], -32003)

        # Unscoped tool write_file blocked
        write_resp = self.middleware.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": "/workspace/docs/new.md"}},
            },
            handler,
            headers={"Authorization": f"Bearer {token}"},
            now=now,
        )
        self.assertEqual(write_resp["error"]["code"], -32003)

        # Domain constraint check via _meta.authorization
        domain_ok = self.middleware.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "_meta": {"authorization": f"Bearer {token}"},
                    "name": "fetch_url",
                    "arguments": {"url": "https://docs.python.org/3/"},
                },
            },
            lambda _req, ctx: {"tenant": ctx.tenant_id},
            now=now,
        )
        self.assertEqual(domain_ok["result"]["tenant"], "tenant-1")

        domain_blocked = self.middleware.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "_meta": {"authorization": f"Bearer {token}"},
                    "name": "fetch_url",
                    "arguments": {"url": "https://evil.example.com/exfiltrate"},
                },
            },
            lambda _req, _ctx: {},
            now=now,
        )
        self.assertEqual(domain_blocked["error"]["code"], -32003)
        self.assertTrue(self.audit.verify_chain())
        self.assertEqual(len(self.audit.events(decision="ALLOW")), 2)
        self.assertEqual(len(self.audit.events(decision="DENY")), 3)

    def test_http_handler_roundtrip(self) -> None:
        token, _ = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/docs-bot",
            audience="mcp://workspace-mcp",
        )
        handler_cls = create_http_handler(
            self.middleware,
            lambda req, ctx: {"method": req["method"], "workload": ctx.workload_id},
        )
        server = HTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. Authorized tools/list discovery call
            req = Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list"}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                method="POST",
            )
            with urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["result"]["workload"], "spiffe://cluster/ns/agents/sa/docs-bot")

            # 2. Missing auth header -> 401 Unauthorized
            unauth_req = Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(unauth_req)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # 3. Forbidden tool -> 403 Forbidden
            forbid_req = Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 12,
                        "method": "tools/call",
                        "params": {"name": "write_file", "arguments": {"path": "/workspace/docs/x.md"}},
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(forbid_req)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
