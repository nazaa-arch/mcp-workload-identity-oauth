import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_wag_auth.audit import AuditLogger, verify_audit_jsonl
from mcp_wag_auth.cli import main as cli_main
from mcp_wag_auth.exceptions import AuditIntegrityError


class TestAuditAndCLI(unittest.TestCase):
    def test_audit_jsonl_persistence_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "audit.jsonl"
            logger = AuditLogger(log_file)
            logger.record(
                event_type="mcp.authorize",
                decision="ALLOW",
                workload_id="agent-alpha",
                tenant_id="tenant-1",
                token_id="wag_1",
                audience="mcp://repo",
                mcp_method="tools/call",
                tool_name="read_file",
                scopes_used=["mcp:tool:read_file"],
                correlation_id="corr_1",
                reason="ok",
            )
            logger.record(
                event_type="mcp.authorize",
                decision="DENY",
                workload_id="agent-beta",
                tenant_id="tenant-2",
                token_id="wag_2",
                audience="mcp://repo",
                mcp_method="tools/call",
                tool_name="delete_file",
                scopes_used=[],
                correlation_id="corr_2",
                reason="missing scope",
            )

            self.assertEqual(verify_audit_jsonl(log_file), 2)
            self.assertEqual(len(logger.events(workload_id="agent-alpha")), 1)
            self.assertEqual(len(logger.events(tenant_id="tenant-2")), 1)

            # Re-open from disk verifies chain cleanly
            reloaded = AuditLogger(log_file)
            self.assertTrue(reloaded.verify_chain())

            # Tamper with first record's decision on disk
            lines = log_file.read_text(encoding="utf-8").splitlines()
            first = json.loads(lines[0])
            first["decision"] = "DENY"
            lines[0] = json.dumps(first)
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            with self.assertRaises(AuditIntegrityError):
                verify_audit_jsonl(log_file)

    def test_cli_issue_verify_simulate_and_demo(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "issue",
                    "--workload-id",
                    "spiffe://cluster/ns/agents/sa/cli-agent",
                    "--audience",
                    "mcp://repo",
                    "--scope",
                    "mcp:tool:read_file",
                    "--ttl",
                    "60",
                ]
            )
        self.assertEqual(rc, 0)
        issued = json.loads(buf.getvalue())
        token = issued["token"]

        buf_verify = io.StringIO()
        with redirect_stdout(buf_verify):
            rc_v = cli_main(
                [
                    "verify",
                    "--token",
                    token,
                    "--audience",
                    "mcp://repo",
                    "--required-scope",
                    "mcp:tool:read_file",
                ]
            )
        self.assertEqual(rc_v, 0)
        self.assertTrue(json.loads(buf_verify.getvalue())["valid"])

        buf_demo = io.StringIO()
        with redirect_stdout(buf_demo):
            rc_d = cli_main(["demo"])
        self.assertEqual(rc_d, 0)
        demo_out = json.loads(buf_demo.getvalue())
        self.assertTrue(demo_out["audit_chain_verified"])
        self.assertIn("result", demo_out["calls"]["allowed_read"])
        self.assertEqual(demo_out["calls"]["blocked_write"]["error"]["code"], -32003)
        self.assertEqual(demo_out["calls"]["blocked_path_escape"]["error"]["code"], -32003)


if __name__ == "__main__":
    unittest.main()
