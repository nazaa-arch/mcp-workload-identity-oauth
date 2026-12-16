import unittest

from mcp_wag_auth.crypto import KeyRing
from mcp_wag_auth.exceptions import (
    AudienceMismatchError,
    ScopeEscalationError,
    TokenExpiredError,
    TokenRevokedError,
    WorkloadSuspendedError,
)
from mcp_wag_auth.identity import TokenAuthority, TokenRevocationList, WorkloadRegistry
from mcp_wag_auth.models import ResourceConstraints, WorkloadIdentity


class TestIdentityAndDelegation(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = WorkloadRegistry()
        self.registry.register(
            WorkloadIdentity(
                workload_id="spiffe://cluster/ns/agents/sa/orchestrator",
                agent_role="orchestrator",
                tenant_id="tenant-a",
                allowed_scopes=frozenset({"mcp:tool:*", "mcp:resource:docs/*"}),
                allowed_audiences=frozenset({"mcp://repo", "mcp://db"}),
                max_ttl_seconds=300,
                constraints=ResourceConstraints(allowed_paths=("/workspace",)),
            )
        )
        self.registry.register(
            WorkloadIdentity(
                workload_id="spiffe://cluster/ns/agents/sa/reader",
                agent_role="reader",
                tenant_id="tenant-a",
                allowed_scopes=frozenset({"mcp:tool:read_file", "mcp:resource:docs/*"}),
                allowed_audiences=frozenset({"mcp://repo"}),
                max_ttl_seconds=120,
                constraints=ResourceConstraints(
                    allowed_paths=("/workspace/docs",),
                    denied_tools=("delete_file",),
                ),
            )
        )
        self.registry.register(
            WorkloadIdentity(
                workload_id="spiffe://cluster/ns/agents/sa/other-tenant",
                agent_role="reader",
                tenant_id="tenant-b",
                allowed_scopes=frozenset({"mcp:tool:read_file"}),
                allowed_audiences=frozenset({"mcp://repo"}),
            )
        )
        self.revocation = TokenRevocationList()
        self.authority = TokenAuthority(
            self.registry,
            KeyRing("test-signing-key-material-001"),
            default_ttl_seconds=60,
            clock_skew_seconds=2,
            revocation_list=self.revocation,
        )

    def test_issue_and_verify_token(self) -> None:
        now = 1_700_000_000
        token, claims = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/reader",
            audience="mcp://repo",
            scopes=["mcp:tool:read_file"],
            ttl_seconds=60,
            now=now,
        )
        verified = self.authority.verify_token(token, expected_audience="mcp://repo", now=now + 10)
        self.assertEqual(verified.jti, claims.jti)
        self.assertEqual(verified.tenant_id, "tenant-a")
        self.assertEqual(verified.scopes, frozenset({"mcp:tool:read_file"}))

    def test_audience_mismatch_rejected(self) -> None:
        now = 1_700_000_000
        token, _ = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/reader",
            audience="mcp://repo",
            now=now,
        )
        with self.assertRaises(AudienceMismatchError):
            self.authority.verify_token(token, expected_audience="mcp://db", now=now)

        with self.assertRaises(AudienceMismatchError):
            self.authority.issue_token(
                "spiffe://cluster/ns/agents/sa/reader",
                audience="mcp://db",
                now=now,
            )

    def test_expiration_and_revocation(self) -> None:
        now = 1_700_000_000
        token, claims = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/reader",
            audience="mcp://repo",
            ttl_seconds=30,
            now=now,
        )
        with self.assertRaises(TokenExpiredError):
            self.authority.verify_token(token, expected_audience="mcp://repo", now=now + 35)

        self.revocation.revoke_jti(claims.jti, expires_at=now + 100)
        with self.assertRaises(TokenRevokedError):
            self.authority.verify_token(token, expected_audience="mcp://repo", now=now + 5)

    def test_workload_suspension_blocks_verification(self) -> None:
        now = 1_700_000_000
        token, _ = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/reader",
            audience="mcp://repo",
            now=now,
        )
        self.registry.suspend("spiffe://cluster/ns/agents/sa/reader")
        with self.assertRaises(WorkloadSuspendedError):
            self.authority.verify_token(token, expected_audience="mcp://repo", now=now)

        self.registry.activate("spiffe://cluster/ns/agents/sa/reader")
        self.authority.verify_token(token, expected_audience="mcp://repo", now=now)

    def test_delegation_attenuation_and_escalation_guards(self) -> None:
        now = 1_700_000_000
        parent_token, _ = self.authority.issue_token(
            "spiffe://cluster/ns/agents/sa/orchestrator",
            audience="mcp://repo",
            scopes=["mcp:tool:read_file", "mcp:tool:write_file"],
            ttl_seconds=100,
            now=now,
        )

        # Valid attenuated delegation
        child_token, child_claims = self.authority.delegate_token(
            parent_token,
            parent_audience="mcp://repo",
            target_workload_id="spiffe://cluster/ns/agents/sa/reader",
            target_audience="mcp://repo",
            scopes=["mcp:tool:read_file"],
            ttl_seconds=200,  # clamped to remaining parent TTL (100)
            now=now,
        )
        self.assertEqual(child_claims.act, ("spiffe://cluster/ns/agents/sa/orchestrator",))
        self.assertEqual(child_claims.delegation_depth, 1)
        self.assertEqual(child_claims.exp, now + 100)
        self.assertIn("delete_file", child_claims.constraints.denied_tools)

        # Escalation: target workload lacks write_file
        with self.assertRaises(ScopeEscalationError):
            self.authority.delegate_token(
                parent_token,
                parent_audience="mcp://repo",
                target_workload_id="spiffe://cluster/ns/agents/sa/reader",
                target_audience="mcp://repo",
                scopes=["mcp:tool:write_file"],
                now=now,
            )

        # Escalation: cross-tenant delegation forbidden
        with self.assertRaises(ScopeEscalationError):
            self.authority.delegate_token(
                parent_token,
                parent_audience="mcp://repo",
                target_workload_id="spiffe://cluster/ns/agents/sa/other-tenant",
                target_audience="mcp://repo",
                scopes=["mcp:tool:read_file"],
                now=now,
            )

        # Escalation: widening allowed_paths outside parent (/workspace)
        with self.assertRaises(ScopeEscalationError):
            self.authority.delegate_token(
                parent_token,
                parent_audience="mcp://repo",
                target_workload_id="spiffe://cluster/ns/agents/sa/reader",
                target_audience="mcp://repo",
                scopes=["mcp:tool:read_file"],
                constraints=ResourceConstraints(allowed_paths=("/etc",)),
                now=now,
            )


if __name__ == "__main__":
    unittest.main()
