"""Scoped permission matching and MCP request policy evaluation."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

from .models import AuthorizationDecision, ResourceConstraints, ToolPolicy, WAGClaims


def scope_matches(granted_scope: str, required_scope: str) -> bool:
    """Return True if a granted scope pattern satisfies a required scope.

    Supports exact match and trailing wildcard `*` (e.g., `mcp:tools:*` matches
    `mcp:tools:read_file`, and `mcp:resource:repo/docs/*` matches
    `mcp:resource:repo/docs/readme.md`).
    """
    if granted_scope == "*" or granted_scope == required_scope:
        return True
    if granted_scope.endswith("*"):
        prefix = granted_scope[:-1]
        return required_scope.startswith(prefix)
    return False


def scopes_cover(granted_scopes: frozenset[str] | set[str], required_scope: str) -> bool:
    """Return True if any scope in `granted_scopes` covers `required_scope`."""
    return any(scope_matches(granted, required_scope) for granted in granted_scopes)


def normalize_posix_path(raw_path: str) -> str:
    """Normalize a path string safely for prefix comparison."""
    cleaned = raw_path.replace("\\", "/")
    parts: list[str] = []
    for part in PurePosixPath(cleaned).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "/":
                parts.pop()
            continue
        parts.append(part)
    if cleaned.startswith("/"):
        joined = "/".join(p for p in parts if p != "/")
        return "/" + joined
    return "/".join(parts) or "."


def _path_is_allowed(candidate: str, allowed_prefixes: tuple[str, ...]) -> bool:
    norm_candidate = normalize_posix_path(candidate)
    for prefix in allowed_prefixes:
        norm_prefix = normalize_posix_path(prefix).rstrip("/") or "/"
        if norm_prefix == "/":
            if norm_candidate.startswith("/"):
                return True
            continue
        if norm_candidate == norm_prefix or norm_candidate.startswith(norm_prefix + "/"):
            return True
    return False


def _domain_is_allowed(raw_value: str, allowed_domains: tuple[str, ...]) -> bool:
    parsed = urlparse(raw_value if "://" in raw_value else f"https://{raw_value}")
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    for domain in allowed_domains:
        d = domain.lower().lstrip(".")
        if host == d or host.endswith("." + d):
            return True
    return False


class ScopePolicyEngine:
    """Evaluates MCP JSON-RPC requests against verified WAG claims and tool policies."""

    # Standard MCP methods that are safe discovery calls when any valid token is present,
    # unless explicitly overridden in method_policies.
    DEFAULT_DISCOVERY_METHODS: frozenset[str] = frozenset(
        {"initialize", "notifications/initialized", "ping", "tools/list", "resources/list", "prompts/list"}
    )

    def __init__(
        self,
        *,
        tool_policies: dict[str, ToolPolicy] | None = None,
        method_policies: dict[str, ToolPolicy] | None = None,
        default_tool_scope_prefix: str = "mcp:tool:",
        allow_discovery_without_scope: bool = True,
    ) -> None:
        self.tool_policies: dict[str, ToolPolicy] = dict(tool_policies or {})
        self.method_policies: dict[str, ToolPolicy] = dict(method_policies or {})
        self.default_tool_scope_prefix = default_tool_scope_prefix
        self.allow_discovery_without_scope = allow_discovery_without_scope

    def register_tool_policy(self, tool_name: str, policy: ToolPolicy) -> None:
        self.tool_policies[tool_name] = policy

    def register_method_policy(self, method: str, policy: ToolPolicy) -> None:
        self.method_policies[method] = policy

    def evaluate(
        self,
        claims: WAGClaims,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> AuthorizationDecision:
        """Evaluate whether `claims` permit executing `method` with `params`."""
        params = params or {}

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return AuthorizationDecision(allowed=False, reason="Missing MCP tool name in tools/call")
            return self._evaluate_tool_call(claims, tool_name, params.get("arguments") or {})

        if method in self.method_policies:
            policy = self.method_policies[method]
            return self._evaluate_policy(claims, policy, params, target_name=method)

        if method in self.DEFAULT_DISCOVERY_METHODS and self.allow_discovery_without_scope:
            return AuthorizationDecision(
                allowed=True,
                reason=f"Allowed discovery method {method}",
                required_scopes=(),
                matched_scopes=(),
            )

        # Default fallback scope for non-discovery MCP methods (e.g., resources/read -> mcp:method:resources/read)
        required = (f"mcp:method:{method}",)
        return self._evaluate_policy(claims, ToolPolicy(required_scopes=required), params, target_name=method)

    def _evaluate_tool_call(
        self,
        claims: WAGClaims,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> AuthorizationDecision:
        if tool_name in claims.constraints.denied_tools:
            return AuthorizationDecision(
                allowed=False,
                reason=f"Tool '{tool_name}' is explicitly denied by workload constraints",
            )

        policy = self.tool_policies.get(
            tool_name,
            ToolPolicy(required_scopes=(f"{self.default_tool_scope_prefix}{tool_name}",)),
        )
        return self._evaluate_policy(claims, policy, arguments, target_name=tool_name)

    def _evaluate_policy(
        self,
        claims: WAGClaims,
        policy: ToolPolicy,
        arguments: dict[str, Any],
        *,
        target_name: str,
    ) -> AuthorizationDecision:
        matched: list[str] = []
        missing: list[str] = []
        for req in policy.required_scopes:
            if scopes_cover(claims.scopes, req):
                matched.append(req)
            else:
                missing.append(req)

        if policy.require_all_scopes and missing:
            return AuthorizationDecision(
                allowed=False,
                reason=f"Missing required scope(s) for '{target_name}': {', '.join(missing)}",
                required_scopes=policy.required_scopes,
                matched_scopes=tuple(matched),
            )

        if not policy.require_all_scopes and policy.required_scopes and not matched:
            return AuthorizationDecision(
                allowed=False,
                reason=f"None of the required scopes matched for '{target_name}': {', '.join(policy.required_scopes)}",
                required_scopes=policy.required_scopes,
                matched_scopes=(),
            )

        constraint_error = self._check_constraints(claims.constraints, policy, arguments)
        if constraint_error is not None:
            return AuthorizationDecision(
                allowed=False,
                reason=constraint_error,
                required_scopes=policy.required_scopes,
                matched_scopes=tuple(matched),
            )

        return AuthorizationDecision(
            allowed=True,
            reason=f"Authorized '{target_name}'",
            required_scopes=policy.required_scopes,
            matched_scopes=tuple(matched),
        )

    @staticmethod
    def _check_constraints(
        constraints: ResourceConstraints,
        policy: ToolPolicy,
        arguments: dict[str, Any],
    ) -> str | None:
        if constraints.allowed_paths:
            for key in policy.path_arg_names:
                val = arguments.get(key)
                if isinstance(val, str) and val:
                    if not _path_is_allowed(val, constraints.allowed_paths):
                        return f"Path argument '{key}' ('{val}') is outside allowed_paths"

        if constraints.allowed_domains:
            for key in policy.domain_arg_names:
                val = arguments.get(key)
                if isinstance(val, str) and val:
                    if not _domain_is_allowed(val, constraints.allowed_domains):
                        return f"Domain argument '{key}' ('{val}') is outside allowed_domains"

        return None
