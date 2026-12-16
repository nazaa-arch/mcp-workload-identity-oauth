import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type {
  AgentContext,
  AuditRecord,
  JsonRpcRequest,
  JsonRpcResponse,
  ResourceConstraints,
  ToolPolicy,
  WAGTokenPayload,
  WorkloadIdentity,
} from "./types.js";

const GENESIS_HASH = "0".repeat(64);

export class WAGMiddlewareError extends Error {
  readonly code: number;
  readonly reason: string;

  constructor(message: string, code = -32001, reason = "auth_error") {
    super(message);
    this.name = "WAGMiddlewareError";
    this.code = code;
    this.reason = reason;
  }
}

function b64urlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString("base64url");
}

function b64urlDecode(segment: string): Buffer {
  return Buffer.from(segment, "base64url");
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    return (
      "{" +
      entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",") +
      "}"
    );
  }
  return JSON.stringify(value);
}

export function scopeMatches(granted: string, required: string): boolean {
  if (granted === "*" || granted === required) return true;
  if (granted.endsWith("*")) {
    return required.startsWith(granted.slice(0, -1));
  }
  return false;
}

export function scopesCover(grantedScopes: string[], requiredScope: string): boolean {
  return grantedScopes.some((g) => scopeMatches(g, requiredScope));
}

export class WAGAuthority {
  private readonly workloads = new Map<string, WorkloadIdentity>();
  private readonly revokedJtis = new Map<string, number>();
  private readonly keys = new Map<string, Buffer>();
  private primaryKid: string;
  private readonly issuer: string;
  private readonly clockSkewSeconds: number;

  constructor(options: {
    secret: string | Buffer;
    kid?: string;
    issuer?: string;
    clockSkewSeconds?: number;
  }) {
    this.primaryKid = options.kid ?? "wag-key-1";
    this.keys.set(
      this.primaryKid,
      typeof options.secret === "string"
        ? Buffer.from(options.secret, "utf-8")
        : options.secret,
    );
    this.issuer = options.issuer ?? "https://wag.local.internal";
    this.clockSkewSeconds = options.clockSkewSeconds ?? 5;
  }

  registerWorkload(identity: WorkloadIdentity): void {
    this.workloads.set(identity.workloadId, {
      ...identity,
      active: identity.active ?? true,
      maxTtlSeconds: identity.maxTtlSeconds ?? 300,
    });
  }

  revokeToken(jti: string, expiresAt?: number): void {
    this.revokedJtis.set(jti, expiresAt ?? Math.floor(Date.now() / 1000) + 3600);
  }

  issueToken(params: {
    workloadId: string;
    audience: string;
    scopes?: string[];
    ttlSeconds?: number;
  }): { token: string; payload: WAGTokenPayload } {
    const workload = this.workloads.get(params.workloadId);
    if (!workload || workload.active === false) {
      throw new WAGMiddlewareError(
        `Workload '${params.workloadId}' is unregistered or suspended`,
        -32001,
        "workload_suspended",
      );
    }

    if (
      workload.allowedAudiences &&
      workload.allowedAudiences.length > 0 &&
      !workload.allowedAudiences.includes(params.audience)
    ) {
      throw new WAGMiddlewareError(
        `Workload '${params.workloadId}' cannot access audience '${params.audience}'`,
        -32001,
        "audience_mismatch",
      );
    }

    const requestedScopes = params.scopes ?? workload.allowedScopes;
    for (const req of requestedScopes) {
      if (!scopesCover(workload.allowedScopes, req)) {
        throw new WAGMiddlewareError(
          `Requested scope '${req}' exceeds workload grant`,
          -32003,
          "scope_escalation",
        );
      }
    }

    const ttl = params.ttlSeconds ?? 60;
    const maxTtl = workload.maxTtlSeconds ?? 300;
    if (ttl <= 0 || ttl > maxTtl) {
      throw new WAGMiddlewareError(
        `Requested TTL ${ttl}s outside bounds (1..${maxTtl}s)`,
        -32003,
        "scope_escalation",
      );
    }

    const now = Math.floor(Date.now() / 1000);
    const payload: WAGTokenPayload = {
      jti: `wag_${randomBytes(12).toString("base64url")}`,
      iss: this.issuer,
      sub: workload.workloadId,
      aud: params.audience,
      scope: [...new Set(requestedScopes)].sort().join(" "),
      iat: now,
      exp: now + ttl,
      nbf: now,
      tenant_id: workload.tenantId,
      agent_role: workload.agentRole,
      delegation_depth: 0,
      ...(workload.constraints
        ? {
            cnf_constraints: {
              allowed_paths: workload.constraints.allowedPaths,
              denied_tools: workload.constraints.deniedTools,
              allowed_domains: workload.constraints.allowedDomains,
            },
          }
        : {}),
    };

    return { token: this.sign(payload), payload };
  }

  verifyToken(token: string, expectedAudience: string): WAGTokenPayload {
    const parts = token.trim().split(".");
    if (parts.length !== 3) {
      throw new WAGMiddlewareError("Malformed JWT token", -32001, "invalid_token");
    }

    const [headerB64, payloadB64, sigB64] = parts;
    let header: { alg?: string; kid?: string };
    let payload: WAGTokenPayload;
    try {
      header = JSON.parse(b64urlDecode(headerB64).toString("utf-8"));
      payload = JSON.parse(b64urlDecode(payloadB64).toString("utf-8"));
    } catch {
      throw new WAGMiddlewareError("Invalid JSON in token", -32001, "invalid_token");
    }

    if (header.alg !== "HS256" || !header.kid) {
      throw new WAGMiddlewareError("Unsupported algorithm or missing kid", -32001, "invalid_token");
    }

    const key = this.keys.get(header.kid);
    if (!key) {
      throw new WAGMiddlewareError("Unknown signing key id", -32001, "invalid_token");
    }

    const expectedSig = createHmac("sha256", key)
      .update(`${headerB64}.${payloadB64}`)
      .digest();
    const actualSig = b64urlDecode(sigB64);
    if (
      expectedSig.length !== actualSig.length ||
      !timingSafeEqual(expectedSig, actualSig)
    ) {
      throw new WAGMiddlewareError("Invalid token signature", -32001, "invalid_token");
    }

    if (payload.iss !== this.issuer) {
      throw new WAGMiddlewareError("Unexpected issuer", -32001, "invalid_token");
    }
    if (payload.aud !== expectedAudience) {
      throw new WAGMiddlewareError(
        `Audience '${payload.aud}' does not match '${expectedAudience}'`,
        -32001,
        "audience_mismatch",
      );
    }

    const now = Math.floor(Date.now() / 1000);
    if (now >= payload.exp + this.clockSkewSeconds || payload.nbf - this.clockSkewSeconds > now) {
      throw new WAGMiddlewareError("Token expired or not yet valid", -32001, "token_expired");
    }

    if (this.revokedJtis.has(payload.jti)) {
      throw new WAGMiddlewareError("Token has been revoked", -32001, "token_revoked");
    }

    const workload = this.workloads.get(payload.sub);
    if (!workload || workload.active === false) {
      throw new WAGMiddlewareError("Workload is suspended or unregistered", -32001, "workload_suspended");
    }

    return payload;
  }

  private sign(payload: WAGTokenPayload): string {
    const key = this.keys.get(this.primaryKid);
    if (!key) throw new Error("Missing primary signing key");
    const header = { alg: "HS256", typ: "WAG+JWT", kid: this.primaryKid };
    const headerB64 = b64urlEncode(canonicalJson(header));
    const payloadB64 = b64urlEncode(canonicalJson(payload));
    const sig = createHmac("sha256", key)
      .update(`${headerB64}.${payloadB64}`)
      .digest();
    return `${headerB64}.${payloadB64}.${b64urlEncode(sig)}`;
  }
}

export class HashChainedAuditLog {
  private readonly records: AuditRecord[] = [];
  private lastHash = GENESIS_HASH;

  append(entry: Omit<AuditRecord, "seq" | "timestamp" | "prevHash" | "entryHash">): AuditRecord {
    const seq = this.records.length + 1;
    const timestamp = new Date().toISOString();
    const prevHash = this.lastHash;
    const hashable = { ...entry, seq, timestamp, prevHash };
    const entryHash = createHash("sha256").update(canonicalJson(hashable)).digest("hex");
    const record: AuditRecord = { ...hashable, entryHash };
    this.records.push(record);
    this.lastHash = entryHash;
    return record;
  }

  getByWorkload(workloadId: string): AuditRecord[] {
    return this.records.filter((r) => r.workloadId === workloadId);
  }

  all(): AuditRecord[] {
    return [...this.records];
  }
}

export class MCPWAGMiddleware {
  private readonly serverAudience: string;
  private readonly authority: WAGAuthority;
  private readonly toolPolicies: Map<string, ToolPolicy>;
  readonly auditLog: HashChainedAuditLog;

  constructor(options: {
    serverAudience: string;
    authority: WAGAuthority;
    toolPolicies?: Record<string, ToolPolicy>;
    auditLog?: HashChainedAuditLog;
  }) {
    this.serverAudience = options.serverAudience;
    this.authority = options.authority;
    this.toolPolicies = new Map(Object.entries(options.toolPolicies ?? {}));
    this.auditLog = options.auditLog ?? new HashChainedAuditLog();
  }

  async handleJsonRpc(
    request: JsonRpcRequest,
    handler: (req: JsonRpcRequest, ctx: AgentContext) => Promise<unknown> | unknown,
    headers?: Record<string, string | undefined>,
  ): Promise<JsonRpcResponse> {
    const correlationId = `corr_${randomBytes(8).toString("hex")}`;
    const toolName =
      request.method === "tools/call" && typeof request.params?.name === "string"
        ? request.params.name
        : undefined;

    try {
      const token = this.extractBearerToken(request, headers);
      const claims = this.authority.verifyToken(token, this.serverAudience);
      const scopes = claims.scope.split(/\s+/).filter(Boolean);

      if (request.method === "tools/call") {
        if (!toolName) {
          throw new WAGMiddlewareError("Missing tool name", -32003, "permission_denied");
        }
        const denied = claims.cnf_constraints?.denied_tools ?? [];
        if (denied.includes(toolName)) {
          throw new WAGMiddlewareError(
            `Tool '${toolName}' is denied by workload constraints`,
            -32003,
            "permission_denied",
          );
        }
        const policy = this.toolPolicies.get(toolName) ?? {
          requiredScopes: [`mcp:tool:${toolName}`],
        };
        const missing = policy.requiredScopes.filter((req) => !scopesCover(scopes, req));
        if (missing.length > 0) {
          throw new WAGMiddlewareError(
            `Missing required scope(s): ${missing.join(", ")}`,
            -32003,
            "permission_denied",
          );
        }
      }

      const ctx: AgentContext = {
        workloadId: claims.sub,
        tenantId: claims.tenant_id,
        agentRole: claims.agent_role,
        scopes,
        tokenId: claims.jti,
        audience: claims.aud,
        actorChain: claims.act ?? [],
        constraints: {
          allowedPaths: claims.cnf_constraints?.allowed_paths,
          deniedTools: claims.cnf_constraints?.denied_tools,
          allowedDomains: claims.cnf_constraints?.allowed_domains,
        },
        correlationId,
        expiresAt: claims.exp,
      };

      this.auditLog.append({
        decision: "ALLOW",
        workloadId: ctx.workloadId,
        tenantId: ctx.tenantId,
        tokenId: ctx.tokenId,
        audience: ctx.audience,
        mcpMethod: request.method,
        toolName,
        scopesUsed: ctx.scopes,
        actorChain: ctx.actorChain,
        correlationId,
        reason: `Authorized ${toolName ?? request.method}`,
      });

      const result = await handler(request, ctx);
      return { jsonrpc: "2.0", id: request.id ?? null, result };
    } catch (err) {
      const wagErr =
        err instanceof WAGMiddlewareError
          ? err
          : new WAGMiddlewareError("Unauthorized MCP request", -32001, "auth_error");

      this.auditLog.append({
        decision: "DENY",
        workloadId: "unknown",
        tenantId: "unknown",
        tokenId: "none",
        audience: this.serverAudience,
        mcpMethod: request.method,
        toolName,
        scopesUsed: [],
        actorChain: [],
        correlationId,
        reason: `${wagErr.reason}: ${wagErr.message}`,
      });

      return {
        jsonrpc: "2.0",
        id: request.id ?? null,
        error: {
          code: wagErr.code,
          message: wagErr.message,
          data: { reason: wagErr.reason, correlation_id: correlationId },
        },
      };
    }
  }

  private extractBearerToken(
    request: JsonRpcRequest,
    headers?: Record<string, string | undefined>,
  ): string {
    let rawAuth: string | undefined;
    if (headers) {
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === "authorization" && v) {
          rawAuth = v;
          break;
        }
      }
    }
    if (!rawAuth) {
      const meta = request.params?._meta as Record<string, unknown> | undefined;
      if (meta && typeof meta.authorization === "string") {
        rawAuth = meta.authorization;
      }
    }
    if (!rawAuth || !rawAuth.toLowerCase().startsWith("bearer ")) {
      throw new WAGMiddlewareError("Missing Bearer token", -32001, "invalid_token");
    }
    return rawAuth.slice(7).trim();
  }
}
