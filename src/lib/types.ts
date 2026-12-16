export interface ResourceConstraints {
  allowedPaths?: string[];
  deniedTools?: string[];
  allowedDomains?: string[];
}

export interface WorkloadIdentity {
  workloadId: string;
  agentRole: string;
  tenantId: string;
  allowedScopes: string[];
  allowedAudiences?: string[];
  maxTtlSeconds?: number;
  active?: boolean;
  constraints?: ResourceConstraints;
}

export interface WAGTokenPayload {
  jti: string;
  iss: string;
  sub: string;
  aud: string;
  scope: string;
  iat: number;
  exp: number;
  nbf: number;
  tenant_id: string;
  agent_role: string;
  act?: string[];
  cnf_constraints?: {
    allowed_paths?: string[];
    denied_tools?: string[];
    allowed_domains?: string[];
  };
  delegation_depth: number;
}

export interface AgentContext {
  workloadId: string;
  tenantId: string;
  agentRole: string;
  scopes: string[];
  tokenId: string;
  audience: string;
  actorChain: string[];
  constraints: ResourceConstraints;
  correlationId: string;
  expiresAt: number;
}

export interface ToolPolicy {
  requiredScopes: string[];
  pathArgNames?: string[];
  requireAllScopes?: boolean;
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id?: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export interface AuditRecord {
  seq: number;
  timestamp: string;
  decision: "ALLOW" | "DENY";
  workloadId: string;
  tenantId: string;
  tokenId: string;
  audience: string;
  mcpMethod: string;
  toolName?: string;
  scopesUsed: string[];
  actorChain: string[];
  correlationId: string;
  reason: string;
  prevHash: string;
  entryHash: string;
}
