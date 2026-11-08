export type Role = "admin" | "lead" | "analyst" | "viewer";

export type EngagementMode = "pentest" | "bug_bounty" | "ctf" | "audit_code";

export type EngagementStatus = "draft" | "active" | "paused" | "closed";

export interface LoginInput {
  email: string;
  password: string;
  totp?: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export interface CurrentUser {
  id: string;
  role: Role;
}

export interface Engagement {
  id: string;
  name: string;
  mode: EngagementMode;
  status: EngagementStatus;
  current_phase: string | null;
  has_authorization?: boolean;
}

export interface CreateEngagementInput {
  name: string;
  mode: EngagementMode;
  client?: string;
}

export interface Task {
  id: string;
  tool: string;
  target: string;
  status: string;
  output_ref: string | null;
}

export type AuthorizationSourceKind = "sow" | "program_url" | "program_text";

export type ScopeKind = "domain" | "ip" | "cidr" | "contract";

export type ScopeDisposition = "in_scope" | "out_of_scope" | "exclusion";

export interface Authorization {
  source_kind: AuthorizationSourceKind;
  content_hash: string;
  has_file: boolean;
}

export interface ScopeEntry {
  id: string;
  kind: ScopeKind;
  value: string;
  disposition: ScopeDisposition;
}

export type AuthorizationInput =
  | { source_kind: "sow"; file: File }
  | { source_kind: "program_url"; program_url: string }
  | { source_kind: "program_text"; rules_text: string };

export interface AddScopeInput {
  kind: ScopeKind;
  value: string;
  disposition: ScopeDisposition;
  chain?: string;
}
