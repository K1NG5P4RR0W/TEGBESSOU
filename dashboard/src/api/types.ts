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
