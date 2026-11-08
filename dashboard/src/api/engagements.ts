import { apiFetch } from "./client";
import type {
  AddScopeInput,
  Authorization,
  AuthorizationInput,
  CreateEngagementInput,
  Engagement,
  ScopeEntry,
} from "./types";

export function listEngagements(): Promise<Engagement[]> {
  return apiFetch<Engagement[]>("/engagements");
}

export function getEngagement(engagementId: string): Promise<Engagement> {
  return apiFetch<Engagement>(`/engagements/${encodeURIComponent(engagementId)}`);
}

export function createEngagement(input: CreateEngagementInput): Promise<Engagement> {
  return apiFetch<Engagement>("/engagements", {
    method: "POST",
    body: JSON.stringify({
      name: input.name,
      mode: input.mode,
      ...(input.client !== undefined && input.client !== "" ? { client: input.client } : {}),
    }),
  });
}

export function getAuthorization(engagementId: string): Promise<Authorization> {
  return apiFetch<Authorization>(
    `/engagements/${encodeURIComponent(engagementId)}/authorization`,
  );
}

export function uploadAuthorization(
  engagementId: string,
  input: AuthorizationInput,
): Promise<Authorization> {
  const body = new FormData();
  body.append("source_kind", input.source_kind);
  switch (input.source_kind) {
    case "sow":
      body.append("file", input.file);
      break;
    case "program_url":
      body.append("program_url", input.program_url);
      break;
    case "program_text":
      body.append("rules_text", input.rules_text);
      break;
  }
  return apiFetch<Authorization>(`/engagements/${encodeURIComponent(engagementId)}/authorization`, {
    method: "POST",
    body,
  });
}

export function listScope(engagementId: string): Promise<ScopeEntry[]> {
  return apiFetch<ScopeEntry[]>(`/engagements/${encodeURIComponent(engagementId)}/scope`);
}

export function addScope(engagementId: string, input: AddScopeInput): Promise<ScopeEntry> {
  return apiFetch<ScopeEntry>(`/engagements/${encodeURIComponent(engagementId)}/scope`, {
    method: "POST",
    body: JSON.stringify({
      kind: input.kind,
      value: input.value,
      disposition: input.disposition,
      ...(input.chain !== undefined ? { chain: input.chain } : {}),
    }),
  });
}

export function activateEngagement(engagementId: string): Promise<Engagement> {
  return apiFetch<Engagement>(`/engagements/${encodeURIComponent(engagementId)}/activate`, {
    method: "POST",
  });
}
