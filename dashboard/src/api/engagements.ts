import { apiFetch } from "./client";
import type { CreateEngagementInput, Engagement } from "./types";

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
