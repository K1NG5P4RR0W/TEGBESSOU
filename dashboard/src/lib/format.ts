import type { EngagementMode, EngagementStatus } from "../api/types";

export const MODE_LABELS: Record<EngagementMode, string> = {
  pentest: "Pentest",
  bug_bounty: "Bug bounty",
  ctf: "CTF",
  audit_code: "Audit de code",
};

export const STATUS_LABELS: Record<EngagementStatus, string> = {
  draft: "Brouillon",
  active: "Actif",
  paused: "En pause",
  closed: "Clos",
};

const PHASE_LABELS: Record<string, string> = {
  recon: "Reconnaissance",
  scan: "Scan",
  exploit: "Exploitation",
  analyse: "Analyse",
  analysis: "Analyse",
  report: "Rapport",
};

export function modeLabel(mode: EngagementMode): string {
  return MODE_LABELS[mode];
}

export function statusLabel(status: EngagementStatus): string {
  return STATUS_LABELS[status];
}

export function phaseLabel(phase: string | null): string {
  if (phase === null || phase === "") {
    return "Non démarrée";
  }
  return PHASE_LABELS[phase.toLowerCase()] ?? phase;
}

export function shortId(id: string): string {
  return id.length > 12 ? `${id.slice(0, 8)}…` : id;
}
