import type { Role } from "../api/types";

export const ROLE_ORDER: Record<Role, number> = {
  viewer: 0,
  analyst: 1,
  lead: 2,
  admin: 3,
};

/**
 * Miroir du RBAC backend (`gateway/app/security/rbac.py`).
 * Le frontend ne fait que refléter les droits : la garde réelle reste côté API.
 */
export const PERMISSIONS = {
  viewEngagements: "viewer",
  createEngagement: "lead",
  manageEngagement: "lead",
  closeEngagement: "lead",
  activateEngagement: "lead",
  purgeEngagement: "admin",
  manageUsers: "admin",
} as const satisfies Record<string, Role>;

export type Permission = keyof typeof PERMISSIONS;

export function isRole(value: string): value is Role {
  return value === "admin" || value === "lead" || value === "analyst" || value === "viewer";
}

export function roleAtLeast(userRole: Role, required: Role): boolean {
  return ROLE_ORDER[userRole] >= ROLE_ORDER[required];
}

export function can(userRole: Role, permission: Permission): boolean {
  return roleAtLeast(userRole, PERMISSIONS[permission]);
}

export const ROLE_LABELS: Record<Role, string> = {
  admin: "Administrateur",
  lead: "Lead",
  analyst: "Analyste",
  viewer: "Lecteur",
};
