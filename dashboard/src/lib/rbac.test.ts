import { describe, expect, it } from "vitest";
import { can, isRole, roleAtLeast } from "./rbac";

describe("rbac", () => {
  it("respecte la hiérarchie des rôles backend", () => {
    expect(roleAtLeast("admin", "viewer")).toBe(true);
    expect(roleAtLeast("lead", "lead")).toBe(true);
    expect(roleAtLeast("analyst", "lead")).toBe(false);
    expect(roleAtLeast("viewer", "analyst")).toBe(false);
  });

  it("reflète les permissions réellement appliquées côté API", () => {
    expect(can("viewer", "viewEngagements")).toBe(true);
    expect(can("analyst", "createEngagement")).toBe(false);
    expect(can("lead", "createEngagement")).toBe(true);
    expect(can("lead", "purgeEngagement")).toBe(false);
    expect(can("admin", "purgeEngagement")).toBe(true);
  });

  it("rejette les rôles inconnus", () => {
    expect(isRole("admin")).toBe(true);
    expect(isRole("root")).toBe(false);
  });

  it("réserve l'activation d'engagement aux leads et admins", () => {
    expect(can("viewer", "activateEngagement")).toBe(false);
    expect(can("analyst", "activateEngagement")).toBe(false);
    expect(can("lead", "activateEngagement")).toBe(true);
    expect(can("admin", "activateEngagement")).toBe(true);
  });
});
