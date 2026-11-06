import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiError } from "../../api/client";
import type { Engagement } from "../../api/types";
import { useEngagement } from "../../hooks/useEngagements";
import { EngagementDetail } from "./EngagementDetail";

vi.mock("../../hooks/useEngagements", () => ({
  useEngagement: vi.fn(),
}));

const engagement: Engagement = {
  id: "7f9c1d2e-0000-4000-8000-000000000001",
  name: "Audit Alpha",
  mode: "pentest",
  status: "active",
  current_phase: "scan",
  has_authorization: false,
};

function mockQuery(overrides: Record<string, unknown>): void {
  vi.mocked(useEngagement).mockReturnValue({
    data: undefined,
    isPending: false,
    isError: false,
    error: null,
    ...overrides,
  } as unknown as ReturnType<typeof useEngagement>);
}

function renderDetail(): void {
  render(
    <MemoryRouter initialEntries={["/engagements/7f9c1d2e-0000-4000-8000-000000000001"]}>
      <Routes>
        <Route path="/engagements/:engagementId" element={<EngagementDetail />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(useEngagement).mockReset();
});

describe("EngagementDetail", () => {
  it("affiche uniquement les champs réellement exposés par l'API", () => {
    mockQuery({ data: engagement });
    renderDetail();

    expect(screen.getByText("Audit Alpha")).toBeTruthy();
    expect(screen.getAllByText("Pentest").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Actif").length).toBeGreaterThan(0);
    expect(screen.getByText("Requise")).toBeTruthy();
    expect(screen.queryByText("Client")).toBeNull();
    expect(screen.queryByText("Propriétaire")).toBeNull();
  });

  it("marque la phase courante sans prétendre que les précédentes sont validées", () => {
    mockQuery({ data: engagement });
    renderDetail();

    const phases = screen.getByRole("list", { name: "Phases de l'engagement" });
    const scan = within(phases).getByText("Scan").closest("li");
    const recon = within(phases).getByText("Reconnaissance").closest("li");
    expect(scan?.getAttribute("aria-current")).toBe("step");
    expect(recon?.getAttribute("aria-current")).toBeNull();
    expect(recon?.className).not.toMatch(/done/);
  });

  it("affiche un état introuvable pour un 404", () => {
    mockQuery({ isError: true, error: new ApiError(404, "introuvable") });
    renderDetail();
    expect(screen.getByText("Engagement introuvable")).toBeTruthy();
  });

  it("affiche une erreur honnête pour une panne gateway", () => {
    mockQuery({ isError: true, error: new ApiError(500, "gateway indisponible") });
    renderDetail();
    expect(screen.getByText("Impossible de charger l'engagement")).toBeTruthy();
    expect(screen.getByText("gateway indisponible")).toBeTruthy();
  });
});
