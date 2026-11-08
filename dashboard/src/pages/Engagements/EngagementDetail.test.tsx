import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiError } from "../../api/client";
import type { Authorization, Engagement, ScopeEntry } from "../../api/types";
import {
  useActivateEngagement,
  useAuthorization,
  useEngagement,
  useScope,
} from "../../hooks/useEngagements";
import { EngagementDetail } from "./EngagementDetail";

const authState = vi.hoisted(() => ({ canActivate: true }));

vi.mock("../../auth/AuthProvider", () => ({
  useAuth: () => ({ can: () => authState.canActivate }),
}));

vi.mock("../../hooks/useEngagements", () => ({
  useEngagement: vi.fn(),
  useAuthorization: vi.fn(),
  useScope: vi.fn(),
  useActivateEngagement: vi.fn(),
}));

const engagement: Engagement = {
  id: "7f9c1d2e-0000-4000-8000-000000000001",
  name: "Audit Alpha",
  mode: "pentest",
  status: "active",
  current_phase: "scan",
  has_authorization: false,
};

const authorization: Authorization = {
  source_kind: "program_url",
  content_hash: "abc123def456",
  has_file: false,
};

const scopeEntries: ScopeEntry[] = [
  {
    id: "scope-1",
    kind: "domain",
    value: "example.com",
    disposition: "in_scope",
  },
];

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
  authState.canActivate = true;
  vi.mocked(useEngagement).mockReset();
  vi.mocked(useAuthorization).mockReset();
  vi.mocked(useScope).mockReset();
  vi.mocked(useActivateEngagement).mockReset();
  vi.mocked(useAuthorization).mockReturnValue({
    data: undefined,
    isPending: false,
    isError: true,
    error: new ApiError(404, "autorisation absente"),
  } as unknown as ReturnType<typeof useAuthorization>);
  vi.mocked(useScope).mockReturnValue({
    data: [],
    isPending: false,
    isError: false,
    error: null,
  } as unknown as ReturnType<typeof useScope>);
  vi.mocked(useActivateEngagement).mockReturnValue({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
  } as unknown as ReturnType<typeof useActivateEngagement>);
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

  it("affiche les détails de l'autorisation et les entrées de scope", () => {
    mockQuery({ data: { ...engagement, has_authorization: true } });
    vi.mocked(useAuthorization).mockReturnValue({
      data: authorization,
      isPending: false,
      isError: false,
      error: null,
    } as unknown as ReturnType<typeof useAuthorization>);
    vi.mocked(useScope).mockReturnValue({
      data: scopeEntries,
      isPending: false,
      isError: false,
      error: null,
    } as unknown as ReturnType<typeof useScope>);
    renderDetail();

    expect(screen.getByText("Lien de programme")).toBeTruthy();
    expect(screen.getByText("abc123def456")).toBeTruthy();
    expect(screen.getByText("example.com")).toBeTruthy();
    expect(screen.getByText("In scope")).toBeTruthy();
  });

  it("affiche le bouton Activer pour un brouillon lead autorisé", () => {
    mockQuery({ data: { ...engagement, status: "draft", has_authorization: true } });
    vi.mocked(useAuthorization).mockReturnValue({
      data: authorization,
      isPending: false,
      isError: false,
      error: null,
    } as unknown as ReturnType<typeof useAuthorization>);
    renderDetail();

    expect(screen.getByRole("button", { name: "Activer l'engagement" })).toBeTruthy();
  });

  it("masque le bouton Activer sans permission lead", () => {
    authState.canActivate = false;
    mockQuery({ data: { ...engagement, status: "draft", has_authorization: true } });
    vi.mocked(useAuthorization).mockReturnValue({
      data: authorization,
      isPending: false,
      isError: false,
      error: null,
    } as unknown as ReturnType<typeof useAuthorization>);
    renderDetail();

    expect(screen.queryByRole("button", { name: "Activer l'engagement" })).toBeNull();
  });
});
