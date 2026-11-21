import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiError } from "../../api/client";
import type { Authorization, Engagement, ScopeEntry } from "../../api/types";
import {
  useAuthorization,
  useEngagement,
  useEngagements,
  useScope,
} from "../../hooks/useEngagements";
import { Cockpit, CockpitSelector } from "./Cockpit";

vi.mock("../../hooks/useEngagements", () => ({
  useEngagements: vi.fn(),
  useEngagement: vi.fn(),
  useAuthorization: vi.fn(),
  useScope: vi.fn(),
}));

const engagement: Engagement = {
  id: "7f9c1d2e-0000-4000-8000-000000000001",
  name: "Audit Alpha",
  mode: "pentest",
  status: "active",
  current_phase: "scan",
  has_authorization: true,
};

const authorization: Authorization = {
  source_kind: "program_url",
  content_hash: "abc123def456",
  has_file: false,
};

const scopeEntries: ScopeEntry[] = [
  { id: "s1", kind: "domain", value: "example.com", disposition: "in_scope" },
  { id: "s2", kind: "ip", value: "10.0.0.1", disposition: "in_scope" },
  { id: "s3", kind: "cidr", value: "10.0.0.0/24", disposition: "out_of_scope" },
  { id: "s4", kind: "contract", value: "Legacy", disposition: "exclusion" },
];

function mockList(overrides: Record<string, unknown>): void {
  vi.mocked(useEngagements).mockReturnValue({
    data: undefined,
    isPending: false,
    isError: false,
    error: null,
    isFetching: false,
    refetch: vi.fn(),
    ...overrides,
  } as unknown as ReturnType<typeof useEngagements>);
}

function mockDetail(overrides: Record<string, unknown>): void {
  vi.mocked(useEngagement).mockReturnValue({
    data: undefined,
    isPending: false,
    isError: false,
    error: null,
    refetch: vi.fn(),
    ...overrides,
  } as unknown as ReturnType<typeof useEngagement>);
}

function renderAt(path: string): ReturnType<typeof render> {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/cockpit" element={<CockpitSelector />} />
        <Route path="/cockpit/:engagementId" element={<Cockpit />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(useEngagements).mockReset();
  vi.mocked(useEngagement).mockReset();
  vi.mocked(useAuthorization).mockReset();
  vi.mocked(useScope).mockReset();

  vi.mocked(useAuthorization).mockReturnValue({
    data: authorization,
    isPending: false,
    isError: false,
    error: null,
    isFetching: false,
    refetch: vi.fn(),
  } as unknown as ReturnType<typeof useAuthorization>);
  vi.mocked(useScope).mockReturnValue({
    data: scopeEntries,
    isPending: false,
    isError: false,
    error: null,
    isFetching: false,
    refetch: vi.fn(),
  } as unknown as ReturnType<typeof useScope>);
});

describe("CockpitSelector", () => {
  it("liste les engagements accessibles avec un lien vers chaque cockpit", () => {
    mockList({ data: [engagement] });
    renderAt("/cockpit");

    const link = screen.getByText("Audit Alpha").closest("a");
    expect(link?.getAttribute("href")).toBe(`/cockpit/${engagement.id}`);
  });

  it("affiche un état vide sans engagement accessible", () => {
    mockList({ data: [] });
    renderAt("/cockpit");
    expect(screen.getByText("Aucun engagement à afficher")).toBeTruthy();
  });

  it("affiche une erreur honnête avec réessai", () => {
    mockList({ isError: true, error: new ApiError(500, "gateway indisponible") });
    renderAt("/cockpit");
    expect(screen.getByText("Impossible de charger les engagements")).toBeTruthy();
    expect(screen.getByText("gateway indisponible")).toBeTruthy();
  });

  it("affiche le squelette de chargement sans liste pendant le chargement", () => {
    mockList({ isPending: true });
    renderAt("/cockpit");

    expect(screen.getByLabelText("Chargement des engagements")).toBeTruthy();
    expect(
      screen.queryByRole("list", { name: "Engagements disponibles pour le cockpit" }),
    ).toBeNull();
  });
});

describe("Cockpit", () => {
  it("affiche le squelette de chargement sans en-tête pendant le chargement", () => {
    mockDetail({ isPending: true });
    const { container } = renderAt(`/cockpit/${engagement.id}`);

    expect(container.querySelectorAll("span[aria-hidden='true']").length).toBeGreaterThan(0);
    expect(screen.queryByRole("heading", { level: 1 })).toBeNull();
  });

  it("charge et affiche l'en-tête de l'engagement", () => {
    mockDetail({ data: engagement });
    renderAt(`/cockpit/${engagement.id}`);

    expect(screen.getByRole("heading", { name: "Audit Alpha", level: 1 })).toBeTruthy();
    expect(screen.getAllByText("Pentest").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Actif").length).toBeGreaterThan(0);
    expect(screen.getByRole("list", { name: "Phases de l'engagement" })).toBeTruthy();
  });

  it("affiche un état introuvable pour un 404", () => {
    mockDetail({ isError: true, error: new ApiError(404, "introuvable") });
    renderAt("/cockpit/inconnu");
    expect(screen.getByText("Engagement introuvable")).toBeTruthy();
  });

  it("affiche un accès refusé pour un 403", () => {
    mockDetail({ isError: true, error: new ApiError(403, "interdit") });
    renderAt(`/cockpit/${engagement.id}`);
    expect(screen.getByText("Accès refusé")).toBeTruthy();
  });

  it("affiche l'autorisation enregistrée avec sa source", () => {
    mockDetail({ data: engagement });
    renderAt(`/cockpit/${engagement.id}`);
    expect(screen.getByText("Enregistrée")).toBeTruthy();
    expect(screen.getByText("Lien de programme")).toBeTruthy();
    expect(screen.getByText("abc123def456")).toBeTruthy();
  });

  it("affiche le nombre exact d'entrées de scope par disposition", () => {
    mockDetail({ data: engagement });
    renderAt(`/cockpit/${engagement.id}`);

    const inScope = screen.getByText("In scope").closest("div");
    const outOfScope = screen.getByText("Hors scope").closest("div");
    const exclusion = screen.getByText("Exclusion").closest("div");
    expect(within(inScope as HTMLElement).getByText("2")).toBeTruthy();
    expect(within(outOfScope as HTMLElement).getByText("1")).toBeTruthy();
    expect(within(exclusion as HTMLElement).getByText("1")).toBeTruthy();
    expect(screen.getByText("4 entrées de scope au total.")).toBeTruthy();
  });

  it("affiche un placeholder findings explicitement non disponible", () => {
    mockDetail({ data: engagement });
    renderAt(`/cockpit/${engagement.id}`);
    expect(screen.getByText("Non disponible")).toBeTruthy();
    expect(
      screen.getByText(/La gateway n'expose pas encore d'endpoint findings/),
    ).toBeTruthy();
  });
});
