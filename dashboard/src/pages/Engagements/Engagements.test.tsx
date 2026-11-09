import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "../../api/client";
import type { Engagement } from "../../api/types";
import { useEngagements } from "../../hooks/useEngagements";
import { Engagements } from "./Engagements";

const authState = vi.hoisted(() => ({ canCreate: true }));

vi.mock("../../auth/AuthProvider", () => ({
  useAuth: () => ({ can: () => authState.canCreate }),
}));

vi.mock("../../hooks/useEngagements", () => ({
  useEngagements: vi.fn(),
  useCreateEngagement: vi.fn(() => ({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
    reset: vi.fn(),
  })),
  useUploadAuthorization: vi.fn(() => ({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
    reset: vi.fn(),
  })),
  useAddScope: vi.fn(() => ({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
    reset: vi.fn(),
  })),
  useActivateEngagement: vi.fn(() => ({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
    reset: vi.fn(),
  })),
}));

const engagements: Engagement[] = [
  {
    id: "7f9c1d2e-0000-4000-8000-000000000001",
    name: "Audit Alpha",
    mode: "pentest",
    status: "active",
    current_phase: "recon",
    has_authorization: true,
  },
  {
    id: "7f9c1d2e-0000-4000-8000-000000000002",
    name: "Revue Beta",
    mode: "audit_code",
    status: "draft",
    current_phase: null,
  },
];

function mockQuery(overrides: Record<string, unknown>): void {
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

function renderPage(): void {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <Engagements />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  authState.canCreate = true;
});

describe("Engagements", () => {
  it("affiche un squelette pendant le chargement", () => {
    mockQuery({ isPending: true });
    renderPage();
    expect(screen.getByLabelText("Chargement des engagements")).toBeTruthy();
  });

  it("affiche les engagements et filtre par nom ou identifiant", async () => {
    const user = userEvent.setup();
    mockQuery({ data: engagements });
    renderPage();

    expect(screen.getByText("Audit Alpha")).toBeTruthy();
    expect(screen.getByText("Revue Beta")).toBeTruthy();

    await user.type(screen.getByLabelText("Rechercher un engagement"), "alpha");

    expect(screen.getByText("Audit Alpha")).toBeTruthy();
    expect(screen.queryByText("Revue Beta")).toBeNull();
  });

  it("affiche un état vide sans données", () => {
    mockQuery({ data: [] });
    renderPage();
    expect(screen.getByText("Aucun engagement")).toBeTruthy();
  });

  it("ouvre le parcours de création depuis la liste", async () => {
    const user = userEvent.setup();
    mockQuery({ data: engagements });
    renderPage();

    await user.click(screen.getByRole("button", { name: /Nouvel engagement/ }));

    expect(screen.getByRole("dialog", { name: "Nouvel engagement" })).toBeTruthy();
    expect(screen.getByText("Identité")).toBeTruthy();
  });

  it("affiche une erreur API avec son détail", () => {
    mockQuery({ isError: true, error: new ApiError(500, "gateway indisponible") });
    renderPage();
    expect(screen.getByText("Impossible de charger les engagements")).toBeTruthy();
    expect(screen.getByText("gateway indisponible")).toBeTruthy();
  });

  it("désactive la création pour un rôle insuffisant", () => {
    authState.canCreate = false;
    mockQuery({ data: engagements });
    renderPage();
    expect(screen.getByRole("button", { name: /Nouvel engagement/ })).toBeDisabled();
    expect(
      screen.getByText("Votre rôle autorise la consultation, pas la création d'engagements."),
    ).toBeTruthy();
  });
});
