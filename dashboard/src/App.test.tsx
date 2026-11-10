import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactNode } from "react";
import { render, screen, waitFor } from "@testing-library/react";
import { useEngagements } from "./hooks/useEngagements";
import { App } from "./App";

const authState = vi.hoisted(() => ({
  status: "anonymous" as "anonymous" | "checking" | "authenticated",
  user: null as { id: string; role: "lead"; email: string | null } | null,
}));

vi.mock("./auth/AuthProvider", () => ({
  AuthProvider: ({ children }: { children: ReactNode }) => children,
  useAuth: () => ({
    status: authState.status,
    user: authState.user,
    login: async (): Promise<void> => undefined,
    logout: (): void => undefined,
    can: (): boolean => true,
  }),
}));

vi.mock("./hooks/useEngagements", () => ({
  useEngagements: vi.fn(),
  useEngagement: vi.fn(() => ({
    data: undefined,
    isPending: true,
    isError: false,
    error: null,
    refetch: vi.fn(),
  })),
  useAuthorization: vi.fn(() => ({
    data: undefined,
    isPending: false,
    isError: true,
    error: null,
    isFetching: false,
    refetch: vi.fn(),
  })),
  useScope: vi.fn(() => ({
    data: [],
    isPending: false,
    isError: false,
    error: null,
    isFetching: false,
    refetch: vi.fn(),
  })),
  useCreateEngagement: vi.fn(() => ({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
    reset: vi.fn(),
  })),
}));

function mockAnonymous(): void {
  authState.status = "anonymous";
  authState.user = null;
}

function mockAuthenticated(): void {
  authState.status = "authenticated";
  authState.user = { id: "user-1", role: "lead", email: "lead@example.com" };
}

beforeEach(() => {
  mockAnonymous();
  vi.mocked(useEngagements).mockReturnValue({
    data: [],
    isPending: false,
    isError: false,
    error: null,
    isFetching: false,
    refetch: vi.fn(),
  } as unknown as ReturnType<typeof useEngagements>);
});

describe("App — routes protégées", () => {
  it("redirige un visiteur anonyme vers l'écran de connexion", async () => {
    window.history.pushState({}, "", "/engagements");
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Connexion", level: 1 })).toBeTruthy();
    await waitFor(() => {
      expect(window.location.pathname).toBe("/login");
    });
  });

  it("affiche la liste des engagements pour un utilisateur authentifié", async () => {
    mockAuthenticated();
    window.history.pushState({}, "", "/engagements");
    render(<App />);

    expect(await screen.findByText("Aucun engagement")).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Navigation principale" })).toBeTruthy();
  });

  it("rend le sélecteur de cockpit sur /cockpit", async () => {
    mockAuthenticated();
    window.history.pushState({}, "", "/cockpit");
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Cockpit", level: 1 })).toBeTruthy();
    expect(screen.getByText("Aucun engagement à afficher")).toBeTruthy();
  });

  it("rend le PlaceholderPage d'une route stub protégée", async () => {
    mockAuthenticated();
    window.history.pushState({}, "", "/knowledge");
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Base de connaissances" })).toBeTruthy();
    expect(
      screen.getByText("Cette section sera disponible dans une prochaine version."),
    ).toBeTruthy();
  });
});
