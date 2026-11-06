import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ThemeProvider } from "../../design-system/theme";
import { AppLayout } from "./AppLayout";

const authMock = vi.hoisted(() => ({
  user: { id: "user-1", role: "lead" as const, email: "lead@example.com" },
  logout: vi.fn(),
}));

vi.mock("../../auth/AuthProvider", () => ({
  useAuth: () => ({
    status: "authenticated",
    user: authMock.user,
    logout: authMock.logout,
    login: async (): Promise<void> => undefined,
    can: (): boolean => true,
  }),
}));

interface RouteCase {
  label: string;
  path: string;
  content: string;
  crumb: string;
}

const ROUTES: RouteCase[] = [
  { label: "Engagements", path: "/engagements", content: "contenu engagements", crumb: "Engagements" },
  { label: "Cockpit", path: "/cockpit", content: "contenu cockpit", crumb: "Cockpit" },
  { label: "Findings", path: "/findings", content: "contenu findings", crumb: "Findings" },
  { label: "Rapports", path: "/reports", content: "contenu rapports", crumb: "Rapports" },
  {
    label: "Knowledge",
    path: "/knowledge",
    content: "contenu knowledge",
    crumb: "Base de connaissances",
  },
  {
    label: "Administration",
    path: "/admin",
    content: "contenu administration",
    crumb: "Administration",
  },
  { label: "Paramètres", path: "/settings", content: "contenu paramètres", crumb: "Paramètres" },
];

function renderLayout(initialPath: string): void {
  render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route element={<AppLayout />}>
            {ROUTES.map((route) => (
              <Route key={route.path} path={route.path} element={<div>{route.content}</div>} />
            ))}
          </Route>
        </Routes>
      </MemoryRouter>
    </ThemeProvider>,
  );
}

describe("AppLayout", () => {
  it("rend les sept entrées de navigation dans l'ordre", () => {
    renderLayout("/engagements");

    const nav = screen.getByRole("navigation", { name: "Navigation principale" });
    const labels = within(nav)
      .getAllByRole("link")
      .map((link) => link.getAttribute("aria-label"));

    expect(labels).toEqual(ROUTES.map((route) => route.label));
  });

  it("navigue vers chaque route et active l'entrée correspondante", async () => {
    const user = userEvent.setup();
    renderLayout("/engagements");

    for (const route of ROUTES) {
      await user.click(screen.getByRole("link", { name: route.label }));
      expect(await screen.findByText(route.content)).toBeTruthy();
      expect(screen.getByRole("link", { name: route.label }).getAttribute("aria-current")).toBe(
        "page",
      );
    }
  });

  it("affiche le titre de page correspondant à la route courante", async () => {
    const user = userEvent.setup();
    renderLayout("/engagements");

    for (const route of ROUTES) {
      await user.click(screen.getByRole("link", { name: route.label }));
      await screen.findByText(route.content);
      const banner = screen.getByRole("banner");
      expect(within(banner).getByText(route.crumb)).toBeTruthy();
    }
  });

  it("ouvre le menu compte et déclenche la déconnexion", async () => {
    const user = userEvent.setup();
    renderLayout("/engagements");

    await user.click(screen.getByRole("button", { name: /Lead/ }));
    const menu = await screen.findByRole("menu");
    await user.click(within(menu).getByRole("menuitem", { name: /Se déconnecter/ }));

    expect(authMock.logout).toHaveBeenCalledTimes(1);
  });

  it("expose un bouton de thème accessible et bascule son libellé", async () => {
    const user = userEvent.setup();
    renderLayout("/engagements");

    const button = screen.getByRole("button", { name: /thème/i });
    const previousLabel = button.getAttribute("aria-label");
    await user.click(button);

    expect(button.getAttribute("aria-label")).not.toBe(previousLabel);
  });
});
