import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ProtectedRoute, PublicOnlyRoute } from "./guards";

const authState = vi.hoisted(() => ({
  current: { status: "anonymous" as "anonymous" | "checking" | "authenticated" },
}));

vi.mock("./AuthProvider", () => ({
  useAuth: () => authState.current,
}));

function renderProtected(): void {
  render(
    <MemoryRouter initialEntries={["/engagements"]}>
      <Routes>
        <Route element={<ProtectedRoute />}>
          <Route path="/engagements" element={<div>zone protégée</div>} />
        </Route>
        <Route path="/login" element={<div>écran de connexion</div>} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("routes protégées", () => {
  it("redirige un visiteur anonyme vers /login", async () => {
    authState.current = { status: "anonymous" };
    renderProtected();
    expect(await screen.findByText("écran de connexion")).toBeTruthy();
    expect(screen.queryByText("zone protégée")).toBeNull();
  });

  it("n'affiche jamais la zone protégée pendant la vérification", () => {
    authState.current = { status: "checking" };
    renderProtected();
    expect(screen.getByText("Vérification de la session…")).toBeTruthy();
    expect(screen.queryByText("zone protégée")).toBeNull();
  });

  it("affiche la zone protégée une fois authentifié", async () => {
    authState.current = { status: "authenticated" };
    renderProtected();
    expect(await screen.findByText("zone protégée")).toBeTruthy();
  });
});

describe("routes publiques", () => {
  it("renvoie un utilisateur déjà authentifié vers les engagements", async () => {
    authState.current = { status: "authenticated" };
    render(
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route element={<PublicOnlyRoute />}>
            <Route path="/login" element={<div>écran de connexion</div>} />
          </Route>
          <Route path="/engagements" element={<div>liste engagements</div>} />
        </Routes>
      </MemoryRouter>,
    );
    expect(await screen.findByText("liste engagements")).toBeTruthy();
    expect(screen.queryByText("écran de connexion")).toBeNull();
  });

  it("laisse un visiteur anonyme sur /login", async () => {
    authState.current = { status: "anonymous" };
    render(
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route element={<PublicOnlyRoute />}>
            <Route path="/login" element={<div>écran de connexion</div>} />
          </Route>
          <Route path="/engagements" element={<div>liste engagements</div>} />
        </Routes>
      </MemoryRouter>,
    );
    expect(await screen.findByText("écran de connexion")).toBeTruthy();
  });
});
