import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ThemeProvider } from "../../design-system/theme";
import { AuthProvider } from "../../auth/AuthProvider";
import { clearTokens } from "../../api/client";
import { Login } from "./Login";

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function renderLogin(): void {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <MemoryRouter initialEntries={["/login"]}>
            <Routes>
              <Route path="/login" element={<Login />} />
              <Route path="/engagements" element={<div>espace engagements</div>} />
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  clearTokens();
});

describe("Login", () => {
  it("valide les champs obligatoires sans appeler l'API", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    renderLogin();

    await user.click(screen.getByRole("button", { name: "Se connecter" }));

    expect(await screen.findByText("Saisissez votre adresse e-mail.")).toBeTruthy();
    expect(screen.getByText("Saisissez votre mot de passe.")).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("révèle le champ MFA après un 401 MFA puis ouvre la session", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/auth/login")) {
        const body = JSON.parse(String(init?.body)) as { totp?: string };
        if (body.totp === undefined) {
          return jsonResponse(401, { detail: "MFA invalide" });
        }
        return jsonResponse(200, {
          access_token: "access-1",
          refresh_token: "refresh-1",
          token_type: "bearer",
        });
      }
      if (url.endsWith("/auth/me")) {
        return jsonResponse(200, { id: "user-1", role: "lead" });
      }
      return jsonResponse(404, { detail: "introuvable" });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderLogin();

    await user.type(screen.getByLabelText("Adresse e-mail"), "lead@example.com");
    await user.type(screen.getByLabelText("Mot de passe"), "secret");
    await user.click(screen.getByRole("button", { name: "Se connecter" }));

    const totpInput = await screen.findByLabelText("Code de vérification (MFA)");
    expect(screen.getByText("Un code de vérification à deux facteurs est requis.")).toBeTruthy();

    await user.type(totpInput, "123456");
    await user.click(screen.getByRole("button", { name: "Se connecter" }));

    expect(await screen.findByText("espace engagements")).toBeTruthy();
  });

  it("affiche un message honnête pour des identifiants invalides", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(401, { detail: "identifiants invalides" })),
    );
    renderLogin();

    await user.type(screen.getByLabelText("Adresse e-mail"), "lead@example.com");
    await user.type(screen.getByLabelText("Mot de passe"), "mauvais");
    await user.click(screen.getByRole("button", { name: "Se connecter" }));

    await waitFor(() => {
      expect(screen.getByText("Identifiants invalides.")).toBeTruthy();
    });
    expect(screen.queryByLabelText("Code de vérification (MFA)")).toBeNull();
  });
});
