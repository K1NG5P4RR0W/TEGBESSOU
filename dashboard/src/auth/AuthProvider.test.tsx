import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "./AuthProvider";
import { clearTokens, getAccessToken } from "../api/client";

function Probe(): JSX.Element {
  const { status, user, login, logout } = useAuth();
  return (
    <div>
      <span data-testid="status">{status}</span>
      <span data-testid="role">{user?.role ?? "-"}</span>
      <button
        type="button"
        onClick={() => {
          void login({ email: "lead@example.com", password: "secret" }).catch(() => undefined);
        }}
      >
        login
      </button>
      <button type="button" onClick={logout}>
        logout
      </button>
    </div>
  );
}

function renderProvider(): QueryClient {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <Probe />
      </AuthProvider>
    </QueryClientProvider>,
  );
  return queryClient;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  clearTokens();
});

describe("AuthProvider", () => {
  it("ouvre une session en mémoire et la purge intégralement à la déconnexion", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/auth/login")) {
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
      }),
    );

    const queryClient = renderProvider();
    queryClient.setQueryData(["cached"], "value");

    expect(screen.getByTestId("status").textContent).toBe("anonymous");
    await user.click(screen.getByText("login"));

    await waitFor(() => {
      expect(screen.getByTestId("status").textContent).toBe("authenticated");
    });
    expect(screen.getByTestId("role").textContent).toBe("lead");
    expect(getAccessToken()).toBe("access-1");

    await user.click(screen.getByText("logout"));

    expect(screen.getByTestId("status").textContent).toBe("anonymous");
    expect(screen.getByTestId("role").textContent).toBe("-");
    expect(getAccessToken()).toBeNull();
    expect(queryClient.getQueryData(["cached"])).toBeUndefined();
  });

  it("reste anonyme et ne conserve aucun jeton si le login échoue", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(401, { detail: "identifiants invalides" })),
    );

    renderProvider();
    await user.click(screen.getByText("login"));

    await waitFor(() => {
      expect(screen.getByTestId("status").textContent).toBe("anonymous");
    });
    expect(getAccessToken()).toBeNull();
  });
});
