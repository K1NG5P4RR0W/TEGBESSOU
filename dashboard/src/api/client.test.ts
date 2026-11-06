import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  apiFetch,
  clearTokens,
  configureRefreshHandler,
  configureSessionExpiredHandler,
  getAccessToken,
  setTokens,
} from "./client";
import type { TokenPair } from "./types";

const pair: TokenPair = {
  access_token: "access-2",
  refresh_token: "refresh-2",
  token_type: "bearer",
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  clearTokens();
  configureRefreshHandler(null);
  configureSessionExpiredHandler(null);
});

describe("apiFetch", () => {
  it("attache le jeton en mémoire et sérialise le JSON", async () => {
    setTokens("access-1", "refresh-1");
    const fetchMock = vi.fn(async () => jsonResponse(200, { ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await apiFetch<{ ok: boolean }>("/engagements", {
      method: "POST",
      body: JSON.stringify({ name: "x" }),
    });

    expect(result.ok).toBe(true);
    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const [url, init] = calls[0];
    const headers = init.headers as Headers;
    expect(url).toContain("/engagements");
    expect(headers.get("Authorization")).toBe("Bearer access-1");
    expect(headers.get("Content-Type")).toBe("application/json");
  });

  it("remonte une ApiError avec le detail FastAPI sans tenter de refresh sur 403", async () => {
    const fetchMock = vi.fn(async () => jsonResponse(403, { detail: "privilèges insuffisants" }));
    vi.stubGlobal("fetch", fetchMock);
    const refreshHandler = vi.fn();
    configureRefreshHandler(refreshHandler);

    await expect(apiFetch("/engagements")).rejects.toMatchObject({
      status: 403,
      detail: "privilèges insuffisants",
    });
    expect(refreshHandler).not.toHaveBeenCalled();
  });

  it("parse les erreurs de validation 422 en erreurs de champ", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(422, {
          detail: [{ loc: ["body", "name"], msg: "field required", type: "missing" }],
        }),
      ),
    );

    try {
      await apiFetch("/engagements", { method: "POST", body: "{}" });
      throw new Error("aurait dû échouer");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      const apiError = error as ApiError;
      expect(apiError.detail).toBe("field required");
      expect(apiError.fieldErrors?.name).toEqual(["field required"]);
    }
  });

  it("rafraîchit une seule fois sur 401 puis rejoue la requête avec le nouveau jeton", async () => {
    setTokens("expired", "refresh-1");
    configureRefreshHandler(vi.fn(async () => pair));
    let fetchCount = 0;
    const fetchMock = vi.fn(async () => {
      fetchCount += 1;
      return fetchCount === 1
        ? jsonResponse(401, { detail: "jeton invalide" })
        : jsonResponse(200, { ok: true });
    });
    vi.stubGlobal("fetch", fetchMock);

    const result = await apiFetch<{ ok: boolean }>("/auth/me");

    expect(result.ok).toBe(true);
    expect(getAccessToken()).toBe("access-2");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const retryHeaders = new Headers(calls[1][1].headers);
    expect(retryHeaders.get("Authorization")).toBe("Bearer access-2");
  });

  it("vide la session quand le refresh échoue", async () => {
    setTokens("expired", "refresh-1");
    configureRefreshHandler(vi.fn(async () => Promise.reject(new Error("refresh ko"))));
    const expired = vi.fn();
    configureSessionExpiredHandler(expired);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(401, { detail: "jeton invalide" })),
    );

    await expect(apiFetch("/engagements")).rejects.toMatchObject({ status: 401 });
    expect(expired).toHaveBeenCalledTimes(1);
  });

  it("ne ressuscite pas de jetons si la déconnexion survient pendant le refresh", async () => {
    setTokens("expired", "refresh-1");
    let resolveRefresh: (value: TokenPair) => void = () => undefined;
    const refreshPromise = new Promise<TokenPair>((resolve) => {
      resolveRefresh = resolve;
    });
    configureRefreshHandler(() => refreshPromise);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(401, { detail: "jeton invalide" })),
    );

    const request = apiFetch("/engagements");
    await Promise.resolve();
    clearTokens();
    resolveRefresh(pair);

    await expect(request).rejects.toMatchObject({ status: 401 });
    expect(getAccessToken()).toBeNull();
  });

  it("mutualise un seul refresh pour plusieurs 401 concurrents", async () => {
    setTokens("expired", "refresh-1");
    let resolveRefresh: (value: TokenPair) => void = () => undefined;
    const refreshPromise = new Promise<TokenPair>((resolve) => {
      resolveRefresh = resolve;
    });
    const refreshHandler = vi.fn(() => refreshPromise);
    configureRefreshHandler(refreshHandler);

    let protectedCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        protectedCalls += 1;
        if (protectedCalls <= 2) {
          return jsonResponse(401, { detail: "jeton invalide" });
        }
        return jsonResponse(200, { ok: true });
      }),
    );

    const first = apiFetch<{ ok: boolean }>("/a");
    const second = apiFetch<{ ok: boolean }>("/b");
    await Promise.resolve();
    resolveRefresh(pair);

    const [a, b] = await Promise.all([first, second]);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    expect(refreshHandler).toHaveBeenCalledTimes(1);
  });

  it("n'attache ni ne rafraîchit de jeton pour une requête publique", async () => {
    setTokens("access-1", "refresh-1");
    const expired = vi.fn();
    configureSessionExpiredHandler(expired);
    const refreshHandler = vi.fn();
    configureRefreshHandler(refreshHandler);
    const fetchMock = vi.fn(async () => jsonResponse(401, { detail: "identifiants invalides" }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      apiFetch("/auth/login", { method: "POST", body: "{}" }, { auth: false }),
    ).rejects.toMatchObject({ status: 401 });
    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    expect(new Headers(calls[0][1].headers).get("Authorization")).toBeNull();
    expect(refreshHandler).not.toHaveBeenCalled();
    expect(expired).not.toHaveBeenCalled();
  });
});
