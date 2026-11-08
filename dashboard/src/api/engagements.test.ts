import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, clearTokens } from "./client";
import {
  activateEngagement,
  addScope,
  getAuthorization,
  listScope,
  uploadAuthorization,
} from "./engagements";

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

describe("engagements api", () => {
  it("récupère l'autorisation d'un engagement", async () => {
    const authorization = { source_kind: "sow", content_hash: "abc123", has_file: true };
    const fetchMock = vi.fn(async () => jsonResponse(200, authorization));
    vi.stubGlobal("fetch", fetchMock);

    await expect(getAuthorization("eng-1")).resolves.toEqual(authorization);

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    expect(calls[0][0]).toContain("/engagements/eng-1/authorization");
  });

  it("envoie un SoW en multipart sans Content-Type manuel", async () => {
    const authorization = { source_kind: "sow", content_hash: "abc123", has_file: true };
    const fetchMock = vi.fn(async () => jsonResponse(201, authorization));
    vi.stubGlobal("fetch", fetchMock);
    const file = new File(["%PDF-1.7"], "sow.pdf", { type: "application/pdf" });

    await expect(uploadAuthorization("eng-1", { source_kind: "sow", file })).resolves.toEqual(
      authorization,
    );

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const [url, init] = calls[0];
    expect(url).toContain("/engagements/eng-1/authorization");
    expect(init.method).toBe("POST");
    const body = init.body as FormData;
    expect(body.get("source_kind")).toBe("sow");
    expect(body.get("file")).toBe(file);
    expect(new Headers(init.headers).get("Content-Type")).toBeNull();
  });

  it("envoie un lien de programme", async () => {
    const authorization = { source_kind: "program_url", content_hash: "def456", has_file: false };
    const fetchMock = vi.fn(async () => jsonResponse(201, authorization));
    vi.stubGlobal("fetch", fetchMock);

    await uploadAuthorization("eng-1", {
      source_kind: "program_url",
      program_url: "https://example.com/program",
    });

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const body = calls[0][1].body as FormData;
    expect(body.get("source_kind")).toBe("program_url");
    expect(body.get("program_url")).toBe("https://example.com/program");
    expect(body.get("file")).toBeNull();
  });

  it("envoie le texte des règles", async () => {
    const authorization = { source_kind: "program_text", content_hash: "ghi789", has_file: false };
    const fetchMock = vi.fn(async () => jsonResponse(201, authorization));
    vi.stubGlobal("fetch", fetchMock);

    await uploadAuthorization("eng-1", {
      source_kind: "program_text",
      rules_text: "Périmètre autorisé",
    });

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const body = calls[0][1].body as FormData;
    expect(body.get("source_kind")).toBe("program_text");
    expect(body.get("rules_text")).toBe("Périmètre autorisé");
  });

  it("liste le scope d'un engagement", async () => {
    const entries = [
      { id: "s1", kind: "domain", value: "example.com", disposition: "in_scope" },
      { id: "s2", kind: "ip", value: "10.0.0.1", disposition: "exclusion" },
    ];
    const fetchMock = vi.fn(async () => jsonResponse(200, entries));
    vi.stubGlobal("fetch", fetchMock);

    await expect(listScope("eng-1")).resolves.toEqual(entries);

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    expect(calls[0][0]).toContain("/engagements/eng-1/scope");
  });

  it("ajoute une entrée de scope en JSON", async () => {
    const entry = { id: "s1", kind: "ip", value: "10.0.0.1", disposition: "in_scope" };
    const fetchMock = vi.fn(async () => jsonResponse(201, entry));
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      addScope("eng-1", { kind: "ip", value: "10.0.0.1", disposition: "in_scope" }),
    ).resolves.toEqual(entry);

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const [url, init] = calls[0];
    expect(url).toContain("/engagements/eng-1/scope");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({
      kind: "ip",
      value: "10.0.0.1",
      disposition: "in_scope",
    });
  });

  it("inclut chain seulement lorsqu'il est défini", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse(201, { id: "s1", kind: "cidr", value: "10.0.0.0/24", disposition: "in_scope" }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await addScope("eng-1", {
      kind: "cidr",
      value: "10.0.0.0/24",
      disposition: "in_scope",
      chain: "multi",
    });

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    expect(JSON.parse(calls[0][1].body as string)).toEqual({
      kind: "cidr",
      value: "10.0.0.0/24",
      disposition: "in_scope",
      chain: "multi",
    });
  });

  it("active un engagement en POST sans corps", async () => {
    const engagement = {
      id: "eng-1",
      name: "Audit",
      mode: "pentest",
      status: "active",
      current_phase: null,
    };
    const fetchMock = vi.fn(async () => jsonResponse(200, engagement));
    vi.stubGlobal("fetch", fetchMock);

    await expect(activateEngagement("eng-1")).resolves.toEqual(engagement);

    const calls = fetchMock.mock.calls as unknown as Array<[string, RequestInit]>;
    const [url, init] = calls[0];
    expect(url).toContain("/engagements/eng-1/activate");
    expect(init.method).toBe("POST");
    expect(init.body).toBeUndefined();
  });

  it("propage une ApiError 409", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(409, { detail: "engagement déjà actif" })),
    );

    try {
      await activateEngagement("eng-1");
      throw new Error("aurait dû échouer");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      const apiError = error as ApiError;
      expect(apiError.status).toBe(409);
      expect(apiError.detail).toBe("engagement déjà actif");
    }
  });
});
