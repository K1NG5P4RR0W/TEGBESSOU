import type { TokenPair } from "./types";

const DEFAULT_API_BASE_URL = import.meta.env.DEV ? "/api" : "http://127.0.0.1:8001";

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? DEFAULT_API_BASE_URL).replace(
  /\/+$/,
  "",
);

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly fieldErrors: Record<string, string[]> | undefined;

  constructor(status: number, detail: string, fieldErrors?: Record<string, string[]>) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.fieldErrors = fieldErrors;
  }
}

export interface ApiRequestOptions {
  /** Attach the in-memory access token and allow one refresh on 401. */
  auth?: boolean;
  /** Override the abort signal. */
  signal?: AbortSignal;
}

interface TokenState {
  accessToken: string | null;
  refreshToken: string | null;
}

const tokens: TokenState = { accessToken: null, refreshToken: null };
let sessionEpoch = 0;

export function setTokens(accessToken: string | null, refreshToken: string | null): void {
  tokens.accessToken = accessToken;
  tokens.refreshToken = refreshToken;
  sessionEpoch += 1;
}

export function clearTokens(): void {
  tokens.accessToken = null;
  tokens.refreshToken = null;
  sessionEpoch += 1;
}

export function getAccessToken(): string | null {
  return tokens.accessToken;
}

export function getRefreshToken(): string | null {
  return tokens.refreshToken;
}

type RefreshHandler = (refreshToken: string) => Promise<TokenPair>;
type SessionExpiredHandler = () => void;

let refreshHandler: RefreshHandler | null = null;
let sessionExpiredHandler: SessionExpiredHandler | null = null;
let refreshInFlight: Promise<boolean> | null = null;

export function configureRefreshHandler(handler: RefreshHandler | null): void {
  refreshHandler = handler;
}

export function configureSessionExpiredHandler(handler: SessionExpiredHandler | null): void {
  sessionExpiredHandler = handler;
}

function notifySessionExpired(): void {
  if (sessionExpiredHandler !== null) {
    sessionExpiredHandler();
  }
}

async function refreshAccessToken(): Promise<boolean> {
  if (refreshInFlight !== null) {
    return refreshInFlight;
  }
  const refreshToken = tokens.refreshToken;
  if (refreshToken === null || refreshHandler === null) {
    return false;
  }
  const epochAtStart = sessionEpoch;
  refreshInFlight = (async () => {
    try {
      const pair = await refreshHandler(refreshToken);
      if (sessionEpoch !== epochAtStart) {
        return false;
      }
      setTokens(pair.access_token, pair.refresh_token);
      return true;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

function parseDetail(detail: unknown): string | undefined {
  if (typeof detail === "string" && detail !== "") {
    return detail;
  }
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "object" && item !== null && "msg" in item) {
          const msg = (item as { msg?: unknown }).msg;
          return typeof msg === "string" ? msg : undefined;
        }
        return undefined;
      })
      .filter((message): message is string => message !== undefined);
    if (messages.length > 0) {
      return messages.join(" · ");
    }
  }
  return undefined;
}

function parseFieldErrors(detail: unknown): Record<string, string[]> | undefined {
  if (!Array.isArray(detail)) {
    return undefined;
  }
  const result: Record<string, string[]> = {};
  for (const item of detail) {
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const entry = item as { loc?: unknown; msg?: unknown };
    if (!Array.isArray(entry.loc) || typeof entry.msg !== "string") {
      continue;
    }
    const field = [...entry.loc].reverse().find((part): part is string => typeof part === "string");
    if (field !== undefined) {
      result[field] = [...(result[field] ?? []), entry.msg];
    }
  }
  return Object.keys(result).length > 0 ? result : undefined;
}

async function toApiError(response: Response): Promise<ApiError> {
  let detail = response.statusText !== "" ? response.statusText : `Erreur HTTP ${response.status}`;
  let fieldErrors: Record<string, string[]> | undefined;
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "detail" in body) {
      const parsed = parseDetail((body as { detail: unknown }).detail);
      if (parsed !== undefined) {
        detail = parsed;
      }
      fieldErrors = parseFieldErrors((body as { detail: unknown }).detail);
    }
  } catch {
    // Corps non JSON : on conserve le statut et le libellé HTTP.
  }
  return new ApiError(response.status, detail, fieldErrors);
}

async function send(path: string, init: RequestInit, auth: boolean): Promise<Response> {
  const headers = new Headers(init.headers);
  const bodyIsFormData = typeof FormData !== "undefined" && init.body instanceof FormData;
  if (
    init.body !== undefined &&
    init.body !== null &&
    !bodyIsFormData &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }
  if (auth && tokens.accessToken !== null) {
    headers.set("Authorization", `Bearer ${tokens.accessToken}`);
  }
  return fetch(`${API_BASE_URL}${path}`, { ...init, headers });
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
  options: ApiRequestOptions = {},
): Promise<T> {
  const auth = options.auth ?? true;
  let response = await send(path, { ...init, signal: options.signal ?? init.signal }, auth);

  if (response.status === 401 && auth) {
    const refreshed = await refreshAccessToken();
    if (!refreshed) {
      notifySessionExpired();
      throw await toApiError(response);
    }
    response = await send(path, { ...init, signal: options.signal ?? init.signal }, auth);
    if (response.status === 401) {
      notifySessionExpired();
      throw await toApiError(response);
    }
  }

  if (!response.ok) {
    throw await toApiError(response);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  if (text === "") {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}
