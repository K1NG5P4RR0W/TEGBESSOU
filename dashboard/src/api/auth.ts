import { apiFetch } from "./client";
import type { CurrentUser, LoginInput, TokenPair } from "./types";

export function login(input: LoginInput): Promise<TokenPair> {
  return apiFetch<TokenPair>(
    "/auth/login",
    {
      method: "POST",
      body: JSON.stringify({
        email: input.email,
        password: input.password,
        ...(input.totp !== undefined && input.totp !== "" ? { totp: input.totp } : {}),
      }),
    },
    { auth: false },
  );
}

export function refresh(refreshToken: string): Promise<TokenPair> {
  return apiFetch<TokenPair>(
    "/auth/refresh",
    {
      method: "POST",
      body: JSON.stringify({ refresh_token: refreshToken }),
    },
    { auth: false },
  );
}

export function me(): Promise<CurrentUser> {
  return apiFetch<CurrentUser>("/auth/me");
}
