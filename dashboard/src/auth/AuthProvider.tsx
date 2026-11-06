import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { login as apiLogin, me as apiMe, refresh as apiRefresh } from "../api/auth";
import {
  clearTokens,
  configureRefreshHandler,
  configureSessionExpiredHandler,
  setTokens,
} from "../api/client";
import type { CurrentUser, LoginInput, Role } from "../api/types";
import { can, isRole, type Permission } from "../lib/rbac";

export type AuthStatus = "anonymous" | "checking" | "authenticated";

export interface AuthUser extends CurrentUser {
  role: Role;
  email: string | null;
}

interface AuthContextValue {
  status: AuthStatus;
  user: AuthUser | null;
  login: (input: LoginInput) => Promise<void>;
  logout: () => void;
  can: (permission: Permission) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }): JSX.Element {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthStatus>("anonymous");
  const [user, setUser] = useState<AuthUser | null>(null);

  const clearSession = useCallback((): void => {
    clearTokens();
    setUser(null);
    setStatus("anonymous");
    queryClient.clear();
  }, [queryClient]);

  useEffect(() => {
    configureRefreshHandler((refreshToken) => apiRefresh(refreshToken));
    configureSessionExpiredHandler(clearSession);
    return () => {
      configureRefreshHandler(null);
      configureSessionExpiredHandler(null);
    };
  }, [clearSession]);

  const login = useCallback(async (input: LoginInput): Promise<void> => {
    setStatus("checking");
    try {
      const pair = await apiLogin(input);
      setTokens(pair.access_token, pair.refresh_token);
      const current = await apiMe();
      if (!isRole(current.role)) {
        throw new Error("Rôle utilisateur inconnu renvoyé par l'API.");
      }
      setUser({ id: current.id, role: current.role, email: input.email });
      setStatus("authenticated");
    } catch (error) {
      clearTokens();
      setUser(null);
      setStatus("anonymous");
      throw error;
    }
  }, []);

  const logout = useCallback((): void => {
    clearSession();
  }, [clearSession]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      login,
      logout,
      can: (permission) => (user === null ? false : can(user.role, permission)),
    }),
    [status, user, login, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (ctx === null) {
    throw new Error("useAuth doit être utilisé dans un AuthProvider");
  }
  return ctx;
}
