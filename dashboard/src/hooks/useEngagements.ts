import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ApiError } from "../api/client";
import {
  activateEngagement,
  addScope,
  createEngagement,
  getAuthorization,
  getEngagement,
  listEngagements,
  listScope,
  uploadAuthorization,
} from "../api/engagements";
import type {
  AddScopeInput,
  Authorization,
  AuthorizationInput,
  CreateEngagementInput,
  Engagement,
  ScopeEntry,
} from "../api/types";

export const engagementKeys = {
  all: ["engagements"] as const,
  list: () => [...engagementKeys.all, "list"] as const,
  detail: (id: string) => [...engagementKeys.all, "detail", id] as const,
  authorization: (id: string) => [...engagementKeys.all, "authorization", id] as const,
  scope: (id: string) => [...engagementKeys.all, "scope", id] as const,
};

export function useEngagements() {
  return useQuery<Engagement[]>({
    queryKey: engagementKeys.list(),
    queryFn: listEngagements,
    staleTime: 30_000,
  });
}

export function useEngagement(engagementId: string | undefined) {
  return useQuery<Engagement>({
    queryKey: engagementKeys.detail(engagementId ?? ""),
    queryFn: () => {
      if (engagementId === undefined) {
        throw new Error("Identifiant d'engagement manquant.");
      }
      return getEngagement(engagementId);
    },
    enabled: engagementId !== undefined,
    staleTime: 30_000,
  });
}

export function useCreateEngagement() {
  const queryClient = useQueryClient();
  return useMutation<Engagement, unknown, CreateEngagementInput>({
    mutationFn: createEngagement,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: engagementKeys.all });
    },
  });
}

export function useAuthorization(engagementId: string | undefined) {
  return useQuery<Authorization>({
    queryKey: engagementKeys.authorization(engagementId ?? ""),
    queryFn: () => {
      if (engagementId === undefined) {
        throw new Error("Identifiant d'engagement manquant.");
      }
      return getAuthorization(engagementId);
    },
    enabled: engagementId !== undefined,
    staleTime: 30_000,
  });
}

export function useScope(engagementId: string | undefined) {
  return useQuery<ScopeEntry[]>({
    queryKey: engagementKeys.scope(engagementId ?? ""),
    queryFn: () => {
      if (engagementId === undefined) {
        throw new Error("Identifiant d'engagement manquant.");
      }
      return listScope(engagementId);
    },
    enabled: engagementId !== undefined,
    staleTime: 30_000,
  });
}

export function useUploadAuthorization() {
  const queryClient = useQueryClient();
  return useMutation<
    Authorization,
    ApiError,
    { engagementId: string; input: AuthorizationInput }
  >({
    mutationFn: ({ engagementId, input }) => uploadAuthorization(engagementId, input),
    onSuccess: (_authorization, { engagementId }) => {
      void queryClient.invalidateQueries({
        queryKey: engagementKeys.authorization(engagementId),
      });
      void queryClient.invalidateQueries({ queryKey: engagementKeys.detail(engagementId) });
      void queryClient.invalidateQueries({ queryKey: engagementKeys.list() });
    },
  });
}

export function useAddScope() {
  const queryClient = useQueryClient();
  return useMutation<ScopeEntry, ApiError, { engagementId: string; input: AddScopeInput }>({
    mutationFn: ({ engagementId, input }) => addScope(engagementId, input),
    onSuccess: (_scopeEntry, { engagementId }) => {
      void queryClient.invalidateQueries({ queryKey: engagementKeys.scope(engagementId) });
      void queryClient.invalidateQueries({ queryKey: engagementKeys.detail(engagementId) });
    },
  });
}

export function useActivateEngagement() {
  const queryClient = useQueryClient();
  return useMutation<Engagement, ApiError, string>({
    mutationFn: activateEngagement,
    onSuccess: (_engagement, engagementId) => {
      void queryClient.invalidateQueries({ queryKey: engagementKeys.detail(engagementId) });
      void queryClient.invalidateQueries({ queryKey: engagementKeys.list() });
      void queryClient.invalidateQueries({ queryKey: engagementKeys.all });
    },
  });
}
