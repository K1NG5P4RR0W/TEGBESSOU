import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createEngagement, getEngagement, listEngagements } from "../api/engagements";
import type { CreateEngagementInput, Engagement } from "../api/types";

export const engagementKeys = {
  all: ["engagements"] as const,
  list: () => [...engagementKeys.all, "list"] as const,
  detail: (id: string) => [...engagementKeys.all, "detail", id] as const,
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
