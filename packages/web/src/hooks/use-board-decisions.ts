// Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-only
// NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api, type BoardDecisionCreate } from '@/lib/api-client'
import { useAuthStore } from '@/stores/auth-store'

export function useBoardDecisions() {
  const user = useAuthStore((s) => s.user)
  return useQuery({
    queryKey: ['board-decisions'],
    queryFn: () => api.listBoardDecisions(),
    enabled: !!user,
    staleTime: 30_000,
  })
}

export function useBoardDecisionCoverage() {
  const user = useAuthStore((s) => s.user)
  return useQuery({
    queryKey: ['board-decisions-coverage'],
    queryFn: () => api.getBoardDecisionCoverage(),
    enabled: !!user,
    staleTime: 30_000,
  })
}

// The register is append-only: recording is the only write, and a correction
// is a new decision that supersedes the old one.
export function useRecordBoardDecision() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: BoardDecisionCreate) => api.recordBoardDecision(data),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['board-decisions'] })
      qc.invalidateQueries({ queryKey: ['board-decisions-coverage'] })
    },
  })
}
