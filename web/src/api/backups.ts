/**
 * The `backups` resource: what a module retained, and putting one back.
 *
 * A listed backup carries the current digest of its file. A restore sends that
 * digest back, so a file that changed since the listing is not replaced. Any
 * answer to a restore can mean that the listing is old, so it is read again.
 */

import type { UseMutationResult, UseQueryResult } from '@tanstack/react-query'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useStepUp } from '@/app/StepUp'
import { useApiClient } from './ApiProvider'
import type { ApiClient, ApiResult } from './client'
import { PENDING_COMMIT_QUERY_KEY } from './commits'
import { moduleQueryKey } from './modules'
import { type ApiRequestError, unwrap } from './query'
import type { components } from './schema'

export type BackupInfo = components['schemas']['BackupInfo']
export type RestoredView = components['schemas']['RestoredView']

export const BACKUPS_QUERY_KEY = ['backups'] as const

export function backupsQueryKey(moduleId: string): readonly [string, string] {
  return ['backups', moduleId]
}

// ── requests ────────────────────────────────────────────────────────────────

/** `GET /api/v1/modules/{id}/backups`, newest first. */
export async function fetchBackups(
  client: ApiClient,
  moduleId: string,
  signal?: AbortSignal,
): Promise<ApiResult<BackupInfo[]>> {
  return client.get('/api/v1/modules/{id}/backups', {
    path: { id: moduleId },
    ...(signal === undefined ? {} : { signal }),
  })
}

/** `POST /api/v1/modules/{id}/backups/{backup_id}/restore`. Needs `write`. */
export function restoreBackup(
  client: ApiClient,
  moduleId: string,
  backupId: number,
  expectedHash: string | null,
): Promise<ApiResult<RestoredView>> {
  return client.post('/api/v1/modules/{id}/backups/{backup_id}/restore', {
    path: { id: moduleId, backup_id: backupId },
    body: { expected_hash: expectedHash },
  })
}

// ── hooks ───────────────────────────────────────────────────────────────────

export function useBackups(moduleId: string): UseQueryResult<BackupInfo[], ApiRequestError> {
  const client = useApiClient()
  return useQuery({
    queryKey: backupsQueryKey(moduleId),
    queryFn: ({ signal }) => unwrap(fetchBackups(client, moduleId, signal)),
  })
}

export function useRestoreBackup(
  moduleId: string,
): UseMutationResult<RestoredView, ApiRequestError, BackupInfo> {
  const client = useApiClient()
  const queryClient = useQueryClient()
  const stepUp = useStepUp()
  return useMutation({
    mutationFn: (backup: BackupInfo) =>
      unwrap(stepUp(() => restoreBackup(client, moduleId, backup.id, backup.current_hash ?? null))),
    onError: () => {
      // As for an apply: the restore can have run and opened a window.
      void queryClient.invalidateQueries({ queryKey: PENDING_COMMIT_QUERY_KEY })
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: backupsQueryKey(moduleId) })
      void queryClient.invalidateQueries({ queryKey: moduleQueryKey(moduleId) })
    },
  })
}
