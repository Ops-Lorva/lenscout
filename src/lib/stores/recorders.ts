import { get, writable } from 'svelte/store';
import { listRecorders, type Recorder } from '#lib/api/nvr.ts';

/**
 * Enregistreurs, partagés par l'onglet NVR des Comptes et celui du Cadrage :
 * `null` tant que la liste n'est pas chargée.
 */
export const recorderList = writable<Recorder[] | null>(null);

let loading: Promise<void> | null = null;

/** Relit la liste ; l'erreur remonte, la liste en place reste. */
export async function refreshRecorders(): Promise<void> {
  recorderList.set(await listRecorders());
}

/** Premier chargement (rien si la liste est là). */
export function ensureRecorders(): Promise<void> {
  if (get(recorderList) !== null) return Promise.resolve();
  loading ??= refreshRecorders().finally(() => (loading = null));
  return loading;
}
