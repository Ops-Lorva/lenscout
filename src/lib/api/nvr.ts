import { Channel as IpcChannel, invoke } from '@tauri-apps/api/core';

/** Miroir de `Recorder` (recorders.rs) : jamais le mot de passe, sauf `recorderPassword`. */
export interface Recorder {
  id: string;
  name: string;
  /** `hôte[:port]`. */
  address: string;
  https: boolean;
  login: string;
}

/** Champs de la fiche envoyés à Rust ; le mot de passe part à côté. */
export interface RecorderFields {
  name: string;
  address: string;
  https: boolean;
  login: string;
}

/** Miroir de `nvr::Channel`. `online` : `null` quand l'enregistreur ne le dit pas. */
export interface NvrChannel {
  id: number;
  kind: 'ip' | 'analog';
  name: string | null;
  online: boolean | null;
}

export interface Listing {
  info: { name: string | null; model: string | null; firmware: string | null };
  channels: NvrChannel[];
}

/** Enregistreur saisi dans le Cadrage sans être enregistré. */
export interface Direct {
  address: string;
  https: boolean;
  login: string;
  password: string;
}

export const listRecorders = () => invoke<Recorder[]>('cmd_recorders_list');
export const createRecorder = (fields: RecorderFields, password: string) =>
  invoke<Recorder>('cmd_recorder_create', { fields, password });
/** `password` `null` : inchangé. */
export const updateRecorder = (id: string, fields: RecorderFields, password: string | null) =>
  invoke<Recorder>('cmd_recorder_update', { id, fields, password });
export const removeRecorder = (id: string) => invoke<void>('cmd_recorder_remove', { id });
/** Mot de passe d'UN enregistreur, pour la fiche Modifier ; ne pas le garder après. */
export const recorderPassword = (id: string) => invoke<string>('cmd_recorder_password', { id });

/** Ouvre un enregistreur enregistré ou saisi : identité et canaux, lus par Rust. */
export const openRecorder = (target: { id: string } | { direct: Direct }) =>
  invoke<Listing>('cmd_nvr_open', 'id' in target
    ? { id: target.id, direct: null }
    : { id: null, direct: { ...target.direct, address: target.direct.address.trim(), login: target.direct.login.trim() } });

export type NvrMessage =
  | { kind: 'frame'; channel: number; jpeg: ArrayBuffer }
  | { kind: 'failed'; channel: number; error: string }
  | { kind: 'invalid' };

/** Image : 4 octets de n° de canal (gros-boutiste) puis le JPEG ; échec : JSON. */
export function decodeMessage(m: unknown): NvrMessage {
  if (m instanceof ArrayBuffer) {
    if (m.byteLength < 5) return { kind: 'invalid' };
    return { kind: 'frame', channel: new DataView(m).getUint32(0), jpeg: m.slice(4) };
  }
  if (m && typeof m === 'object' && typeof (m as { channel?: unknown }).channel === 'number') {
    const f = m as { channel: number; error?: unknown };
    return { kind: 'failed', channel: f.channel, error: typeof f.error === 'string' ? f.error : 'unknown' };
  }
  return { kind: 'invalid' };
}

/**
 * Rafraîchit la mosaïque (`focus` `null`) ou un canal agrandi ; la promesse
 * se résout à l'arrêt ou au remplacement, échoue sur un refus.
 */
export function watchRecorder(
  focus: number | null,
  onFrame: (channel: number, jpeg: ArrayBuffer) => void,
  onFailure: (channel: number, code: string) => void,
): Promise<void> {
  const ch = new IpcChannel<unknown>();
  ch.onmessage = (m) => {
    const d = decodeMessage(m);
    if (d.kind === 'frame') onFrame(d.channel, d.jpeg);
    else if (d.kind === 'failed') onFailure(d.channel, d.error);
  };
  return invoke<void>('cmd_nvr_watch', { focus, onFrame: ch });
}

export const stopWatch = () => invoke<void>('cmd_nvr_stop');
/** Sortie de l'écran : les identifiants quittent la mémoire de Rust. */
export const closeRecorder = () => invoke<void>('cmd_nvr_close');

/** Refus : relancer brûlerait un essai (Hikvision verrouille le compte). */
const FINAL = ['auth_failed', 'auth_locked', 'auth_insecure', 'not_found', 'forbidden'];
export const relaunchAfter = (e: unknown): boolean => !(typeof e === 'string' && FINAL.includes(e));

export const channelLabel = (c: NvrChannel): { key: string; values: Record<string, string | number> } =>
  c.name ? { key: 'nvr.channelNamed', values: { n: c.id, name: c.name } } : { key: 'nvr.channel', values: { n: c.id } };

/** Colonnes d'une mosaïque carrée : 4 pour 16 canaux, 6 pour 32. */
export const gridColumns = (n: number): number => Math.max(1, Math.ceil(Math.sqrt(n)));

/** Miroir de `NVR_PREFIXES` (site_survey/device.rs). */
const NVR_PREFIXES = ['DS-76', 'DS-77', 'DS-78', 'DS-96', 'IDS-7', 'LTN', 'NVR'];
export const isNvrModel = (model: string | null | undefined): boolean =>
  !!model && NVR_PREFIXES.some((p) => model.trim().toUpperCase().startsWith(p));

export const recorderAddress = (r: Pick<Recorder, 'address' | 'https'>): string => (r.https ? `https://${r.address}` : r.address);

/**
 * Dernière image de chaque canal en URL d'objet ; l'URL précédente du canal
 * est révoquée à chaque nouvelle image, toutes à `clear`.
 */
export class TileImages {
  private urls = new Map<number, string>();

  constructor(
    private show: (channel: number, url: string | null) => void,
    private create: (b: Blob) => string = (b) => URL.createObjectURL(b),
    private revoke: (u: string) => void = (u) => URL.revokeObjectURL(u),
  ) {}

  push(channel: number, jpeg: ArrayBuffer) {
    const url = this.create(new Blob([jpeg], { type: 'image/jpeg' }));
    const old = this.urls.get(channel);
    this.urls.set(channel, url);
    this.show(channel, url);
    if (old) this.revoke(old);
  }

  clear() {
    for (const [channel, url] of this.urls) {
      this.revoke(url);
      this.show(channel, null);
    }
    this.urls.clear();
  }
}
