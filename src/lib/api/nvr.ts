import { Channel as IpcChannel, invoke } from '@tauri-apps/api/core';

/** Miroir de `nvr::Brand` : langage de l'enregistreur, détecté par Rust. */
export type Brand = 'hikvision' | 'dahua' | 'uniview' | 'onvif';

/** Noms propres, non traduits. */
const BRAND_NAMES: Record<Brand, string> = { hikvision: 'Hikvision', dahua: 'Dahua', uniview: 'Uniview', onvif: 'ONVIF' };
export const brandName = (b: Brand): string => BRAND_NAMES[b];
/** Seul Hikvision a été essayé sur du vrai matériel ; les autres le disent, discrètement. */
export const untested = (b: Brand | null | undefined): boolean => !!b && b !== 'hikvision';

/** Miroir de `Recorder` (recorders.rs), rangé dans son compte : jamais le mot de passe, sauf `recorderPassword`. */
export interface Recorder {
  id: string;
  name: string;
  /** `hôte[:port]`. */
  address: string;
  https: boolean;
  login: string;
  /** Détectée à la première ouverture ; `null` avant. */
  brand?: Brand | null;
}

/** Miroir de `RecorderIn` : `id` `null` = nouveau ; `password` `null` = inchangé. */
export interface RecorderIn {
  id: string | null;
  name: string;
  address: string;
  https: boolean;
  login: string;
  password: string | null;
}

/** Une ligne de l'accordéon NVR de la fiche du compte. */
export interface RecorderRow {
  id: string | null;
  name: string;
  address: string;
  https: boolean;
  login: string;
  password: string;
  /** Mot de passe lu à l'ouverture : renvoyé `null` s'il n'a pas bougé. */
  prefilled: string;
}

export const recorderRows = (list: Recorder[]): RecorderRow[] =>
  list.map((r) => ({ id: r.id, name: r.name, address: r.address, https: r.https, login: r.login, password: '', prefilled: '' }));

export const recordersToSend = (rows: RecorderRow[]): RecorderIn[] =>
  rows.map((r) => ({
    id: r.id,
    name: r.name.trim(),
    address: r.address.trim(),
    https: r.https,
    login: r.login.trim(),
    password: r.password === '' || r.password === r.prefilled ? null : r.password,
  }));

/** Sélecteur du Cadrage : les comptes qui ont des enregistreurs, dans l'ordre. */
export const recorderChoices = (accounts: { id: string; name: string; recorders?: Recorder[] }[]) =>
  accounts
    .filter((a) => a.recorders?.length)
    .map((a) => ({ account: a.id, label: a.name, recorders: a.recorders ?? [] }));

/** Miroir de `nvr::Channel`. `online` : `null` quand l'enregistreur ne le dit pas. */
export interface NvrChannel {
  id: number;
  kind: 'ip' | 'analog';
  name: string | null;
  online: boolean | null;
}

export interface RecorderInfo {
  name: string | null;
  model: string | null;
  firmware: string | null;
}

export interface Listing {
  info: RecorderInfo;
  brand: Brand;
  channels: NvrChannel[];
}

/** Miroir de `Tested` : « Tester » de la fiche, une image en base64 ou le code de son échec. */
export interface Tested {
  brand: Brand;
  info: RecorderInfo;
  channels: number;
  image: string | null;
  image_error: string | null;
}

/** Ligne testable : adresse, identifiant, et un mot de passe saisi ou rangé. */
export const canTest = (r: RecorderRow): boolean =>
  r.address.trim() !== '' && r.login.trim() !== '' && (r.password !== '' || r.id !== null);

/** Marque, identité et UNE image, sans ouvrir la mosaïque ; mot de passe inchangé : celui rangé, lu par Rust. */
export const testRecorder = (r: RecorderRow) =>
  invoke<Tested>('cmd_nvr_test', {
    id: r.id,
    address: r.address.trim(),
    https: r.https,
    login: r.login.trim(),
    password: r.password === '' || (r.id !== null && r.password === r.prefilled) ? null : r.password,
  });

export const jpegSrc = (b64: string): string => `data:image/jpeg;base64,${b64}`;

/** Enregistreur saisi dans le Cadrage sans être enregistré. */
export interface Direct {
  address: string;
  https: boolean;
  login: string;
  password: string;
}

/** Range un enregistreur saisi dans le Cadrage dans un compte ; son nom sera son adresse. */
export const addRecorder = (account: string, d: Direct) =>
  invoke<Recorder>('cmd_account_add_recorder', {
    id: account,
    recorder: { id: null, name: '', address: d.address.trim(), https: d.https, login: d.login.trim(), password: d.password },
  });
/** Mot de passe d'UN enregistreur, pour la fiche du compte ; ne pas le garder après. */
export const recorderPassword = (id: string) => invoke<string>('cmd_recorder_password', { id });

/** Ouvre un enregistreur enregistré ou saisi : identité et canaux, lus par Rust. */
export const openRecorder = (target: { id: string } | { direct: Direct }) =>
  invoke<Listing>('cmd_nvr_open', 'id' in target
    ? { id: target.id, direct: null }
    : { id: null, direct: { ...target.direct, address: target.direct.address.trim(), login: target.direct.login.trim() } });

export type NvrMessage =
  | { kind: 'frame'; channel: number; jpeg: ArrayBuffer; direct: boolean }
  | { kind: 'failed'; channel: number; error: string }
  | { kind: 'paused'; seconds: number }
  | { kind: 'invalid' };

/**
 * Image : 4 octets de n° de canal (gros-boutiste), 1 octet d'origine (1 :
 * prise sur la caméra, repli de Rust), puis le JPEG ; échec et pause : JSON.
 */
export function decodeMessage(m: unknown): NvrMessage {
  if (m instanceof ArrayBuffer) {
    if (m.byteLength < 6) return { kind: 'invalid' };
    const v = new DataView(m);
    return { kind: 'frame', channel: v.getUint32(0), jpeg: m.slice(5), direct: v.getUint8(4) === 1 };
  }
  if (m && typeof m === 'object' && typeof (m as { channel?: unknown }).channel === 'number') {
    const f = m as { channel: number; error?: unknown };
    return { kind: 'failed', channel: f.channel, error: typeof f.error === 'string' ? f.error : 'unknown' };
  }
  if (m && typeof m === 'object' && typeof (m as { paused?: unknown }).paused === 'number') {
    return { kind: 'paused', seconds: (m as { paused: number }).paused };
  }
  return { kind: 'invalid' };
}

/**
 * Rafraîchit la mosaïque (`focus` `null`) ou un canal agrandi ; la promesse
 * se résout à l'arrêt ou au remplacement, échoue sur un refus. `onPause` :
 * l'enregistreur ne répond plus, Rust n'envoie plus rien pendant `seconds`.
 */
export function watchRecorder(
  focus: number | null,
  onFrame: (channel: number, jpeg: ArrayBuffer, direct: boolean) => void,
  onFailure: (channel: number, code: string) => void,
  onPause: (seconds: number) => void = () => {},
): Promise<void> {
  const ch = new IpcChannel<unknown>();
  ch.onmessage = (m) => {
    const d = decodeMessage(m);
    if (d.kind === 'frame') onFrame(d.channel, d.jpeg, d.direct);
    else if (d.kind === 'failed') onFailure(d.channel, d.error);
    else if (d.kind === 'paused') onPause(d.seconds);
  };
  return invoke<void>('cmd_nvr_watch', { focus, onFrame: ch });
}

export const stopWatch = () => invoke<void>('cmd_nvr_stop');
/** Sortie de l'écran : les identifiants quittent la mémoire de Rust. */
export const closeRecorder = () => invoke<void>('cmd_nvr_close');

/** Refus : relancer brûlerait un essai (Hikvision verrouille le compte). */
const FINAL = ['auth_failed', 'auth_locked', 'auth_insecure', 'not_found', 'forbidden'];
export const relaunchAfter = (e: unknown): boolean => !(typeof e === 'string' && FINAL.includes(e));

/**
 * Pastille, mention et marque d'une vignette. « Hors ligne » seulement quand
 * l'enregistreur le dit (`online === false`) ; un état qu'il ne donne pas
 * reste neutre ; une image ratée ne change pas la pastille, elle ajoute sa
 * mention (l'enregistreur peut voir la caméra sans savoir en tirer une image).
 * `direct` : la dernière image vient de la caméra (repli), marque discrète.
 */
export function tileState(
  c: NvrChannel,
  failure: string | undefined,
  direct = false,
): { dot: 'on' | 'off' | 'unknown'; note: string | null; mark: string | null } {
  if (c.online === false) return { dot: 'off', note: 'nvr.offline', mark: null };
  const note = failure ? `nvr.error.${failure}` : null;
  return { dot: c.online ? 'on' : 'unknown', note, mark: direct && !note ? 'nvr.direct' : null };
}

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
