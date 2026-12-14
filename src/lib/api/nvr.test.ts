import { expect, test, vi } from 'vitest';

const invoke = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/core', () => ({
  invoke,
  Channel: class {
    onmessage: (m: unknown) => void = () => {};
  },
}));
import {
  addRecorder, brandName, canTest, channelLabel, decodeMessage, gridColumns, isNvrModel, jpegSrc, openRecorder, recorderAddress,
  recorderChoices, recorderRows, recordersToSend, relaunchAfter, testRecorder, tileState, TileImages, untested, watchRecorder,
} from './nvr';
import { errorKey } from './errors';

test('un message brut porte le canal sur 4 octets, son origine sur 1, puis le JPEG', () => {
  const raw = new Uint8Array([0, 0, 1, 2, 0, 0xff, 0xd8, 9]).buffer;
  const m = decodeMessage(raw);
  expect(m).toMatchObject({ kind: 'frame', channel: 258, direct: false });
  expect(m.kind === 'frame' && [...new Uint8Array(m.jpeg)]).toEqual([0xff, 0xd8, 9]);
  // Image prise sur la caméra elle-même.
  expect(decodeMessage(new Uint8Array([0, 0, 0, 3, 1, 0xff, 0xd8]).buffer)).toMatchObject({ kind: 'frame', channel: 3, direct: true });
  expect(decodeMessage(new Uint8Array([0, 0, 0, 3, 1]).buffer)).toEqual({ kind: 'invalid' });
});

test('un échec de canal arrive en JSON', () => {
  expect(decodeMessage({ channel: 3, error: 'no_picture' })).toEqual({ kind: 'failed', channel: 3, error: 'no_picture' });
  expect(decodeMessage(new Uint8Array([0, 1]).buffer)).toEqual({ kind: 'invalid' });
  expect(decodeMessage('x')).toEqual({ kind: 'invalid' });
});

test('la pause de l’enregistreur arrive en JSON, en secondes', () => {
  expect(decodeMessage({ paused: 30 })).toEqual({ kind: 'paused', seconds: 30 });
  expect(decodeMessage({ paused: 'x' })).toEqual({ kind: 'invalid' });
});

test('hors ligne seulement si l’enregistreur le dit ; une image ratée n’est pas une panne', () => {
  const ch = (online: boolean | null) => ({ id: 1, kind: 'ip' as const, name: null, online });
  expect(tileState(ch(false), undefined)).toEqual({ dot: 'off', note: 'nvr.offline', mark: null });
  expect(tileState(ch(true), undefined)).toEqual({ dot: 'on', note: null, mark: null });
  // État inconnu : neutre.
  expect(tileState(ch(null), undefined)).toEqual({ dot: 'unknown', note: null, mark: null });
  // Échec d'image : le canal reste en ligne (ou inconnu), avec sa mention, jamais en panne.
  expect(tileState(ch(true), 'no_picture')).toEqual({ dot: 'on', note: 'nvr.error.no_picture', mark: null });
  expect(tileState(ch(null), 'no_picture')).toEqual({ dot: 'unknown', note: 'nvr.error.no_picture', mark: null });
  expect(tileState(ch(false), 'no_picture')).toEqual({ dot: 'off', note: 'nvr.offline', mark: null });
});

test('une image servie par la caméra porte sa marque, tant qu’aucun échec ne la remplace', () => {
  const ch = { id: 1, kind: 'ip' as const, name: null, online: true };
  expect(tileState(ch, undefined, true)).toEqual({ dot: 'on', note: null, mark: 'nvr.direct' });
  expect(tileState(ch, 'camera_refused', true)).toEqual({ dot: 'on', note: 'nvr.error.camera_refused', mark: null });
  expect(tileState({ ...ch, online: false }, undefined, true)).toEqual({ dot: 'off', note: 'nvr.offline', mark: null });
});

test('les codes NVR ont leur libellé', () => {
  for (const code of ['paused', 'bad_address', 'auth_locked', 'not_a_recorder', 'no_picture', 'camera_refused', 'forbidden', 'auth_failed', 'unreachable']) {
    expect(errorKey(code)).toBe(`error.${code}`);
  }
});

test('jamais de relance après un refus', () => {
  for (const code of ['auth_failed', 'auth_locked', 'auth_insecure', 'not_found', 'forbidden']) expect(relaunchAfter(code)).toBe(false);
  expect(relaunchAfter('unreachable')).toBe(true);
  // Le refus d'une caméra ne touche que son canal : la mosaïque continue.
  expect(relaunchAfter('camera_refused')).toBe(true);
});

test('le nom du canal, sinon son numéro', () => {
  expect(channelLabel({ id: 3, kind: 'ip', name: 'Quai', online: true })).toEqual({ key: 'nvr.channelNamed', values: { n: 3, name: 'Quai' } });
  expect(channelLabel({ id: 3, kind: 'ip', name: null, online: null })).toEqual({ key: 'nvr.channel', values: { n: 3 } });
});

test('la mosaïque est carrée comme celle d’un enregistreur', () => {
  expect([1, 2, 4, 5, 9, 16, 17, 32].map(gridColumns)).toEqual([1, 2, 2, 3, 3, 4, 5, 6]);
  expect(gridColumns(0)).toBe(1);
});

test('les modèles d’enregistreurs sont reconnus (miroir de NVR_PREFIXES)', () => {
  for (const m of ['DS-9616NI-ST', 'DS-7608NI-K2', 'ds-7732ni-i4', 'iDS-7208HQHI', 'LTN8708K-P8', 'NVR-108']) expect(isNvrModel(m)).toBe(true);
  for (const m of ['DS-2CD2043G2-I', 'AXIS P3245-V', '', null]) expect(isNvrModel(m)).toBe(false);
});

test('l’adresse affichée garde le schéma seulement en https', () => {
  expect(recorderAddress({ address: '10.0.0.5', https: false })).toBe('10.0.0.5');
  expect(recorderAddress({ address: '10.0.0.5:8443', https: true })).toBe('https://10.0.0.5:8443');
});

test('un enregistreur saisi se range dans le compte choisi', async () => {
  invoke.mockReset().mockResolvedValue({});
  await addRecorder('a1', { address: ' 10.0.0.5 ', https: false, login: ' admin ', password: 'pw' });
  expect(invoke).toHaveBeenLastCalledWith('cmd_account_add_recorder', {
    id: 'a1', recorder: { id: null, name: '', address: '10.0.0.5', https: false, login: 'admin', password: 'pw' },
  });
});

const rec = (id: string, name: string, address = '10.0.0.5') => ({ id, name, address, https: false, login: 'admin' });

test('les lignes de la fiche : mot de passe gardé s’il n’a pas bougé', () => {
  const rows = recorderRows([rec('r1', 'NVR')]);
  expect(rows).toEqual([{ id: 'r1', name: 'NVR', address: '10.0.0.5', https: false, login: 'admin', password: '', prefilled: '' }]);
  rows[0].prefilled = 'old';
  rows[0].password = 'old';
  rows.push({ id: null, name: '', address: ' 10.0.0.6 ', https: true, login: ' admin ', password: 'neuf', prefilled: '' });
  expect(recordersToSend(rows)).toEqual([
    { id: 'r1', name: 'NVR', address: '10.0.0.5', https: false, login: 'admin', password: null },
    { id: null, name: '', address: '10.0.0.6', https: true, login: 'admin', password: 'neuf' },
  ]);
});

test('le sélecteur du Cadrage range les enregistreurs par compte', () => {
  const accounts = [
    { id: 'a1', name: 'Site A', recorders: [rec('r1', 'Entrée'), rec('r2', 'Quai')] },
    { id: 'a2', name: 'Site B', recorders: [] },
    { id: 'a3', name: 'Site C', recorders: [rec('r3', 'NVR', '10.0.0.9')] },
  ];
  expect(recorderChoices(accounts)).toEqual([
    { account: 'a1', label: 'Site A', recorders: [rec('r1', 'Entrée'), rec('r2', 'Quai')] },
    { account: 'a3', label: 'Site C', recorders: [rec('r3', 'NVR', '10.0.0.9')] },
  ]);
});

test('ouvrir un enregistreur enregistré ou saisi', async () => {
  invoke.mockReset().mockResolvedValue({ info: {}, channels: [] });
  await openRecorder({ id: 'r1' });
  expect(invoke).toHaveBeenLastCalledWith('cmd_nvr_open', { id: 'r1', direct: null });
  await openRecorder({ direct: { address: ' 10.0.0.5 ', https: false, login: 'admin', password: 'pw' } });
  expect(invoke).toHaveBeenLastCalledWith('cmd_nvr_open', {
    id: null, direct: { address: '10.0.0.5', https: false, login: 'admin', password: 'pw' },
  });
});

test('le suivi répartit images et échecs par canal', async () => {
  invoke.mockReset();
  let channel: { onmessage: (m: unknown) => void } | null = null;
  invoke.mockImplementation((_cmd: string, args: { onFrame: typeof channel }) => {
    channel = args.onFrame;
    return Promise.resolve();
  });
  const frames: [number, boolean][] = [];
  const failures: [number, string][] = [];
  const pauses: number[] = [];
  await watchRecorder(2, (ch, _jpeg, direct) => frames.push([ch, direct]), (ch, code) => failures.push([ch, code]), (s) => pauses.push(s));
  expect(invoke).toHaveBeenLastCalledWith('cmd_nvr_watch', expect.objectContaining({ focus: 2 }));
  channel!.onmessage(new Uint8Array([0, 0, 0, 2, 0, 0xff, 0xd8]).buffer);
  channel!.onmessage(new Uint8Array([0, 0, 0, 3, 1, 0xff, 0xd8]).buffer);
  channel!.onmessage({ channel: 4, error: 'no_picture' });
  channel!.onmessage({ paused: 60 });
  expect(frames).toEqual([[2, false], [3, true]]);
  expect(failures).toEqual([[4, 'no_picture']]);
  expect(pauses).toEqual([60]);
});

test('une image par canal : la nouvelle URL révoque l’ancienne', () => {
  const revoked: string[] = [];
  let n = 0;
  const shown: Record<number, string> = {};
  const t = new TileImages((ch, url) => (url ? (shown[ch] = url) : delete shown[ch]), () => `blob:${++n}`, (u) => revoked.push(u));
  t.push(1, new ArrayBuffer(1));
  t.push(2, new ArrayBuffer(1));
  t.push(1, new ArrayBuffer(1));
  expect(shown).toEqual({ 1: 'blob:3', 2: 'blob:2' });
  expect(revoked).toEqual(['blob:1']);
  t.clear();
  expect(revoked.sort()).toEqual(['blob:1', 'blob:2', 'blob:3']);
  expect(shown).toEqual({});
});

test('la marque s’affiche sous son nom ; seul Hikvision a été essayé sur du vrai matériel', () => {
  expect((['hikvision', 'dahua', 'uniview', 'onvif'] as const).map(brandName)).toEqual(['Hikvision', 'Dahua', 'Uniview', 'ONVIF']);
  expect(untested('hikvision')).toBe(false);
  for (const b of ['dahua', 'uniview', 'onvif'] as const) expect(untested(b)).toBe(true);
  // Pas encore détectée : rien à dire.
  expect(untested(null)).toBe(false);
  expect(untested(undefined)).toBe(false);
});

test('« Tester » envoie la ligne telle que saisie ; un mot de passe inchangé reste côté Rust', async () => {
  invoke.mockReset().mockResolvedValue({ brand: 'dahua', info: {}, channels: 2, image: 'AA==', image_error: null });
  const row = { id: 'r1', name: 'NVR', address: ' 10.0.0.5 ', https: false, login: ' admin ', password: 'old', prefilled: 'old' };
  await testRecorder(row);
  expect(invoke).toHaveBeenLastCalledWith('cmd_nvr_test', { id: 'r1', address: '10.0.0.5', https: false, login: 'admin', password: null });
  await testRecorder({ ...row, password: 'neuf' });
  expect(invoke).toHaveBeenLastCalledWith('cmd_nvr_test', { id: 'r1', address: '10.0.0.5', https: false, login: 'admin', password: 'neuf' });
  // Ligne neuve : son mot de passe saisi.
  await testRecorder({ ...row, id: null, password: 'pw', prefilled: '' });
  expect(invoke).toHaveBeenLastCalledWith('cmd_nvr_test', { id: null, address: '10.0.0.5', https: false, login: 'admin', password: 'pw' });
  expect(jpegSrc('AA==')).toBe('data:image/jpeg;base64,AA==');
});

test('« Tester » n’est possible qu’avec adresse, identifiant et mot de passe (saisi ou rangé)', () => {
  const row = { id: null, name: '', address: '10.0.0.5', https: false, login: 'admin', password: 'pw', prefilled: '' };
  expect(canTest(row)).toBe(true);
  expect(canTest({ ...row, password: '' })).toBe(false);
  expect(canTest({ ...row, id: 'r1', password: '' })).toBe(true);
  expect(canTest({ ...row, address: ' ' })).toBe(false);
  expect(canTest({ ...row, login: '' })).toBe(false);
});
