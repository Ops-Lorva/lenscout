<script lang="ts">
  import { onMount } from 'svelte';
  import { _ } from 'svelte-i18n';
  import { errorKey } from '#lib/api/errors.ts';
  import { createRecorder, recorderAddress, recorderPassword, removeRecorder, updateRecorder, type Recorder } from '#lib/api/nvr.ts';
  import { recorderList, refreshRecorders } from '#lib/stores/recorders.ts';
  import { openNvr } from '#lib/stores/nav.ts';
  import PasswordInput from './PasswordInput.svelte';

  // Onglet NVR des Comptes : les enregistreurs, à côté des comptes de caméras.
  // Même gestes que la liste des comptes (fiche à droite, Supprimer en deux clics).
  const recorders = $derived<Recorder[]>($recorderList ?? []);
  let error = $state('');
  // `null` : pas de fiche ; `''` : création ; sinon l'id modifié.
  let editing = $state<string | null>(null);
  let name = $state('');
  let address = $state('');
  let https = $state(false);
  let login = $state('');
  let password = $state('');
  // Mot de passe prérempli en Modifier : sans changement, il n'est pas renvoyé.
  let prefilled = '';
  let confirming = $state('');

  const ready = $derived(address.trim() !== '' && login.trim() !== '' && (editing ? true : password !== ''));

  const fail = (e: unknown) => (error = `nvr.${errorKey(e)}`);

  async function refresh() {
    try {
      await refreshRecorders();
    } catch (e) {
      fail(e);
    }
  }

  /** Fiche vide (Ajouter) ou d'un enregistreur. */
  export function open(r: Recorder | null) {
    error = '';
    confirming = '';
    editing = r?.id ?? '';
    name = r?.name ?? '';
    address = r?.address ?? '';
    https = r?.https ?? false;
    login = r?.login ?? '';
    password = '';
    prefilled = '';
    if (r) void reveal(r.id);
  }

  async function reveal(id: string) {
    try {
      const p = await recorderPassword(id);
      if (editing !== id || password !== '') return;
      password = p;
      prefilled = p;
    } catch {
      // Champ vide : l'ancien mot de passe reste si on n'en saisit pas.
    }
  }

  function close() {
    editing = null;
    password = '';
    prefilled = '';
    error = '';
  }

  async function save() {
    error = '';
    const fields = { name, address, https, login };
    try {
      if (editing) await updateRecorder(editing, fields, password === '' || password === prefilled ? null : password);
      else await createRecorder(fields, password);
    } catch (e) {
      fail(e);
      return;
    } finally {
      password = '';
      prefilled = '';
    }
    close();
    await refresh();
  }

  async function remove(r: Recorder) {
    if (confirming !== r.id) {
      confirming = r.id;
      return;
    }
    confirming = '';
    error = '';
    try {
      await removeRecorder(r.id);
    } catch (e) {
      fail(e);
    }
    await refresh();
  }

  onMount(refresh);
</script>

{#if error && editing === null}<p class="err">{$_(error)}</p>{/if}

<div class="cols">
  <div class="list">
    <table>
      <thead>
        <tr>
          <th>{$_('nvr.col.name')}</th>
          <th style="width:190px">{$_('nvr.col.address')}</th>
          <th style="width:150px">{$_('nvr.col.login')}</th>
          <th style="width:110px">{$_('nvr.field.password')}</th>
          <th class="acts"></th>
        </tr>
      </thead>
      <tbody>
        {#each recorders as r (r.id)}
          <tr>
            <td class="grow" title={r.name}>{r.name}</td>
            <td class="m">{recorderAddress(r)}</td>
            <td>{r.login}</td>
            <td>••••••••</td>
            <td class="ra acts">
              <button class="mini" onclick={() => openNvr({ id: r.id })}>{$_('nvr.view')}</button>
              <button class="mini" onclick={() => open(r)}>{$_('nvr.edit')}</button>
              <button class="mini" class:danger={confirming === r.id} onclick={() => remove(r)}>
                {confirming === r.id ? $_('nvr.confirmRemove') : $_('nvr.remove')}
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if recorders.length === 0}<div class="none">{$_('nvr.none')}</div>{/if}
  </div>

  {#if editing !== null}
    <aside class="editpanel">
      <div class="phead"><h2>{editing ? (name.trim() || $_('nvr.edit')) : $_('nvr.add')}</h2></div>
      <form onsubmit={(e) => { e.preventDefault(); if (ready) void save(); }}>
        <div class="form">
          <label for="r-name">{$_('nvr.field.name')}</label>
          <input id="r-name" type="text" bind:value={name} autocomplete="off" />
          <label for="r-address">{$_('nvr.field.address')}</label>
          <input id="r-address" type="text" bind:value={address} placeholder="192.168.1.20" inputmode="decimal" autocomplete="off" spellcheck="false" />
          <span></span>
          <label class="check"><input type="checkbox" bind:checked={https} /> {$_('nvr.field.https')}</label>
          <label for="r-login">{$_('nvr.field.login')}</label>
          <input id="r-login" type="text" bind:value={login} autocomplete="off" />
          <label for="r-password">{$_('nvr.field.password')}</label>
          <PasswordInput id="r-password" bind:value={password} required={!editing} />
        </div>
        <div class="foot">
          <span class="sum" class:e={!!error}>{error ? $_(error) : ''}</span>
          <button class="btn" type="button" onclick={close}>{$_('nvr.cancel')}</button>
          <button class="btn def" type="submit" disabled={!ready}>{$_('nvr.save')}</button>
        </div>
      </form>
    </aside>
  {/if}
</div>

<style>
  .cols { display: flex; align-items: stretch; gap: 16px; padding: 0 24px; min-height: calc(100vh - 150px); }
  .list { flex: 1; min-width: 0; }
  .list table td:first-child, .list table th:first-child { padding-left: 0; }
  .list table td:last-child, .list table th:last-child { padding-right: 0; }
  .editpanel { flex: none; width: 360px; display: flex; flex-direction: column; padding: 16px; border: 1px solid var(--line); border-radius: 10px; background: var(--win); overflow: auto; }
  .phead h2 { margin: 0 0 14px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 16px; font-weight: 600; color: var(--text); }
  form { margin: 0; }
  .form .check { display: inline-flex; align-items: center; gap: 8px; color: var(--text-ink2); font-weight: 400; }
  .form .check input { width: auto; margin: 0; }
  .sum.e { color: var(--err); }
  .err { margin: 10px 24px 0; }
</style>
