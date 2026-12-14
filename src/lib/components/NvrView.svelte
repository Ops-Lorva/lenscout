<script lang="ts">
  import { onDestroy, onMount, untrack } from 'svelte';
  import { _ } from 'svelte-i18n';
  import { errorKey } from '#lib/api/errors.ts';
  import {
    addRecorder, brandName, channelLabel, closeRecorder, gridColumns, openRecorder, recorderChoices, relaunchAfter, stopWatch, tileState,
    TileImages, untested, watchRecorder, type Direct, type Listing, type NvrChannel,
  } from '#lib/api/nvr.ts';
  import { accountList, ensureAccounts, refreshAccounts } from '#lib/stores/accounts.ts';
  import { clearStatusIf, nvrRequest, status, type Status } from '#lib/stores/nav.ts';
  import PasswordInput from './PasswordInput.svelte';

  // Onglet NVR du Cadrage : la mosaïque des canaux d'un enregistreur, en
  // images fixes que Rust va chercher (rythme et ménagement : nvr.rs). Rien
  // ne part tant que l'onglet n'est pas visible, et tout s'arrête dès qu'il
  // se cache ou que la fenêtre passe en arrière-plan.
  let { active }: { active: boolean } = $props();

  // Les enregistreurs sont rangés dans les comptes : le sélecteur les groupe par compte.
  const accounts = $derived($accountList ?? []);
  const groups = $derived(recorderChoices(accounts));
  const recorders = $derived(groups.flatMap((g) => g.recorders));
  // Id d'un enregistreur enregistré, ou `''` : adresse saisie.
  let choice = $state('');
  let address = $state('');
  let https = $state(false);
  let login = $state('');
  let password = $state('');

  let listing = $state<Listing | null>(null);
  // Saisie qui a ouvert la session (pour « Enregistrer ce NVR ») ; vidée à l'enregistrement.
  let typed = $state<Direct | null>(null);
  // « Enregistrer ce NVR » : `null` tant qu'on n'a pas cliqué, sinon le compte choisi.
  let keepIn = $state<string | null>(null);
  // Compte proposé (celui du site d'où l'on vient), sinon le premier.
  let proposed = '';
  let opening = $state(false);
  let error = $state('');
  // Refus (ou autre erreur finale) : plus de rafraîchissement jusqu'à la prochaine ouverture.
  let halted = $state(false);
  let focus = $state<number | null>(null);
  let images = $state<Record<number, string>>({});
  let failures = $state<Record<number, string>>({});
  // Canaux dont la dernière image vient de la caméra (repli de Rust : nvr.rs).
  let direct = $state<Record<number, boolean>>({});
  // Disjoncteur ouvert côté Rust (l'enregistreur ne répondait plus) : rien ne
  // part avant cette heure ; les vignettes gardent leur dernière image.
  let pausedUntil = $state<number | null>(null);
  let now = $state(Date.now());
  const pauseLeft = $derived(pausedUntil === null ? 0 : Math.max(0, Math.ceil((pausedUntil - now) / 1000)));
  $effect(() => {
    if (pausedUntil === null) return;
    const t = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(t);
  });

  const tiles = new TileImages((ch, url) => {
    if (url) images[ch] = url;
    else delete images[ch];
  });

  let pageVisible = $state(typeof document === 'undefined' || document.visibilityState === 'visible');
  const onVisibility = () => (pageVisible = document.visibilityState === 'visible');

  const channels = $derived(listing?.channels ?? []);
  const focused = $derived(channels.find((c) => c.id === focus) ?? null);
  const cols = $derived(gridColumns(channels.length));
  const rows = $derived(Math.max(1, Math.ceil(channels.length / cols)));
  const live = $derived(active && pageVisible && listing !== null && !halted);
  const canOpen = $derived(!opening && (choice !== '' || (address.trim() !== '' && login.trim() !== '' && password !== '')));

  // Une génération par démarrage : un suivi remplacé ne touche plus à l'état.
  let generation = 0;

  function run(f: number | null) {
    const mine = ++generation;
    watchRecorder(
      f,
      (ch, jpeg, fromCamera) => {
        if (mine !== generation) return;
        pausedUntil = null;
        tiles.push(ch, jpeg);
        if (failures[ch]) delete failures[ch];
        if (fromCamera) direct[ch] = true;
        else if (direct[ch]) delete direct[ch];
      },
      (ch, code) => {
        if (mine !== generation) return;
        pausedUntil = null;
        failures[ch] = code;
      },
      (seconds) => {
        if (mine !== generation) return;
        now = Date.now();
        pausedUntil = now + seconds * 1000;
      },
    ).catch((e) => {
      if (mine !== generation) return;
      error = `nvr.${errorKey(e)}`;
      // Un refus ne se relance jamais : chaque essai compte pour le verrou de l'enregistreur.
      if (!relaunchAfter(e)) halted = true;
    });
  }

  function halt() {
    generation++;
    void stopWatch().catch(() => {});
  }

  $effect(() => {
    const want = live;
    const f = focus;
    untrack(() => (want ? run(f) : halt()));
  });

  async function open(target: { id: string } | { direct: Direct }) {
    halt();
    opening = true;
    error = '';
    halted = false;
    focus = null;
    listing = null;
    failures = {};
    direct = {};
    pausedUntil = null;
    tiles.clear();
    try {
      listing = await openRecorder(target);
      typed = 'direct' in target ? target.direct : null;
      keepIn = null;
    } catch (e) {
      error = `nvr.${errorKey(e)}`;
    } finally {
      opening = false;
      // Le mot de passe saisi ne reste pas dans le champ.
      password = '';
    }
  }

  function openChosen() {
    if (choice) void open({ id: choice });
    else void open({ direct: { address, https, login, password } });
  }

  function pick(id: string) {
    choice = id;
    if (id) void open({ id });
  }

  // Message posé dans la barre d'état : retiré quand l'onglet se cache.
  let ownStatus: Status | null = null;
  $effect(() => {
    if (!active) untrack(() => clearStatusIf(ownStatus));
  });

  function askAccount() {
    keepIn = accounts.some((a) => a.id === proposed) ? proposed : (accounts[0]?.id ?? '');
  }

  async function keep() {
    if (!typed || !keepIn) return;
    try {
      const r = await addRecorder(keepIn, typed);
      typed = null;
      keepIn = null;
      await refreshAccounts();
      choice = r.id;
      ownStatus = { text: { key: 'nvr.kept' }, tone: 'ok' };
      status.set(ownStatus);
    } catch (e) {
      // Refus du carnet des comptes (nom pris, fichier) : ses propres messages.
      error = `accounts.${errorKey(e)}`;
    }
  }

  function zoom(c: NvrChannel) {
    if (c.online !== false) focus = c.id;
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape' && focus !== null && active) focus = null;
  }

  // Demande venue de la fiche d'un compte (« Voir les caméras ») ou d'un NVR du relevé ou du scan.
  $effect(() => {
    const req = $nvrRequest;
    if (!req) return;
    untrack(() => {
      nvrRequest.set(null);
      void ensureAccounts().then(() => {
        proposed = 'account' in req ? (req.account ?? '') : '';
        // Adresse déjà enregistrée : celle du compte proposé d'abord.
        const own = groups.find((g) => g.account === proposed)?.recorders ?? [];
        const known = 'id' in req
          ? recorders.find((r) => r.id === req.id)
          : (own.find((r) => r.address === req.address) ?? recorders.find((r) => r.address === req.address));
        if (known) return pick(known.id);
        if ('address' in req) {
          choice = '';
          address = req.address;
        }
      });
    });
  });

  onMount(() => {
    document.addEventListener('visibilitychange', onVisibility);
    void ensureAccounts().then(() => {
      if (!choice && !address && recorders.length) choice = recorders[0].id;
    }).catch(() => {});
  });

  onDestroy(() => {
    document.removeEventListener('visibilitychange', onVisibility);
    generation++;
    clearStatusIf(ownStatus);
    tiles.clear();
    void closeRecorder().catch(() => {});
  });
</script>

<svelte:window onkeydown={onKey} />

<div class="tools selbar">
  <select value={choice} onchange={(e) => pick(e.currentTarget.value)} aria-label={$_('nvr.picker')}>
    {#each groups as g (g.account)}
      <optgroup label={g.label}>
        {#each g.recorders as r (r.id)}<option value={r.id}>{g.label} — {r.name}</option>{/each}
      </optgroup>
    {/each}
    <option value="">{$_('nvr.typed')}</option>
  </select>
  {#if choice === ''}
    <form class="direct" onsubmit={(e) => { e.preventDefault(); if (canOpen) openChosen(); }}>
      <input type="text" bind:value={address} placeholder="192.168.1.20" aria-label={$_('nvr.field.address')} inputmode="decimal" autocomplete="off" spellcheck="false" />
      <label class="check"><input type="checkbox" bind:checked={https} />{$_('nvr.field.https')}</label>
      <input type="text" bind:value={login} placeholder={$_('nvr.field.login')} aria-label={$_('nvr.field.login')} autocomplete="off" spellcheck="false" />
      <span class="pwd"><PasswordInput id="nvr-direct-password" bind:value={password} label={$_('nvr.field.password')} placeholder={$_('nvr.field.password')} /></span>
      <button class="btn def" type="submit" disabled={!canOpen}>{#if opening}<span class="spin"></span>{/if}{$_('nvr.open')}</button>
    </form>
  {:else}
    <!-- « Actualiser » ne contourne pas la pause (Rust la refuse aussi). -->
    <button class="btn" onclick={openChosen} disabled={!canOpen || pausedUntil !== null}>{#if opening}<span class="spin"></span>{/if}{listing ? $_('nvr.refresh') : $_('nvr.open')}</button>
  {/if}
  {#if listing}
    <span class="info">
      <span>{brandName(listing.brand)}{#if untested(listing.brand)}<span class="untested">{$_('nvr.untested')}</span>{/if}</span>
      {#if listing.info.model}<b>{listing.info.model}</b>{/if}
      {#if listing.info.firmware}<span class="m">{listing.info.firmware}</span>{/if}
      <span>{$_('nvr.channels', { values: { count: channels.length } })}</span>
      {#if pausedUntil !== null}<span class="pause">{$_('nvr.paused', { values: { s: pauseLeft } })}</span>{/if}
    </span>
    {#if typed && keepIn === null}
      <button class="btn" onclick={askAccount} disabled={accounts.length === 0}>{$_('nvr.keep')}</button>
    {:else if typed}
      <form class="direct" onsubmit={(e) => { e.preventDefault(); void keep(); }}>
        <select bind:value={keepIn} aria-label={$_('nvr.account')}>
          {#each accounts as a (a.id)}<option value={a.id}>{a.name}</option>{/each}
        </select>
        <button class="btn def" type="submit" disabled={!keepIn}>{$_('nvr.save')}</button>
        <button class="btn" type="button" onclick={() => (keepIn = null)}>{$_('nvr.cancel')}</button>
      </form>
    {/if}
  {/if}
  {#if focused}
    <span class="sp"></span>
    <button class="btn" onclick={() => (focus = null)}>{$_('nvr.back')}</button>
  {/if}
</div>

{#if error}<p class="err">{$_(error)}</p>{/if}

{#if !listing}
  <div class="none">{$_('nvr.closed')}</div>
{:else if channels.length === 0}
  <div class="none">{$_('nvr.noChannels')}</div>
{:else if focused}
  {@const l = channelLabel(focused)}
  {@const t = tileState(focused, failures[focused.id], direct[focused.id])}
  <div class="stage">
    <figure class="big">
      <div class="pic">{#if images[focused.id]}<img src={images[focused.id]} alt={$_('nvr.image')} />{/if}</div>
      <figcaption>
        <span class="dot {t.dot}"></span>
        {$_(l.key, { values: l.values })}
        {#if t.note}<span class="note" class:off={t.dot === 'off'}>{$_(t.note)}</span>{/if}
        {#if t.mark}<span class="mark">{$_(t.mark)}</span>{/if}
      </figcaption>
    </figure>
  </div>
{:else}
  <div class="stage">
    <div class="grid" style:--cols={cols} style:--rows={rows}>
      {#each channels as c (c.id)}
        {@const l = channelLabel(c)}
        {@const t = tileState(c, failures[c.id], direct[c.id])}
        <button class="tile" class:off={c.online === false} disabled={c.online === false} onclick={() => zoom(c)}
          title={$_(l.key, { values: l.values })}>
          <span class="pic">{#if images[c.id]}<img src={images[c.id]} alt={$_('nvr.image')} />{/if}</span>
          <span class="cap">
            <span class="dot {t.dot}"></span>
            <span class="name">{$_(l.key, { values: l.values })}</span>
            {#if t.note}<span class="note" class:off={t.dot === 'off'}>{$_(t.note)}</span>{/if}
            {#if t.mark}<span class="mark">{$_(t.mark)}</span>{/if}
          </span>
        </button>
      {/each}
    </div>
  </div>
{/if}

<style>
  .selbar select { width: auto; min-width: 12rem; }
  .direct { display: inline-flex; align-items: center; gap: 8px; margin: 0; flex-wrap: wrap; }
  .direct input[type='text'] { width: 11rem; }
  .direct .pwd { width: 11rem; }
  .check { display: inline-flex; align-items: center; gap: 6px; color: var(--text-ink2); font-size: 14px; }
  .check input { margin: 0; }
  .info { display: inline-flex; align-items: baseline; gap: 10px; color: var(--text-2); font-size: 13px; }
  .info b { color: var(--text); font-weight: 500; }
  .info .m { color: var(--cool); }
  /* Marque d'après sa documentation seulement : mention discrète. */
  .info .untested { margin-left: 6px; font-size: 11px; color: var(--text-2); }
  .err { margin: 10px 24px 0; }
  /* La mosaïque tient dans la zone : largeur bornée par la hauteur via le ratio des images (704x576). */
  .stage { flex: 1; min-height: 0; display: flex; align-items: center; justify-content: center; padding: 16px 24px 24px; container-type: size; }
  /* Légende sous l'image, jamais dessus : l'incrustation de l'enregistreur (date, nom) reste lisible. */
  .grid {
    --cap: 26px;
    display: grid; grid-template-columns: repeat(var(--cols), 1fr); gap: 6px;
    width: min(100cqw, calc((100cqh - var(--rows) * (var(--cap) + 6px)) * var(--cols) * 11 / (var(--rows) * 9)));
  }
  .tile {
    display: flex; flex-direction: column; padding: 0; border: 1px solid var(--line); border-radius: 6px; overflow: hidden;
    background: var(--win); cursor: zoom-in; font: inherit; color: inherit;
  }
  .pic { display: block; aspect-ratio: 11 / 9; background: var(--view); }
  .tile:hover:not([disabled]) { border-color: var(--line-2); }
  .tile:focus-visible { outline: 2px solid var(--act); outline-offset: 1px; }
  .tile.off { cursor: default; opacity: .7; }
  .pic img { display: block; width: 100%; height: 100%; object-fit: contain; background: #000; }
  .cap, figcaption {
    display: flex; align-items: center; gap: 6px; height: var(--cap, 26px); padding: 0 8px;
    color: var(--text-ink2); font-size: 12px; text-align: left;
  }
  .cap .name { flex: 1 1 auto; min-width: 9ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  /* Image impossible : canal en ligne, mention orangée ; hors ligne (dit par l'enregistreur) : grisé, pastille creuse. */
  .note { margin-left: auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--warn); }
  .note.off { color: var(--text-2); }
  /* Image prise sur la caméra : marque discrète, sans couleur d'alerte. */
  .mark { margin-left: auto; white-space: nowrap; color: var(--text-2); font-size: 11px; }
  .info .pause { color: var(--warn); }
  .dot { flex: none; width: 8px; height: 8px; border-radius: 50%; background: var(--line-2); }
  .dot.on { background: var(--ok); }
  .dot.off { background: transparent; box-shadow: inset 0 0 0 1.5px var(--text-2); }
  .big { margin: 0; width: min(100cqw, calc((100cqh - 34px) * 11 / 9)); border: 1px solid var(--line); border-radius: 6px; overflow: hidden; background: var(--win); }
  .big figcaption { --cap: 34px; font-size: 14px; padding: 0 10px; }
</style>
