<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { _ } from 'svelte-i18n';
  import { open as openFile, save as saveFile } from '@tauri-apps/plugin-dialog';
  import {
    accountFill, accountPassword, accountsStartup, createAccount, EXPORT_EXT, EXPORT_NAME, exportAccounts,
    importPlan, netIn, noticeKey, passwordRequired, passwordToSend, pcIpError, removeAccount, updateAccount,
    withExtension, type AccountEntry, type ImportPlan, type ImportSummary,
  } from '#lib/api/accounts.ts';
  import { errorKey } from '#lib/api/errors.ts';
  import {
    brandName, canTest, jpegSrc, recorderPassword, recorderRows, recordersToSend, testRecorder, untested, type RecorderRow, type Tested,
  } from '#lib/api/nvr.ts';
  import { accountList, refreshAccounts } from '#lib/stores/accounts.ts';
  import { clearStatusIf, openNvr, openSite, page, status, type Status } from '#lib/stores/nav.ts';
  import ImportSheet from './ImportSheet.svelte';
  import PasswordInput from './PasswordInput.svelte';

  // Liste partagée avec les sélecteurs des autres écrans.
  const accounts = $derived<AccountEntry[]>($accountList ?? []);
  let error = $state('');
  // Clé de l'erreur en cours : « Nom déjà utilisé » se place sous le champ Nom.
  let errorCode = $state('');
  // `null` : pas de feuille ; `''` : création ; sinon l'id du compte modifié.
  let editing = $state<string | null>(null);
  let name = $state('');
  let login = $state('');
  let password = $state('');
  // Masqué par défaut, remasqué à chaque ouverture et fermeture.
  let showPassword = $state(false);
  // Mot de passe prérempli en Modifier : sans changement, il n'est pas renvoyé.
  // Vidé à la fermeture de la fiche, comme le champ.
  let prefilled = '';
  let pcIp = $state('');
  let gateway = $state('');
  let exclusions = $state('');
  let confirming = $state('');
  let needPassword = $state(true);
  // Enregistreurs (NVR) du compte, dans l'accordéon de la fiche (fermé à l'ouverture).
  let recs = $state<RecorderRow[]>([]);
  let recsOpen = $state(false);
  // « Tester » par ligne (index) : en cours, résultat ou code d'erreur ; oublié quand la liste change.
  let checks = $state<Record<number, { busy: boolean; result: Tested | null; error: string }>>({});

  const nameError = $derived(errorCode === 'error.duplicate_name' ? error : '');
  // Masque manquant : vu dès la saisie, ou rendu par Rust (même clé).
  const pcIpKey = $derived(pcIpError(pcIp) || (errorCode === 'error.missing_mask' ? errorCode : ''));
  const pcIpMessage = $derived(pcIpKey ? $_(`accounts.${pcIpKey}`) : '');
  const otherError = $derived(nameError || errorCode === 'error.missing_mask' ? '' : error);
  // Enregistrer reste grisé tant qu'un champ obligatoire est vide ou que l'IP du PC n'a pas de masque.
  const recsReady = $derived(recs.every((r) => r.address.trim() !== '' && r.login.trim() !== '' && (r.id !== null || r.password !== '')));
  const ready = $derived(name.trim() !== '' && login.trim() !== '' && (!needPassword || password !== '') && !pcIpError(pcIp) && recsReady);

  // Import en cours : le fichier choisi et son plan (la feuille s'ouvre dessus).
  let importing = $state<{ path: string; plan: ImportPlan } | null>(null);
  // Message posé dans la barre d'état : retiré à la sortie de la page, sans toucher celui d'un autre écran.
  let ownStatus: Status | null = null;
  const say = (s: Status) => {
    ownStatus = s;
    status.set(s);
  };

  const filters = [{ name: 'LenScout', extensions: [EXPORT_EXT] }];

  async function doExport() {
    error = '';
    errorCode = '';
    try {
      const chosen = await saveFile({ defaultPath: EXPORT_NAME, filters });
      if (!chosen) return;
      const path = withExtension(chosen);
      const count = await exportAccounts(path);
      say({ text: { key: 'accounts.exported', values: { count } }, detail: { key: 'accounts.exportedIn', values: { path } } });
    } catch (e) {
      fail(e);
    }
  }

  async function doImport() {
    error = '';
    errorCode = '';
    try {
      const path = await openFile({ multiple: false, directory: false, filters });
      if (!path) return;
      importing = { path, plan: await importPlan(path) };
    } catch (e) {
      fail(e);
    }
  }

  async function imported(summary: ImportSummary) {
    importing = null;
    const count = summary.added + summary.replaced + summary.kept_both;
    say({ text: { key: count ? 'accounts.imported' : 'accounts.importedNone', values: { count } } });
    await refresh();
  }

  const fail = (e: unknown) => {
    errorCode = errorKey(e);
    error = `accounts.${errorCode}`;
  };

  // IP libres par compte, pour la colonne « Libres » du tableau.
  let fills = $state<Record<string, { free: number; almost: boolean }>>({});
  async function loadFills() {
    const entries = await Promise.all(
      accounts.map(async (a) => {
        try {
          const f = await accountFill(a.id);
          return [a.id, f ? { free: f.free, almost: f.almost_full } : null] as const;
        } catch {
          return [a.id, null] as const;
        }
      }),
    );
    fills = Object.fromEntries(entries.filter((e): e is [string, { free: number; almost: boolean }] => e[1] !== null));
  }

  async function refresh() {
    try {
      await refreshAccounts();
      await loadFills();
    } catch (e) {
      fail(e);
    }
  }

  function open(a: AccountEntry | null) {
    error = '';
    errorCode = '';
    confirming = '';
    editing = a?.id ?? '';
    needPassword = passwordRequired(a);
    name = a?.name ?? '';
    login = a?.login ?? '';
    password = '';
    prefilled = '';
    showPassword = false;
    pcIp = a?.pc_ip ?? '';
    gateway = a?.gateway ?? '';
    exclusions = a?.exclusions ?? '';
    recs = recorderRows(a?.recorders ?? []);
    recsOpen = false;
    checks = {};
    if (a?.has_secret) void reveal(a.id);
  }

  /** Accordéon ouvert : préremplit (masqués) les mots de passe des enregistreurs, comme celui du compte. */
  function revealRecorders() {
    const id = editing;
    for (const r of recs) {
      if (!r.id || r.prefilled !== '') continue;
      const row = r;
      void recorderPassword(row.id as string).then((p) => {
        if (editing !== id || row.password !== '' || !recs.includes(row)) return;
        row.password = p;
        row.prefilled = p;
      }).catch(() => {});
    }
  }

  const addRecorderRow = () =>
    recs.push({ id: null, name: '', address: '', https: false, login: '', password: '', prefilled: '' });

  function removeRecorderRow(i: number) {
    recs.splice(i, 1);
    checks = {};
  }

  /** Marque, identité et une image de la ligne telle que saisie ; Rust ménage l'enregistreur. */
  async function check(i: number) {
    const row = recs[i];
    const id = editing;
    checks[i] = { busy: true, result: null, error: '' };
    try {
      const result = await testRecorder(row);
      if (editing === id && recs[i] === row) checks[i] = { busy: false, result, error: '' };
    } catch (e) {
      if (editing === id && recs[i] === row) checks[i] = { busy: false, result: null, error: `nvr.${errorKey(e)}` };
    }
  }

  /** Préremplit le mot de passe (masqué) ; ignoré si la fiche a changé ou a été fermée entre-temps, ou déjà saisi. */
  async function reveal(id: string) {
    try {
      const p = await accountPassword(id);
      if (editing !== id || password !== '' || !p) return;
      password = p;
      prefilled = p;
    } catch {
      // Champ vide : on peut toujours ressaisir, ou garder l'actuel.
    }
  }

  function close() {
    editing = null;
    password = '';
    prefilled = '';
    recs = [];
    checks = {};
    showPassword = false;
    error = '';
    errorCode = '';
  }

  async function save() {
    error = '';
    errorCode = '';
    try {
      const net = netIn(pcIp, gateway, exclusions);
      const list = recordersToSend(recs);
      if (editing) await updateAccount(editing, name, login, passwordToSend(password, prefilled), net, list);
      else await createAccount(name, login, password, net, list);
    } catch (e) {
      fail(e);
      return;
    } finally {
      // Le mot de passe ne reste pas dans le champ, succès ou non (ceux des
      // enregistreurs non plus : ils seront relus à la prochaine ouverture).
      password = '';
      prefilled = '';
      for (const r of recs) r.password = r.prefilled = '';
      recsOpen = false;
    }
    close();
    await refresh();
  }

  async function remove(a: AccountEntry) {
    if (confirming !== a.id) {
      confirming = a.id;
      return;
    }
    confirming = '';
    error = '';
    errorCode = '';
    try {
      await removeAccount(a.id);
    } catch (e) {
      fail(e);
    }
    await refresh();
  }

  // Retour sur l'onglet : la colonne « Libres » suit ce que Site a changé
  // (relevé, IP réservée ou libérée).
  $effect(() => {
    if ($page === 'accounts') untrack(() => void loadFills());
  });

  // Onglet quitté (il reste monté) : son message quitte la barre d'état.
  $effect(() => {
    if ($page !== 'accounts') clearStatusIf(ownStatus);
  });
  onMount(() => () => clearStatusIf(ownStatus));

  onMount(async () => {
    try {
      const key = noticeKey(await accountsStartup());
      if (key) {
        errorCode = key;
        error = `accounts.${key}`;
      }
    } catch {}
    await refresh();
  });
</script>

<div class="tools bar">
  <span class="title">{$_('common.nav.accounts')}</span>
  <button class="btn" onclick={doImport}>{$_('accounts.import')}</button>
  <button class="btn" onclick={doExport} disabled={accounts.length === 0}>{$_('accounts.export')}</button>
  <button class="btn def" onclick={() => open(null)}>{$_('accounts.add')}</button>
</div>

{#if error && editing === null}<p class="err">{$_(error)}</p>{/if}

<div class="cols">
  <div class="list">
<table>
  <thead>
    <tr>
      <th>{$_('accounts.col.name')}</th>
      <th style="width:150px">{$_('accounts.col.login')}</th>
      <th style="width:150px">{$_('accounts.field.pc_ip')}</th>
      <th style="width:96px">{$_('accounts.col.free')}</th>
      <th style="width:110px">{$_('accounts.field.password')}</th>
      <th class="acts"></th>
    </tr>
  </thead>
  <tbody>
    {#each accounts as a (a.id)}
      <tr>
        <td class="grow" title={a.name}>{a.name}</td>
        <td>{a.login}</td>
        <td class="m">{a.pc_ip ?? ''}</td>
        <td class="m" class:warn={fills[a.id]?.almost}>{fills[a.id] ? fills[a.id].free : '—'}</td>
        <td>{#if a.has_secret}••••••••{:else}<span class="warn">{$_('accounts.resecret')}</span>{/if}</td>
        <td class="ra acts">
          <button class="mini" onclick={() => open(a)}>{$_('accounts.edit')}</button>
          <button class="mini" class:danger={confirming === a.id} onclick={() => remove(a)}>
            {confirming === a.id ? $_('accounts.confirmRemove') : $_('accounts.remove')}
          </button>
        </td>
      </tr>
    {/each}
  </tbody>
</table>
{#if accounts.length === 0}<div class="none">{$_('accounts.none')}</div>{/if}
  </div>

  {#if editing !== null}
    <aside class="editpanel">
      <!-- Le réseau du compte (occupation, relevé, inventaire) vit dans l'onglet Site. -->
      <div class="phead">
        <h2>{editing ? (name.trim() || $_('accounts.edit')) : $_('accounts.add')}</h2>
        {#if editing}<button class="mini" type="button" onclick={() => { if (editing) openSite(editing); }}>{$_('accounts.viewSite')}</button>{/if}
      </div>
    <form onsubmit={(e) => { e.preventDefault(); if (ready) void save(); }}>
      <div class="form">
        <label for="a-name">{$_('accounts.field.name')}</label>
        <input id="a-name" type="text" bind:value={name} autocomplete="off" aria-invalid={nameError ? 'true' : undefined} />
        {#if nameError}<span class="note bad">{$_(nameError)}</span>{/if}
        <label for="a-login">{$_('accounts.field.login')}</label>
        <input id="a-login" type="text" bind:value={login} autocomplete="off" />
        <label for="a-password">{$_('accounts.field.password')}</label>
        <span class="pw">
          <input id="a-password" type={showPassword ? 'text' : 'password'} bind:value={password} required={needPassword} autocomplete="new-password" spellcheck="false" />
          <button class="eye" type="button" onclick={() => (showPassword = !showPassword)}
            aria-label={$_(showPassword ? 'accounts.hidePassword' : 'accounts.showPassword')} aria-pressed={showPassword}>
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8z" />
              <circle cx="8" cy="8" r="2" />
              {#if showPassword}<path d="M2.5 13.5l11-11" />{/if}
            </svg>
          </button>
        </span>
        <label for="a-pcip">{$_('accounts.field.pc_ip')}</label>
        <input id="a-pcip" type="text" bind:value={pcIp} oninput={() => { if (errorCode === 'error.missing_mask') { error = ''; errorCode = ''; } }}
          placeholder="192.168.1.250/24" inputmode="decimal" autocomplete="off" spellcheck="false"
          aria-invalid={pcIpMessage ? 'true' : undefined} aria-describedby={pcIpMessage ? 'a-pcip-err' : undefined} />
        {#if pcIpMessage}<span class="note bad" id="a-pcip-err">{pcIpMessage}</span>{/if}
        <label for="a-gw">{$_('accounts.field.gateway')}</label>
        <input id="a-gw" type="text" bind:value={gateway} placeholder="192.168.1.1" inputmode="decimal" autocomplete="off" spellcheck="false" />
        <label for="a-excl">{$_('accounts.field.exclusions')}</label>
        <input id="a-excl" class="m" type="text" bind:value={exclusions} placeholder="192.168.1.2-192.168.1.9, 192.168.1.100" autocomplete="off" spellcheck="false" />
      </div>
      <details class="nvr" bind:open={recsOpen} ontoggle={(e) => { if (e.currentTarget.open) revealRecorders(); }}>
        <summary>
          <svg class="chev" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 4l4 4-4 4" /></svg>
          <span>{$_('nvr.badge')}</span><span class="count">{recs.length}</span>
        </summary>
        {#each recs as r, i (r)}
          <div class="form rec">
            <label for="r{i}-name">{$_('nvr.field.name')}</label>
            <input id="r{i}-name" type="text" bind:value={r.name} placeholder={r.address.trim()} autocomplete="off" />
            <label for="r{i}-addr">{$_('nvr.field.address')}</label>
            <span class="addr">
              <input id="r{i}-addr" type="text" bind:value={r.address} placeholder="192.168.1.20" autocomplete="off" spellcheck="false" />
              <label class="check"><input type="checkbox" bind:checked={r.https} />{$_('nvr.field.https')}</label>
            </span>
            <label for="r{i}-login">{$_('nvr.field.login')}</label>
            <input id="r{i}-login" type="text" bind:value={r.login} autocomplete="off" spellcheck="false" />
            <label for="r{i}-pw">{$_('nvr.field.password')}</label>
            <PasswordInput id="r{i}-pw" bind:value={r.password} required={r.id === null} />
            {#if checks[i] && !checks[i].busy}
              {@const c = checks[i]}
              <span class="full tested">
                {#if c.result}
                  {#if c.result.image}<img src={jpegSrc(c.result.image)} alt={$_('nvr.image')} />{/if}
                  {@const ident = [brandName(c.result.brand), c.result.info.model].filter(Boolean).join(' ')}
                  <span class="who">
                    <span class="name" title={ident}>{ident}</span>
                    {#if untested(c.result.brand)}<span class="dim-t">{$_('nvr.untested')}</span>{/if}
                    {#if c.result.image_error}<span class="bad">{$_(`nvr.error.${c.result.image_error}`)}</span>{/if}
                  </span>
                {:else}<span class="bad">{$_(c.error)}</span>{/if}
              </span>
            {/if}
            <span class="full racts">
              <button class="mini" type="button" onclick={() => check(i)} disabled={!canTest(r) || checks[i]?.busy}>
                {#if checks[i]?.busy}<span class="spin"></span>{/if}{$_('nvr.test')}
              </button>
              {#if r.id}<button class="mini" type="button" onclick={() => { if (r.id) openNvr({ id: r.id }); }}>{$_('nvr.seeCameras')}</button>{/if}
              <button class="mini" type="button" onclick={() => removeRecorderRow(i)}>{$_('nvr.remove')}</button>
            </span>
          </div>
        {/each}
        <button class="mini" type="button" onclick={addRecorderRow}>{$_('nvr.add')}</button>
      </details>
      <div class="foot">
        <span class="sum" class:e={!!otherError}>{otherError ? $_(otherError) : ''}</span>
        <button class="btn" type="button" onclick={close}>{$_('accounts.cancel')}</button>
        <button class="btn def" type="submit" disabled={!ready}>{$_('accounts.save')}</button>
      </div>
    </form>
    </aside>
  {/if}
</div>

{#if importing}
  <ImportSheet path={importing.path} plan={importing.plan} existing={accounts.map((a) => a.name)} onClose={() => (importing = null)} onDone={imported} />
{/if}

<style>
  /* Le tableau à gauche, le panneau d'édition ancré à droite (comme la maquette). */
  /* Le panneau prend toute la hauteur disponible, le tableau à côté. */
  .cols { display: flex; align-items: stretch; gap: 16px; padding: 0 24px; min-height: calc(100vh - 150px); }
  .list { flex: 1; min-width: 0; }
  /* Le tableau garde ses gouttières via le conteneur, pas via .page. */
  .list table td:first-child, .list table th:first-child { padding-left: 0; }
  .list table td:last-child, .list table th:last-child { padding-right: 0; }
  .editpanel { flex: none; width: 360px; display: flex; flex-direction: column; padding: 16px; border: 1px solid var(--line); border-radius: 10px; background: var(--win); overflow: auto; }
  .editpanel .phead { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 0 0 14px; }
  .editpanel .phead h2 { margin: 0; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 16px; font-weight: 600; color: var(--text); }
  form { margin: 0; }
  /* Boutons groupés à côté du titre : ils ne suivent pas le bord de la fenêtre. */
  .tools .title { flex: none; margin-right: 6px; }
  /* Accordéon NVR sous les champs du compte : un bloc par enregistreur. */
  .nvr { margin-top: 14px; border-top: 1px solid var(--line); padding-top: 10px; }
  .nvr summary { display: flex; align-items: center; gap: 8px; cursor: pointer; color: var(--text-2); font-weight: 500; }
  .nvr summary::-webkit-details-marker { display: none; }
  .nvr .chev { width: 12px; height: 12px; fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; transition: transform .15s; }
  .nvr[open] .chev { transform: rotate(90deg); }
  .nvr summary .count { color: var(--text-2); font-weight: 400; font-variant-numeric: tabular-nums; }
  .nvr .rec { margin: 10px 0; padding-bottom: 10px; border-bottom: 1px solid var(--line); }
  .nvr .addr { display: flex; align-items: center; gap: 8px; }
  .nvr .addr input[type='text'] { flex: 1; min-width: 0; }
  .nvr .check { display: inline-flex; align-items: center; gap: 4px; flex: none; }
  .nvr .check input { width: auto; margin: 0; }
  .nvr .racts { display: flex; justify-content: flex-end; gap: 4px; }
  /* Résultat de « Tester » : une vignette et l'identité, sur une ligne. */
  .nvr .tested { display: flex; align-items: center; gap: 10px; font-size: 12px; color: var(--text-ink2); }
  .nvr .tested img { flex: none; width: 88px; aspect-ratio: 11 / 9; object-fit: contain; background: #000; border-radius: 4px; }
  /* Marque + modèle sur une ligne, sans césure au tiret ; la mention dessous. */
  .nvr .tested .who { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .nvr .tested .name { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .nvr .tested .dim-t { font-size: 11px; }
  .nvr .tested .bad { color: var(--err); }
  /* Œil du mot de passe, dans le champ à droite. */
  .pw { position: relative; display: block; }
  .pw input { padding-right: 30px; }
  .eye {
    position: absolute; right: 3px; top: 50%; transform: translateY(-50%);
    width: 24px; height: 22px; padding: 0; border: 0; border-radius: 5px;
    background: transparent; color: var(--text-2); cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
  }
  .eye:hover { color: var(--text); }
  .eye:focus-visible { outline: 2px solid var(--act); outline-offset: 1px; }
  .eye svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.3; stroke-linecap: round; stroke-linejoin: round; }
</style>
