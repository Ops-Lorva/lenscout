<script lang="ts">
  import { _ } from 'svelte-i18n';

  // Champ mot de passe avec son œil, masqué par défaut (comme la fiche d'un compte).
  let { id, value = $bindable(''), required = false, label = '', placeholder = '' }: { id: string; value?: string; required?: boolean; label?: string; placeholder?: string } = $props();
  let show = $state(false);
</script>

<span class="pw">
  <input {id} type={show ? 'text' : 'password'} bind:value {required} placeholder={placeholder || undefined} autocomplete="new-password" spellcheck="false" aria-label={label || undefined} />
  <button class="eye" type="button" onclick={() => (show = !show)} aria-label={$_(show ? 'nvr.hidePassword' : 'nvr.showPassword')} aria-pressed={show}>
    <svg viewBox="0 0 16 16" aria-hidden="true">
      <path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8z" />
      <circle cx="8" cy="8" r="2" />
      {#if show}<path d="M2.5 13.5l11-11" />{/if}
    </svg>
  </button>
</span>

<style>
  .pw { position: relative; display: block; }
  .pw input { width: 100%; padding-right: 30px; }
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
