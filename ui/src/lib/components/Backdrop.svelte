<script lang="ts">
  // The background: faint characters drifting down behind the glass. One tile
  // of them is drawn once; CSS then moves it a row at a time (`steps`), so the
  // compositor does the motion and the glass above is re-blurred only twice a
  // second. Reduced motion and a minimised window stop it (app.css).
  import { onMount } from 'svelte';

  const CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const CELL_W = 8;
  const CELL_H = 14;
  const COLS = 64;
  const ROWS = 48;

  let tile = $state<string | null>(null);

  onMount(() => {
    // shortcut: drawn at the screen scale the app opened with; a later change of scale only softens it.
    const dpr = window.devicePixelRatio || 1;
    const canvas = document.createElement('canvas');
    canvas.width = Math.round(COLS * CELL_W * dpr);
    canvas.height = Math.round(ROWS * CELL_H * dpr);
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.scale(dpr, dpr);
    ctx.font = "12px ui-monospace, 'Cascadia Mono', Consolas, monospace";
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    for (let row = 0; row < ROWS; row++) {
      for (let col = 0; col < COLS; col++) {
        if (Math.random() < 0.45) continue;
        const alpha = 0.05 + Math.random() ** 3 * 0.3;
        ctx.fillStyle = `rgb(78 140 165 / ${alpha.toFixed(3)})`;
        ctx.fillText(CHARS[(Math.random() * CHARS.length) | 0]!, col * CELL_W + CELL_W / 2, row * CELL_H + CELL_H / 2);
      }
    }
    tile = canvas.toDataURL();
  });
</script>

<div class="backdrop" aria-hidden="true">
  {#if tile}
    <div class="rain" style:background-image="url({tile})"></div>
  {/if}
  <div class="vignette"></div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 0;
    pointer-events: none;
    overflow: hidden;
    background:
      radial-gradient(ellipse at 66% 40%, #0b1c2a 0%, transparent 60%),
      radial-gradient(ellipse at 15% 85%, rgb(63 127 208 / 0.08) 0%, transparent 50%),
      var(--ink-950);
  }
  /* One tile taller than the window, so moving down a whole tile loops seamlessly:
     48 rows of 14 px = 672 px, one row every half second. */
  .rain {
    position: absolute;
    top: -672px;
    right: 0;
    bottom: 0;
    left: 0;
    background-size: 512px 672px;
    animation: fall 24s steps(48) infinite;
  }
  @keyframes fall {
    to {
      transform: translateY(672px);
    }
  }
  .vignette {
    position: absolute;
    inset: 0;
    background: radial-gradient(ellipse at 50% 45%, transparent 55%, rgb(2 6 12 / 0.6) 100%);
  }
</style>
