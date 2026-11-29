<script lang="ts">
  // The backdrop: a field of faint characters (lib/field/field.ts) that the
  // cursor stirs and a click on the background sends a wave through.
  import { onMount } from 'svelte';
  import { startField } from '../field/field.ts';

  let canvas: HTMLCanvasElement | undefined = $state();

  onMount(() => {
    if (!canvas) return;
    const field = startField(canvas);
    return () => field.stop();
  });
</script>

<div class="backdrop" aria-hidden="true">
  <canvas bind:this={canvas}></canvas>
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
  canvas {
    display: block;
  }
  .vignette {
    position: absolute;
    inset: 0;
    background: radial-gradient(ellipse at 50% 45%, transparent 55%, rgb(2 6 12 / 0.6) 100%);
  }
</style>
