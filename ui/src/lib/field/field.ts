// The backdrop: faint monospace characters on a canvas, slowly changing. The
// cursor stirs the characters near it and a click on the background sends a
// wave. It shows no data.

import { regrid } from './grid.ts';

declare global {
  interface Window {
    /** Set by the desktop app (main.rs) while its window is minimised. */
    __whereaboutsMinimized?: boolean;
  }
}

export interface Field {
  stop(): void;
}

const CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const FONT_PX = 12;
const CELL_W = 8;
const CELL_H = 14;
const LEVELS = 16;
const HOVER_RADIUS = 150;
const MAX_RIPPLES = 8;
// Frames per second. The glass above the canvas is recomposited every frame,
// so the field draws slowly at rest (characters change at the same rate per
// second, a few at a time) and smoothly only while something moves.
const BUSY_FRAME_S = 1 / 30;
const IDLE_FRAME_S = 1 / 4;
/** Per-frame rates below are tuned for 30 fps and scaled by the real frame time. */
const TUNED_FPS = 30;

type Rgb = [number, number, number];
type Stop = [at: number, rgb: Rgb, alpha: number];

// From the app's tokens: ink blue for the faint field, signal teal when
// stirred, mint to near-white at the brightest.
const TEAL: Stop[] = [
  [0, [64, 98, 128], 0.2],
  [0.3, [78, 140, 165], 0.45],
  [0.62, [95, 224, 195], 0.82],
  [1, [232, 255, 249], 1],
];

function colour(stops: Stop[], f: number): string {
  for (let k = 1; k < stops.length; k++) {
    const [a, ca, aa] = stops[k - 1]!;
    const [b, cb, ab] = stops[k]!;
    if (f <= b) {
      const u = (f - a) / (b - a);
      const c = ca.map((v, j) => Math.round(v + (cb[j]! - v) * u));
      return `rgb(${c[0]} ${c[1]} ${c[2]} / ${(aa + (ab - aa) * u).toFixed(3)})`;
    }
  }
  const [, c, a] = stops[stops.length - 1]!;
  return `rgb(${c[0]} ${c[1]} ${c[2]} / ${a})`;
}

interface Ripple {
  x: number;
  y: number;
  t0: number;
  speed: number;
  life: number;
  strength: number;
}

/** Things the page can click without making a wave. */
const INTERACTIVE = '.glass, button, a, input, select, textarea, label, [role="dialog"]';

export function startField(canvas: HTMLCanvasElement): Field {
  const ctx = canvas.getContext('2d');
  const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  let reduceMotion = motionQuery.matches;

  let dpr = 0, W = 0, H = 0, cols = 0, rows = 0;
  let atlas = document.createElement('canvas');
  let field = new Float32Array(0); // the still background: faint scattered characters
  let heat = new Float32Array(0); // how stirred a character is
  let glyph = new Uint8Array(0);
  // What each cell shows on the canvas now (0 blank, else glyph × LEVELS + level;
  // -1 unknown), so a frame redraws only the cells that changed.
  let shown = new Int16Array(0);
  // Cell edges in device pixels, rounded so neighbouring cells never overlap.
  let colX = new Int32Array(0);
  let rowY = new Int32Array(0);

  let mx = -1e4, my = -1e4, movedAt = -10;
  let ripples: Ripple[] = [];
  let drag: { x: number; moved: boolean } | null = null;
  let raf = 0, last = 0, stopped = false, running = false;
  // The page may load while the window is already minimised: the app leaves the state here too.
  let minimized = window.__whereaboutsMinimized === true;
  let paused = minimized || document.hidden;

  const now = () => performance.now() / 1000;

  function buildAtlas() {
    atlas = document.createElement('canvas');
    atlas.width = Math.ceil(CHARS.length * CELL_W * dpr);
    atlas.height = Math.ceil(LEVELS * CELL_H * dpr);
    const a = atlas.getContext('2d');
    if (!a) return;
    a.scale(dpr, dpr);
    a.font = `${FONT_PX}px 'Cascadia Mono', Consolas, ui-monospace, monospace`;
    a.textAlign = 'center';
    a.textBaseline = 'middle';
    for (let l = 1; l < LEVELS; l++) {
      a.fillStyle = colour(TEAL, l / (LEVELS - 1));
      for (let c = 0; c < CHARS.length; c++) {
        a.fillText(CHARS[c]!, c * CELL_W + CELL_W / 2, l * CELL_H + CELL_H / 2 + 0.5);
      }
    }
  }

  const randomGlyph = () => (Math.random() * CHARS.length) | 0;
  const randomField = () => {
    const r = Math.random();
    return r < 0.5 ? 0.075 + r * 0.09 : 0;
  };

  /** Fit the canvas to the window. Characters that still fit keep their place. */
  function applyResize() {
    const newDpr = window.devicePixelRatio || 1;
    W = window.innerWidth;
    H = window.innerHeight;
    canvas.width = Math.round(W * newDpr);
    canvas.height = Math.round(H * newDpr);
    canvas.style.width = `${W}px`;
    canvas.style.height = `${H}px`;
    const newCols = Math.ceil(W / CELL_W);
    const newRows = Math.ceil(H / CELL_H);
    if (newCols !== cols || newRows !== rows) {
      glyph = regrid(glyph, cols, rows, newCols, newRows, randomGlyph);
      field = regrid(field, cols, rows, newCols, newRows, randomField);
      cols = newCols;
      rows = newRows;
      const n = cols * rows;
      heat = new Float32Array(n);
    }
    if (newDpr !== dpr) {
      dpr = newDpr;
      buildAtlas();
    }
    // Setting the canvas size cleared it: every cell is drawn again.
    shown = new Int16Array(cols * rows).fill(-1);
    colX = Int32Array.from({ length: cols + 1 }, (_, c) => Math.round(c * CELL_W * dpr));
    rowY = Int32Array.from({ length: rows + 1 }, (_, r) => Math.round(r * CELL_H * dpr));
    if (reduceMotion) draw(now());
  }

  /** Resize once per frame, however many resize events arrive. */
  let resizeQueued = false;
  function scheduleResize() {
    if (resizeQueued) return;
    resizeQueued = true;
    requestAnimationFrame(() => {
      resizeQueued = false;
      if (!stopped) applyResize();
    });
  }

  // Moving to a screen with another scale changes the pixel ratio, sometimes
  // without a resize event: watch the ratio itself.
  let dprQuery: MediaQueryList | null = null;
  function watchDpr() {
    dprQuery?.removeEventListener('change', onDprChange);
    dprQuery = window.matchMedia(`(resolution: ${window.devicePixelRatio || 1}dppx)`);
    dprQuery.addEventListener('change', onDprChange);
  }
  function onDprChange() {
    watchDpr();
    scheduleResize();
  }

  function addRipple(x: number, y: number, t: number) {
    ripples.push({ x, y, t0: t, speed: 520, life: 2.6, strength: 0.95 });
    if (ripples.length > MAX_RIPPLES) ripples.shift();
  }

  function draw(t: number, dt = 1 / TUNED_FPS) {
    const steps = dt * TUNED_FPS;
    const decay = 0.9 ** steps;
    if (!ctx) return;

    ctx.setTransform(1, 0, 0, 1, 0, 0);
    const sw = CELL_W * dpr, sh = CELL_H * dpr;
    ripples = ripples.filter((r) => t - r.t0 < r.life);

    for (let row = 0; row < rows; row++) {
      const y = row * CELL_H + CELL_H / 2;
      for (let col = 0; col < cols; col++) {
        const i = row * cols + col;
        const x = col * CELL_W + CELL_W / 2;
        let v = field[i]!;
        let h = heat[i]! * decay;

        const dh = Math.hypot(x - mx, y - my);
        if (dh < HOVER_RADIUS) {
          const k = (1 - dh / HOVER_RADIUS) ** 2;
          v += k * (0.35 + v * 0.5);
          h += k * 0.12;
        }
        for (const r of ripples) {
          const age = t - r.t0;
          const d = Math.hypot(x - r.x, y - r.y) - age * r.speed;
          if (d > 60 || d < -60) continue;
          const band = Math.exp(-((d / 26) ** 2)) * Math.exp(-age * 1.15) * r.strength;
          v += band * 0.8;
          h += band * 0.5;
        }
        heat[i] = h;

        if (!reduceMotion && Math.random() < (0.0015 + h * 0.5) * steps) glyph[i] = (Math.random() * CHARS.length) | 0;
        const level = Math.min(LEVELS - 1, Math.floor(v * LEVELS));
        const key = level < 1 ? 0 : glyph[i]! * LEVELS + level;
        if (key === shown[i]) continue;
        shown[i] = key;
        const x0 = colX[col]!, y0 = rowY[row]!, w = colX[col + 1]! - x0, ch = rowY[row + 1]! - y0;
        ctx.clearRect(x0, y0, w, ch);
        if (key) ctx.drawImage(atlas, glyph[i]! * sw, level * sh, sw, sh, x0, y0, w, ch);
      }
    }
  }

  function tick(ms: number) {
    raf = requestAnimationFrame(tick);
    const t = ms / 1000;
    const busy = drag !== null || ripples.length > 0 || t - movedAt < 1.5;
    if (last && t - last < (busy ? BUSY_FRAME_S : IDLE_FRAME_S) - 0.002) return;
    const dt = last ? Math.min(IDLE_FRAME_S + 0.05, t - last) : 0;
    last = t;
    draw(t, dt || 1 / TUNED_FPS);
  }

  /** Run the loop only while motion is allowed and the window can be seen. */
  function syncLoop() {
    const shouldRun = !stopped && !reduceMotion && !paused;
    if (shouldRun && !running) {
      running = true;
      last = 0;
      raf = requestAnimationFrame(tick);
    } else if (!shouldRun && running) {
      running = false;
      cancelAnimationFrame(raf);
    }
  }

  /** Stop drawing while the window is minimised or the page hidden. */
  function updatePaused() {
    paused = minimized || document.hidden;
    syncLoop();
  }
  function onMinimized(e: Event) {
    minimized = (e as CustomEvent<boolean>).detail === true;
    updatePaused();
  }

  /** The system's "reduce motion" can change while the app runs. */
  function onMotionChange() {
    reduceMotion = motionQuery.matches;
    listenToPointer(!reduceMotion);
    if (reduceMotion) {
      ripples = [];
      drag = null;
      mx = my = -1e4;
    }
    syncLoop();
    if (reduceMotion && !stopped) draw(now());
  }

  const isBackground = (target: EventTarget | null) => target instanceof Element && !target.closest(INTERACTIVE);

  function onMove(e: PointerEvent) {
    mx = e.clientX;
    my = e.clientY;
    movedAt = now();
    if (drag && e.buttons === 0) drag = null; // the button came up where we did not hear it
    if (!drag) return;
    if (Math.abs(e.clientX - drag.x) > 4) drag.moved = true;
  }
  function onDown(e: PointerEvent) {
    if (e.button !== 0 || !isBackground(e.target)) return;
    drag = { x: e.clientX, moved: false };
  }
  function onUp(e: PointerEvent) {
    if (drag && !drag.moved) addRipple(e.clientX, e.clientY, now());
    drag = null;
  }
  function onLeave() {
    mx = my = -1e4;
  }
  /** A drag that ends without a pointerup (a cancelled touch, lost focus). */
  function onCancel() {
    drag = null;
  }

  function listenToPointer(on: boolean) {
    const method = on ? 'addEventListener' : 'removeEventListener';
    window[method]('pointermove', onMove as EventListener);
    window[method]('pointerdown', onDown as EventListener);
    window[method]('pointerup', onUp as EventListener);
    window[method]('pointercancel', onCancel);
    window[method]('blur', onCancel);
    document.documentElement[method]('pointerleave', onLeave);
  }

  applyResize();
  watchDpr();
  window.addEventListener('resize', scheduleResize);
  window.addEventListener('whereabouts:minimized', onMinimized);
  document.addEventListener('visibilitychange', updatePaused);
  motionQuery.addEventListener('change', onMotionChange);
  listenToPointer(!reduceMotion);
  syncLoop();

  return {
    stop() {
      stopped = true;
      syncLoop();
      listenToPointer(false);
      window.removeEventListener('resize', scheduleResize);
      window.removeEventListener('whereabouts:minimized', onMinimized);
      document.removeEventListener('visibilitychange', updatePaused);
      motionQuery.removeEventListener('change', onMotionChange);
      dprQuery?.removeEventListener('change', onDprChange);
    },
  };
}
