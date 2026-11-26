/**
 * Copied unchanged from treato-m-new src/components/maya/engine.ts (itself copied from treato-health
 * src/components/assistant/engine.ts). Change it there first, then copy it here.
 */
/**
 * Copied unchanged from treato-health src/components/assistant/engine.ts (the Maya mascot engine).
 */
/**
 * The AI companion's mascot engine ("Maya", an orange SVG sphere).
 *
 * This engine ports code and measurements from jeremy-prt/bloub (MIT, Copyright (c) 2026 Jérémy Perret):
 * the eye-on-sphere model, the rest gaze, the expressions, the blink schedule, gaze drift, the state poses
 * (thinking, which is our `typing`, plus wink, wide, notify and sleep) and their timings.
 * NOTICE: see THIRD_PARTY_LICENSES.md at the repository root for the licence text.
 * Maya's own states, mittens and props, colours and crescent "happy" eyes are Treato's.
 *
 * - every silhouette is a radial profile sampled at the same 64 angles, so a morph is a linear blend of
 *   radii and needs no path-morphing library (the body is a perfect circle of radius 1);
 * - eyes are painted on a sphere (yaw, pitch, roll) and drawn as mask holes, each one faded by its depth;
 * - transitions are ease-out morphs (easeOutQuint, 0.3 to 0.6 s) from a frozen pose; the body never
 *   springs, and she stays alive through gaze drift, a tiny breath and a pre-drawn blink schedule;
 * - `sample(t)` (here `frame(t)`) is a pure function of time plus one slot of history.
 *
 * Output is plain path strings and numbers so the view can push them to SVG on the UI thread. No brows,
 * mouth or teeth; mittens appear only in actions.
 */

const N = 64;
/** Sample count of the body in lite mode (small avatars). */
const N_LITE = 48;
const TAU = Math.PI * 2;
const D = Math.PI / 180;
/** Schedule and drift reads wrap here so a session left open for hours never loses precision. */
const WRAP = 7200;

const clamp = (v: number, a = 0, b = 1) => (v < a ? a : v > b ? b : v);
const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
const easeOutQuint = (t: number) => 1 - (1 - t) ** 5;
const easeOutCubic = (t: number) => 1 - (1 - t) ** 3;
/** Overshoots to 1.25 (at t = 0.5) before settling at 1. */
const easeOutBack = (t: number) => 1 + 4 * (t - 1) ** 3 + 3 * (t - 1) ** 2;
const BADGE_POP = 0.25;
/** One decimal for geometry, two for opacities. */
const r1 = (v: number) => Math.round(v * 10) / 10;
const r2 = (v: number) => Math.round(v * 100) / 100;
const bump = (t: number, a: number, b: number) => (t < a || t > b ? 0 : Math.sin(((t - a) / (b - a)) * Math.PI));

type Pt = [number, number];

/** Cos/sin tables for an n-point body. */
function table(n: number) {
  const ang = Array.from({ length: n }, (_, i) => (i / n) * TAU);
  return { cos: ang.map(Math.cos), sin: ang.map(Math.sin) };
}
const TABLE: Record<number, ReturnType<typeof table>> = { [N]: table(N), [N_LITE]: table(N_LITE) };

function loopNoise(t: number, period: number, seed = 0): number {
  const p = (t / period) * TAU;
  return 0.55 * Math.sin(p + seed) + 0.3 * Math.sin(2 * p + seed * 1.7 + 1.1) + 0.15 * Math.sin(3 * p + seed * 2.3 + 2.4);
}

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Pre-drawn blink schedule (Bloub's): deterministic and stateless. First blink at 1.4 s. */
const BLINKS: number[] = (() => {
  const r = rng(0x5eed);
  const out: number[] = [];
  let t = 1.4;
  while (t < WRAP) {
    out.push(t);
    t += 1.9 + r() * 2.7;
    if (r() < 0.18) {
      out.push(t);
      t += 0.24;
    }
  }
  return out;
})();
const BLINK_DUR = 0.18;

/** 1 = open, 0 = shut. Wraps every 7200 s. */
export function blinkLid(t: number): number {
  const tw = t % WRAP;
  let lo = 0;
  let hi = BLINKS.length - 1;
  let i = -1;
  while (lo <= hi) {
    const m = (lo + hi) >> 1;
    if (BLINKS[m] <= tw) {
      i = m;
      lo = m + 1;
    } else hi = m - 1;
  }
  if (i < 0) return 1;
  const k = (tw - BLINKS[i]) / BLINK_DUR;
  if (k > 1) return 1;
  return k < 0.45 ? 1 - k / 0.45 : (k - 0.45) / 0.55;
}

/* ---------- frame-rate gate for the views ---------- */

/** Frame-rate caps: the full avatar and the small, many-on-screen lite one. */
export const FPS = { full: 30, lite: 20 } as const;

/** True when a frame is due: jitter tolerant (60 Hz and a 30 fps cap ticks every 2nd frame, 120 Hz every 4th). */
export function frameDue(ts: number, last: number, fps: number): boolean {
  return ts - last >= 1000 / fps - 4;
}

/* ---------- profiles ---------- */

const circle = (r: number) => new Array<number>(N).fill(r);
const ROUND = circle(1);

/** Radius of a profile in any direction, interpolated between the two neighbouring samples. */
function radiusAt(radii: number[], angle: number): number {
  const n = radii.length;
  const t = ((((angle / TAU) % 1) + 1) % 1) * n;
  const i = Math.floor(t);
  return lerp(radii[i % n], radii[(i + 1) % n], t - i);
}

/** The 64 radii resampled to n points around the circle (linear). */
function resample(radii: number[], n: number): number[] {
  if (n === radii.length) return radii;
  const out = new Array<number>(n);
  const k = radii.length / n;
  for (let j = 0; j < n; j++) {
    const u = j * k;
    const i = Math.floor(u);
    out[j] = lerp(radii[i % radii.length], radii[(i + 1) % radii.length], u - i);
  }
  return out;
}

/* ---------- eyes on a sphere ---------- */

type V3 = [number, number, number];
function spin(u: V3, v: V3, a: number): [V3, V3] {
  const c = Math.cos(a);
  const s = Math.sin(a);
  return [
    [u[0] * c + v[0] * s, u[1] * c + v[1] * s, u[2] * c + v[2] * s],
    [v[0] * c - u[0] * s, v[1] * c - u[1] * s, v[2] * c - u[2] * s],
  ];
}

type Gaze = { yaw: number; pitch: number; roll: number };
type EyeFrame = { x: number; y: number; a: number; b: number; c: number; d: number; z: number };

/** Half the angle between the eyes on the sphere, in degrees (Bloub, fitted on the reference video). */
const EYE_SPLIT = 15.46;
/** Resting eye size in units of the body radius. */
const EYE_W = 0.186;
const EYE_H = 0.412;
/** Resting head orientation (Bloub). */
const REST_GAZE: Gaze = { yaw: 28.49, pitch: 28.62, roll: -13 };

function eyePoses(g: Gaze, split: number): [EyeFrame, EyeFrame] {
  let f: V3 = [0, 0, 1];
  let r: V3 = [1, 0, 0];
  let d: V3 = [0, 1, 0];
  [f, r] = spin(f, r, g.yaw * D);
  [d, f] = spin(d, f, g.pitch * D);
  [r, d] = spin(r, d, g.roll * D);
  const build = (side: number): EyeFrame => {
    const [ef, er] = spin(f, r, split * D * side);
    return { x: ef[0], y: ef[1], a: er[0], b: er[1], c: d[0], d: d[1], z: ef[2] };
  };
  return [build(-1), build(1)];
}

/** `ang` is the eye's own tilt in degrees (positive = the top leans right); `open` 0..1 is a lid squash. */
type Eye = { w: number; h: number; ang: number; smile: number; open: number };
const eyeP = (w: number, h: number, ang = 0, open = 1): Eye => ({ w, h, ang, smile: 0, open });

/**
 * Capsule ↔ filled crescent (happy squint), same parametrisation so they blend. The capsule is a rounded
 * rectangle with r = min(w, h) / 2, so a horizontal dash (w > h) draws as well as a tall pill.
 */
function eyeOutline(E: Eye, M: number): Pt[] {
  const hw = E.w / 2;
  const hh = E.h / 2;
  const rr = Math.min(hw, hh);
  const sm = clamp(E.smile);
  const W = E.w * 0.82;
  const A = E.w * 0.62;
  const Tk = E.w * 0.34;
  const off = A * 0.55;
  const ca = Math.cos(E.ang * D);
  const sa = Math.sin(E.ang * D);
  const pts: Pt[] = [];
  for (let i = 0; i < M; i++) {
    const th = (i / M) * TAU;
    const c = Math.cos(th);
    const sn = Math.sin(th);
    const cx = (c >= 0 ? 1 : -1) * (hw - rr) + rr * c;
    const cy = (sn >= 0 ? 1 : -1) * (hh - rr) + rr * sn;
    const x = lerp(cx, W * c, sm);
    const y = lerp(cy, (sn < 0 ? A * sn : (Tk - A) * sn) + off, sm);
    pts.push([x * ca - y * sa, x * sa + y * ca]);
  }
  return pts;
}

export function closedPath(P: Pt[], tension = 1 / 6): string {
  const n = P.length;
  let d = `M${r1(P[0][0])} ${r1(P[0][1])}`;
  for (let i = 0; i < n; i++) {
    const p0 = P[(i - 1 + n) % n];
    const p1 = P[i];
    const p2 = P[(i + 1) % n];
    const p3 = P[(i + 2) % n];
    d += `C${r1(p1[0] + (p2[0] - p0[0]) * tension)} ${r1(p1[1] + (p2[1] - p0[1]) * tension)} ${r1(p2[0] - (p3[0] - p1[0]) * tension)} ${r1(p2[1] - (p3[1] - p1[1]) * tension)} ${r1(p2[0])} ${r1(p2[1])}`;
  }
  return `${d}Z`;
}

/* ---------- expressions (Bloub's, English ids) ---------- */

export type AssistantExpression =
  | "neutral"
  | "attentive"
  | "surprised"
  | "excited"
  | "happy"
  | "laughing"
  | "angry"
  | "sad"
  | "scared"
  | "wary"
  | "confused"
  | "curious"
  | "proud"
  | "shy"
  | "bored"
  | "drowsy";

export const ASSISTANT_EXPRESSIONS: readonly AssistantExpression[] = [
  "neutral",
  "attentive",
  "surprised",
  "excited",
  "happy",
  "laughing",
  "angry",
  "sad",
  "scared",
  "wary",
  "confused",
  "curious",
  "proud",
  "shy",
  "bored",
  "drowsy",
];

type ExprEye = { w: number; h: number; ang: number; open: number };
type Look = { gaze: Gaze; split: number; eyes: [ExprEye, ExprEye] };
const xe = (w: number, h: number, ang = 0, open = 1): ExprEye => ({ w, h, ang, open });
/** Both eyes alike; the tilt mirrors, so the tops converge or diverge together. */
const xp = (w: number, h: number, ang = 0, open = 1): [ExprEye, ExprEye] => [xe(w, h, ang, open), xe(w, h, -ang, open)];

const EXPRESSIONS: Record<AssistantExpression, Look> = {
  neutral: { gaze: { ...REST_GAZE }, split: EYE_SPLIT, eyes: [xe(EYE_W, EYE_H), xe(EYE_W, EYE_H)] },
  attentive: { gaze: { yaw: 4, pitch: 5, roll: -4 }, split: 16, eyes: xp(0.21, 0.44) },
  surprised: { gaze: { yaw: 3, pitch: -3, roll: 0 }, split: 19, eyes: xp(0.45, 0.47) },
  excited: { gaze: { yaw: 6, pitch: -14, roll: 0 }, split: 19.5, eyes: xp(0.4, 0.56, -10) },
  happy: { gaze: { yaw: 5, pitch: 9, roll: 0 }, split: 17, eyes: xp(0.27, 0.17, 14) },
  laughing: { gaze: { yaw: 4, pitch: 14, roll: 0 }, split: 18, eyes: xp(0.34, 0.13, 20) },
  angry: { gaze: { yaw: 3, pitch: 7, roll: 0 }, split: 17, eyes: xp(0.34, 0.15, 30) },
  sad: { gaze: { yaw: 3, pitch: -13, roll: 0 }, split: 16, eyes: xp(0.22, 0.4, -28) },
  scared: { gaze: { yaw: 2, pitch: -20, roll: 0 }, split: 20.5, eyes: xp(0.4, 0.6) },
  wary: { gaze: { yaw: 12, pitch: 6, roll: -6 }, split: 16, eyes: [xe(0.21, 0.4), xe(0.22, 0.15)] },
  confused: { gaze: { yaw: -14, pitch: 3, roll: 8 }, split: 16.5, eyes: [xe(0.2, 0.44, -18), xe(0.28, 0.17, 14)] },
  curious: { gaze: { yaw: 16, pitch: -9, roll: -15 }, split: 16.5, eyes: [xe(0.24, 0.46, -8), xe(0.2, 0.38, -8)] },
  proud: { gaze: { yaw: 5, pitch: 17, roll: 0 }, split: 17, eyes: xp(0.3, 0.15, 18) },
  shy: { gaze: { yaw: -19, pitch: -14, roll: -7 }, split: 14, eyes: xp(0.17, 0.3) },
  bored: { gaze: { yaw: -22, pitch: 2, roll: 0 }, split: 16, eyes: xp(0.3, 0.12) },
  drowsy: { gaze: { yaw: 6, pitch: -9, roll: -3 }, split: 16, eyes: xp(0.2, 0.42, 0, 0.42) },
};

const bLookEye = (a: ExprEye, b: ExprEye, t: number): ExprEye => ({ w: lerp(a.w, b.w, t), h: lerp(a.h, b.h, t), ang: lerp(a.ang, b.ang, t), open: lerp(a.open, b.open, t) });
const bLook = (a: Look, b: Look, t: number): Look => ({
  gaze: { yaw: lerp(a.gaze.yaw, b.gaze.yaw, t), pitch: lerp(a.gaze.pitch, b.gaze.pitch, t), roll: lerp(a.gaze.roll, b.gaze.roll, t) },
  split: lerp(a.split, b.split, t),
  eyes: [bLookEye(a.eyes[0], b.eyes[0], t), bLookEye(a.eyes[1], b.eyes[1], t)],
});
/** How long a change of expression takes (easeOutQuint). */
const EXPR_MORPH = 0.45;

/* ---------- poses ---------- */

type Sil = { r: number[]; rot: number; cx: number; cy: number; sx: number; sy: number };
type Placed = { x: number; y: number; rot: number; s: number };
type Dot = { x: number; y: number; r: number; a: number };

type Pose = {
  sil: Sil;
  muted: number;
  /** Check badge presence: 0 hidden, 1 settled; overshoots past 1 on the pop-in. */
  badge: number;
  /** Notification dot scale: 0 hidden, 1 settled; the entering pose carries Bloub's pop (peaks above 1). */
  notify: number;
  gaze: Gaze;
  split: number;
  eyes: [Eye, Eye];
  eyeAlpha: number;
  wander: number;
  blinkOk: number;
  dots: Record<string, Dot>;
  hands: [Placed, Placed];
  lens: Placed;
  page: Placed;
};

const EYE: Eye = eyeP(EYE_W, EYE_H);
const HAPPY: [Eye, Eye] = [{ ...EYE, w: 0.21, smile: 1 }, { ...EYE, w: 0.21, smile: 1 }];
const HL: Placed = { x: -0.9, y: 0.32, rot: -24, s: 0 };
const HR: Placed = { x: 0.9, y: 0.32, rot: 24, s: 0 };
// Mittens raised over the eyes (the palm sits above its anchor, so the anchors are below the eyes).
const COVER_L: Placed = { x: -0.5, y: 0.6, rot: 22, s: 1.25 };
const COVER_R: Placed = { x: 0.5, y: 0.6, rot: -22, s: 1.25 };
const sil = (r: number[], o: Partial<Sil> = {}): Sil => ({ r, rot: 0, cx: 0, cy: 0, sx: 1, sy: 1, ...o });
const pair = (w: number, h: number, ang = 0): [Eye, Eye] => [eyeP(w, h, ang), eyeP(w, h, -ang)];

function base(o: Partial<Pose> = {}): Pose {
  return {
    sil: sil(ROUND),
    muted: 0,
    badge: 0,
    notify: 0,
    gaze: { ...REST_GAZE },
    split: EYE_SPLIT,
    eyes: [{ ...EYE }, { ...EYE }],
    eyeAlpha: 1,
    wander: 1,
    blinkOk: 1,
    dots: {},
    hands: [{ ...HL }, { ...HR }],
    lens: { x: 0.5, y: 0.2, rot: 0, s: 0 },
    page: { x: 0, y: 0.55, rot: 0, s: 0 },
    ...o,
  };
}

/** Bloub's three thinking dots (measured), our `typing`. */
const DOT_R = 0.165;
const DOT_X = [-0.557, -0.013, 0.532] as const;
const DOT_PEAK = 1.25;
function dotPulse(t: number, i: number): number {
  const p = ((((t - i * 0.5) / 1.5) % 1) + 1) % 1;
  const k = p < 0.5 ? 0.5 - 0.5 * Math.cos(p * TAU) : 0;
  return clamp(k * 2);
}
const dot = (t: number, i: number, em: number): Dot => {
  const k = dotPulse(t, i);
  return { x: DOT_X[i] * em, y: 0, r: DOT_R * (1 + (DOT_PEAK - 1) * k), a: 0.55 + 0.45 * k };
};

/** Bloub's notification dot, sitting on the outline. */
const NOTIF_ANGLE = -42;
const NOTIF_DIST = 1.003;
const NOTIF_R = 0.15;
const NOTIF_POP = 1.14;
const NOTIF_MARGIN = 0.054;

export type AssistantState =
  | "idle"
  | "listening"
  | "typing"
  | "noted"
  | "hello"
  | "thinking"
  | "searching"
  | "pointing"
  | "holding"
  | "cheer"
  | "calm"
  | "covering"
  | "peeking"
  | "nod"
  | "surprised"
  | "curious"
  | "focused"
  | "sleepy"
  | "notify"
  | "wink"
  | "wide"
  | "sleep";

/** Every state, in a sensible order for a board or picker. */
export const ASSISTANT_STATES: readonly AssistantState[] = [
  "idle",
  "listening",
  "typing",
  "noted",
  "hello",
  "nod",
  "cheer",
  "thinking",
  "searching",
  "pointing",
  "holding",
  "covering",
  "peeking",
  "surprised",
  "curious",
  "focused",
  "calm",
  "sleepy",
  "wink",
  "wide",
  "notify",
  "sleep",
];

/** Local seconds at which each state reads best (Bloub's POSES for the ported ones). */
export const POSE_AT: Record<AssistantState, number> = {
  idle: 1,
  listening: 1,
  typing: 1.1,
  noted: 0.9,
  hello: 0.8,
  thinking: 1,
  searching: 1,
  pointing: 1,
  holding: 1,
  cheer: 1,
  calm: 1,
  covering: 1,
  peeking: 1,
  nod: 0.5,
  surprised: 1,
  curious: 1,
  focused: 1,
  sleepy: 1,
  wink: 0.8,
  wide: 0.8,
  notify: 0.9,
  sleep: 0.45,
};

/**
 * An entrance accent, played on top of the pose when the state starts (squash and stretch, volume kept,
 * bottom anchored so she stays grounded). Every accent is a single lobe that never crosses rest: "pop"
 * and "rise" stretch up and settle (taking an action, surprise), "dip" sinks briefly (sympathy).
 * `amount` scales it (default 1).
 */
export type Accent = { kind: "pop" | "dip" | "rise"; amount?: number };
type StateDef = { morph: number; blinkIn: boolean; pose: (t: number) => Pose; accent?: Accent };

/** Ease-out single lobe on (0, 1): fast rise, slow settle, 0 at both ends, peak normalised to 1. */
const lobeRaw = (u: number) => (1 - (1 - u) ** 4) * (1 - u) ** 2;
const LOBE_PEAK = (() => {
  let m = 0;
  for (let i = 1; i < 10000; i++) m = Math.max(m, lobeRaw(i / 10000));
  return m;
})();
const lobe = (u: number) => (u <= 0 || u >= 1 ? 0 : lobeRaw(u) / LOBE_PEAK);

/** Vertical scale offset for an accent at local time t (0 at rest; positive = stretch, negative = squash). */
export function accentAt(a: Accent, t: number): number {
  const k = a.amount ?? 1;
  if (t <= 0) return 0;
  if (a.kind === "pop") return 0.045 * k * lobe(t / 0.5);
  if (a.kind === "rise") return 0.07 * k * lobe(t / 0.6);
  return t < 0.5 ? -0.05 * k * Math.sin((Math.PI * t) / 0.5) : 0;
}

const STATES: Record<AssistantState, StateDef> = {
  idle: { morph: 0.45, blinkIn: false, pose: () => base() },
  listening: {
    morph: 0.35,
    blinkIn: true,
    pose: (t) =>
      base({
        gaze: { yaw: 4, pitch: 5 + 4 * bump(t % 2.6, 1.7, 2.2), roll: -4 },
        split: 16,
        eyes: pair(0.21, 0.44),
        wander: 0.45,
        sil: sil(ROUND, { cy: 0.01, sx: 1.01, sy: 0.99 }),
      }),
  },
  // Bloub's thinking, exactly: the ball becomes the middle dot, two more emerge from its flanks.
  typing: {
    morph: 0.4,
    blinkIn: true,
    pose: (t) => {
      const em = 0.3 + 0.7 * easeOutCubic(clamp(t / 0.3));
      return base({ sil: sil(circle(DOT_R * (1 + (DOT_PEAK - 1) * dotPulse(t, 1))), { cx: DOT_X[1] }), eyeAlpha: 0, wander: 0, dots: { l: dot(t, 0, em), r: dot(t, 2, em) } });
    },
  },
  // She keeps her own face. Eyes curve into happy arcs for a beat, and a small check badge pops in at her
  // lower right (like a notification dot on an avatar) and holds until she leaves the state.
  noted: {
    accent: { kind: "pop" },
    morph: 0.38,
    blinkIn: false,
    pose: (t) => {
      const happy = clamp(1 - (t - 0.55) / 0.4);
      const arc: Eye = { ...EYE, w: EYE_W + 0.024 * happy, smile: happy };
      return base({ eyes: [{ ...arc }, { ...arc }], blinkOk: happy > 0 ? 0 : 1, badge: easeOutBack(clamp(t / BADGE_POP)) });
    },
  },
  // The hand waves, the body does not.
  hello: {
    accent: { kind: "pop" },
    morph: 0.4,
    blinkIn: false,
    pose: (t) => {
      const d = clamp(1 - Math.max(0, t - 1.6) / 0.5);
      const wave = Math.sin(t * 10) * 22 * d;
      return base({
        eyes: HAPPY,
        blinkOk: 0,
        gaze: { yaw: 4, pitch: -6, roll: 4 },
        hands: [{ ...HL }, { x: 1.02, y: 0.02, rot: 18 + wave, s: d }],
      });
    },
  },
  thinking: {
    morph: 0.45,
    blinkIn: true,
    pose: (t) =>
      base({
        gaze: { yaw: 16, pitch: 15, roll: -3 },
        eyes: [{ ...EYE, w: 0.19, h: 0.34 }, { ...EYE, w: 0.19, h: 0.34 }],
        wander: 0.25,
        hands: [{ ...HL }, { x: 0.42, y: 1.24, rot: -22 + 4 * Math.sin(t * 6.5), s: 0.8 }],
      }),
  },
  searching: {
    morph: 0.45,
    blinkIn: true,
    pose: (t) => {
      const sw = Math.sin(t * 1.9);
      const lx = 0.05 + 0.32 * sw;
      const ly = 0.06 + 0.04 * Math.sin(t * 3.8);
      return base({ gaze: { yaw: 22 * sw, pitch: -2, roll: 0 }, wander: 0.08, lens: { x: lx, y: ly, rot: 0, s: 1 }, hands: [{ ...HL }, { x: lx + 0.62, y: ly + 0.86, rot: -38, s: 0.78 }] });
    },
  },
  pointing: {
    accent: { kind: "pop", amount: 0.6 },
    morph: 0.4,
    blinkIn: false,
    pose: (t) => base({ gaze: { yaw: 16, pitch: -24, roll: 0 }, wander: 0.2, hands: [{ ...HL }, { x: 0.74, y: 0.6, rot: 138 + 7 * Math.sin(t * 5), s: 0.8 }] }),
  },
  holding: {
    accent: { kind: "pop", amount: 0.5 },
    morph: 0.5,
    blinkIn: true,
    pose: (t) => {
      const period = 1.2;
      const line = Math.floor(t / period) % 3;
      const p = (t % period) / period;
      const scan = p < 0.8 ? easeOutCubic(p / 0.8) : 1 - easeOutQuint((p - 0.8) / 0.2);
      return base({
        gaze: { yaw: -13 + 26 * scan, pitch: -20 - 4 * line, roll: 0 },
        eyes: [{ ...EYE, w: 0.18, h: 0.3 }, { ...EYE, w: 0.18, h: 0.3 }],
        wander: 0.08,
        page: { x: 0, y: 0.5, rot: -0.05, s: 1 },
        hands: [{ x: -0.5, y: 1.16, rot: -14, s: 0.74 }, { x: 0.5, y: 1.12, rot: 14, s: 0.74 }],
      });
    },
  },
  cheer: {
    morph: 0.4,
    blinkIn: true,
    pose: (t) => {
      const d = clamp(1 - Math.max(0, t - 1.2) / 0.5);
      const wiggle = Math.sin(t * 8) * 9 * d;
      const hop = bump(t % 1.7, 0, 0.42) * 0.03 * d;
      return base({
        eyes: HAPPY,
        blinkOk: 0,
        gaze: { yaw: 0, pitch: -6, roll: 0 },
        sil: sil(ROUND, { cy: -hop, sx: 1 + hop * 0.5, sy: 1 - hop * 0.4 }),
        hands: [{ x: -1.04, y: 0.06, rot: -22 + wiggle, s: 0.8 * d }, { x: 1.04, y: 0.06, rot: 22 - wiggle, s: 0.8 * d }],
      });
    },
  },
  // Sign-in: mittens over her eyes while you type a password; one comes down to peek when it is shown.
  covering: {
    accent: { kind: "dip", amount: 0.6 },
    morph: 0.34,
    blinkIn: false,
    pose: () =>
      base({
        eyes: HAPPY,
        blinkOk: 0,
        gaze: { yaw: 0, pitch: -4, roll: 0 },
        wander: 0.1,
        hands: [COVER_L, COVER_R],
        sil: sil(ROUND, { sx: 1.01, sy: 0.985 }),
      }),
  },
  peeking: {
    accent: { kind: "rise", amount: 0.5 },
    morph: 0.34,
    blinkIn: false,
    pose: () =>
      base({
        gaze: { yaw: 8, pitch: -18, roll: 3 },
        eyes: [{ ...EYE, w: 0.2, h: 0.34 }, { ...EYE, w: 0.2, h: 0.34 }],
        wander: 0.15,
        hands: [COVER_L, { x: 0.86, y: 0.5, rot: 34, s: 0.8 }],
      }),
  },
  // "Oh!": Bloub's surprised eyes, and she stretches up, then settles (a code that filled itself in).
  surprised: {
    accent: { kind: "rise" },
    morph: 0.3,
    blinkIn: false,
    pose: () =>
      base({
        eyes: pair(0.45, 0.47),
        split: 19,
        blinkOk: 0,
        gaze: { yaw: 3, pitch: -3, roll: 0 },
        wander: 0.2,
        sil: sil(ROUND, { sx: 0.985, sy: 1.02 }),
      }),
  },
  // Curious (Bloub's): the head tilts, one eye a little bigger than the other.
  curious: {
    accent: { kind: "rise", amount: 0.4 },
    morph: 0.3,
    blinkIn: false,
    pose: () =>
      base({
        eyes: [eyeP(0.24, 0.46, -8), eyeP(0.2, 0.38, -8)],
        split: 16.5,
        gaze: { yaw: 16, pitch: -9, roll: -15 },
        wander: 0.5,
      }),
  },
  // Focused: a level squint, looking a little down at the work.
  focused: {
    morph: 0.3,
    blinkIn: false,
    pose: () =>
      base({
        eyes: [{ ...EYE, w: 0.25, h: 0.17 }, { ...EYE, w: 0.25, h: 0.17 }],
        gaze: { yaw: 0, pitch: -16, roll: 0 },
        wander: 0.15,
      }),
  },
  // Sleepy: Bloub's drowsy lids (half shut), static; she settles a little.
  sleepy: {
    accent: { kind: "dip", amount: 0.5 },
    morph: 0.6,
    blinkIn: false,
    pose: () =>
      base({
        eyes: pair(0.2, 0.42).map((e) => ({ ...e, open: 0.42 })) as [Eye, Eye],
        gaze: { yaw: 6, pitch: -9, roll: -3 },
        split: 16,
        wander: 0.05,
        sil: sil(ROUND, { sx: 1.02, sy: 0.975 }),
      }),
  },
  // A small double nod with happy eyes: "yes, that's you". Settles into a plain rest.
  nod: {
    morph: 0.3,
    blinkIn: false,
    pose: (t) => {
      const dip = t < 0.9 ? Math.sin((Math.PI * t) / 0.45) ** 2 * (1 - t / 0.9) : 0;
      return base({
        eyes: HAPPY,
        blinkOk: 0,
        wander: 0.1,
        gaze: { yaw: 0, pitch: -6 - 18 * dip, roll: 0 },
        sil: sil(ROUND, { cy: 0.025 * dip, sy: 1 - 0.02 * dip }),
      });
    },
  },
  calm: {
    accent: { kind: "dip" },
    morph: 0.6,
    blinkIn: true,
    pose: () =>
      base({
        muted: 1,
        gaze: { yaw: 0, pitch: -17, roll: 0 },
        eyes: [eyeP(0.19, 0.3, 9), eyeP(0.19, 0.3, -9)],
        wander: 0.12,
        sil: sil(ROUND, { cy: 0.02, sx: 1.01, sy: 0.98 }),
      }),
  },
  // Bloub's notification: she looks away from a dot that pops in on her outline, upper right.
  notify: {
    morph: 0.5,
    blinkIn: true,
    pose: (t) => {
      const p = clamp(t / 0.45);
      const pop = p < 1 ? 1 + (NOTIF_POP - 1) * Math.sin(p * Math.PI) * (1 - p * 0.35) : 1;
      return base({ gaze: { yaw: -21.94, pitch: -5.82, roll: -12.2 }, split: 18.89, eyes: pair(0.505, 0.498), notify: pop });
    },
  },
  // Bloub's wink: the closed eye is a horizontal dash wider than the open eye.
  wink: {
    morph: 0.3,
    blinkIn: true,
    pose: () => base({ gaze: { yaw: -5.37, pitch: 4.55, roll: 6.7 }, split: 16.25, eyes: [eyeP(0.236, 0.464), eyeP(0.447, 0.089)] }),
  },
  // Bloub's wide eyes.
  wide: {
    morph: 0.55,
    blinkIn: true,
    pose: () => base({ gaze: { yaw: 6.92, pitch: -21.96, roll: 11.6 }, split: 18.43, eyes: pair(0.356, 0.875) }),
  },
  // Bloub's sleep: a small ball bouncing slowly, no face.
  sleep: {
    morph: 0.5,
    blinkIn: false,
    pose: (t) => base({ sil: sil(circle(0.1585), { cy: 0.11 + Math.sin(t * (TAU / 0.6)) * 0.19 }), eyeAlpha: 0, wander: 0 }),
  },
};

/** The accent a state plays on entry, if any. */
export const accentFor = (state: AssistantState): Accent | undefined => STATES[state].accent;

const bSil = (a: Sil, b: Sil, t: number): Sil => {
  const r = new Array<number>(N);
  for (let i = 0; i < N; i++) r[i] = lerp(a.r[i], b.r[i], t);
  let dr = b.rot - a.rot;
  while (dr > Math.PI) dr -= TAU;
  while (dr < -Math.PI) dr += TAU;
  return { r, rot: a.rot + dr * t, cx: lerp(a.cx, b.cx, t), cy: lerp(a.cy, b.cy, t), sx: lerp(a.sx, b.sx, t), sy: lerp(a.sy, b.sy, t) };
};
const bEye = (a: Eye, b: Eye, t: number): Eye => ({ w: lerp(a.w, b.w, t), h: lerp(a.h, b.h, t), ang: lerp(a.ang, b.ang, t), smile: lerp(a.smile, b.smile, t), open: lerp(a.open, b.open, t) });
const bPlaced = (a: Placed, b: Placed, t: number): Placed => ({ x: lerp(a.x, b.x, t), y: lerp(a.y, b.y, t), rot: lerp(a.rot, b.rot, t), s: lerp(a.s, b.s, t) });

function blend(A: Pose, B: Pose, t: number): Pose {
  const dots: Record<string, Dot> = {};
  const none: Dot = { x: 0, y: 0, r: 0, a: 0 };
  for (const id of new Set([...Object.keys(A.dots), ...Object.keys(B.dots)])) {
    const a = A.dots[id] ?? none;
    const b = B.dots[id] ?? none;
    dots[id] = { x: lerp(a.x, b.x, t), y: lerp(a.y, b.y, t), r: lerp(a.r, b.r, t), a: lerp(a.a, b.a, t) };
  }
  return {
    sil: bSil(A.sil, B.sil, t),
    muted: lerp(A.muted, B.muted, t),
    // Entering, the pose drives the pop itself (no second easing on top); leaving, it eases out.
    badge: B.badge >= A.badge ? B.badge : lerp(A.badge, B.badge, t),
    notify: B.notify >= A.notify ? B.notify : lerp(A.notify, B.notify, t),
    gaze: { yaw: lerp(A.gaze.yaw, B.gaze.yaw, t), pitch: lerp(A.gaze.pitch, B.gaze.pitch, t), roll: lerp(A.gaze.roll, B.gaze.roll, t) },
    split: lerp(A.split, B.split, t),
    eyes: [bEye(A.eyes[0], B.eyes[0], t), bEye(A.eyes[1], B.eyes[1], t)],
    eyeAlpha: lerp(A.eyeAlpha, B.eyeAlpha, t),
    wander: lerp(A.wander, B.wander, t),
    blinkOk: lerp(A.blinkOk, B.blinkOk, t),
    dots,
    hands: [bPlaced(A.hands[0], B.hands[0], t), bPlaced(A.hands[1], B.hands[1], t)],
    lens: bPlaced(A.lens, B.lens, t),
    page: bPlaced(A.page, B.page, t),
  };
}

/** One slot of history: changing state mid-fade blends from the frozen frame. */
export class AssistantEngine {
  private state: AssistantState;
  private t0 = -99;
  private prev: AssistantState | null = null;
  private prevT0 = 0;
  private frozen: Pose | null = null;
  /** When the last forced blink (entering a `blinkIn` state) began. */
  private blinkAt = -99;
  private exprTo: AssistantExpression;
  private exprFrom: Look;
  private exprAt = -99;

  /** `play: true` starts the state at t = 0 with no morph, so its entrance plays from the first frame. */
  constructor(state: AssistantState = "idle", opts: { play?: boolean; expression?: AssistantExpression } = {}) {
    this.state = state;
    this.exprTo = opts.expression ?? "neutral";
    this.exprFrom = EXPRESSIONS[this.exprTo];
    if (opts.play) {
      this.t0 = 0;
      if (STATES[state].blinkIn) this.blinkAt = 0;
    }
  }

  get current(): AssistantState {
    return this.state;
  }

  /** Seconds since the current state began (for reduced-motion snapshots). */
  settledAt(): number {
    return this.t0 + STATES[this.state].morph + 0.8;
  }

  set(next: AssistantState, t: number): void {
    if (next === this.state) return;
    const inFade = this.prev !== null && t - this.t0 < STATES[this.state].morph;
    this.frozen = inFade ? this.pose(t) : null;
    this.prev = this.state;
    this.prevT0 = this.t0;
    this.state = next;
    this.t0 = t;
    if (STATES[next].blinkIn) this.blinkAt = t;
  }

  /** The resting expression, used by `idle` only. It morphs from whatever is on screen at t. */
  setExpression(id: AssistantExpression, t: number): void {
    if (id === this.exprTo) return;
    this.exprFrom = this.expressionAt(t);
    this.exprTo = id;
    this.exprAt = t;
  }

  private expressionAt(t: number): Look {
    const k = (t - this.exprAt) / EXPR_MORPH;
    const to = EXPRESSIONS[this.exprTo];
    return k >= 1 ? to : bLook(this.exprFrom, to, easeOutQuint(clamp(k)));
  }

  private poseOf(s: AssistantState, lt: number, t: number): Pose {
    const p = STATES[s].pose(lt);
    if (s !== "idle") return p;
    const x = this.expressionAt(t);
    return { ...p, gaze: x.gaze, split: x.split, eyes: [{ ...eyeP(x.eyes[0].w, x.eyes[0].h, x.eyes[0].ang, x.eyes[0].open) }, { ...eyeP(x.eyes[1].w, x.eyes[1].h, x.eyes[1].ang, x.eyes[1].open) }] };
  }

  private pose(t: number): Pose {
    const def = STATES[this.state];
    const lt = Math.max(0, t - this.t0);
    let p = this.poseOf(this.state, lt, t);
    if (this.prev) {
      const k = easeOutQuint(clamp(lt / def.morph));
      if (k < 1) {
        const from = this.frozen ?? this.poseOf(this.prev, Math.max(0, t - this.prevT0), t);
        p = blend(from, p, k);
      }
    }
    return p;
  }

  /**
   * Everything the view needs for time t (seconds). Pure: it reads engine state but never changes it.
   * `lite` is for small avatars: pose and blinks only (no drift, breath or accents), a 48-point body and
   * 24-point eyes.
   */
  frame(t: number, opts: { live: boolean; lite?: boolean; lookX?: number; lookY?: number }): AssistantFrame {
    const R = 100;
    const lite = opts.lite === true;
    const full = opts.live && !lite;
    const def = STATES[this.state];
    const p = this.pose(t);
    const tw = t % WRAP;
    // Bloub's `alive`: gaze drift and blinks only while the eyes are showing.
    const alive = p.eyeAlpha > 0.01;
    const w = full && alive ? p.wander : 0;
    const g: Gaze = {
      yaw: p.gaze.yaw + (loopNoise(tw, 11.3, 0.4) * 5.5 + loopNoise(tw, 3.7, 2.1) * 1.6) * w + (opts.lookX ?? 0) * p.wander,
      pitch: p.gaze.pitch + (loopNoise(tw, 9.1, 1.3) * 4.2 + loopNoise(tw, 4.3, 0.7) * 1.3) * w + (opts.lookY ?? 0) * p.wander,
      roll: p.gaze.roll + loopNoise(tw, 13.7, 3.2) * 2.2 * w,
    };
    const lt = t - this.t0;
    let lid = opts.live && alive ? 1 - p.blinkOk * (1 - blinkLid(tw)) : 1;
    if (opts.live) {
      // Entering a `blinkIn` state hides the morph behind a forced 0.2 s blink (a V).
      const forced = clamp((t - this.blinkAt) / 0.2);
      lid = Math.min(lid, forced < 1 ? Math.abs(forced * 2 - 1) : 1);
    }
    // Life on top of the pose: Bloub's drift of body and eyes together, a tiny breath on the height, and the
    // state's entrance accent (volume kept, bottom anchored so she squashes into the ground, not the air).
    const a = full && def.accent ? accentAt(def.accent, lt) : 0;
    const driftX = full ? loopNoise(tw, 7.9, 1.9) * 0.006 : 0;
    const driftY = full ? loopNoise(tw, 5.3, 0.3) * 0.007 : 0;
    const breath = full ? 1 + Math.sin((tw / 3.4) * TAU) * 0.005 : 1;
    const s: Sil = { ...p.sil };
    if (a !== 0) {
      s.cy -= 0.92 * a * s.sy;
      s.sy *= 1 + a;
      s.sx *= 1 - 0.85 * a;
    }
    s.sy *= breath;
    s.cx += driftX;
    s.cy += driftY;

    const n = lite ? N_LITE : N;
    const radii = resample(s.r, n);
    const { cos: COS, sin: SIN } = TABLE[n];
    const cr = Math.cos(s.rot);
    const sr = Math.sin(s.rot);
    const body: Pt[] = [];
    for (let i = 0; i < n; i++) {
      const x = radii[i] * COS[i];
      const y = radii[i] * SIN[i];
      body.push([((x * cr - y * sr) * s.sx + s.cx) * R, ((x * sr + y * cr) * s.sy + s.cy) * R]);
    }

    const poses = eyePoses(g, p.split);
    const sc = (s.sx + s.sy) / 2;
    const eyes: string[] = [];
    const eyeOpacity: number[] = [];
    for (let i = 0; i < 2; i++) {
      const E = poses[i];
      const cfg = p.eyes[i];
      // On the sphere, pulled in to the real outline when the body is not the unit circle.
      const fit = radiusAt(p.sil.r, Math.atan2(E.y, E.x) - p.sil.rot);
      const ex = (E.x * fit * s.sx + s.cx) * R;
      const ey = (E.y * fit * s.sy + s.cy) * R;
      const squash = 0.06 + 0.94 * clamp(Math.min(lid, cfg.open));
      const pts = eyeOutline(cfg, lite ? 24 : 36).map(([lx, ly]): Pt => {
        const X = ex + (E.a * lx + E.c * ly) * R * sc;
        const Y = ey + (E.b * lx + E.d * ly) * R * sc;
        return [X, ey + (Y - ey) * squash];
      });
      eyes.push(closedPath(pts));
      eyeOpacity.push(E.z <= 0.02 ? 0 : clamp(p.eyeAlpha) * clamp(E.z / 0.12));
    }
    const dots = Object.values(p.dots).map((d) => ({ cx: r1((d.x + driftX) * R), cy: r1((d.y + driftY) * R), r: r1(Math.max(0, d.r * R)), opacity: r2(clamp(d.a)) }));
    while (dots.length < 2) dots.push({ cx: 0, cy: 0, r: 0, opacity: 0 });
    return {
      body: closedPath(body),
      muted: p.muted,
      badge: badgePaths(p.badge, R, driftX * R, driftY * R),
      notify: notifyDot(p.notify, p.sil, s, R),
      eyes: eyes as [string, string],
      eyeOpacity: eyeOpacity as [number, number],
      dots: [dots[0], dots[1]],
      hands: [mitten(p.hands[0], R, true), mitten(p.hands[1], R, false)],
      lens: lensPaths(p.lens, R),
      page: pagePaths(p.page, R),
    };
  }
}

export type Shape = { d: string; opacity: number };
export type AssistantFrame = {
  body: string;
  muted: number;
  badge: { cx: number; cy: number; r: number; opacity: number; check: string; strokeWidth: number };
  /** The notification dot on the outline; the view cuts a `notch`-radius hole in the body and paints the dot. All zeros when hidden. */
  notify: { cx: number; cy: number; r: number; notch: number; opacity: number };
  eyes: [string, string];
  /** Per eye: the pose's eye alpha times a depth fade; 0 when that eye has turned round the sphere. */
  eyeOpacity: [number, number];
  dots: [{ cx: number; cy: number; r: number; opacity: number }, { cx: number; cy: number; r: number; opacity: number }];
  hands: [{ thumb: Shape; palm: Shape }, { thumb: Shape; palm: Shape }];
  lens: { ring: Shape; handle: Shape };
  page: { sheet: Shape; lines: Shape };
};

/* ---------- props, drawn as absolute paths ---------- */

function ellipse(cx: number, cy: number, rx: number, ry: number, rotDeg: number, map: (p: Pt) => Pt): string {
  const pts: Pt[] = [];
  const c = Math.cos(rotDeg * D);
  const s = Math.sin(rotDeg * D);
  for (let i = 0; i < 20; i++) {
    const a = (i / 20) * TAU;
    const x = rx * Math.cos(a);
    const y = ry * Math.sin(a);
    pts.push(map([cx + x * c - y * s, cy + x * s + y * c]));
  }
  return closedPath(pts);
}

function placer(o: Placed, R: number, scale: number, mirror: boolean, rotDeg: number) {
  const c = Math.cos(rotDeg * D);
  const s = Math.sin(rotDeg * D);
  const k = o.s * scale * (R / 100);
  return ([x, y]: Pt): Pt => {
    const mx = (mirror ? -x : x) * k;
    const my = y * k;
    return [o.x * R + mx * c - my * s, o.y * R + mx * s + my * c];
  };
}

/** The notification dot: on the outline at NOTIF_ANGLE, following the real radius and the body's squash, offset and drift. */
function notifyDot(n: number, p: Sil, s: Sil, R: number): AssistantFrame["notify"] {
  if (n < 0.01) return { cx: 0, cy: 0, r: 0, notch: 0, opacity: 0 };
  const a = NOTIF_ANGLE * D;
  const ux = Math.cos(a) * NOTIF_DIST;
  const uy = Math.sin(a) * NOTIF_DIST;
  const fit = radiusAt(p.r, Math.atan2(uy, ux) - p.rot);
  const r = NOTIF_R * R * n;
  return {
    cx: r1((ux * fit * s.sx + s.cx) * R),
    cy: r1((uy * fit * s.sy + s.cy) * R),
    r: r1(r),
    notch: r1(r + NOTIF_MARGIN * R * Math.min(1, n)),
    opacity: r2(clamp(n * 1.6)),
  };
}

/** The noted badge: a circle at the body's lower right with a check inside (absolute coordinates, like the props). */
const BADGE_AT: Pt = [70, 68];
const BADGE_R = 34;
function badgePaths(b: number, R: number, dx: number, dy: number): AssistantFrame["badge"] {
  if (b < 0.01) return { cx: 0, cy: 0, r: 0, opacity: 0, check: "M0 0Z", strokeWidth: 0 };
  const r = BADGE_R * (0.6 + 0.4 * b) * (R / 100);
  const [cx, cy] = [BADGE_AT[0] * (R / 100) + dx, BADGE_AT[1] * (R / 100) + dy];
  const pt = ([x, y]: Pt) => `${r1(cx + x * r)} ${r1(cy + y * r)}`;
  return { cx: r1(cx), cy: r1(cy), r: r1(r), opacity: r2(clamp(b * 1.6)), check: `M${pt([-0.4, 0.02])}L${pt([-0.1, 0.34])}L${pt([0.42, -0.3])}`, strokeWidth: r1(r * 0.27) };
}

const EMPTY: Shape = { d: "M0 0Z", opacity: 0 };

/** A mitten: palm plus a thumb nub, origin at the wrist, fingers up. */
function mitten(h: Placed, R: number, mirror: boolean): { thumb: Shape; palm: Shape } {
  if (h.s < 0.01) return { thumb: EMPTY, palm: EMPTY };
  const map = placer(h, R, 1.9, mirror, h.rot);
  return {
    thumb: { d: ellipse(-13.5, -13, 5.6, 8.5, -38, map), opacity: 1 },
    palm: { d: ellipse(0, -16.5, 12.5, 16.5, 0, map), opacity: 1 },
  };
}

function lensPaths(l: Placed, R: number): { ring: Shape; handle: Shape } {
  if (l.s < 0.01) return { ring: EMPTY, handle: EMPTY };
  const map = placer(l, R, 1.8, false, 0);
  const a = map([14, 14]);
  const b = map([30, 30]);
  const o = r2(clamp(l.s * 1.5));
  return { ring: { d: ellipse(0, 0, 20, 20, 0, map), opacity: o }, handle: { d: `M${r1(a[0])} ${r1(a[1])}L${r1(b[0])} ${r1(b[1])}`, opacity: o } };
}

function pagePaths(p: Placed, R: number): { sheet: Shape; lines: Shape } {
  if (p.s < 0.01) return { sheet: EMPTY, lines: EMPTY };
  const map = placer(p, R, 1.7, false, p.rot * 57.3);
  const corners: Pt[] = [];
  const rr = 6;
  const quarter = (cx: number, cy: number, from: number) => {
    for (let i = 0; i <= 4; i++) {
      const a = (from + (i / 4) * 90) * D;
      corners.push(map([cx + rr * Math.cos(a), cy + rr * Math.sin(a)]));
    }
  };
  quarter(25, -19, -90);
  quarter(25, 19, 0);
  quarter(-25, 19, 90);
  quarter(-25, -19, 180);
  const line = (y: number, x2: number) => {
    const s = map([-20, y]);
    const e = map([x2, y]);
    return `M${r1(s[0])} ${r1(s[1])}L${r1(e[0])} ${r1(e[1])}`;
  };
  const o = r2(clamp(p.s * 1.5));
  return {
    sheet: { d: `M${corners.map((c) => `${r1(c[0])} ${r1(c[1])}`).join("L")}Z`, opacity: o },
    lines: { d: line(-12, 20) + line(0, 20) + line(12, 8), opacity: o },
  };
}
