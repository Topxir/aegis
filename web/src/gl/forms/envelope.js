// Envelope: thick black-glass plate, four flaps at slightly different heights, each
// hatched in its own direction, and a wax seal with a small shield pressed into it.
import { lit } from './pack.js';
import { chain, ink, inset, loop, merge, mix, patch, phase, polar, shader, turning, TURN, sample, sat, shieldEdge, slab, smooth, TAU, thin, share } from './shield.js';

export const pose = { rot: [0.13, -0.40, 0.06], sway: 0.13, side: 0.435, up: 0.0, dist: 5.9, glow: [0, -0.10, 0.30, 0.9, 0.40], heat: 0.7 };

const W = 1.15, H = 0.76, D = 0.10, BV = 0.022;           // half width, half height, half thickness
const SEAL = [0, -0.10], RS = 0.262;
const M = 0.035;                                         // flaps start this far inside the plate
// Rounded corner at b between a and c.
const round = (a, b, c, r, n = 6) => {
  const u = (p) => { const l = Math.hypot(p[0] - b[0], p[1] - b[1]); return [(p[0] - b[0]) / l, (p[1] - b[1]) / l]; }, p = u(a), q = u(c), out = [];
  for (let i = 0; i <= n; i++) { const t = i / n, s = 1 - t; out.push([b[0] + r * (p[0] * s * s + q[0] * t * t), b[1] + r * (p[1] * s * s + q[1] * t * t)]); }
  return out;
};
const X = W - M, Y = H - M;
// Counter-clockwise polygons with their front height; `fold` is the outer edge.
const FLAPS = {
  left: { p: [[-X, Y - 0.02], [-X, -Y + 0.02], ...round([-X, -Y], [0.02, -0.02], [-X, Y], 0.10)], z: D + 0.022 },
  right: { p: [[X, -Y + 0.02], [X, Y - 0.02], ...round([X, Y], [-0.02, -0.02], [X, -Y], 0.10)], z: D + 0.022 },
  low: { p: [[-X + 0.02, -Y], [X - 0.02, -Y], ...round([X, -Y], [0, 0.10], [-X, -Y], 0.16)], z: D + 0.046 },
  top: { p: [[X - 0.01, Y], [-X + 0.01, Y], ...round([-X, Y], [0, -0.22], [X, Y], 0.20)], z: D + 0.076 },
};
const plate = [...round([-W, H], [-W, -H], [W, -H], 0.05, 3), ...round([-W, -H], [W, -H], [W, H], 0.05, 3), ...round([W, -H], [W, H], [-W, H], 0.05, 3), ...round([W, H], [-W, H], [-W, -H], 0.05, 3)];
const SZ = FLAPS.top.z;                                  // the seal sits on the top flap
const rim = (a) => RS * (1 + 0.045 * Math.sin(3 * a + 0.7) + 0.030 * Math.sin(5 * a + 2.1) + 0.022 * Math.sin(8 * a + 0.4) + 0.012 * Math.sin(13 * a));
const S = 0.104, mark = () => (mark.f ??= polar(shieldEdge(0).flat())); // the small shield, scaled by S
const inShield = (a, k) => mark()(a) * S * k;
const SEAT = SZ + 0.052, TOPZ = SZ + 0.088;

export function geometry() {
  const parts = [];                                       // front to back: what is covered is never shaded
  const dirs = { left: [1, 0], right: [1, 0], low: [0.5, 0.86], top: [0, 1] };
  const at = (f, z) => (u) => { const a = u * TAU, r = f(a); return [SEAL[0] + r * Math.cos(a), SEAL[1] + r * Math.sin(a), z]; };
  // uv.x tells the material: 20.. rim of the wax, 30.. its pressed floor, 40.. the shield
  const strip = (part, list, hint, wrapN = 72) => parts.push(patch(wrapN, list.length - 1, (u, v) => {
    const f = v * (list.length - 1), i = Math.min(list.length - 2, Math.floor(f)), a = list[i](u), b = list[i + 1](u); return [0, 1, 2].map((q) => mix(a[q], b[q], f - i));
  }, { wrap: true, hint, uv: (u, v) => [part + v, 0] }));
  const out = (p) => [p[0] - SEAL[0], p[1] - SEAL[1], 0.15], front = () => [0, 0, 1], k = (m) => (a) => rim(a) * m;
  const disc = (a) => RS * 0.70 * (1 + 0.012 * Math.sin(5 * a));
  strip(20, [at(k(1), SZ - 0.004), at(k(1.03), SZ + 0.030), at(k(1.0), SZ + 0.066), at(k(0.93), TOPZ), at(k(0.84), TOPZ + 0.004), at(k(0.77), TOPZ - 0.010)], out);
  strip(30, [at(k(0.77), TOPZ - 0.010), at(disc, SEAT)], front);
  strip(31, [at(disc, SEAT), at((a) => inShield(a, 1.08), SEAT - 0.004)], front);
  strip(40, [at((a) => inShield(a, 1.08), SEAT - 0.004), at((a) => inShield(a, 0.98), SEAT + 0.026)], front);
  strip(41, [at((a) => inShield(a, 0.98), SEAT + 0.026), at((a) => inShield(a, 0.45), SEAT + 0.036), at(() => 0, SEAT + 0.040)], front);
  parts.push(...['top', 'low', 'left', 'right'].map((k) => slab(FLAPS[k].p, D - 0.002, FLAPS[k].z, 0.014, { dir: dirs[k] })), slab(plate, -D, D, BV, { back: true }));
  return merge(parts);
}

// Where a line through p along d enters and leaves a convex polygon.
const clip = (P, p, d, off) => {
  let a = -9, b = 9;
  for (let i = 0; i < P.length; i++) {
    const q = P[i], r = P[(i + 1) % P.length], n = [-(r[1] - q[1]), r[0] - q[0]];
    const len = Math.hypot(...n); if (len < 1e-6) continue;
    const den = n[0] * d[0] + n[1] * d[1], num = n[0] * (q[0] - p[0]) + n[1] * (q[1] - p[1]) + off * len;
    if (Math.abs(den) < 1e-9) { if (num > 0) return null; } else if (den > 0) a = Math.max(a, num / den); else b = Math.min(b, num / den);
  }
  return b - a > 0.012 ? [a, b] : null;
};

export function body(kit) {
  const uTurn = turning(), uLift = { value: 0 }, uGlow = { value: 1 }, n = (x) => x.toFixed(4);
  const paper = kit.mesh(geometry(), {
    roughness: 0.27, reflect: 0.10, grooves: 44, depth: 0.26, rim: 1.1, hot: 0.8,
    uniforms: { uTurn, uLift, uGlow },
    pars: /* glsl */ `${TURN} uniform float uLift, uGlow;
      // distance to the free edges of a flap that hangs from y0 and has its tip at y1; > 0 outside
      float edge(vec2 p, float y0, float y1) {
        vec2 d = normalize(vec2(abs(y1 - y0), ${n(X)}));
        return dot(vec2(abs(p.x), (p.y - y1) * sign(y0 - y1)) , vec2(d.x, -d.y));
      }`,
    detail: /* glsl */ `
      float part = s.uv.x, up = dot(s.n, uTurn[2]), z = s.p.z;
      vec2 q = s.p.xy - vec2(${n(SEAL[0])}, ${n(SEAL[1])});
      float r = length(q);
      if (part > 19.) {                                    // sealing wax: light wanders inside, the rim is thick and dark
        vec3 b = vec3(noise(s.p * 13.).r, noise(s.p * 13. + 4.).r, .5) - .5;
        s.n = normalize(s.n + uTurn * b * (part < 30. ? .55 : .22));
        float core = exp(-r * r * 42.), press = step(39., part);
        s.base = vec3(.060, .0022, .0014);
        s.emit = RED * (.035 + .13 * (1. - s.nv) + (.62 + .55 * press) * core * uGlow) * mix(1., .62, step(29.9, part) * (1. - press));
        s.rough = .20; s.reflect = .055; s.groove = 0.;
        vec3 h = normalize(s.v + vec3(-.42, .68, .60));
        float g = max(dot(s.n, h), 0.); g *= g; g *= g; g *= g; g *= g; g *= g; g *= g;
        s.emit += vec3(1., .86, .82) * g * 1.1;
      } else if (z > 0.) {
        float top = step(${n(D + 0.056)}, z), low = step(${n(D + 0.028)}, z) - top, side = step(${n(D + 0.006)}, z) - top - low;
        float t0 = edge(s.p.xy, ${n(Y)}, -.22), t1 = edge(s.p.xy, ${n(-Y)}, .10);
        // every flap is a sheet under tension: it lies flat at the fold and bows towards its tip
        vec2 lean = top * vec2(s.p.x * .30, .24 + .50 * (s.p.y - .10) + uLift)
                  + low * vec2(s.p.x * .22, .30 + .55 * (s.p.y + .55))
                  + side * vec2(s.p.x * .16 - sign(s.p.x) * .02, .26 + .42 * s.p.y);
        s.n = normalize(s.n + uTurn * vec3(lean, 0.) * smoothstep(.3, .9, up));
        // what lies lower gets the shadow of what lies above it
        float dark = mix(smoothstep(-.005, .11 + uLift * .35, t0), 1., top) * mix(1., smoothstep(-.005, .08, t1), side);
        dark *= smoothstep(${n(RS * 0.92)}, ${n(RS * 1.32)}, r + (1. - top) * .5);
        s.reflect *= .15 + .85 * dark; s.rough = mix(.5, s.rough, dark);
        float fold = smoothstep(.97, .80, up) * smoothstep(.1, .4, up) * (top + low + side);
        s.emit = vec3(.55, .66, .82) * fold * (.035 + .16 * max(dot(s.n, vec3(-.5, .66, .56)), 0.));
        s.emit += RED * (.10 * exp(-max(r - .24, 0.) * 9.) * uGlow);
        s.groove = up;
      } else s.groove = 0.;` });
  return {
    meshes: [paper],
    update({ time, matrix }) {
      uTurn.value.setFromMatrix4(matrix);
      // the flap draws breath: strands lie on it, so only its light and its shadow move
      const p = phase(time, 9, 5, 0);
      uLift.value = p < 0 ? 0 : 0.17 * (smooth(0, 0.42, p) - smooth(0.52, 1, p));
      uGlow.value = 1 + 0.22 * Math.sin(time * 1.1) + 0.05 * Math.sin(time * 2.7);
    },
  };
}

export function lines() {
  const L = 0.014, light = shader(pose.rot);
  const LEAN = { left: [-0.35, 0.25], right: [0.35, 0.25], low: [0, -0.35], top: [0, 0.5] };
  // Hatching: lines leave the fold and stop at different depths, so the tone
  // grows denser towards the fold.
  const hatch = (name, dir, bend) => {
    const F = FLAPS[name], P = F.p, l = Math.hypot(...dir), d = dir.map((x) => x / l), nrm = [-d[1], d[0]];
    const off = P.map((p) => p[0] * nrm[0] + p[1] * nrm[1]), lo = Math.min(...off) + 0.08, hi = Math.max(...off) - 0.08;
    return (i, n) => {
      const o = mix(lo, hi, (i + 0.5) / n), c = clip(P, [nrm[0] * o, nrm[1] * o], d, 0.055) || [0, 0.001];
      const end = [1, 0.50, 0.76, 0.34][i % 4];
      return (t) => {
        const s = mix(c[0], mix(c[0], c[1], end), t), w = bend * Math.sin((s - c[0]) * 26);
        return [nrm[0] * (o + w) + d[0] * s, nrm[1] * (o + w) + d[1] * s, F.z + L, lit((i % 2 ? 0.20 : 0.40) * light(...LEAN[name], 1) * (1 - 0.45 * t)), 0];
      };
    };
  };
  const outline = (P, z, g) => { // lines facing the light swell, the others thin out
    const m = P.length, f = chain(P.map((p, i) => {
      const a = P[(i - 1 + m) % m], b = P[(i + 1) % m];
      return [...p, z, g * light(0.9 * (b[1] - a[1]) / (Math.hypot(b[0] - a[0], b[1] - a[1]) || 1), -0.9 * (b[0] - a[0]) / (Math.hypot(b[0] - a[0], b[1] - a[1]) || 1), 1)];
    }), true);
    return ink(f);
  };
  const flap = (name, d, g) => { const f = outline(inset(FLAPS[name].p, d), FLAPS[name].z + L, g); return () => f; };
  const wave = (i, n) => {                              // guilloche band along the free edges of the top flap
    const P = inset(FLAPS.top.p, 0.047), pts = P.slice(1), m = 5, k = i % m, ph = (TAU * Math.floor(i / m)) / Math.max(1, Math.round(n / m));
    pts.push(P[0]);
    const f = (wave.run ??= resampleRun(pts));
    return (t) => {
      const u = (k + t / 0.94) / m, p = sample(f, Math.min(1, u)), q = sample(f, Math.min(1, u + 0.004)), o = sample(f, Math.max(0, Math.min(1, u) - 0.004)), x = q[0] - o[0], y = q[1] - o[1], l = Math.hypot(x, y) || 1;
      const w = 0.017 * Math.sin(u * TAU * 25 + ph);
      return [p[0] - (y / l) * w, p[1] + (x / l) * w, FLAPS.top.z + L, lit(0.34), 0];
    };
  };
  const resampleRun = (pts) => { const out = [], Ls = [0]; for (let i = 1; i < pts.length; i++) Ls.push(Ls[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1])); const all = Ls[Ls.length - 1]; for (let k = 0, i = 1; k <= 240; k++) { const d = (all * k) / 240; while (i < Ls.length - 1 && Ls[i] < d) i++; const s = sat((d - Ls[i - 1]) / (Ls[i] - Ls[i - 1] || 1)); out.push([mix(pts[i - 1][0], pts[i][0], s), mix(pts[i - 1][1], pts[i][1], s)]); } return out; };
  const on = (f, z, g, tone) => loop((a) => { const r = f(a); return [SEAL[0] + r * Math.cos(a), SEAL[1] + r * Math.sin(a), z, lit(g), tone]; });
  const object = [
    // 1. the pressed shield, red
    [8, (i) => { const k = [1.0, 1.0, 1.0, 0.80, 0.80, 0.60, 0.42, 0.24][i % 8]; return on((a) => inShield(a, k), SEAT + 0.05, i < 2 ? 0.7 : i < 5 ? 0.2 : 0.06, 0.97); }],
    [6, (i, n) => on((a) => inShield(a, 1.16 + 0.12 * i), SEAT + 0.014, 0.06, mix(0.8, 0.35, i / n))],
    // 2. wax
    [30, (i, n) => on((a) => mix(inShield(a, 1.5), rim(a) * 0.76, Math.pow(i / (n - 1), 0.8)), mix(SEAT + 0.012, TOPZ + 0.004, Math.pow(i / (n - 1), 3)), 0.07, mix(0.8, 0.45, i / (n - 1)))],
    [22, (i, n) => { const q = i / (n - 1), b = mix(-0.25, Math.PI * 0.60, q); return on((a) => rim(a) * (0.90 + 0.125 * Math.sin(b)), SZ + 0.045 + 0.06 * Math.cos(b), i % 5 ? 0.06 : 0.12, 0.35); }],
    [3, () => on((a) => rim(a) * 1.045, SZ + 0.032, 0.3, 0.4)],
    [60, (i, n) => { const a = (TAU * i) / n - Math.PI / 2; return (t) => { const b = mix(-0.7, Math.PI * 0.62, t), r = rim(a + 0.05 * t) * (0.90 + 0.14 * Math.sin(b)); return [SEAL[0] + r * Math.cos(a + 0.05 * t), SEAL[1] + r * Math.sin(a + 0.05 * t), SZ + 0.045 + 0.06 * Math.cos(b), lit(0.05), 0.35]; }; }],
    // 3. hatching
    [62, hatch('left', [1, 0.10], 0)],
    [104, hatch('low', [0.42, 1], 0)],
    [112, hatch('top', [0, -1], 0.006)],
    [62, hatch('right', [-1, 0.10], 0)],
    // 4. contours
    [20, wave],
    [4, flap('top', 0.012, 0.8)], [3, flap('top', 0.026, 0.34)], [3, flap('top', 0.070, 0.3)],
    [3, flap('low', 0.012, 0.75)], [3, flap('low', 0.030, 0.3)], [2, flap('low', 0.052, 0.14)],
    [3, flap('left', 0.012, 0.45)], [3, flap('left', 0.032, 0.16)], [3, flap('right', 0.012, 0.45)], [3, flap('right', 0.032, 0.16)],
    [4, () => outline(plate.map(([x, y]) => [x * 1.004, y * 1.006]), D - BV + 0.004, 0.9)],
    [4, () => outline(inset(plate, BV), D + L, 0.4)],
    [26, (i, n) => outline(plate.map(([x, y]) => [x * 1.009, y * 1.014]), mix(D - BV - 0.02, -D + BV, i / n), 0.14)],
    [4, () => outline(plate.map(([x, y]) => [x * 1.004, y * 1.006]), -D + BV - 0.004, 0.4)],
    [30, (i, n) => outline(inset(plate, mix(0.03, 0.6, i / n)), -D - L, 0.1)],
  ];
  const field = [[1, (i, n, r) => {
    const q = (i % 2 ? 1 : -1) * 3 * ((i + 0.5) / n), y0 = q + (r() - 0.5) * 2, y1 = (r() < 0.3 ? -q : q) + (r() - 0.5) * 2, z = mix(-3.4, -0.9, r()), b = (r() - 0.5) * 2.2;
    return thin(i, 4, (t) => [mix(-7, 7, t), mix(y0, y1, smooth(0.15, 0.85, t)) + b * Math.sin(Math.PI * t), z, 15, 0]);
  }]];
  return { object: share(object), field, seed: 17 };
}
