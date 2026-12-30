// Shield: heavy heater shield, bevelled rim, raised inner border, sunburst and
// rosette around a deep keyhole. The first half of this file holds the small
// toolbox (curves, surface patches, slabs) that the other forms import.
import { BufferGeometry, Euler, Float32BufferAttribute, Matrix3, Matrix4, Vector3 } from 'three';
import { mergeGeometries } from 'three/addons/utils/BufferGeometryUtils.js';
import { lit } from './pack.js';

/* ---------- toolbox: numbers ---------- */

export const LAST = 47;                 // a strand has LAST + 1 points
export const TAU = Math.PI * 2;
export const mix = (a, b, t) => a + (b - a) * t;
export const sat = (x) => Math.min(1, Math.max(0, x));
export const smooth = (a, b, x) => { const t = sat((x - a) / (b - a)); return t * t * (3 - 2 * t); };
export function rng(a) {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/* ---------- toolbox: strands ---------- */

// Strands fade in and out over 6 % of their length. A closed curve therefore
// runs 6 % past its start: the two fades add up to one and no gap shows.
export const loop = (f, a0 = -Math.PI / 2) => (t) => f(a0 + (TAU * t) / 0.94);
// Piece i of n of a closed curve, overlapping its neighbours the same way.
export const arc = (i, n, f, a0 = -Math.PI / 2) => (t) => f(a0 + (TAU * (i + t / 0.94)) / n);

const dist = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], (a[2] || 0) - (b[2] || 0));
const lerpP = (a, b, t) => { const n = a.length, o = new Array(n); for (let i = 0; i < n; i++) o[i] = a[i] + (b[i] - a[i]) * t; return o; };
const lengths = (run) => { const L = [0]; for (let i = 1; i < run.length; i++) L.push(L[i - 1] + dist(run[i], run[i - 1])); return L; };
export function resample(run, n) {      // n + 1 points, even by length
  const L = lengths(run), end = L[L.length - 1], out = [];
  for (let k = 0, i = 1; k <= n; k++) {
    const d = (end * k) / n;
    while (i < L.length - 1 && L[i] < d) i++;
    out.push(lerpP(run[i - 1], run[i], sat((d - L[i - 1]) / (L[i] - L[i - 1] || 1))));
  }
  return out;
}
export const sample = (run, u) => {     // run is evenly spaced
  const f = sat(u) * (run.length - 1), i = Math.min(run.length - 2, Math.floor(f));
  return lerpP(run[i], run[i + 1], f - i);
};
// A strand along several runs. Every joint gets its own point, so corners stay sharp.
export function poly(runs, closed) {
  const len = runs.map((q) => { const L = lengths(q); return L[L.length - 1]; });
  const all = len.reduce((a, b) => a + b, 0);
  let list = runs, l = len;
  if (closed) {
    let extra = (all * 0.06) / 0.94;
    list = [...runs]; l = [...len];
    for (let i = 0; extra > 1e-6; i++) {
      const part = Math.min(extra, len[i]), whole = resample(runs[i], 24);
      list.push(resample([0, 0.25, 0.5, 0.75, 1].map((q) => sample(whole, (q * part) / len[i])), 4)); l.push(part); extra -= part;
    }
  }
  const sum = l.reduce((a, b) => a + b, 0), cnt = l.map((x) => Math.max(1, Math.round((LAST * x) / sum)));
  let diff = LAST - cnt.reduce((a, b) => a + b, 0);
  while (diff) {
    let best = 0;
    for (let i = 1; i < cnt.length; i++) if ((l[i] / cnt[i] - l[best] / cnt[best]) * diff > 0 && (diff > 0 || cnt[i] > 1)) best = i;
    cnt[best] += Math.sign(diff); diff -= Math.sign(diff);
  }
  const pts = [list[0][0]];
  list.forEach((run, i) => pts.push(...resample(run, cnt[i]).slice(1)));
  return (t) => pts[Math.round(t * LAST)];
}
export const chain = (pts, closed) => poly((closed ? pts.map((p, i) => [p, pts[(i + 1) % pts.length]]) : pts.slice(1).map((p, i) => [pts[i], p])), closed);
// Many short ticks in one strand: a square wave between two edges, f(x, side).
export const ticks = (from, to, f) => (t) => {
  const k = Math.round(t * LAST), step = (to - from) / 23.5;
  return f(from + (k >> 1) * step, ((k + 1) >> 1) & 1);
};
// Radius by angle around c, for outlines that are star-shaped from there.
export function polar(pts, c = [0, 0], N = 720) {
  const all = pts.map((p) => [Math.atan2(p[1] - c[1], p[0] - c[0]), Math.hypot(p[0] - c[0], p[1] - c[1])]).sort((a, b) => a[0] - b[0]);
  const table = new Float32Array(N + 1);
  for (let i = 0, j = 0; i <= N; i++) {
    const a = -Math.PI + (TAU * i) / N;
    while (j < all.length && all[j][0] < a) j++;
    const q = all[j % all.length], p = all[(j - 1 + all.length) % all.length];
    let span = q[0] - p[0]; if (span <= 0) span += TAU;
    let d = a - p[0]; if (d < 0) d += TAU;
    table[i] = mix(p[1], q[1], sat(d / span));
  }
  return (a) => {
    const f = ((((a + Math.PI) / TAU) % 1) + 1) % 1 * N, i = Math.floor(f);
    return mix(table[i], table[Math.min(i + 1, N)], f - i);
  };
}

// Parts are written with their strand count on a desktop; the scene wants shares of one.
export const share = (parts) => { const all = parts.reduce((s, p) => s + p[0], 0); return parts.map(([n, f]) => [n / all, f]); };

/* ---------- toolbox: light ---------- */

// The engraver's light comes from the upper left. shader(rot) gives, for a normal in the space of an
// object standing in that pose, how bright a line on such a surface is: .3 in the shade, 1.25 full on.
export function shader([x, y, z], order = 'YXZ') {
  const L = new Vector3(-0.50, 0.66, 0.56).applyMatrix4(new Matrix4().makeRotationFromEuler(new Euler(x, y, z, order)).transpose());
  return (a, b, c) => 0.3 + 0.95 * Math.max(0, (a * L.x + b * L.y + c * L.z) / (Math.hypot(a, b, c) || 1));
}
// A strand whose 4th value is a plain brightness 0..2 (it may be interpolated), packed for the scene.
export const ink = (f, group = 0) => (t) => { const p = f(t); return [p[0], p[1], p[2], lit(p[3], group), p[4] || 0]; };
// The field pays for the bodies: strand i of every `each` shrinks to a dark point on its own path and costs nothing.
export const thin = (i, each, f) => { if (i % each) return f; const [x, y, z] = f(0.5), p = [x, y, z, lit(0, 5), 0]; return () => p; };
// Bodies: the rotation of the object as a uniform, so `detail` can bend normals in object space.
export const turning = () => ({ value: new Matrix3() });
export const TURN = 'uniform mat3 uTurn;';
// A pulse that rises and falls once in `len` of every `period` seconds: 0..1, and -1 in the pause.
export const phase = (t, period, len, shift = 0) => { const x = (((t + shift) % period) + period) % period; return x < len ? x / len : -1; };

/* ---------- toolbox: surfaces ---------- */

const geo = (pos, nor, tex, idx) => {
  const g = new BufferGeometry();
  g.setAttribute('position', new Float32BufferAttribute(pos, 3));
  g.setAttribute('normal', new Float32BufferAttribute(nor, 3));
  g.setAttribute('uv', new Float32BufferAttribute(tex, 2));
  g.setIndex(idx);
  return g;
};
export const merge = (list) => mergeGeometries(list);
const steps = (n) => (typeof n === 'number' ? Array.from({ length: n + 1 }, (_, i) => i / n) : n);
// Smooth surface P(u, v). `hint(p)` points roughly outwards and settles the
// orientation; `uv(u, v, p)` returns [along the engraving, across it].
export function patch(us, vs, P, { hint = (p) => p, uv = () => [0, 0], wrap = false } = {}) {
  const U = steps(us), V = steps(vs), pos = [], nor = [], tex = [], idx = [];
  const u0 = U[0], u1 = U[U.length - 1], v0 = V[0], v1 = V[V.length - 1];
  const du = (u1 - u0) / (U.length - 1) / 2, dv = (v1 - v0) / (V.length - 1) / 2;
  const normal = (u, v) => {
    const a = P(wrap ? u - du : Math.max(u0, u - du), v), b = P(wrap ? u + du : Math.min(u1, u + du), v);
    const c = P(u, Math.max(v0, v - dv)), d = P(u, Math.min(v1, v + dv));
    const x = [b[0] - a[0], b[1] - a[1], b[2] - a[2]], y = [d[0] - c[0], d[1] - c[1], d[2] - c[2]];
    return [x[1] * y[2] - x[2] * y[1], x[2] * y[0] - x[0] * y[2], x[0] * y[1] - x[1] * y[0]];
  };
  let sign = 0;
  for (const v of V) for (const u of U) {
    const p = P(u, v); let n = normal(u, v), l = Math.hypot(...n);
    if (l < 1e-9) { n = normal(u, v + (v < (v0 + v1) / 2 ? dv : -dv)); l = Math.hypot(...n) || 1; }
    n = n.map((x) => x / l);
    const h = hint(p, u, v); sign += (n[0] * h[0] + n[1] * h[1] + n[2] * h[2]) / (Math.hypot(...h) || 1);
    pos.push(p[0], p[1], p[2]); nor.push(...n); tex.push(...uv(u, v, p));
  }
  if (sign < 0) for (let i = 0; i < nor.length; i++) nor[i] = -nor[i];
  const w = U.length, tri = (a, b, c) => {
    const e = (i, j, k) => pos[i * 3 + k] - pos[j * 3 + k], x = [0, 1, 2].map((k) => e(b, a, k)), y = [0, 1, 2].map((k) => e(c, a, k));
    const n = [x[1] * y[2] - x[2] * y[1], x[2] * y[0] - x[0] * y[2], x[0] * y[1] - x[1] * y[0]];
    if (Math.hypot(...n) < 1e-10) return;
    const s = [0, 1, 2].reduce((q, k) => q + n[k] * (nor[a * 3 + k] + nor[b * 3 + k] + nor[c * 3 + k]), 0);
    if (s < 0) idx.push(a, c, b); else idx.push(a, b, c);
  };
  for (let j = 0; j < V.length - 1; j++) for (let i = 0; i < w - 1; i++) {
    const a = j * w + i; tri(a, a + 1, a + w + 1); tri(a, a + w + 1, a + w);
  }
  return geo(pos, nor, tex, idx);
}
// Convex polygon (counter-clockwise) moved inwards by d.
export const inset = (pts, d) => pts.map((p, i) => {
  const a = pts[(i - 1 + pts.length) % pts.length], b = pts[(i + 1) % pts.length];
  const la = Math.hypot(p[0] - a[0], p[1] - a[1]), lb = Math.hypot(b[0] - p[0], b[1] - p[1]);
  const n = [-(p[1] - a[1]) / la, (p[0] - a[0]) / la], m = [-(b[1] - p[1]) / lb, (b[0] - p[0]) / lb];
  const k = d / (1 + n[0] * m[0] + n[1] * m[1]);
  return [p[0] + (n[0] + m[0]) * k, p[1] + (n[1] + m[1]) * k];
});
// Flat convex plate from z0 to z1 with a bevel on the front edge (and the back edge if `back`).
export function slab(pts, z0, z1, bevel, { dir = [1, 0], back = false } = {}) {
  const pos = [], nor = [], tex = [], idx = [], n = pts.length, inner = inset(pts, bevel);
  const face = (ring, z, s) => {
    const o = pos.length / 3;
    for (const [x, y] of ring) { pos.push(x, y, z); nor.push(0, 0, s); tex.push(x * dir[0] + y * dir[1], -x * dir[1] + y * dir[0]); }
    for (let i = 1; i < n - 1; i++) if (s > 0) idx.push(o, o + i, o + i + 1); else idx.push(o, o + i + 1, o + i);
  };
  const band = (A, za, B, zb) => {      // A outside or below, B inside or above
    let run = 0;
    for (let i = 0; i < n; i++) {
      const j = (i + 1) % n, a = A[i], b = A[j], c = B[j], d = B[i], l = Math.hypot(b[0] - a[0], b[1] - a[1]), o = pos.length / 3;
      const e = [b[0] - a[0], b[1] - a[1], 0], f = [d[0] - a[0], d[1] - a[1], zb - za];
      let q = [e[1] * f[2], -e[0] * f[2], e[0] * f[1] - e[1] * f[0]]; const m = Math.hypot(...q) || 1; q = q.map((x) => x / m);
      const h = Math.hypot(...f);
      pos.push(a[0], a[1], za, b[0], b[1], za, c[0], c[1], zb, d[0], d[1], zb); nor.push(...q, ...q, ...q, ...q);
      tex.push(run, 0, run + l, 0, run + l, h, run, h); idx.push(o, o + 1, o + 2, o, o + 2, o + 3); run += l;
    }
  };
  face(inner, z1, 1); band(pts, z1 - bevel, inner, z1); band(pts, back ? z0 + bevel : z0, pts, z1 - bevel);
  if (back) { band(inner, z0, pts, z0 + bevel); face(inner, z0, -1); }
  return geo(pos, nor, tex, idx);
}

/* ---------- the outline ---------- */

const bez = (a, b, c, d, t) => {
  const s = 1 - t;
  return [0, 1].map((i) => s * s * s * a[i] + 3 * s * s * t * b[i] + 3 * s * t * t * c[i] + t * t * t * d[i]);
};
const [TOP, SIDE] = [ // right half of the app icon, from the top to the corner and down to the tip
  [[[14, 1.4], [18.1, 3.8], [22.2, 4.7], [26.2, 4.9]]],
  [[[26.2, 4.9], [26.2, 8.3], [26.2, 11.8], [26.2, 15.2]], [[26.2, 15.2], [26.2, 22.5], [21.5, 28], [14, 30.6]]],
].map((q) => {
  const p = [];
  q.forEach((c, j) => { for (let i = j ? 1 : 0; i <= 32; i++) p.push(bez(...c, i / 32)); });
  return p.map(([x, y]) => [(x - 14) / 12.6, (15.2 - y) / 12.6]);
});
const cut = (a, b, c, d) => { // where two segments cross, or null
  const x = b[0] - a[0], y = b[1] - a[1], u = d[0] - c[0], v = d[1] - c[1], k = x * v - y * u;
  if (Math.abs(k) < 1e-12) return null;
  const s = ((c[0] - a[0]) * v - (c[1] - a[1]) * u) / k, t = ((c[0] - a[0]) * y - (c[1] - a[1]) * x) / k;
  return s >= -1e-6 && s <= 1 + 1e-6 && t >= -1e-6 && t <= 1 + 1e-6 ? [a[0] + x * s, a[1] + y * s] : null;
};
const edges = new Map();
// The outline moved inwards by d, as four even runs, counter-clockwise from the tip.
export function shieldEdge(d) {
  const key = Math.round(d * 1e4);
  if (edges.has(key)) return edges.get(key);
  const move = (q) => q.map((p, i) => {
    const a = q[Math.max(0, i - 1)], b = q[Math.min(q.length - 1, i + 1)], l = Math.hypot(b[0] - a[0], b[1] - a[1]);
    return [p[0] + ((b[1] - a[1]) / l) * d, p[1] - ((b[0] - a[0]) / l) * d];
  });
  let top = d ? move(TOP) : TOP, side = d ? move(SIDE) : SIDE;
  if (d) {
    const axis = (q) => { const i = q.findIndex((p, k) => k && (q[k - 1][0] < 0) !== (p[0] < 0)); if (i < 0) return null; const s = q[i - 1][0] / (q[i - 1][0] - q[i][0]); return [i, [0, mix(q[i - 1][1], q[i][1], s)]]; };
    const a = axis(top), b = axis(side);
    if (a) top = [a[1], ...top.slice(a[0])];
    if (b) side = [...side.slice(0, b[0]), b[1]];
    done: for (let i = top.length - 1; i > 0; i--) for (let j = 1; j < 30; j++) {
      const x = cut(top[i - 1], top[i], side[j - 1], side[j]);
      if (x) { top = [...top.slice(0, i), x]; side = [x, ...side.slice(j)]; break done; }
    }
  }
  const flip = (q) => q.map(([x, y]) => [-x, y]);
  const out = [[...side].reverse(), [...top].reverse(), flip(top), flip(side)].map((q) => resample(q, 48));
  edges.set(key, out);
  return out;
}

/* ---------- shield ---------- */

export const pose = { rot: [0.06, -0.38, 0.03], sway: 0.20, side: 0.465, up: 0.02, dist: 5.2, glow: [0, -0.03, 0.30, 1.1, 0.44], heat: 0.8 };

const C = [0, -0.05];                                    // centre of rosette and keyhole
const T = 0.135, RIM = 0.178, LOW = 0.100, BORDER = 0.142, FACE = 0.112, IN = 0.275, FLOOR = -0.11;
const HOLE = 1.14, LIP = 1.30;
const once = (f) => { let v; return () => (v ??= f()); };
const keyhole = once(() => {
  const pts = [], a0 = -Math.PI * 0.335, a1 = Math.PI * 1.335;
  for (let i = 0; i <= 60; i++) { const a = mix(a0, a1, i / 60); pts.push([0.165 * Math.cos(a), 0.12 + 0.165 * Math.sin(a)]); }
  const w = [[-0.140, -0.350], [-0.118, -0.372], [0.118, -0.372], [0.140, -0.350]], all = [pts[60], ...w, pts[0]];
  for (let i = 0; i < 5; i++) for (let k = 1; k < 13; k++) pts.push(lerpP(all[i], all[i + 1], k / 13));
  return polar(pts.map(([x, y]) => [x * HOLE, (y + 0.05) * HOLE - 0.05]), C);
});
const field = once(() => polar(shieldEdge(IN).flat(), C));   // where the domed face ends
const faceZ = (q) => FACE + 0.135 * (1 - q * q);
const onFace = (a, r, up = 0.014) => [C[0] + r * Math.cos(a), C[1] + r * Math.sin(a), faceZ(r / field()(a)) + up];

export function geometry() {
  const parts = [], n = [22, 14, 14, 22];
  const strip = (stations, back) => {                     // stations [inset, z] of one smooth section
    const E = stations.map(([d]) => shieldEdge(d)), m = stations.length - 1;
    for (let r = 0; r < 4; r++) {
      const at = (u, v) => {
        const f = v * m, i = Math.min(m - 1, Math.floor(f)), a = sample(E[i][r], u), b = sample(E[i + 1][r], u);
        return [mix(a[0], b[0], f - i), mix(a[1], b[1], f - i), mix(stations[i][1], stations[i + 1][1], f - i)];
      };
      const [d0, z0] = stations[0], [d1, z1] = stations[m], L = lengths(E[0][r])[48];
      parts.push(patch(n[r], m, at, {
        hint: (p) => { if (back) return [0, 0, -1]; const l = Math.hypot(p[0], p[1]) || 1; return [(p[0] / l) * (z1 - z0), (p[1] / l) * (z1 - z0), d1 - d0]; },
        uv: (u) => [u * L, 0],                             // polished: no grooves
      }));
    }
  };
  strip([[0, -T], [0, T]]);
  strip([[0, T], [0.012, RIM - 0.013], [0.036, RIM]]);
  strip([[0.036, RIM], [0.125, RIM]]);
  strip([[0.125, RIM], [0.150, LOW]]);
  strip([[0.150, LOW], [0.200, LOW]]);
  strip([[0.200, LOW], [0.214, BORDER]]);
  strip([[0.214, BORDER], [0.258, BORDER]]);
  strip([[0.258, BORDER], [IN, FACE]]);
  strip([[0, -T], [0.036, -RIM]], true);
  for (let r = 0; r < 4; r++) {
    const E = shieldEdge(0.036)[r];
    parts.push(patch(n[r], 2, (u, v) => { const p = sample(E, u); return [p[0] * (1 - v), p[1] * (1 - v), -RIM - 0.05 * v * (2 - v)]; }, { hint: () => [0, 0, -1] }));
  }
  // domed face, columns meet the four corners exactly
  const F = shieldEdge(IN), ang = F.map((q) => Math.atan2(q[0][1] - C[1], q[0][0] - C[0])), us = [];
  F.forEach((q, r) => { let a = ang[r], b = ang[(r + 1) % 4]; if (b < a) b += TAU; for (let i = 0; i < n[r]; i++) us.push(mix(a, b, i / n[r])); });
  us.push(us[0] + TAU);
  // uv.x also names the part for the material: below 5 rim, 10.. face, 20.. walls of the cut, 21..22 its floor
  const polarUv = (a, v, p) => [10 + Math.hypot(p[0] - C[0], p[1] - C[1]), a * 0.6], lipUv = () => [5, 0];
  const H = keyhole(), Fr = field(), up = [0, 0, 1], inward = (p) => [C[0] - p[0], C[1] - p[1], 0];
  const ring = (s, z) => (a) => [C[0] + H(a) * s * Math.cos(a), C[1] + H(a) * s * Math.sin(a), typeof z === 'number' ? z : z(a, H(a) * s)];
  const z0 = (a, r) => faceZ(r / Fr(a));
  const between = (A, B) => (a, v) => lerpP(A(a), B(a), v);
  parts.push(patch(us, 9, (a, v) => { const r = mix(Fr(a), H(a) * LIP, v); return [C[0] + r * Math.cos(a), C[1] + r * Math.sin(a), faceZ(r / Fr(a))]; }, { wrap: true, hint: () => up, uv: polarUv }));
  const lift = (a, r) => z0(a, r) + 0.026;
  parts.push(patch(us, 1, between(ring(LIP, z0), ring(LIP - 0.05, lift)), { wrap: true, hint: () => up, uv: lipUv }));
  parts.push(patch(us, 1, between(ring(LIP - 0.05, lift), ring(1.05, lift)), { wrap: true, hint: () => up, uv: lipUv }));
  parts.push(patch(us, 1, between(ring(1.05, lift), ring(1, z0)), { wrap: true, hint: () => up, uv: lipUv }));
  parts.push(patch(us, 2, between(ring(1, z0), ring(0.94, FLOOR)), { wrap: true, hint: inward, uv: (a, v) => [20 + v, 0] }));
  parts.push(patch(us, 1, between(ring(0.94, FLOOR), () => [C[0], C[1], FLOOR]), { wrap: true, hint: () => up, uv: (a, v) => [21 + v, 0] }));
  return merge(parts);
}

export function body(kit) {
  const uTurn = turning(), uSweep = { value: -9 }, uBreath = { value: 1 };
  const glass = kit.mesh(geometry(), {
    roughness: 0.09, reflect: 0.115, grooves: 40, depth: 0.20, rim: 1.4, hot: 0.5,
    uniforms: { uTurn, uSweep, uBreath }, pars: `${TURN} uniform float uSweep, uBreath;`,
    detail: /* glsl */ `
      float part = s.uv.x, up = dot(s.n, uTurn[2]);
      if (part > 19.5) {                                   // the cut: white-hot at the bottom, dying towards the lip
        float d = min(part - 20., 1.), f = max(part - 21., 0.);
        float low = smoothstep(.12, -.42, s.p.y);            // the fire lies at the foot of the hole
        s.emit = RED * mix(.05 + .75 * d * d * d, .30 + (.55 + 1.5 * low) * f, step(1., d)) * uBreath;
        s.base = vec3(0.); s.reflect = 0.; s.n = s.v;       // no mirror in there
      } else {
        vec2 q = s.p.xy + vec2(0., .05);
        // plates are ground a little convex, or a flat face would mirror nothing but the dark room
        s.n = normalize(s.n + uTurn * vec3(q * mix(.42, .62, step(9.5, part)) + vec2(0., .08), 0.) * smoothstep(.2, .8, up));
        if (part > 9.5) {                                   // inner field: matt, sunburst cut into it
          s.rough = .36; s.reflect = .085;
          float r = length(q);
          s.groove = smoothstep(.30, .46, r);
          s.emit = RED * .07 * exp(-max(r - .22, 0.) * 8.) * uBreath;
        }
        float x = dot(s.p.xy, vec2(.80, -.60)) - uSweep, edge = smoothstep(.985, .80, up) * smoothstep(-.2, .1, up);
        s.emit += vec3(.80, .90, 1.) * (exp(-x * x * 26.) * (edge * .70 + .035));
      }` });
  return {
    meshes: [glass],
    update({ time, matrix }) {
      uTurn.value.setFromMatrix4(matrix);
      const s = phase(time, 8.5, 2.4, 1.5);
      uSweep.value = s < 0 ? -9 : mix(-1.7, 1.7, smooth(0, 1, s));
      uBreath.value = 1 + 0.16 * Math.sin(time * 1.25) + 0.04 * Math.sin(time * 3.1);
    },
  };
}

export function lines() {
  const H = keyhole(), Fr = field(), light = shader(pose.rot), paths = new Map();
  // b: brightness in full light; tilt: the surface leans outwards (+) or inwards (-)
  const contour = (d, z, b, tilt, k = 1) => typeof d === 'number' && typeof z === 'number' ? once(() => edgeLine(d, z, b, tilt, k)) : (i, n) => edgeLine(d, z, b, tilt, k, i, n);
  const edgeLine = (d, z, b, tilt, k, i = 0, n = 1) => {
    const e = typeof d === 'number' ? d : mix(d[0], d[1], n > 1 ? i / (n - 1) : 0), h = typeof z === 'number' ? z : mix(z[0], z[1], n > 1 ? i / (n - 1) : 0);
    let run = paths.get(e);                               // [x, y, outward normal] along the closed edge
    if (!run) paths.set(e, run = poly(shieldEdge(e).map((q) => q.map(([x, y], j) => {
      const p = q[Math.max(0, j - 1)], o = q[Math.min(48, j + 1)], dx = o[0] - p[0], dy = o[1] - p[1], l = Math.hypot(dx, dy);
      return [x, y, dy / l, -dx / l];
    })), true));
    return (t) => { const [x, y, nx, ny] = run(t); return [x * k, y * k, h, lit(b * light(nx * tilt, ny * tilt, 1)), 0]; };
  };
  const border = (d0, d1, z0, z1, b, k = 1) => {          // ticks across a border, evenly round the shield
    const A = shieldEdge(d0), B = shieldEdge(d1), L = A.map((q) => lengths(q)[48]), all = L[0] * 2 + L[1] * 2;
    return (i, n) => ticks((i / n) * all, ((i + 1) / n) * all, (x, s) => {
      let r = 0; while (r < 3 && x > L[r]) x -= L[r++];
      const p = sample((s ? B : A)[r], x / L[r]);
      return [p[0] * k, p[1] * k, s ? z1 : z0, lit(b * light(z0 === z1 ? 0 : p[0], z0 === z1 ? 0 : p[1], z0 === z1 ? 1 : 0.1)), 0];
    });
  };
  const ringK = (s, z, b, tone) => loop((a) => { const r = H(a) * s; return [C[0] + r * Math.cos(a), C[1] + r * Math.sin(a), typeof z === 'number' ? z : z(a, r), lit(b), tone]; });
  const dome = (a, k) => light(k * Math.cos(a), k * Math.sin(a), 1);   // light on the face, k: slope
  const face = (up) => (a, r) => faceZ(r / Fr(a)) + up;
  const rosette = (r0, amp, lobes, arcs, twist) => (i, n) => {
    const phases = Math.max(1, Math.round(n / arcs)), ph = (TAU * Math.floor(i / arcs)) / phases, j = i % arcs;
    const b = Math.floor(i / arcs) % 4 ? 0.11 : 0.34;
    return arc(j, arcs, (a) => [...onFace(a, r0 + amp * Math.cos(lobes * a + ph) + twist * Math.cos(lobes * 2 * a - ph)), lit(b * dome(a, 0.55)), 0]);
  };
  const object = [
    // 1. red: the lip, then down the walls
    [5, (i) => ringK(1.015 + 0.03 * (i % 2), face(0.04), i < 2 ? 0.8 : 0.3, 0.96)],
    [7, (i, n) => ringK(mix(1.12, LIP, i / (n - 1)), face(0.04), 0.14, mix(0.62, 0.22, i / (n - 1)))],
    [13, (i, n) => ringK(mix(0.985, 0.90, i / (n - 1)), mix(0.20, FLOOR + 0.02, i / (n - 1)), i % 4 ? 0.10 : 0.22, mix(0.95, 0.6, i / (n - 1)))],
    [22, (i, n) => { const a = (TAU * i) / n - Math.PI / 2; return (t) => { const r = H(a) * mix(0.985, 0.90, t); return [C[0] + r * Math.cos(a), C[1] + r * Math.sin(a), mix(0.23, FLOOR + 0.02, t), lit(0.12), mix(0.95, 0.7, t)]; }; }],
    // 2. rosette
    [96, rosette(0.455, 0.105, 16, 4, 0.018)],
    [50, rosette(0.618, 0.040, 40, 10, 0)],
    [4, (i) => loop((a) => [...onFace(a, i % 2 ? 0.672 : 0.664), lit(0.5 * dome(a, 0.5)), 0])],
    // 3. sunburst from the rosette to the border
    [236, (i, n) => {
      const a = (TAU * (i + 0.5)) / n - Math.PI / 2, short = i % 2;
      return (t) => {
        const r0 = 0.69, r1 = Fr(a) - 0.012, r = mix(short ? mix(r0, r1, 0.42) : r0, r1, t);
        const b = a + 0.005 * Math.sin((r - r0) * 34);
        return [...onFace(b, r), lit((i % 8 ? 0.15 : 0.36) * dome(a, 0.9) * (1 - 0.35 * t)), 0];
      };
    }],
    // 4. borders, rim, side
    [4, contour(IN, FACE + 0.014, 0.45, -0.8)],
    [3, contour(0.258, BORDER + 0.012, 0.80, -0.7)],
    [3, contour(0.212, BORDER + 0.012, 0.80, 0.7)],
    [22, border(0.219, 0.251, BORDER + 0.013, BORDER + 0.013, 0.36)],
    [6, contour([0.160, 0.192], LOW + 0.014, 0.12, 0)],
    [5, contour([0.130, 0.148], [RIM, LOW + 0.02], 0.22, -1.6)],
    [3, contour(0.120, RIM + 0.012, 0.85, -0.8)],
    [18, (i) => edgeLine(mix(0.048, 0.112, (i % 9) / 8), RIM + 0.012, 0.09, 0.2, 1)],
    [4, contour(0.034, RIM + 0.012, 1.0, 1.0)],
    [6, contour([0.006, 0.026], [T + 0.02, RIM + 0.008], 0.14, 1.4, 1.006)],
    [4, contour(0, T + 0.004, 0.9, 1.6, 1.010)],
    [26, contour(0, [T - 0.02, -T + 0.02], 0.12, 6, 1.012)],
    [22, border(0, 0, T, -T, 0.16, 1.012)],
    [4, contour(0, -T, 0.4, 3, 1.010)],
    [4, contour(0.036, -RIM - 0.012, 0.3, 1)],
    [20, (i) => edgeLine([0.06, 0.18, 0.34, 0.50][i % 4], -RIM - 0.02, 0.1, 0, 1)]   // the back, never seen from here,
  ];
  // Every field runs from the inside out and from left to right, even strands below and
  // odd ones above, so that neighbours stay neighbours when one form turns into the next.
  const around = [[1, (i, n, r) => {
    const R = 1.7 + 4.6 * Math.pow((i + 0.5) / n, 1.1), dir = i % 2 ? -1 : 1, a0 = Math.PI + (r() - 0.5) * 2, len = mix(0.35, 1, r());
    return thin(i, 4, (t) => {
      const a = a0 + dir * TAU * len * t;
      return [R * Math.cos(a), R * Math.sin(a) * 0.94, -1.5 - 0.35 * R + 0.12 * Math.sin(a * 5 + R * 3), 5, 0];
    });
  }]];
  return { object: share(object), field: around, seed: 11 };
}
