// Eye: a field of engraved lines that parts, and an eye looks through the slit.
// Field, lids and slit are one surface  P(side, x, d, shut): x runs along the lines, d counts away from the slit.
// Strands and metal are both taken from it, so the lines lie exactly in the grooves.
import { BufferAttribute, BufferGeometry, Matrix4, Vector4 } from 'three';
import { K, mix, rng, sat, smooth } from '../shapes.js';
import { skyGlsl } from '../shaders.js';
import { lit } from './pack.js';
import { IRIS, microprint } from './eye.bake.js';

const TAU = Math.PI * 2;
const bell = (x) => (x > 3 || x < -3 ? 0 : Math.exp(-x * x));

const glow = [0, 0, 0.92, 0.9, 0.06];
export const poses = {
  eye: { rot: [0, 0, 0], sway: 0, side: 0.40, up: 0.04, dist: 4.8, glow, heat: 1.0, gaze: true, lids: true },
  end: { rot: [0, 0, 0], sway: 0, side: 0, up: 0.44, dist: 6.4, glow, heat: 0.8, gaze: true, lids: true },
};

/* ---------- the surface ---------- */
const X0 = -0.98, X1 = 1.0;                      // corners of the slit
const LID = [                                    // [upper, lower]
  { dir: 1, open: 0.485, shut: -0.165, skew: 0.30 },
  { dir: -1, open: 0.325, shut: 0.165, skew: -0.24 },
];
const SINK = 0.70;                               // ball and iris at shut 1, so that the sunken lids clear them
const axis = (x) => -0.005 + 0.056 * Math.tanh(1.1 * x);
// 1 in the middle of the slit, 0 outside; the corner is sharp at d = 0 and gets rounder with every line
function part(x, d, skew) {
  let q = ((x - X0) * (X1 - x) / 0.98) * (1 - skew * Math.tanh(x));
  q = q > 0 ? 1.4 * q / (1 + 0.4 * q) : 1.4 * q;
  const k = 0.5 * d;
  return 0.5 * (q + Math.sqrt(q * q + k * k));
}
const plane = (x, y) => 0.20 - 0.05 * x * x / (1 + 0.03 * x * x) - 0.05 * y * y / (1 + 0.05 * y * y);
function height(side, x, y, d, shut) {
  const r2 = x * x + y * y, p = plane(x, y);
  const ball = r2 < 0.6724 ? Math.sqrt(1.145 - r2) : 0.6875 - 1.193 * (Math.sqrt(r2) - 0.82);
  const a = ball - p, up = 0.5 * (a + Math.sqrt(a * a + 0.07));
  let z = p + up * (shut ? 0.6 : 1);
  if (d < 1.7 && x > -2.8 && x < 2.8) {
    const along = bell((x - 0.04) / 0.86), s = shut ? 0.14 : 1;
    if (side === 0) {
      z += s * along * (0.035 * bell((d - 0.345) / 0.10) - 0.075 * bell((d - 0.235) / 0.042));
      z += 0.10 * bell((d - 0.92) / 0.26) * bell((x + 0.1) / 1.25);
    } else z += s * along * (0.018 * bell((d - 0.12) / 0.07) - 0.030 * bell((d - 0.25) / 0.07));
    z -= 0.06 * bell((x + 1.03) / 0.13) * bell(d / 0.13);
  }
  return z;
}
const rises = [], RN = 560;                       // height above the plane at the slit, by x
const riseAt = (side, x, shut) => {
  const table = rises[side * 2 + shut] ??= Float32Array.from({ length: RN + 2 }, (_, i) => { const u = i / 40 - 7, e = surf(side, u, 0, shut, [0, 0, 0]); return e[2] - plane(u, e[1]); });
  const u = Math.min(RN, Math.max(0, (x + 7) * 40)), i = Math.floor(u);
  return mix(table[i], table[i + 1], u - i);
};
function surf(side, x, d, shut, out) {
  const l = LID[side], fade = 1 / (1 + (d / 1.3) ** 2);
  let y = axis(x) + l.dir * (d + (shut ? l.shut : l.open) * part(x, d, l.skew) * fade);
  const w = smooth(0.25, 1.9, d);
  if (w > 0) y += w * (0.085 * Math.sin(x * 1.05 + d * 1.1 + side * 2) + 0.03 * Math.sin(x * 2.0 - d * 1.7));
  let z = height(side, x, y, d, shut);
  // the engraver's trick: a line gives way to the height it crosses, so the relief reads from the front
  if (d > 0) {
    const rise = riseAt(side, x, shut);
    y += 0.16 * (z - plane(x, y) - rise) * smooth(0, 0.2, d) * fade;
    if (d < 1.3) z = height(side, x, y, d, shut);
  }
  out[0] = x; out[1] = y; out[2] = z;
  return out;
}
const pa = [0, 0, 0], pb = [0, 0, 0], pc = [0, 0, 0];
function normal(side, x, d, shut, p, out) {
  const e = 0.004;
  surf(side, x + e, d, shut, pa); surf(side, x, d + e, shut, pb);
  const ax = pa[0] - p[0], ay = pa[1] - p[1], az = pa[2] - p[2], bx = pb[0] - p[0], by = pb[1] - p[1], bz = pb[2] - p[2];
  const s = LID[side].dir;
  let nx = (ay * bz - az * by) * s, ny = (az * bx - ax * bz) * s, nz = (ax * by - ay * bx) * s;
  const l = 1 / Math.hypot(nx, ny, nz);
  out[0] = nx * l; out[1] = ny * l; out[2] = nz * l;
  return out;
}
/** The blink of the strand shader (fetchForm): x straight, y and z on an arc. */
export const BLINK = /* glsl */ `
vec3 blink(vec3 a, vec3 b, float t) {
  vec2 m = mix(a.yz, b.yz, t);
  return vec3(mix(a.x, b.x, t), m / max(length(m), 1e-4) * mix(length(a.yz), length(b.yz), t));
}`;

/* ---------- lines ---------- */
const STEP = 0.0145, GROW = [5e-6, 8e-6];        // spacing of the lines at the slit, and how it opens up outwards
const lineAt = (side, n) => STEP * n + GROW[side] * n * n;
const lineNo = (side, d) => (-STEP + Math.sqrt(STEP * STEP + 4 * GROW[side] * d)) / (2 * GROW[side]);

// Where along x the 48 points stand: dense over the eye, densest at the corners. Every line shifts them by a part of
// a step, otherwise the tiny angles of all lines stand in columns and the eye sees facets.
const XS = (() => {
  const rho = (x) => 0.62 + 2.5 * smooth(3.0, 0.8, Math.abs(x)) + 4 * bell((x - X0) / 0.10) + 4 * bell((x - X1) / 0.10);
  const n = 1400, sum = [0], at = (i) => mix(-7, 7, i / n);
  for (let i = 1; i <= n; i++) sum.push(sum[i - 1] + rho(at(i - 0.5)));
  const xs = [];
  for (let k = 0, i = 0; k < K; k++) { while (i < n && sum[i] < (sum[n] * k) / (K - 1)) i++; xs.push(at(i)); }
  return xs;
})();
const place = (n) => {                            // [x, index, fraction] of the points of line n
  const off = n < 3 ? 0 : ((n * 0.618034) % 1) - 0.5, snap = (x) => (n < 3 ? [X0, X1].find((c) => Math.abs(x - c) < 0.021) ?? x : x);
  return (k) => {
    const u = Math.min(K - 1.001, Math.max(0, k + (k > 0 && k < K - 1 ? off : 0))), i = Math.floor(u);
    return [snap(mix(XS[i], XS[i + 1], u - i)), i, u - i];
  };
};

const LIGHT = [-0.46, 0.70, 0.55];
const P = [0, 0, 0], N = [0, 0, 1];
/** Linear light wanted at a point -> brightness code, undoing how the strand shader shades object and field rows by depth. */
const code = (light, z, field, group = 5) => {
  const s = field ? 0.31 * smooth(-6.5, 0.3, z) : smooth(-1.15, 0.75, z);
  return lit((light / ((field ? 0.60 : 0.70) * s * s + 1e-4)) ** (1 / 1.3), group);
};
// normals are smooth, so only some lines compute them and the others interpolate; rows[k] = 48 normals of line k
const normals = (shut) => {
  const rows = [{}, {}];
  const row = (side, k) => rows[side][k] ??= (() => {
    const out = new Float32Array(K * 3), d = lineAt(side, k + 0.5);
    for (let i = 0; i < K; i++) { surf(side, XS[i], d, shut, P); normal(side, XS[i], d, shut, P, N); out.set(N, i * 3); }
    return out;
  })();
  return (side, n) => {
    const step = n < 48 ? 2 : 12, a = Math.floor(n / step) * step, A = row(side, a), B = row(side, a + step), t = (n - a) / step;
    return (i, f, out) => {
      for (let v = i * 3, e = 0; e < 3; e++, v++) out[e] = mix(mix(A[v], A[v + 3], f), mix(B[v], B[v + 3], f), t);
    };
  };
};
function engraved(side, n, shut, field, normalAt) {
  const at = normalAt(side, n), stand = place(n), d = lineAt(side, n + 0.5), k = n % 6, weight = n === 0 ? 1.8 : k === 0 ? 2.3 : k === 3 ? 0.95 : mix(0.48, 0.17, sat(d * 1.2 - 0.3));
  return (t) => {
    const [x, i, f] = stand(Math.round(t * (K - 1)));
    surf(side, x, d, shut, P); at(i, f, N);
    const l = Math.max(0, N[0] * LIGHT[0] + N[1] * LIGHT[1] + N[2] * LIGHT[2]) / 0.55;
    const far = 0.026 + 0.125 * Math.exp(-(x * x * 0.55 + d * d * 1.1));
    const relief = l * l * l, light = (n ? weight : mix(0.6, weight, sat(8 * part(x, 0, 0)))) * far * (shut ? 0.30 + 0.55 * relief : 0.10 + 0.9 * relief);
    return [P[0] + N[0] * 0.011, P[1] + N[1] * 0.011, P[2] + N[2] * 0.011, code(light, P[2], field), 0];
  };
}
/* ---------- lashes ---------- */
const LASHES = (() => {
  const r = rng(41), out = [];
  for (const [side, count, x0, x1] of [[0, 58, -0.74, 0.95], [1, 26, -0.35, 0.90]]) {
    for (let i = 0; i < count; i++) {
      const u = (i + 0.5 + (r() - 0.5) * 0.8) / count, x = mix(x0, x1, u), group = Math.round(u * count / 3.4) * 3.4 / count;
      const len = side ? mix(0.05, 0.11, u) * mix(0.6, 1.2, r()) : mix(0.17, 0.42, u ** 0.8) * mix(0.60, 1.10, r()) * smooth(1.06, 0.86, u);
      // tips lean towards the middle of their bundle, and the whole row fans out
      out.push({ side, x, len, fan: (x + 0.12) * 0.80 + (mix(x0, x1, group) - x) * 3.4 + (r() - 0.5) * 0.36 - 0.10, curl: mix(0.8, 1.15, r()), wide: side ? 0.0042 : 0.0085, lit: mix(0.45, 1.2, r()) });
    }
  }
  return out;
})();
const lp = [0, 0, 0], ln = [0, 0, 0];
function lash(l, t, shut) {
  surf(l.side, l.x, 0, shut, lp);
  if (l.root !== shut) { normal(l.side, l.x, 0, shut, lp, ln); l.n = [...ln]; l.root = shut; }
  const n = l.n, L = l.len, up = l.side ? -0.55 * t - 0.25 * t * t : shut ? -0.62 * t + 0.34 * t * t : -0.10 * t + 1.0 * l.curl * t * t;
  const out = 0.80 * t - 0.42 * t * t;
  return [lp[0] + L * (n[0] * out * 0.5 + l.fan * t), lp[1] + L * (n[1] * out * 0.5 + up), lp[2] - 0.004 + L * n[2] * out];
}
export function lashGeometry() {
  const J = 7, V = LASHES.length * (J + 1) * 2, pos = [new Float32Array(V * 3), new Float32Array(V * 3)], nor = [new Float32Array(V * 3), new Float32Array(V * 3)], idx = [];
  for (const shut of [0, 1]) LASHES.forEach((l, i) => {
    for (let j = 0; j <= J; j++) {
      const t = j / J, a = lash(l, Math.max(0, t - 0.03), shut), b = lash(l, t + 0.03, shut), p = lash(l, t, shut);
      const dx = b[0] - a[0], dy = b[1] - a[1], s = 1 / Math.max(1e-6, Math.hypot(dx, dy)), w = l.wide * (1 - t) ** 0.7 + 0.0006;
      for (const e of [0, 1]) {
        const o = ((i * (J + 1) + j) * 2 + e) * 3, k = e ? 1 : -1;
        pos[shut].set([p[0] - dy * s * w * k, p[1] + dx * s * w * k, p[2]], o);
        nor[shut].set([-dy * s * 0.7 * k, dx * s * 0.7 * k, 0.71], o);
      }
      if (j < J && !shut) { const o = (i * (J + 1) + j) * 2; idx.push(o, o + 1, o + 2, o + 2, o + 1, o + 3); }
    }
  });
  const g = new BufferGeometry();
  g.setAttribute('position', new BufferAttribute(pos[0], 3)); g.setAttribute('normal', new BufferAttribute(nor[0], 3));
  g.setAttribute('uv', new BufferAttribute(new Float32Array(V * 2), 2));
  g.setAttribute('aShut', new BufferAttribute(pos[1], 3)); g.setAttribute('aShutN', new BufferAttribute(nor[1], 3));
  g.setIndex(idx);
  return g;
}

/* ---------- iris ---------- */
const PUPIL = 0.165, RIM = 0.462;                 // radius at rest, outer edge of the bowl
const bowl = (q) => 0.795 + 0.10 * (q / RIM) ** 2;
const fibre = (shut) => (i, n, r) => {            // raised fibres over the baked ones
  const a = TAU * (i + (r() - 0.5) * 0.9) / n, long = r(), inner = PUPIL + 0.012 + r() * 0.02 + (long < 0.35 ? 0.09 : 0), outer = long < 0.45 ? mix(0.25, 0.33, r()) : mix(0.36, 0.445, r());
  const w = r() * 6, bend = (r() - 0.5) * 0.09, s = shut ? SINK : 1, power = mix(0.4, 1.2, r());
  return (t) => {
    const q = mix(inner, outer, t), b = a + bend * Math.sin(t * 3) + 0.005 * Math.sin(t * 11 + w), far = (q - PUPIL) / (RIM - PUPIL);
    const light = shut ? 0 : power * (0.060 * (1 - far) + 0.020) * (0.62 - 0.45 * Math.sin(b - 0.98 + Math.PI));
    return [q * Math.cos(b) * s, q * Math.sin(b) * s, (bowl(q) + 0.012) * s, code(light, 0.85, 0, 1), 0.72 * sat(1 - far * 1.9) ** 1.2];
  };
};
/** Turned profile [radius, z] around the axis of the eye; every section keeps its own smooth normals. uv: angle, distance along the profile. */
function turned(sections, segments, normalOf) {
  const pos = [], nor = [], uv = [], idx = [];
  let along = 0;
  for (const sec of sections) {
    const base = pos.length / 3;
    sec.forEach(([q, z], j) => {
      const a = sec[Math.max(0, j - 1)], b = sec[Math.min(sec.length - 1, j + 1)], l = 1 / Math.hypot(b[0] - a[0], b[1] - a[1]);
      const n = normalOf?.(q, z) ?? [-(b[1] - a[1]) * l, (b[0] - a[0]) * l];
      if (j) along += Math.hypot(q - sec[j - 1][0], z - sec[j - 1][1]);
      for (let i = 0; i <= segments; i++) {
        const c = Math.cos(TAU * i / segments), s = Math.sin(TAU * i / segments);
        pos.push(q * c, q * s, z); nor.push(n[0] * c, n[0] * s, n[1]); uv.push(i / segments, along);
      }
    });
    for (let j = 0; j < sec.length - 1; j++) for (let i = 0; i < segments; i++) {
      const a = base + j * (segments + 1) + i, b = a + 1, c = a + segments + 1, d = c + 1;
      idx.push(a, c, b, b, c, d);
    }
  }
  const g = new BufferGeometry();
  g.setAttribute('position', new BufferAttribute(new Float32Array(pos), 3)); g.setAttribute('normal', new BufferAttribute(new Float32Array(nor), 3));
  g.setAttribute('uv', new BufferAttribute(new Float32Array(uv), 2)); g.setIndex(idx);
  return g;
}
const steps = (n, f) => Array.from({ length: n + 1 }, (_, i) => f(i / n));
export const ballGeometry = () => turned([steps(22, (t) => { const a = mix(0.575, 1.5, t); return [Math.sin(a), Math.cos(a)]; })], 72, (q, z) => [q, z]);
export const ringGeometry = () => turned([
  [[0.456, 0.850], [0.458, 0.886]],
  [[0.458, 0.886], [0.463, 0.896], [0.472, 0.900]],
  [[0.472, 0.900], [0.529, 0.879]],
  [[0.529, 0.879], [0.541, 0.873], [0.547, 0.862]],
  [[0.547, 0.862], [0.552, 0.826]],
], 96);
// position.z = 0 at the pupil .. 1 at the rim; the vertex shader puts it where the pupil is now
export const irisGeometry = () => turned([steps(14, (t) => [1, t])], 96, () => [0, 1]);
export const wellGeometry = () => turned([steps(1, (t) => [0.001 + 0.96 * t, 0]), steps(3, (t) => [0.96 + 0.04 * t, t])], 48, () => [0, 1]);
export const corneaGeometry = () => turned([steps(10, (t) => { const q = 0.458 * t; return [q, 0.145 + Math.sqrt(0.7569 - q * q)]; })], 48, (q) => [q / 0.60, Math.sqrt(1 - (q / 0.60) ** 2)]);

function build(shut) {
  const normalAt = normals(shut), near = [0, 0];                            // lines of each family that the object rows have drawn
  const object = [
    [0.33, fibre(shut)],
    [0.01, (i) => {                               // seat of the lens
      const q = i % 2 ? 0.549 : 0.462, z = i % 2 ? 0.846 : 0.90, s = shut ? SINK : 1;
      return (t) => { const a = TAU * t * 1.07 + i; return [q * Math.cos(a) * s, q * Math.sin(a) * s, z * s, code(shut ? 0 : 0.016, z, 0, 1), 0]; };
    }],
    [0.13, (i, n) => {
      const l = LASHES[Math.round((i / (n - 1)) * (LASHES.length - 1))];
      return (t) => { const p = lash(l, t, shut); return [p[0] - 0.003, p[1] + 0.003, p[2] + 0.022, code((shut ? 0.06 : 0.20) * l.lit * smooth(0, 0.12, t) * (1 - t) ** 1.3, p[2], 0), 0]; };
    }],
    [0.53, (i, n) => { const side = i & 1; near[side] = Math.max(near[side], (i >> 1) + 1); return engraved(side, i >> 1, shut, 0, normalAt); }],
  ];
  const field = [[1, (i, n) => {
    const up = Math.round(n * 0.27), side = i < up ? 0 : 1;
    return engraved(side, near[side] + (side ? i - up : i), shut, 1, normalAt);
  }]];
  return { object, field, seed: 3 };
}
export const lines = () => build(0);
export const linesShut = () => build(1);

/* ---------- lids ---------- */
const LIP = 0.0175;
export function lidGeometry(side) {
  const xs = [], ds = [0, 0.012, 0.03, 0.06, 0.09, 0.12, 0.15, 0.175, 0.195, 0.212, 0.228, 0.244, 0.26, 0.28, 0.305, 0.34, 0.38, 0.43, 0.5, 0.58, 0.67, 0.78, 0.9, 1.05];
  const C = 84, lip = 7;
  for (let i = 0; i <= C; i++) { const u = i / C * 2 - 1; xs.push(1.5 * (0.62 * u + 0.38 * u * u * u) * (1 + 0.0 * u)); }
  for (const c of [X0, X1]) { let b = 0; xs.forEach((x, k) => { if (Math.abs(x - c) < Math.abs(xs[b] - c)) b = k; }); xs[b] = c; }
  const R = lip + ds.length, W = xs.length, make = (n) => new Float32Array(R * W * n);
  const pos = [make(3), make(3)], nor = [make(3), make(3)], uv = make(2), idx = [], n = [0, 0, 0], p = [0, 0, 0], dir = LID[side].dir;
  for (const shut of [0, 1]) for (let i = 0; i < W; i++) {
    const x = xs[i];
    surf(side, x, 0, shut, p); normal(side, x, 0, shut, p, n);
    const e = [...p], ne = [...n], open = part(x, 0, LID[side].skew);
    // across the slit, in the surface
    surf(side, x, 0.004, shut, pc);
    const m = [e[0] - pc[0], e[1] - pc[1], e[2] - pc[2]], ml = 1 / Math.hypot(...m), size = LIP * sat(open * 5) * (shut ? 0.8 : 1);
    for (let j = 0; j < R; j++) {
      const q = (j * W + i) * 3;
      if (j < lip) {                              // from inside the slit out to the edge
        const a = (1 - j / lip) * 2.7, s = Math.sin(a), c = Math.cos(a), back = j === 0 ? 0.05 * sat(open * 5) : 0;
        for (let v = 0; v < 3; v++) {
          pos[shut][q + v] = e[v] + size * (m[v] * ml * s + ne[v] * (c - 1)) - ne[v] * back;
          nor[shut][q + v] = m[v] * ml * s + ne[v] * c;
        }
      } else {
        surf(side, x, ds[j - lip], shut, p); normal(side, x, ds[j - lip], shut, p, n);
        pos[shut].set(p, q); nor[shut].set(n, q);
      }
      if (!shut) uv.set([x, j < lip ? (j / lip - 1) * 0.035 : lineNo(side, ds[j - lip]) * STEP], (j * W + i) * 2);
    }
  }
  for (let j = 0; j < R - 1; j++) for (let i = 0; i < W - 1; i++) {
    const a = j * W + i, b = a + 1, c = a + W, d = c + 1;
    if (dir > 0) idx.push(a, b, c, b, d, c); else idx.push(a, c, b, b, c, d);
  }
  const g = new BufferGeometry();
  g.setAttribute('position', new BufferAttribute(pos[0], 3)); g.setAttribute('normal', new BufferAttribute(nor[0], 3));
  g.setAttribute('uv', new BufferAttribute(uv, 2));
  g.setAttribute('aShut', new BufferAttribute(pos[1], 3)); g.setAttribute('aShutN', new BufferAttribute(nor[1], 3));
  g.setIndex(idx);
  return g;
}

/* ---------- body ---------- */
const g4 = (x) => x.toFixed(4);
// Everything inside the slit is lit from the upper left and shaded by the lids.
const SHADE = /* glsl */ `
uniform vec4 uEye;            // centre of the eye in the world, shut
const vec3 KEY = vec3(-.460, .700, .546);
float slit(float x, float skew) {
  float q = (x + .98) * (1. - x) / .98 * (1. - skew * tanh(x));
  return q > 0. ? 1.4 * q / (1. + .4 * q) : 0.;
}
float lidShade(vec3 w) {
  vec3 p = w - uEye.xyz;
  float a = -.005 + .056 * tanh(1.1 * p.x), deep = max(0., mix(1., .72, uEye.w) - p.z);
  float up = a + mix(${g4(LID[0].open)}, ${g4(LID[0].shut)}, uEye.w) * slit(p.x, ${g4(LID[0].skew)}) - p.y - deep * .30;
  float low = p.y - a + mix(${g4(LID[1].open)}, ${g4(LID[1].shut)}, uEye.w) * slit(p.x, ${g4(LID[1].skew)});
  return mix(.03, 1., smoothstep(-.06, .30, up)) * mix(.25, 1., smoothstep(-.03, .13, low));
}`;
// crisp lights that live in the room, not in the eye
const ROOM = /* glsl */ `
float lamp(vec3 r, vec3 c, vec2 size, out vec2 q) {
  c = normalize(c); vec3 x = normalize(cross(vec3(0., 1., 0.), c)), y = cross(c, x);
  float d = dot(r, c);
  q = vec2(dot(r, x), dot(r, y)) / max(d, .05) / size;
  vec2 w = fwidth(q) + .03, e = smoothstep(1. + w, 1. - w, abs(q));
  return d > .05 ? e.x * e.y : 0.;
}
vec3 room(vec3 r) {
  vec2 q; float m = lamp(r, vec3(-.52, .56, .80), vec2(.21, .25), q);
  vec2 b = smoothstep(.05, .11, abs(q));
  vec3 c = vec3(.82, .91, 1.) * m * (.35 + .65 * b.x * b.y) * (1.05 + .75 * q.y - .3 * q.x);
  m = lamp(r, vec3(.92, .10, .62), vec2(.035, .62), q); c += vec3(.62, .78, 1.) * m * .55 * (1. - q.y * q.y);
  c += RED * .035 * smoothstep(-.25, -.95, r.y);
  return c;
}`;

export function body(kit) {
  const uShut = { value: 0 }, uEye = { value: new Vector4() }, uPupil = { value: PUPIL };
  const blinkVertex = {
    vertexPars: `in vec3 aShut, aShutN; uniform float uShut; ${BLINK}`,
    vertex: 'pos = blink(position, aShut, uShut); nrm = normalize(mix(normal, aShutN, uShut));',
  };
  // vSky: the metal ends in the backdrop without a border
  const lid = (side) => kit.mesh(lidGeometry(side), {
    vertexPars: `${blinkVertex.vertexPars} ${skyGlsl} out vec3 vSky;`, vertex: `${blinkVertex.vertex} vec4 c = projectionMatrix * viewMatrix * modelMatrix * vec4(pos, 1.); vSky = skyAt(c.xy / c.w);`,
    uniforms: { uShut }, pars: 'uniform float uShut; in vec3 vSky;', roughness: 0.46, reflect: side ? 0.022 : 0.04, grooves: 1 / STEP, depth: 0.4, rim: 0.4, hot: 0.15,
    detail: /* glsl */ `
      float away = smoothstep(.70, 1., length(vec2(s.uv.x / 1.46, max(s.uv.y, 0.) / 1.03)));
      // the border is only backdrop; thinned out, it does not cut off the strands that fly behind it in a morph
      if (away > .05 + .9 * fract(52.983 * fract(dot(gl_FragCoord.xy, vec2(.06711, .00584))))) discard;
      // first the reflection goes, then the normal turns to the camera: the other way round it would sweep over the lamps
      float dull = smoothstep(0., .55, away); s.n = normalize(mix(s.n, s.v, smoothstep(.45, 1., away))); s.nv = mix(s.nv, 1., dull);
      s.reflect *= 1. - dull; s.rough = mix(s.rough, 1., dull); s.base *= 1. - away; s.groove = (1. - away) * smoothstep(-.001, .004, s.uv.y);
      s.emit = vSky * away;
      s.reflect *= smoothstep(.42, .12, abs(s.n.x)) * (1. - .95 * uShut);           // the tall lamps left and right would draw streaks here
      float edge = smoothstep(-.034, -.026, s.uv.y) * smoothstep(-.001, -.008, s.uv.y);
      ${side ? /* glsl */ `// the wet line where the lid touches the ball
      float px = fwidth(s.uv.y), wet = smoothstep(.003 + px, .0015, abs(s.uv.y + .024)) * .003 / max(.003, px), span = exp(-pow((s.uv.x + .34) / .20, 2.)) + .8 * exp(-pow((s.uv.x - .52) / .13, 2.)) + .10;
      s.base += vec3(.010, .011, .014) * edge; s.rough = mix(s.rough, .12, edge);
      s.emit += vec3(.75, .87, 1.) * wet * span * .9 * (1. - uShut);` : 's.base *= 1. - .7 * edge;'}` }, { order: 1 });
  const up = lid(0), low = lid(1);
  const lashes = kit.mesh(lashGeometry(), { ...blinkVertex, uniforms: { uShut }, tint: '#020203', roughness: 0.35, reflect: 0.05, rim: 0.5, hot: 0.2, side: 2 }, { order: 0.9 });

  const inside = { uniforms: { uEye }, pars: SHADE };
  const ball = kit.mesh(ballGeometry(), { ...inside, roughness: 0.22, reflect: 0.022, coat: 0.26, rim: 0.1, hot: 0.35, grooves: 38, depth: 0.12,
    detail: /* glsl */ `
      float sh = lidShade(s.w), l = max(dot(s.n, KEY), 0.), end = smoothstep(.74, .96, length(s.w.xy - uEye.xy));
      s.n = normalize(mix(s.n, s.v, end)); s.nv = mix(s.nv, 1., end); sh *= 1. - end;      // the corners sink into the dark
      s.base = vec3(.021, .025, .032) * (.12 + l * l) * sh * smoothstep(1.12, .55, length(s.p.xy));
      s.reflect *= sh; s.coat *= sh; s.groove = smoothstep(.92, .60, length(s.p.xy));` }, { order: 1.1 });
  const tPrint = { value: null };
  if (typeof document !== 'undefined') tPrint.value = microprint();
  const ring = kit.mesh(ringGeometry(), { uniforms: { uEye, tPrint }, pars: `${SHADE} uniform sampler2D tPrint;`, roughness: 0.34, reflect: 0.13, rim: 0.3, hot: 0.5, tint: '#0c0d10',
    detail: /* glsl */ `
      float sh = mix(.12, 1., lidShade(s.w)), q = length(s.p.xy), a = s.uv.x, l = max(dot(s.n, KEY), 0.);
      float w = fwidth(q), n = a * 180., da = abs(fract(n) - .5) / 180. * 6.283 * q, big = step(mod(floor(n), 15.), .5);
      float tick = smoothstep(.0016 + w, .0016, da) * smoothstep(mix(.516, .508, big) - w, mix(.516, .508, big), q) * smoothstep(.529, .529 - w, q);
      float ink = texture(tPrint, vec2(-a, (q - .474) / .027)).r * step(.474, q) * step(q, .501);
      s.emit = vec3(.60, .70, .85) * (tick * mix(.10, .28, big) + ink * .13) * (.25 + l) * sh * step(.469, q) * step(q, .533);
      s.base = vec3(.010, .012, .016) * (.2 + 1.4 * l * l) * sh; s.reflect *= sh;` }, { order: 1.1 });

  const tIris = { value: kit.bake?.(IRIS) ?? null };
  const iris = kit.mesh(irisGeometry(), {
    uniforms: { uEye, uPupil, tIris }, roughness: 0.4, reflect: 0.02, rim: 0, hot: 0,
    vertexPars: 'uniform float uPupil; out vec3 vOut;',
    vertex: /* glsl */ `
      float q = mix(uPupil, ${g4(RIM)}, position.z), k = q / ${g4(RIM)};
      pos = vec3(position.xy * q, .795 + .10 * k * k - .030 * smoothstep(.07, 0., position.z));
      nrm = normalize(vec3(-position.xy * .433 * k * 1.5, 1.));
      vOut = mat3(modelMatrix) * vec3(position.xy, 0.);`,
    pars: `${SHADE} uniform sampler2D tIris; in vec3 vOut;`,
    detail: /* glsl */ `
      vec4 f = texture(tIris, s.uv, -.6);
      vec3 er = normalize(vOut), et = cross(s.n, er);
      vec2 g = f.gb - .5;
      vec3 n = normalize(s.n - et * g.x * 2.6 - er * g.y * 2.2);
      float t = s.uv.y, sh = lidShade(s.w), l = max(dot(n, KEY), 0.), ember = f.a * f.a;
      float crescent = smoothstep(.1, 1., dot(er, vec3(.55, -.80, 0.))) * smoothstep(.35, .95, t);
      float b = f.r * f.r;
      vec3 cold = vec3(.165, .215, .30) * b * (.20 + 1.6 * l * l) * (1. + 2.2 * crescent);
      cold += vec3(.10, .14, .20) * pow(l, 14.) * b * 1.6;
      float glow = max(dot(n, -er) * .8 + .35, 0.);                       // light that comes out of the pupil
      vec3 hot = RED * (ember * (.05 + 2.1 * b) * (.35 + glow) + exp(-t * 13.) * (.10 + 1.7 * b));
      s.emit = cold * sh * smoothstep(.0, .5, t + .12) + hot * mix(.35, 1., sh);
      s.emit *= smoothstep(1.02, .90, t); s.base = vec3(0.); s.reflect *= sh;` }, { order: 1.1 });
  const well = kit.mesh(wellGeometry(), {
    uniforms: { uEye, uPupil }, roughness: 0.3, reflect: 0.0, rim: 0, hot: 0, tint: '#000000',
    vertexPars: 'uniform float uPupil;',
    vertex: 'pos = vec3(position.xy * uPupil * 1.01, mix(.690, .774, position.z)); nrm = vec3(0., 0., 1.);',
    pars: SHADE,
    detail: /* glsl */ `
      vec2 q = s.p.xy / ${g4(PUPIL)}; float wall = smoothstep(.695, .770, s.p.z);
      // nine blades: every side of the opening runs on outwards as the edge of one blade
      float near = 9., in_ = -9.;
      for (int k = 0; k < 9; k++) {
        float a = float(k) * .69813 + .2; vec2 n = vec2(cos(a), sin(a)); float e = dot(q, n) - .56;
        in_ = max(in_, e); if (e > 0. && dot(q, vec2(-n.y, n.x)) > -.205) near = min(near, e);
      }
      float w = fwidth(q.x) * .7, blade = smoothstep(-w, w, in_);
      vec3 c = RED * (.003 + .022 * exp(-near * 9.) + .26 * smoothstep(.02 + w, .0, near)) * blade;
      vec2 far = q + s.v.xy * .5 - vec2(-.16, .20);
      c += vec3(.016, .023, .034) * exp(-dot(far * vec2(1., 1.5), far) * 26.) * (1. - blade);
      s.emit = mix(c, RED * (.01 + .5 * wall * wall * wall), step(.001, wall)); s.base = vec3(0.);` }, { order: 1.1 });
  const cornea = kit.mesh(corneaGeometry(), {
    additive: true, reflect: 0, rim: 0, hot: 0, uniforms: { uEye }, pars: ROOM,
    detail: 's.emit = room(reflect(-s.v, s.n)) * smoothstep(.458, .435, length(s.p.xy));' }, { order: 3.5 });

  const own = new Matrix4(), still = [up, low, lashes], live = [ball, ring, iris, well, cornea];
  return {
    meshes: [lashes, up, low, ball, ring, iris, well, cornea],
    update({ place, gaze, shut, pupil = 0 }) {
      uShut.value = shut; uPupil.value = PUPIL + pupil;
      uEye.value.set(place.elements[12], place.elements[13], place.elements[14], shut);
      for (const m of still) m.matrix.copy(place);
      const s = mix(1, SINK, shut);
      own.makeScale(s, s, s);
      for (const m of live) { m.matrix.multiplyMatrices(place, gaze).multiply(own); if (shut > 0.985) m.visible = false; }
    },
  };
}
export const _test = { surf, normal, lineAt, LID, SINK, XS };
