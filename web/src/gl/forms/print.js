// Print: a fingerprint whorl. Ridges are traced through an orientation field with
// two cores and two deltas; breaks, forks and islands come from the tracing itself.
import { CanvasTexture, LinearFilter, LinearMipmapLinearFilter } from 'three';
import { lit } from './pack.js';
import { merge, mix, patch, phase, rng, sat, shader, smooth, TAU, thin, turning, TURN } from './shield.js';

export const pose = { rot: [0.04, -0.35, 0.04], sway: 0.16, side: 0.50, up: 0.0, dist: 5.0, glow: [0.0, 0.10, 0.40, 0.9, 0.34], heat: 0.6 };

const A = 0.80, B = 1.06, PITCH = 0.076;                  // pad half axes, ridge spacing
const CORES = [[0.035, 0.235], [-0.035, 0.045]], DELTAS = [[-0.66, -0.60], [0.70, -0.70]];
const MID = [0, 0.14];
const pad = (x, y) => Math.hypot(x / A, y / B);
export const padZ = (x, y) => { const q = pad(x, y); return q < 1 ? 0.34 * Math.sqrt(1 - 0.72 * q * q) : 0.18 - 0.42 * (q - 1) - 0.05 * (q - 1) ** 2; };

function angle(x, y) {
  let s = 0;
  for (const [a, b] of CORES) s += Math.atan2(y - b, x - a);
  for (const [a, b] of DELTAS) s -= Math.atan2(y - b, x - a);
  const d = Math.hypot(x - MID[0], y - MID[1]);
  return s / 2 + 0.16 * Math.exp(-d * d * 5) + 0.05 * Math.sin(x * 3.1 + y * 2.3) * Math.exp(-d * 0.8);
}

// Evenly spaced stream lines (Jobard and Lefer) over the region where `inside` holds.
function trace(inside, gap, step, seed, maxLen, taken = [], enough = 1e9, CELL = 0.045) {
  const CX = Math.ceil(6 / CELL), CY = Math.ceil(3.6 / CELL), NX = 2 * CX, NY = 2 * CY, grid = new Array(NX * NY), out = [], r = rng(seed);
  const cell = (x, y) => (Math.floor(x / CELL) + CX) * NY + Math.floor(y / CELL) + CY;
  const add = (x, y, id, k) => { const c = cell(x, y); const l = (grid[c] ||= []); l.push(x, y, id, k); };
  taken.forEach((l) => l.forEach(([x, y]) => add(x, y, -1, 0)));
  const free = (x, y, d, id, k) => {
    const m = Math.ceil(d / CELL), cx = Math.floor(x / CELL), cy = Math.floor(y / CELL);
    for (let i = -m; i <= m; i++) for (let j = -m; j <= m; j++) {
      const l = grid[(cx + i + CX) * NY + cy + j + CY]; if (!l) continue;
      for (let q = 0; q < l.length; q += 4) if ((l[q] - x) ** 2 + (l[q + 1] - y) ** 2 < d * d && (l[q + 2] !== id || Math.abs(l[q + 3] - k) * step > d * 2.2)) return false;
    }
    return true;
  };
  const walk = (x, y, dir, id, limit) => {
    const pts = []; let px = 0, py = 0;
    for (let k = 1; k * step < limit; k++) {
      let a = angle(x, y), dx = Math.cos(a), dy = Math.sin(a);
      if (k === 1) { dx *= dir; dy *= dir; } else if (dx * px + dy * py < 0) { dx = -dx; dy = -dy; }
      let a2 = angle(x + dx * step / 2, y + dy * step / 2), ex = Math.cos(a2), ey = Math.sin(a2);
      if (ex * dx + ey * dy < 0) { ex = -ex; ey = -ey; }
      x += ex * step; y += ey * step; px = ex; py = ey;
      if (!inside(x, y) || !free(x, y, gap(x, y) * 0.52, id, k * dir)) break;
      add(x, y, id, k * dir); pts.push([x, y]);
    }
    return pts;
  };
  const queue = []; let id = 0;
  const grow = (x, y) => {
    if (!inside(x, y) || !free(x, y, gap(x, y) * 0.97, -9, 0)) return;
    add(x, y, id, 0);
    const limit = maxLen(x, y, r), line = [...walk(x, y, -1, id, limit).reverse(), [x, y], ...walk(x, y, 1, id, limit)];
    id++; out.push(line); queue.push(line);
  };
  grow(MID[0], MID[1]);
  for (let i = 0; i < 12; i++) grow(1.09 * A * Math.cos(i), 1.09 * B * Math.sin(i));  // for the field outside the pad
  for (let q = 0; q < queue.length && out.length < enough; q++) {
    const l = queue[q];
    for (let i = 0; i < l.length; i += 4) {
      const [x, y] = l[i], a = angle(x, y), d = gap(x, y);
      grow(x - Math.sin(a) * d, y + Math.cos(a) * d); grow(x + Math.sin(a) * d, y - Math.cos(a) * d);
    }
  }
  return out;
}

const STEP = 0.034;
let cache;
function ridges() {
  if (cache) return cache;
  const r = rng(41), raw = trace((x, y) => pad(x, y) < 1, () => PITCH, STEP, 7, () => 9);
  const list = [];
  for (const l of raw) {                                 // a few pores and breaks, as in a real print
    let from = 0;
    for (let i = 10; i < l.length - 10; i++) if (r() < 0.0055) { list.push(l.slice(from, i)); from = i + 2; i += 12; }
    list.push(l.slice(from));
  }
  const near = (l) => Math.min(...l.map(([x, y]) => Math.hypot(x - MID[0], y - MID[1])));
  const all = list.filter((l) => l.length > 4).map((pts) => ({ pts, near: near(pts), len: (pts.length - 1) * STEP })).sort((a, b) => a.near - b.near);
  const far = (l) => Math.max(...l.pts.map(([x, y]) => Math.hypot(x - MID[0], y - MID[1])));
  const hot = all.slice(0, 12).filter((l) => far(l) < 0.42).reduce((a, b) => (Math.abs(b.len - 1.2) < Math.abs(a.len - 1.2) ? b : a));
  all.splice(all.indexOf(hot), 1); all.unshift(hot);
  hot.hot = true;
  return (cache = { all, raw });
}

const HAIR = [0, -1, 1, -0.5, 0.5];                       // hairlines across one ridge
const WIDE = 0.0205;
// The same ridges as a height map for the glass: red = height, green = the hot ridge.
const BOX = [0.86, 1.13];                                 // half size of the map in object units
function relief() {
  const c = document.createElement('canvas'), w = c.width = 768, h = c.height = 1008, g = c.getContext('2d');
  g.fillStyle = '#000'; g.fillRect(0, 0, w, h);
  g.setTransform(w / 2 / BOX[0], 0, 0, -h / 2 / BOX[1], w / 2, h / 2);
  g.lineCap = g.lineJoin = 'round'; g.globalCompositeOperation = 'lighten';
  for (const hot of [false, true]) {
    const p = new Path2D();
    for (const l of ridges().all) if (!!l.hot === hot) l.pts.forEach(([x, y], i) => (i ? p.lineTo(x, y) : p.moveTo(x, y)));
    for (let i = 0; i < 9; i++) {                         // from the foot of the ridge to its rounded crest
      const q = i / 8, b = Math.round(255 * Math.sqrt(1 - (1 - q) ** 2) * 0.94 + 15);
      g.lineWidth = 0.060 * (1 - q * 0.9); g.strokeStyle = `rgb(${b},${hot ? b : 0},0)`; g.stroke(p);
    }
  }
  const t = new CanvasTexture(c);
  t.minFilter = LinearMipmapLinearFilter; t.magFilter = LinearFilter; t.generateMipmaps = true;
  return t;
}

const SCAN = 6;
export function body(kit) {
  const uTurn = turning(), uScan = { value: 9 }, uCool = { value: 0 };
  const glass = kit.mesh(geometry(), {
    roughness: 0.10, reflect: 0.07, rim: 1.3, hot: 0.28,
    uniforms: { uTurn, uScan, uCool, tRidge: { value: relief() } },
    pars: `${TURN} uniform float uScan, uCool; uniform sampler2D tRidge;`,
    detail: /* glsl */ `
      if (s.uv.x < 5.) {
        vec2 q = s.p.xy / vec2(${(2 * BOX[0]).toFixed(3)}, ${(2 * BOX[1]).toFixed(3)}) + .5, e = vec2(.0045, 0.);
        vec2 c = texture(tRidge, q).rg;
        vec2 slope = vec2(texture(tRidge, q + e.xy / ${(2 * BOX[0]).toFixed(3)}).r, texture(tRidge, q + e.yx / ${(2 * BOX[1]).toFixed(3)}).r) - c.r;
        float h = c.r, in_ = 1. - smoothstep(.93, 1.0, length(s.p.xy / vec2(${A.toFixed(2)}, ${B.toFixed(2)})));
        h *= in_;
        s.n = normalize(s.n + uTurn * vec3(s.p.xy * vec2(.42, .50) + vec2(0., .10) - slope * 1.5 * in_, 0.));
        s.reflect = mix(.020, .115, h); s.rough = mix(.42, .13, h); s.base *= .35 + h;
        s.reflect *= 1. - .75 * smoothstep(.05, .6, -reflect(-s.v, s.n).y);
        // the line of the scanner, and the ridges cooling down behind it
        float d = s.p.y - uScan, ember = d > 0. ? exp(-d * 6.5) * uCool : 0.;
        float beam = exp(-d * d * 9000.) + .22 * exp(-d * d * 160.);
        s.emit = RED * (h * h * ember * .42 + beam * uCool * (.35 + 1.3 * h));
        s.emit += RED * c.g * c.g * (.42 + .5 * h);
      } else { s.reflect = .09; s.rough = .08; }` });
  return {
    meshes: [glass],
    update({ time, matrix }) {
      uTurn.value.setFromMatrix4(matrix);
      const p = phase(time, SCAN, 4.6, 2);                // down in 2.9 s, then the last ridges cool
      const q = p < 0 ? 0 : p, on = smooth(0, 0.05, q) * (1 - smooth(0.66, 1, q)), down = Math.min(1, q / 0.63);
      uScan.value = mix(1.12, -1.14, down);
      uCool.value = on;
      // the red light of the scene rides on the line and comes back to the core
      const ride = smooth(0, 0.10, q) * (1 - smooth(0.50, 0.95, q));
      pose.glow[1] = mix(0.10, uScan.value, ride * 0.85);
    },
  };
}

export function lines() {
  const light = shader(pose.rot);
  let plan, wide;
  const room = (x, y) => 0.085 + 0.12 * Math.min(4, Math.max(0, pad(x, y) - 1));   // spacing outside the pad
  const along = (pts, f) => { const q = sat(f / (pts.length - 1)) * (pts.length - 1), i = Math.min(pts.length - 2, Math.floor(q)); return [mix(pts[i][0], pts[i + 1][0], q - i), mix(pts[i][1], pts[i + 1][1], q - i), pts[i + 1][0] - pts[i][0], pts[i + 1][1] - pts[i][1]]; };
  const layout = (n) => {                                // cut the ridges into exactly n strands
    const { all } = ridges(), H = n > 520 ? 5 : 3;
    const count = (l) => all.reduce((s, q) => s + H * Math.max(1, Math.ceil(q.len / l)), 0);
    let lo = 0.05, hi = 8;
    for (let i = 0; i < 22; i++) { const m = (lo + hi) / 2; if (count(m) > n) lo = m; else hi = m; }
    const out = [];
    for (const q of all) for (let h = 0; h < H; h++) { const m = Math.max(1, Math.ceil(q.len / hi)); for (let k = 0; k < m; k++) out.push([q, h, k, m]); }
    for (let i = 0; out.length < n; i++) out.push([...out[(i * 7) % out.length]]);
    return out.slice(0, n);
  };
  const object = [[1, (i, n) => {
    if (!i) plan = layout(n);
    const [q, h, k, m] = plan[i], last = q.pts.length - 1, slip = m > 1 ? (h * 0.37) % 1 * 0.5 : 0;
    // staggered joints, each overlapping the next by the length of a fade
    const a = k ? (k + slip) / m : 0, b = k < m - 1 ? (k + 1 + slip) / m + 0.12 / m : 1;
    const g = [0.55, 0.32, 0.32, 0, 0][h] * (q.hot ? 0.8 : 1);      // the two outermost lines are left to the relief
    return thin(h > 2 ? 0 : 1, 2, (t) => {
      const s = mix(a, Math.min(1, b), t), [x, y, dx, dy] = along(q.pts, s * last), l = Math.hypot(dx, dy) || 1;
      const end = Math.min(s, 1 - s) * q.len, w = WIDE * HAIR[h] * Math.sqrt(sat(end / 0.09)) * (0.9 + 0.14 * Math.sin(s * q.len * 23 + q.near * 40));
      const X = x - (dy / l) * w, Y = y + (dx / l) * w;
      return [X, Y, padZ(X, Y) + 0.016 - Math.abs(HAIR[h]) * 0.006, lit(g * light(0.9 * X - (dy / l) * HAIR[h] * 1.4, 0.9 * Y + (dx / l) * HAIR[h] * 1.4, 1)), q.hot ? 0.96 : 0];
    });
  }]];
  const field = [[1, (i, n, r) => {
    if (!i) {                                            // the ridges go on outside, wider and fading
      const { raw } = ridges(), q0 = (x, y) => pad(x, y);
      wide = trace((x, y) => q0(x, y) > 1.0 && Math.abs(x) < 5 && Math.abs(y) < 2.7, room, 0.10, 9, (x, y, z) => 1.0 + 1.6 * z(), raw, n * 0.6, 0.16);
      wide = wide.filter((l) => l.length > 4).map((l) => [Math.min(...l.map(([x, y]) => q0(x, y))), l]).sort((a, b) => a[0] - b[0]);
      // few lines are traced; the rest are parallels fanned out in the room between them
      const keep = wide.length, H = Math.ceil(n / keep);
      for (let k = keep; k < n; k++) { const c = Math.floor(k / keep); wide.push([0, wide[k % keep][1], (c % 2 ? 1 : -1) * Math.ceil(c / 2) / H]); }
    }
    const [, l, off = 0] = wide[i];
    return thin(i, 3, (t) => {
      const [x, y, dx, dy] = along(l, t * (l.length - 1)), w = off * room(x, y) / (Math.hypot(dx, dy) || 1), X = x - dy * w, Y = y + dx * w;
      return [X, Y, padZ(X, Y), Math.hypot(x, y) > 3.6 ? 20 : 10, 0];
    });
  }]];
  return { object, field, seed: 29 };
}

// Dark glass pad under the ridges, with a rounded edge so that it has weight. uv.x: below 5 pad, 10 edge.
export function geometry() {
  const a = A * 1.0, b = B * 1.0;
  const top = patch(56, 12, (u, v) => { const s = Math.sin((v * Math.PI) / 2) * 1.02, x = a * s * Math.cos(u * TAU), y = b * s * Math.sin(u * TAU); return [x, y, padZ(x / 1.021, y / 1.021)]; }, {
    wrap: true, hint: () => [0, 0, 1], uv: () => [0, 0],
  });
  const edge = patch(72, 5, (u, v) => {
    const t = v * Math.PI * 0.62, s = 1.02 + 0.055 * Math.sin(t), c = Math.cos(u * TAU), d = Math.sin(u * TAU);
    return [a * s * c, b * s * d, padZ(a * 0.999 * c, b * 0.999 * d) - 0.075 * (1 - Math.cos(t))];
  }, { wrap: true, hint: (p) => [p[0], p[1], 0.3], uv: () => [10, 0] });
  return merge([top, edge]);
}
