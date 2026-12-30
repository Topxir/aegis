// The solid part of the route: phone, six rings, server, laptop, cable and the envelope.
// Everything that happens (rings, slot, seal, text) is a function of `travel`, so scrolling back plays it in reverse.
// route.js re-exports body() from here and this file reads the layout from route.js: only inside functions.
import { BufferGeometry, Float32BufferAttribute, Matrix4, Vector3 } from 'three';
import { mergeGeometries } from 'three/addons/utils/BufferGeometryUtils.js';
import {
  around, baseM, ENVELOPE, envelopeAt, inX, LAPTOP, laptopRows, outX, PHONE, phoneEdge, phoneM, phoneRows, RACK, ringM, RINGS,
  routeEvents, screenEdge, screenM, SERVER, serverM, STOPS, YARNS,
} from './route.js';

const TAU = Math.PI * 2;
const mix = (a, b, t) => a + (b - a) * t;
const sat = (x) => Math.min(1, Math.max(0, x));
const smooth = (a, b, x) => { const t = sat((x - a) / (b - a)); return t * t * (3 - 2 * t); };
const f = (x) => Number(x).toFixed(5);

/* ---------- geometry ---------- */

function build() {
  const P = [], N = [], T = [], I = [];
  return {
    vert(p, n, u, v) { P.push(...p); N.push(...n); T.push(u, v); return P.length / 3 - 1; },
    quad(a, b, c, d) { I.push(a, b, c, a, c, d); }, tri(a, b, c) { I.push(a, b, c); },
    done(m) {
      const g = new BufferGeometry();
      g.setAttribute('position', new Float32BufferAttribute(P, 3)); g.setAttribute('normal', new Float32BufferAttribute(N, 3));
      g.setAttribute('uv', new Float32BufferAttribute(T, 2)); g.setIndex(I);
      return m ? g.applyMatrix4(m) : g;
    },
  };
}
/** Adds an attribute; fn gets position, normal and uv of a vertex as arrays and returns `size` numbers. */
function tag(g, name, size, fn) {
  const { position: p, normal: n, uv } = g.attributes, out = new Float32Array(p.count * size);
  for (let i = 0; i < p.count; i++) out.set([fn([p.getX(i), p.getY(i), p.getZ(i)], [n.getX(i), n.getY(i), n.getZ(i)], [uv.getX(i), uv.getY(i)])].flat(), i * size);
  g.setAttribute(name, new Float32BufferAttribute(out, size));
  return g;
}
// Slab in the XY plane, thickness along z, rounded corners, bevelled rim with normals that roll over the edge.
function slab(w, h, d, r, bevel, seg = 6, back = true) {
  const b = build(), ring = [];
  let u = 0, last = null;
  for (let c = 0; c < 4; c++) for (let i = 0; i <= seg; i++) {
    const a = ((c + i / seg) * TAU) / 4, nx = Math.cos(a), ny = Math.sin(a);
    const x = (c === 0 || c === 3 ? 1 : -1) * (w / 2 - r) + r * nx, y = (c < 2 ? 1 : -1) * (h / 2 - r) + r * ny;
    if (last) u += Math.hypot(x - last[0], y - last[1]);
    last = [x, y]; ring.push({ x, y, nx, ny, u });
  }
  ring.push({ ...ring[0], u: u + Math.hypot(ring[0].x - last[0], ring[0].y - last[1]) });
  for (const s of back ? [1, -1] : [1]) {
    const mid = b.vert([0, 0, (s * d) / 2], [0, 0, s], 0, 0);
    const inner = ring.map((q) => { const x = q.x - q.nx * bevel, y = q.y - q.ny * bevel; return b.vert([x, y, (s * d) / 2], [0, 0, s], x, y); });
    const a = ring.map((q) => b.vert([q.x - q.nx * bevel, q.y - q.ny * bevel, (s * d) / 2], [q.nx * 0.2, q.ny * 0.2, s * 0.98], q.u, 0));
    const o = ring.map((q) => b.vert([q.x, q.y, s * (d / 2 - bevel)], [q.nx, q.ny, 0], q.u, bevel));
    for (let i = 0; i < ring.length - 1; i++) {
      if (s > 0) { b.tri(mid, inner[i], inner[i + 1]); b.quad(a[i], o[i], o[i + 1], a[i + 1]); }
      else { b.tri(mid, inner[i + 1], inner[i]); b.quad(a[i], a[i + 1], o[i + 1], o[i]); }
    }
  }
  const q0 = ring.map((q) => b.vert([q.x, q.y, d / 2 - bevel], [q.nx, q.ny, 0], q.u, 0));
  const q1 = ring.map((q) => b.vert([q.x, q.y, -d / 2 + bevel], [q.nx, q.ny, 0], q.u, d));
  for (let i = 0; i < ring.length - 1; i++) b.quad(q0[i], q1[i], q1[i + 1], q0[i + 1]);
  return b.done();
}
/** A curved sheet over u, v in 0..1; normals from the surface itself. `flip` turns it to the other side. */
function sheet(us, vs, fn, flip, uv = (p) => [p[0], p[1]]) {
  const b = build(), e = 1e-3, rows = [];
  for (const v of vs) {
    rows.push(us.map((u) => {
      const p = fn(u, v), u0 = Math.max(0, u - e), u1 = Math.min(1, u + e), vv = Math.min(Math.max(v, 2 * e), 1 - 2 * e);
      const a = fn(u0, vv), c = fn(u1, vv), d = fn(u, vv - e), g = fn(u, vv + e);
      const x = [c[0] - a[0], c[1] - a[1], c[2] - a[2]], y = [g[0] - d[0], g[1] - d[1], g[2] - d[2]];
      const n = [x[1] * y[2] - x[2] * y[1], x[2] * y[0] - x[0] * y[2], x[0] * y[1] - x[1] * y[0]], l = (Math.hypot(...n) || 1) * (flip ? -1 : 1);
      return b.vert(p, n.map((q) => q / l), ...uv(p, u, v));
    }));
  }
  for (let i = 0; i < vs.length - 1; i++) for (let k = 0; k < us.length - 1; k++) {
    const [a, c, d, g] = [rows[i][k], rows[i][k + 1], rows[i + 1][k + 1], rows[i + 1][k]];
    if (flip) b.quad(a, g, d, c); else b.quad(a, c, d, g);
  }
  return b.done();
}
const steps = (n) => Array.from({ length: n + 1 }, (_, i) => i / n);

// aPart: kind (0 polished shell, 1 phone screen, 2 laptop screen, 3 deck, 4 key), half width, half height of a key
const face = (g, kind) => tag(g, 'aPart', 3, (p, n, uv) => [n[2] > 0.99 ? kind : 0, 0, 0]);
function devices() {
  const phone = mergeGeometries([
    face(slab(PHONE.w, PHONE.h, PHONE.d, PHONE.r, 0.022, 8), 1),
    face(slab(0.30, 0.34, 0.03, 0.07, 0.01, 4).translate(-0.20, 0.62, -PHONE.d / 2 - 0.012), 0),
    face(slab(0.02, 0.22, 0.03, 0.008, 0.004, 1).translate(PHONE.w / 2 + 0.004, 0.36, 0), 0),
  ]).applyMatrix4(phoneM);
  const { w, h, d, r, base } = LAPTOP, y = -h / 2 - 0.02 - base.h / 2, z = base.d / 2 + 0.04;
  const lie = (g) => g.rotateX(-Math.PI / 2), parts = [lie(face(slab(w, base.d, base.h, r, 0.018, 6), 3)).translate(0, y, z)];
  const key = (x, q, kw) => { // five faces; the shader draws the edge
    const b = build(), a = kw / 2, c = 0.046, t = 0.016, top = [[-a, -c], [a, -c], [a, c], [-a, c]];
    b.quad(...top.map(([i, k]) => b.vert([i, k, t], [0, 0, 1], i, k)));
    top.forEach((p, i) => { const e = top[(i + 1) % 4], n = [[0, -1, 0], [1, 0, 0], [0, 1, 0], [-1, 0, 0]][i]; b.quad(b.vert([...p, 0], n, 0, 0), b.vert([...e, 0], n, 0, 0), b.vert([...e, t], n, 0, 0), b.vert([...p, t], n, 0, 0)); });
    parts.push(lie(tag(b.done(), 'aPart', 3, () => [4, a, c])).translate(x, y + base.h / 2, z - q));
  };
  [14, 14, 13, 12].forEach((n, row) => {
    const step = (w - 0.26) / n;
    for (let i = 0; i < n; i++) key(-(w - 0.26) / 2 + step * (i + 0.5), base.d / 2 - 0.20 - row * 0.118, step - 0.026);
  });
  key(0, base.d / 2 - 0.20 - 4 * 0.118, 0.72);
  [-0.62, -0.47, 0.47, 0.62].forEach((x) => key(x, base.d / 2 - 0.20 - 4 * 0.118, 0.12));
  return mergeGeometries([phone, face(slab(w, h, d, r, 0.018, 6), 2).applyMatrix4(screenM), mergeGeometries(parts).applyMatrix4(baseM)]);
}

// aRing: index of the ring, distance along the surface from the hot inner edge
function rings() {
  return mergeGeometries(RINGS.map(({ R, r, w }, index) => {
    const b = build(), SEG = 48, e = 0.026, x = w / 2, far = [];
    // section as [x, radius]: heavy, two grips with a deep channel between them
    const S = [[-x, r + e], [-x, R - e], [-x + e, R], [-0.032, R], [-0.012, R - 0.026], [0.012, R - 0.026], [0.032, R], [x - e, R], [x, R - e], [x, r + e], [x - e, r], [-x + e, r]];
    S.forEach((p, i) => {
      const q = S[(i + 1) % S.length], dx = q[0] - p[0], dr = q[1] - p[1], l = Math.hypot(dx, dr), nx = -dr / l, nr = dx / l;
      const d = i === 0 ? [0, l] : i === S.length - 1 ? [0, 0] : i === S.length - 2 ? [l, 0] : l < 0.04 ? [2, 2] : [1, 1];   // 2: bevels, no grooves there
      let A = null;
      for (let s = 0; s <= SEG; s++) {
        const a = (TAU * s) / SEG, c = Math.cos(a), z = Math.sin(a), n = [nx, nr * c, nr * z];
        const B = [b.vert([p[0], p[1] * c, p[1] * z], n, a * R, 0), b.vert([q[0], q[1] * c, q[1] * z], n, a * R, l)];
        far.push(d[0], d[1]);
        if (A) b.quad(A[0], B[0], B[1], A[1]);
        A = B;
      }
    });
    let k = 0;
    return tag(b.done(ringM[index]), 'aRing', 2, () => [index, far[k++]]);
  }));
}

// aRack: kind (0 unit, 1 cap and foot, 2 core, 3 bar), seed, height above the lower edge of its block, height of the block
function server() {
  const { w, d, cap, foot, hotGap } = SERVER, parts = [];
  const put = (g, kind, seed, h, y, x = 0, z = 0) => parts.push(tag(g, 'aRack', 4, (p) => [kind, seed, p[1] + h / 2, h]).translate(x, y, z));
  // a slab standing on its side; on units the fins stand upright, so u and v change places
  const block = (bw, h, bd, bevel, turn) => {
    const g = slab(bw, bd, h, bevel, bevel, 1).rotateX(-Math.PI / 2), uv = g.attributes.uv;
    if (turn) for (let i = 0; i < uv.count; i++) uv.setXY(i, uv.getY(i), uv.getX(i));
    return g;
  };
  put(block(w, foot, d, 0.02), 1, 0.3, foot, RACK.y0 + foot / 2);
  put(block(w, cap, d, 0.02), 1, 0.7, cap, RACK.top - cap / 2);
  RACK.units.forEach((q, i) => {
    const seed = (i * 0.618 + 0.13) % 1, back = i % 3 === 1 ? 0.03 : i % 5 === 3 ? 0.015 : 0;   // some units sit deeper
    put(block(w, q.h, d - back, 0.012, true), 0, seed, q.h, q.y, 0, -back / 2);
    put(slab(0.24, 0.022, 0.03, 0.0105, 0.005, 1, false), 3, seed, 0.022, q.y, w / 2 - 0.24, d / 2 + 0.008 - back);
  });
  // the core is cut in two: the slot of the envelope goes right through
  for (const [y0, y1] of [[RACK.y0 + 0.05, RACK.hotY - hotGap / 2 - 0.02], [RACK.hotY + hotGap / 2 + 0.02, RACK.top - 0.05]]) put(block(w - 0.5, y1 - y0, d - 0.5, 0.02), 2, 0, y1 - y0, (y0 + y1) / 2);
  return mergeGeometries(parts).applyMatrix4(serverM);
}

/** Eight yarns of each span as thin tubes under the strands: they hide the back of the braid, so it reads as woven. */
function cable() {
  const b = build(), SEG = 40, SIDES = 5, thick = [];
  for (const [x0, x1] of [[phoneEdge - 0.06, STOPS[1]], [STOPS[1], inX - 0.56], [outX + 0.56, screenEdge + 0.02]]) {
    for (let j = 0; j < YARNS; j++) {
      let A = null;
      for (let s = 0; s <= SEG; s++) {
        const x = mix(x0, x1, s / SEG), B = [];
        for (let k = 0; k <= SIDES; k++) { const q = around(j, x, (TAU * k) / SIDES, 0.5, 0); B.push(b.vert(q.p, q.n, x, (k / SIDES) * TAU * q.r)); thick.push(q.r); }
        if (A) for (let k = 0; k < SIDES; k++) b.quad(A[k], B[k], B[k + 1], A[k + 1]);
        A = B;
      }
    }
  }
  let k = 0;
  return tag(b.done(), 'aThick', 1, () => thick[k++]);
}

// aEnv: part (0 body, 1 flap outside, 2 flap lining, 3 lower half of the seal, 4 upper half), distance to the edge of that part
const SEAL = 0.094;
const pillow = (x, y) => { const { w, h, d, bulge } = ENVELOPE; return d / 2 + bulge * (1 - (2 * x / w) ** 2) * (1 - (2 * y / h) ** 2); };
function envelope() {
  const { w, h, d, tip } = ENVELOPE, W = w / 2, H = h / 2, part = (g, k, edge = () => 1) => tag(g, 'aEnv', 2, (p, n, uv) => [k, edge(p, uv)]);
  const body = (s) => part(sheet(steps(10), steps(8), (u, v) => { const x = mix(-W, W, u), y = mix(-H, H, v); return [x, y, s * pillow(x, y)]; }, s < 0), 0);
  const rim = build();
  [[-W, -H], [W, -H], [W, H], [-W, H]].forEach((p, i, all) => {
    const q = all[(i + 1) % 4], n = [[0, -1, 0], [1, 0, 0], [0, 1, 0], [-1, 0, 0]][i];
    rim.quad(rim.vert([...p, -d / 2], n, W, H), rim.vert([...q, -d / 2], n, W, H), rim.vert([...q, d / 2], n, W, H), rim.vert([...p, d / 2], n, W, H));
  });
  // the flap: straight sides, round tip, edges that roll down to the paper below
  const half = (v) => Math.sqrt((W * 0.985 * (1 - v)) ** 2 + 0.008 * (1 - v)), slope = (H - tip) / Math.hypot(W, H - tip);
  const edge = (x, y) => { const v = (H - y) / (H - tip); return Math.max(0, (half(sat(v)) - Math.abs(x)) * slope); };
  // the outer columns keep their distance to the edge, so the bevel is even along the whole side
  const across = (u, v) => { const c = Math.abs(2 * u - 1), k = half(v), rim = Math.min(0.026 / slope, k * 0.6); return Math.sign(u - 0.5) * (c > 0.7 ? k - (rim * (1 - c)) / 0.3 : ((k - rim) * c) / 0.7); };
  const us = [0, 0.05, 0.10, 0.15, 0.325, 0.5, 0.675, 0.85, 0.90, 0.95, 1], vs = [0, 0.12, 0.3, 0.5, 0.7, 0.83, 0.92, 0.97, 1];
  const flap = (lift) => (u, v) => { const y = H - v * (H - tip), x = across(u, v); return [x, y, pillow(x, y) + 0.004 + lift * (0.009 * smooth(0, 0.02, edge(x, y)) + 0.005 * Math.sin(Math.PI * v))]; };
  // the wax: a pressed disc with a thick uneven rim, cut in two along a jagged line
  const zs = pillow(0, tip) + 0.008, N = 16, jag = (x) => 0.011 * Math.sin(x * 95) * (1 - (x / SEAL) ** 2) + 0.007 * Math.sin(x * 210 + 1) * (1 - (x / SEAL) ** 2);
  const R = (a) => SEAL * (1 + 0.045 * Math.sin(3 * a + 0.7) + 0.03 * Math.sin(5 * a + 2));
  const top = (x, y) => { const l = Math.hypot(x, y) / R(Math.atan2(y, x)); return zs + 0.012 * smooth(0.55, 0.72, l) * (1 - smooth(0.80, 1.0, l) ** 1.5) + 0.010 * (1 - smooth(0.86, 1.0, l)); };
  const wax = (s) => {
    const at = (u, v) => { const x = -SEAL * 0.985 * Math.cos(Math.PI * u), l = Math.sqrt(Math.max(0, SEAL * SEAL - x * x)), k = R(Math.atan2(s * l, x)) / SEAL, y0 = jag(x), y = mix(y0, s * l * k, v); return [x, y, top(x, y)]; };
    const wall = sheet(steps(N), [0, 1], (u, v) => { const p = at(u, 0); return [p[0], p[1], mix(zs - 0.012, p[2], v)]; }, s < 0, () => [0, 0]);
    const g = mergeGeometries([part(sheet(steps(N), [0, 0.3, 0.52, 0.66, 0.78, 0.88, 1], at, s < 0), s < 0 ? 3 : 4, (p) => Math.abs(p[1] - jag(p[0]))), part(wall, s < 0 ? 3 : 4, () => 0)]);
    return g.translate(0, tip + 0.012, 0);
  };
  // what is seen of the upper half once the flap is open
  const back = part(sheet(steps(8), [0, 1], (u, v) => { const x = -SEAL * Math.cos(Math.PI * u) * 0.98; return [x, mix(jag(x), Math.sqrt(Math.max(0, SEAL * SEAL - x * x)), v), zs - 0.004]; }, true), 4).translate(0, tip + 0.012, 0);
  return mergeGeometries([body(1), body(-1), part(rim.done(), 0), part(sheet(us, vs, flap(1), true), 1, (p) => edge(p[0], p[1])), part(sheet(us, vs, flap(0), false), 2, (p) => edge(p[0], p[1])), wax(-1), wax(1), back]);
}

/* ---------- materials ---------- */

const PARS = /* glsl */ `
#define BONE vec3(.50, .56, .68)
// an even hairline where |d| = 0, never thinner than a pixel, dimmer instead
float hair(float d, float half_) { float px = max(fwidth(d), 1e-5), w = max(half_, px * .7); return (1. - smoothstep(w - px * .7, w + px * .7, abs(d))) * min(1., half_ / (px * .7)); }
// the same for lines wider than a pixel, with a known pixel size: cheap
float rule(float d, float half_, float px) { return clamp((half_ - abs(d)) / px + .5, 0., 1.) * min(1., half_ / px * 1.4 + .2); }
// engraved lines as shade only: x in lines, 1 in the bottom of a line; gone before it aliases
float engrave(float x) { float w = fwidth(x); return smoothstep(.28 + w, .5, abs(fract(x) - .5) + w * .3) * (1. - smoothstep(.25, .6, w)); }
float boxAt(vec2 p, vec2 b, float r) { vec2 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, q.y), 0.) - r; }`;

const rowsGlsl = (name, rows) => `const vec4 ${name}[4] = vec4[4](${rows.map((q) => `vec4(${[q.x0, q.x1, q.y, q.h].map(f)})`)});`;
// The message: four lines of handwriting nobody can read. The same curve on both screens, scaled.
const deviceLook = (kit, own) => ({
  ...kit.looks.glass, roughness: 0.26, reflect: 0.08, coat: 0, rim: 1.4, uniforms: own,
  vertexPars: 'in vec3 aPart; out vec3 vPart;', vertex: 'vPart = aPart;',
  pars: `${PARS}
in vec3 vPart;
uniform vec2 uText;           // heat of the text on the phone; how much of it is written on the laptop, 0..1
${rowsGlsl('ROWS_A', phoneRows)}
${rowsGlsl('ROWS_B', laptopRows)}
float pen(float x, float k) {
  float a = x * 4.1 + k * 17., tall = max(sin(x * 1.13 + k * 3.1), 0.) * max(sin(x * 2.9 + k), 0.);
  return .44 * sin(a) * (.75 + .25 * sin(x * .9 + k * 5.)) + 1.0 * tall * tall - .12;
}
// x: the stroke, y: its glow, z: the fresh end
vec3 script(vec2 q, float px, vec4 row, float k, float done) {
  float h = row.w; q.x -= (q.y - row.z) * .38;                                  // slanted
  float x = clamp((q.x - row.x) / h, 0., (row.y - row.x) / h * clamp(done, 0., 1.));
  if (done <= 0.) return vec3(0.);
  float word = sin(x * .83 + k * 2.3) + .55 * sin(x * 1.37 + k * 5.1);              // gaps between words
  float y = pen(x, k), dy = (pen(x + .02, k) - y) * 50.;
  vec2 d = vec2(q.x - row.x - x * h, (q.y - row.z - y * h * .62) / sqrt(1. + dy * dy * .38));
  float l = length(d), w = max(h * .105, px * .55), gap = smoothstep(-1.18, -.98, word);
  float tip = done < 1. ? exp(-length(vec2(q.x - row.x - x * h, q.y - row.z)) / h * 1.4) : 0.;
  return vec3((1. - smoothstep(w - px * .5, w + px * .5, l)) * gap, exp(-l / h * 1.5) * (.4 + .6 * gap), tip);
}`,
  detail: `
  float kind = floor(vPart.x + .5); vec2 q = s.uv;
  if (kind > .5 && kind < 2.5) {
    bool phone = kind < 1.5;
    vec2 size = phone ? vec2(${f(PHONE.w / 2 - 0.045)}, ${f(PHONE.h / 2 - 0.045)}) : vec2(${f(LAPTOP.w / 2 - 0.05)}, ${f(LAPTOP.h / 2 - 0.05)});
    float edge = boxAt(q, size, phone ? .095 : .045), lit = smoothstep(.002, -.004, edge);
    // a dark panel that is switched on: slow light moves behind the glass
    float px = fwidth(q.x) + fwidth(q.y), a = .5 + .5 * sin(q.x * (2.3 + q.y) + q.y * 1.9 + uTime * .13);
    s.emit = vec3(.0045, .0062, .0100) * (lit * (.40 + 1.5 * a * a));
    s.base = vec3(.0004); s.reflect = .035; s.rough = .09;
    // only the nearest of the four evenly spaced lines is computed; its glow ends half way to the next
    vec4 first = phone ? ROWS_A[0] : ROWS_B[0];
    float pitch = first.z - (phone ? ROWS_A[1].z : ROWS_B[1].z), line = (first.z - q.y) / pitch, i = clamp(floor(line + .5), 0., 3.);
    vec3 t = vec3(0.);
    if (abs(line - i) < .5 && q.x > first.x - pitch && q.x < first.y + pitch * 1.5 && (phone || uText.y > 0.)) {
      t = script(q, px, phone ? ROWS_A[int(i)] : ROWS_B[int(i)], i, phone ? 1. : uText.y * 4. - i) * (phone ? uText.x : 1.);
      t.yz *= 1. - smoothstep(.30, .50, abs(line - i));
    }
    s.emit += RED * (t.x * 1.5 + t.y * .045 + t.z * .5) + vec3(1., .35, .2) * t.z * t.x * 1.2;
  } else if (kind > 2.5 && kind < 3.5) {        // brushed deck, a well for the keys, the edge of the trackpad
    float well = boxAt(q - vec2(0., .254), vec2(.925, .318), .03);
    s.base = vec3(.0017, .0019, .0024) * (1. - .55 * engrave(q.y * 46.)); s.reflect = .012; s.rough = .95; s.nv = 1.;      // no rim light on a flat plate seen from the side
    s.base *= .35 + .65 * smoothstep(-.004, .004, well);
    s.emit = BONE * .035 * hair(well, .0016);
  } else if (kind > 3.5) {
    float e = -boxAt(q, vPart.yz, .008);
    s.base = vec3(.0012, .0013, .0017) * (.6 + .8 * smoothstep(-.05, .05, q.y)); s.reflect = .012; s.rough = .9; s.nv = 1.;
    s.emit = BONE * .045 * hair(e - .003, .0016) * step(.5, s.n.y);
  }`,
});

const ringLook = (own) => ({
  tint: '#101218', roughness: 0.34, reflect: 0.10, coat: 0, rim: 2.6, hot: 0.6, grooves: 40, depth: 0.62, uniforms: own,
  vertexPars: 'in vec2 aRing; uniform float uRing[6]; out vec3 vRing;', vertex: 'vRing = vec3(uRing[int(aRing.x + .5)], aRing.y, aRing.x);',
  pars: `${PARS}\nin vec3 vRing;`,
  detail: `
  // close to the lens it breaks up instead of standing there as a black shape
  if (vFog.w > 1.6 && noise(s.p * 9.).r > 1.25 - 1.5 * smoothstep(1.6, 2.15, vFog.w)) discard;
  float d = vRing.y;
  // one hot edge; its light runs out over the inner wall and the front
  if (d < .9) {
    s.groove *= .4; s.reflect *= .35;
    if (vRing.x > .004) {
      float heat = vRing.x * (1. - 1.1 * (1. - vRing.x) * noise(s.p * 7. + vRing.z * 3.).r);       // cools down unevenly
      s.emit = RED * heat * (2.8 * exp(-d * 130.) + .20 * exp(-d * 30.) + .035 * exp(-d * 7.));
    }
  }
  if (d < .0005) { s.groove = 0.; s.rough = .2; }
  if (d > 1.5) { s.groove = 0.; s.rough = .42; }
  s.emit += BONE * .02 * hair(d - .030, .0016);`,
});

const serverLook = (own) => ({
  tint: '#050609', roughness: 0.5, reflect: 0.03, coat: 0, rim: 1.1, hot: 1.6, uniforms: own,
  vertexPars: 'in vec4 aRack; out vec4 vRack; out vec2 vPlan;',
  vertex: `vRack = aRack;
  // every unit hangs a little differently, so no reflection runs on across a slot
  if (aRack.x < .5) nrm = normalize(nrm + vec3(.10 * (aRack.y - .5), .22 * (fract(aRack.y * 7.3) - .5), .10 * (fract(aRack.y * 3.7) - .5)));
  vec2 g = pos.xz - vec2(${f(STOPS[2])}, 0.);                                 // into the frame of the rack
  vPlan = vec2(${f(Math.cos(SERVER.yaw))} * g.x - ${f(Math.sin(SERVER.yaw))} * g.y, ${f(Math.sin(SERVER.yaw))} * g.x + ${f(Math.cos(SERVER.yaw))} * g.y);`,
  pars: `${PARS}\nin vec4 vRack; in vec2 vPlan; uniform float uSlot;`,
  detail: `
  vec2 q = vPlan;
  vec2 inset = vec2(${f(SERVER.w / 2)}, ${f(SERVER.d / 2)}) - abs(q);
  float deep = max(min(inset.x, inset.y), 0.), kind = floor(vRack.x + .5);
  bool front = inset.y < inset.x;
  float open = kind > 1.5 && kind < 2.5 ? .05 : 1. / (1. + deep * (12. + 60. * deep));          // what lies inside the slots gets little light
  float high = vRack.w - vRack.z, px = fwidth(vRack.z) + 1e-5;
  s.rough = .62; s.reflect = .016;
  if (kind < .5) {
    if (deep < .045) {
      s.reflect = .008;
      if (front) {
        float fin = 0.;
        if (min(high, vRack.z) > .032 && q.x > -.67 && q.x < ${f(SERVER.w / 2 - 0.43)}) fin = .35 + .65 * engrave(q.x * 34.);
        s.base *= 1. - .85 * fin; s.reflect = .012 - .0108 * fin;
      }
      s.emit = BONE * (rule(high - .012, .0018, px) * .050 + rule(vRack.z - .012, .0018, px) * .018);
    }
  } else if (kind < 1.5) s.emit = BONE * .03 * rule(min(high, vRack.z) - .022, .0018, px);
  else if (kind > 2.5) { s.reflect = .022; s.rough = .5; }
  s.base *= open; s.reflect *= open; s.rough = mix(1., s.rough, open);
  // the slot of the envelope: light travels through it together with the letter
  float y = abs(s.p.y - ${f(RACK.hotY)}) - ${f(SERVER.hotGap / 2)}, along = s.p.x - uEnvelope.x;
  if (y < .16) {
    float near_ = .45 + .75 * exp(-along * along * 1.3);
    float lip = y < .0015 ? .035 + 1.2 * exp(-deep * 70.) + .34 * exp(-deep * 11.) : exp(-y * 210.) * 1.5 + (exp(-y * 22.) - .03) * .085;
    s.emit += RED * uSlot * near_ * lip;
  }`,
});

const cableLook = (kit) => ({
  ...kit.looks.cable, reflect: 0.075,
  // the tubes get thinner and vanish towards the lens and in the far distance, so they never stand as black shapes before the lines
  vertexPars: 'in float aThick;',
  vertex: `pos = makeWay(pos);
  float dz = (viewMatrix * modelMatrix * vec4(pos, 1.)).z + uDist;
  pos -= nrm * aThick * smoothstep(1.3, 2.5, dz);`,
});

const envelopeLook = (own) => {
  const { w, h, tip } = ENVELOPE, W = w / 2, H = h / 2;
  return {
    tint: '#363946', roughness: 0.78, reflect: 0.042, rim: 1.6, hot: 0, uniforms: own,
    vertexPars: 'in vec2 aEnv; uniform vec3 uSeal; out vec2 vEnv;',
    vertex: `vEnv = aEnv;
  float part = floor(aEnv.x + .5);
  if (part > 2.5) {                           // the seal splits, each half tips a little
    float side = part > 3.5 ? 1. : -1., a = side * uSeal.x * .10;
    pos.y += side * uSeal.x * .006; pos.z += uSeal.x * .004;
    pos.xy = mat2(cos(a), sin(a), -sin(a), cos(a)) * (pos.xy - vec2(0., ${f(tip)})) + vec2(0., ${f(tip)});
  }
  if (part > .5 && part < 2.5 || part > 3.5) { // the flap turns around the upper edge
    float a = uSeal.y * 2.72, c = cos(a), s = -sin(a);
    vec2 r = pos.yz - vec2(${f(H)}, ${f(ENVELOPE.d / 2)});
    pos.yz = vec2(c * r.x - s * r.y, s * r.x + c * r.y) + vec2(${f(H)}, ${f(ENVELOPE.d / 2)});
    nrm.yz = vec2(c * nrm.y - s * nrm.z, s * nrm.y + c * nrm.z);
  }`,
    pars: `${PARS}
in vec2 vEnv; uniform vec3 uSeal;             // broken, open, heat of the wax
// distance to the edge of the flap, the same curve as in envelope()
float flapEdge(vec2 q) {
  float k = clamp(1. - (${f(H)} - q.y) / ${f(H - tip)}, 0., 1.);
  return (sqrt(${f((W * 0.985) ** 2)} * k * k + .008 * k) - abs(q.x)) * ${f((H - tip) / Math.hypot(W, H - tip))};
}
// lining: a banknote pattern of two waves of lines
float lining(vec2 q) {
  float a = q.y * 46. + 1.5 * sin(q.x * 21.) + .8 * sin(q.x * 47. + 1.), b = q.y * 46. - 1.5 * sin(q.x * 21. + .9);
  vec2 v = vec2(a, b), px = max(fwidth(v), 1e-4), d = abs(fract(v) - .5);
  vec2 l = (1. - smoothstep(vec2(.07), .07 + px, d)) * (1. - smoothstep(.25, .6, px));
  return l.x + l.y;
}`,
    detail: `
  float part = floor(vEnv.x + .5); vec2 q = s.uv;
  if (part < 1.5) s.base *= 1. - .16 * engrave(q.y * 40.);                       // laid paper
  if (part < .5) {
    float k = 1. - abs(q.x) / ${f(W)};
    float fold = (q.y - mix(${f(-H)}, .035, k)) * .80, mouth = (q.y - mix(${f(H)}, ${f(tip + 0.02)}, k)) * .78;
    vec2 b = vec2(${f(W)}, ${f(H)}) - abs(q);
    float inside = smoothstep(-.002, .002, mouth) * uSeal.y;
    s.base *= mix(1., .72 + .28 * smoothstep(.0, .07, fold), step(0., fold));          // the lower flap lies on top and throws a shadow
    s.emit = BONE * (.16 * hair(min(b.x, b.y) - .007, .0022) + .13 * hair(fold, .0020) * (1. - inside) + .20 * hair(mouth, .0024) * uSeal.y);
    // the shadow of the flap, and the shadow inside once it is open
    float shade = mix(smoothstep(-.005, -.060, mouth), 1., uSeal.y);
    s.base *= mix(.25, 1., shade); s.reflect *= mix(.35, 1., shade);
    if (inside > .5) {
      s.base = vec3(.0012); s.reflect = .012; s.rough = .8;
      float dark = smoothstep(.0, .16, mouth);
      s.emit = BONE * .075 * lining(q) * (.35 + .65 * dark) + BONE * .16 * hair(b.y - .007, .0022) + RED * .30 * uSeal.z * exp(-dot(q, q) * 26.);
    }
  } else if (part < 1.5) {
    float edge = flapEdge(q);
    s.emit = BONE * (.30 * hair(edge - .007, .0026) + .07 * hair(edge - .022, .0013));
    s.base *= 1.25;
  } else if (part < 2.5) {
    s.base = vec3(.0014); s.reflect = .015; s.rough = .8;
    float edge = flapEdge(q);
    s.emit = BONE * (.10 * lining(q) * smoothstep(.016, .022, edge) + .30 * hair(edge - .007, .0026));
  } else {
    vec2 c = q - vec2(0., ${f(tip + 0.012)}) * step(1e-5, abs(q.x) + abs(q.y));
    float r = length(c), px = fwidth(c.x) + fwidth(c.y), a = boxAt(c, vec2(.031), .002);                  // the mark: a square in a square
    float mark = (1. - smoothstep(-px, px, a)) * smoothstep(-px, px, boxAt(c, vec2(.013), .001));
    s.rough = .30; s.reflect = .055;
    s.base = vec3(.105, .0020, .0011) * (1. - .75 * mark);
    // wax is a little translucent: thin places and the pressed mark glow from inside
    float glow = .16 * (1. - .8 * mark) + .40 * smoothstep(.075, .040, r) * (1. - mark) + .20 * smoothstep(.080, .094, r);
    s.emit = RED * glow * uSeal.z + RED * 1.6 * uSeal.x * uSeal.z * exp(-vEnv.y * 170.);
  }`,
  };
};

/* ---------- the body ---------- */

export function body(kit) {
  const text = { uText: { value: [1, 0] } }, heat = { uRing: { value: new Float32Array(6) } }, slot = { uSlot: { value: 0 } }, seal = { uSeal: { value: [0, 0, 1] } };
  const letter = kit.mesh(envelope(), envelopeLook(seal));
  const meshes = [
    letter, kit.mesh(devices(), deviceLook(kit, text)), kit.mesh(rings(), ringLook(heat)), kit.mesh(server(), serverLook(slot)), kit.mesh(cable(), cableLook(kit)),
  ];
  const own = new Matrix4(), place = new Vector3(), size = new Vector3(), { rings: passes, serverOut, textIn, textOut, land } = routeEvents;
  return {
    meshes,
    update({ matrix, travel }) {
      const { position, quaternion, scale, crack, flap } = envelopeAt(travel);
      letter.matrix.multiplyMatrices(matrix, own.compose(place.fromArray(position), quaternion, size.setScalar(scale)));
      // a ring flares up just before the envelope is in its middle and cools down long after
      passes.forEach((at, i) => { const d = travel - at; heat.uRing.value[i] = smooth(-0.10, 0.01, d) * (d > 0.01 ? Math.exp(-(d - 0.01) * 4.6) * (1 - smooth(0.40, 0.60, d)) : 1); });
      slot.uSlot.value = 0.10 + 0.90 * smooth(1.55, 1.97, travel) * (1 - smooth(serverOut - 0.02, serverOut + 0.32, travel));
      text.uText.value = [mix(1, 0.35, smooth(0.05, 0.6, travel)), sat((travel - textIn) / (textOut - textIn))];
      seal.uSeal.value = [crack, flap, mix(1, 0.30, smooth(land + 0.05, 3, travel))];
    },
  };
}
