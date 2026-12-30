// Key: heavy ring bow with a rosette on a dark lens, turned collars, and a bit
// whose two rows of teeth stand at different heights like a data pattern.
import { Euler, Matrix4 } from 'three';
import { lit } from './pack.js';
import { arc, chain, inset, loop, merge, mix, patch, phase, shader, slab, smooth, TAU, thin, ticks, turning, TURN, share } from './shield.js';

// The same stance as rot [.20, -.44, .50] in the usual order, but written so that the first
// turn is the one about the shaft: body() moves only that angle, and lines and metal follow it together.
const REST = new Euler().setFromRotationMatrix(new Matrix4().makeRotationFromEuler(new Euler(0.20, -0.44, 0.50, 'YXZ')), 'YZX');
export const pose = { rot: [REST.x, REST.y, REST.z], order: 'YZX', anchor: [0.10, 0.12, 0.36], sway: 0.13, side: -0.475, up: 0.06, dist: 7.0, glow: [1.05, -0.40, 0.5, 0.95, 0.40], heat: 0.5 };

// Along x: bow on the left, bit on the right. AT moves the whole key so that it
// turns about its middle and its far end stays in the light.
const AT = [0.09, 0.12, 0.36];
const put = (x, y, z, ...rest) => [x + AT[0], y + AT[1], z + AT[2], ...rest];
const BOW = -1.16, R = 0.545, RA = 0.150, RB = 0.125;    // ring: radius, half width, half depth
const LENS = 0.42;
const SHAFT = 0.104, END = 1.50;
// Turned profile [x, radius]; every inner list is one smooth section.
const TURNED = [
  [[-0.500, 0.100], [-0.500, 0.150]],
  [[-0.500, 0.150], [-0.488, 0.168], [-0.440, 0.168], [-0.428, 0.150]],
  [[-0.428, 0.150], [-0.428, 0.122]],
  [[-0.428, 0.122], [-0.400, 0.112], [-0.372, 0.122]],
  [[-0.372, 0.122], [-0.372, 0.205]],
  [[-0.372, 0.205], [-0.356, 0.224], [-0.300, 0.224], [-0.284, 0.205]],
  [[-0.284, 0.205], [-0.284, 0.122]],
  [[-0.284, 0.122], [-0.256, 0.112], [-0.228, 0.122]],
  [[-0.228, 0.122], [-0.228, 0.150]],
  [[-0.228, 0.150], [-0.216, 0.168], [-0.168, 0.168], [-0.156, 0.150]],
  [[-0.156, 0.150], [-0.120, 0.118], [-0.060, SHAFT]],
  [[-0.060, SHAFT], [0.330, SHAFT]],
  [[0.330, SHAFT], [0.342, 0.136], [0.380, 0.136], [0.392, SHAFT]],
  [[0.392, SHAFT], [0.420, SHAFT]],
  [[0.420, SHAFT], [0.432, 0.136], [0.470, 0.136], [0.482, SHAFT]],
  [[0.482, SHAFT], [1.400, SHAFT]],
  [[1.400, SHAFT], [1.412, 0.128], [1.460, 0.128], [1.490, 0.100], [END, 0.050]],
  [[END, 0.050], [END, 0]],
];
const radius = (x) => { for (const s of TURNED) for (let i = 1; i < s.length; i++) if (x >= s[i - 1][0] && x <= s[i][0] && s[i][0] > s[i - 1][0]) return mix(s[i - 1][1], s[i][1], (x - s[i - 1][0]) / (s[i][0] - s[i - 1][0])); return SHAFT; };

// The bit: a web under the shaft and two rows of seven teeth.
const BIT = { x0: 0.56, pitch: 0.116, gap: 0.030, web: -0.250, unit: 0.082 };
const FRONT = [3, 1, 4, 2, 5, 1, 3], BACK = [5, 6, 4, 7, 3, 6, 7];
const tooth = (k, row) => {
  const x = BIT.x0 + k * BIT.pitch;
  return { x0: x + BIT.gap / 2, x1: x + BIT.pitch - BIT.gap / 2, y1: BIT.web, y0: BIT.web - (row ? BACK[k] : FRONT[k]) * BIT.unit, z0: row ? -0.112 : 0.012, z1: row ? -0.012 : 0.112 };
};
const rect = (x0, y0, x1, y1) => [[x0, y0], [x1, y0], [x1, y1], [x0, y1]];

const ring = (a, b, up = 0) => { const q = R + (RA + up) * Math.cos(b); return [BOW + q * Math.cos(a), q * Math.sin(a), (RB + up) * Math.sin(b)]; };
const lensZ = (r) => 0.030 + 0.045 * (1 - (r / LENS) ** 2);

export function geometry() {
  const T = (p) => put(...p), parts = [];
  parts.push(patch(84, 18, (u, v) => T(ring(u * TAU, v * TAU)), {
    wrap: true, uv: (u, v) => [u * TAU * R, v * TAU * 0.137],             // brushed round the ring
    hint: (p, u, v) => [Math.cos(v * TAU) * Math.cos(u * TAU), Math.cos(v * TAU) * Math.sin(u * TAU), Math.sin(v * TAU)],
  }));
  for (const s of [1, -1]) parts.push(patch(48, 4, (u, v) => { const r = v * LENS, a = u * TAU; return T([BOW + r * Math.cos(a), r * Math.sin(a), s * lensZ(r)]); }, { wrap: true, hint: () => [0, 0, s], uv: () => [10, 0] }));
  for (const s of TURNED) {
    const m = s.length - 1, long = s[m][0] - s[0][0] > 0.4, dx = s[m][0] - s[0][0], dr = s[m][1] - s[0][1];
    parts.push(patch(26, m, (u, v) => {
      const f = v * m, i = Math.min(m - 1, Math.floor(f)), x = mix(s[i][0], s[i + 1][0], f - i), r = mix(s[i][1], s[i + 1][1], f - i), a = u * TAU;
      return T([x, r * Math.cos(a), r * Math.sin(a)]);
    }, {
      wrap: true, hint: (p, u) => [dx < 1e-6 ? -dr : 0, dx * Math.cos(u * TAU), dx * Math.sin(u * TAU)],
      uv: (u, v, p) => (long ? [p[0], u * TAU * SHAFT] : [20, 0]),                                            // collars: polished
    }));
  }
  const plates = [slab(rect(BIT.x0 - 0.018, BIT.web, BIT.x0 + BIT.pitch * 7 + 0.018, -0.05), -0.128, 0.128, 0.014, { back: true })];
  for (let k = 0; k < 7; k++) for (const row of [0, 1]) { const t = tooth(k, row); plates.push(slab(rect(t.x0, t.y0, t.x1, t.y1 + 0.02), t.z0, t.z1, 0.012, { dir: [0, 1], back: true })); }
  parts.push(...plates.map((g) => g.translate(...AT)));
  return merge(parts);
}

export function body(kit) {
  const uTurn = turning();
  const metal = kit.mesh(geometry(), {
    roughness: 0.26, reflect: 0.30, tint: '#101216', grooves: 74, depth: 0.30, rim: 1.4, hot: 1.0,
    uniforms: { uTurn }, pars: TURN,
    detail: /* glsl */ `
      float part = s.uv.x;
      if (part > 19.) { s.rough = .06; s.reflect = .42; }
      else if (part > 9.) {                                 // the lens in the bow: black glass
        s.rough = .10; s.reflect = .07; s.base *= .3;
        s.n = normalize(s.n + uTurn * vec3(s.p.xy - vec2(-1.07, .12), 0.) * 1.1);
      }
      float bit = step(.55, s.p.x) * smoothstep(-.02, -.10, s.p.y);
      // flat steel would mirror one point of the room: let it lean a little, tooth by tooth
      s.n = normalize(s.n + bit * uTurn * vec3(.10 * sin(s.p.x * 54.), .22 + .5 * (s.p.y + .3), 0.));
      float h = smoothstep(-.20, -.68, s.p.y) * step(.55, s.p.x);
      float n = noise(s.p * 9. + vec3(0., uTime * .10, 0.)).r;
      s.emit = RED * h * (.10 + 1.25 * h * (.55 + .9 * n)) * (.35 + .65 * s.nv);
      s.reflect *= (1. - .6 * h) * (1. - .8 * smoothstep(.05, .6, -reflect(-s.v, s.n).y));   // no red from below: the heat belongs to the teeth
      s.groove = 1. - h;` });
  return {
    meshes: [metal],
    update({ time, vis, matrix }) {
      uTurn.value.setFromMatrix4(matrix);
      // a quarter of a turn in a lock: over, a pause, back, a longer pause
      const p = phase(time, 11, 6.5, -1);
      const turn = p < 0 ? 0 : smooth(0, 0.26, p) - smooth(0.62, 1, p);
      pose.rot[0] = REST.x + 0.30 * turn * smooth(0.5, 1, vis);
    },
  };
}

export function lines() {
  const L = 0.013, light = shader([REST.x, REST.y, REST.z], 'YZX');
  const round = (a) => light(0, Math.cos(a), Math.sin(a));              // on the shaft
  const onRing = (a, b) => light(Math.cos(b) * Math.cos(a), Math.cos(b) * Math.sin(a), Math.sin(b));
  const heat = (y) => 0.97 * smooth(-0.25, -0.46, y);
  const at = (i, n) => { const q = Math.min(13, Math.floor((i / n) * 14)); return [tooth(q >> 1, q & 1), i - Math.ceil((q * n) / 14), q & 1]; };
  const lathe = (list) => (i, n) => { const [x, b, up = L] = list[i % list.length], r = radius(x) + up; return loop((a) => put(x, r * Math.cos(a), r * Math.sin(a), lit(b * round(a)), 0)); };
  const rosette = (r0, amp, lobes, arcs, twist) => (i, n) => {
    const m = Math.max(1, Math.round(n / arcs)), q = Math.floor(i / arcs), ph = (TAU * q) / m;
    return arc(i % arcs, arcs, (a) => { const r = r0 + amp * Math.cos(lobes * a + ph) + twist * Math.cos(2 * lobes * a - ph); return put(BOW + r * Math.cos(a), r * Math.sin(a), lensZ(r) + L, lit((q % 3 ? 0.16 : 0.36) * light(1.3 * r * Math.cos(a), 1.3 * r * Math.sin(a), 1)), 0); }, Math.PI);
  };
  const object = [
    // 1. teeth, left to right
    [42, (i, n) => { // outline of the front face
      const [t, k, back] = at(i, n), z = t.z1 + 0.012, e = 0.004 + k * 0.012, x0 = t.x0 + e, x1 = t.x1 - e, y0 = t.y0 + e;
      const f = chain([[x0, t.y1], [x0, (t.y1 + y0) / 2], [x0, y0], [x1, y0], [x1, (t.y1 + y0) / 2], [x1, t.y1]]);
      return (u) => { const p = f(u); return put(p[0], p[1], z, lit(k ? 0.10 : back ? 0.22 : 0.42), heat(p[1])); };
    }],
    [14, (i, n) => { // engraved rows
      const [t] = at(i, n), rows = Math.round((t.y1 - t.y0) / 0.022);
      return (u) => {
        const k = Math.round(u * 47), m = Math.min(k, rows * 2 - 1), y = t.y0 + 0.018 + (m >> 1) * 0.022, x = ((m + 1) >> 1) & 1 ? t.x1 - 0.02 : t.x0 + 0.02;
        return put(x, y, t.z1 + 0.012, lit(0.10), heat(y));
      };
    }],
    [14, (i, n) => { // underside, seen from below
      const [t] = at(i, n), y = t.y0 - 0.010, f = chain([[t.x0, t.z0], [t.x1, t.z0], [t.x1, t.z1], [t.x0, t.z1]], true);
      return (u) => { const p = f(u); return put(p[0], y, p[1], lit(0.12), heat(y)); };
    }],
    // 2. rosette in the bow
    [84, rosette(0.272, 0.118, 12, 3, 0.02)],
    [32, rosette(0.112, 0.052, 8, 2, 0)],
    [24, rosette(0.398, 0.014, 48, 12, 0)],
    [4, (i) => loop((a) => { const r = i % 2 ? 0.045 : 0.415; return put(BOW + r * Math.cos(a), r * Math.sin(a), lensZ(r) + L + (i % 2 ? 0 : 0.012), lit(0.5), 0); }, Math.PI)],
    // 3. ring and shaft
    [96, (i, n) => { // wound round the ring
      const a0 = Math.PI + (TAU * i) / n;
      return (t) => { const b = TAU * 2.06 * t, a = a0 + (TAU / n) * 2.06 * t + 0.10 * Math.sin(b); return put(...ring(a, b, L), lit((i % 7 ? 0.11 : 0.26) * onRing(a, b)), 0); };
    }],
    [44, (i, n) => { const b = (TAU * (i + 0.5)) / n; return loop((a) => put(...ring(a, b, L), lit((i % 6 ? 0.16 : 0.40) * onRing(a, b)), 0), Math.PI); }],
    [40, (i, n) => { // along the shaft
      const a = (TAU * i) / n;
      return (t) => { const x = mix(-0.05, 1.40, t), r = SHAFT + L; return put(x, r * Math.cos(a), r * Math.sin(a), lit((i % 4 ? 0.26 : 0.6) * round(a)), 0); };
    }],
    [58, (i, n) => { // cross-hatching wound round the shaft
      const near = i < n * 0.4, m = near ? Math.ceil(n * 0.4) : n - Math.ceil(n * 0.4), w = (near ? 0.38 : 0.92) / m, x0 = near ? -0.05 + i * w : 0.482 + (i - (n - m)) * w;
      return (t) => { const a = TAU * 3 * t; return put(x0 + w * t, (SHAFT + L) * Math.cos(a), (SHAFT + L) * Math.sin(a), lit(0.13 * round(a)), 0); };
    }],
    // 4. contours: collars, ring, web of the bit
    [40, lathe([[-0.488, 0.5], [-0.440, 0.5], [-0.356, 0.6], [-0.300, 0.6], [-0.216, 0.5], [-0.168, 0.5], [-0.4, 0.2], [-0.256, 0.2]])],
    [28, lathe([[0.342, 0.4], [0.380, 0.4], [0.432, 0.4], [0.470, 0.4], [1.412, 0.6], [1.460, 0.6]])],
    [6, (i) => loop((a) => put(...ring(a, i % 3 === 0 ? 1.35 : i % 3 === 1 ? 2.35 : 0.45, L), lit((i % 3 === 0 ? 0.3 : 0.6) * onRing(a, i % 3 === 0 ? 1.35 : i % 3 === 1 ? 2.35 : 0.45)), 0), Math.PI)],
    [8, (i) => { // edge of the web
      const z = i % 2 ? 0.142 : -0.142, o = inset(rect(BIT.x0 - 0.018, BIT.web, BIT.x0 + BIT.pitch * 7 + 0.018, -0.10), (i >> 1) % 2 ? 0.014 : 0), f = chain(o, true);
      return (t) => { const p = f(t); return put(p[0], p[1], z, lit(i < 2 ? 0.6 : 0.14), 0); };
    }],
    [12, (i, n) => { // hatching on the web
      const w = (BIT.pitch * 7) / (n / 2), k = i >> 1, z = i % 2 ? -0.142 : 0.142;
      return ticks(BIT.x0 + k * w, BIT.x0 + (k + 1) * w - w / 24, (x, s) => put(x, s ? -0.115 : BIT.web + 0.018, z, lit(0.13), 0));
    }],
  ];
  const field = [[1, (i, n, r) => {
    const a = (i % 2 ? 1 : -1) * Math.PI * r(), Q = 1.5 + 3.6 * Math.pow((i + 0.5) / n, 0.7), x0 = mix(-7, 2, r()), len = mix(3, 9, r());
    const y = Q * Math.sin(a), z = Q * Math.cos(a), back = Math.abs(y) < 1.5 ? -Math.abs(z) : z;   // never across the key
    return thin(i, 6, (t) => { const x = x0 + len * t; return [x, y + 0.05 * Math.sin(x * 2 + a), back - 1.6, 5, 0]; });
  }]];
  return { object: share(object), field, seed: 13 };
}
