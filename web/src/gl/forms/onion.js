// Onion: skins inside skins. The outer two hold still together and share one clean
// wedge, so the layers and the red core lie open.
import { Matrix4 } from 'three';
import { lit } from './pack.js';
import { loop, merge, mix, patch, sat, shader, smooth, TAU, thin, share } from './shield.js';

export const pose = { rot: [0.20, 0, 0.09], sway: 0.10, side: -0.475, up: -0.03, dist: 5.9, glow: [0, -0.10, 0.1, 1.2, 0.48], heat: 0.7 };

export const CORE = 0.19;
const MID = -0.10;
// Radius and height along a vein, v = 0 at the root, 1 at the tip.
const profile = (v) => {
  const a = Math.PI * v, tip = sat((v - 0.58) / 0.42);
  return [1.12 * Math.sin(a) * (1 - 0.70 * smooth(0, 0.8, tip)) + 0.035 * smooth(0.5, 1, tip), -Math.cos(a) * 0.80 + 0.62 * tip * tip - 0.12];
};
const point = (k, v, a, up = 0) => { const [r, y] = profile(v); return [(k * r + up) * Math.cos(a), k * y + (1 - k) * MID, (k * r + up) * Math.sin(a)]; };
// Skins from outside in: scale, spin group, wedge width.
export const SKINS = [
  { k: 1.06, group: 0, cut: 1.92 }, { k: 0.90, group: 0, cut: 1.50 }, { k: 0.72, group: 3, cut: 0 }, { k: 0.54, group: 4, cut: 0 }, { k: 0.37, group: 3, cut: 0 },
];
// The cut skins do not spin: their wedge stays open to the viewer, a little to the right,
// and the whole skins turn against each other inside it.
const FACE = Math.PI / 2 - 0.22;

export const coreGeometry = () => patch(32, 18, (u, v) => { const a = u * TAU, b = (v - 0.5) * Math.PI; return [CORE * Math.cos(b) * Math.cos(a), MID + CORE * Math.sin(b), CORE * Math.cos(b) * Math.sin(a)]; }, { wrap: true, hint: (p) => [p[0], p[1] - MID, p[2]], uv: (u, v) => [u * TAU * CORE, v * Math.PI * CORE] });
// Only the outer face of one skin.
function skinSide(index, { cols = 56, rows = 30 } = {}) {
  const { k, cut } = SKINS[index], a0 = FACE + cut / 2, a1 = FACE + TAU - cut / 2;
  return patch(cols, rows, (u, v) => point(k, mix(0.02, 0.985, v), mix(a0, a1, u), 0), { wrap: !cut, hint: (p) => [p[0], p[1] - MID, p[2]], uv: (u, v) => [v * 2.4, u * (a1 - a0) * 0.8] });
}
// One skin as a glass shell; without a wedge it is a full body of revolution.
export function skinGeometry(index = 0, { cols = 56, rows = 30, thick = 0.03, up = 0.02, cut = SKINS[index].cut } = {}) {
  const { k } = SKINS[index], a0 = FACE + cut / 2, a1 = FACE + TAU - cut / 2, side = (o) => patch(cols, rows, (u, v) => point(k, mix(0.02, 0.985, v), mix(a0, a1, u), o), {
    wrap: !cut, hint: (p) => (o === up ? [p[0], p[1] - MID, p[2]] : [-p[0], MID - p[1], -p[2]]), uv: (u, v, p) => [v * 2.4, u * (a1 - a0) * 0.8],
  });
  if (!cut) return side(up);
  const parts = [side(up), side(up - thick)];
  for (const a of [a0, a1]) parts.push(patch(1, rows, (u, v) => point(k, mix(0.02, 0.985, v), a, up - thick * u), { hint: () => (a === a0 ? [Math.sin(a), 0, -Math.cos(a)] : [-Math.sin(a), 0, Math.cos(a)]), uv: (u, v) => [v * 2.4, u * thick] }));
  return merge(parts);
}

// The far half of the outer skin, seen through the wedge and through the glass in front of it: a solid
// surface that faces inwards, plus the cut edge of both outer skins.
function backGeometry() {
  const { k, cut } = SKINS[0], a0 = FACE + cut / 2, a1 = FACE + TAU - cut / 2, inn = (p) => [-p[0], MID - p[1], -p[2]];
  const parts = [patch(56, 30, (u, v) => point(k, mix(0.02, 0.985, v), mix(a0, a1, u), -0.012), { hint: inn, uv: (u, v) => [v * 2.4, u * (a1 - a0) * 0.8] })];
  for (const s of SKINS.slice(0, 2)) for (const e of [-1, 1]) {
    const a = FACE + (e * s.cut) / 2;
    parts.push(patch(1, 30, (u, v) => point(s.k, mix(0.03, 0.975, v), a, 0.012 - 0.034 * u), { hint: () => [e * Math.sin(a), 0, -e * Math.cos(a)], uv: () => [10, 0] }));
  }
  return merge(parts);
}

export function body(kit) {
  const uEmber = { value: 1 }, heart = `vec3(0., ${MID.toFixed(3)}, 0.)`;
  const core = kit.mesh(coreGeometry(), {
    roughness: 0.25, reflect: 0.03, hot: 0, rim: 0, uniforms: { uEmber }, pars: 'uniform float uEmber;',
    detail: /* glsl */ `                                   // an ember: dark crust, fire in the cracks
      float a = noise(s.p * 11. + vec3(0., uTime * .10, 0.)).r, b = noise(s.p * 19. - vec3(uTime * .16, 0., 0.)).a;
      float c = noise(s.p * 41. + vec3(uTime * .05)).r;
      float crack = smoothstep(.13, .0, abs(a * .5 + b * .3 + c * .2 - .5)), n = b * .5 + c * .5;
      s.emit = RED * (.22 + 1.1 * n * n + 1.9 * crack * crack) * (.35 + .75 * s.nv) * uEmber;` });
  const back = kit.mesh(backGeometry(), {
    roughness: 0.42, reflect: 0.05, rim: 0.4, hot: 0.32, uniforms: { uEmber }, pars: 'uniform float uEmber;',
    detail: /* glsl */ `
      vec3 l = ${heart} - s.p; float d = dot(l, l);
      if (s.uv.x > 5.) { s.emit = vec3(.10, .125, .165) + RED * .16 * exp(-d * 1.4) * uEmber; s.reflect = .16; s.rough = .1; }
      else s.emit = RED * (.10 * uEmber * exp(-d * 3.6));` });
  // smoked glass in front: only what it mirrors and the red that shines through it
  const glass = kit.material({
    additive: true, roughness: 0.30, reflect: 0.030, rim: 1.6, hot: 0, uniforms: { uEmber }, pars: 'uniform float uEmber;',
    detail: /* glsl */ `
      vec3 l = ${heart} - s.p; float e = 1. - s.nv;
      s.emit = RED * (.09 * exp(-dot(l, l) * 4.5) * (.3 + e) * uEmber) + vec3(.030, .038, .052) * e * e;` });
  const skin = (index, opt) => skinSide(index, opt);
  const front = kit.mesh(skin(0), glass, { order: 3.6 }), second = kit.mesh(skin(1), glass, { minTier: 3 });
  const inner = kit.mesh(skin(2, { cols: 44, rows: 24 }), glass), own = new Matrix4();
  return {
    meshes: [back, core, inner, second, front],
    update({ time, matrix }) {
      // turns with the veins of its group, see place() in shaders.js
      const g = SKINS[2].group;
      inner.matrix.multiplyMatrices(matrix, own.makeRotationY(time * (g % 2 ? -1 : 1) * (0.10 + 0.05 * (g - 2)) + g * 1.9));
      uEmber.value = 1 + 0.16 * Math.sin(time * 1.3) + 0.09 * Math.sin(time * 4.7 + Math.sin(time * 2.1) * 2) + 0.05 * Math.sin(time * 11.3);
    },
  };
}

export function lines() {
  const light = shader(pose.rot);
  const skin = (index, bold, fine) => {
    const { group, cut } = SKINS[index];
    // skins that spin can not carry a light from one side: they are lit by height only
    const lamp = group ? (v) => 0.55 + 0.5 * v : (v, a) => { const [r0, y0] = profile(v - 0.01), [r1, y1] = profile(v + 0.01), x = y1 - y0, y = r0 - r1; return light(x * Math.cos(a), y, x * Math.sin(a)); };
    const { k } = SKINS[index], a0 = FACE + cut / 2, span = TAU - cut;
    return {
      // veins: all rise from the root, most end before the neck
      veins: (i, n) => {
        const a = cut ? a0 + (span * i) / (n - 1) : a0 + (TAU * i) / n, stop = [1, 0.66, 0.80, 0.60, 0.90, 0.70, 0.76, 0.62][i % 8], start = [0.03, 0.14, 0.08, 0.20][i % 4];
        const b = i % 3 ? fine : bold;
        return (t) => { const v = mix(start, stop, t), w = cut ? Math.min(1, i, n - 1 - i) : 1; return [...point(k, v, a + w * 0.018 * Math.sin(v * 17 + i * 0.9)), lit(b * lamp(v, a) * (1 - 0.65 * smooth(0.62, 0.92, v)), group), 0]; };
      },
      // hoops: close together towards root and shoulder, like engraved shading
      hoops: (i, n) => {
        const q = (i + 0.5) / n, v = 0.07 + 0.66 * (q - 0.09 * Math.sin(TAU * q));
        return cut ? (t) => [...point(k, v, a0 + span * t), lit(fine * 0.55 * lamp(v, a0 + span * t), group), 0] : loop((a) => [...point(k, v, a), lit(fine * 0.55 * lamp(v, a), group), 0]);
      },
      // the cut edge, double
      lip: (i) => { const a = i % 2 ? a0 : a0 + span, o = i % 4 > 1 ? -0.028 : 0; return (t) => [...point(k, mix(0.03, 0.97, t), a, o), lit((o ? 0.3 : 0.85) * (1 - 0.6 * smooth(0.7, 1, t)), group), 0]; },
      // short ticks across the thickness of the cut
      grain: (i) => { const a = i % 2 ? a0 : a0 + span; return (t) => { const s = Math.round(t * 47), v = mix(0.08, 0.80, (s >> 1) / 23.5); return [...point(k, v, a, ((s + 1) >> 1) & 1 ? -0.028 : 0), lit(0.28, group), 0]; }; },
    };
  };
  const [s0, s1, s2, s3, s4] = [[0.72, 0.30], [0.42, 0.18], [0.30, 0.13], [0.24, 0.11], [0.22, 0.10]].map((b, i) => skin(i, ...b));
  const object = [
    // 1. core
    [22, (i, n) => { const a = (Math.PI * i) / n, R = CORE + 0.012; return loop((b) => { const x = R * Math.cos(b); return [x * Math.cos(a), MID + R * Math.sin(b), x * Math.sin(a), lit(0.07, 4), 0.97]; }); }],
    [6, (i, n) => { const b = mix(-1.1, 1.1, i / (n - 1)), R = CORE + 0.012; return loop((a) => [R * Math.cos(b) * Math.cos(a), MID + R * Math.sin(b), R * Math.cos(b) * Math.sin(a), lit(0.07, 4), 0.9]); }],
    // 2. inner skins, inside out
    [30, s4.veins], [8, s4.hoops],
    [52, s3.veins], [16, s3.hoops],
    [70, s2.veins], [24, s2.hoops],
    // 3. the second skin, then the outer one
    [84, s1.veins], [26, s1.hoops], [8, s1.lip], [6, s1.grain],
    [150, s0.veins], [40, s0.hoops], [8, s0.lip], [6, s0.grain],
    // 4. neck and roots
    [18, (i, n) => { // dry leaf ends at the tip
      const a = (TAU * i) / n, h = 0.10 + 0.10 * ((i * 7) % 5) / 5, out = 0.05 + 0.07 * ((i * 3) % 4) / 4;
      return (t) => { const r = 0.040 + 0.006 * Math.sin(i) + out * t * t, b = a + 0.5 * t; return [r * Math.cos(b), 1.06 * 1.30 - 0.006 - 0.10 + (h + 0.10) * t, r * Math.sin(b), lit((i % 3 ? 0.22 : 0.5) * (1 - 0.4 * t)), 0]; };
    }],
    [4, (i) => loop((a) => [0.075 * Math.cos(a), -0.972 - 0.012 * i, 0.075 * Math.sin(a), lit(0.35), 0])],
    [56, (i, n, r) => { // roots
      const a = (TAU * i) / n, len = 0.10 + 0.20 * r(), out = 0.05 + 0.24 * r(), c = 3 + 4 * r(), w = 0.018 + 0.02 * r();
      return (t) => { const q = 0.055 + out * Math.pow(t, 0.8), b = a + w * 6 * Math.sin(t * c); return [q * Math.cos(b), -0.965 - len * t * (0.6 + 0.4 * t) + w * Math.sin(t * c * 2 + i), q * Math.sin(b), lit((i % 4 ? 0.18 : 0.42) * (1 - 0.5 * t)), 0]; };
    }],
  ];
  const field = [[1, (i, n, r) => {
    const R = 1.55 + 4.4 * Math.pow((i + 0.5) / n, 1.2), dir = i % 2 ? 1 : -1, a0 = Math.PI + (r() - 0.5) * 3, len = mix(0.3, 0.95, r()), tilt = 0.30 + (r() - 0.5) * 0.10;
    return thin(i, 3, (t) => { const a = a0 - dir * TAU * len * t, z = R * Math.sin(a); const x = R * Math.cos(a), y = -0.15 + z * tilt * 0.55, d = z * 0.9 - 1.8;
      // the ring passes behind the onion; where it would run across it in front, it fades
      const q = pose.dist / (pose.dist - Math.min(d, 4.5)), over = d > -0.9 ? 1 - smooth(1.0, 1.45, Math.hypot((x * q) / 1.2, (y * q + 0.1) / 1.2)) : 0;
      return [x, y, d, lit(1 - over, 5), 0]; });
  }]];
  return { object: share(object), field, seed: 19 };
}
