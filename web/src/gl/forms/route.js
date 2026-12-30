// The path of one message: phone -> six Tor relays -> server -> laptop, one long object along +X.
// Everything here (anchor, glow, routePoint, geometry) is in the same absolute "route space":
// x runs 0..16.5, the rope follows centre(x), the ground lies at y = GROUND.
// Story: four strokes of text -> 8 yarns -> one braid -> 16 slots -> braid -> the same four strokes.
import { Euler, Matrix4, Quaternion, Vector3 } from 'three';
import { K } from '../shapes.js';

export { body } from './route.bodies.js';   // it imports the layout from here: use that only inside functions there

const TAU = Math.PI * 2;
const mix = (a, b, t) => a + (b - a) * t;
const sat = (x) => Math.min(1, Math.max(0, x));
const smooth = (a, b, x) => { const t = sat((x - a) / (b - a)); return t * t * (3 - 2 * t); };
const mix3 = (a, b, t) => [mix(a[0], b[0], t), mix(a[1], b[1], t), mix(a[2], b[2], t)];

/* ---------- layout ---------- */

const GAP = 5.5;
export const STOPS = [0, GAP, 2 * GAP, 3 * GAP];
const GROUND = -1.42;
// The rope hangs between the stations and is level inside them.
export const centre = (x) => {
  const u = Math.abs(x / GAP - Math.round(x / GAP)) * GAP;
  return [x, -0.46 * smooth(0.95, GAP / 2, u), 0];
};
// One message, used on both screens: length of each line, 0..1 of the bubble.
export const STROKES = [0.94, 0.70, 0.86, 0.42];

export const PHONE = { w: 0.86, h: 1.76, d: 0.09, r: 0.13, yaw: -0.52, bubble: { x: 0.055, y: 0.16, w: 0.60, h: 0.50 } };
export const LAPTOP = {
  w: 2.05, h: 1.32, d: 0.05, r: 0.07, yaw: -0.42, tilt: -0.20, y: 0.10,
  base: { d: 1.38, h: 0.075 }, bubble: { x: -0.42, y: 0.10, w: 0.90, h: 0.70 },
};
export const RINGS = [ // x, outer radius, tilt around z, tilt around y, width
  // three relays of the sender, three of the server; the gap in the middle is wide enough to see the envelope from the camera
  [-1.98, 0.64, 0.10, -0.10, 0.17], [-1.52, 0.78, -0.07, 0.06, 0.13], [-1.08, 0.66, 0.05, 0.10, 0.18],
  [0.86, 0.84, -0.09, -0.05, 0.14], [1.36, 0.68, 0.08, 0.07, 0.18], [1.84, 0.62, -0.06, -0.10, 0.15],
].map(([x, R, tz, ty, w]) => ({ x: STOPS[1] + x, R, r: R - 0.12, tz, ty, w }));

export const SERVER = { w: 1.5, h: 2.8, d: 1.2, slots: 16, hot: 7, gap: 0.05, hotGap: 0.13, cap: 0.22, foot: 0.18, yaw: -0.24 };
// Units (black blocks) from the bottom up and the slots between them, y in route space.
export const RACK = (() => {
  const { h, slots, hot, gap, hotGap, cap, foot } = SERVER, y0 = GROUND + 0.02;
  const unit = (h - cap - foot - gap * slots - (hotGap - gap)) / (slots - 1);
  const units = [], open = [];
  let y = y0 + foot;
  for (let i = 0; i < slots; i++) {
    const g = i === hot ? hotGap : gap;
    open.push({ y: y + g / 2, g, hot: i === hot }); y += g;
    if (i < slots - 1) { units.push({ y: y + unit / 2, h: unit }); y += unit; }
  }
  return { y0, units, open, top: y0 + h, hotY: open[hot].y };
})();

export const phoneM = new Matrix4().makeRotationY(PHONE.yaw);
export const screenM = new Matrix4().makeTranslation(STOPS[3], LAPTOP.y, 0)
  .multiply(new Matrix4().makeRotationY(LAPTOP.yaw)).multiply(new Matrix4().makeRotationX(LAPTOP.tilt));
export const baseM = new Matrix4().makeTranslation(STOPS[3], LAPTOP.y, 0).multiply(new Matrix4().makeRotationY(LAPTOP.yaw));
export const serverM = new Matrix4().makeTranslation(STOPS[2], 0, 0).multiply(new Matrix4().makeRotationY(SERVER.yaw));
const _v = new Vector3();
const at = (m, x, y, z) => { _v.set(x, y, z).applyMatrix4(m); return [_v.x, _v.y, _v.z]; };

// Text rows in the plane of a screen: left end, right end, y.
const rows = (b) => STROKES.map((len, i) => {
  const x0 = b.x - b.w / 2 + b.w * 0.12, y = b.y + b.h * (0.31 - i * 0.207);
  return { x0, x1: x0 + len * b.w * 0.76, y, h: b.h * 0.085 };
});
export const phoneRows = rows(PHONE.bubble), laptopRows = rows(LAPTOP.bubble);

/* ---------- the rope ---------- */

export const YARNS = 8;
const SPIN = 2.25, ROPE = 0.118, OVER = 0.036, FAT = 0.05;
export const phoneEdge = 0.43 * Math.cos(PHONE.yaw);
const mouthIn = at(serverM, -SERVER.w / 2, 0, 0.06), mouthOut = at(serverM, SERVER.w / 2, 0, -0.06);
export const inX = mouthIn[0], outX = mouthOut[0];
export const screenEdge = at(screenM, -LAPTOP.w / 2, 0, 0)[0];
const braid = (j, x) => {
  const dir = j % 2 ? -1 : 1, i = j >> 1, c = centre(x), w = SPIN * x;
  const a = (TAU * i) / 4 + dir * w + (dir > 0 ? 0 : 0.0), r = ROPE + dir * OVER * Math.cos(4 * w);
  return [x, c[1] + r * Math.sin(a), c[2] + r * Math.cos(a)];
};
// Which two slots a yarn opens into: sorted by height where the fan begins, so nothing crosses.
const fanOrder = (x) => {
  const o = []; [...Array(YARNS).keys()].sort((a, b) => braid(a, x)[1] - braid(b, x)[1]).forEach((j, k) => { o[j] = k; });
  return o;
};
const fanIn = fanOrder(inX - 1.5), fanOut = fanOrder(outX + 1.5);
const slotY = (order, half) => RACK.open[order * 2 + half].y;

// Centre and thickness of yarn j at x. half (0/1) picks the slot, tubes run between the two.
export function yarn(j, x, half = 0.5) {
  let p = braid(j, x), fat = FAT;
  const row = j >> 1;
  if (x < 2) {
    const k = smooth(phoneEdge - 0.05, 1.9, x), off = (j % 2 ? -1 : 1) * 0.022;
    p = mix3([x, phoneRows[row].y + off, Math.tan(-PHONE.yaw) * x], p, k);
    fat = mix(0.014, FAT, smooth(0.35, 1.5, x));
  } else if (x > inX - 1.55 && x < STOPS[2]) {
    const k = smooth(inX - 1.5, inX + 0.12, x), o = fanIn[j];
    p = mix3(p, [x, mix(slotY(o, 0), slotY(o, 1), half), mouthIn[2]], k);
    fat = FAT * (1 - smooth(inX - 1.4, inX - 0.55, x));
  } else if (x >= STOPS[2] && x < outX + 1.55) {
    const k = 1 - smooth(outX - 0.12, outX + 1.5, x), o = fanOut[j];
    p = mix3(p, [x, mix(slotY(o, 0), slotY(o, 1), half), mouthOut[2]], k);
    fat = FAT * smooth(outX + 0.55, outX + 1.4, x);
  } else if (x > screenEdge - 1.5) {
    const k = smooth(screenEdge - 1.4, screenEdge + 0.02, x), off = (j % 2 ? -1 : 1) * 0.03;
    const e = at(screenM, -LAPTOP.w / 2, laptopRows[row].y + off, 0);
    p = mix3(p, [x, e[1], e[2] + (e[0] - x) * Math.tan(LAPTOP.yaw)], k);
    fat = mix(FAT, 0.014, smooth(screenEdge - 1.3, screenEdge - 0.1, x));
  }
  return { p, fat };
}
// Frame across the yarn. The rope runs mostly along x, so "up" never degenerates.
export function around(j, x, a, half, lift) {
  const { p, fat } = yarn(j, x, half), h = 0.01, q = yarn(j, x + h, half).p;
  let tx = q[0] - p[0], ty = q[1] - p[1], tz = q[2] - p[2];
  const l = Math.hypot(tx, ty, tz); tx /= l; ty /= l; tz /= l;
  const m = Math.hypot(tx, tz), bx = -tz / m, bz = tx / m;               // side
  const nx = -ty * bz, ny = tx * bz - tz * bx, nz = ty * bx;              // up
  const s = Math.sin(a), c = Math.cos(a), n = [nx * s + bx * c, ny * s, nz * s + bz * c];
  const r = fat + lift;
  return { p: [p[0] + n[0] * r, p[1] + n[1] * r, p[2] + n[2] * r], n, r };
}

const SPANS = [ // start, end; joins lie inside the rings and inside the server
  [0.30, STOPS[1] + 0.25], [STOPS[1] - 0.25, inX + 0.10], [outX - 0.10, screenEdge + 0.05],
];
const cable = (span) => (i, n, r) => {
  const j = i % YARNS, m = Math.floor(i / YARNS), per = Math.ceil(n / YARNS);
  const a0 = (TAU * (m + 0.5)) / per + j, half = m % 2, stray = r() < 0.09, ph = r() * TAU, twist = 0.55;
  const [x0, x1] = SPANS[span], sx = mix(0.32, 0.62, r()), amp = mix(0.12, 0.30, r());
  const early = m % 3 === 2 ? 0.5 : 0; // part of the lines stops where the tubes end, so the fans stay thin
  const joinA = span === 1 ? r() * 0.5 - 0.25 : 0, joinB = span === 0 ? r() * 0.5 - 0.25 : 0;
  const g = m % 9 === 4 ? 0 : m % 3 === 1 ? 10 : 20;
  return (t) => {
    // the shader fades the first and last 6 %: spend almost no length on them
    const u = t < 0.05 ? t * 0.12 : t > 0.95 ? 1 - (1 - t) * 0.12 : mix(0.006, 0.994, (t - 0.05) / 0.9);
    const x = mix(x0 + joinA + (span === 2 ? early : 0), x1 + joinB - (span === 1 ? early : 0), u), q = around(j, x, a0 + twist * x, half, 0.011).p;
    if (stray) {
      const k = Math.exp(-(((u - sx) / 0.13) ** 2)) * amp;
      q[1] += k * Math.sin(ph + x * 0.7); q[2] += k * Math.cos(ph + x * 0.7);
    }
    const red = span === 0 ? 1 - smooth(0.45, 1.25, x) : span === 2 ? smooth(screenEdge - 0.8, screenEdge - 0.1, x) : 0;
    const thin = red > 0.05 || (span < 2 ? x > inX - 0.7 : x < outX + 0.7);
    return [...q, stray || (thin && m % 4) ? 20 : g === 0 && thin ? 10 : g, 0.9 * red];
  };
};

/* ---------- lines on the stations ---------- */

const points = (list) => (t) => list[Math.round(t * (K - 1))];
// Rounded rectangle with dense corners; the first points repeat, so the fade at the ends is not seen.
function rounded(w, h, r, x = 0, y = 0) {
  const p = [];
  for (let c = 0; c < 4; c++) {
    const cx = (c === 0 || c === 3 ? 1 : -1) * (w / 2 - r), cy = (c < 2 ? 1 : -1) * (h / 2 - r);
    for (let i = 0; i < 8; i++) { const a = (c + i / 7) * TAU / 4; p.push([x + cx + r * Math.cos(a), y + cy + r * Math.sin(a)]); }
    const a = p[p.length - 1], c2 = (c + 1) % 4, b = [x + (c2 === 0 || c2 === 3 ? 1 : -1) * (w / 2 - r) + r * Math.cos(c2 * TAU / 4), y + (c2 < 2 ? 1 : -1) * (h / 2 - r) + r * Math.sin(c2 * TAU / 4)];
    for (let i = 1; i < 4; i++) p.push([mix(a[0], b[0], i / 4), mix(a[1], b[1], i / 4)]);
  }
  while (p.length < K) p.push(p[p.length - 44]);
  return p.slice(0, K);
}
const onPlane = (m, list, z, g, tone = 0) => points(list.map(([x, y]) => [...at(m, x, y, z), g, tone]));
const wavy = (m, w, h, z, i, n) => {
  const y = mix(-h / 2, h / 2, (i + 0.5) / n);
  return (t) => { const x = mix(-w / 2, w / 2, t); return [...at(m, x, y + 0.018 * Math.sin(x * 9 + i * 0.55), z), 20, 0]; };
};

const phoneLines = (i, n) => {
  const { w, h, d, r, bubble: b } = PHONE, z = d / 2 + 0.011;
  if (i < 2) return onPlane(phoneM, rounded(w - 0.004, h - 0.004, r), i ? -z : z - 0.004, i ? 10 : 0);
  if (i < 4) return onPlane(phoneM, rounded(w - 0.07, h - 0.07, r - 0.03), z, i === 2 ? 10 : 20);
  if (i < 6) return onPlane(phoneM, rounded(b.w, b.h, 0.075, b.x, b.y), z + 0.004, i === 4 ? 0 : 10);
  if (i < 8) return onPlane(phoneM, rounded(w - 0.18, 0.10, 0.049, 0, -h / 2 + 0.16), z, 10);
  if (i < 12) { // from the end of each text line to the edge of the glass
    const q = phoneRows[i - 8];
    return (t) => [...at(phoneM, mix(q.x1, w / 2 + 0.01, t), q.y, z + 0.004), 10, 0.97];
  }
  return wavy(phoneM, w - 0.09, h - 0.12, z, i - 12, n - 12);
};

export const ringM = RINGS.map((q) => new Matrix4().makeTranslation(...centre(q.x)).multiply(new Matrix4().makeRotationFromEuler(new Euler(0, q.ty, q.tz))));
const ringLines = (i, n) => {
  const per = Math.floor(n / 6), c = Math.min(5, Math.floor(i / per)), k = i - c * per, q = RINGS[c], m = ringM[c];
  const face = -q.w / 2 - 0.010, a0 = i * 1.7;
  if (k < 2) { const R = k ? q.r + 0.012 : q.R - 0.010; return (t) => { const a = a0 + TAU * 1.13 * t; return [...at(m, face, R * Math.cos(a), R * Math.sin(a)), k ? 10 : 0, 0]; }; }
  if (k === 2) return (t) => { const a = a0 + TAU * 1.13 * t, R = q.R - 0.006; return [...at(m, q.w / 2 + 0.004, R * Math.cos(a), R * Math.sin(a)), 10, 0]; };
  // ticks: a comb that dives under the glass between two teeth
  const T = per - 3, f = k - 3, N = 12;
  return (t) => {
    const v = Math.round(t * (K - 1)), tooth = v >> 2, s = v & 3;
    const a = a0 * 0 + (TAU * (f + tooth / N)) / T + (s > 1.5 ? 0 : 0), long = tooth % 3 === 0 ? 0.062 : 0.032;
    const R = s === 0 || s === 3 ? q.R - 0.018 : q.R - 0.018 - long, x = s === 0 || s === 3 ? face + (s ? 0.03 : 0) : face + (s === 2 ? 0.03 : 0);
    return [...at(m, x, R * Math.cos(a), R * Math.sin(a)), 0, 0];
  };
};
// Onion skins around the relays: meridians that run with the path and meet in a tip.
const skin = (v) => { const s = sat((v - 0.55) / 0.45); return Math.sin(Math.PI * Math.pow(v, 0.86)) ** 0.72 * (1 - 0.42 * smooth(0, 0.8, s)); };
const skins = (i, n) => {
  const a = TAU * (i / n) + 0.2, k = 1;
  return (t) => {
    const v = mix(0.02, 0.985, t), R = 1.20 * k * skin(v), x = STOPS[1] + mix(-2.15, 2.2, v) * mix(0.93, 1, k);
    return [x, centre(x)[1] * 0.6 + R * Math.sin(a), R * Math.cos(a), 20, 0];
  };
};

const serverLines = (i, n) => {
  const { w, d } = SERVER, x0 = -w / 2 - 0.009, x1 = w / 2 + 0.009, z0 = -d / 2, z1 = d / 2 + 0.009;
  const wrap = (y, g, tone = 0) => (t) => { // along the left face, around the corner, along the front
    const s = t * (d + w); return s < d ? [...at(serverM, x0, y, mix(z0, z1, s / d)), g, tone] : [...at(serverM, mix(x0, x1, (s - d) / w), y, z1), g, tone];
  };
  if (i < 4) { // the slot of the envelope, cold (the body makes it glow): every strand runs round the whole slot, each from its own start, so any one of them is enough
    const top = [], low = [], e = SERVER.hotGap / 2 + 0.002;
    for (let k = 0; k < 23; k++) {
      const [x, z] = k < 11 ? [x0, mix(z0, z1, k / 10)] : [mix(x0, x1, (k - 10) / 12), z1];
      top.push([...at(serverM, x, RACK.hotY + e, z), i < 2 ? 10 : 20, 0]); low.unshift([...at(serverM, x, RACK.hotY - e, z), i < 2 ? 10 : 20, 0]);
    }
    const loop = [...top, ...low];
    return (t) => loop[(Math.round(t * (K - 1)) + i * 11) % loop.length];
  }
  if (i < 6) return wrap(i === 4 ? RACK.top + 0.004 : RACK.y0, 0);
  if (i < 9) { const [x, z] = [[x0, z1], [x1, z1], [x0, z0]][i - 6]; return (t) => [...at(serverM, x, mix(RACK.y0, RACK.top, t), z), 10, 0]; }
  if (i < 10) return wrap(RACK.top - 0.17, 10);
  const s = Math.floor(((i - 10) * 16) / (n - 10)), o = RACK.open[s];
  return wrap(o.y + (i % 2 ? 1 : -1) * (o.g / 2), i % 2 ? 20 : 10);
};

const laptopLines = (i, n) => {
  const { w, h, d, r, bubble: b, base } = LAPTOP, z = d / 2 + 0.011;
  const top = (list, g, y = 0.012) => points(list.map(([x, q]) => [...at(baseM, x, -h / 2 - 0.02 + y, base.d / 2 + 0.04 - q), g, 0]));
  if (i < 2) return onPlane(screenM, rounded(w - 0.004, h - 0.004, r), i ? -z : z - 0.004, i ? 10 : 0);
  if (i < 3) return onPlane(screenM, rounded(w - 0.09, h - 0.09, r - 0.03), z, 10);
  if (i < 5) return onPlane(screenM, rounded(b.w, b.h, 0.10, b.x, b.y), z + 0.004, i === 3 ? 0 : 10);
  if (i < 7) return top(rounded(w - 0.004, base.d - 0.004, r), i === 5 ? 0 : 20);
  if (i < 8) return top(rounded(0.66, 0.40, 0.04, 0, -base.d / 2 + 0.27), 10);
  if (i < 12) {
    const q = laptopRows[i - 8];
    return (t) => [...at(screenM, mix(-w / 2 - 0.01, q.x0, t), q.y, z + 0.004), 10, 0.97];
  }
  if (i < 22) { // the front edges of the keys: one strand per half row, it dives under the base between two keys
    const row = (i - 12) >> 1, half = (i - 12) & 1, q = base.d / 2 - 0.20 - row * 0.118 - 0.046, step = (w - 0.26) / 24;
    return (t) => {
      const v = Math.round(t * (K - 1)), c = v >> 2, u = v & 3, x = -(w - 0.26) / 2 + step * (c + half * 12 + (u < 1.5 ? 0.12 : 0.88));
      return [...at(baseM, x, -h / 2 - 0.02 + (u === 0 || u === 3 ? -0.03 : 0.027), base.d / 2 + 0.04 - q), 10, 0];
    };
  }
  return wavy(screenM, w - 0.12, h - 0.14, z, i - 22, n - 22);
};

/* ---------- the ground ---------- */

const ground = (i, n, r) => {
  const v = (i + 0.5) / n, far = i % 5 === 4;
  const z = far ? mix(-4.5, -11, r()) : mix(2.8, -7.5, Math.pow(v, 1.35)), len = mix(9, 15, r()), x0 = mix(-6, 26 - len, r());
  const y = far ? mix(-0.9, 3.4, r()) : GROUND - 0.03, ph = r() * TAU;
  return (t) => {
    const x = x0 + len * t, swell = 0.05 * Math.sin(x * 0.5 + z * 0.9) + 0.02 * Math.sin(x * 1.3 + ph);
    return [x, y + swell - (far ? 0 : 0.1 * smooth(-3, -9, z)), z, i % 7 === 1 ? 10 : 20, 0];
  };
};

/** Strand parts, same format as shapes.js: [object parts, field parts, seed]. */
export const lines = () => [
  [
    [0.224, cable(0)], [0.224, cable(1)], [0.224, cable(2)],
    [0.044, phoneLines], [0.066, ringLines], [0.074, skins], [0.072, serverLines], [0.072, laptopLines],
  ],
  [[1, ground]],
  41,
];

/* ---------- motion ---------- */

// Stations of the envelope: on the rope just outside the phone, middle ring, mouth of the slot, the bubble on the laptop.
// The rope makes way for the envelope. For every point of the rope (strands and tubes), in route space:
//   p.yz += open * BEND.yz * exp(-((p.x - envelope.x) / BEND.w)^2)   * smoothstep(.50, .28, |p.yz - envelope.yz|)
//          * (1 - smoothstep(from - .45, from, p.x) * (1 - smoothstep(to, to + .45, p.x)))   from, to = BEND.keep: the server stays put
// The envelope rides LIFT in front of the rope, so both together still pass through the smallest ring.
export const BEND = { y: -0.13, z: -0.26, w: 0.66, keep: [inX - 0.18, outX + 0.18] };
export const ENVELOPE = { w: 0.76, h: 0.50, d: 0.022, bulge: 0.018, tip: -0.05 };
const START = 1.95, LIFT = 0.12, SLOW = 0.4, LAND = 2.80; // SLOW: how gently the envelope sets off into the slot; LAND: travel at which it reaches the laptop
const slotStop = [inX - 0.74, RACK.hotY, mouthIn[2] + 0.17];
const landing = at(screenM, LAPTOP.bubble.x, LAPTOP.bubble.y, 0.10), aside = at(screenM, 0.50, -0.13, 0.10);
/** Where the message is, travel 0..3: the envelope, and after LAND the text on the laptop. */
export function routePoint(travel) {
  const s = Math.min(2, Math.max(0, Math.floor(travel))), t = sat(travel - s);
  if (s === 0) { const c = centre(mix(START, STOPS[1], t)); return [c[0], c[1], LIFT + 0.20 * (1 - smooth(0, 0.35, t))]; }     // further out beside the phone, where the rope still fans
  if (s === 1) { const x = mix(STOPS[1], slotStop[0], t), k = smooth(inX - 1.9, slotStop[0], x), c = centre(x); return [x, mix(c[1], slotStop[1], k), mix(LIFT, slotStop[2], k)]; }
  // through the server inside the slot, out on the far side, back to the middle of the rope
  const u = sat(t / (LAND - 2)), x = mix(slotStop[0], landing[0], mix(u, u * u, SLOW)), out = smooth(outX + 0.3, outX + 1.4, x), end = smooth(landing[0] - 1.6, landing[0], x), c = centre(x);
  const inside = smooth(slotStop[0], inX - 0.36, x);
  return [x, mix(mix(slotStop[1], c[1], out), landing[1], end), mix(mix(mix(slotStop[2], 0, inside), LIFT, out), landing[2], end)];
}
const _e = new Euler(), _q = new Quaternion();
/**
 * Pose of the envelope: { position, quaternion, scale, open, crack, flap }. open (0..1): how far the rope swings aside, see BEND.
 * crack, flap (0..1): the seal breaks and the flap opens, both only after it has arrived in the laptop.
 */
export function envelopeAt(travel) {
  const position = routePoint(Math.min(travel, LAND)), x = position[0];
  // tips over to slide into the slot; the face turns down, towards the low camera of the server stop
  const flat = smooth(slotStop[0] + 0.01, inX - 0.40, x) * (1 - smooth(outX + 0.42, outX + 1.0, x)), end = smooth(landing[0] - 0.9, landing[0], x);
  const side = smooth(LAND + 0.02, LAND + 0.12, travel);
  position[1] += 0.018 * flat;                                      // the seal makes the face the thicker side
  for (let i = 0; i < 3; i++) position[i] = mix(position[i], aside[i], side);
  _e.set(mix(mix(-0.12, Math.PI / 2, flat), LAPTOP.tilt, end), mix(mix(-0.52, SERVER.yaw, flat), LAPTOP.yaw, end), mix(0.07 * Math.sin(x * 1.3), 0, Math.max(flat, end)), 'YXZ');
  return {
    position, quaternion: _q.setFromEuler(_e), scale: mix(1, 0.90, side), open: mix(0.3, 1, smooth(0, 0.35, travel)) * (1 - flat) * (1 - smooth(LAND - 0.12, LAND, travel)),
    crack: smooth(LAND - 0.01, LAND + 0.03, travel), flap: smooth(LAND + 0.015, LAND + 0.10, travel),
  };
}
/** travel at which the envelope passes ring 1..6 (for lighting them up) and enters and leaves the server. */
const inServer = (x) => 2 + (LAND - 2) * (Math.sqrt((1 - SLOW) ** 2 + 4 * SLOW * (x - slotStop[0]) / (landing[0] - slotStop[0])) - (1 - SLOW)) / (2 * SLOW);
export const routeEvents = {
  rings: RINGS.map((q) => (q.x <= STOPS[1] ? (q.x - START) / (STOPS[1] - START) : 1 + (q.x - STOPS[1]) / (slotStop[0] - STOPS[1]))),
  serverIn: inServer(inX), serverOut: inServer(outX), land: LAND, textIn: 2.83, textOut: 2.98,
};

// rot is applied as Euler order 'XYZ' (turn first, then camera pitch), so the horizon never leans.
const P = (stop, y, yaw, pitch, side, up, dist, glow, more) => ({
  form: 'route', order: 'XYZ', anchor: [STOPS[stop], y, 0], rot: [pitch, yaw, 0], sway: 0.035, side, up, dist, glow, heat: 0.7, ...more,
});
// Upright screens centre the anchor: on stops 1 and 3 it lies between the object and the envelope, so both are in the picture.
export const poses = {
  route1: P(0, 0, 0.80, 0.10, 0.47, 0.0, 4.45, [...at(phoneM, PHONE.bubble.x, PHONE.bubble.y, 0.1), 0.8, 0.36], { anchor: [0.5, -0.10, 0] }),
  route2: P(1, 0, 0.62, 0.17, 0.42, 0.0, 5.9, [...routePoint(1), 0.9, 0.34]),
  route3: P(2, 0.05, 0.64, -0.115, 0.34, 0.0, 6.3, [...slotStop, 1.0, 0.36], { anchor: [STOPS[2] - 0.35, 0.05, 0] }),
  route4: P(3, -0.15, 0.55, 0.20, 0.36, 0.0, 5.75, [...landing, 0.9, 0.34]),
};
/** The camera glide: pose at any travel 0..3, already eased, slightly wider while it moves. */
export function poseAt(travel) {
  const s = Math.min(2, Math.max(0, Math.floor(travel))), t = sat(travel - s), k = mix(t, smooth(0, 1, t), 0.75);
  const a = poses[`route${s + 1}`], b = poses[`route${s + 2}`], n = (x, y) => mix(x, y, k), swing = Math.sin(Math.PI * t) ** 2;
  return {
    ...a, anchor: a.anchor.map((x, i) => n(x, b.anchor[i])), rot: a.rot.map((x, i) => n(x, b.rot[i]) - (i === 1 ? 0.10 * swing : 0)),
    side: n(a.side, b.side), up: n(a.up, b.up), dist: n(a.dist, b.dist) + 0.35 * swing, heat: n(a.heat, b.heat),
    glow: [...routePoint(travel), n(a.glow[3], b.glow[3]), n(a.glow[4], b.glow[4])],
  };
}
