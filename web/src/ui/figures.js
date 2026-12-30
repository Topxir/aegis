// Moving engravings for the information part. Every figure is a pure function of its own time,
// so any moment can be drawn. One hand for all: lines that swell with the light (from the top
// left, bright is dense), three weights, one hot red element.
const BONE = '#eeeef1', FOG = '#8a8b91', RED = '#ef5d58';
const THICK = 1.25, MID = 0.8, HAIR = 0.45, GAP = 3;
const { PI, sin, cos, sqrt, abs, min, max, floor, exp, atan2, hypot } = Math, TAU = PI * 2;
const SOFT = { willReadFrequently: true };             // small pictures: drawn by the processor, the 3D scene keeps the GPU
let g, scale = 1;                                  // current context and its device scale

const sat = (x) => min(1, max(0, x));
const mix = (a, b, k) => a + (b - a) * k;
const ease = (t, a, b) => { const k = sat((t - a) / (b - a)); return k * k * k * (k * (k * 6 - 15) + 10); };
const lin = (t, a, b) => sat((t - a) / (b - a));
const rnd = (i) => { const x = sin(i * 127.1 + 11.7) * 43758.5453; return x - floor(x); };
const P = (d) => new Path2D(d);
const poly = (pts, open) => { const p = P(); pts.forEach(([x, y], i) => (i ? p.lineTo(x, y) : p.moveTo(x, y))); if (!open) p.closePath(); return p; };
const disc = (x, y, r) => { const p = P(); p.arc(x, y, r, 0, TAU); return p; };
const seg = (p, x, y, X, Y) => { p.moveTo(x, y); p.lineTo(X, Y); };
const box = (x, y, w, h, r = 0) => { const p = P(); p.roundRect(x, y, w, h, r); return p; };
const ink = (p, w = MID, c = BONE, a = 1) => { if (a < 0.01) return; g.globalAlpha = a; g.lineWidth = w; g.strokeStyle = c; g.stroke(p); g.globalAlpha = 1; };
const fill = (p, c = BONE, a = 1) => { if (a < 0.01) return; g.globalAlpha = a; g.fillStyle = c; g.fill(p); g.globalAlpha = 1; };
const wipe = (p) => { g.globalCompositeOperation = 'destination-out'; g.fill(p); g.globalCompositeOperation = 'source-over'; };
const at = (x, y, r, fn, s = 1) => { g.save(); g.translate(x, y); if (r) g.rotate(r); if (s !== 1) g.scale(s, s); fn(); g.restore(); };
const within = (p, fn) => { g.save(); g.clip(p); fn(); g.restore(); };

// A line whose half-width follows w(i): what a burin leaves.
function swell(p, pts, w) {
  const n = pts.length; if (n < 2) return;
  const back = [];
  for (let i = 0; i < n; i++) {
    const [x, y] = pts[i], a = pts[max(0, i - 1)], b = pts[min(n - 1, i + 1)];
    const dx = b[0] - a[0], dy = b[1] - a[1], l = hypot(dx, dy) || 1, h = w(i) / 2;
    const nx = -dy / l * h, ny = dx / l * h;
    if (i) p.lineTo(x + nx, y + ny); else p.moveTo(x + nx, y + ny);
    back.push([x - nx, y - ny]);
  }
  for (let i = n; i--;) p.lineTo(back[i][0], back[i][1]);
  p.closePath();
}
// Hatching: lines v = const under map(u, v), as heavy as tone(x, y, u, v) says; no tone, no line.
function etch(u0, u1, v0, v1, map, tone, o = {}) {
  const p = o.p || P(), gap = o.gap || GAP, step = o.step || 1.5, most = o.most || 1.5;
  for (let v = v0; v <= v1; v += gap) {
    let run = [], ws = [];
    const end = () => { swell(p, run, (i) => ws[i]); run = []; ws = []; };
    for (let u = u0; u <= u1 + step / 2; u += step) {
      const q = map(u, v), t = tone(q[0], q[1], u, v);
      if (t > 0.03) { run.push(q); ws.push(0.22 + sat(t) * most); } else end();
    }
    end();
  }
  return p;
}
const flat = (u, v) => [u, v];
// Straight hatching of a w x h field at an angle.
const slant = (x, y, w, h, a, tone, o) => {
  const c = cos(a), s = sin(a), r = hypot(w, h) / 2, X = x + w / 2, Y = y + h / 2;
  return etch(-r, r, -r, r, (u, v) => [X + u * c - v * s, Y + u * s + v * c],
    (px, py, u, v) => (px < x || py < y || px > x + w || py > y + h ? 0 : tone(px, py, u, v)), o);
};
// What does not move is drawn once and kept as a picture.
let kept;
function keep(id, x, y, w, h, fn, a = 1) {
  let c = kept.get(id);
  if (!c) {
    kept.set(id, c = document.createElement('canvas'));
    c.width = Math.ceil(w * scale); c.height = Math.ceil(h * scale);
    const was = g; g = c.getContext('2d', SOFT); g.lineCap = g.lineJoin = 'round';
    g.scale(scale, scale); g.translate(-x, -y); fn(); g = was;
  }
  if (a > 0.01) { g.globalAlpha = a; g.drawImage(c, x, y, c.width / scale, c.height / scale); g.globalAlpha = 1; }
}
// Path cache for shapes that do move.
const once = (fn) => { let v; return () => (v ??= fn()); };

// Handwriting: leaning loops, some tall, some below the line, heavy on the way down.
function script(p, x, y, w, seed, size = 1) {
  const pts = [], ws = [], n = floor(w / 0.5), beats = max(2, Math.round(w / 4.6 / size));
  for (let i = 0; i <= n; i++) {
    const u = i / n * w, k = i / n * beats, r = rnd(floor(k) + seed * 13), s = -cos(k * TAU), a = min(1, u / 2, (w - u) / 2);
    const rise = s > 0 ? (r > 0.72 ? 6 : r > 0.5 ? 1.7 : 2.7) * s : 0, drop = s < 0 ? (r < 0.13 ? 4.2 : 1.5) * s : 0;
    pts.push([x + u + (sin(k * TAU) * (r > 0.72 ? -1.7 : r > 0.35 ? -0.9 : 0.5) + (rise + drop) * 0.34) * size * a, y + 1.2 - (rise + drop) * size]);
    ws.push((0.42 + 0.7 * max(0, sin(k * TAU))) * size);
  }
  swell(p, pts, (i) => ws[i]);
}

/* 1 Disappearing messages: a clock ring over a written page; both run out together. */
const CX = 120, CY = 75;
const page = once(() => [-36, -24, -12, 0, 12, 24, 36].map((dy, i) => {
  const half = sqrt(55 * 55 - dy * dy) - 3, p = P(), end = i === 6 ? half * 0.35 : half, words = [];
  for (let x = -half, k = 0; x < end - 6; k++) {
    let w = 13 + rnd(i * 7 + k) * 17; if (x + w > end - 9) w = end - x;
    script(p, CX + x, CY + dy, w, i * 5 + k); words.push([x, w]); x += w + 5.5;
  }
  return { p, dy, half, end };
}));
const bezel = (bright) => {
  const p = P();
  for (let i = 0; i < 120; i++) {
    const a = i / 120 * TAU, l = 0.5 - 0.5 * cos(a + PI * 0.75 - PI), big = i % 10 === 0;
    const r0 = big ? 60.5 : 64, r1 = 70, m = (bright ? 0.55 + l * 1.15 : 0.35) + (big ? 0.35 : 0);
    swell(p, [[CX + cos(a) * r0, CY + sin(a) * r0], [CX + cos(a) * 67, CY + sin(a) * 67], [CX + cos(a) * r1, CY + sin(a) * r1]], (k) => [0.3, m, m][k]);
  }
  fill(p, bright ? BONE : FOG, bright ? 1 : 0.55);
  ink(disc(CX, CY, 73), bright ? THICK : HAIR, bright ? BONE : FOG);
  if (bright) ink(disc(CX, CY, 70.6), HAIR);
};
function vanish(t) {
  const left = t < 7 ? 1 - lin(t, 1, 6.2) : ease(t, 7, 8), fresh = t > 7, lines = page();
  keep('off', 44, 0, 152, 150, () => {
    bezel(false);
    const p = P(); lines.forEach(({ dy, half }) => seg(p, CX - half, CY + dy + 4.5, CX + half, CY + dy + 4.5)); ink(p, HAIR, FOG, 0.4);
  });
  const a = -PI / 2 + left * TAU;
  if (left > 0.001) {
    const pie = P(); pie.moveTo(CX, CY); pie.arc(CX, CY, 80, -PI / 2, a); pie.closePath();
    within(pie, () => keep('on', 44, 0, 152, 150, () => bezel(true)));
  }
  const dust = P(), stay = P(), total = 7, front = left * total;
  lines.forEach(({ dy, half, end }, i) => {
    const k = sat(front - i), x = mix(-half - 2, end + 3, k);
    if (k > 0) stay.rect(CX - 70, CY + dy - 7, k < 1 ? 70 + x : 140, 12);
    if (fresh) return;
    for (let j = 0; j < 90; j++) {                      // the ink that has just let go
      const px = mix(-half, end, (j + rnd(j)) / 90), age = (i + (px + half) / (end + half) - front) / 0.8;
      if (age <= 0 || age >= 1) continue;
      const r = rnd(i * 91 + j), s = (1 - age) * (0.5 + r * 0.9), q = age * age;
      dust.rect(CX + px + q * (6 + r * 20), CY + dy + (rnd(j * 3 + i) - 0.5) * 6 - q * (4 + r * 13), s, s);
    }
  });
  if (left > 0) within(stay, () => keep('text', 44, 0, 152, 150, () => lines.forEach(({ p }) => fill(p))));
  fill(dust);
  const hand = P(); seg(hand, CX + cos(a) * 58, CY + sin(a) * 58, CX + cos(a) * 73, CY + sin(a) * 73);
  ink(hand, 1.9, RED); fill(disc(CX + cos(a) * 58, CY + sin(a) * 58, 2.3), RED);
}

/* 2 Cover traffic: equal swellings run along a wire of many strands. */
const STRANDS = 13;
function cover(t) {
  const D = 60, off = t / 8 * D * 6, amp = (x) => {
    const d = ((x - off) % D + D * 1.5) % D - D / 2; return 4.2 + 36 * exp(-(d * d) / 105) + 3 * exp(-(d * d) / 420);
  };
  const wire = (from, to) => {                           // two pens: the lit upper strands, the thin lower ones
    const pens = [P(), P(), P()];
    for (let k = 0; k < STRANDS; k++) {
      const p = pens[k === 0 ? 0 : k < 5 ? 1 : 2], s = sin((k / (STRANDS - 1) - 0.5) * PI);
      for (let x = from; x <= to; x += 1.5) { const y = CY + amp(x) * s; if (x > from) p.lineTo(x, y); else p.moveTo(x, y); }
    }
    for (let n = floor((from - off) / D); n * D + off < to + 30; n++) for (let j = -4; j <= 4; j++) for (let i = -10; i <= 10; i++) {
      const y = i / 10, x = off + n * D + j * 2.9 * cos(y * PI / 2), Y = CY + y * amp(off + (x - off - n * D) * 0.6) * 0.98;
      if (i > -10) pens[2].lineTo(x, Y); else pens[2].moveTo(x, Y);
    }
    return pens;
  };
  const veil = (x0, x1, c, soft) => { const e = g.createLinearGradient(x0, 0, x1, 0); e.addColorStop(0, c + '0'); e.addColorStop(soft, c + 'f'); e.addColorStop(1 - soft, c + 'f'); e.addColorStop(1, c + '0'); return e; };
  const draw = (pens, c, a) => { ink(pens[0], 1.1, c, a); ink(pens[1], 0.7, c, a); ink(pens[2], 0.42, c, a * 0.85); };
  draw(wire(0, 240), BONE, 1);
  const hot = ease(t, 2.2, 2.7) * (1 - ease(t, 3.3, 4.5));
  if (hot > 0.01) {                                      // the real one, for a moment
    const c = off - D, red = g.createLinearGradient(c - 30, 0, c + 30, 0);
    red.addColorStop(0, '#ef5d5800'); red.addColorStop(0.3, RED); red.addColorStop(0.7, RED); red.addColorStop(1, '#ef5d5800');
    g.globalAlpha = hot; g.globalCompositeOperation = 'destination-out'; g.fillStyle = veil(c - 30, c + 30, '#000', 0.3); g.fillRect(c - 30, 0, 60, 150); g.globalCompositeOperation = 'source-over';
    const pens = wire(c - 30, c + 30);
    within(box(c - 30, 0, 60, 150), () => { draw(pens, red, hot); });
  }
  g.globalCompositeOperation = 'destination-in'; g.fillStyle = veil(0, 240, '#000', 0.16); g.fillRect(0, 0, 240, 150); g.globalCompositeOperation = 'source-over';
}

/* 3 Photos: the landscape stays, place, camera and date come off. */
const ridge = (pts) => (x) => { let i = 1; while (i < pts.length - 1 && x > pts[i][0]) i++; const [a, b] = pts[i - 1], [c, d] = pts[i]; return mix(b, d, sat((x - a) / (c - a))); };
function landscape() {
  const X = 40, Y = 5, W = 160, H = 90, sx = 34, sy = 22;
  const far = ridge([[0, 40], [14, 45], [30, 38], [46, 46], [64, 24], [74, 34], [84, 22], [98, 38], [112, 30], [124, 41], [138, 33], [160, 44]]);
  const near = ridge([[40, 63], [62, 47], [70, 50], [96, 10], [104, 20], [109, 16], [124, 38], [132, 35], [160, 58]]);
  const shore = (x) => 62 + sin(x * 0.07) * 1.2, up = (x) => (x > 40 ? near(x) : 99);
  const cut = (x, y) => 96 + (y - 10) * 0.16 + sin(y * 0.55) * 2.4 + sin(y * 0.23) * 3;   // the edge between light and shade
  at(X, Y, 0, () => within(box(0, 0, W, H), () => {
    fill(etch(0, W, 2, 62, flat, (x, y) => {
      const d = hypot(x - sx, y - sy), cloud = exp(-(((y - 13 - sin(x * 0.05) * 3) / 3.4) ** 2)) * sat((x - 74) / 24) * (0.6 + 0.4 * sin(x * 0.16));
      return y > min(far(x), up(x)) - 1 || d < 12 ? 0 : 0.06 + 0.42 * exp(-(d - 12) / 16) + 0.55 * cloud;
    }, { gap: 2.5, most: 1.3 }));
    fill(disc(sx, sy, 7.5)); ink(disc(sx, sy, 10), HAIR);
    fill(slant(0, 0, W, 64, 0.95, (x, y) => (y < far(x) || y > up(x) - 1 || y > shore(x) ? 0 : (far(x + 1) < far(x) ? 0.42 : 0.1) * (1 - (y - far(x)) / 46)), { gap: 2.4, most: 1.2 }));
    fill(slant(38, 0, 122, 66, 2.15, (x, y) => (y < near(x) || y > shore(x) || x > cut(x, y) ? 0 : 1.05 - (y - 10) / 62 + 0.3 * sin(x * 0.9 + y * 0.35)), { gap: 2.2, most: 1.5 }));
    fill(slant(38, 0, 122, 66, 0.9, (x, y) => (y < near(x) || y > shore(x) || x < cut(x, y) ? 0 : 0.3 - (y - 10) / 260 + 0.22 * sin(x * 0.5 - y * 0.2)), { gap: 2.8, most: 1.1 }));
    const edge = P(); for (let x = 40; x <= W; x += 1) { if (x > 40) edge.lineTo(x, near(x)); else edge.moveTo(x, near(x)); } ink(edge, MID);
    const e2 = P(); for (let x = 0; x <= W; x++) { if (far(x) < up(x)) e2.lineTo(x, far(x)); else e2.moveTo(x, far(x)); } ink(e2, HAIR);
    fill(etch(0, W, 64, H, flat, (x, y) => {               // water: mirror of the light side, broken by ripples
      const d = y - 63, m = 63 - d * 1.9, ripple = sin(x * 0.21 + y * 2.3) + sin(x * 0.083 - y * 1.1);
      const lit = x > 40 && m > near(x) && x < cut(x, m) ? 0.75 : 0.16, sun = exp(-(((x - sx) / (4 + d * 0.35)) ** 2));
      return ripple > 0.75 - 1.1 * lit - sun * 1.4 ? lit * 0.8 + sun : 0;
    }, { gap: 2.4, most: 1.4 }));
    const firs = P();
    [[6, 15], [13, 20], [19, 13], [26, 17], [142, 13], [149, 19], [156, 15]].forEach(([x, h]) => { for (let i = 0; i < h; i += 1.7) { const w = 0.6 + i * 0.27; seg(firs, x - w, 67 - h + i + w * 0.35, x, 67 - h + i); seg(firs, x, 67 - h + i, x + w * 0.8, 67 - h + i + w * 0.35); } });
    g.save(); g.lineWidth = 3; g.globalCompositeOperation = 'destination-out'; g.stroke(firs); g.restore(); ink(firs, 0.7);
  }));
  ink(box(X, Y, W, H), THICK); ink(box(X - 3, Y - 3, W + 6, H + 6), HAIR);
}
const TAGS = ['GPS', 'CAMERA', 'DATE'];
function photo(t) {
  keep('land', 35, 0, 170, 100, landscape);
  TAGS.forEach((name, i) => {
    const t0 = 1.3 + i * 1.25, cut = ease(t, t0, t0 + 0.45), go = lin(t, t0 + 0.65, t0 + 1.75), back = ease(t, 6.9 + i * 0.2, 7.5 + i * 0.2);
    const x = 40 + i * 54.5, y = 102, q = go * go, dir = i - 1 || 0.6;
    const show = back > 0 ? back : 1 - sat(go * 1.5 - 0.5); if (show < 0.01) return;
    const home = back > 0;
    g.save(); g.globalAlpha = 1;
    g.translate(x + 25.5 + (home ? 0 : dir * q * 9), y + 11 + (home ? (1 - back) * -7 : q * 34)); if (!home) g.rotate(dir * q * 0.5);
    keep(name, -27, -12, 54, 24, () => {
      const b = P(); b.moveTo(-25.5, -10); b.lineTo(25.5, -10); b.lineTo(25.5, 6); b.lineTo(21.5, 10); b.lineTo(-25.5, 10); b.closePath();
      fill(slant(-25.5, -10, 51, 20, -0.785, (px, py) => 0.12 + 0.3 * sat((px + py) / 40), { gap: 2.6, most: 0.9 }), FOG);
      g.font = '500 9.5px JBM, monospace'; g.textAlign = 'center'; g.textBaseline = 'middle';
      const w = g.measureText(name).width; wipe(box(-w / 2 - 3, -6.5, w + 6, 13));
      g.fillStyle = BONE; g.fillText(name, 0, 0.5); ink(b, MID);
    }, show);
    if (!home && cut > 0) { const s = P(); seg(s, -22, 3, mix(-22, 22, cut), mix(3, -3, cut)); ink(s, 1.7, RED, show); }
    g.restore();
  });
  // perforation the tags hang on
  keep('perf', 35, 98, 170, 4, () => { const p = P(); for (let x = 40; x <= 200; x += 4) seg(p, x, 100, x + 1.4, 100); ink(p, HAIR, FOG); });
}

// A person: a small turned sphere. The one who speaks is hot.
function soul(x, y, r, a = 1, hot = 0) {
  const id = `s${r}`, one = (c) => () => {
    wipe(disc(0, 0, r)); ink(disc(0, 0, r - 0.5), 1, c);
    fill(etch(-1.5, 1.5, -1.2, 1.2, (u, v) => [r * cos(v) * sin(u) * 0.95, r * (sin(v) * 0.94 + 0.16 * cos(v) * cos(u))],
      (px, py) => (hypot(px, py) > r - 0.8 ? 0 : 0.95 - hypot(px + r * 0.4, py + r * 0.45) / r * 0.62), { gap: 2.1 / r, step: 0.12, most: 1.3 }), c);
  };
  g.save(); g.translate(x, y);
  g.globalAlpha = a; keep(id, -r - 1, -r - 1, 2 * r + 2, 2 * r + 2, one(BONE), a * (1 - hot));
  keep(`${id}h`, -r - 1, -r - 1, 2 * r + 2, 2 * r + 2, one(RED), a * hot); g.restore();
}

/* 4 Chats, groups, channels: two talk, all are linked, one speaks to all. */
const CROWD = [[76, 75], [164, 75], [20, 46], [64, 16], [122, 24], [180, 14], [220, 50], [198, 126], [46, 128]];
function chats(t) {
  const b = ease(t, 2.3, 3.5) * (1 - ease(t, 5.6, 6.7)), c = ease(t, 5.6, 6.7) * (1 - ease(t, 8.6, 9.6)), a = 1 - b - c;
  const spot = (i) => {
    const A = CROWD[i], q = i / 9 * TAU - PI / 2, w = (i - 1) / 8 * TAU - PI / 2;
    const B = [CX + 63 * cos(q), CY + 63 * sin(q)], C = i ? [CX + 64 * cos(w), CY + 64 * sin(w)] : [CX, CY];
    return [A[0] * a + B[0] * b + C[0] * c, A[1] * a + B[1] * b + C[1] * c];
  };
  const pts = CROWD.map((_, i) => spot(i)), sharp = (x) => sat(x * 5 - 4);
  const pair = sharp(a), ring = sharp(b), star = sharp(c);
  if (pair > 0) {                                        // a cable between two
    const p = P(), [x0] = pts[0], [x1] = pts[1];
    for (let k = -3; k <= 3; k++) for (let i = 0; i <= 30; i++) { const u = i / 30, x = mix(x0, x1, u), y = CY + k * 3.4 * sin(u * PI) ** 0.8; if (i) p.lineTo(x, y); else p.moveTo(x, y); }
    ink(p, 0.6, BONE, pair);
    const m = t < 2.4 ? (t < 1.2 ? ease(t, 0.15, 1.05) : 1 - ease(t, 1.3, 2.2)) : 0;
    fill(disc(mix(x0 + 10, x1 - 10, m), CY, 3.4), RED, pair);
  }
  if (ring > 0) {
    const p = P(), far = P();
    for (let i = 0; i < 9; i++) for (let j = i + 1; j < 9; j++) {
      const d = min(j - i, 9 - j + i), q = d < 3 ? far : p, [x, y] = pts[i], [X, Y] = pts[j], k = d === 4 ? 0.1 : d === 1 ? -0.2 : 0.06;
      for (const s of d === 4 || d === 1 ? [k, k + 0.09] : [k]) { q.moveTo(x, y); q.quadraticCurveTo(mix((x + X) / 2, CX, s), mix((y + Y) / 2, CY, s), X, Y); }
    }
    ink(p, 0.75, BONE, ring); ink(far, HAIR, BONE, ring * 0.9);
    const u = (t - 3.4) * 3.2, k = floor(u), f = ease(u - k, 0, 1), [x, y] = pts[(k * 4 + 36) % 9], [X, Y] = pts[(k * 4 + 40) % 9], s = 0.1 * 2 * f * (1 - f);
    fill(disc(mix(mix(x, X, f), CX, s), mix(mix(y, Y, f), CY, s), 3.2), RED, ring);
  }
  if (star > 0) {
    for (let k = 0; k < 4; k++) {
      const u = ((t - 6.5) / 0.62 - k) / 1.7; if (u <= 0 || u >= 1) continue;
      const r = 10 + u * 62; for (let j = 0; j < 3; j++) if (r - j * 2.6 > 9) ink(disc(CX, CY, r - j * 2.6), [1.2, 0.8, 0.45][j], BONE, star * (1 - u ** 3) * (1 - j * 0.2));
    }
    const rays = P(); for (let i = 1; i < 9; i++) for (let j = 1; j < 9; j++) { const q = (i - 1) / 8 * TAU - PI / 2, r = 14 + j * 4.7; seg(rays, CX + r * cos(q), CY + r * sin(q), CX + (r + 1.6) * cos(q), CY + (r + 1.6) * sin(q)); }
    ink(rays, 0.7, BONE, star * 0.8);
  }
  pts.forEach(([x, y], i) => i && soul(x, y, i === 1 ? 9 : 7, i === 1 ? 1 : mix(1, 0.55, a)));
  soul(pts[0][0], pts[0][1], 9, 1, star);
}

/* 5 Adding people: a code is read once, links two, and crumbles. */
const CELLS = once(() => {
  const list = [], N = 11, S = 8.4;
  for (let i = 0; i < N; i++) for (let j = 0; j < N; j++) {
    const m = hypot(i - 5, j - 5), k = rnd(i * 31 + j * 7.3 + 2);
    if (m < 1.2 || (m > 1.9 && m < 2.6) || k > 0.47) list.push({ x: CX + (i - 5) * S, y: CY + (j - 5) * S, k: m < 1.2 ? 3 : floor(rnd(i * 3 + j * 17) * 3), r: rnd(i + j * 13), q: rnd(i * 5 + j) });
  }
  return list;
});
const cell = (k) => {
  const S = 7.6, h = S / 2, b = k === 2 ? poly([[0, -h], [h, 0], [0, h], [-h, 0]]) : box(-h, -h, S, S);
  if (k === 3) { fill(b); return; }
  within(b, () => { const p = P(); for (let i = -9; i < 10; i += 1.9) k === 1 ? seg(p, i, -h, i - S, h) : seg(p, i, -h, i + S, h); ink(p, 0.85); }); ink(b, 0.8);
};
function add(t) {
  const link = ease(t, 2.9, 4.1) * (1 - ease(t, 7, 7.6)), scan = lin(t, 1, 2.6), sy = mix(26, 124, ease(t, 0.9, 2.6)), born = lin(t, 7.3, 8.6);
  if (link > 0) {
    const p = P(), away = t > 6.9 ? 1 - ease(t, 7, 7.6) : 1, L = t > 6.9 ? 1 : link;
    for (let k = -2; k <= 2; k++) for (const s of [-1, 1]) { p.moveTo(CX + s * 98, CY); for (let i = 1; i <= 20; i++) { const u = i / 20 * L; p.lineTo(CX + s * 98 * (1 - u), CY + k * 3.2 * sin(u * PI / 2)); } }
    ink(p, 0.65, BONE, away);
    const m = ease(t, 4.9, 6.5); if (t > 4.7) fill(disc(mix(34, 206, m), CY, 3.2), RED, away * lin(t, 4.7, 4.95));
  }
  CELLS().forEach(({ x, y, k, r, q }) => {
    const back = t > 7.2, t0 = 3 + abs(y - CY) / 60 + r * 0.7, f = back ? 0 : max(0, t - t0), a = back ? sat(born * 2.2 - (y - 30) / 90 - r * 0.2) : 1 - lin(f, 0.55, 1.15);
    if (a <= 0) return;
    const read = back || y > sy ? 0.72 : 1;
    g.save(); g.translate(x + (q - 0.5) * 44 * f, y + 62 * f * f - 6 * f); g.rotate((r - 0.5) * 5 * f); const s = back ? 1 : 1 - 0.55 * sat(f); g.scale(s, s);
    keep(`c${k}`, -5, -5, 10, 10, () => cell(k), a * read); g.restore();
  });
  soul(20, CY, 9); soul(220, CY, 9);
  if (scan > 0 && t < 3) {
    const a = sat(scan * 12) * (1 - lin(t, 2.6, 2.9)), p = P(), q = P(); seg(p, 66, sy, 174, sy); for (let i = 1; i < 6; i++) seg(q, 72, sy - i * 2.4, 168, sy - i * 2.4);
    ink(q, 0.4, RED, a * 0.55); ink(p, 1.6, RED, a);
  }
}

/* 6 Lock and PIN: four dots open the blades; a wrong code only costs one of five marks. */
function iris(x, y, R, open, turn) {
  const N = 7, A = TAU / N, pens = [P(), P(), P()], edge = P();
  for (let i = 0; i < N; i++) {
    const q = i * A + turn, nx = cos(q), ny = sin(q), lit = 0.5 - 0.5 * cos(q - PI * 0.25), pen = pens[lit > 0.66 ? 2 : lit > 0.3 ? 1 : 0];
    for (let d = open, k = 0; d < R; d += GAP, k++) {
      const s0 = (d * cos(A) - open) / sin(A), s1 = sqrt(R * R - d * d); if (s1 <= s0) continue;
      const p = k ? pen : edge; seg(p, x + d * nx - s0 * ny, y + d * ny + s0 * nx, x + d * nx - s1 * ny, y + d * ny + s1 * nx);
    }
  }
  ink(pens[0], 0.4, FOG); ink(pens[1], 0.65); ink(pens[2], 1.05); ink(edge, THICK);
}
function lock(t) {
  const X = 74, R = 60, open = 34 * ease(t, 1.7, 2.9) * (1 - ease(t, 4.1, 5.1)), jolt = t > 6.7 && t < 7.4 ? 3.4 * sin(lin(t, 6.7, 7.4) * PI) ** 2 : 0;
  keep('rim', 0, 0, 150, 150, () => {
    const p = P(); for (let i = 0; i < 90; i++) { const a = i / 90 * TAU, l = 0.5 - 0.5 * cos(a - PI * 0.25); swell(p, [[X + 63 * cos(a), CY + 63 * sin(a)], [X + 70 * cos(a), CY + 70 * sin(a)]], () => 0.35 + l * 1.3); }
    fill(p); ink(disc(X, CY, 72), THICK); ink(disc(X, CY, 61.5), MID);
  });
  const o = 5.5 + open + jolt;
  if (open > 1) keep('in', 30, 30, 90, 90, () => { const p = P(); [-20, -10, 0, 10, 20].forEach((dy, i) => { const w = [34, 52, 58, 50, 26][i]; for (let x = -w / 2, k = 0; x < w / 2 - 8; k++) { const q = min(12 + rnd(i + k * 3) * 14, w / 2 - x); script(p, X + x, CY + dy, q, 40 + i * 4 + k); x += q + 5; } }); fill(p); }, sat(open / 24));
  if (o > 0) { const hole = P(), N = 7; for (let i = 0; i < N; i++) { const q = (i + 0.5) * TAU / N + o * 0.018, r = o / cos(PI / N); if (i) hole.lineTo(X + r * cos(q), CY + r * sin(q)); else hole.moveTo(X + r * cos(q), CY + r * sin(q)); } hole.closePath();
    g.save(); const out = P(); out.rect(0, 0, 150, 150); out.addPath(hole); g.clip(out, 'evenodd'); g.globalCompositeOperation = 'destination-out'; g.fill(disc(X, CY, 61)); g.restore(); }
  iris(X, CY, 61, o, o * 0.018);
  const typed = t < 4.3 ? lin(t, 0.3, 1.5) * 4 * (1 - lin(t, 4, 4.3)) : lin(t, 5.4, 6.5) * 4 * (1 - lin(t, 7.4, 7.7));
  for (let i = 0; i < 4; i++) {
    const x = 170 + i * 18, a = sat((typed - i) * 1.6); ink(disc(x, 58, 5.6), 1); if (a > 0) { fill(disc(x, 58, 3.9 * a)); }
  }
  const bad = ease(t, 6.9, 7.2) * (1 - ease(t, 8.7, 9.2));
  for (let i = 0; i < 5; i++) {
    const p = P(), x = 170 + i * 13.5; swell(p, [[x + 2.4, 82], [x, 92], [x - 2.4, 102]], (k) => [1.2, 3.4, 0.8][k]);
    fill(p, BONE, i ? 1 : 1 - bad); if (!i) fill(p, RED, bad);
  }
}

/* 7 Languages: both letters are the same set of strokes, only their ends move. */
const blob = (cx, cy, rx, ry, a, b, n = 40) => Array.from({ length: n + 1 }, (_, i) => { const q = mix(a, b, i / n); return [cx + rx * cos(q), cy + ry * sin(q)]; });
const LETTERS = once(() => {
  const A = [[[108, 13], [127, 13], [176, 132], [145, 132]], [[110, 13], [119, 30], [81, 132], [73, 132]], [[88, 90], [140, 90], [140, 97], [86, 97]], [[56, 129], [98, 129], [98, 135], [56, 135]], [[128, 129], [192, 129], [192, 135], [128, 135]]];
  const Z = [[[140, 13], [168, 13], [168, 135], [140, 135]], [[126, 13], [182, 13], [182, 18.5], [126, 18.5]], [[126, 129], [182, 129], [182, 135], [126, 135]],
    [...blob(126, 47.5, 58, 34.5, -PI / 2, -PI * 1.5), [142, 82], [142, 76], ...blob(128, 47.5, 31, 28.5, PI / 2, PI * 1.5), [142, 19], [142, 13]], [[108, 78], [134, 78], [98, 135], [68, 135]], [[54, 129], [104, 129], [104, 135], [54, 135]]];
  const spans = (polys, y) => {
    const cuts = [], on = [];
    for (const pts of polys) {
      const xs = []; pts.forEach(([a, b], i) => { const [d, e] = pts.at(i - 1); if ((b > y) !== (e > y)) xs.push((d - a) * (y - b) / (e - b) + a); });
      xs.sort((m, n) => m - n); for (let i = 1; i < xs.length; i += 2) cuts.push([xs[i - 1], xs[i]]);
    }
    cuts.sort((m, n) => m[0] - n[0]).forEach(([a, b]) => { const l = on.at(-1); if (l && a <= l[1] + 0.4) l[1] = max(l[1], b); else on.push([a, b]); });
    while (on.length > 2) on.splice(0, 2, [on[0][0], on[1][1]]);
    if (on.length === 1) { const [a, b] = on[0], m = (a + b) / 2; return [[a, m], [m, b]]; }
    return on;
  };
  const rows = []; for (let y = 14.6; y < 135; y += 2.7) rows.push({ y, a: spans(A, y), z: spans(Z, y) });
  return { A: A.map((p) => poly(p)), Z: Z.map((p) => poly(p)), rows };
});
const cast = (shapes) => {                               // contour and the shade a banknote letter throws
  const h = P(); for (let i = -160; i < 260; i += 2.6) seg(h, i, 0, i + 150, 150);
  at(6, 6, 0, () => { shapes.forEach((p) => within(p, () => at(-6, -6, 0, () => ink(h, 0.6, FOG)))); });
  shapes.forEach((p) => ink(p, 2)); shapes.forEach(wipe);
};
function lang(t) {
  const { A, Z, rows } = LETTERS(), go = t < 4.4 ? lin(t, 1.4, 3.8) : 1 - lin(t, 5.6, 8), n = rows.length;
  keep('A', 40, 0, 170, 150, () => cast(A), 1 - lin(go, 0, 0.16)); keep('Z', 40, 0, 170, 150, () => cast(Z), lin(go, 0.84, 1));
  const p = P(), hot = P(), at0 = Math.round(mix(0, n - 1, go));
  rows.forEach(({ y, a, z }, i) => {
    const k = ease(go, i / n * 0.62, i / n * 0.62 + 0.38);
    for (let j = 0; j < 2; j++) {
      const x0 = mix(a[j][0], z[j][0], k), x1 = mix(a[j][1], z[j][1], k), w = x1 - x0; if (w < 0.6) continue;
      swell(i === at0 ? hot : p, [[x0, y], [x0 + w * 0.3, y], [x0 + w * 0.7, y], [x1, y]], (m) => [1.5, 1.9, 1.2, 0.6][m]);
    }
  });
  fill(p); fill(hot, RED);
}

const fade = (y0, y1) => { const e = g.createLinearGradient(0, y0, 0, y1); e.addColorStop(0, '#000'); e.addColorStop(1, '#0000'); g.globalCompositeOperation = 'destination-in'; g.fillStyle = e; g.fillRect(0, 0, 240, 150); g.globalCompositeOperation = 'source-over'; };

/* 8 Notifications: something came, and that is all the banner says. */
function note(t) {
  const come = ease(t, 0.7, 1.7) * (1 - ease(t, 6.2, 7.1)), wake = ease(t, 0.5, 1.2) * (1 - ease(t, 6.6, 7.6));
  keep('phone', 50, 0, 140, 150, () => {
    const body = box(70, 5, 94, 190, 13), side = box(76, 9, 94, 190, 13);
    within(side, () => { const p = P(); for (let y = -20; y < 160; y += 2.2) seg(p, 150, y + 30, 176, y + 4); ink(p, 0.6, FOG); const q = P(); for (let y = 10; y < 160; y += 2.2) seg(q, 160, y, 176, y - 3); ink(q, 0.5, BONE); });
    ink(side, HAIR, FOG); wipe(body); ink(body, THICK); ink(box(74, 9, 86, 190, 9.5), HAIR);
    ink((() => { const p = P(); seg(p, 109, 14, 125, 14); return p; })(), 1.6, FOG);
    fade(96, 150);
  });
  const glass = (id, a, most) => keep(id, 70, 0, 100, 150, () => {
    within(box(76, 19, 82, 131), () => fill(slant(76, 19, 82, 131, -0.96, (x, y) => { const d = (x - 76) * 0.82 + (y - 19) * 0.57; return 0.05 + 0.9 * exp(-(((d - 46) / 13) ** 2)) + 0.55 * exp(-(((d - 74) / 5) ** 2)); }, { gap: 2.7, most })));
    fade(80, 150);
  }, a);
  glass('dim', 0.45 * (1 - wake), 0.7); glass('lit', wake, 1.2);
  if (come > 0) at(0, (come - 1) * 46, 0, () => {
    g.save(); g.globalAlpha = 1; const a = sat(come * 2.4 - 0.5);
    g.globalAlpha = a; g.globalCompositeOperation = 'destination-out'; g.fill(box(42, 38, 156, 44, 4)); g.restore();
    keep('ban', 38, 34, 170, 58, () => {
      const b = box(42, 38, 156, 44, 4), sh = P(); for (let x = -20; x < 260; x += 2.6) seg(sh, x, 95, x + 60, 35);
      within(box(47, 43, 156, 44, 4), () => ink(sh, 0.55, FOG)); wipe(b); ink(b, THICK); ink(box(44.5, 40.5, 151, 39, 2.5), HAIR);
      const s = P('M62 48c4 2.6 7 3.4 10.5 3.6 0 10-2.700 15.600-10.500 19.600-7.800-4-10.500-9.600-10.500-19.600C55 51.400 58 50.600 62 48Z');
      within(s, () => { const p = P(); for (let y = 46; y < 74; y += 2.2) seg(p, 50, y, 76, y); ink(p, 0.8, RED); }); ink(s, THICK, RED);
      const bar = (x, y, w, h, m) => fill(slant(x, y, w, h, -0.785, (px) => 0.5 + 0.4 * sin((px - x) / w * PI), { gap: 2.1, most: m }));
      bar(82, 46, 52, 8, 1); bar(82, 60, 104, 5.5, 0.6); bar(82, 68.500, 76, 5.5, 0.6);
    }, a);
  });
}

/* 9 Screenshots: the frame closes, the print comes out black. */
function shot(t) {
  const close = ease(t, 0.8, 1.7), gone = ease(t, 6.7, 7.6), out = ease(t, 2.1, 4.1), X = 26, Y = 13, W = 78, H = 124, snap = sat(1 - abs(t - 1.9) / 0.16);
  g.save(); g.translate(55 * (1 - out * (1 - gone)), 0);
  if (t > 2.05 && gone < 1) {
    const x = X + 104 * out; g.save(); g.beginPath(); g.rect(X + W, 0, 240, 150); g.clip();
    g.translate(x, Y); keep('print', -6, -6, W + 14, H + 14, () => {
      const f = box(0, 0, W, H), sh = P(); for (let i = -140; i < 240; i += 2.6) seg(sh, i, 140, i + 140, 0);
      within(box(5, 5, W, H), () => ink(sh, 0.55, FOG)); wipe(f);
      const p = P(); for (let i = 1; i < 7; i += 1.55) p.rect(i, i, W - 2 * i, H - 2 * i); ink(p, 0.75);
      g.fillStyle = '#000'; g.fillRect(7.6, 7.6, W - 15.2, H - 15.2); ink(f, THICK); ink(box(7.6, 7.6, W - 15.2, H - 15.2), THICK);}, 1 - gone); g.restore();
  }
  keep('chat', 10, 0, 110, 150, () => {
    const b = box(X, Y, W, H, 3); wipe(b); ink(b, THICK); const top = P(); seg(top, X, Y + 14, X + W, Y + 14); ink(top, HAIR);
    ink(disc(X + 9, Y + 7, 3), MID); const nm = P(); script(nm, X + 16, Y + 8.500, 26, 5, 0.7); fill(nm);
    [[0, 22, 44, 2], [1, 45, 50, 2], [0, 68, 34, 1], [1, 84, 40, 1], [0, 100, 52, 2]].forEach(([mine, y, w, n], i) => {
      const h = n * 8 + 3, x = mine ? X + W - 6 - w : X + 6, q = box(x, Y + y - 1, w, h, 2);
      if (mine) fill(slant(x, Y + y - 1, w, h, -0.785, () => 0.25, { gap: 2.4, most: 0.8 }), FOG); ink(q, mine ? MID : HAIR);
      const p = P(); for (let k = 0; k < n; k++) script(p, x + 4, Y + y + 5 + k * 7.600, (w - 8) * (k ? 0.6 : 1), 60 + i * 3 + k, 0.68);
      if (mine) { g.save(); g.lineWidth = 2.6; g.globalCompositeOperation = 'destination-out'; g.stroke(p); g.restore(); } fill(p);
    });
  });
  if (snap > 0) { const p = P(); for (let y = Y + 2; y < Y + H; y += 2.4) seg(p, X + 1, y, X + W - 1, y); ink(p, 1.1, BONE, snap * 0.8); }
  const d = mix(12, 4.5, close) + 7.5 * gone, c = P();
  for (const [sx, sy] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) { const x = X + W / 2 + sx * (W / 2 + d), y = Y + H / 2 + sy * (H / 2 + min(d, 11)); c.moveTo(x - sx * 13, y); c.lineTo(x, y); c.lineTo(x, y - sy * 13); }
  ink(c, 1.9, RED); g.restore();
}

/* 10 Tor bridges: the straight way ends at the wall, the bridge goes over it. */
const deck = (x) => 118 - 68 * (1 - min(1, abs(x - 120) / 94) ** 2.1);
const span = (x, n) => { const h = (deck(x + 0.5) - deck(x - 0.5)), l = hypot(1, h); return [x - h / l * n, deck(x) + n / l]; };
function bridge(t) {
  keep('scene', 0, 0, 240, 150, () => {
    const w = box(103, 70, 34, 48), b = P(), dark = P();
    fill(slant(103, 70, 34, 48, 0.785, (x) => 0.6 - (x - 103) / 70, { gap: 3.1, most: 0.7 }));
    for (let r = 0; r < 6; r++) { seg(b, 103, 70 + r * 8, 137, 70 + r * 8); for (let k = 0; k < 4; k++) { const x = 103 + (k + (r % 2 ? 0.5 : 0)) * 11.3; if (x > 104 && x < 136) seg(b, x, 70 + r * 8, x, 78 + r * 8); } }
    g.save(); g.lineWidth = 2.6; g.globalCompositeOperation = 'destination-out'; g.stroke(b); g.restore(); ink(b, 0.7); ink(w, THICK);
    const far = P(); for (let y = 72; y < 117; y += 2) seg(far, 137, y, 143, y - 3); ink(far, HAIR, FOG); seg(dark, 143, 67, 143, 115); seg(dark, 137, 70, 143, 67); seg(dark, 103, 70, 109, 67); seg(dark, 109, 67, 143, 67); ink(dark, HAIR);
    g.save(); g.beginPath(); g.rect(0, 0, 240, 118); g.clip();
    // the arch: stones between two curves, a rail above
    const top = [], low = [], rail = []; for (let x = 26; x <= 214; x += 1) { top.push(span(x, 0)); rail.push(span(x, -8)); if (x > 33 && x < 207) low.push(span(x, 12)); }
    const ring = poly([...top, ...low.slice().reverse()]); wipe(ring); wipe(poly([...rail, ...top.slice().reverse()]));
    const st = P(), sh = P(); for (let x = 32; x < 210; x += 1.55) { const k = floor((x - 32) / 9.3), l = 0.35 + 0.65 * sat((150 - x) / 120); const [a, b1] = span(x, 1.500), [c, d] = span(x, 3 + 8 * (0.45 + 0.55 * rnd(k))); swell(sh, [[a, b1], [c, d]], (i) => [0.3 + l * 0.9, 0.25][i]); }
    within(ring, () => fill(sh)); for (let x = 32; x < 211; x += 9.3) { const [a, b1] = span(x, 0), [c, d] = span(x, 12); seg(st, a, b1, c, d); }
    within(ring, () => ink(st, 0.9)); ink(poly(top, 1), THICK); ink(poly(low, 1), MID); ink(poly(rail, 1), 0.7);
    const post = P(); for (let x = 30; x < 212; x += 6.1) { const [a, b1] = span(x, -8), [c, d] = span(x, 0); seg(post, a, b1, c, d); } ink(post, 0.55); g.restore();
    fill(etch(8, 232, 121.5, 135, flat, (x, y) => (sin(x * 0.17 + y * 1.9) + sin(x * 0.07 - y) > 0.1 + (y - 121) / 14 ? 0.5 - (y - 121) / 40 : 0), { gap: 2.7, most: 1 }));
    const road = P(); for (let x = 27; x < 102; x += 4) seg(road, x, 109, x + 2, 109); ink(road, 0.7);
    const land = P(); seg(land, 4, 118, 103, 118); seg(land, 143, 118, 236, 118); ink(land, MID);
  });
  const go = ease(t, 0.3, 1.7), die = lin(t, 1.65, 2.7), up = ease(t, 2.9, 5.9), end = 1 - ease(t, 7.4, 8.2), over = (u) => { const x = mix(20, 220, u), [a, b] = span(x, -3.6); return [x < 26 || x > 214 ? x : a, min(b, 107)]; };
  const trail = P();
  if (t < 2.7) { seg(trail, 24, 109, mix(24, 101, go), 109); ink(trail, THICK, BONE, 1 - die); }
  if (up > 0) { const q = P(); for (let i = 0; i <= 60; i++) { const [x, y] = over(i / 60 * up); if (i) q.lineTo(x, y); else q.moveTo(x, y); } g.save(); g.lineWidth = 3.6; g.globalAlpha = end; g.globalCompositeOperation = 'destination-out'; g.stroke(q); g.restore(); ink(q, 1.5, BONE, end); }
  const hit = ease(t, 5.9, 6.6);
  if (hit > 0 && hit < 1) { ink(disc(226, 107, 10 + hit * 9), 0.8, BONE, 1 - hit); }
  soul(14, 107, 9); soul(226, 107, 9);
  if (t < 2.7) {
    if (die > 0) { const p = P(); for (let i = 0; i < 9; i++) { const a = PI / 2 + (i + 0.5) / 9 * PI, r = 3 + die * 5, R = r + 6 * (1 - die) * (0.6 + rnd(i) * 0.7); seg(p, 101 + r * cos(a), 109 + r * sin(a), 101 + R * cos(a), 109 + R * sin(a)); } ink(p, 1.1, RED, 1 - die); }
    fill(disc(mix(24, 99.500, go), 109, 3.3 * (1 - die)), RED);
  } else { const [x, y] = over(max(0.001, up)); fill(disc(x, y, 3.3 * ease(t, 2.700, 2.95) * end), RED); }
}

/* 11 Moving: laptop to laptop, then phone to phone, in a sealed box. */
const laptop = () => {
  const lid = poly([[-29, -26], [29, -26], [31, 16], [-31, 16]]), scr = box(-25.5, -22.5, 51, 34), base = poly([[-31, 18], [31, 18], [40, 29], [-40, 29]]), lip = poly([[-40, 29], [40, 29], [39, 32.5], [-39, 32.5]]);
  ink(lid, THICK); ink(scr, HAIR); ink(base, THICK); ink(lip, MID);
  const p = P(); for (let k = 0; k < 4; k++) { const y = 20 + k * 1.9, w = 28 + k * 1.9; for (let x = -w; x < w - 1; x += 3.4) seg(p, x, y, x + 2, y); } ink(p, 0.75);
  const pad = P(); seg(pad, -9, 27.3, 9, 27.3); ink(pad, 0.7); const q = P(); for (let x = -38; x < 39; x += 1.8) seg(q, x, 29.6, x, 32); ink(q, HAIR);
};
const mobile = () => {
  within(box(-19, -38, 44, 80, 7), () => { const p = P(); for (let y = -44; y < 44; y += 2) seg(p, 14, y + 4, 27, y - 2); ink(p, 0.6, FOG); }); ink(box(-19, -38, 44, 80, 7), HAIR, FOG);
  const b = box(-22, -40, 44, 80, 7); wipe(b); ink(b, THICK); ink(box(-19, -34, 38, 68, 3), HAIR); const p = P(); seg(p, -5, -37, 5, -37); seg(p, -6, 37, 6, 37); ink(p, 0.9);
};
const glass = (w, h) => fill(slant(-w / 2, -h / 2, w, h, -0.96, (x, y) => 0.12 + 0.9 * exp(-(((x * 0.82 + y * 0.57 + 5) / 9) ** 2)), { gap: 2.5, most: 1 }));
const pages = (w, n, s) => { const p = P(); for (let i = 0; i < n; i++) script(p, -w / 2, (i - (n - 1) / 2) * 7.6 + 0.5, w * (i % 3 === 2 ? 0.6 : 1), s + i, 0.72); fill(p); };
const parcel = () => {
  const a = [[-15, -8], [0, -15], [15, -8], [0, -1]], l = [[-15, -8], [0, -1], [0, 17], [-15, 10]], r = [[15, -8], [0, -1], [0, 17], [15, 10]];
  for (const f of [a, l, r]) wipe(poly(f));
  within(poly(a), () => { const p = P(); for (let i = -30; i < 30; i += 2) seg(p, -20, i, 20, i + 18.7); ink(p, 1.05); });
  within(poly(l), () => { const p = P(); for (let i = -30; i < 40; i += 2.2) seg(p, -20, i, 5, i + 11.6); ink(p, 0.8); });
  within(poly(r), () => { const p = P(); for (let i = -10; i < 60; i += 2.6) seg(p, -5, i, 20, i - 11.6); ink(p, 0.4); });
  const s = P(); s.moveTo(-7.5, -11.5); s.lineTo(7.500, -4.5); s.lineTo(7.5, 13.5); s.moveTo(7.5, -11.5); s.lineTo(-7.5, -4.5); s.lineTo(-7.5, 13.5);
  g.save(); g.lineWidth = 3.4; g.globalCompositeOperation = 'destination-out'; g.stroke(s); g.restore(); ink(s, 0.8);
  for (const f of [a, l, r]) ink(poly(f), 1.1);
  wipe(disc(0, 0, 6)); fill(disc(0, 0, 4.8), RED); const w = P(); for (let i = 0; i < 14; i++) { const q = i / 14 * TAU; seg(w, 4.8 * cos(q), 4.8 * sin(q), 5.8 * cos(q), 5.8 * sin(q)); } ink(w, 1.3, RED);
};
function move(t) {
  const half = t % 4.5, second = t >= 4.5, a = ease(half, 0, 0.5) * (1 - ease(half, 4, 4.5)), X = second ? 38 : 44, Y = second ? 75 : 78, sy = second ? 0 : -5.5;
  const out = ease(half, 0.6, 1.3), run = ease(half, 0.9, 2.9), inn = ease(half, 2.6, 3.2), W = second ? 38 : 51, H = second ? 68 : 34;
  const arc = (u) => [mix(X, 240 - X, u), Y + sy - 30 * sin(u * PI)];
  const way = P(); for (let u = second ? 0.17 : 0.2; u < (second ? 0.84 : 0.81); u += 0.0225) { const [x, y] = arc(u), [x2, y2] = arc(u + 0.011); seg(way, x, y, x2, y2); } ink(way, 0.75, BONE, a * 0.8);
  [[X, 1 - out], [240 - X, inn]].forEach(([x, full]) => at(x, Y, 0, () => {
    keep(second ? 'mob' : 'lap', -42, -44, 84, 88, second ? mobile : laptop, a);
    at(0, sy, 0, () => { const n = second ? 7 : 4; keep(`gl${n}`, -26, -35, 52, 70, () => glass(W - 1, H - 1), a * (1 - full) * 0.55); keep(`pg${n}`, -26, -35, 52, 70, () => pages(W - 10, n, 80), a * full); });
  }));
  const [x, y] = arc(run), s = mix(0.35, 1.25, ease(run, 0, 0.4)) * (1 - 0.7 * ease(run, 0.62, 1));
  const vis = a * sat(out * 4) * (1 - ease(half, 2.65, 3)); at(x, y, 0, () => keep('box', -17, -17, 34, 36, parcel, vis), s);
}

/* 12 Updates: a genuine band closes with the author's; a forged one does not fit. */
const EDGE = (x, forged) => (forged ? 5.6 * sin(x * 0.079 + 2.1) + 2.6 * sin(x * 0.171 + 0.4) : 5.6 * sin(x * 0.067 + 0.4) + 2.8 * sin(x * 0.151 + 1.3));
function band(up, forged) {
  const x0 = 14, x1 = 226, wave = (x) => 75 + EDGE(x, forged), rim = (x) => (up ? 31 : 119), a = [], b = [];
  for (let x = x0; x <= x1; x += 1) { a.push([x, wave(x)]); b.push([x, rim(x)]); }
  const body = poly([...a, ...b.slice().reverse()]), p = P(), q = P(), n = 9; wipe(body);
  for (const s of [1, -1]) for (let k = 0; k < n; k++) {
    const pen = s > 0 ? p : q;
    for (let x = x0; x <= x1; x += 1.5) {
      const m = 0.5 + 0.41 * sin(x * (forged ? 0.112 : 0.0988) * s + k / n * PI + (forged ? 1 : 0)) * (0.62 + 0.38 * cos(x * 0.0494)), y = mix(rim(x), wave(x), m);
      if (x > x0) pen.lineTo(x, y); else pen.moveTo(x, y);
    }
  }
  ink(p, 0.65); ink(q, 0.42); ink(body, THICK);
  const inner = P(); for (let x = x0 + 3; x <= x1 - 3; x++) { const y = wave(x) + (up ? -3 : 3); if (x > x0 + 3) inner.lineTo(x, y); else inner.moveTo(x, y); } seg(inner, x0 + 3, up ? 34 : 116, x1 - 3, up ? 34 : 116); ink(inner, HAIR);
}
const seal = () => {
  const p = P(), pts = []; for (let i = 0; i <= 160; i++) { const a = i / 160 * TAU, r = 16.5 + 1.3 * cos(a * 20); pts.push([r * cos(a), r * sin(a)]); }
  const c = poly(pts); wipe(disc(0, 0, 19)); ink(c, THICK, RED); ink(disc(0, 0, 13.2), 0.7, RED);
  for (let k = 0; k < 6; k++) { for (let i = 0; i <= 60; i++) { const a = i / 60 * TAU, r = 7.4 + 4.6 * cos(a * 3 + k * PI / 3); if (i) p.lineTo(r * cos(a), r * sin(a)); else p.moveTo(r * cos(a), r * sin(a)); } } ink(p, 0.55, RED);
  fill(disc(0, 0, 2.3), RED);
};
function update(t) {
  const first = t < 5.2, last = ease(t, 4.6, 5.2);
  keep('base', 4, 60, 232, 70, () => band(false, false));
  if (first) {
    const come = ease(t, 0.2, 1.8), sit = ease(t, 1.9, 2.5), y = -13 * (1 - sit), k = ease(t, 2.6, 3.1);
    g.save(); g.translate(-236 * (1 - come), y); keep('good', 4, 24, 232, 70, () => band(true, false), 1 - last); g.restore();
    if (k > 0) at(180, 75, (1 - k) * -0.7, () => keep('seal', -20, -20, 40, 40, seal, k * (1 - last)), 1 + 0.5 * (1 - k));
  } else {
    const come = ease(t, 5.3, 6.6), off = ease(t, 7.7, 8.9), try1 = ease(t, 6.6, 6.95) * (1 - ease(t, 7.05, 7.4)), try2 = ease(t, 7.05, 7.35) * (1 - ease(t, 7.6, 7.9));
    at(-236 * (1 - come) + 20 * off, -15 + 7.5 * max(try1, try2) - 95 * off, -0.1 * off, () => keep('bad', 4, 24, 232, 70, () => band(true, true), 1 - ease(t, 8.2, 8.9)));
    const miss = P(); for (let x = 20; x < 222; x += 2.4) { const a = 75 + EDGE(x, true) - 7.5, b = 75 + EDGE(x, false); if (b - a > 3) seg(miss, x, a + 1.5, x, b - 1.500); }
    ink(miss, 0.9, RED, max(try1, try2));
  }
  g.globalCompositeOperation = 'destination-out'; const e = g.createLinearGradient(0, 0, 13, 0); e.addColorStop(0, '#000'); e.addColorStop(1, '#0000');
  g.fillStyle = e; g.fillRect(0, 0, 13, 150); g.globalCompositeOperation = 'source-over';
}

/* 13 The ratchet: one tooth at a time, never back; the key just used burns. */
const OX = 188, OY = 218, R1 = 160, R0 = 141, TEETH = 16, STEP = TAU / TEETH, REST = -0.36, PX = 330, PY = 58;
const round = (q, r) => [OX + r * cos(q), OY + r * sin(q)];
const key = (c) => {                                     // bow outwards, bit towards the hub
  const p = P(); seg(p, -13, 0, 4.500, 0); seg(p, -12.500, 0, -12.5, 5); seg(p, -9, 0, -9, 4); ink(p, 1.7, c);
  ink(disc(9, 0, 4.4), 1.5, c); ink(disc(9, 0, 1.7), HAIR, c);
};
const teeth = () => {
  const pts = []; for (let i = 0; i < TEETH; i++) { const q = REST + i * STEP; pts.push(round(q, R0), round(q + 0.012, R1)); for (let k = 1; k < 8; k++) pts.push(round(q + STEP * k / 8, mix(R1, R0, k / 8))); }
  return poly(pts);
};
const metal = (r0, r1, gap, most, w = 1) => etch(0, TAU + 0.02, r0, r1, (q, r) => round(q, r), (x, y, q, r) => 0.1 + w * (0.5 + 0.5 * cos(2 * (q - PI * 1.25))) ** 3 * (0.8 + 0.2 * sin(r * 1.7)) + 0.25 * (0.5 + 0.5 * cos(q - PI * 1.25)), { gap, most, step: 0.03 });
function wheel() {                                       // everything that turns
  const t = teeth(); ink(t, 1.4);
  const h = P(); for (let i = 0; i < TEETH; i++) for (let k = 0; k < 12; k++) { const q = REST + STEP * (i + (k + 0.4) / 12), top = mix(R1, R0, (k + 0.4) / 12) - 2; if (top > R0 - 1) swell(h, [round(q, R0 - 3), round(q - 0.006, top)], (m) => [0.35, 1.15 - k * 0.05][m]); } fill(h);
  const bed = P(), dots = P(); for (let i = 0; i < TEETH; i++) { const a = REST + STEP * i; seg(bed, ...round(a, 97), ...round(a, 135)); for (let k = 1; k < 6; k++) { const [x, y] = round(a, 97 + k * 6.4); dots.rect(x - 0.6, y - 0.6, 1.2, 1.2); } } ink(bed, HAIR, FOG);
  for (let i = 0; i < 8; i++) {                          // curved arms
    const arm = (e, s) => Array.from({ length: 22 }, (_, k) => { const u = k / 21, r = mix(41, 92, u); return round(REST + i * TAU / 8 + 0.55 * u * u + e * (0.115 + 0.13 * (1 - u) ** 2 + 0.12 * u ** 5), r); });
    const l = arm(-1), r = arm(1), a = P(); ink(poly(l, 1), 1.1); ink(poly(r, 1), 1.1);
    for (let k = 0; k <= 5; k++) swell(a, l.map(([x, y], j) => [mix(x, r[j][0], (k + 0.7) / 7), mix(y, r[j][1], (k + 0.7) / 7)]), (j) => (1.25 - k * 0.19) * (0.45 + 0.55 * sin(j / 21 * PI)));
    fill(a);
  }
  const ros = P(); for (let k = 0; k < 8; k++) for (let i = 0; i <= 240; i++) { const a = i / 240 * TAU, [x, y] = round(REST + a, 27 + 8.5 * cos(a * 8 + k * TAU / 8)); if (i) ros.lineTo(x, y); else ros.moveTo(x, y); } ink(ros, 0.5);
}
function plate() {                                       // light on turned metal stays where the light is
  fill(metal(92.5, 97, 1.5, 1.1)); fill(metal(136, 140.5, 1.5, 1.1)); fill(metal(5, 16, 2, 1.3));
  ink(disc(OX, OY, 98.5), 1.2); ink(disc(OX, OY, 91), 0.8); ink(disc(OX, OY, 135), 0.8); ink(disc(OX, OY, 17.5), 1.3); ink(disc(OX, OY, 37.5), 0.8); ink(disc(OX, OY, 40), 1.2);
  const s = poly([[OX - 3, OY - 5], [OX + 3, OY - 5], [OX + 3, OY + 5], [OX - 3, OY + 5]]); wipe(s); ink(s, 1);
}
const ARM = (() => { const [x, y] = [OX + (R0 + 2) * cos(REST), OY + (R0 + 2) * sin(REST)]; return { a: atan2(y - PY, x - PX), l: hypot(x - PX, y - PY) }; })();
function pawl() {                                        // drawn along +x from its pivot
  const L = ARM.l, up = [[0, -13], [L * 0.35, -11], [L * 0.7, -10], [L - 4, -9], [L, -2]], b = P();
  b.moveTo(0, -14); b.bezierCurveTo(L * 0.4, -16, L * 0.7, -16, L, -1); b.lineTo(L - 3, 4); b.bezierCurveTo(L * 0.75, -1, L * 0.45, 5, 0, 14); b.arc(0, 0, 14, PI / 2, -PI / 2); b.closePath();
  wipe(b); within(b, () => { const p = P(); for (let k = 0; k < 9; k++) swell(p, Array.from({ length: 16 }, (_, i) => { const u = i / 15; return [mix(8, L, u), mix(-12 + k * 3, -9 + k * 1.5, u) - 4 * sin(u * PI)]; }), () => [0.4, 0.45, 0.6, 0.8, 1, 1.2, 1.35, 1.4, 1.4][k]); fill(p); });
  ink(b, 1.4); wipe(disc(0, 0, 9.5)); ink(disc(0, 0, 9.5), 1.2); ink(disc(0, 0, 6), 0.7); const s = P(); seg(s, -4, -3, 4, 3); ink(s, 1.8);
}
function mount() {                                       // the foot of the pawl and its spring
  const f = box(PX - 21, PY - 21, 42, 42, 21); fill(etch(0, TAU, 15.5, 20.5, (q, r) => [PX + r * cos(q), PY + r * sin(q)], (x, y, q) => 0.2 + 0.7 * (0.5 + 0.5 * cos(q - PI * 1.25)), { gap: 1.7, most: 1, step: 0.1 })); ink(f, 1.2);
  const s = P(); for (let i = 0; i <= 160; i++) { const u = i / 160, x = PX + 22 + u * 14 + 5 * cos(u * TAU * 8), y = PY + 8 + u * 58 + 3 * sin(u * TAU * 8); if (i) s.lineTo(x, y); else s.moveTo(x, y); } ink(s, 0.9);
}
function ratchet(t) {
  const turn = ease(t, 0, 0.5), lift = t < 0.5 ? turn : 1 - ease(t, 0.5, 0.6), burn = lin(t, 0.55, 1.8);
  g.save(); g.translate(OX, OY); g.rotate(turn >= 1 ? 0 : turn * STEP); g.translate(-OX, -OY); keep('wheel', OX - 164, OY - 164, 328, 328, wheel); g.restore();
  keep('plate', OX - 164, OY - 164, 328, 328, plate);
  const shift = turn >= 1 ? 0 : turn - 1;                // before the step every key is one place behind
  for (let j = -11; j <= 0; j++) {
    const q = REST + (j - 0.5 + (t < 0.5 ? shift : 0)) * STEP + STEP, [x, y] = round(q, 115.5), born = j === -11 ? ease(t, 0.6, 1.4) : 1;
    if (j < 0) at(x, y, q, () => keep('key', -16, -8, 32, 16, () => key(BONE), born));
    else {
      const heat = ease(t, 0.42, 0.66), a = 1 - ease(burn, 0.35, 0.95);
      at(x, y, q, () => { keep('key', -16, -8, 32, 16, () => key(BONE), 1 - heat); keep('hot', -16, -8, 32, 16, () => key(RED), heat * a); });
      if (burn > 0 && burn < 1) { const p = P(); for (let i = 0; i < 46; i++) { const l = burn * 1.7 - rnd(i) * 0.7; if (l <= 0 || l >= 1) continue; const u = rnd(i + 50) * 27 - 13, s = (1 - l) * 2.1, X = x + u * cos(q) + (rnd(i * 3) - 0.5) * 26 * l, Y = y + u * sin(q) - l * 26 * rnd(i * 7) + (rnd(i * 9) - 0.5) * 7; p.rect(X, Y, s, s); } fill(p, RED); }
    }
  }
  keep('mount', 290, 20, 110, 120, mount);
  at(PX, PY, ARM.a - lift * 17 / ARM.l, () => keep('pawl', -16, -22, ARM.l + 20, 44, pawl));
}

// name: [draw, length of the loop, moments in which nothing moves, width, height]
export const FIGURES = {
  vanish: [vanish, 8, [[0, 1], [6.3, 7]]],
  cover: [cover, 8, []],
  photo: [photo, 8.4, [[0, 1.3], [5.7, 6.9], [7.9, 8.4]]],
  chats: [chats, 9.6, []],
  add: [add, 9, [[0, 0.9], [8.6, 9]]],
  lock: [lock, 9.4, [[0, 0.3], [3, 4], [7.7, 8.7]]],
  note: [note, 8, [[1.75, 6.15], [7.65, 8]]],
  shot: [shot, 8, [[0, 0.75], [4.15, 6.65], [7.65, 8]]],
  bridge: [bridge, 8.4, [[6.65, 7.35]]],
  move: [move, 9, []],
  update: [update, 9, [[3.2, 4.5]]],
  ratchet: [ratchet, 2, [[1.85, 2]], 400, 400],
  lang: [lang, 8.4, [[0, 1.4], [3.8, 5.6], [8, 8.4]]],
};

export function drawFigure(ctx, name, t, k, cache) {
  const [draw, , , w = 240, h = 150] = FIGURES[name];
  g = ctx; scale = k; kept = cache;
  g.setTransform(k, 0, 0, k, 0, 0); g.globalAlpha = 1; g.lineCap = g.lineJoin = 'round';
  g.clearRect(0, 0, w, h); draw(t);
}

export async function startFigures() {
  await document.fonts.load('500 9.5px JBM', 'GPS');
  let last = 0, odd = 0, raf = 0;
  const live = new Set();
  const figs = [...document.querySelectorAll('canvas[data-fig]')].filter((el) => FIGURES[el.dataset.fig]).map((el, i) => ({ el, i, name: el.dataset.fig, t: 0, cache: new Map() }));
  const fit = (f) => {
    const [, , , w = 240] = FIGURES[f.name], h = FIGURES[f.name][4] || 150, k = f.el.clientWidth / w * min(2, devicePixelRatio || 1);
    if (!k || k === f.k) return;
    f.k = k; f.el.width = Math.round(w * k); f.el.height = Math.round(h * k); f.ctx = f.el.getContext('2d', SOFT); f.cache.clear(); f.still = -1; f.ready = false;
  };
  const paint = (f) => {
    const T = FIGURES[f.name][1], t = f.t % T, still = FIGURES[f.name][2].findIndex(([a, b]) => t >= a && t <= b);
    if (still >= 0 && still === f.still) return;         // a pause costs nothing
    f.still = still; drawFigure(f.ctx, f.name, still >= 0 ? FIGURES[f.name][2][still][0] : t, f.k, f.cache);
  };
  const tick = (now) => {                                // 30 pictures a second, every other figure per frame
    raf = live.size ? requestAnimationFrame(tick) : 0;
    const dt = min(0.1, (now - last) / 1000); last = now; odd ^= 1; let fresh = 0;
    for (const f of live) {
      if (!f.ready) { if (!fresh++) { f.ready = true; paint(f); } continue; }   // the first drawing is the dear one: one per frame
      f.t += dt; f.dt = (f.dt || 0) + dt;
      if (f.dt > 0.024 && (f.i % 2 === odd || f.dt > 0.03)) { f.dt = 0; paint(f); }
    }
  };
  const see = new IntersectionObserver((list) => {
    for (const e of list) { const f = figs.find((x) => x.el === e.target); if (e.isIntersecting) { fit(f); if (f.k) live.add(f); } else live.delete(f); }
    if (live.size && !raf) { last = performance.now(); raf = requestAnimationFrame(tick); }
  }, { rootMargin: '40px' });
  figs.forEach((f) => see.observe(f.el));
  addEventListener('resize', () => figs.forEach((f) => { if (live.has(f)) fit(f); }));
}
