// Turns the parts of a form into the texture the strands read, one row of K points per strand.
import { K, rng } from '../shapes.js';

/**
 * Brightness b (0..2, steps of 1/40) of a point, as the group code of the 4th value: [x, y, z, lit(.7, 0), tone].
 * It is read per point, so a line can be lit along its length. (+10 = 1/2 and +20 = 1/5 still work.)
 */
export const lit = (b, group = 0) => group + 10 * (10 + Math.round(40 * Math.min(2, Math.max(0, b))));

// Rows are shuffled once for all forms, so drawing only the first rows keeps every form whole.
function shuffle(S) {
  const rand = rng(5), row = Array.from({ length: S }, (_, i) => i);
  for (let i = S - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [row[i], row[j]] = [row[j], row[i]]; }
  return { row, nObj: Math.round(S * 0.66) };
}
/** Per row: 1 for the strands that draw the field, 0 for those of the object, and the lane 0..1 of the strand in the silk of a morph. */
export function lanes(S) {
  const { row, nObj } = shuffle(S), field = new Uint8Array(S), lane = new Float32Array(S);
  for (let i = 0; i < S; i++) {
    field[row[i]] = i < nObj ? 0 : 1;
    lane[row[i]] = i < nObj ? (i + 0.5) / nObj : (i - nObj + 0.5) / (S - nObj);
  }
  return { field, lane };
}

/**
 * Combs a form: strands are sorted by their height on the screen (low lane = low) and all run from left to right.
 * Every form is sorted into the same lanes, so in a morph neighbours stay neighbours. `rot` is a Matrix4 of the pose.
 */
export function comb(forms, S, rot) {
  const { row, nObj } = shuffle(S), data = forms[0], m = rot.elements, N = K * 4;
  const list = row.map((from) => {
    let y = 0, run = 0;
    for (let k = 0; k < K; k++) {
      const o = from * N + k * 4, p = data[o], q = data[o + 1], z = data[o + 2], still = Math.floor(data[o + 3]) % 10 === 5;
      y += still ? q : m[1] * p + m[5] * q + m[9] * z;
      run += (k / (K - 1) - 0.5) * (still ? p : m[0] * p + m[4] * q + m[8] * z);
    }
    return { from, y, back: run < 0 };
  });
  const sorted = [...list.slice(0, nObj).sort((a, b) => a.y - b.y), ...list.slice(nObj).sort((a, b) => a.y - b.y)];
  return forms.map((old) => {
    const out = new Float32Array(old.length);
    sorted.forEach(({ from, back }, j) => {
      const a = from * N, b = row[j] * N;
      if (!back) out.set(old.subarray(a, a + N), b);
      else for (let k = 0; k < K; k++) out.set(old.subarray(a + k * 4, a + k * 4 + 4), b + (K - 1 - k) * 4);
    });
    return out;
  });
}

/** [[object parts], [field parts], seed] or { object, field, seed }, each part [weight, (i, n, random) => (t) => [x, y, z, group, tone]]. */
export function packForm(lines, S) {
  const [object, field, seed = 1] = Array.isArray(lines) ? lines : [lines.object, lines.field, lines.seed];
  const { row, nObj } = shuffle(S);
  const data = new Float32Array(S * K * 4), r = rng(seed);
  let s = 0;
  for (const [parts, count] of [[object, nObj], [field, S - nObj]]) {
    const end = s + count;
    parts.forEach(([weight, make], p) => {
      const n = p === parts.length - 1 ? end - s : Math.round(weight * count);
      for (let i = 0; i < n; i++, s++) {
        const f = make(i, n, r);
        for (let k = 0; k < K; k++) {
          const [x, y, z, g, tone] = f(k / (K - 1));
          data.set([x, y, z, g + Math.min(0.99, Math.max(0, tone))], (row[s] * K + k) * 4);
        }
      }
    });
  }
  return data;
}
