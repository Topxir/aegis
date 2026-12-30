// The calm current behind the readable sections.
import { mix } from '../shapes.js';

const TAU = Math.PI * 2;

/* ---------- no object ---------- */
// Behind the readable sections: a calm current with no object in it.
const current = [[1, (i, n, r) => {
  const y = mix(-4, 4, (i + r()) / n), z = mix(-4.2, -0.8, r()), ph = r() * TAU, hot = r() < 0.03 ? 0.9 : 0;
  return (t) => {
    const x = mix(-9, 9, t);
    return [x, y + 0.35 * Math.sin(x * 0.55 + y * 0.6) + 0.05 * Math.sin(x * 2.1 + ph), z, 5, hot];
  };
}]];
const stream = {
  pose: { rot: [0, 0, 0], sway: 0, side: 0, up: 0, dist: 5.2, glow: [0, 0, 0, 1, 0], heat: 0.25, dim: 0.62 },
  lines: () => [current, current, 23],
};

export const forms = { stream };
