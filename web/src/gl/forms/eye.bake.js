// What the eye bakes once: the polar map of the iris (GPU) and the microprint of the lens ring (canvas).
import { CanvasTexture, LinearFilter, LinearMipmapLinearFilter, RepeatWrapping } from 'three';

/** u: angle, v: 0 pupil .. 1 outer rim. r: brightness of the fibres, g and b: slope across and along them (.5 = flat), a: heat. */
export const IRIS = {
  width: 2048, height: 256, mips: true, repeat: true,
  frag: /* glsl */ `
precision highp float; precision highp int;
in vec2 vUv; out vec4 o;
float hash(ivec2 p, int s) {
  uint h = uint(p.x) * 374761393u + uint(p.y + 64) * 668265263u + uint(s) * 2246822519u;
  h = (h ^ (h >> 13)) * 1274126177u; h ^= h >> 16; h *= 2654435761u;
  return float(h >> 8) / 16777215.;
}
// value noise, n cells around the circle
float noise(float a, float y, int n, int s) {
  vec2 x = vec2(a * float(n), y), f = fract(x); ivec2 i = ivec2(floor(x));
  f = f * f * (3. - 2. * f);
  int l = i.x % n, r = (i.x + 1) % n;
  return mix(mix(hash(ivec2(l, i.y), s), hash(ivec2(r, i.y), s), f.x), mix(hash(ivec2(l, i.y + 1), s), hash(ivec2(r, i.y + 1), s), f.x), f.y);
}
float ridge(float n) { return 1. - abs(2. * n - 1.); }
void main() {
  float a = vUv.x, t = vUv.y;
  // fibres wander a little on their way out
  float wander = (noise(a, t * 3., 24, 1) - .5) * .011 + (noise(a, t * 6., 60, 2) - .5) * .004;
  float w = fract(a + 1. + wander * smoothstep(0., .3, t));
  float rough = noise(a, 0., 13, 3), collar = .36 + .11 * (rough - .5) + .06 * (noise(a, 1., 47, 4) - .5);
  float outside = smoothstep(collar - .02, collar + .03, t);
  float thick = ridge(noise(w, t * 1.6, 74, 5)), mid = ridge(noise(w, t * 2.6, 170, 6)), thin = ridge(noise(w, t * 4., 390, 7));
  float outer = pow(thick, 1.8) * .38 + pow(mid, 2.5) * .50 + thin * thin * .42;
  float inner = pow(ridge(noise(w, t * 2., 120, 8)), 2.) * .6 + thin * .4;
  float h = mix(inner, outer, outside);
  // crypts: dark lens-shaped holes just outside the collarette
  float c = noise(w, (t - collar) * 5.5, 30, 9), pit = smoothstep(.66, .82, c) * outside * smoothstep(.85, .55, t);
  h *= 1. - .85 * pit;
  float ring = exp(-pow((t - collar) / .045, 2.));
  h += ring * (.10 + .5 * mid);
  // contraction furrows
  h -= .16 * (exp(-pow((t - .66 - .02 * rough) / .012, 2.)) + exp(-pow((t - .79 + .02 * rough) / .012, 2.)));
  float rim = smoothstep(1., .82, t + .05 * (noise(a, 2., 90, 10) - .5));
  float bright = clamp(h, 0., 1.4) * mix(.04, 1., rim) * mix(1., .75, outside * (1. - thick));
  vec2 slope = vec2(dFdx(h), dFdy(h)) * vec2(1.6, .9);
  float heat = clamp(1.05 - t / (collar * 1.25), 0., 1.) + .25 * ring * mid;
  heat += .30 * smoothstep(.72, .95, mid) * smoothstep(.75, .3, t) * outside;         // a few embers run further out
  o = vec4(bright * .7, clamp(.5 + slope, 0., 1.), heat);
}` };

/** One line of tiny capitals around the ring, repeated so that it closes. */
export function microprint() {
  const c = document.createElement('canvas'), W = c.width = 4096, H = c.height = 48, g = c.getContext('2d');
  const word = 'NIHIL VIDET \u00b7 ', times = 13, draw = () => {
    g.fillStyle = '#000'; g.fillRect(0, 0, W, H);
    g.fillStyle = '#fff'; g.textBaseline = 'middle'; g.textAlign = 'center';
    g.font = `600 44px JBM, monospace`;
    const step = W / (word.length * times);
    for (let i = 0; i < word.length * times; i++) g.fillText(word[i % word.length], (i + 0.5) * step, H / 2 + 2);
  };
  draw();
  const t = new CanvasTexture(c);
  t.wrapS = RepeatWrapping; t.minFilter = LinearMipmapLinearFilter; t.magFilter = LinearFilter; t.anisotropy = 4;
  document.fonts?.ready.then(() => { draw(); t.needsUpdate = true; });
  return t;
}
