// The image pipeline: linear HDR scene -> bloom -> film look on the canvas.
// The scene target is allocated once at its largest size; `scale` only moves the viewport inside it.
import { AddEquation, CustomBlending, LinearFilter, OneFactor, Vector2, Vector3, Vector4, WebGLRenderTarget } from 'three';
import { drawPass, hdrFormat, passMaterial } from './bake.js';

const LEVELS = 5; // 1/4, 1/8, 1/16, 1/32, 1/64

const firstFrag = /* glsl */ `
precision highp float;
uniform sampler2D tMap; uniform vec2 uScale, uMax, uStep;
in vec2 vUv; out vec4 o;
vec4 tap(vec2 d) {
  vec3 c = min(textureLod(tMap, min((vUv + d * uStep) * uScale, uMax), 0.).rgb, vec3(24.));
  float m = max(c.r, max(c.g, c.b)), k = clamp(m - .45, 0., .5);   // knee around .7
  return vec4(c * max(k * k, m - .7) / max(m, 1e-3), 1.) / (1. + m);
}
void main() {
  vec4 s = tap(vec2(-1., -1.)) + tap(vec2(1., -1.)) + tap(vec2(-1., 1.)) + tap(vec2(1., 1.));
  o = vec4(s.rgb / s.w, 1.);
}`;
const downFrag = /* glsl */ `
precision highp float;
uniform sampler2D tMap; uniform vec2 uStep;
in vec2 vUv; out vec4 o;
void main() {
  vec3 c = textureLod(tMap, vUv, 0.).rgb * 4.;
  c += textureLod(tMap, vUv + uStep, 0.).rgb + textureLod(tMap, vUv - uStep, 0.).rgb;
  c += textureLod(tMap, vUv + vec2(uStep.x, -uStep.y), 0.).rgb + textureLod(tMap, vUv + vec2(-uStep.x, uStep.y), 0.).rgb;
  o = vec4(c * .125, 1.);
}`;
const upFrag = /* glsl */ `
precision highp float;
uniform sampler2D tMap, tLow; uniform vec2 uStep; uniform float uSpread;
in vec2 vUv; out vec4 o;
void main() {
  vec3 c = textureLod(tLow, vUv + uStep, 0.).rgb + textureLod(tLow, vUv - uStep, 0.).rgb;
  c += textureLod(tLow, vUv + vec2(uStep.x, -uStep.y), 0.).rgb + textureLod(tLow, vUv + vec2(-uStep.x, uStep.y), 0.).rgb;
  o = vec4(mix(textureLod(tMap, vUv, 0.).rgb, c * .25, uSpread), 1.);
}`;
// Light shafts: the bloom smeared away from the hot point, only what is red in it.
const shaftFrag = /* glsl */ `
precision highp float;
uniform sampler2D tMap; uniform vec3 uSun;      // hot point (uv), strength
in vec2 vUv; out vec4 o;
void main() {
  vec2 d = (uSun.xy - vUv) * .085;
  float sum = 0., w = 1.;
  vec2 p = vUv;
  for (int i = 0; i < 10; i++) {
    vec3 c = textureLod(tMap, p, 0.).rgb;
    sum += max(c.r - 1.5 * max(c.g, c.b), 0.) * w;
    p += d; w *= .9;
  }
  vec2 far = vUv - uSun.xy;
  o = vec4(vec3(1., .055, .03) * (min(sum * .05, .6) * uSun.z * smoothstep(.75, .1, length(far))), 0.);
}`;
const finalFrag = /* glsl */ `
precision highp float; precision highp int;
uniform sampler2D tScene, tBloom;
uniform vec2 uScale, uMax, uTexel, uSeed;
uniform vec4 uRipple;          // middle (uv), radius (heights), strength
uniform float uAspect, uExposure, uBloom, uSharp, uVignette, uShift;
in vec2 vUv; out vec4 o;
vec3 scene(vec2 uv) { return textureLod(tScene, min(uv, uMax), 0.).rgb; }
void main() {
  vec2 at = vUv, d = vUv - .5;
#ifdef RIPPLE
  vec2 away = (vUv - uRipple.xy) * vec2(uAspect, 1.);
  float far = max(length(away), 1e-3), x = (far - uRipple.z) * 26.;
  at += away / far * vec2(1. / uAspect, 1.) * (uRipple.w * x * exp(-x * x));
#endif
  vec2 uv = at * uScale;
  float r2 = dot(d, d);
  vec3 c = scene(uv);
#ifdef SHIFT
  vec2 e = d * r2 * uShift * uScale;
  c.r = scene(uv + e).r; c.b = scene(uv - e).b;
#endif
#ifdef SHARP
  {                                           // sharpen, but never beyond what the neighbours hold
    vec3 n = scene(uv + vec2(0., uTexel.y)), s = scene(uv - vec2(0., uTexel.y));
    vec3 e = scene(uv + vec2(uTexel.x, 0.)), w = scene(uv - vec2(uTexel.x, 0.));
    vec3 lo = min(c, min(min(n, s), min(e, w))), hi = max(c, max(max(n, s), max(e, w)));
    c = clamp(c + (c - (n + s + e + w) * .25) * uSharp, lo, hi);
  }
#endif
  c = (c + textureLod(tBloom, vUv, 0.).rgb * uBloom) * uExposure * (1. - uVignette * r2);
  // Shoulder after Khronos PBR Neutral, without its toe. Red-hot rolls off to orange-white, cold light to white.
  float peak = max(c.r, max(c.g, c.b));
  if (peak > .70) {
    float low = min(c.r, min(c.g, c.b)), top = 1. - .09 / (peak - .40);
    float red = 1. - low / peak, fade = 1. - 1. / (.16 * (peak - top) + 1.);
    c = mix(c * (top / peak), top * mix(vec3(1.), vec3(1., .74, .50), red), fade);
  }
  c = pow(max(c, 0.), vec3(1. / 2.2));
  c += (fract(52.983 * fract(dot(gl_FragCoord.xy + uSeed, vec2(.06711, .00584)))) - .5) * (2.4 / 255.);   // grain, also hides banding
  o = vec4(c, 1.);
}`;

export function createPost(renderer, { force } = {}) {
  const hdr = hdrFormat(renderer, force), { name, ...texel } = hdr;
  const make = (w, h, depthBuffer = false) => new WebGLRenderTarget(w, h, { ...texel, depthBuffer, minFilter: LinearFilter, magFilter: LinearFilter });
  let target = make(4, 4, true), down = [], up = [];
  const u = (value) => ({ value });
  const first = { tMap: u(target.texture), uScale: u(new Vector2()), uMax: u(new Vector2()), uStep: u(new Vector2()) };
  const shrink = { tMap: u(null), uStep: u(new Vector2()) };
  const grow = { tMap: u(null), tLow: u(null), uStep: u(new Vector2()), uSpread: u(0.62) };
  const uniforms = {
    tScene: u(target.texture), tBloom: u(null), uScale: first.uScale, uMax: first.uMax, uTexel: u(new Vector2()),
    uSeed: u(new Vector2()), uExposure: u(1), uBloom: u(0.55), uSharp: u(0.45), uVignette: u(0.7), uShift: u(0.006),
    uRipple: u(new Vector4(0.5, 0.5, 0, 0)), uAspect: u(1),
  };
  const firstMat = passMaterial(firstFrag, first), downMat = passMaterial(downFrag, shrink);
  const upMat = passMaterial(upFrag, grow), sun = { tMap: u(null), uSun: u(new Vector3()) };
  const shaftMat = passMaterial(shaftFrag, sun, { transparent: true, blending: CustomBlending, blendEquation: AddEquation, blendSrc: OneFactor, blendDst: OneFactor });
  // variants instead of branches on uniforms: drivers of weak GPUs run both sides of those
  const finals = Array.from({ length: 8 }, (_, i) => ({ ...(i & 1 && { SHARP: 1 }), ...(i & 2 && { SHIFT: 1 }), ...(i & 4 && { RIPPLE: 1 }) })).map((defines) => passMaterial(finalFrag, uniforms, { defines }));
  let W = 1, H = 1, levels = 4, frame = 0, sharp = 0, split = 0, rays = false;

  return {
    get target() { return target; }, uniforms, sun: sun.uSun.value, format: name, size: new Vector2(1, 1), hdr,
    /** Canvas size in device pixels and the largest scene scale that will be asked for. */
    allocate(w, h, maxScale) {
      W = w; H = h; uniforms.uAspect.value = w / h;
      const tw = Math.ceil(w * maxScale), th = Math.ceil(h * maxScale);
      if (tw !== target.width || th !== target.height) target.setSize(tw, th);
      for (let i = 0; i < LEVELS; i++) {
        const q = 4 << i, bw = Math.max(1, Math.ceil(w / q)), bh = Math.max(1, Math.ceil(h / q));
        if (!down[i]) { down[i] = make(bw, bh); if (i < LEVELS - 1) up[i] = make(bw, bh); } else { down[i].setSize(bw, bh); up[i]?.setSize(bw, bh); }
      }
    },
    setScale(s) {
      const w = Math.min(target.width, Math.round(W * s)), h = Math.min(target.height, Math.round(H * s));
      this.size.set(w, h);
      target.viewport.set(0, 0, w, h);
      first.uScale.value.set(w / target.width, h / target.height);
      first.uMax.value.set((w - 0.5) / target.width, (h - 0.5) / target.height);
      uniforms.uTexel.value.set(1 / target.width, 1 / target.height);
      sharp = s < 0.95 ? 1 : 0;
    },
    setQuality({ bloom, shift, shafts }) { rays = !!shafts; levels = Math.min(LEVELS, bloom); split = shift ? 2 : 0; },
    render() {
      first.uStep.value.set(0.25 / down[0].width, 0.25 / down[0].height);
      drawPass(renderer, firstMat, down[0]);
      for (let i = 1; i < levels; i++) {
        shrink.tMap.value = down[i - 1].texture;
        shrink.uStep.value.set(1 / down[i - 1].width, 1 / down[i - 1].height);
        drawPass(renderer, downMat, down[i]);
      }
      let low = down[levels - 1];
      for (let i = levels - 2; i >= 0; i--) {
        grow.tMap.value = down[i].texture; grow.tLow.value = low.texture;
        grow.uStep.value.set(0.5 / low.width, 0.5 / low.height);
        drawPass(renderer, upMat, up[i]);
        low = up[i];
      }
      if (rays && sun.uSun.value.z > 0.004) { sun.tMap.value = up[1].texture; drawPass(renderer, shaftMat, up[0]); }
      uniforms.tBloom.value = low.texture;
      frame++;
      uniforms.uSeed.value.set((frame * 73.3) % 509, (frame * 37.7) % 509);
      drawPass(renderer, finals[sharp + split + (uniforms.uRipple.value.w ? 4 : 0)], null);
    },
    /** Compiles every variant by drawing it. */
    warm() {
      const keep = [sharp, split, rays], ripple = uniforms.uRipple.value;
      rays = true; sun.uSun.value.set(0.5, 0.5, 1);
      for (sharp of [0, 1]) for (split of [0, 2]) for (ripple.w of [0, 1e-6]) this.render();
      [sharp, split, rays] = keep; sun.uSun.value.z = 0; ripple.w = 0;
    },
    restore() {     // new targets: the old ones belong to the lost context
      target = make(4, 4, true); down = []; up = []; frame = 0;
      first.tMap.value = uniforms.tScene.value = target.texture;
    },
  };
}
