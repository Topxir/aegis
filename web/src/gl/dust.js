// Dust in the air: one draw call, moved entirely in the shader. At rest it hangs and takes on the red light near the hot point;
// in a morph (and when the eye ignites) a second share bursts from the hot point along the silk. A few large
// discs out of focus float close to the lens.
import { AddEquation, BufferAttribute, BufferGeometry, CustomBlending, GLSL3, OneFactor, Points, RawShaderMaterial, Vector3 } from 'three';
import { rng } from './shapes.js';
import { RED } from './shaders.js';

const CALM = 640, BURST = 520, DISCS = 24;

const vert = /* glsl */ `
precision highp float;
uniform mat4 viewMatrix, projectionMatrix;
uniform vec3 cameraPosition;
uniform float uTime, uPx, uBurst, uAir;      // how far the burst has come 0..1, light of the dust
uniform vec4 uHot;
uniform vec3 uFrom;                          // where the burst starts
in vec3 position; in vec4 aR;                // random place; random, random, random, kind: 0 calm, 1 burst, 2 disc
out vec4 vColor;
void main() {
  vec3 p; float size, light;
  if (aR.w < .5) {
    p = (fract(position + uTime * vec3(.0050, .0034, .0042) * (.4 + aR.x)) - .5) * vec3(10., 5.6, 6.5) + vec3(0., 0., -.6);
    p += .10 * sin(uTime * vec3(.31, .27, .23) * (.6 + aR.y) + aR.zxy * 6.28);
    size = mix(1.1, 2.6, aR.x * aR.x); light = mix(.05, .26, aR.y * aR.y) * (.7 + .3 * sin(uTime * (.5 + aR.z) + aR.x * 6.28));
  } else if (aR.w < 1.5) {
    float t = clamp(uBurst * 1.25 - aR.z * .25, 0., 1.), go = 1. - (1. - t) * (1. - t);
    vec3 dir = normalize(position - .5 + 1e-3);
    float r = .18 + go * (.5 + 2.6 * aR.x), turn = go * 1.7 * exp(-r * .5), c = cos(turn), s = sin(turn);
    p = dir * r; p.xy = mat2(c, s, -s, c) * p.xy;
    p.x += sign(dir.x) * go * go * 1.8 * aR.y;            // carried away along the lines
    p = uFrom + p * vec3(1., .75, .8);
    size = mix(1.2, 3., aR.y * aR.y); light = mix(.15, .75, aR.x) * smoothstep(0., .08, t) * (1. - t) * (1. - t);
  } else {
    vec2 q = fract(position.xy + uTime * vec2(.006, .0035) * (.5 + aR.x)) * 2.4 - 1.2;
    p = cameraPosition + vec3(q * vec2(1.25, .75), -mix(1.3, 2.2, aR.y));
    size = mix(40., 110., aR.x); light = .0034 * (.5 + aR.z) * smoothstep(1.2, .9, abs(q.x)) * smoothstep(1.2, .9, abs(q.y));
  }
  vec4 v = viewMatrix * vec4(p, 1.);
  float depth = -v.z, kind = step(1.5, aR.w);
  gl_Position = projectionMatrix * v;
  vec3 h = uHot.xyz - p;
  float red = min(uHot.w * 1.4 / (1. + dot(h, h) * mix(5., 1.2, kind)), 1.);
  size *= kind > .5 ? uPx : uPx * clamp(4.6 / max(depth, .6), .5, 3.5);
  float px = max(size, 1.5);
  light *= uAir * smoothstep(.4, 1., depth) * (size * size) / (px * px);
  vColor = vec4(mix(vec3(.62, .74, 1.), ${RED} * 3., red) * light, kind);
  gl_PointSize = px * (kind > .5 ? 1. : 2.);
}`;
const frag = /* glsl */ `
precision mediump float;
in vec4 vColor; out vec4 o;
void main() {
  vec2 q = gl_PointCoord * 2. - 1.;
  float r = dot(q, q), g = max(0., 1. - r);
  o = vec4(vColor.rgb * mix(g * g, smoothstep(0., .5, g), vColor.a), 0.);
}`;

/** `shared`: { uTime, uPx, uHot }. */
export function createDust(shared) {
  const n = CALM + BURST + DISCS, pos = new Float32Array(n * 3), aR = new Float32Array(n * 4), r = rng(41);
  // discs first, then calm and burst mixed: drawing fewer points thins out both; without discs the range starts behind them
  for (let i = 0; i < n; i++) {
    pos.set([r(), r(), r()], i * 3);
    aR.set([r(), r(), r(), i < DISCS ? 2 : r() < BURST / (CALM + BURST) ? 1 : 0], i * 4);
  }
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new BufferAttribute(pos, 3));
  geometry.setAttribute('aR', new BufferAttribute(aR, 4));
  const uniforms = { ...shared, uBurst: { value: 0 }, uAir: { value: 1 }, uFrom: { value: new Vector3() } };
  const points = new Points(geometry, new RawShaderMaterial({
    glslVersion: GLSL3, vertexShader: vert, fragmentShader: frag, uniforms, transparent: true, depthWrite: false,
    blending: CustomBlending, blendEquation: AddEquation, blendSrc: OneFactor, blendDst: OneFactor,
  }));
  points.frustumCulled = false; points.renderOrder = 3.6;
  return {
    points, uniforms,
    setTier(t) { if (t > 0) geometry.setDrawRange(t > 1 ? 0 : DISCS, n); else geometry.setDrawRange(DISCS, (n - DISCS) >> 1); },
  };
}
