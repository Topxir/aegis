// All light is linear. Colours that were picked on the display are converted with pow(x, 2.2);
// anything above 1 is hot: it feeds the bloom and rolls off to orange-white in post.js.
import { BEND } from './forms/route.js';

const f = (x) => Number(x).toFixed(5);
export const RED = 'vec3(1., .026, .012)';

// The rope of the route makes way for the envelope. p is in route space (= object space); strands and tubes share this.
export const makeWayGlsl = /* glsl */ `
uniform vec4 uEnvelope;       // place of the envelope in route space, how far the rope swings aside 0..1
vec3 makeWay(vec3 p) {
  float x = (p.x - uEnvelope.x) / ${f(BEND.w)};
  float keep = smoothstep(${f(BEND.keep[0] - 0.45)}, ${f(BEND.keep[0])}, p.x) * (1. - smoothstep(${f(BEND.keep[1])}, ${f(BEND.keep[1] + 0.45)}, p.x));
  float k = uEnvelope.w * exp(-x * x) * (1. - smoothstep(.28, .50, length(p.yz - uEnvelope.yz))) * (1. - keep);
  return p + vec3(0., ${f(BEND.y)}, ${f(BEND.z)}) * k;
}`;
// How clearly something in a deep form is seen, dz > 0 is nearer than the object: fades far away and close to the lens.
export const deepGlsl = /* glsl */ `
float deepFade(float dz) { return smoothstep(-13., .6, dz) * (1. - smoothstep(1.2, 3.2, dz)); }`;

// Distance from the hot point as the front of a morph counts it: 0 there, 1 far away.
export const frontGlsl = /* glsl */ `
float farness(vec3 d) { return 1. - exp(-.6 * length(d)); }`;
export const FRONT = { width: 0.5, leave: 0.24, arrive: 0.40 };   // softness of the front on the strands; the bodies follow so much later

// Where a point of a strand is right now. Used once per point by the pose pass,
// or directly in the vertex shader where float targets do not exist.
const pointGlsl = /* glsl */ `${makeWayGlsl}${deepGlsl}${frontGlsl}
uniform sampler2D tA, tB, tShut;
uniform float uT, uBlink, uTime, uTravel;
uniform float uLidsA, uLidsB, uDeepA, uDeepB;   // flags of both forms: has lids, is the deep route
uniform mat3 uRotA, uRotB, uGaze;
uniform vec3 uPosA, uPosB, uAtA, uAtB;
uniform vec3 uHotA, uHotB, uSilk;               // hot points of both forms, middle of the silk
uniform float uPupil;                           // offset of its radius, 0 at rest
uniform float uFrontA, uFrontB, uCloth;         // uCloth: every morph throws its own folds

mat3 rotY(float a) { float c = cos(a), s = sin(a); return mat3(c, 0., -s, 0., 1., 0., s, 0., c); }
float gain(float w) { return w < 10. ? 1. : w < 20. ? .5 : w < 100. ? .2 : (floor(w * .1) - 10.) * .025; }

// xyz in object space, group + tone; brightness separately, so that it can blend
vec4 fetchForm(sampler2D form, float lids, float deep, ivec2 c, out float lum) {
  vec4 p = texelFetch(form, c, 0);
  if (deep > .5) p.xyz = makeWay(p.xyz);
  lum = gain(p.w);
  if (lids > .5 && uBlink > .001) {
    vec4 q = texelFetch(tShut, c, 0);
    float len = mix(length(p.yz), length(q.yz), uBlink);
    vec2 m = mix(p.yz, q.yz, uBlink);
    p.yz = m / max(length(m), 1e-4) * len;
    p.x = mix(p.x, q.x, uBlink);
    lum = mix(lum, gain(q.w), uBlink);
  }
  if (lids > .5 && mod(floor(p.w), 10.) == 1.) {            // the iris stretches with the pupil
    float rho = max(length(p.xy), 1e-3);
    p.xy *= 1. + uPupil * (1. - clamp((rho - .165) / .297, 0., 1.)) / rho;
  }
  return p;
}
// group 5 stands still: it gets the place on the screen, but neither rotation nor the anchor of the pose
vec3 place(vec4 d, mat3 rot, vec3 at, vec3 still) {
  float g = mod(floor(d.w), 10.);
  if (g < .5) return rot * d.xyz + at;
  if (g < 1.5) return uGaze * d.xyz + at;
  if (g < 4.5) {
    float dir = mod(g, 2.) < .5 ? 1. : -1.;
    return rot * (rotY(uTime * dir * (.10 + .05 * (g - 2.)) + g * 1.9) * d.xyz) + at;
  }
  return d.xyz + still;
}

// The middle of every morph is a form of its own: one long cloth of parallel lines, thrown in slow folds.
// lane 0..1 runs across it; all lines lie on one smooth surface, so nothing can tangle. lit = light on the cloth.
vec3 silk(float lane, float s, float field, out float lit) {
  float x = (s - .5) * mix(7.5, 13., field), v = lane * 2. - 1., drift = uTime * .035 + uT * .55 + uCloth * .381;
  float a = 6.2832 * (lane * mix(1.15, .8, field) + x * .085 + drift + field * .35);
  float b = 6.2832 * (lane * 2.3 - x * .13 - drift * 1.4 + uCloth * .27);
  float waist = mix(.55 + .45 * (1. - exp(-x * x * .35)), 1., field);       // drawn together where the hot point is
  float A = mix(.46 + .16 * sin(uCloth * 2.4), .7, field), B = .15, H = mix(1.45, 2.9, field);
  vec2 yz = vec2(v * H + A * sin(a) + B * sin(b), A * cos(a) * 1.3 + B * cos(b) * 1.6);
  vec2 across = vec2(2. * H + 6.2832 * (A * 1.15 * cos(a) + B * 2.3 * cos(b)), -6.2832 * (A * 1.5 * sin(a) + B * 3.7 * sin(b)));
  vec2 n = normalize(vec2(-across.y, across.x));                            // the cloth in the plane across the lines
  float l = abs(dot(n, vec2(.77, .64))), edge = min(1., abs(across.x) * .28);
  lit = (.10 + .30 * l * l + .85 * pow(l, 9.)) * mix(.45, 1., edge);
  yz *= waist;
  float bow = .22 * sin(x * .7 + uTime * .11 + uT * 2.);
  return uSilk + vec3(x, yz.x + bow, yz.y - mix(.75, 2.6, field) - .05 * x * x);
}
// x: how much of the point is silk, y: distance from the hot point (farness), z: light on the silk
vec3 pointAt(ivec2 c, vec4 rnd, out float tone, out float lum, out vec3 way) {
  float s = float(c.x) / float(__K__ - 1), front;
  vec4 d; vec3 p, hot;
  if (uT <= .5) { d = fetchForm(tA, uLidsA, uDeepA, c, lum); p = place(d, uRotA, uPosA, uAtA); hot = uHotA; front = uFrontA; }
  else { d = fetchForm(tB, uLidsB, uDeepB, c, lum); p = place(d, uRotB, uPosB, uAtB); hot = uHotB; front = uFrontB; }
  tone = fract(d.w);
  vec3 q = p - hot;
  way = vec3(0., mix(farness(q), .35 + .25 * farness(q), rnd.z), 0.);       // the field moves more as one piece
  float e = clamp((front - way.y) / FRONT_W, 0., 1.);
  e = e * e * (3. - 2. * e);
  if (uT > .5) e = 1. - e;
  if (e > 0.) {
    float turn = (uT <= .5 ? 1.3 : -1.3) * e * exp(-dot(q, q) * .35), cs = cos(turn), sn = sin(turn);   // the vortex around the hot point
    p = hot + vec3(cs * q.x - sn * q.y, sn * q.x + cs * q.y, q.z);
    p = mix(p, silk(rnd.x, s, rnd.z, way.z), e);
    way.x = e;
  }
  return p + mix(.003, .007, rnd.z) * sin(vec3(1.1, 1.3, .9) * uTime + q.yzx * 5. + rnd.y * 40.);
}`.replaceAll('FRONT_W', f(FRONT.width));
const strandGlsl = pointGlsl + /* glsl */ `
uniform float uPulse, uPx, uDim, uCount, uDist;
uniform vec4 uHot;            // the hot point in the world, power
uniform mat4 uView, uViewProj;
uniform float uIntro;         // seconds since the first picture, 9 when the first seconds are over
uniform vec2 uWake;
uniform vec4 uMouse;          // pointer on the screen, strength, pixels -> world at distance 1
uniform float uAspect;
uniform vec3 uQuiet;          // side of the text on the screen, how much the silk keeps away from it

// Everything about a point: place and half width in pixels; linear light and heat.
void strandPoint(ivec2 c, vec4 rnd, out vec4 pose, out vec4 look) {
  float tone, lum;
  vec3 way, p = pointAt(c, rnd, tone, lum, way);
  float dz = (uView * vec4(p, 1.)).z + uDist;          // >0 is nearer than the object
  float lens = smoothstep(.55, 1.3, uDist - dz);          // nothing hangs right before the lens
  float s = float(c.x) / float(__K__ - 1), field = rnd.z, e = way.x, deep = uT <= .5 ? uDeepA : uDeepB, chance = fract(rnd.y * 57.);
  float ends = smoothstep(0., .06, s) * smoothstep(1., .94, s) * clamp((uCount - float(c.y)) * .03, 0., 1.) * lens;
  float shade = mix(smoothstep(-1.15, .75, dz), .31 * smoothstep(-6.5, .3, dz), field);
  shade = mix(shade, deepFade(dz) * mix(1., .31, field), deep);
  shade = mix(shade, .75, e);
  lum = mix(lum, way.z * mix(.52, .30, field), e);
  float blur = 1. + mix(abs(dz), min(abs(dz), 3.), deep) * mix(mix(.05, .3, e), mix(.55, .35, e), field);
  // a few lines of the cloth pass close to the lens, wide and soft
#ifdef POSED
  float close = step(.972, chance) * field * e * e;
#else
  float close = 0.;                 // there the ribbons take their direction from pointAt() alone
#endif
  p.z += 4.0 * close; dz += 4.0 * close; blur *= 1. + 9. * close; lum *= 1. + 1.2 * close;
  // the front glows where it passes and cools down behind it; it fades on its way out
  float glow = 4. * e * (1. - e);
  glow = glow * glow * (1. - smoothstep(.08, .62, way.y)) * (1. - field);
  lum *= 1. - 3.7 * e * (1. - e) * (1. - glow);           // half way between two shapes a line is only a breath, or it would look like hair
  tone = mix(tone, 0., smoothstep(.02, .45, e));
  float hot = smoothstep(.12, .8, max(tone, glow * .45));

  // light running along the strands
  float run = fract(s * .5 - uTime * (.035 + .05 * rnd.y) + chance * 7.);
  float spark = pow(run, 26.) * (.7 + field * .9);
  float x = (s - uPulse * 1.3 + .15 + rnd.y * .1) * 9., wave = uPulse < 1. ? exp(-x * x) : 0.;

  // brightness as it was judged on the display, then to linear light
  float a = (.44 + .38 * rnd.y) * shade + spark * (.25 + shade) * .9 + wave * .6;
  a = mix(a, max(a, .8 * shade), hot) * uDim;
  // lum gets a softer curve: many faint lines add up to a surface, and a full 2.2 would lose them
  float light = a * a * mix(1.75, 1.5, field) * pow(max(lum, 0.), 1.3);
  // while a text is still or already on the page, the silk stays thin on its side
  vec4 on = uViewProj * vec4(p, 1.);
  vec2 ndc = on.xy / max(on.w, .3);
  light *= 1. - uQuiet.z * e * smoothstep(-.25, .35, dot(ndc, uQuiet.xy));
  vec3 cold = mix(vec3(.33, .42, .60), vec3(.86, .92, 1.), rnd.y);
  vec3 col = light * mix(cold, ${RED} * 2.6, hot);

  // the hot point lights whatever passes near it
  vec3 toHot = uHot.xyz - p;
  float near = 1. / (1. + dot(toHot, toHot) * 7.), lit = min(uHot.w * near * near, 1.) * (1. - hot);
  col = col * (1. - .8 * lit) + ${RED} * (lit * uDim * (light * 3. + .03 * lum * shade));

  // the first seconds: every line is drawn from the middle outwards, with a hot tip
  if (uIntro < 3.) {
    float start = .10 + .55 * abs(rnd.x - .5) + .30 * rnd.y, at = (uIntro - start) / 1.25, r = abs(p.x - uHotA.x) / 5.;
    at = at <= 0. ? -.1 : at * (.45 + .75 * at);
    float tip = (r - at) * 34.;
    col *= smoothstep(0., -.6, tip) * mix(1., uWake.x, hot);
    col += ${RED} * (exp(-tip * tip) * mix(.16 + .4 * lum, .35 + .9 * lum, field) * step(0., at) * (1. - smoothstep(.9, 1.3, at)) * shade);
  }
  // lines near the pointer lean away and light up
#ifdef POSED
  if (uMouse.z > 0.) {
    vec2 off = (ndc - uMouse.xy) * vec2(uAspect, 1.);
    float far = length(off) + 1e-3, k = max(0., 1. - far / uMouse.w); k = k * k * (3. - 2. * k) * uMouse.z;
    p += (vec3(uView[0].x, uView[1].x, uView[2].x) * off.x + vec3(uView[0].y, uView[1].y, uView[2].y) * off.y) * (k * field * .030 * (uDist - dz) * uMouse.w / far);
    col *= 1. + k * mix(.35, 1.6, field);
  }
#endif

  // never thinner than a target pixel: what is missing in width is taken from the brightness
  float w = rnd.w * uPx * blur * (1. + hot * 1.5 + spark * .7), wide = max(w, 1.);
  pose = vec4(p, wide);
  look = vec4(col * (ends * w / (wide * blur)), hot);
}`;

// K x S texels, two targets: every point is computed once per frame, the ribbons only read it
export const poseFrag = /* glsl */ `
precision highp float; precision highp int; precision highp sampler2D;
uniform sampler2D tRandom;
layout(location = 0) out vec4 pose;
layout(location = 1) out vec4 look;
${strandGlsl}
void main() {
  ivec2 c = ivec2(gl_FragCoord.xy);
  strandPoint(c, texelFetch(tRandom, ivec2(0, c.y), 0), pose, look);
}`;

export const strandVert = /* glsl */ `
precision highp float; precision highp int; precision highp sampler2D;
#ifdef POSED
uniform sampler2D tPose, tLook;
#else
in vec4 aS;                   // random, random, is field, width
${strandGlsl}
#endif
uniform vec2 uRes;            // scene viewport in pixels
#ifdef POSED
uniform mat4 uViewProj;
#endif
in vec3 position;             // point index, strand index, side
out float vSide;
out vec4 vColor;              // linear light, heat

void main() {
  int k = int(position.x), last = min(k, __K__ - 2), row = int(position.y);
  vec4 here, next;
#ifdef POSED
  here = texelFetch(tPose, ivec2(k, row), 0);
  next = texelFetch(tPose, ivec2(k == last ? k + 1 : last, row), 0);
  vColor = texelFetch(tLook, ivec2(k, row), 0);
#else
  float tone, lum;
  vec3 way;
  strandPoint(ivec2(k, row), aS, here, vColor);
  next.xyz = pointAt(ivec2(k == last ? k + 1 : last, row), aS, tone, lum, way);
#endif
  vec4 c = uViewProj * vec4(here.xyz, 1.), c1 = uViewProj * vec4(next.xyz, 1.);
  vec2 dir = (c1.xy / c1.w - c.xy / c.w) * uRes * (k == last ? 1. : -1.);
  float len = length(dir);
  dir = len > 1e-4 ? dir / len : vec2(1., 0.);
  vSide = position.z;
  c.z -= 4e-4;                                              // lines lie on the surfaces: always in front of them
  gl_Position = c.w < .35 ? vec4(2., 2., 2., 1.) : c + vec4(vec2(-dir.y, dir.x) * (position.z * here.w * 2. * c.w) / uRes, 0., 0.);
}`;

export const strandFrag = /* glsl */ `
precision mediump float;
in float vSide; in vec4 vColor;
out vec4 o;
void main() {
  float d = 1. - vSide * vSide, line = d * d;
  o = vec4(vColor.rgb * mix(line, line * line * line * 1.5 + line * .12, vColor.a), 0.);
}`;

// The backdrop is smooth, so it is computed on a coarse grid and only interpolated per pixel.
// Bodies in the distance fade into the same colour (`fog` in materials.js).
export const skyGlsl = /* glsl */ `
uniform vec2 uLight; uniform float uHeat, uAspect;
uniform sampler3D tNoise;
vec3 skyAt(vec2 ndc) {
  vec2 p = ndc * vec2(uAspect, 1.), q = p - uLight, h = q - vec2(.15, -.75);
  float n = textureLod(tNoise, vec3(p * .16 + vec2(uTime * .004, 0.), uTime * .006), 0.).r;
  n += .5 * textureLod(tNoise, vec3(p * .37 - vec2(0., uTime * .006), uTime * .009 + .5), 0.).a;
  float smoke = .35 + .9 * n;
  vec3 c = vec3(.006, .007, .010) + vec3(.045, .056, .078) * exp(-dot(q, q) * .60) * smoke
    + vec3(.085, .005, .005) * exp(-dot(h, h) * 1.1) * uHeat * smoke;
  return pow(c, vec3(2.2));
}`;
export const skyVert = /* glsl */ `
precision highp float; precision highp sampler3D;
uniform float uTime;
${skyGlsl}
in vec3 position; out vec3 vColor;
void main() {
  vColor = skyAt(position.xy);
  gl_Position = vec4(position.xy, .9999, 1.);
}`;
export const skyFrag = /* glsl */ `
precision highp float;
uniform vec2 uWake;
in vec3 vColor; out vec4 o;
void main() { o = vec4(vColor * uWake.y, 1.); }`;

export const glowVert = /* glsl */ `
precision highp float;
uniform mat4 viewMatrix, projectionMatrix; uniform vec3 uAt; uniform float uSize;
in vec3 position; out vec2 vUv;
void main() { vUv = position.xy; vec4 v = viewMatrix * vec4(uAt, 1.); v.xy += position.xy * uSize; gl_Position = projectionMatrix * v; }`;
export const glowFrag = /* glsl */ `
precision highp float;
uniform float uPower; in vec2 vUv; out vec4 o;
void main() { float g = max(0., 1. - length(vUv)); g *= g; o = vec4(${RED} * (g * g * uPower), 0.); }`;
