/*
  The glass and metal of every body.

  A form module exports `body(kit)` and gets
    kit.material(options)   bodyMaterial() below, already wired to the light of the scene
    kit.mesh(geometry, material | options, { order, minTier })   a ready mesh; order 1 for solid bodies,
                            3.5 for additive extras (default follows the material), minTier hides extras on weak GPUs
    kit.looks               ready options to spread: glass, dark (nearly black glass), hot (red, glows by itself), paper,
                            cable (makes way for the envelope), edge (thin bright line)
                              kit.mesh(geometry, { ...kit.looks.glass, grooves: 30 })
    kit.bake(options)       bake() of bake.js, baked again by itself after a lost context
    kit.uniforms            { uVis, uTime, uTravel, uHot, uEnvelope, uDist, tNoise, tStudio }, shared; read, do not replace
  and returns { meshes: [...], update(state), setTier(t) }. The last two are optional.

  Before update(), every mesh.matrix is set to state.matrix (rotation and place of the object). Only meshes that move
  on their own need code there: mesh.matrix.multiplyMatrices(state.place, own).
    state = { vis 0..1, time, dt, travel 0..3, shut 0..1 (lids), pupil (offset of its radius), matrix, place (translation only), gaze (rotation only),
              hot: Vector4 (world position, power) }

  options (all optional)
    roughness .22     0 mirror .. 1 matt; picks the blur of the studio reflection
    reflect .07       reflection seen head-on (glass .04, polished black metal .12); edges always go towards 1
    coat 0            0..1, a second, perfectly smooth clear layer on top of the grooves
    tint '#08090c'    body colour as seen on the display
    grooves 0         engraved lines per unit of uv.y (uv in object units); they run along uv.x and fade out before they alias
    depth .5          how strongly a groove bends the light
    rim 1             cold light along the silhouette
    hot 1             how much light it takes from the hot point
    side FrontSide    DoubleSide for open shells
    fog false         fades into the backdrop far away and close to the lens; on by default in forms with `deep: true`
    additive false    only reflections and s.emit are added over the picture (cornea, glass shells)
    uniforms {}       your own uniforms, declared in `pars` / `vertexPars`
    pars ''           GLSL before main(): functions, uniforms, varyings
    detail ''         GLSL that changes the surface before it is lit. It sees
                        s.p, s.uv     object-space position, uv          s.w      world position
                        s.n, s.v      world normal, direction to camera  s.nv     dot(n, v)
                        s.base        linear body colour                 s.emit   linear emitted light, above 1 glows
                        s.rough, s.reflect, s.coat, s.groove (0..1 depth factor)
                      and noise(p) (r, a: blobs one unit wide, g: half a unit, b: distance to cells),
                      studio(dir, rough), lin(displayColour), RED, uTime, uTravel, uHot, uVis,
                      uEnvelope (place of the envelope in route space = s.p of the route, how far the rope swings aside)
    vertexPars ''     GLSL before main() of the vertex shader: `in vec3 aShut; uniform float uShut; out ...`
    vertex ''         GLSL that may change `pos` and `nrm` (object space) before the matrices;
                      makeWay(pos) moves a point of the rope out of the way of the envelope
*/
import { AddEquation, BackSide, Color, CustomBlending, FrontSide, GLSL3, NormalBlending, OneFactor, RawShaderMaterial } from 'three';
import { STUDIO_LODS } from './bake.js';
import { deepGlsl, frontGlsl, makeWayGlsl, RED, skyGlsl } from './shaders.js';

const f = (x) => Number(x).toFixed(5);

export const LOOKS = {
  glass: { roughness: 0.18, reflect: 0.05, coat: 0.25 },
  dark: { tint: '#020203', roughness: 0.10, reflect: 0.035, rim: 0.5 },
  hot: { tint: '#2a0403', roughness: 0.4, reflect: 0.04, rim: 0, hot: 0, detail: 's.emit = RED * 1.1;' },
  paper: { tint: '#0c0c10', roughness: 0.42, reflect: 0.08 },
  cable: { roughness: 0.32, reflect: 0.06, vertex: 'pos = makeWay(pos);' },
  edge: { tint: '#000000', roughness: 1, reflect: 0, rim: 0, hot: 0, detail: 's.emit = vec3(.50, .56, .68);' },
};

const vert = (o) => /* glsl */ `
precision highp float; precision highp sampler3D;
uniform mat4 modelMatrix, viewMatrix, projectionMatrix;
uniform vec3 cameraPosition;
uniform float uTime, uTravel;
in vec3 position, normal; in vec2 uv;
out vec3 vP, vN, vW; out vec2 vUv;
${makeWayGlsl}
#ifdef FOG
uniform float uDist;
out vec4 vFog;                // backdrop behind this point, depth relative to the object
${skyGlsl}
#endif
${o.vertexPars}
void main() {
  vec3 pos = position, nrm = normal;
  { ${o.vertex} }
  vP = pos; vUv = uv;
  vec4 w = modelMatrix * vec4(pos, 1.);
  vW = w.xyz;
  vN = mat3(modelMatrix) * nrm;
  vec4 eye = viewMatrix * w;
  gl_Position = projectionMatrix * eye;
#ifdef FOG
  vFog = vec4(skyAt(clamp(gl_Position.xy / max(gl_Position.w, .2), -1.3, 1.3)), eye.z + uDist);
#endif
}`;

const frag = (o) => /* glsl */ `
precision highp float; precision highp sampler3D;
uniform vec3 cameraPosition;
uniform float uVis, uTime, uTravel;
uniform vec2 uWake;            // first seconds: light of what glows by itself, light of everything
uniform vec4 uHot, uEnvelope;
#ifdef DISSOLVE
uniform vec4 uFront;          // hot point in the world, how far the front of the morph has come
uniform float uWay;           // 1 leaves, -1 arrives
${frontGlsl}
#endif
uniform sampler2D tStudio;
uniform sampler3D tNoise;
in vec3 vP, vN, vW; in vec2 vUv;
#ifdef FOG
in vec4 vFog;
${deepGlsl}
#endif
out vec4 o;
#define RED ${RED}
struct Surface { vec3 p, w, n, v, base, emit; vec2 uv; float nv, rough, reflect, coat, groove; };
vec3 lin(vec3 c) { return pow(c, vec3(2.2)); }
vec4 noise(vec3 p) { return textureLod(tNoise, p * .125, 0.); }
vec3 studio(vec3 r, float rough) {
  r /= abs(r.x) + abs(r.y) + abs(r.z);
  vec2 q = r.z >= 0. ? r.xy : (1. - abs(r.yx)) * vec2(r.x < 0. ? -1. : 1., r.y < 0. ? -1. : 1.);
  return textureLod(tStudio, q * .5 + .5, rough * ${f(STUDIO_LODS)}).rgb;
}
${o.pars}
void main() {
  Surface s;
  s.p = vP; s.w = vW; s.uv = vUv;
  s.n = normalize(vN); s.v = normalize(cameraPosition - vW);
#ifdef TWO_SIDED
  if (!gl_FrontFacing) s.n = -s.n;
#endif
#ifdef INSIDE
  s.n = -s.n;                 // three turns the winding around for BackSide, gl_FrontFacing does not help
#endif
  float facing = dot(s.n, s.v);
  // distance to the silhouette in pixels; there is no MSAA, so light must not end on a hard edge
  float inside = clamp(facing / max(fwidth(facing), 1e-4) * .66, 0., 1.);
#ifdef GROOVES
  vec3 px = dFdx(vW), py = dFdy(vW);
  vec2 dv = vec2(dFdx(vUv.y), dFdy(vUv.y));
  float ph = vUv.y * GROOVES, w = (abs(dv.x) + abs(dv.y)) * GROOVES;
#endif
#ifdef DISSOLVE
  // the front of the morph eats the body from the hot point outwards, and builds the next one the same way
  float cut = (uFront.w - farness(vW - uFront.xyz)) * uWay + (noise(vP * 5.5).r * .7 + noise(vP * 14.).a * .3 - .5) * .20;
  if (uWay > 0.) cut += .35 * (1. - uVis) * (1. - uVis);      // no burning islands are left behind
  if (cut > 0.) discard;
  float burn = smoothstep(-.022, 0., cut) * smoothstep(0., .45, uVis);
#endif
  s.nv = clamp(facing, 0., 1.);
  s.base = ${`vec3(${o.tint.map(f).join(', ')})`}; s.emit = vec3(0.);
  s.rough = ${f(o.roughness)}; s.reflect = ${f(o.reflect)}; s.coat = ${f(o.coat)}; s.groove = 1.;
  { ${o.detail} }
  s.emit *= uWake.x;
  vec3 n = s.n;
#ifdef GROOVES
  // the direction across the grooves, from the uv on the screen
  vec3 r1 = cross(py, s.n), r2 = cross(s.n, px);
  float det = dot(px, r1);
  vec3 across = (r1 * dv.x + r2 * dv.y) / (abs(det) < 1e-9 ? 1e-9 : det);        // unit length: uv is in object units
  float x = fract(ph) - .5, fade = (1. - smoothstep(.22, .55, w)) * s.groove;
  float slope = x * (1. - smoothstep(.12, .34 + w * .4, abs(x))) * 6.;
  n = normalize(n - across * (slope * fade * ${f(o.depth)}));
  s.base *= 1. - .5 * fade * (1. - smoothstep(.05, .30, abs(x)));
  s.rough = min(1., s.rough + .18 * (1. - fade) * s.groove);        // unresolved grooves scatter
#endif
  float nv = max(dot(n, s.v), 0.), k = 1. - nv, k5 = k * k; k5 *= k5 * k;
  vec3 r = reflect(-s.v, n);
  float fres = s.reflect + (1. - s.reflect) * k5 * (1. - .75 * s.rough) * inside;
  vec3 col = s.base * (.55 + .45 * n.y) + s.emit + studio(r, s.rough) * fres;
#ifdef COAT
  float c5 = 1. - s.nv; c5 = c5 * c5 * c5 * c5;
  col += studio(reflect(-s.v, s.n), .03) * (.035 + .5 * c5 * inside) * s.coat;
#endif
  // the hot point: soft light on the surface and its glint
  vec3 l = uHot.xyz - vW;
  float d2 = dot(l, l), power = uHot.w / (1. + d2 * 6.);
  l *= inversesqrt(max(d2, 1e-6));
  float gl = max(dot(r, l), 0.), glint = pow(gl, mix(60., 5., s.rough));
  col += RED * (power * ${f(o.hot)} * ((.020 + s.base.g) * max(dot(n, l) * .7 + .3, 0.) + glint * (.05 + fres) * .8));
  // rim light
  float e = 1. - s.nv;
  col += vec3(.45, .62, .95) * (e * e * e * inside * (.55 + .45 * s.n.y) * ${f(0.085 * o.rim)});
  col *= uWake.y;
#ifdef DISSOLVE
  col += mix(vec3(.10, .13, .20), RED * 5., burn * burn) * burn;
#endif
#ifdef FOG
  float seen = deepFade(vFog.w);
  seen *= seen;               // the strands square it too
#ifdef ADDITIVE
  col *= seen;
#else
  col = mix(vFog.rgb, col, seen);
#endif
#endif
#ifdef ADDITIVE
  o = vec4(col, 0.);
#else
  o = vec4(col, 1.);
#endif
}`;

const own = () => ({ value: 0 });
const linear = (c) => new Color().setStyle(typeof c === 'number' ? `#${c.toString(16).padStart(6, '0')}` : c, '').toArray().map((x) => x ** 2.2);

/** `shared` are the uniforms of the scene; form modules call kit.material(options), which passes them. */
export function bodyMaterial(options = {}, shared = {}) {
  const o = {
    roughness: 0.22, reflect: 0.07, coat: 0, tint: '#08090c', grooves: 0, depth: 0.5, rim: 1, hot: 1, side: FrontSide,
    fog: false, additive: false, uniforms: {}, pars: '', detail: '', vertexPars: '', vertex: '', ...options,
  };
  o.tint = o.additive ? [0, 0, 0] : linear(o.tint);
  const defines = {};
  if (o.grooves > 0) defines.GROOVES = f(o.grooves);
  if (o.coat > 0) defines.COAT = 1;
  if (o.side === BackSide) defines.INSIDE = 1; else if (o.side !== FrontSide) defines.TWO_SIDED = 1;
  if (o.fog) defines.FOG = 1;
  if (o.additive) defines.ADDITIVE = 1;
  const make = (extra) => new RawShaderMaterial({
    glslVersion: GLSL3, vertexShader: vert(o), fragmentShader: frag(o), defines: { ...defines, ...extra }, side: o.side,
    uniforms: { uVis: own(), uTime: own(), uTravel: own(), ...shared, ...o.uniforms },
    blending: o.additive ? CustomBlending : NormalBlending, blendEquation: AddEquation, blendSrc: OneFactor, blendDst: OneFactor,
    transparent: o.additive, depthWrite: !o.additive,
  });
  // `discard` switches off early depth, so a body at rest uses a variant without it
  const rest = make({}), dissolve = make({ DISSOLVE: 1 });
  rest.userData = { rest, dissolve, additive: o.additive };
  dissolve.userData = rest.userData;
  return rest;
}
