// Full-screen passes, and everything expensive that is computed once at load:
// a tileable 3D noise and the studio that the glass reflects.
// All results live in render targets, so after a lost context call texture.userData.rebake().
import {
  BufferGeometry, Camera, ClampToEdgeWrapping, Float32BufferAttribute, GLSL3, HalfFloatType, LinearFilter,
  LinearMipmapLinearFilter, Mesh, NearestFilter, NoBlending, RawShaderMaterial, RepeatWrapping, RGBAFormat, RGBFormat,
  Scene, SRGBColorSpace, UnsignedByteType, UnsignedInt101111Type, WebGL3DRenderTarget, WebGLRenderTarget,
} from 'three';

const quadVert = /* glsl */ `
precision highp float;
in vec3 position; out vec2 vUv;
void main() { vUv = position.xy * .5 + .5; gl_Position = vec4(position.xy, 0., 1.); }`;

const geometry = new BufferGeometry();
geometry.setAttribute('position', new Float32BufferAttribute([-1, -1, 0, 3, -1, 0, -1, 3, 0], 3));
const quad = new Mesh(geometry), scene = new Scene(), camera = new Camera();
quad.frustumCulled = false;
scene.add(quad);

export const passMaterial = (fragmentShader, uniforms = {}, extra = {}) => new RawShaderMaterial({
  glslVersion: GLSL3, vertexShader: quadVert, fragmentShader, uniforms, depthTest: false, depthWrite: false, blending: NoBlending, ...extra,
});
export function drawPass(renderer, material, target = null, layer = 0) {
  quad.material = material;
  renderer.setRenderTarget(target, layer);
  renderer.render(scene, camera);
}

/** Best renderable HDR format: R11F_G11F_B10F, RGBA16F, or 8 bit sRGB (still blended in linear light). */
export function hdrFormat(renderer, force) {
  const gl = renderer.getContext();
  const full = gl.getExtension('EXT_color_buffer_float'), half = full || gl.getExtension('EXT_color_buffer_half_float');
  if (full && force !== '16' && force !== '8') return { name: 'r11f', format: RGBFormat, type: UnsignedInt101111Type };
  if (half && force !== '8') return { name: 'rgba16f', format: RGBAFormat, type: HalfFloatType };
  return { name: 'srgb8', format: RGBAFormat, type: UnsignedByteType, colorSpace: SRGBColorSpace };
}

/** Renders `frag` once into a texture. With `depth` it makes a 3D texture; `frag` then gets the slice in uLayer (0..1). */
export function bake(renderer, { width, height, depth = 0, format = { format: RGBAFormat, type: UnsignedByteType }, frag, mips = false, repeat = false, nearest = false }) {
  const { name: _, ...texel } = format, wrap = repeat ? RepeatWrapping : ClampToEdgeWrapping, filter = nearest ? NearestFilter : LinearFilter;
  const options = {
    ...texel, depthBuffer: false, generateMipmaps: mips, wrapS: wrap, wrapT: wrap,
    magFilter: filter, minFilter: mips ? LinearMipmapLinearFilter : filter,
  };
  const target = depth ? new WebGL3DRenderTarget(width, height, depth, options) : new WebGLRenderTarget(width, height, options);
  if (depth) target.texture.wrapR = wrap;
  const rebake = () => {
    const uniforms = { uLayer: { value: 0 } }, material = passMaterial(frag, uniforms);
    for (let i = 0; i < Math.max(1, depth); i++) {
      uniforms.uLayer.value = (i + 0.5) / Math.max(1, depth);
      drawPass(renderer, material, target, i);
    }
    renderer.setRenderTarget(null);
    material.dispose();
  };
  rebake();
  target.texture.userData.rebake = rebake;
  return target.texture;
}

const HASH = /* glsl */ `
uvec3 pcg(uvec3 v) {
  v = v * 1664525u + 1013904223u;
  v.x += v.y * v.z; v.y += v.z * v.x; v.z += v.x * v.y;
  v ^= v >> 16u;
  v.x += v.y * v.z; v.y += v.z * v.x; v.z += v.x * v.y;
  return v;
}
vec3 hash3(ivec3 p) { return vec3(pcg(uvec3(p))) / 4294967295.; }`;

// One period is 8 units of the old noise(). r: value noise with 8 cells, g: 16 cells,
// b: distance to the nearest of 8^3 scattered points, a: a second, independent 8-cell noise.
export const bakeNoise = (renderer) => bake(renderer, {
  width: 64, height: 64, depth: 64, repeat: true,
  frag: /* glsl */ `
precision highp float; precision highp int;
uniform float uLayer; in vec2 vUv; out vec4 o;
${HASH}
float value(vec3 x, int n, int seed) {
  x *= float(n);
  ivec3 i = ivec3(floor(x)); vec3 f = fract(x); f = f * f * (3. - 2. * f);
  float s = 0.;
  for (int c = 0; c < 8; c++) {
    ivec3 q = ivec3(c & 1, (c >> 1) & 1, c >> 2);
    vec3 w = mix(1. - f, f, vec3(q));
    s += w.x * w.y * w.z * hash3((i + q) % n + seed).x;
  }
  return s;
}
float cells(vec3 x, int n) {
  x *= float(n);
  ivec3 i = ivec3(floor(x)); float d = 9.;
  for (int c = 0; c < 27; c++) {
    ivec3 q = i + ivec3(c % 3, (c / 3) % 3, c / 9) - 1;
    vec3 r = vec3(q) + hash3((q + n) % n + 301) - x;
    d = min(d, dot(r, r));
  }
  return sqrt(d);
}
void main() {
  vec3 p = vec3(vUv, uLayer);
  o = vec4(value(p, 8, 17), value(p, 16, 91), cells(p, 8), value(p, 8, 211));
}` });

// The room around the objects as an octahedral map: +z (towards the camera) is the centre,
// the seam lies behind the object. Linear light, cold softboxes, a little red from below.
export const STUDIO_LODS = 6;
export const bakeStudio = (renderer, format) => bake(renderer, {
  width: 512, height: 512, format, mips: true,
  frag: /* glsl */ `
precision highp float;
in vec2 vUv; out vec4 o;
vec3 dir(vec2 p) {
  p = p * 2. - 1.;
  vec3 r = vec3(p, 1. - abs(p.x) - abs(p.y));
  if (r.z < 0.) r.xy = (1. - abs(r.yx)) * vec2(r.x < 0. ? -1. : 1., r.y < 0. ? -1. : 1.);
  return normalize(r);
}
// a rectangle of light seen in direction c; returns coverage and its local coordinates
float box(vec3 r, vec3 c, vec2 size, float soft, out vec2 q) {
  c = normalize(c);
  vec3 x = normalize(cross(abs(c.y) > .98 ? vec3(0., 0., 1.) : vec3(0., 1., 0.), c)), y = cross(c, x);
  float d = dot(r, c);
  q = vec2(dot(r, x), dot(r, y)) / max(d, .02) / size;
  vec2 e = smoothstep(vec2(1. + soft), vec2(1. - soft), abs(q));
  return d > .02 ? e.x * e.y : 0.;
}
void main() {
  vec3 r = dir(vUv), c = vec3(0.), cold = vec3(.72, .86, 1.), white = vec3(.95, .97, 1.);
  vec2 q;
  float m = box(r, vec3(-.50, .80, .55), vec2(.62, .30), .10, q);
  vec2 g = abs(fract(q * vec2(4., 2.) + .5) - .5);
  c += white * m * (2.6 + 1.6 * q.y) * (.45 + .55 * smoothstep(.02, .07, min(g.x * .6, g.y)));
  m = box(r, vec3(1., .12, .34), vec2(.075, .85), .25, q);  c += white * m * 5.2;
  m = box(r, vec3(-1., .02, .10), vec2(.05, 1.0), .3, q);   c += cold * m * 3.0;
  m = box(r, vec3(.55, .42, -.80), vec2(.55, .07), .4, q);  c += cold * m * 4.0;
  m = box(r, vec3(-.55, .30, -.80), vec2(.40, .06), .4, q); c += cold * m * 3.0;
  c += cold * (.030 * smoothstep(-.25, .9, r.y) + .035 * exp(-pow(r.y * 5., 2.)));
  c += vec3(1., .035, .02) * .30 * smoothstep(-.35, -1., r.y);
  o = vec4(c, 1.);
}` });
