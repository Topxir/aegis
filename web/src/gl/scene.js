import {
  AddEquation, BufferAttribute, BufferGeometry, CustomBlending, DataTexture, DoubleSide, Euler, FloatType, GLSL3, HalfFloatType,
  Matrix3, Matrix4, Mesh, NearestFilter, OneFactor, PerspectiveCamera, PlaneGeometry, RawShaderMaterial, RGBAFormat,
  Scene, Vector2, Vector3, Vector4, WebGLRenderer, WebGLRenderTarget,
} from 'three';
import { K, mix, rng, sat, smooth } from './shapes.js';
import { buildLines, resolveStop } from './forms/index.js';
import { lanes } from './forms/pack.js';
import { bakeNoise, bakeStudio, drawPass, passMaterial } from './bake.js';
import { createDust } from './dust.js';
import { createPost } from './post.js';
import { createBodies } from './objects.js';
import { createLife } from './life.js';
import { createQuality } from './quality.js';
import { FRONT, glowFrag, glowVert, poseFrag, skyFrag, skyVert, strandFrag, strandVert } from './shaders.js';

const FOV = 36;
const TAN = Math.tan((FOV * Math.PI) / 360);
// Quality tiers, weakest first: strands drawn, bloom levels, largest scene scale, extras.
const TIERS = [
  { strands: 540, bloom: 3, max: 1 }, { strands: 750, bloom: 4, max: 1, shafts: true },
  { strands: 960, bloom: 4, max: 1, shafts: true }, { strands: 1320, bloom: 5, max: 1.5, shift: true, shafts: true },
];
const STRONG = /nvidia|geforce|rtx|radeon (rx|pro)|\barc\b|apple m\d/i;
const MAX_PIXELS = 8.3e6;

const nextFrame = () => new Promise((r) => setTimeout(r, 0));

/**
 * One canvas, one draw list. `sequence` is the list of stops in page order;
 * `onReady` is called with the first visible picture, the moment the first seconds (2.4 s) begin.
 * `progress` runs 0..sequence.length-1, whole numbers are resting stops.
 */
export async function createScene(canvas, sequence, { onReady } = {}) {
  const query = new URLSearchParams(location.search), pinned = (name) => (query.has(name) ? Number(query.get(name)) : null);
  const gl = canvas.getContext('webgl2', { alpha: false, antialias: false, depth: false, stencil: false, powerPreference: 'high-performance' });
  if (!gl) throw new Error('no WebGL 2');
  const renderer = new WebGLRenderer({ canvas, context: gl });
  renderer.autoClear = false;
  renderer.info.autoReset = false;

  const coarse = matchMedia('(pointer: coarse)').matches;
  const names = gl.getExtension('WEBGL_debug_renderer_info');
  const strong = !coarse && STRONG.test(names ? gl.getParameter(names.UNMASKED_RENDERER_WEBGL) : '');
  const baseTier = Math.min(TIERS.length - 1, Math.max(0, pinned('tier') ?? (strong ? 3 : coarse ? 1 : 2)));
  const few = coarse ? 0.65 : 1, S = Math.round(Math.max(TIERS[baseTier].strands, 960) * few);
  const count = (tier) => Math.min(S, Math.round(TIERS[tier].strands * (coarse ? 0.83 : 1)));

  await nextFrame();
  const stops = sequence.map(resolveStop);
  const lines = {}, { field: isField, lane } = lanes(S);
  // one form at a time, so that the page stays alive while they are built
  for (const name of new Set(stops.map((s) => s.form))) { Object.assign(lines, buildLines([name], S)); await nextFrame(); }
  await nextFrame();

  const dataTexture = (data, w) => {
    const t = new DataTexture(data, w, S, RGBAFormat, FloatType);
    t.minFilter = t.magFilter = NearestFilter;
    t.needsUpdate = true;
    renderer.initTexture(t);
    return t;
  };
  const tex = {};
  for (const [name, { open, shut }] of Object.entries(lines)) tex[name] = { open: dataTexture(open, K), shut: shut && dataTexture(shut, K) };
  const anyLines = Object.values(tex)[0].open;

  const post = createPost(renderer, { force: query.get('hdr') });
  const noise = bakeNoise(renderer), studio = bakeStudio(renderer, post.hdr);
  await nextFrame();

  const camera = new PerspectiveCamera(FOV, 1, 0.1, 40);

  /* strands */
  const pos = new Float32Array(S * K * 2 * 3), aS = new Float32Array(S * K * 2 * 4), random = new Float32Array(S * 4);
  const idx = new Uint32Array(S * (K - 1) * 6), r = rng(99);
  let v = 0, n = 0;
  for (let s = 0; s < S; s++) {
    const a = lane[s], b = r(), f = isField[s], w = f ? mix(0.8, 1.5, r()) : mix(0.85, 1.35, r());
    random.set([a, b, f, w], s * 4);
    for (let k = 0; k < K; k++) for (const side of [-1, 1]) {
      pos.set([k, s, side], v * 3); aS.set([a, b, f, w], v * 4); v++;
    }
    for (let k = 0; k < K - 1; k++) {
      const o = (s * K + k) * 2;
      idx.set([o, o + 1, o + 2, o + 2, o + 1, o + 3], n); n += 6;
    }
  }
  const strandGeo = new BufferGeometry();
  strandGeo.setAttribute('position', new BufferAttribute(pos, 3));
  strandGeo.setAttribute('aS', new BufferAttribute(aS, 4));
  strandGeo.setIndex(new BufferAttribute(idx, 1));

  const res = post.size, u = (value) => ({ value });
  const additive = {
    glslVersion: GLSL3, transparent: true, depthWrite: false, blending: CustomBlending,
    blendEquation: AddEquation, blendSrc: OneFactor, blendDst: OneFactor, side: DoubleSide,
  };
  // Float targets: every point is computed once per frame in a small pass, the ribbons only read it.
  const posed = !!gl.getExtension('EXT_color_buffer_float') && query.get('hdr') !== '8';
  const poseTarget = posed && new WebGLRenderTarget(K, S, { count: 2, format: RGBAFormat, type: FloatType, minFilter: NearestFilter, magFilter: NearestFilter, depthBuffer: false });
  const U = {
    tA: u(anyLines), tB: u(anyLines), tShut: u(anyLines), tRandom: u(dataTexture(random, 1)), tPose: u(poseTarget ? poseTarget.textures[0] : null), tLook: u(poseTarget ? poseTarget.textures[1] : null),
    uT: u(0), uTravel: u(0), uBlink: u(1), uTime: u(0), uPulse: u(2), uPx: u(1), uDim: u(1), uLidsA: u(0), uLidsB: u(0), uDeepA: u(0), uDeepB: u(0), uEnvelope: u(new Vector4()), uCount: u(S),
    uRotA: u(new Matrix3()), uRotB: u(new Matrix3()), uGaze: u(new Matrix3()), uPosA: u(new Vector3()), uPosB: u(new Vector3()), uAtA: u(new Vector3()), uAtB: u(new Vector3()),
    uHotA: u(new Vector3()), uHotB: u(new Vector3()), uSilk: u(new Vector3()), uFrontA: u(0), uFrontB: u(0), uCloth: u(0), uQuiet: u(new Vector3()), uPupil: u(0), uIntro: u(9), uWake: u(new Vector2(1, 1)), uMouse: u(new Vector4()), uAspect: u(1),
    uView: u(camera.matrixWorldInverse), uViewProj: u(new Matrix4()), uRes: u(res), uDist: u(5), uHot: u(new Vector4()),
  };
  const withK = (glsl) => glsl.replaceAll('__K__', String(K));
  if (posed) poseTarget.textures[1].type = HalfFloatType;
  const poseMat = posed && passMaterial(withK(poseFrag), U, { defines: { POSED: 1 } });
  const strands = new Mesh(strandGeo, new RawShaderMaterial({
    ...additive, uniforms: U, vertexShader: withK(strandVert), fragmentShader: strandFrag, defines: posed ? { POSED: 1 } : {},
  }));
  strands.frustumCulled = false;
  strands.renderOrder = 3;

  /* bodies, backdrop and the one red light. Draw order: bodies 1, sky 2, strands 3, additive extras 3.5, glow 4 */
  const scene = new Scene();
  const skyU = { uLight: u(new Vector2()), uTime: U.uTime, uHeat: u(1), uAspect: U.uAspect, tNoise: u(noise), uWake: U.uWake };
  const bodies = createBodies(scene, { ...skyU, uHot: U.uHot, uEnvelope: U.uEnvelope, uDist: U.uDist, uWake: U.uWake, tStudio: u(studio) }, renderer);
  const dust = createDust({ uTime: U.uTime, uPx: U.uPx, uHot: U.uHot });
  const sky = new Mesh(new PlaneGeometry(2, 2, 64, 36), new RawShaderMaterial({
    glslVersion: GLSL3, vertexShader: skyVert, fragmentShader: skyFrag, uniforms: skyU, depthWrite: false,
  }));
  sky.frustumCulled = false; sky.renderOrder = 2; // after the bodies: hidden pixels are skipped
  const glowU = { uAt: u(new Vector3()), uSize: u(1), uPower: u(0) };
  const glow = new Mesh(new PlaneGeometry(2, 2), new RawShaderMaterial({
    ...additive, depthTest: false, vertexShader: glowVert, fragmentShader: glowFrag, uniforms: glowU,
  }));
  glow.frustumCulled = false; glow.renderOrder = 4;
  scene.add(sky, strands, dust.points, glow);

  /* size and quality */
  let W = 1, H = 1, dpr = 1, portrait = false, dirty = true, drawn = S;
  const limit = (tier) => Math.min(TIERS[tier].max, Math.sqrt(MAX_PIXELS / (W * H * dpr * dpr)));
  const quality = createQuality(gl, { tier: baseTier, scale: pinned('scale') ?? 1, limit, locked: query.has('tier') || query.has('scale') });

  function applyQuality() {
    const { tier, scale } = quality;
    post.setScale(scale);
    post.setQuality(TIERS[tier]);
    bodies.setTier(tier); dust.setTier(tier);
    U.uPx.value = dpr * scale * 0.82;
  }
  function resize() {
    dirty = false;
    W = canvas.clientWidth || innerWidth; H = canvas.clientHeight || innerHeight;
    dpr = Math.min(devicePixelRatio || 1, 2);
    const w = Math.round(W * dpr), h = Math.round(H * dpr);
    renderer.setPixelRatio(1);
    renderer.setSize(w, h, false);
    post.allocate(w, h, Math.max(limit(baseTier), quality.scale));
    portrait = W / H < 0.9;
    camera.aspect = skyU.uAspect.value = W / H;
    camera.updateProjectionMatrix();
    applyQuality();
  }
  W = canvas.clientWidth || innerWidth; H = canvas.clientHeight || innerHeight;
  // start near the size a weak GPU can hold, so the first seconds do not stutter
  if (!strong && !query.has('scale')) quality.scale = Math.min(1, Math.max(0.6, Math.round(Math.sqrt(1.25e6 / (W * H * Math.min(devicePixelRatio || 1, 2) ** 2)) * 20) / 20));

  /* state */
  let target = 0, progress = 0, time = 0, last = 0, raf = 0, running = false, pulseAt = -10;
  let open = 1, wantOpen = 1, intro = -1, first = true;
  const life = createLife({ wander: coarse });
  const pointer = new Vector2(), look = life.look, par = new Vector2();
  const e = new Euler(), mG = new Matrix4();
  // the form that leaves and the one that arrives; both are the same while the camera glides along one form
  const makeSide = (x) => ({ stop: null, pose: null, travel: 0, rot: new Matrix4(), pos: U[`uPos${x}`].value, at: U[`uAt${x}`].value, hot: U[`uHot${x}`].value });
  const sideA = makeSide('A'), sideB = makeSide('B');
  const meet = U.uSilk.value, hot = new Vector3(), aim = new Vector3(), eye = new Vector2();
  let speed = 0, dark = 0, leaping = false, lastTarget = 0, lean = 0, quietFor = 0;
  const state = { vis: 1, time: 0, dt: 0, travel: 0, shut: 0, pupil: 0, front: new Vector4(), way: 1, matrix: new Matrix4(), place: new Matrix4(), gaze: mG, hot: U.uHot.value };

  const turn = (out, pose, away) => {
    const s = pose.sway;
    e.set(
      pose.rot[0] + s * 0.4 * Math.sin(time * 0.31) - par.y * 0.10,
      pose.rot[1] + s * Math.sin(time * 0.37) + par.x * 0.16 + away * 0.5,
      pose.rot[2], pose.order ?? 'YXZ',
    );
    return out.makeRotationFromEuler(e);
  };
  /** Rotation, place of the origin (the anchor of the pose stands at `at`) and the hot point in the world. */
  function setSide(side, stop, pose, travel, away) {
    const { at } = side;
    side.stop = stop; side.pose = pose; side.travel = travel;
    turn(side.rot, pose, away);
    if (pose.anchor) side.pos.fromArray(pose.anchor).applyMatrix4(side.rot).negate().add(at); else side.pos.copy(at);
    side.hot.fromArray(pose.glow).applyMatrix4(pose.gaze ? mG : side.rot).add(pose.gaze ? at : side.pos);
  }

  function draw(dt) {
    const N = stops.length - 1;
    const i = Math.max(0, Math.min(N - 1, Math.floor(progress))), t = sat(progress - i), ease = smooth(0.12, 0.88, t);
    const from = stops[i], to = stops[Math.min(N, i + 1)];
    const same = from.form === to.form && !!from.module.poseAt;                // a glide along one form, no morph
    const A = same ? from.module.poseAt(from.travel + t) : from.pose, B = same ? A : to.pose;
    const m = same ? 0 : t, mid = Math.sin(Math.PI * m);                       // m: progress of the morph

    /* the eye opens on load, blinks now and then, shuts for the morph and at the end of the page */
    open += (wantOpen - open) * (1 - Math.exp(-dt * 2.6));
    life.update(dt, time, pointer);
    const shut = sat(Math.max(1 - open, life.shut, 1 - smooth(1.05, 1.85, intro)));
    // first seconds: lines draw themselves, the slit opens, the iris ignites
    const flash = Math.exp(-(((intro - 1.86) / 0.13) ** 2));
    U.uIntro.value = intro < 2.6 ? intro : 9;
    U.uWake.value.set(smooth(1.6, 1.86, intro) + 0.8 * flash, smooth(0.35, 1.3, intro));
    U.uPupil.value = state.pupil = life.pupil - 0.035 * flash;

    const soft = 1 - Math.exp(-dt * 3), still = 1 - Math.exp(-dt * 2);
    par.x += (pointer.x - par.x) * soft; par.y += (pointer.y - par.y) * soft;
    lean += ((coarse || !life.moved ? 0 : 1) - lean) * still;

    /* framing: every form stands where its pose wants it */
    const fit = Math.max(1, (portrait ? 1.36 : 1.95) / (TAN * camera.aspect * 5.2)), wide = Math.min(1.75, fit);
    const stand = (p, out) => {
      const h = p.dist * wide * TAN, w = h * camera.aspect;
      return portrait ? out.set(0, h * (p.side === 0 && p.up === 0 ? 0 : 0.42), 0) : out.set(Math.max(-2.3, Math.min(2.3, w * p.side)), h * p.up, 0);
    };
    stand(A, sideA.at); stand(B, sideB.at);
    const rest = mix(A.dist, B.dist, ease) * wide, halfH = rest * TAN, halfW = halfH * camera.aspect;

    /* gaze, relative to where the eye is on the screen */
    const seen = m < 0.5 ? sideA.at : sideB.at;
    const gx = Math.max(-0.52, Math.min(0.52, (look.x - seen.x / halfW) * 0.55)), gy = Math.max(-0.28, Math.min(0.34, (-look.y - seen.y / halfH) * 0.42));
    e.set(-gy, gx, 0, 'YXZ'); mG.makeRotationFromEuler(e);
    setSide(sideA, from, A, from.travel + (same ? t : 0), m);
    if (same) setSide(sideB, from, A, sideA.travel, 0); else setSide(sideB, to, B, to.travel, m - 1);

    /* one take: the red point of the old form glides to the middle between both, there it becomes that of the new one */
    meet.addVectors(sideA.hot, sideB.hot).multiplyScalar(0.5);
    if (m > 0) for (const [side, k] of [[sideA, smooth(0, 0.5, m)], [sideB, smooth(0, 0.5, 1 - m)]]) {
      hot.subVectors(meet, side.hot).multiplyScalar(k);
      side.hot.add(hot); side.pos.add(hot); side.at.add(hot);
    }
    const calm = !(A.glow[4] && B.glow[4]), dive = Math.sin(Math.PI * m) ** 2 * (calm ? 0.6 : 1);
    hot.copy(m < 0.5 ? sideA.hot : sideB.hot);
    aim.copy(hot).multiplyScalar(dive);
    const dist = rest * (1 - 0.45 * dive);
    camera.fov = FOV + 9 * dive;
    camera.position.set(aim.x + par.x * 0.32 + 0.07 * Math.sin(time * 0.21) * (1 - dive), aim.y - par.y * 0.20 + 0.045 * Math.sin(time * 0.29 + 1) * (1 - dive), aim.z + dist);
    const roll = (i % 2 ? -1 : 1) * 0.075 * dive;
    camera.up.set(Math.sin(roll), Math.cos(roll), 0);
    camera.lookAt(aim);
    // in the route everything 3.2 in front of the object is invisible (deepFade): cut it off, or it would hide the lines behind it
    const deep = Math.max(from.module.deep ? 1 - smooth(0, 0.3, m) : 0, to.module.deep ? smooth(0.7, 1, m) : 0);
    camera.near = mix(0.1, Math.max(0.1, camera.position.z - 3.2), deep);
    camera.updateProjectionMatrix();
    camera.updateMatrixWorld();
    // the front leaves the old hot point at once and has passed everything at .42; the new form grows from .58 on
    const reach = (1 + FRONT.width) / 0.42, frontA = m * reach, frontB = (m - 0.58) * reach;
    // the text of the old section is gone at .42, the next one comes from .59 on: until then the silk leaves its side alone
    const quiet = m < 0.5 ? 1 - smooth(0.36, 0.45, m) : smooth(0.57, 0.68, m), text = m < 0.5 ? A : B;
    if (portrait) U.uQuiet.value.set(0, text.side || text.up ? -1 : 0, 0.8 * quiet); else U.uQuiet.value.set(-Math.sign(text.side), 0, 0.8 * quiet);
    // where everything comes apart, one thin ring of refraction runs outwards
    const ring = sat((m - 0.36) / 0.3), force = Math.sin(Math.PI * ring) * (calm ? 0 : 0.011);
    U.uMouse.value.set(pointer.x, -pointer.y, lean * (1 - dive) * (intro > 2.4 ? 1 : 0), 280 / H);
    // the burst of dust: from the hot point of the old form, or when the iris ignites
    dust.uniforms.uFrom.value.copy(hot);
    dust.uniforms.uBurst.value = m > 0 ? (m < 0.5 ? m * 1.7 : 0.85 + (m - 0.5) * 0.3) : sat((intro - 1.8) / 2.4);
    dust.uniforms.uAir.value = smooth(0.4, 1.6, intro);
    hot.project(camera);
    const inside = smooth(1.15, 0.8, Math.abs(hot.x)) * smooth(1.15, 0.8, Math.abs(hot.y));
    post.uniforms.uRipple.value.set(hot.x * 0.5 + 0.5, hot.y * 0.5 + 0.5, ring * 1.15, force > 1e-4 ? force : 0);
    U.uCloth.value = i; U.uFrontA.value = frontA; U.uFrontB.value = Math.max(0, frontB);

    const lead = m < 0.5 ? sideA : sideB, route = sideA.stop.module.envelopeAt ? sideA : sideB;

    U.uGaze.value.setFromMatrix4(mG); U.uRotA.value.setFromMatrix4(sideA.rot); U.uRotB.value.setFromMatrix4(sideB.rot);
    U.tA.value = tex[from.form].open; U.tB.value = tex[to.form].open;
    U.tShut.value = tex[from.form].shut ?? tex[to.form].shut ?? anyLines;
    U.uLidsA.value = A.lids ? 1 : 0; U.uLidsB.value = B.lids ? 1 : 0;
    U.uDeepA.value = sideA.stop.module.deep ? 1 : 0; U.uDeepB.value = sideB.stop.module.deep ? 1 : 0;
    if (route.stop.module.envelopeAt) { const q = route.stop.module.envelopeAt(route.travel); U.uEnvelope.value.set(...q.position, q.open); }
    U.uT.value = m; U.uTime.value = time; U.uTravel.value = lead.travel; U.uBlink.value = shut; U.uDist.value = camera.position.z;
    U.uPulse.value = (time - pulseAt) / 1.5;
    post.uniforms.uExposure.value = (1 - dark) ** 2 * smooth(0, 0.3, intro) * (1 + 0.55 * flash);
    U.uDim.value = mix(A.dim ?? 1, B.dim ?? 1, ease);

    /* the one red light: it stands at the glow of the pose and lights bodies and strands */
    const L = lead.pose;
    const power = mix(A.glow[4], B.glow[4], ease) * (1 - 0.2 * dive) * (L.lids ? 1 - shut : 1) * U.uWake.value.x * (0.93 + 0.07 * Math.sin(time * 1.7));
    glowU.uAt.value.copy(lead.hot); glowU.uSize.value = mix(A.glow[3], B.glow[3], ease) * (1 - 0.72 * dive); glowU.uPower.value = power * 0.55;
    post.sun.set(hot.x * 0.5 + 0.5, hot.y * 0.5 + 0.5, inside * power * 0.9);
    glow.visible = power > 0.01;
    U.uHot.value.set(lead.hot.x, lead.hot.y, lead.hot.z, power * 2.4);
    eye.set(mix(sideA.at.x, sideB.at.x, ease) / halfW * camera.aspect, mix(sideA.at.y, sideB.at.y, ease) / halfH).multiplyScalar(1 - 0.8 * dive);
    skyU.uLight.value.copy(eye);
    skyU.uHeat.value = mix(A.heat, B.heat, ease);

    /* bodies dissolve out, then the next one condenses */
    bodies.hideAll();
    const show = ({ stop, rot, pos, travel, hot: point }, vis, front = 0, way = 1, late = FRONT.leave) => {
      state.front.set(point.x, point.y, point.z, front - late); state.way = way;
      state.time = time; state.dt = dt; state.travel = travel; state.shut = shut;
      state.place.makeTranslation(pos);
      state.matrix.multiplyMatrices(state.place, rot);
      bodies.show(stop.form, vis, state);
    };
    if (same) show(sideA, 1);
    else {
      show(sideA, 1 - smooth(0, 0.4, m), frontA);
      show(sideB, smooth(0.62, 0.995, m), frontB, -1, to.module.deep ? 0.3 : FRONT.arrive);
    }

    /* strands of a weaker tier fade away instead of popping */
    const wanted = count(quality.tier);
    drawn = Math.abs(wanted - drawn) < 4 ? wanted : drawn + (wanted - drawn) * (1 - Math.exp(-dt * 4));
    U.uCount.value = drawn >= S ? S + 40 : drawn;
    render();
  }

  function render() {
    const rows = Math.min(S, Math.ceil(drawn));
    strandGeo.setDrawRange(0, rows * (K - 1) * 6);
    renderer.info.reset();
    U.uViewProj.value.multiplyMatrices(camera.projectionMatrix, camera.matrixWorldInverse);
    if (posed) { poseTarget.viewport.set(0, 0, K, rows); drawPass(renderer, poseMat, poseTarget); }
    renderer.setRenderTarget(post.target);
    renderer.clear(false, true, false);         // bodies and sky cover every pixel, only depth needs it
    renderer.render(scene, camera);
    post.render();
  }

  /**
   * The scroll position goes through a critically damped spring, solved exactly, so it can neither overshoot nor stutter.
   * A long jump (a link in the menu) does not race through all forms: the picture goes dark, and comes back at the new place.
   */
  const LEAP = 1.7, OMEGA = 2 / 0.18;
  function follow(dt) {
    quietFor = Math.abs(target - lastTarget) < dt * 0.5 ? quietFor + dt : 0;
    lastTarget = target;
    if (Math.abs(target - progress) > LEAP) leaping = true;
    if (leaping) {
      dark = Math.min(1, dark + dt / 0.2);
      if (dark < 1 || quietFor < 0.1) return;     // wait in the dark until the page stands still
      progress = target; speed = 0; leaping = false;
      return;
    }
    dark = Math.max(0, dark - dt / 0.5);
    const gap = progress - target, k = speed + OMEGA * gap, fall = Math.exp(-OMEGA * dt);
    progress = target + (gap + k * dt) * fall;
    speed = (speed - OMEGA * k * dt) * fall;
    if (Math.abs(progress - target) < 0.0003 && Math.abs(speed) < 0.002) { progress = target; speed = 0; }
  }

  /* loop */
  let settle = 0;
  function frame(now) {
    if (!running) return;
    raf = requestAnimationFrame(frame);
    if (dirty) resize();
    const raw = (now - last) / 1000; last = now;
    const dt = Math.min(0.05, Math.max(0, raw));
    time += dt;
    follow(dt);
    if (first) { first = false; intro = progress > 0.5 ? 9 : 0; if (intro) dark = 1; onReady?.(); }
    else if (intro < 9) intro += dt * (target > 0.01 ? 7 : 1);      // scrolling runs through the rest at once
    quality.begin();
    draw(dt);
    quality.end();
    if ((settle += dt) < 1.2) { quality.reset(); return; }
    if (quality.frame(raw, Math.abs(progress - Math.round(progress)) > 0.004)) applyQuality();
  }
  const start = () => { if (running || document.hidden || gl.isContextLost()) return; running = true; last = performance.now(); settle = Math.min(settle, 0.8); raf = requestAnimationFrame(frame); };
  const stop = () => { running = false; cancelAnimationFrame(raf); };

  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
  if (coarse) addEventListener('pointerdown', (ev) => life.glance((ev.clientX / innerWidth) * 2 - 1, (ev.clientY / innerHeight) * 2 - 1), { passive: true });
  addEventListener('resize', () => { dirty = true; });
  canvas.addEventListener('webglcontextlost', (ev) => { ev.preventDefault(); stop(); document.documentElement.classList.add('no-gl'); });
  canvas.addEventListener('webglcontextrestored', () => {
    noise.userData.rebake(); studio.userData.rebake(); bodies.rebake(); post.restore(); quality.restore();
    document.documentElement.classList.remove('no-gl');
    dirty = true; start();
  });

  // Compile everything and draw it once into the real targets before the first visible frame,
  // so no morph stutters on a new shader.
  resize();
  camera.position.set(0, 0, 5); camera.updateMatrixWorld();
  await bodies.warm(async () => { await renderer.compileAsync(scene, camera); render(); });
  post.warm();
  start();

  return {
    setProgress(p, jump) { target = p; if (jump) { progress = lastTarget = p; speed = 0; } },
    setOpen(x) { wantOpen = x; },
    setPointer(x, y) { life.move(x - pointer.x, y - pointer.y); pointer.set(x, y); },
    pulse() { pulseAt = time; },
    resume: start,
    /** Look at a point for a moment, as after a tap. */
    glance(x, y) { life.glance(x, y); },
    get stats() {
      const { tier, scale, gpu, refresh, timed } = quality;
      return { tier, scale, share: drawn / S, strands: Math.round(drawn), dpr, format: post.format, posed, timed, gpu, refresh, progress, intro, W, H, info: renderer.info.render };
    },
    /** One deterministic picture: stops the loop, full scale and the tier of this computer unless ?tier / ?scale pin them. */
    force(p, seconds = 6) {
      stop();
      quality.tier = baseTier; quality.scale = pinned('scale') ?? 1; drawn = count(baseTier);
      if (dirty) resize(); else applyQuality();
      progress = target = lastTarget = p; speed = dark = 0; leaping = false; time = seconds; intro = p < 0.5 ? seconds : 9; first = false; open = wantOpen; life.freeze(pointer);
      draw(0.016); draw(0.5);
    },
  };
}
