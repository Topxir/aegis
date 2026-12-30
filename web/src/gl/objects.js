// The solid bodies of all forms: builds them from the form modules, shows and hides them.
// How to write body(kit): see the comment in materials.js.
import { Mesh, Vector4 } from 'three';
import { bake } from './bake.js';
import { bodyMaterial, LOOKS } from './materials.js';
import { FORMS } from './forms/index.js';

/** `shared`: the uniforms every body reads { uTime, uHot, uEnvelope, uDist, tNoise, tStudio } and those of the backdrop. */
export function createBodies(scene, shared, renderer) {
  const forms = {}, all = [], baked = [];
  let tier = 0;
  for (const [name, form] of Object.entries(FORMS)) {
    if (!form.body) continue;
    const uniforms = { ...shared, uVis: { value: 1 }, uTravel: { value: 0 }, uFront: { value: new Vector4() }, uWay: { value: 1 } };
    const material = (options) => bodyMaterial({ fog: !!form.deep, ...options }, uniforms);
    const kit = {
      uniforms, material, looks: LOOKS,
      bake(options) { const t = bake(renderer, options); baked.push(t); return t; },
      mesh(geometry, look, { order, minTier = 0 } = {}) {
        const mat = look?.isMaterial ? look : material(look), m = new Mesh(geometry, mat);
        m.renderOrder = order ?? (mat.userData.additive ? 3.5 : 1);
        m.userData.minTier = minTier;
        return m;
      },
    };
    const body = form.body(kit);
    for (const m of body.meshes) {
      m.matrixAutoUpdate = false; m.frustumCulled = false; m.visible = false;
      scene.add(m); all.push(m);
    }
    forms[name] = { ...body, uniforms };
  }

  return {
    meshes: all,
    rebake() { for (const t of baked) t.userData.rebake?.(); },
    has: (name) => name in forms,
    hideAll() { for (const m of all) m.visible = false; },
    show(name, vis, state) {
      const body = forms[name];
      if (!body || vis <= 0.001) return;
      body.uniforms.uVis.value = state.vis = vis;
      body.uniforms.uTravel.value = state.travel;
      body.uniforms.uFront.value.copy(state.front);
      body.uniforms.uWay.value = state.way;
      for (const m of body.meshes) {
        m.visible = tier >= m.userData.minTier;
        const { rest, dissolve } = m.material.userData;
        if (rest) m.material = vis > 0.999 ? rest : dissolve;
        m.matrix.copy(state.matrix);
      }
      body.update?.(state);
      for (const m of body.meshes) m.matrixWorldNeedsUpdate = true;
    },
    setTier(t) { tier = t; for (const b of Object.values(forms)) b.setTier?.(t); },
    /** Awaits draw() with every body visible, once per material variant: compiles all programs. */
    async warm(draw) {
      for (const kind of ['rest', 'dissolve']) {
        for (const m of all) { m.visible = true; m.matrix.identity(); m.matrixWorldNeedsUpdate = true; m.material = m.material.userData[kind] ?? m.material; }
        await draw();
      }
      this.hideAll();
    },
  };
}
