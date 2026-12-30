/*
  The registry of forms. A form module exports { pose | poses, lines, linesShut?, body?, poseAt?, envelopeAt? }:
    pose    { rot, sway, side, up, dist, glow: [x, y, z, size, power], heat, dim?, anchor?: [x, y, z], order?, gaze?, lids? }
            anchor  the object-space point that stands at (side, up); default the origin;  order  of rot, default 'YXZ'
            gaze    the glow follows the look of the eye        lids  the form blinks: lines() blend to linesShut()
    poses   instead of `pose` when several stops share the form: { route1: pose, route2: pose, ... }
    poseAt(travel) -> pose        the camera glides between those stops without a morph; travel 0..n
    lines() -> [objectParts, fieldParts, seed] or { object, field, seed }   see pack.js
    body(kit) -> { meshes, update?, setTier? }                              see materials.js
    envelopeAt(travel) -> { position, quaternion, scale, open }             only the route
  `deep: true` (set below) is for the long route: strands and bodies fade far away and close to the lens, the rope makes way.
*/
import { Euler, Matrix4 } from 'three';
import * as legacy from './legacy.js';
import { comb, packForm } from './pack.js';
import * as eye from './eye.js';
import * as envelope from './envelope.js';
import * as key from './key.js';
import * as onion from './onion.js';
import * as print from './print.js';
import * as route from './route.js';
import * as shield from './shield.js';

export { lit } from './pack.js';

const modules = { eye, shield, key, envelope, onion, print, route: { ...route, deep: true } };

export const FORMS = { ...legacy.forms };
for (const [name, m] of Object.entries(modules)) FORMS[name] = m;

/** A name from the page -> its form, pose and position 0..n on the way through a form with several stops. */
export function resolveStop(name) {
  for (const [form, m] of Object.entries(FORMS)) {
    const i = m.poses ? Object.keys(m.poses).indexOf(name) : -1;
    // a glide has the last word about its own stops, so nothing jumps where it begins and ends
    if (i >= 0) return { name, form, module: m, pose: m.poseAt?.(i) ?? m.poses[name], travel: i };
    if (form === name && m.pose) return { name, form, module: m, pose: m.pose, travel: 0 };
  }
  throw new Error(`unknown form "${name}"`);
}

/** Point data (K x S x 4 floats) of the given forms: { form: { open, shut? } }. */
export function buildLines(names, S) {
  return Object.fromEntries(names.map((name) => {
    const m = FORMS[name];
    const pose = m.pose ?? Object.values(m.poses)[0], packed = [packForm(m.lines(), S)];
    if (m.linesShut) packed.push(packForm(m.linesShut(), S));
    const [open, shut] = comb(packed, S, new Matrix4().makeRotationFromEuler(new Euler(...pose.rot, pose.order ?? 'YXZ')));
    return [name, { open, shut }];
  }));
}
