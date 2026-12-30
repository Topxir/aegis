// What the eye does by itself: quick small jumps of the gaze with calm fixations between them, blinks, a breathing pupil.
import { Vector2 } from 'three';

const between = (a, b) => a + (b - a) * Math.random();

/** `wander`: no pointer to follow (touch), the gaze finds its own targets. */
export function createLife({ wander }) {
  const look = new Vector2(), fix = new Vector2(), goal = new Vector2(), idle = new Vector2();
  let hold = 0.5, tremor = 1, rest = 0, busy = 0, blinkAt = 3.6, twice = false, frozen = false;
  const life = {
    look, pupil: 0, shut: 0, moved: false,
    move(dx, dy) { this.moved = true; busy = Math.min(1, busy + Math.hypot(dx, dy) * 1.2); },
    glance(x, y) { idle.set(x, y); rest = 2.2; hold = 0; },
    /** For single pictures: looks straight at the pointer, no blink. */
    freeze(pointer) { look.copy(pointer); frozen = true; this.shut = this.pupil = 0; },
    update(dt, time, pointer) {
      if (frozen) return;
      if (wander && (rest -= dt) < 0) { idle.set(between(-0.7, 0.7), between(-0.45, 0.45)); rest = between(1.1, 3.4); }
      goal.copy(wander ? idle : pointer);
      hold -= dt; tremor -= dt;
      const off = goal.distanceTo(fix);
      if (hold < 0 && off > 0.07) {                // a jump; it lands near the target, not on it
        fix.set(goal.x + between(-0.03, 0.03), goal.y + between(-0.025, 0.025));
        hold = between(0.14, 0.34); tremor = between(0.6, 1.5);
      } else if (tremor < 0) {                     // a tiny correction every second or so
        fix.set(goal.x + between(-0.035, 0.035), goal.y + between(-0.03, 0.03));
        tremor = between(0.6, 1.7);
      }
      look.lerp(fix, 1 - Math.exp(-dt * 38));

      busy *= Math.exp(-dt * 1.6);
      this.pupil += (0.007 * Math.sin(time * 0.9) + 0.004 * Math.sin(time * 2.3 + 1) - 0.034 * busy - this.pupil) * (1 - Math.exp(-dt * 5));

      const b = time - blinkAt;                    // shut in .08 s, open again in .2 s
      this.shut = b < 0 ? 0 : b < 0.08 ? (b / 0.08) ** 2 : b < 0.11 ? 1 : b < 0.33 ? (1 - (b - 0.11) / 0.22) ** 1.7 : 0;
      if (b > 0.33) { twice = !twice && Math.random() < 0.16; blinkAt = time + (twice ? 0.09 : 1.9 + 6 * Math.random() ** 1.6); }
    },
  };
  return life;
}
