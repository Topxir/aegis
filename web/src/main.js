const root = document.documentElement;
const sections = [...document.querySelectorAll('[data-form]')];
const copies = sections.map((s) => s.querySelector(':scope > .pin > .copy'));
const path = document.getElementById('path');
const rail = path.querySelector('.rail');
const first = sections.findIndex((s) => s.dataset.form === 'route1');
let boxes = [], vh = 1, scene = null;

// Screenshots: each next picture uncovers bottom-up while the border between two texts crosses the screen.
const app = document.getElementById('app');
const says = [...app.querySelectorAll('.say')], shots = [...app.querySelectorAll('.shot')];
let sayTops = [], cuts = [];
app.classList.add('live');
function wipe(y) {
  let on = 0;
  for (let i = 1; i < shots.length; i++) {
    const w = sat((vh * 0.66 - (sayTops[i] - y)) / (vh * 0.32));
    if (w >= 0.5) on = i;
    const cut = `${((1 - w) * 100).toFixed(2)}%`;
    if (cut === cuts[i]) continue;
    shots[i].style.setProperty('--w', (cuts[i] = cut));
    shots[i].classList.toggle('wiping', w > 0 && w < 1);
  }
  says.forEach((s, i) => s.classList.toggle('on', i === on));
}
new IntersectionObserver(([e], o) => {
  if (!e.isIntersecting) return;
  o.disconnect();
  shots.forEach((s) => { const img = s.querySelector('img'); img.loading = 'eager'; img.decode().catch(() => {}); });
}, { rootMargin: '100% 0px' }).observe(app);

const measure = () => {
  vh = innerHeight;
  boxes = sections.map((s) => { const r = s.getBoundingClientRect(); return { top: r.top + scrollY, h: r.height }; });
  sayTops = says.map((s) => s.getBoundingClientRect().top + scrollY);
};
const sat = (x) => Math.min(1, Math.max(0, x));

// Whole numbers while a section is pinned, the fraction while the next one slides in.
function progress(y) {
  let i = 0;
  while (i < boxes.length - 1 && y >= boxes[i + 1].top) i++;
  if (i === boxes.length - 1) return i;
  return i + sat((y - (boxes[i + 1].top - vh)) / vh);
}
function onScroll(jump) {
  const y = scrollY, p = progress(y);
  wipe(y);
  copies.forEach((c, i) => {
    if (!c) return;
    const d = p - i;                         // -1 arriving .. 0 here .. 1 gone
    const last = i === copies.length - 1;
    const o = d < 0 ? sat(1 + (d + 0.02) * 2.6) : last ? 1 : sat(1 - d * 2.4);
    c.style.setProperty('--o', o.toFixed(3));
    c.style.setProperty('--y', `${(d < 0 ? 40 * (1 - o) : -30 * (1 - o)).toFixed(1)}px`);
    if (d > -0.4) sections[i].classList.add('in');
    else if (d < -0.9) sections[i].classList.remove('in');
  });
  const travel = Math.min(3, Math.max(0, p - first));
  path.style.setProperty('--travel', travel.toFixed(3));
  rail.dataset.step = Math.round(travel);
  scene?.setProgress(p, jump === true);
  const end = boxes.at(-1), bottom = root.scrollHeight - vh;
  scene?.setOpen(p > sections.length - 1.02 && y > Math.min(bottom - 4, end.top + (end.h - vh) * 0.55) ? 0 : 1);
}

/* Titles are cut into the lines the browser made of them, so each can rise on its own. */
const titles = [...document.querySelectorAll('.t')].map((el) => ({ el, html: el.innerHTML }));
let splitAt = 0;
function split() {
  splitAt = innerWidth;
  for (const { el, html } of titles) {
    el.innerHTML = html.replace(/<br[^>]*>|[^ \n<]+/g, (m) => (m.startsWith('<br') ? m : `<i>${m}</i>`));
    const lines = [];
    let top = null;
    for (const word of el.querySelectorAll('i')) {
      if (word.offsetTop !== top) { top = word.offsetTop; lines.push([]); }
      lines.at(-1).push(word.textContent);
    }
    el.replaceChildren(...lines.map((words, i) => {
      const line = document.createElement('span'), inner = document.createElement('span');
      line.className = 'ln';
      line.style.setProperty('--l', i);
      inner.textContent = `${words.join(' ')} `;
      line.append(inner);
      return line;
    }));
    el.classList.add('split');
  }
}

const seen = new IntersectionObserver((entries) => entries.forEach((e) => {
  if (!e.isIntersecting) return;
  e.target.classList.add(e.target.matches('.t') ? 'in' : 'seen');
  seen.unobserve(e.target);
}), { rootMargin: '0px 0px -12% 0px' });
document.querySelectorAll('[data-reveal], .flat .t').forEach((el) => seen.observe(el));

addEventListener('scroll', onScroll, { passive: true });
addEventListener('resize', () => { if (splitAt && innerWidth !== splitAt) split(); measure(); onScroll(); });
addEventListener('load', () => { measure(); onScroll(true); });
document.fonts.ready.then(() => {
  split(); measure();
  requestAnimationFrame(() => requestAnimationFrame(() => onScroll()));   // lines start hidden, then rise
});
addEventListener('pointermove', (e) => scene?.setPointer((e.clientX / innerWidth) * 2 - 1, (e.clientY / innerHeight) * 2 - 1), { passive: true });

// The visitor's own platform gets the filled button.
if (/android/i.test(navigator.userAgent)) document.querySelectorAll('.actions').forEach((a) => {
  const [win, apk] = a.children;
  win.classList.remove('btn-main'); apk.classList.add('btn-main'); a.prepend(apk);
});

measure();

// Text first, three.js after it.
(async () => {
  try {
    const { createScene } = await import('./gl/scene.js');
    scene = await createScene(document.getElementById('gl'), sections.map((s) => s.dataset.form), { onReady: () => root.classList.add('gl-on') });
    measure(); onScroll(true);
    if (new URLSearchParams(location.search).has('debug')) window.__aegis = scene;
  } catch (err) {
    console.warn('3D is off:', err.message);
    root.classList.add('no-gl');
  }
  // The moving engravings come last, once the scene has shown its first picture.
  requestAnimationFrame(() => requestAnimationFrame(() => import('./ui/figures.js').then((m) => m.startFigures()).catch((err) => console.warn('Figures are off:', err.message))));
})();
