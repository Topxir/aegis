// Keeps the frame rate: measures the GPU time of whole frames and picks the scene scale, then the tier.
const STEP = 0.05, MIN = 0.55;
const median = (a) => [...a].sort((x, y) => x - y)[a.length >> 1];
const snap = (x) => Math.round(x * 20) / 20;

function gpuTimer(gl) {
  const ext = gl.getExtension('EXT_disjoint_timer_query_webgl2');
  if (!ext) return null;
  const free = Array.from({ length: 4 }, () => gl.createQuery()), wait = [];
  let open = null;
  return {
    begin() { open = free.pop() ?? null; if (open) gl.beginQuery(ext.TIME_ELAPSED_EXT, open); },
    end() { if (open) { gl.endQuery(ext.TIME_ELAPSED_EXT); wait.push(open); open = null; } },
    read(out) {
      const broken = wait.length && gl.getParameter(ext.GPU_DISJOINT_EXT);
      while (wait.length && gl.getQueryParameter(wait[0], gl.QUERY_RESULT_AVAILABLE)) {
        const q = wait.shift(), ms = gl.getQueryParameter(q, gl.QUERY_RESULT) / 1e6;
        if (!broken && ms > 0) out.push(ms);
        free.push(q);
      }
    },
  };
}

/** limit(tier) is the largest scale of a tier. `locked` keeps tier and scale as they are. */
export function createQuality(gl, { tier, scale, limit, locked }) {
  const top = tier, gaps = [];
  let timer = gpuTimer(gl), times = [], n = 0, late = 0, span = 0, calm = 0, bad = 0, patience = 3, sinceUp = 1e9, refresh = 16.7;
  const q = {
    tier, scale, gpu: 0,
    get refresh() { return refresh; },
    get timed() { return !!timer; },
    begin() { timer?.begin(); },
    end() { timer?.end(); },
    restore() { timer = gpuTimer(gl); this.reset(); },
    reset() { times = []; n = late = span = 0; },
    /** Once per frame, seconds since the last one; busy = a morph is running. True when scale or tier changed. */
    frame(gap, busy) {
      timer?.read(times);
      if (gap > 0.25) { this.reset(); return false; }
      const ms = gap * 1000;
      gaps.push(ms); if (gaps.length > 60) gaps.shift();
      n++; span += gap; sinceUp += gap; if (ms > refresh * 1.5) late++;
      if (span < 0.5 || n < 8 || (timer && times.length < 5)) return false;
      refresh = Math.min(16.7, Math.max(4.1, [...gaps].sort((a, b) => a - b)[Math.floor(gaps.length * 0.2)]));
      const beat = median(gaps.slice(-n)), load = timer ? median(times) : beat > refresh * 1.3 ? beat * 0.9 : refresh * 0.6;
      const goal = refresh * 0.75, lateShare = late / n, passed = span;
      q.gpu = load;
      this.reset();
      if (locked) return false;
      // A GPU that clocks down when it is idle looks busy; so a high load alone counts only when frames come late.
      const over = load > refresh * 0.95, slow = !busy && load > goal * 1.04 && lateShare > 0.08;
      bad = over || slow ? bad + 1 : 0;
      if (over || slow) calm = 0;
      if (over || bad > 1) {                    // one slow half second may be the page, not the scene
        bad = 0;
        if (sinceUp < 10) patience = Math.min(60, patience * 2);
        sinceUp = 1e9;
        const want = snap(Math.min(q.scale - STEP, q.scale * Math.max(0.75, Math.sqrt(goal / load))));
        // below .75 blur shows more than missing strands do
        if (want < 0.745 && q.tier > 0 && !busy) { q.tier--; q.scale = Math.min(q.scale, 0.75); return true; }
        const low = q.tier > 0 ? 0.7 : MIN;     // the tier itself changes only between two morphs
        if (q.scale <= low) return false;
        q.scale = Math.max(low, want);
        return true;
      }
      if (busy) return false;
      const max = limit(q.tier), next = Math.min(max, snap(q.scale + STEP)), grows = next > q.scale + 0.001;
      const fits = lateShare < 0.05 && (grows ? load * (next / q.scale) ** 2 < goal * 0.96 : q.tier < top && load < goal * 0.7);
      calm = fits ? calm + passed : 0;
      if (calm < patience) return false;
      calm = 0; sinceUp = 0;
      if (grows) q.scale = next; else q.tier++;
      return true;
    },
  };
  return q;
}
