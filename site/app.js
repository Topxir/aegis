(() => {
  "use strict";

  const root = document.documentElement;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  const morph = document.querySelector(".morph");
  const frameSection = document.querySelector(".frame-section");
  const progress = document.querySelector(".progress");

  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

  // Rotating queue IDs - simulates new frames arriving at the relay
  const queueIds = [
    "7f3a&#8230;c1", "9c02&#8230;4d", "b8e0&#8230;a9", "330f&#8230;6b",
    "a91c&#8230;2a", "e2d8&#8230;f7", "55de&#8230;03", "4d11&#8230;7f"
  ];
  let queueIndex = 0;
  const queueEl = document.getElementById("queue-id");

  function rotateQueue() {
    if (!queueEl || reduce.matches) return;
    queueIndex = (queueIndex + 1) % queueIds.length;
    queueEl.style.opacity = "0";
    setTimeout(() => {
      queueEl.innerHTML = queueIds[queueIndex];
      queueEl.style.opacity = "1";
    }, 200);
  }

  setInterval(rotateQueue, 4200);

  function revealAll() {
    document.querySelectorAll(".reveal").forEach((el) => el.classList.add("in"));
    document.querySelectorAll("section[id]").forEach((el) => el.classList.add("in-view"));
  }

  function setupReveal() {
    const items = document.querySelectorAll(".reveal");
    if (!items.length) return;

    if (reduce.matches || !("IntersectionObserver" in window)) {
      revealAll();
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("in");
          observer.unobserve(entry.target);
        });
      },
      { rootMargin: "0px 0px -12% 0px", threshold: 0.12 }
    );

    items.forEach((el) => observer.observe(el));

    // Section in-view for the sweep line
    const sections = document.querySelectorAll("section[id]");
    const secObserver = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("in-view");
          } else {
            entry.target.classList.remove("in-view");
          }
        });
      },
      { rootMargin: "0px 0px -20% 0px", threshold: 0.05 }
    );
    sections.forEach((el) => secObserver.observe(el));
  }

  function setProgress() {
    const max = document.documentElement.scrollHeight - window.innerHeight;
    const value = max > 0 ? clamp(window.scrollY / max, 0, 1) : 0;
    root.style.setProperty("--scroll", value.toFixed(4));
  }

  function setMorph() {
    if (!morph) return;

    if (reduce.matches || window.innerWidth <= 960) {
      morph.style.setProperty("--p", "1");
      return;
    }

    if (!frameSection) return;

    const rect = frameSection.getBoundingClientRect();
    const distance = frameSection.offsetHeight - window.innerHeight;
    const raw = distance > 0 ? -rect.top / distance : 1;
    const local = clamp((raw - 0.08) / 0.72, 0, 1);
    const eased = local * local * (3 - 2 * local);
    const current = Number(morph.style.getPropertyValue("--p") || 0);

    if (Math.abs(current - eased) > 0.002) {
      morph.style.setProperty("--p", eased.toFixed(3));
    }
  }

  let ticking = false;

  function onScroll() {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => {
      setProgress();
      setMorph();
      ticking = false;
    });
  }

  function setupCopy() {
    document.querySelectorAll(".copy").forEach((button) => {
      button.addEventListener("click", async () => {
        const text = button.dataset.copy || "";
        let ok = false;

        try {
          await navigator.clipboard.writeText(text);
          ok = true;
        } catch {
          const area = document.createElement("textarea");
          area.value = text;
          area.setAttribute("readonly", "");
          area.style.position = "fixed";
          area.style.opacity = "0";
          document.body.appendChild(area);
          area.select();
          ok = document.execCommand("copy");
          area.remove();
        }

        if (!ok) return;
        button.textContent = "copied";
        button.classList.add("ok");
        window.setTimeout(() => {
          button.textContent = "copy";
          button.classList.remove("ok");
        }, 1600);
      });
    });
  }

  // Magnetic hover on spec pills
  if (!reduce.matches) {
    document.querySelectorAll(".specs li").forEach((li) => {
      li.addEventListener("mousemove", (e) => {
        const rect = li.getBoundingClientRect();
        li.style.setProperty("--mx", `${e.clientX - rect.left}px`);
        li.style.setProperty("--my", `${e.clientY - rect.top}px`);
      });
    });
  }

  // Subtle hover parallax on the relay stage
  const relayStage = document.querySelector(".relay-stage");
  if (relayStage && !reduce.matches) {
    relayStage.addEventListener("mousemove", (e) => {
      const rect = relayStage.getBoundingClientRect();
      const x = (e.clientX - rect.left) / rect.width - 0.5;
      const y = (e.clientY - rect.top) / rect.height - 0.5;
      const capsule = relayStage.querySelector(".capsule");
      const core = relayStage.querySelector(".core");
      if (capsule) {
        capsule.style.transform = `translate(calc(-50% + ${x * 8}px), calc(-50% + ${y * 4}px))`;
      }
      if (core) {
        core.style.transform = `translate(calc(-50% + ${x * 4}px), calc(-50% + ${y * 2}px))`;
      }
    });
    relayStage.addEventListener("mouseleave", () => {
      const capsule = relayStage.querySelector(".capsule");
      const core = relayStage.querySelector(".core");
      if (capsule) capsule.style.transform = "";
      if (core) core.style.transform = "";
    });
  }

  function onMotionChange() {
    if (reduce.matches) {
      revealAll();
      setMorph();
      document.querySelectorAll("section[id]").forEach((el) => el.classList.add("in-view"));
    }
  }

  setupReveal();
  setupCopy();
  setProgress();
  setMorph();

  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll);
  reduce.addEventListener?.("change", onMotionChange);

  if (progress) {
    root.classList.add("has-progress");
  }
})();