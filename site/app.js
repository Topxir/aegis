(() => {
  "use strict";

  const root = document.documentElement;
  const header = document.querySelector(".top");
  const copyButtons = document.querySelectorAll(".copy");

  const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

  /* ===== Scroll progress and header ===== */

  function setProgress() {
    const max = document.documentElement.scrollHeight - window.innerHeight;
    const value = max > 0 ? clamp(window.scrollY / max, 0, 1) : 0;
    root.style.setProperty("--scroll", value.toFixed(4));
    header?.classList.toggle("is-scrolled", window.scrollY > 12);
  }

  let ticking = false;

  function onScroll() {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => {
      setProgress();
      ticking = false;
    });
  }

  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll);
  setProgress();

  /* ===== Copy buttons ===== */

  copyButtons.forEach((button) => {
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

  /* ===== Active navigation ===== */

  function setupNav() {
    const links = Array.from(document.querySelectorAll(".top nav a[href^='#']"));
    if (!links.length || !("IntersectionObserver" in window)) return;

    const map = new Map();
    links.forEach((link) => {
      const target = document.querySelector(link.getAttribute("href"));
      if (target) map.set(target, link);
    });

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          links.forEach((link) => link.removeAttribute("aria-current"));
          const link = map.get(entry.target);
          if (link) link.setAttribute("aria-current", "true");
        });
      },
      { rootMargin: "-42% 0px -52% 0px" }
    );

    map.forEach((_, target) => observer.observe(target));
  }

  setupNav();

  /* ===== Interactive messenger demo ===== */

  const shell = document.querySelector(".demo-shell");
  if (!shell) return;

  const tabApp = document.querySelector("#tab-app");
  const tabRelay = document.querySelector("#tab-relay");
  const paneApp = document.querySelector("#pane-app");
  const paneRelay = document.querySelector("#pane-relay");
  const railList = document.querySelector("#rail-list");
  const railEmpty = document.querySelector("#rail-empty");
  const search = document.querySelector("#demo-search");
  const thread = document.querySelector("#thread");
  const threadInner = document.querySelector("#thread-inner");
  const chatName = document.querySelector("#chat-name");
  const chatSafety = document.querySelector("#chat-safety");
  const chatAvatar = document.querySelector("#chat-avatar");
  const chatPanel = document.querySelector(".demo-chat");
  const composer = document.querySelector("#composer");
  const input = document.querySelector("#composer-input");
  const send = document.querySelector("#send");
  const status = document.querySelector("#demo-status");
  const relayList = document.querySelector("#relay-list");
  const relayCount = document.querySelector("#relay-count");
  const relayKicker = document.querySelector("#relay-kicker");
  const frameId = document.querySelector("#frame-id");
  const frameSize = document.querySelector("#frame-size");
  const frameSizeTop = document.querySelector("#frame-size-top");
  const byteGrid = document.querySelector("#byte-grid");

  const CHATS = {
    mira: {
      name: "mira",
      composer: "mira",
      safety: "7f3a 9c02",
      seed: 91,
      unread: 0,
      typing: false,
      pending: false,
      replyIndex: 0,
      messages: [
        { dir: "in", text: "the old place is burned.", time: "20:41" },
        { dir: "out", text: "north bench. 9pm.", time: "20:44" },
        { dir: "in", text: "usual place, 9pm?", time: "20:58" },
        { dir: "out", text: "on my way", time: "21:04" },
        { dir: "in", text: "bring the small package", time: "21:06" },
      ],
      replies: [
        "under the clock. same table.",
        "come alone. the back door is open.",
        "good. burn the paper when you are done.",
      ],
    },
    jonas: {
      name: "jonas",
      composer: "jonas",
      safety: "b214 6e70",
      seed: 47,
      unread: 0,
      typing: false,
      pending: false,
      replyIndex: 0,
      messages: [
        { dir: "in", text: "sent a photo", time: "19:31" },
        { dir: "out", text: "got it. metadata?", time: "19:38" },
        { dir: "in", text: "stripped before it left the phone.", time: "19:42" },
      ],
      replies: [
        "the original is already gone.",
        "check the hash when you get home.",
        "this line is slower than the postcard.",
      ],
    },
    field: {
      name: "field / group",
      composer: "group",
      safety: "c07e 2a19",
      seed: 203,
      unread: 3,
      typing: false,
      pending: false,
      replyIndex: 0,
      messages: [
        { dir: "in", who: "nadia", text: "two more joined. keys rotated.", time: "17:55" },
        { dir: "out", text: "good. nobody uses the old chain.", time: "18:02" },
        { dir: "in", who: "oren", text: "keep the channel quiet until friday.", time: "18:10" },
      ],
      replies: [
        { who: "nadia", text: "received. updating the map." },
        { who: "oren", text: "the old key is gone." },
        { who: "nadia", text: "friday. same place." },
      ],
    },
  };

  let openChat = "mira";

  /* ===== Identicons ===== */

  const patterns = new Map();

  function pattern(seed) {
    if (patterns.has(seed)) return patterns.get(seed);
    let state = seed >>> 0;
    const bits = [];
    for (let y = 0; y < 5; y += 1) {
      for (let x = 0; x < 3; x += 1) {
        state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
        const on = ((state >>> 16) % 100) < 46;
        bits[y * 5 + x] = on;
        bits[y * 5 + (4 - x)] = on;
      }
    }
    patterns.set(seed, bits);
    return bits;
  }

  function identicon(seed) {
    const bits = pattern(seed);
    const grid = document.createElement("span");
    grid.className = "ident";
    grid.setAttribute("aria-hidden", "true");
    for (let i = 0; i < 25; i += 1) {
      const cell = document.createElement("i");
      if (bits[i]) cell.className = "on";
      grid.appendChild(cell);
    }
    return grid;
  }

  function paintAvatar(element, seed) {
    if (!element) return;
    element.textContent = "";
    element.appendChild(identicon(seed));
  }

  document.querySelectorAll(".avatar[data-seed]").forEach((avatar) => {
    paintAvatar(avatar, Number(avatar.dataset.seed));
  });

  /* ===== Frames ===== */

  const frames = [];
  let frameSeq = 0;
  let selectedFrame = 0;

  function frameSizeFor(length) {
    if (length < 24) return 256;
    if (length < 90) return 512;
    return 1024;
  }

  function addFrame(size, time) {
    const bucket = size || 512;
    frameSeq += 1;
    frames.unshift({
      id: "0x" + frameSeq.toString(16).padStart(2, "0"),
      size: bucket,
      time: time || nowTime(),
      seed: 1000 + frameSeq * 137 + bucket,
    });
    selectedFrame = 0;
    renderRelay();
  }

  addFrame(512, "20:41");
  addFrame(256, "20:44");
  addFrame(256, "20:58");
  addFrame(512, "21:04");
  addFrame(256, "21:06");

  /* ===== Helpers ===== */

  // The scripted thread ends at 21:06; the demo clock picks up from there so sent
  // messages never appear to predate the conversation above them.
  let demoClock = 21 * 60 + 8;

  function nowTime() {
    const h = Math.floor(demoClock / 60) % 24;
    const m = demoClock % 60;
    demoClock += 1;
    return String(h).padStart(2, "0") + ":" + String(m).padStart(2, "0");
  }

  function announce(text) {
    if (!status) return;
    status.textContent = "";
    window.setTimeout(() => {
      status.textContent = text;
    }, 40);
  }

  function lastMessage(chat) {
    return chat.messages[chat.messages.length - 1];
  }

  function timeOf(chat) {
    const message = lastMessage(chat);
    return message ? message.time : "";
  }

  function previewOf(chat) {
    if (chat.typing) return "typing...";
    const message = lastMessage(chat);
    if (!message) return "";
    return message.who ? message.who + ": " + message.text : message.text;
  }

  /* ===== Rail ===== */

  function renderRail() {
    if (!railList) return;
    railList.textContent = "";

    Object.entries(CHATS).forEach(([key, chat]) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "chat-row" + (key === openChat ? " is-on" : "");
      row.dataset.chat = key;
      if (key === openChat) row.setAttribute("aria-current", "true");

      const avatar = document.createElement("span");
      avatar.className = "avatar";
      avatar.setAttribute("aria-hidden", "true");
      avatar.appendChild(identicon(chat.seed));

      const text = document.createElement("span");
      text.className = "chat-row-text";
      const name = document.createElement("b");
      name.textContent = chat.name;
      const preview = document.createElement("small");
      preview.textContent = previewOf(chat);
      text.append(name, preview);

      const side = document.createElement("span");
      side.className = "chat-row-side";
      const time = document.createElement("span");
      time.className = "chat-row-time";
      time.textContent = timeOf(chat);
      side.appendChild(time);
      if (chat.unread > 0) {
        const badge = document.createElement("span");
        badge.className = "chat-row-badge";
        badge.textContent = String(chat.unread);
        side.appendChild(badge);
      }

      row.append(avatar, text, side);
      row.addEventListener("click", () => selectChat(key));
      railList.appendChild(row);
    });

    if (railEmpty) railList.appendChild(railEmpty);
    filterRail();
  }

  function filterRail() {
    if (!railList) return;
    const query = (search?.value || "").trim().toLowerCase();
    let visible = 0;

    railList.querySelectorAll(".chat-row").forEach((row) => {
      const show = !query || row.textContent.toLowerCase().includes(query);
      row.hidden = !show;
      if (show) visible += 1;
    });

    if (railEmpty) {
      railEmpty.textContent = query ? "nothing found" : "no chats";
      railEmpty.hidden = visible > 0;
    }
  }

  search?.addEventListener("input", filterRail);

  function selectChat(key) {
    const chat = CHATS[key];
    if (!chat) return;
    openChat = key;
    chat.unread = 0;
    renderRail();
    renderChat();
  }

  /* ===== Chat ===== */

  function renderChat() {
    const chat = CHATS[openChat];
    if (!chat) return;

    if (chatName) chatName.textContent = chat.name;
    if (chatSafety) chatSafety.textContent = chat.safety;
    paintAvatar(chatAvatar, chat.seed);
    if (chatPanel) chatPanel.setAttribute("aria-label", "Conversation with " + chat.name);
    if (input) {
      const label = "Message " + (chat.composer || chat.name);
      input.placeholder = label;
      input.setAttribute("aria-label", label);
    }

    if (!threadInner) return;
    threadInner.textContent = "";

    const day = document.createElement("div");
    day.className = "day";
    const dayText = document.createElement("span");
    dayText.textContent = "today";
    day.appendChild(dayText);
    threadInner.appendChild(day);

    const sys = document.createElement("div");
    sys.className = "sys";
    sys.textContent = "disappearing messages / 24 hours";
    threadInner.appendChild(sys);

    chat.messages.forEach((message, index) => {
      const previous = chat.messages[index - 1];
      const next = chat.messages[index + 1];
      const item = document.createElement("div");
      item.className = "msg " + message.dir;
      if (!previous || previous.dir !== message.dir || (previous.who || "") !== (message.who || "")) {
        item.classList.add("first");
      }
      if (!next || next.dir !== message.dir || (next.who || "") !== (message.who || "")) {
        item.classList.add("last");
      }

      if (message.who) {
        const who = document.createElement("span");
        who.className = "msg-who";
        who.textContent = message.who;
        item.appendChild(who);
      }

      const text = document.createElement("span");
      text.className = "msg-text";
      text.textContent = message.text;

      const meta = document.createElement("span");
      meta.className = "msg-meta";
      meta.textContent = message.time;
      if (message.dir === "out") {
        const ticks = document.createElement("span");
        ticks.className = "ticks";
        ticks.textContent = " \u2713\u2713";
        meta.appendChild(ticks);
      }

      item.append(text, meta);
      threadInner.appendChild(item);
    });

    if (chat.typing) {
      const typing = document.createElement("div");
      typing.className = "msg in typing last";
      typing.setAttribute("role", "status");
      typing.setAttribute("aria-label", chat.name + " is typing");
      for (let i = 0; i < 3; i += 1) typing.appendChild(document.createElement("i"));
      threadInner.appendChild(typing);
    }

    if (thread) {
      requestAnimationFrame(() => {
        thread.scrollTop = thread.scrollHeight;
      });
    }
  }

  /* ===== Reply simulation ===== */

  function scheduleReply(key) {
    const chat = CHATS[key];
    if (!chat || chat.pending) return;
    chat.pending = true;

    window.setTimeout(() => {
      chat.typing = true;
      renderRail();
      if (openChat === key) renderChat();

      window.setTimeout(() => {
        chat.typing = false;
        chat.pending = false;
        const raw = chat.replies[chat.replyIndex % chat.replies.length];
        chat.replyIndex += 1;
        const reply = typeof raw === "string" ? { text: raw } : raw;
        const time = nowTime();
        chat.messages.push({
          dir: "in",
          text: reply.text,
          who: reply.who,
          time,
        });
        if (openChat !== key) chat.unread = Math.min(9, chat.unread + 1);
        addFrame(frameSizeFor(reply.text.length), time);
        renderRail();
        if (openChat === key) {
          renderChat();
          announce((reply.who || chat.name) + ": " + reply.text);
        }
      }, 1500);
    }, 900);
  }

  /* ===== Composer ===== */

  function resizeInput() {
    if (!input) return;
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 120) + "px";
  }

  function updateSend() {
    if (!send || !input) return;
    send.disabled = !input.value.trim();
  }

  input?.addEventListener("input", () => {
    resizeInput();
    updateSend();
  });

  input?.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      if (input.value.trim()) composer?.requestSubmit();
    }
  });

  composer?.addEventListener("submit", (event) => {
    event.preventDefault();
    const chat = CHATS[openChat];
    const text = input?.value.trim();
    if (!chat || !text) return;

    const time = nowTime();
    chat.messages.push({ dir: "out", text, time });
    if (input) {
      input.value = "";
      resizeInput();
      updateSend();
    }
    addFrame(frameSizeFor(text.length), time);
    renderChat();
    renderRail();
    announce("You to " + chat.name + ": " + text);
    scheduleReply(openChat);
  });

  /* ===== Relay ===== */

  function renderRelay() {
    if (!relayList || !frames.length) return;
    if (selectedFrame >= frames.length) selectedFrame = 0;

    relayCount.textContent = String(frames.length);
    relayList.textContent = "";

    frames.forEach((frame, index) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "frame-row" + (index === selectedFrame ? " is-on" : "");
      if (index === selectedFrame) row.setAttribute("aria-current", "true");

      const id = document.createElement("span");
      id.className = "frame-row-id";
      id.textContent = frame.id;

      const text = document.createElement("span");
      text.className = "frame-row-text";
      const size = document.createElement("b");
      size.textContent = frame.size + " B";
      const meta = document.createElement("small");
      meta.textContent = frame.time + " / sealed";
      text.append(size, meta);

      row.append(id, text);
      row.addEventListener("click", () => {
        selectedFrame = index;
        renderRelay();
        announce("Frame " + frame.id + ", " + frame.size + " bytes. Nothing to read.");
      });
      relayList.appendChild(row);
    });

    const frame = frames[selectedFrame];
    if (relayKicker) relayKicker.textContent = "relay copy / frame " + frame.id;
    if (frameId) frameId.textContent = "frame " + frame.id;
    if (frameSize) frameSize.textContent = frame.size + " B";
    if (frameSizeTop) frameSizeTop.textContent = frame.size + " B";
    renderBytes(frame.seed);
  }

  function renderBytes(seed) {
    if (!byteGrid) return;
    byteGrid.textContent = "";
    let state = seed >>> 0;
    const total = 18 * 9;

    for (let i = 0; i < total; i += 1) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      const cell = document.createElement("i");
      const tag = i >= total - 18;
      if (tag) cell.className = "tag";
      const base = tag ? 0.35 : 0.08;
      const range = tag ? 0.55 : 0.5;
      cell.style.opacity = (base + ((state >>> 24) / 255) * range).toFixed(2);
      byteGrid.appendChild(cell);
    }
  }

  /* ===== Tabs ===== */

  function setView(view) {
    const relay = view === "relay";
    if (tabApp) {
      tabApp.classList.toggle("is-on", !relay);
      tabApp.setAttribute("aria-selected", String(!relay));
      tabApp.tabIndex = relay ? -1 : 0;
    }
    if (tabRelay) {
      tabRelay.classList.toggle("is-on", relay);
      tabRelay.setAttribute("aria-selected", String(relay));
      tabRelay.tabIndex = relay ? 0 : -1;
    }
    if (paneApp) paneApp.hidden = relay;
    if (paneRelay) paneRelay.hidden = !relay;
    shell.dataset.view = relay ? "relay" : "app";
    if (relay) {
      renderRelay();
      announce("Relay view. Fixed size frames, no author, no plaintext.");
    } else {
      announce("App view. You are chatting with " + CHATS[openChat].name + ".");
    }
  }

  tabApp?.addEventListener("click", () => setView("app"));
  tabRelay?.addEventListener("click", () => setView("relay"));

  [tabApp, tabRelay].forEach((tab, index) => {
    tab?.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      const next = index === 0 ? tabRelay : tabApp;
      next?.focus();
      setView(index === 0 ? "relay" : "app");
    });
  });

  /* ===== Start ===== */

  renderRail();
  renderChat();
  renderRelay();
  updateSend();
})();
