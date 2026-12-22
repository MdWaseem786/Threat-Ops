(() => {
  const MAX_LOG_LINES = 300;
  let selectedAttack = null;
  let attacks = [];
  let flowCount = 0;
  let currentStep = -1;
  let activeAlertBanner = null;
  let blockedIps = new Set();
  let sse = null;
  let reconnectDelayMs = 1000;

  const $ = (id) => document.getElementById(id);

  function isSourceBlocked(ev) {
    if (!ev) return false;
    if (ev.blocked === true || ev.dropped === true) return true;
    if (ev.verdict === "blocked" || ev.verdict === "dropped") return true;
    return Boolean(ev.src && blockedIps.has(ev.src));
  }

  function positionToastContainer() {
    const container = $("toast-container");
    const header = document.querySelector(".topbar");
    if (!container || !header) return;
    const rect = header.getBoundingClientRect();
    const topPx = rect.bottom > 0 ? Math.ceil(rect.bottom) + 10 : 14;
    container.style.top = `${topPx}px`;
  }

  function fmtPct(score) {
    return `${(Number(score || 0) * 100).toFixed(1)}%`;
  }

  function fmtTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleTimeString();
  }

  function setTracker(stepIdx, isBlocked = false) {
    currentStep = stepIdx;
    const steps = document.querySelectorAll("#step-tracker .step");
    steps.forEach((el, idx) => {
      el.classList.remove("done", "active", "blocked");
      if (isBlocked && idx <= 4) {
        el.classList.add(idx === 4 ? "blocked" : "done");
      } else if (idx < stepIdx) {
        el.classList.add("done");
      } else if (idx === stepIdx) {
        el.classList.add("active");
      }
    });
  }

  function updateStatus(st) {
    const badge = $("state-badge");
    badge.textContent = st.state || "Idle";
    badge.className = "badge";
    const map = {
      "Idle": "badge-idle",
      "Monitoring": "badge-monitoring",
      "Attack detected": "badge-attack",
      "Containing": "badge-containing",
      "Contained": "badge-contained",
    };
    badge.classList.add(map[st.state] || "badge-idle");
    $("chip-source").textContent = st.source_mode || "Replay";
    $("chip-enforcement").textContent = st.enforcement || "Dry run";

    if (st.state === "Idle") {
      setTracker(-1, false);
    } else if (st.state === "Monitoring" && currentStep < 1) {
      setTracker(1, false);
    } else if (st.state === "Attack detected") {
      setTracker(2, false);
    } else if (st.state === "Containing") {
      setTracker(3, false);
    } else if (st.state === "Contained") {
      setTracker(4, true);
    }
  }

  function showToast(kind, title, sub) {
    positionToastContainer();
    const container = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind === "green" ? "toast-green" : "toast-red"}`;
    const head = document.createElement("div");
    head.textContent = title;
    const body = document.createElement("div");
    body.className = "toast-sub";
    body.textContent = sub;
    el.appendChild(head);
    el.appendChild(body);
    container.prepend(el);
    setTimeout(() => {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 4000);
  }

  function renderBanner() {
    const el = $("alert-banner");
    if (!activeAlertBanner) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.classList.remove("hidden");
    const secs = activeAlertBanner.secondsLeft;
    const suffix = secs != null ? ` Containing in ${secs} s` : " Containing...";
    el.textContent = `ATTACK DETECTED: ${activeAlertBanner.attack} from ${activeAlertBanner.src}.${suffix}`;
  }

  function prependLog(ev) {
    const box = $("flow-log");
    const empty = box.querySelector(".empty-msg");
    if (empty) empty.remove();

    flowCount += 1;
    $("flow-count").textContent = `${flowCount} flows`;

    const dropped = isSourceBlocked(ev);
    const row = document.createElement("div");
    row.className = dropped ? "log-row dropped" : `log-row ${ev.verdict === "attack" ? "attack" : ""}`;
    const portTxt = ev.dst_port ? `:${ev.dst_port}` : "";
    row.textContent = dropped
      ? `${fmtTime(ev.ts)} | ${ev.src}${portTxt} | DROPPED (blocked)`
      : `${fmtTime(ev.ts)} | ${ev.src}${portTxt} | ${ev.label} | ${fmtPct(ev.score)}`;
    box.prepend(row);
    while (box.children.length > MAX_LOG_LINES) {
      box.removeChild(box.lastChild);
    }
    if (dropped) return;
    if (ev.verdict === "attack" && currentStep < 2) {
      setTracker(2, false);
    } else if (currentStep < 1) {
      setTracker(1, false);
    }
  }

  function prependAlert(ev) {
    if (isSourceBlocked(ev)) return;
    const box = $("alerts-feed");
    const empty = box.querySelector(".empty-msg");
    if (empty) empty.remove();

    const item = document.createElement("div");
    item.className = "feed-item";
    item.textContent = `${ev.attack} from ${ev.src} (${fmtPct(ev.score)})`;
    const sub = document.createElement("small");
    sub.textContent = `${fmtTime(ev.ts)} • ${ev.risk} • ${ev.stage}`;
    item.appendChild(sub);
    box.prepend(item);
    while (box.children.length > 50) box.removeChild(box.lastChild);

    activeAlertBanner = { attack: ev.attack, src: ev.src, secondsLeft: null };
    renderBanner();
    setTracker(2, false);
    showToast("red", `${ev.attack} — ML detection`, `Source: ${ev.src} • Confidence: ${fmtPct(ev.score)}`);
  }

  function formatActionText(ev) {
    if (ev.action === "RATE_LIMIT") {
      return `Rate limited ${ev.src} (${ev.attack})`;
    }
    if (ev.action === "BLOCK") {
      return `BLOCKED ${ev.src} (${ev.attack})`;
    }
    if (ev.action === "UNBLOCK") {
      return `Unblocked ${ev.src}`;
    }
    if (ev.action === "EXPIRE") {
      return `Expired block for ${ev.src}`;
    }
    return `${ev.action} ${ev.src} (${ev.attack})`;
  }

  function prependAction(ev) {
    const box = $("actions-feed");
    const empty = box.querySelector(".empty-msg");
    if (empty) empty.remove();

    const item = document.createElement("div");
    item.className = "feed-item";
    item.textContent = formatActionText(ev);
    const sub = document.createElement("small");
    sub.textContent = `${fmtTime(ev.ts)} • ${ev.mode} • ${ev.reason}`;
    item.appendChild(sub);
    box.prepend(item);
    while (box.children.length > 50) box.removeChild(box.lastChild);

    if (ev.action === "RATE_LIMIT") {
      setTracker(3, false);
    } else if (ev.action === "BLOCK") {
      if (ev.src) blockedIps.add(ev.src);
      activeAlertBanner = null;
      renderBanner();
      setTracker(4, true);
      showToast("green", "CONTAINED", `${ev.src} blocked (${ev.attack})`);
    } else if ((ev.action === "UNBLOCK" || ev.action === "EXPIRE") && ev.src) {
      blockedIps.delete(ev.src);
    }
  }

  function renderBlocklist(entries) {
    blockedIps = new Set((entries || []).map((entry) => entry.ip).filter(Boolean));
    const box = $("blocklist-box");
    box.innerHTML = "";
    if (!entries || entries.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-msg";
      empty.textContent = "No blocked addresses.";
      box.appendChild(empty);
      return;
    }
    entries.forEach((entry) => {
      const wrap = document.createElement("div");
      wrap.className = "block-entry";

      const row = document.createElement("div");
      row.className = "block-row";
      const label = document.createElement("span");
      label.textContent = `${entry.ip} (${entry.expires_in}s left)`;
      const btn = document.createElement("button");
      btn.className = "btn btn-secondary btn-sm";
      btn.type = "button";
      btn.textContent = "Unblock";
      btn.addEventListener("click", () => postJson("/api/unblock", { ip: entry.ip }));
      row.appendChild(label);
      row.appendChild(btn);

      const barBg = document.createElement("div");
      barBg.className = "ttl-bar-bg";
      const barFill = document.createElement("div");
      barFill.className = "ttl-bar-fill";
      const ttl = Number(entry.ttl || 60);
      const pct = Math.max(0, Math.min(100, (Number(entry.expires_in || 0) / ttl) * 100));
      barFill.style.width = `${pct}%`;
      barBg.appendChild(barFill);

      wrap.appendChild(row);
      wrap.appendChild(barBg);
      box.appendChild(wrap);
    });
  }

  function renderAttacks(list) {
    attacks = list || [];
    const grid = $("attack-grid");
    grid.innerHTML = "";
    if (attacks.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-msg";
      empty.textContent = "No attack profiles loaded.";
      grid.appendChild(empty);
      return;
    }
    attacks.forEach((att, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "attack-btn";
      btn.textContent = att.name;
      btn.addEventListener("click", () => selectAttack(att, btn));
      grid.appendChild(btn);
      if (idx === 0 && !selectedAttack) {
        selectAttack(att, btn);
      }
    });
  }

  function selectAttack(att, btnEl) {
    selectedAttack = att;
    document.querySelectorAll(".attack-btn").forEach((b) => b.classList.remove("selected"));
    btnEl.classList.add("selected");
    $("attack-desc").textContent = `${att.description} (${att.risk} risk, ${att.delay}s delay)`;
    $("vm-cmd").value = `./attack.sh "${att.name}"`;
    $("btn-launch").disabled = false;
  }

  async function postJson(url, body = {}) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return resp.json();
  }

  function clearFeeds() {
    flowCount = 0;
    activeAlertBanner = null;
    blockedIps.clear();
    renderBanner();
    $("flow-count").textContent = "0 flows";
    $("flow-log").innerHTML = `<div class="empty-msg">Waiting for traffic. Choose an attack and press Launch.</div>`;
    $("alerts-feed").innerHTML = `<div class="empty-msg">Waiting for traffic. Choose an attack and press Launch.</div>`;
    $("actions-feed").innerHTML = `<div class="empty-msg">No prevention actions yet.</div>`;
  }

  function connectSSE() {
    if (sse) sse.close();
    sse = new EventSource("/api/stream");
    sse.onopen = () => { reconnectDelayMs = 1000; };
    sse.addEventListener("status", (e) => updateStatus(JSON.parse(e.data)));
    sse.addEventListener("log", (e) => prependLog(JSON.parse(e.data)));
    sse.addEventListener("alert", (e) => prependAlert(JSON.parse(e.data)));
    sse.addEventListener("countdown", (e) => {
      const d = JSON.parse(e.data);
      if (isSourceBlocked(d)) return;
      if (activeAlertBanner && activeAlertBanner.src === d.src) {
        activeAlertBanner.secondsLeft = d.seconds_left;
        renderBanner();
      }
    });
    sse.addEventListener("action", (e) => prependAction(JSON.parse(e.data)));
    sse.addEventListener("blocklist", (e) => renderBlocklist(JSON.parse(e.data).entries));
    sse.onerror = () => {
      sse.close();
      setTimeout(connectSSE, reconnectDelayMs);
      reconnectDelayMs = Math.min(10000, reconnectDelayMs * 2);
    };
  }

  async function init() {
    $("btn-start").addEventListener("click", () => postJson("/api/start"));
    $("btn-stop").addEventListener("click", () => postJson("/api/stop"));
    $("btn-reset").addEventListener("click", async () => {
      clearFeeds();
      const st = await postJson("/api/reset");
      updateStatus(st);
    });
    $("btn-launch").addEventListener("click", async () => {
      if (!selectedAttack) return;
      setTracker(0, false);
      await postJson("/api/launch", { attack: selectedAttack.name });
    });
    $("btn-copy").addEventListener("click", async () => {
      const txt = $("vm-cmd").value;
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(txt);
      }
    });

    const [attResp, stResp] = await Promise.all([
      fetch("/api/attacks").then((r) => r.json()),
      fetch("/api/state").then((r) => r.json()),
    ]);
    window.addEventListener("resize", positionToastContainer);
    positionToastContainer();
    renderAttacks(attResp.attacks || []);
    updateStatus(stResp);
    renderBlocklist(stResp.blocklist || []);
    connectSSE();
  }

  init();
})();
