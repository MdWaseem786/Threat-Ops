(() => {
  const MAX_LOG_LINES = 300;
  const RING_CIRC = 2 * Math.PI * 27;
  const GROUPS = [
    { key: "CRITICAL", label: "CRITICAL (3 s delay)", names: ["Bot", "Infiltration", "Heartbleed"] },
    { key: "HIGH", label: "HIGH (5 s delay, DoS)", names: ["DDoS", "DoS Hulk", "DoS GoldenEye", "DoS Slowhttptest", "DoS slowloris"] },
    { key: "MEDIUM", label: "MEDIUM (8 s delay)", names: ["PortScan", "FTP-Patator", "SSH-Patator", "Web Attack"] },
  ];

  let selectedAttack = null;
  let attacksByName = {};
  let flowCount = 0;
  let blockedIps = new Set();
  let activeAlertBanner = null;
  let logPaused = false;
  let currentThreshold = 0.7623;
  let stage3Src = null;
  let stage3Ttl = 60;
  let sse = null;
  let reconnectDelayMs = 1000;
  let benchmarksLoaded = false;
  let perClassSort = { key: "support", asc: false };
  let benchmarksData = null;
  let sessionStats = {};
  let selectedBenchAttack = "ALL";
  let followLiveAttack = true;
  let liveDotTimer = null;

  const $ = (id) => document.getElementById(id);

  function fmtTimeMs(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const ms = String(d.getMilliseconds()).padStart(3, "0");
    return `${d.toLocaleTimeString("en-GB", { hour12: false })}.${ms}`;
  }

  function fmtScore(score) {
    if (score === null || score === undefined || Number.isNaN(Number(score))) return "—";
    return Number(score).toFixed(4);
  }

  function launchedFromText(val) {
    if (val === "attacker_vm") return "Attacker VM (real source address)";
    return "This browser (simulated source address)";
  }

  function isSourceBlocked(ev) {
    if (!ev) return false;
    if (ev.blocked === true || ev.dropped === true) return true;
    return Boolean((ev.src_ip || ev.src) && blockedIps.has(ev.src_ip || ev.src));
  }

  function positionToastContainer() {
    const container = $("toast-container");
    const header = document.querySelector(".topbar");
    const tabbar = document.querySelector(".tabbar");
    if (!container || !header) return;
    const bottom = tabbar ? tabbar.getBoundingClientRect().bottom : header.getBoundingClientRect().bottom;
    container.style.top = `${Math.max(14, Math.ceil(bottom) + 10)}px`;
  }

  function updateClock() {
    const now = new Date();
    $("live-clock").textContent = now.toLocaleTimeString("en-GB", { hour12: false });
  }

  function setCardState(num, state) {
    const card = $(`stage-${num}`);
    const pill = $(`s${num}-state`);
    if (!card || !pill) return;
    card.classList.remove("stage-idle", "stage-active", "stage-done");
    card.classList.add(`stage-${state}`);
    pill.textContent = state === "done" ? "Done" : state === "active" ? "Active" : "Idle";
  }

  function updateStatus(st) {
    if (st.threshold !== undefined && st.threshold !== null) {
      currentThreshold = Number(st.threshold);
      $("s2-thr-label").textContent = `Threshold: ${currentThreshold.toFixed(4)}`;
      $("s2-score-marker").style.left = `${Math.max(0, Math.min(100, currentThreshold * 100))}%`;
    }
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
    $("chip-source").textContent = "Replay";
    $("chip-enforcement").textContent = st.enforcement || "Dry run";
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
    const suffix = secs != null ? ` Containing in ${secs} s.` : " Containing...";
    el.textContent = `ATTACK DETECTED: ${activeAlertBanner.attack} from ${activeAlertBanner.src}.${suffix}`;
  }

  function renderStage1(ev) {
    if (!ev) return;
    $("s1-time").textContent = fmtTimeMs(ev.ts);
    $("s1-attack").textContent = ev.attack || ev.final_label || ev.label || "—";
    const srcIp = ev.src_ip || ev.src || "—";
    $("s1-src").textContent = ev.src_port ? `${srcIp}:${ev.src_port}` : srcIp;
    const dstLbl = ev.dst_label || "ThreatOps monitor";
    $("s1-dst").textContent = ev.dst_port ? `${dstLbl}:${ev.dst_port}` : dstLbl;
    const protoEl = $("s1-proto");
    if (ev.protocol) {
      protoEl.textContent = ev.protocol;
      protoEl.classList.remove("muted-val");
    } else {
      protoEl.textContent = "not in flow features";
      protoEl.classList.add("muted-val");
    }
    $("s1-from").textContent = launchedFromText(ev.launched_from);
    $("s1-mode").textContent = "Replay";
    setCardState(1, "done");
  }

  function renderStage2(ev) {
    if (!ev) return;
    const thr = Number(ev.threshold !== undefined ? ev.threshold : currentThreshold);
    const binScore = Number(ev.bin_score !== undefined ? ev.bin_score : ev.score || 0);
    const isAttack = ev.verdict === "attack" || binScore >= thr;
    $("s2-score-val").textContent = fmtScore(binScore);
    const fill = $("s2-score-fill");
    fill.style.width = `${Math.max(0, Math.min(100, binScore * 100))}%`;
    fill.classList.toggle("is-attack", isAttack);
    $("s2-score-marker").style.left = `${Math.max(0, Math.min(100, thr * 100))}%`;
    $("s2-thr-label").textContent = `Threshold: ${thr.toFixed(4)}`;

    $("s2-verdict").textContent = ev.verdict === "invalid" ? "Invalid" : (isAttack ? "Attack" : "Normal");
    $("s2-rf").textContent = ev.rf_label || "—";
    $("s2-final").textContent = ev.final_label || ev.label || "—";
    const iq = ev.input_quality || "ok";
    $("s2-guard").textContent = iq;
    const issuesEl = $("s2-issues");
    if (ev.issues && ev.issues.length > 0) {
      issuesEl.textContent = ev.issues.join("; ");
      issuesEl.classList.remove("hidden");
    } else {
      issuesEl.textContent = "";
      issuesEl.classList.add("hidden");
    }
    setCardState(2, isAttack ? "active" : "done");
  }

  function setEnforcementBadge(enf) {
    const el = $("s3-enforcement");
    const val = String(enf || "PENDING");
    el.textContent = val.replace(/_/g, "-");
    el.className = `enf-badge enf-${val.toLowerCase()}`;
  }

  function renderStage3(ev) {
    if (!ev) return;
    stage3Src = ev.src_ip || ev.src || stage3Src;
    const risk = ev.risk || "NONE";
    const riskEl = $("s3-risk");
    riskEl.textContent = risk;
    riskEl.className = `risk-badge risk-${risk}`;

    setEnforcementBadge(ev.enforcement || "PENDING");

    const delay = Number(ev.delay_s || 0);
    const secs = ev.seconds_left !== undefined && ev.seconds_left !== null ? Number(ev.seconds_left) : (ev.enforcement === "BLOCKED" || ev.enforcement === "DRY_RUN_BLOCKED" || ev.enforcement === "UNBLOCKED" || ev.enforcement === "EXPIRED" ? 0 : delay);
    $("s3-ring-text").textContent = delay > 0 ? `${Math.max(0, Math.round(secs))}s` : "—";
    const ratio = delay > 0 ? Math.max(0, Math.min(1, secs / delay)) : 0;
    $("s3-ring-fg").style.strokeDashoffset = `${RING_CIRC * (1 - ratio)}`;

    const alerts = ev.alerts !== undefined ? ev.alerts : 0;
    const req = ev.required_alerts !== undefined ? ev.required_alerts : 0;
    $("s3-alerts").textContent = req > 0 ? `Alerts: ${alerts} / ${req}` : "Alerts: —";
    $("s3-delay").textContent = delay > 0 ? `Delay: ${delay} s` : "Delay: —";
    $("s3-rule").textContent = ev.rule || "—";

    const isDos = Boolean(ev.is_dos) || ["DDoS", "DoS Hulk", "DoS GoldenEye", "DoS Slowhttptest", "DoS slowloris"].includes(ev.attack);
    const tlAlert = $("tl-alert");
    const tlRl = $("tl-rl");
    const tlBlock = $("tl-block");
    tlAlert.className = "tl-step done";
    tlRl.className = isDos ? "tl-step" : "tl-step na";
    tlBlock.className = "tl-step";
    const enf = ev.enforcement || "PENDING";
    if (isDos && (enf === "RATE_LIMITED" || enf === "BLOCKED" || enf === "DRY_RUN_BLOCKED" || enf === "UNBLOCKED" || enf === "EXPIRED")) {
      tlRl.classList.add("done");
    }
    if (enf === "BLOCKED" || enf === "DRY_RUN_BLOCKED") {
      tlBlock.classList.add("blocked");
      setCardState(3, "done");
      setCardState(2, "done");
    } else if (enf === "UNBLOCKED" || enf === "EXPIRED") {
      setCardState(3, "done");
    } else {
      setCardState(3, "active");
    }

    const ttl = Number(ev.ttl_s || 60);
    stage3Ttl = ttl;
    const exp = ev.expires_in_s !== undefined && ev.expires_in_s !== null ? Number(ev.expires_in_s) : 0;
    $("s3-ttl-label").textContent = exp > 0 ? `${Math.round(exp)} s / ${Math.round(ttl)} s` : "—";
    $("s3-ttl-fill").style.width = `${ttl > 0 ? Math.max(0, Math.min(100, (exp / ttl) * 100)) : 0}%`;

    const isBlocked = stage3Src && blockedIps.has(stage3Src) && (enf === "BLOCKED" || enf === "DRY_RUN_BLOCKED");
    $("s3-unblock-btn").disabled = !isBlocked;
    if (!isBlocked && enf === "UNBLOCKED") {
      $("s3-unblock-status").textContent = `Unblocked ${stage3Src}`;
    } else if (isBlocked) {
      $("s3-unblock-status").textContent = "";
    }
  }

  function clearStageCards() {
    stage3Src = null;
    ["s1-time", "s1-attack", "s1-src", "s1-dst", "s1-from", "s2-score-val", "s2-verdict", "s2-rf", "s2-final", "s2-guard", "s3-ring-text", "s3-rule", "s3-ttl-label", "s3-unblock-status"].forEach((id) => {
      $(id).textContent = id === "s3-unblock-status" ? "" : "—";
    });
    $("s1-proto").textContent = "not in flow features";
    $("s1-proto").classList.add("muted-val");
    $("s2-score-fill").style.width = "0%";
    $("s2-score-fill").classList.remove("is-attack");
    $("s2-issues").classList.add("hidden");
    $("s3-risk").textContent = "—";
    $("s3-risk").className = "risk-badge risk-none";
    setEnforcementBadge("PENDING");
    $("s3-alerts").textContent = "Alerts: —";
    $("s3-delay").textContent = "Delay: —";
    $("s3-ring-fg").style.strokeDashoffset = "0";
    $("s3-ttl-fill").style.width = "0%";
    $("s3-unblock-btn").disabled = true;
    ["tl-alert", "tl-rl", "tl-block"].forEach((id) => { $(id).className = "tl-step"; });
    setCardState(1, "idle");
    setCardState(2, "idle");
    setCardState(3, "idle");
  }

  function prependLog(ev) {
    if (logPaused) return;
    const box = $("flow-log");
    const empty = box.querySelector(".empty-msg");
    if (empty) empty.remove();

    flowCount += 1;
    $("flow-count").textContent = `${flowCount} flows`;

    const dropped = isSourceBlocked(ev);
    const row = document.createElement("div");
    row.className = dropped ? "log-row dropped" : (ev.verdict === "attack" ? "log-row attack" : "log-row");
    const src = ev.src_ip || ev.src || "—";
    const portTxt = ev.dst_port ? `:${ev.dst_port}` : "";
    const lbl = dropped ? "DROPPED (blocked)" : (ev.final_label || ev.label || "BENIGN");
    row.textContent = `${fmtTimeMs(ev.ts)} | ${src}${portTxt} | ${lbl} | ${fmtScore(ev.bin_score !== undefined ? ev.bin_score : ev.score)}`;
    box.prepend(row);
    while (box.children.length > MAX_LOG_LINES) {
      box.removeChild(box.lastChild);
    }

    if (!dropped && ev.verdict === "attack") {
      renderStage2(ev);
      if (ev.dst_port) {
        const s1Dst = $("s1-dst").textContent;
        if (!s1Dst.includes(":")) {
          $("s1-dst").textContent = `${ev.dst_label || "ThreatOps monitor"}:${ev.dst_port}`;
        }
      }
    } else if (!dropped && $("stage-2").classList.contains("stage-idle")) {
      renderStage2(ev);
    }
  }

  function prependAlert(ev) {
    if (isSourceBlocked(ev)) return;
    const box = $("alerts-feed");
    const empty = box.querySelector(".empty-msg");
    if (empty) empty.remove();

    const item = document.createElement("div");
    item.className = "feed-item";
    item.textContent = `${ev.attack} from ${ev.src_ip || ev.src} (${fmtScore(ev.bin_score !== undefined ? ev.bin_score : ev.score)})`;
    const sub = document.createElement("small");
    sub.textContent = `${fmtTimeMs(ev.ts)} • ${ev.risk} • ${ev.stage || "ALERT"}`;
    item.appendChild(sub);
    box.prepend(item);
    while (box.children.length > 50) box.removeChild(box.lastChild);

    activeAlertBanner = { attack: ev.attack, src: ev.src_ip || ev.src, secondsLeft: ev.delay_s || null };
    renderBanner();
    renderStage1(ev);
    renderStage2(ev);
    renderStage3(ev);
    showToast("red", `${ev.attack} — ML detection`, `Source: ${ev.src_ip || ev.src} • Score: ${fmtScore(ev.bin_score !== undefined ? ev.bin_score : ev.score)}`);
  }

  function formatActionText(ev) {
    if (ev.action === "RATE_LIMIT") return `Rate limited ${ev.src_ip || ev.src} (${ev.attack})`;
    if (ev.action === "BLOCK") return `BLOCKED ${ev.src_ip || ev.src} (${ev.attack})`;
    if (ev.action === "UNBLOCK") return `Unblocked ${ev.src_ip || ev.src}`;
    if (ev.action === "EXPIRE") return `Expired block for ${ev.src_ip || ev.src}`;
    return `${ev.action} ${ev.src_ip || ev.src} (${ev.attack})`;
  }

  function prependAction(ev) {
    const box = $("actions-feed");
    const empty = box.querySelector(".empty-msg");
    if (empty) empty.remove();

    const item = document.createElement("div");
    item.className = "feed-item";
    item.textContent = formatActionText(ev);
    const sub = document.createElement("small");
    sub.textContent = `${fmtTimeMs(ev.ts)} • ${ev.enforcement || ev.mode} • ${ev.rule || ""}`;
    item.appendChild(sub);
    box.prepend(item);
    while (box.children.length > 50) box.removeChild(box.lastChild);

    if (ev.action === "RATE_LIMIT") {
      renderStage3(ev);
    } else if (ev.action === "BLOCK") {
      if (ev.src_ip || ev.src) blockedIps.add(ev.src_ip || ev.src);
      activeAlertBanner = null;
      renderBanner();
      renderStage3(ev);
      showToast("green", "CONTAINED", `${ev.src_ip || ev.src} (${ev.enforcement || "BLOCKED"})`);
    } else if (ev.action === "UNBLOCK" || ev.action === "EXPIRE") {
      const ip = ev.src_ip || ev.src;
      if (ip) blockedIps.delete(ip);
      if (stage3Src === ip) renderStage3(ev);
    }
  }

  function renderBlocklist(entries) {
    blockedIps = new Set((entries || []).map((e) => e.ip).filter(Boolean));
    const box = $("blocklist-box");
    box.innerHTML = "";
    if (!entries || entries.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-msg";
      empty.textContent = "No blocked addresses.";
      box.appendChild(empty);
      $("s3-unblock-btn").disabled = true;
      return;
    }

    entries.forEach((entry) => {
      const wrap = document.createElement("div");
      wrap.className = "block-entry";

      const row = document.createElement("div");
      row.className = "block-row";
      const label = document.createElement("span");
      label.className = "mono tabular";
      const exp = Number(entry.expires_in_s !== undefined ? entry.expires_in_s : entry.expires_in || 0);
      const ttl = Number(entry.ttl_s !== undefined ? entry.ttl_s : entry.ttl || 60);
      label.textContent = `${entry.ip} (${Math.round(exp)}s)`;

      const btn = document.createElement("button");
      btn.className = "btn btn-secondary btn-sm";
      btn.type = "button";
      btn.textContent = "Unblock";
      btn.addEventListener("click", () => handleUnblock(entry.ip));
      row.appendChild(label);
      row.appendChild(btn);

      const barBg = document.createElement("div");
      barBg.className = "ttl-bar-bg";
      const barFill = document.createElement("div");
      barFill.className = "ttl-bar-fill";
      barFill.style.width = `${ttl > 0 ? Math.max(0, Math.min(100, (exp / ttl) * 100)) : 0}%`;
      barBg.appendChild(barFill);

      wrap.appendChild(row);
      wrap.appendChild(barBg);
      box.appendChild(wrap);

      if (stage3Src === entry.ip) {
        $("s3-ttl-label").textContent = `${Math.round(exp)} s / ${Math.round(ttl)} s`;
        $("s3-ttl-fill").style.width = barFill.style.width;
        $("s3-unblock-btn").disabled = false;
      }
    });
  }

  async function handleUnblock(ip) {
    if (!ip) return;
    $("s3-unblock-status").textContent = "Unblocking...";
    try {
      const res = await postJson("/api/unblock", { ip });
      if (res && res.removed) {
        $("s3-unblock-status").textContent = `Unblocked ${ip}`;
      } else {
        $("s3-unblock-status").textContent = res.error || "Not blocked";
      }
    } catch (_err) {
      $("s3-unblock-status").textContent = "Unblock failed";
    }
  }

  function renderAttacks(list) {
    attacksByName = {};
    (list || []).forEach((a) => { attacksByName[a.name] = a; });
    const wrap = $("attack-groups");
    wrap.innerHTML = "";
    GROUPS.forEach((grp) => {
      const section = document.createElement("div");
      const lbl = document.createElement("div");
      lbl.className = `risk-group-label ${grp.key.toLowerCase()}`;
      lbl.textContent = grp.label;
      section.appendChild(lbl);

      const grid = document.createElement("div");
      grid.className = "risk-group-grid";
      grp.names.forEach((name) => {
        const att = attacksByName[name];
        if (!att) return;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `attack-btn r-${grp.key}`;
        btn.textContent = att.name;
        btn.addEventListener("click", () => selectAttack(att, btn));
        grid.appendChild(btn);
        if (!selectedAttack && name === "DDoS") {
          selectAttack(att, btn);
        }
      });
      section.appendChild(grid);
      wrap.appendChild(section);
    });
  }

  function selectAttack(att, btnEl) {
    selectedAttack = att;
    document.querySelectorAll(".attack-btn").forEach((b) => b.classList.remove("selected"));
    btnEl.classList.add("selected");
    $("attack-desc").textContent = att.description;
    $("vm-cmd").value = `./attack.sh "${att.name}"`;
    $("btn-launch").disabled = false;
  }

  function restoreFromState(st) {
    updateStatus(st);
    renderBlocklist(st.blocklist || []);
    if (st.session_stats) sessionStats = st.session_stats;
    if (st.last_injected) renderStage1(st.last_injected);
    if (st.last_detection) renderStage2(st.last_detection);
    if (st.active_containment) renderStage3(st.active_containment);
    refreshDynamicBenchmarks();

    if (st.alerts && st.alerts.length > 0) {
      const box = $("alerts-feed");
      box.innerHTML = "";
      st.alerts.slice(0, 50).forEach((ev) => {
        const item = document.createElement("div");
        item.className = "feed-item";
        item.textContent = `${ev.attack} from ${ev.src_ip || ev.src} (${fmtScore(ev.bin_score !== undefined ? ev.bin_score : ev.score)})`;
        const sub = document.createElement("small");
        sub.textContent = `${fmtTimeMs(ev.ts)} • ${ev.risk} • ${ev.stage || "ALERT"}`;
        item.appendChild(sub);
        box.appendChild(item);
      });
    }
    if (st.actions && st.actions.length > 0) {
      const box = $("actions-feed");
      box.innerHTML = "";
      st.actions.slice(0, 50).forEach((ev) => {
        const item = document.createElement("div");
        item.className = "feed-item";
        item.textContent = formatActionText(ev);
        const sub = document.createElement("small");
        sub.textContent = `${fmtTimeMs(ev.ts)} • ${ev.enforcement || ev.mode} • ${ev.rule || ""}`;
        item.appendChild(sub);
        box.appendChild(item);
      });
    }
  }

  function clearFeeds() {
    flowCount = 0;
    activeAlertBanner = null;
    blockedIps.clear();
    sessionStats = {};
    renderBanner();
    clearStageCards();
    refreshDynamicBenchmarks();
    $("flow-count").textContent = "0 flows";
    $("flow-log").innerHTML = `<div class="empty-msg">Waiting for traffic. Press Start monitoring.</div>`;
    $("alerts-feed").innerHTML = `<div class="empty-msg">Waiting for traffic. Press Start monitoring.</div>`;
    $("actions-feed").innerHTML = `<div class="empty-msg">No prevention actions yet.</div>`;
  }

  async function postJson(url, body = {}) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return resp.json();
  }

  function connectSSE() {
    if (sse) sse.close();
    sse = new EventSource("/api/stream");
    sse.onopen = () => { reconnectDelayMs = 1000; };
    sse.addEventListener("status", (e) => updateStatus(JSON.parse(e.data)));
    sse.addEventListener("inject", (e) => {
      const d = JSON.parse(e.data);
      renderStage1(d);
      if (followLiveAttack && d.attack) {
        selectBenchAttack(d.attack, true);
      }
    });
    sse.addEventListener("stats", (e) => {
      const s = JSON.parse(e.data);
      if (s && s.attack) {
        sessionStats[s.attack] = s;
        pulseLiveDot();
        refreshDynamicBenchmarks();
      }
    });
    sse.addEventListener("log", (e) => prependLog(JSON.parse(e.data)));
    sse.addEventListener("alert", (e) => prependAlert(JSON.parse(e.data)));
    sse.addEventListener("countdown", (e) => {
      const d = JSON.parse(e.data);
      if (isSourceBlocked(d)) return;
      if (activeAlertBanner && activeAlertBanner.src === (d.src_ip || d.src)) {
        activeAlertBanner.secondsLeft = d.seconds_left;
        renderBanner();
      }
      renderStage3(d);
    });
    sse.addEventListener("action", (e) => prependAction(JSON.parse(e.data)));
    sse.addEventListener("blocklist", (e) => renderBlocklist(JSON.parse(e.data).entries));
    sse.onerror = () => {
      sse.close();
      setTimeout(connectSSE, reconnectDelayMs);
      reconnectDelayMs = Math.min(10000, reconnectDelayMs * 2);
    };
  }

  // Benchmarks Tab (rendered exclusively from /api/benchmarks)
  function pendingChip(text = "Pending") {
    const span = document.createElement("span");
    span.className = "chip chip-sm chip-pending";
    span.textContent = text;
    return span;
  }

  function renderCellVal(td, val, suffix = "", decimals = null) {
    if (val === null || val === undefined) {
      td.appendChild(pendingChip());
      return;
    }
    td.textContent = decimals !== null ? `${Number(val).toFixed(decimals)}${suffix}` : `${val}${suffix}`;
  }

  function renderDeployedCards(rows) {
    const depBox = $("bench-deployed");
    depBox.innerHTML = "";
    (rows || []).forEach((d) => {
      const card = document.createElement("div");
      card.className = "deployed-card";

      const head = document.createElement("div");
      head.className = "deployed-card-head";
      const titles = document.createElement("div");
      const role = document.createElement("div");
      role.className = "deployed-role";
      role.textContent = d.role || "";
      const h4 = document.createElement("h4");
      h4.textContent = d.model;
      titles.appendChild(role);
      titles.appendChild(h4);
      head.appendChild(titles);

      const latChip = document.createElement("span");
      latChip.className = "chip chip-sm tabular";
      if (d.latency_ms !== null && d.latency_ms !== undefined) {
        latChip.textContent = `${Number(d.latency_ms).toFixed(2)} ms`;
      } else {
        latChip.appendChild(pendingChip());
      }
      head.appendChild(latChip);
      card.appendChild(head);

      const grid = document.createElement("div");
      grid.className = "deployed-metrics";
      const fields = [
        ["Accuracy", d.accuracy, "%", 2],
        ["Precision", d.precision, "%", 2],
        ["Recall", d.recall, "%", 3],
        ["F1", d.f1, "", 4],
      ];
      if ("threshold" in d) fields.push(["Threshold", d.threshold, "", 4]);
      if ("false_alarm_rate" in d) fields.push(["False-alarm rate", d.false_alarm_rate, "", null]);
      if ("macro_f1" in d) fields.push(["Macro-F1", d.macro_f1, "", 4]);
      if ("weighted_f1" in d) fields.push(["Weighted-F1", d.weighted_f1, "", 4]);

      fields.forEach(([lbl, val, sfx, dec]) => {
        const item = document.createElement("div");
        item.className = "dm-item";
        const k = document.createElement("span");
        k.className = "kv-k";
        k.textContent = lbl;
        const v = document.createElement("span");
        v.className = "dm-val";
        renderCellVal(v, val, sfx, dec);
        item.appendChild(k);
        item.appendChild(v);
        grid.appendChild(item);
      });
      card.appendChild(grid);

      const note = document.createElement("div");
      note.className = "muted";
      note.textContent = d.note || "";
      card.appendChild(note);
      depBox.appendChild(card);
    });
  }

  function pulseLiveDot() {
    const dot = $("bb-live-dot");
    if (!dot) return;
    dot.classList.remove("hidden");
    if (liveDotTimer) clearTimeout(liveDotTimer);
    liveDotTimer = setTimeout(() => dot.classList.add("hidden"), 1500);
  }

  function attackRiskOf(name) {
    const grp = GROUPS.find((g) => g.names.includes(name));
    return grp ? grp.key : "NONE";
  }

  function parsePctNum(val) {
    if (val === null || val === undefined) return null;
    const m = String(val).match(/([0-9]+(?:\.[0-9]+)?)\s*%/);
    return m ? Number(m[1]) : null;
  }

  function renderAttackSelector() {
    const wrap = $("attack-selector");
    if (!wrap) return;
    wrap.innerHTML = "";
    const allChip = document.createElement("button");
    allChip.type = "button";
    allChip.className = `sel-chip${selectedBenchAttack === "ALL" ? " selected" : ""}`;
    allChip.dataset.attack = "ALL";
    allChip.setAttribute("role", "tab");
    allChip.textContent = "All attacks";
    allChip.addEventListener("click", () => {
      followLiveAttack = false;
      $("toggle-follow").checked = false;
      selectBenchAttack("ALL", false);
    });
    wrap.appendChild(allChip);

    GROUPS.forEach((grp) => {
      const tag = document.createElement("span");
      tag.className = `sel-group-tag ${grp.key.toLowerCase()}`;
      tag.textContent = grp.key;
      wrap.appendChild(tag);
      grp.names.forEach((name) => {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = `sel-chip${selectedBenchAttack === name ? " selected" : ""}`;
        chip.dataset.attack = name;
        chip.setAttribute("role", "tab");
        chip.textContent = name;
        chip.addEventListener("click", () => {
          followLiveAttack = false;
          $("toggle-follow").checked = false;
          selectBenchAttack(name, false);
        });
        wrap.appendChild(chip);
      });
    });

    wrap.onkeydown = (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const chips = [...wrap.querySelectorAll(".sel-chip")];
      const idx = chips.indexOf(document.activeElement);
      if (idx === -1) return;
      e.preventDefault();
      const next = chips[(idx + (e.key === "ArrowRight" ? 1 : chips.length - 1)) % chips.length];
      next.focus();
      next.click();
    };
  }

  function selectBenchAttack(name, flash) {
    selectedBenchAttack = name || "ALL";
    document.querySelectorAll("#attack-selector .sel-chip").forEach((c) => {
      const active = c.dataset.attack === selectedBenchAttack;
      c.classList.toggle("selected", active);
      if (active && flash) {
        c.classList.add("flash");
        setTimeout(() => c.classList.remove("flash"), 800);
      }
    });
    refreshDynamicBenchmarks();
  }

  function renderHistogramSvg(bins) {
    const container = $("bb-histogram");
    if (!container) return;
    container.innerHTML = "";
    const arr = Array.isArray(bins) && bins.length === 10 ? bins : new Array(10).fill(0);
    const maxVal = Math.max(1, ...arr);
    const w = 420;
    const h = 110;
    const padL = 20;
    const padR = 12;
    const padT = 10;
    const padB = 22;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;
    const bw = innerW / 10;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);

    arr.forEach((cnt, i) => {
      const bh = (cnt / maxVal) * innerH;
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", String(padL + i * bw + 2));
      rect.setAttribute("y", String(padT + innerH - bh));
      rect.setAttribute("width", String(bw - 4));
      rect.setAttribute("height", String(bh));
      rect.setAttribute("rx", "2");
      rect.setAttribute("fill", i >= 8 ? "#ef4444" : (i === 7 ? "#f97316" : "#3b82f6"));
      svg.appendChild(rect);

      if (cnt > 0) {
        const txt = document.createElementNS(ns, "text");
        txt.setAttribute("x", String(padL + i * bw + bw / 2));
        txt.setAttribute("y", String(Math.max(10, padT + innerH - bh - 2)));
        txt.setAttribute("text-anchor", "middle");
        txt.setAttribute("fill", "#cbd5e1");
        txt.setAttribute("font-size", "9");
        txt.textContent = String(cnt);
        svg.appendChild(txt);
      }
    });

    const thrX = padL + currentThreshold * innerW;
    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", String(thrX));
    line.setAttribute("x2", String(thrX));
    line.setAttribute("y1", String(padT));
    line.setAttribute("y2", String(padT + innerH));
    line.setAttribute("stroke", "#f8fafc");
    line.setAttribute("stroke-width", "1.5");
    line.setAttribute("stroke-dasharray", "3,2");
    svg.appendChild(line);

    ["0.0", "0.5", "0.76", "1.0"].forEach((lbl) => {
      const pos = lbl === "0.76" ? currentThreshold : Number(lbl);
      const t = document.createElementNS(ns, "text");
      t.setAttribute("x", String(padL + pos * innerW));
      t.setAttribute("y", String(h - 6));
      t.setAttribute("text-anchor", "middle");
      t.setAttribute("fill", "#8a99b5");
      t.setAttribute("font-size", "9.5");
      t.textContent = lbl;
      svg.appendChild(t);
    });
    container.appendChild(svg);
  }

  function refreshDynamicBenchmarks() {
    if (!benchmarksData) return;
    renderPerClassTable(benchmarksData.per_class || []);

    const selPanel = $("selected-attack-panel");
    const allPanel = $("all-attacks-panel");
    if (selectedBenchAttack === "ALL") {
      selPanel.classList.add("hidden");
      allPanel.classList.remove("hidden");
      return;
    }

    selPanel.classList.remove("hidden");
    allPanel.classList.add("hidden");
    const row = (benchmarksData.per_class || []).find((r) => r.class === selectedBenchAttack);
    if (!row) return;

    const risk = attackRiskOf(row.class);
    $("ba-name").textContent = row.class;
    $("ba-risk").textContent = risk;
    $("ba-risk").className = `risk-badge risk-${risk}`;
    $("ba-small-note").classList.toggle("hidden", !(Number(row.support) < 10));
    $("ba-tactic").textContent = row.tactic || "—";
    $("ba-tech").textContent = row.technique || "—";
    $("ba-support").textContent = Number(row.support).toLocaleString();
    $("ba-prec").innerHTML = ""; renderCellVal($("ba-prec"), row.precision, "", 4);
    $("ba-rec").innerHTML = ""; renderCellVal($("ba-rec"), row.recall, "", 4);
    $("ba-f1").innerHTML = ""; renderCellVal($("ba-f1"), row.f1, "", 4);
    $("ba-f1").className = "dm-val";
    const fv = Number(row.f1);
    if (row.f1 !== null && row.f1 !== undefined) {
      $("ba-f1").classList.add(fv >= 0.99 ? "f1-green" : fv >= 0.90 ? "f1-amber" : "f1-red");
    }
    $("ba-flagged").innerHTML = ""; renderCellVal($("ba-flagged"), row.flagged);

    const testPct = parsePctNum(row.flagged);
    $("cmp-bar-test").style.width = `${testPct !== null ? Math.min(100, testPct) : 0}%`;
    $("cmp-val-test").textContent = testPct !== null ? `${testPct.toFixed(2)}%` : "—";

    const st = sessionStats[row.class];
    if (!st || !st.flows_scored) {
      $("bb-empty").classList.remove("hidden");
      $("bb-body").classList.add("hidden");
      $("cmp-bar-sess").style.width = "0%";
      $("cmp-val-sess").textContent = "No flows yet";
      $("cmp-summary").textContent = testPct !== null ? `Test set ${testPct.toFixed(2)}% vs No flows yet` : "—";
      return;
    }

    $("bb-empty").classList.add("hidden");
    $("bb-body").classList.remove("hidden");
    const sessPct = (st.flagged / st.flows_scored) * 100;
    const rfPct = st.flagged > 0 ? `${((st.rf_correct / st.flagged) * 100).toFixed(1)}%` : "—";
    const meanScore = st.score_sum / st.flows_scored;
    $("bb-launches").textContent = String(st.launches || 0);
    $("bb-flows").textContent = String(st.flows_scored);
    $("bb-flagged").textContent = `${st.flagged} (${sessPct.toFixed(1)}%)`;
    $("bb-rf").textContent = `${st.rf_correct} (${rfPct})`;
    $("bb-scores").textContent = `${Number(st.score_min).toFixed(3)} / ${meanScore.toFixed(3)} / ${Number(st.score_max).toFixed(3)}`;
    $("bb-blocks").textContent = String(st.blocks || 0);
    $("bb-first-alert").textContent = st.first_alert_s !== null && st.first_alert_s !== undefined ? `${st.first_alert_s} s` : "—";
    $("bb-ttb").textContent = st.time_to_block_s !== null && st.time_to_block_s !== undefined ? `${st.time_to_block_s} s` : "—";
    const enfVal = st.last_enforcement || "PENDING";
    $("bb-enf").textContent = enfVal.replace(/_/g, "-");
    $("bb-enf").className = `enf-badge enf-${enfVal.toLowerCase()}`;
    renderHistogramSvg(st.histogram);

    $("cmp-bar-sess").style.width = `${Math.min(100, sessPct)}%`;
    $("cmp-val-sess").textContent = `${sessPct.toFixed(1)}%`;
    $("cmp-summary").textContent = testPct !== null ? `Test set ${testPct.toFixed(2)}% vs This session ${sessPct.toFixed(1)}%` : `This session ${sessPct.toFixed(1)}%`;
  }

  function renderPerClassTable(rows) {
    const tbl = $("bench-per-class-table");
    tbl.innerHTML = "";
    const cols = [
      { key: "class", label: "Class" },
      { key: "support", label: "Test flows" },
      { key: "precision", label: "Precision" },
      { key: "recall", label: "Recall" },
      { key: "f1", label: "F1" },
      { key: "flagged", label: "Flagged @ 0.7623" },
      { key: "sess_flows", label: "Session flows" },
      { key: "sess_flagged", label: "Session flagged %" },
      { key: "tactic", label: "MITRE tactic" },
      { key: "technique", label: "Technique" },
    ];
    const enriched = rows.map((r) => {
      const s = sessionStats[r.class];
      const sf = s && s.flows_scored ? s.flows_scored : null;
      const sp = sf ? (s.flagged / sf) * 100 : null;
      return { ...r, sess_flows: sf, sess_flagged: sp };
    });
    const sorted = [...enriched].sort((a, b) => {
      const av = a[perClassSort.key];
      const bv = b[perClassSort.key];
      let cmp = 0;
      if (typeof av === "number" && typeof bv === "number") cmp = av - bv;
      else cmp = String(av ?? "").localeCompare(String(bv ?? ""));
      return perClassSort.asc ? cmp : -cmp;
    });

    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    cols.forEach((c) => {
      const th = document.createElement("th");
      const arrow = perClassSort.key === c.key ? (perClassSort.asc ? " ▲" : " ▼") : "";
      th.textContent = `${c.label}${arrow}`;
      th.addEventListener("click", () => {
        if (perClassSort.key === c.key) perClassSort.asc = !perClassSort.asc;
        else { perClassSort.key = c.key; perClassSort.asc = true; }
        renderPerClassTable(rows);
      });
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = document.createElement("tbody");
    sorted.forEach((r) => {
      const tr = document.createElement("tr");
      if (r.class !== "BENIGN") {
        tr.className = "clickable-row";
        tr.addEventListener("click", () => {
          followLiveAttack = false;
          $("toggle-follow").checked = false;
          selectBenchAttack(r.class, false);
        });
      }
      cols.forEach((c) => {
        const td = document.createElement("td");
        if (c.key === "class") {
          td.textContent = r.class;
          if (Number(r.support) < 10) {
            const note = document.createElement("span");
            note.className = "row-note";
            note.textContent = "too few test flows to judge";
            td.appendChild(note);
          }
        } else if (c.key === "support") {
          td.textContent = Number(r.support).toLocaleString();
        } else if (c.key === "precision" || c.key === "recall") {
          renderCellVal(td, r[c.key], "", 4);
        } else if (c.key === "f1") {
          renderCellVal(td, r.f1, "", 4);
          const fv = Number(r.f1);
          if (fv >= 0.99) td.classList.add("f1-green");
          else if (fv >= 0.90) td.classList.add("f1-amber");
          else td.classList.add("f1-red");
        } else if (c.key === "sess_flows") {
          if (r.sess_flows === null) { td.textContent = "No flows yet"; td.classList.add("muted-val"); }
          else td.textContent = String(r.sess_flows);
        } else if (c.key === "sess_flagged") {
          if (r.sess_flagged === null) { td.textContent = "No flows yet"; td.classList.add("muted-val"); }
          else td.textContent = `${r.sess_flagged.toFixed(1)}%`;
        } else {
          renderCellVal(td, r[c.key]);
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
  }

  async function loadBenchmarksOnce() {
    if (benchmarksLoaded) return;
    try {
      const resp = await fetch("/api/benchmarks");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      benchmarksData = await resp.json();
      benchmarksLoaded = true;
      $("bench-dataset").textContent = benchmarksData.dataset || "";
      renderDeployedCards(benchmarksData.deployed || []);
      renderAttackSelector();
      refreshDynamicBenchmarks();

      const stressBox = $("bench-stress");
      stressBox.innerHTML = "";
      (benchmarksData.stress || []).forEach((s) => {
        const item = document.createElement("div");
        item.className = "stress-item";
        const k = document.createElement("span");
        k.className = "kv-k";
        k.textContent = s.test;
        const v = document.createElement("span");
        v.className = "stress-val";
        renderCellVal(v, s.value);
        item.appendChild(k);
        item.appendChild(v);
        stressBox.appendChild(item);
      });

      $("bench-status").classList.add("hidden");
      $("bench-content").classList.remove("hidden");
    } catch (_err) {
      $("bench-status").textContent = "Benchmarks unavailable.";
    }
  }

  function switchTab(which) {
    const isLive = which === "live";
    const isBench = which === "benchmarks";
    const isArch = which === "architecture";
    $("tab-live").classList.toggle("active", isLive);
    $("tab-live").setAttribute("aria-selected", String(isLive));
    $("tab-benchmarks").classList.toggle("active", isBench);
    $("tab-benchmarks").setAttribute("aria-selected", String(isBench));
    $("tab-architecture").classList.toggle("active", isArch);
    $("tab-architecture").setAttribute("aria-selected", String(isArch));
    $("view-live").classList.toggle("hidden", !isLive);
    $("view-benchmarks").classList.toggle("hidden", !isBench);
    $("view-architecture").classList.toggle("hidden", !isArch);
    positionToastContainer();
    if (isBench) loadBenchmarksOnce();
  }

  function initArchitectureImages() {
    const overlay = $("img-overlay");
    const overlayImg = $("img-overlay-img");
    const overlayTitle = $("img-overlay-title");
    const closeBtn = $("img-overlay-close");

    function closeOverlay() {
      overlay.classList.add("hidden");
      overlayImg.setAttribute("src", "");
    }

    document.querySelectorAll(".arch-img-wrap").forEach((wrap) => {
      const img = wrap.querySelector(".arch-img");
      const missing = wrap.querySelector(".arch-img-missing");
      if (!img || !missing) return;
      img.addEventListener("error", () => {
        img.classList.add("hidden");
        missing.classList.remove("hidden");
      });
      img.addEventListener("load", () => {
        img.classList.remove("hidden");
        missing.classList.add("hidden");
      });
      if (img.complete && img.naturalWidth === 0) {
        img.classList.add("hidden");
        missing.classList.remove("hidden");
      }
      img.addEventListener("click", () => {
        if (img.classList.contains("hidden")) return;
        overlayTitle.textContent = wrap.dataset.title || "";
        overlayImg.setAttribute("src", wrap.dataset.src || img.getAttribute("src"));
        overlayImg.setAttribute("alt", img.getAttribute("alt") || "");
        overlay.classList.remove("hidden");
      });
    });

    closeBtn.addEventListener("click", closeOverlay);
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) closeOverlay();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !overlay.classList.contains("hidden")) {
        closeOverlay();
      }
    });
  }

  async function init() {
    updateClock();
    setInterval(updateClock, 1000);
    window.addEventListener("resize", positionToastContainer);
    positionToastContainer();

    $("tab-live").addEventListener("click", () => switchTab("live"));
    $("tab-benchmarks").addEventListener("click", () => switchTab("benchmarks"));
    $("tab-architecture").addEventListener("click", () => switchTab("architecture"));
    initArchitectureImages();
    $("btn-start").addEventListener("click", () => postJson("/api/start"));
    $("btn-stop").addEventListener("click", () => postJson("/api/stop"));
    $("btn-reset").addEventListener("click", async () => {
      clearFeeds();
      const st = await postJson("/api/reset");
      updateStatus(st);
    });
    $("btn-launch").addEventListener("click", async () => {
      if (!selectedAttack) return;
      await postJson("/api/launch", { attack: selectedAttack.name });
    });
    $("btn-copy").addEventListener("click", async () => {
      const txt = $("vm-cmd").value;
      if (navigator.clipboard) await navigator.clipboard.writeText(txt);
    });
    $("btn-pause-log").addEventListener("click", () => {
      logPaused = !logPaused;
      $("btn-pause-log").textContent = logPaused ? "Resume" : "Pause";
    });
    $("s3-unblock-btn").addEventListener("click", () => handleUnblock(stage3Src));
    $("toggle-follow").addEventListener("change", (e) => { followLiveAttack = Boolean(e.target.checked); });

    const [attResp, stResp] = await Promise.all([
      fetch("/api/attacks").then((r) => r.json()),
      fetch("/api/state").then((r) => r.json()),
    ]);
    renderAttacks(attResp.attacks || []);
    restoreFromState(stResp);
    connectSSE();
  }

  init();
})();
