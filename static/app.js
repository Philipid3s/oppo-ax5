"use strict";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const mib = (b) => (b / 1048576).toFixed(0) + " MiB";

const S = {
  info: null,
  fb: null,
  rec: JSON.parse(localStorage.getItem("rec") || "null"),
  image: localStorage.getItem("image") || "",
  images: [],
  status: null,
};

// ------------------------------------------------------------------ api
async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "ax5-flasher" },
    body: JSON.stringify(body),
  };
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({ error: "Bad response" }));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

// ------------------------------------------------------------------ log & jobs
const logEl = $("#log");
function log(line) {
  logEl.textContent += line + "\n";
  logEl.scrollTop = logEl.scrollHeight;
}
let watchedJob = null;
function setJob(j) {
  $("#jobTitle").textContent = j.title + (j.dry_run ? " (dry run)" : "");
  const p = $("#jobStatus");
  p.textContent = j.status || "";
  p.className = "pill " + ({ running: "run", done: "ok", failed: "bad", cancelled: "cancel" }[j.status] || "");
  const bar = $("#jobProgress");
  const showBar = j.progress !== null && j.progress !== undefined && j.status === "running";
  bar.hidden = !showBar;
  if (showBar) bar.value = j.progress;
  $("#jobPct").textContent = showBar ? `${j.progress}%` : "";
  $("#btnCancel").hidden = !(j.cancellable && j.status === "running");
}

function watchJob(id, onDone, since = 0) {
  watchedJob = id;
  const tick = async () => {
    try {
      const j = await api(`/api/job/${id}?since=${since}`);
      j.log.forEach(log);
      since = j.next;
      if (watchedJob === id) setJob(j);
      if (j.status === "running") return setTimeout(tick, 600);
      onDone && onDone(j);
    } catch (e) {
      log("!!! " + e.message);
    }
  };
  tick();
}

async function runAction(action, params = {}, onDone) {
  try {
    const res = await api("/api/action", { action, params });
    watchJob(res.job, onDone);
  } catch (e) {
    log("!!! " + e.message);
    setJob({ title: action, status: "failed" });
  }
}

$("#btnCancel").addEventListener("click", async () => {
  if (!watchedJob) return;
  try { await api(`/api/job/${watchedJob}/cancel`, {}); } catch (e) { log("!!! " + e.message); }
});

// Re-attach to a job that is still running after a page reload.
(async () => {
  try {
    const jobs = await api("/api/jobs");
    const running = jobs.find((j) => j.status === "running");
    if (running) {
      log(`Re-attaching to running job: ${running.title}`);
      watchJob(running.id, () => loadImages());
    }
  } catch (e) { /* server not ready */ }
})();

// ------------------------------------------------------------------ navigation
function go(step) {
  $$("nav button").forEach((b) => b.classList.toggle("active", b.dataset.step == step));
  $$("main section").forEach((s) => s.classList.toggle("active", s.dataset.step == step));
  if (step == 4) { renderVariant(); loadCatalog(); loadImages(); }
  if (step == 5) { loadImages().then(renderSummary); }
}
$$("nav button").forEach((b) => b.addEventListener("click", () => go(b.dataset.step)));
document.addEventListener("click", (e) => {
  const g = e.target.closest("[data-goto]");
  if (g) go(g.dataset.goto);
  const a = e.target.closest("[data-action]");
  if (a) runAction(a.dataset.action, {}, () => setTimeout(pollStatus, 1500));
});

// ------------------------------------------------------------------ dry run
const dry = $("#dryRun");
dry.addEventListener("change", async () => {
  if (!dry.checked && !confirm("Turn OFF dry run?\n\nUnlock and flash buttons will then really change the phone.")) {
    dry.checked = true;
    return;
  }
  const r = await api("/api/settings", { dry_run: dry.checked });
  applyDry(r.dry_run);
  log(`Dry run ${r.dry_run ? "ON" : "OFF"}`);
});
function applyDry(on) {
  dry.checked = on;
  $("#dryBanner").classList.toggle("hidden", !on);
}

// ------------------------------------------------------------------ step 1: status
function devList(list) {
  if (!list.length) return '<span class="muted">none</span>';
  return list.map((d) => {
    const cls = d.state === "device" || d.state.startsWith("fastboot") ? "ok" : "warn";
    return `<span class="pill ${cls}">${esc(d.state)}</span> ${esc(d.model || "")} <span class="muted">${esc(d.serial)}</span>`;
  }).join("<br>");
}
async function pollStatus() {
  try {
    const s = await api("/api/status");
    S.status = s;
    applyDry(s.dry_run);
    let hint = "";
    if (s.adb_devices.some((d) => d.state === "unauthorized")) hint = "Accept the USB debugging prompt on the phone.";
    else if (!s.adb_devices.length && !s.fastboot_devices.length) hint = "No phone detected. Check the cable and the checklist.";
    else if (s.fastboot_devices.length) hint = "Phone is in fastboot (bootloader) mode.";
    else hint = "Phone connected. Go to step 2.";
    $("#connStatus").innerHTML = `
      <dt>adb</dt><dd>${s.adb ? esc(s.adb) : '<span class="pill bad">not found</span>'}</dd>
      <dt>fastboot</dt><dd>${s.fastboot ? esc(s.fastboot) : '<span class="pill bad">not found</span>'}</dd>
      <dt>adb devices</dt><dd>${devList(s.adb_devices)}</dd>
      <dt>fastboot devices</dt><dd>${devList(s.fastboot_devices)}</dd>
      <dt>Status</dt><dd><b>${esc(hint)}</b>${s.busy ? ' <span class="pill run">operation running</span>' : ""}</dd>`;
  } catch (e) {
    $("#connStatus").innerHTML = `<dt>Error</dt><dd>${esc(e.message)}</dd>`;
  }
}
setInterval(pollStatus, 3000);
pollStatus();

// ------------------------------------------------------------------ step 2: inspect
const yn = (v) => (v === true ? '<span class="pill ok">yes</span>' : v === false ? '<span class="pill bad">no</span>' : esc(v || "—"));

$("#btnInspect").addEventListener("click", async () => {
  $("#inspectOut").innerHTML = '<p class="muted">Reading…</p>';
  try {
    const i = await api("/api/inspect/adb");
    S.info = i;
    S.rec = i.recommended;
    localStorage.setItem("rec", JSON.stringify(S.rec));
    log(`Device: ${i.brand} ${i.model} (${i.device}), Android ${i.android}, recommended GSI variant ${i.recommended.variant}`);
    $("#inspectOut").innerHTML = `
      <div class="grid2">
        <div class="card"><h3>Device</h3><dl class="kv">
          <dt>Model</dt><dd>${esc(i.brand)} ${esc(i.model)}</dd>
          <dt>Device / board</dt><dd>${esc(i.device)} / ${esc(i.board)}</dd>
          <dt>Android</dt><dd>${esc(i.android)} (SDK ${esc(i.sdk)})</dd>
          <dt>Build</dt><dd>${esc(i.build)}</dd>
          <dt>Security patch</dt><dd>${esc(i.security_patch)}</dd>
          <dt>CPU ABI</dt><dd>${esc(i.cpu_abi)} · kernel ${esc(i.kernel_arch)}</dd>
          <dt>Battery</dt><dd>${i.battery && i.battery.level != null
            ? `<span class="pill ${i.battery.level >= 50 ? "ok" : "bad"}">${esc(i.battery.level)}%</span>${i.battery.powered ? " charging" : ""}`
            : "—"}</dd>
          <dt>Serial</dt><dd>${esc(i.serial)}</dd>
        </dl></div>
        <div class="card"><h3>Treble &amp; bootloader</h3><dl class="kv">
          <dt>Treble</dt><dd>${yn(i.treble)}</dd>
          <dt>A/B updates</dt><dd>${yn(i.ab_update)}</dd>
          <dt>System-as-root</dt><dd>${yn(i.system_as_root)}</dd>
          <dt>Dynamic partitions</dt><dd>${yn(i.dynamic_partitions)}</dd>
          <dt>VNDK</dt><dd>${esc(i.vndk_version || "—")}${i.vndk_lite ? " (lite)" : ""}</dd>
          <dt>OEM unlock supported</dt><dd>${esc(i.oem_unlock_supported || "not reported")}</dd>
          <dt>OEM unlock allowed</dt><dd>${esc(i.oem_unlock_allowed || "not reported")}</dd>
          <dt>Verified boot</dt><dd>${esc(i.verified_boot_state || "—")}</dd>
        </dl></div>
      </div>
      <div class="card"><h3>Recommended GSI variant</h3>
        <div class="variant">${esc(i.recommended.variant)}</div>
        <p class="muted">${esc(i.recommended.arch)} · ${i.recommended.partition === "ab" ? "A/B (system-as-root)" : "A-only"} · vanilla · no root</p>
        ${i.warnings.length ? `<ul class="warn">${i.warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : ""}
        ${i.notes.length ? `<ul>${i.notes.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : ""}
      </div>
      <div class="actions"><button class="primary" data-goto="3">Next: bootloader →</button></div>`;
  } catch (e) {
    $("#inspectOut").innerHTML = `<div class="card warn">${esc(e.message)}</div>`;
  }
});
$("#btnBackup").addEventListener("click", () => runAction("backup"));

// ------------------------------------------------------------------ step 3: bootloader
$("#btnFbInspect").addEventListener("click", async () => {
  try {
    const f = await api("/api/inspect/fastboot");
    S.fb = f;
    const v = f.vars;
    const unl = (v.unlocked || "").toLowerCase();
    $("#fbOut").innerHTML = `<div class="card"><h3>Bootloader</h3><dl class="kv">
      <dt>Unlocked</dt><dd>${unl === "yes" ? '<span class="pill ok">yes</span>' : unl === "no" ? '<span class="pill bad">no</span>' : esc(v.unlocked || "not reported")}</dd>
      ${Object.entries(v).filter(([k]) => k !== "unlocked").map(([k, val]) => `<dt>${esc(k)}</dt><dd>${esc(val ?? "—")}</dd>`).join("")}
      </dl></div>`;
  } catch (e) {
    $("#fbOut").innerHTML = `<div class="card warn">${esc(e.message)}</div>`;
  }
});
const unlockInput = $("#unlockConfirm");
unlockInput.addEventListener("input", () => ($("#btnUnlock").disabled = unlockInput.value !== "UNLOCK"));
$("#btnUnlock").addEventListener("click", () => {
  if (!dry.checked && !confirm("Really unlock? This ERASES ALL DATA on the phone.")) return;
  runAction("unlock", { confirm: unlockInput.value });
  unlockInput.value = "";
  $("#btnUnlock").disabled = true;
});

// ------------------------------------------------------------------ step 4: GSI
function parseAsset(name) {
  const n = name.toLowerCase();
  let arch = null;
  if (/a64|binder64/.test(n)) arch = "a64";
  else if (/arm64/.test(n)) arch = "arm64";
  else if (/(^|[-_])arm(32)?([-_.]|$)/.test(n)) arch = "arm";
  let part = null;
  if (/aonly/.test(n)) part = "aonly";
  else if (/[-_]ab([-_.]|$)/.test(n)) part = "ab";
  else {
    const m = n.match(/_([ab])[vgof][ns]?([-_.]|$)/);
    if (m) part = m[1] === "a" ? "aonly" : "ab";
  }
  const vanilla = /vanilla|_[ab]v[ns]?([-_.]|$)/.test(n);
  const vndklite = /vndklite/.test(n);
  return { arch, part, vanilla, vndklite };
}
function assetScore(name) {
  if (!S.rec) return { match: false, label: "" };
  const a = parseAsset(name);
  const archOk = a.arch === S.rec.arch;
  // phh/TrebleDroid stopped publishing A-only images at Android 11; their A/B images also target A-only phones.
  const partOk = a.part === S.rec.partition || (S.rec.partition === "aonly" && a.part === "ab");
  const match = archOk && partOk;
  const tags = [a.arch || "?", a.part || "?", a.vanilla ? "vanilla" : "", a.vndklite ? "vndklite" : ""].filter(Boolean);
  if (match && a.part !== S.rec.partition) tags.push("A/B image on A-only phone");
  return { match, best: match && a.vanilla && (a.vndklite === !!S.rec.vndk_lite), label: tags.join(" · ") };
}

function renderVariant() {
  const box = $("#variantBox");
  if (!S.rec) {
    box.innerHTML = `Run <b>Read device info</b> in step 2 first, so the matching variant is known.
      <span class="muted">You can still browse and download.</span>`;
    return;
  }
  box.innerHTML = `<h3>Your phone needs</h3><div class="variant">${esc(S.rec.variant)}</div>
    <p class="muted">${esc(S.rec.arch)} · ${S.rec.partition === "ab" ? "A/B (system-as-root)" : "A-only"}${S.rec.vndk_lite ? " · vndklite" : ""}.
    Matching files are marked <span class="pill ok">match</span>. Prefer <b>vanilla</b> builds: lightest, no Google apps.</p>`;
}

let catalogLoaded = false;
async function loadCatalog() {
  if (catalogLoaded) return;
  try {
    const c = await api("/api/catalog");
    catalogLoaded = true;
    $("#catalog").innerHTML = c.sources.map((s) => `
      <div class="card" data-src="${esc(s.id)}">
        <h3>${esc(s.name)} ${s.lightweight ? '<span class="pill ok">lightweight</span>' : ""}</h3>
        <div>${esc(s.summary)}</div>
        ${s.tip ? `<div class="muted small">Tip: ${esc(s.tip)}</div>` : ""}
        <div class="actions">
          <a href="${esc(s.page)}" target="_blank" rel="noopener"><button>Open page ↗</button></a>
          ${s.github ? `<button class="primary" data-releases="${esc(s.github)}">List files</button>` : ""}
        </div>
        <div class="releases"></div>
      </div>`).join("") +
      `<div class="card"><h3>Naming guide</h3><ul class="small">${c.naming.map((n) => `<li>${esc(n)}</li>`).join("")}</ul></div>`;
  } catch (e) {
    $("#catalog").innerHTML = `<div class="card warn">${esc(e.message)}</div>`;
  }
}

$("#catalog").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-releases]");
  if (b) {
    const out = b.closest(".card").querySelector(".releases");
    out.innerHTML = '<p class="muted">Loading from GitHub…</p>';
    try {
      const rels = await api("/api/releases?repo=" + encodeURIComponent(b.dataset.releases));
      out.innerHTML = rels.map((r, idx) => {
        const rows = r.assets.map((a) => ({ a, s: assetScore(a.name) }))
          .sort((x, y) => (y.s.best - x.s.best) || (y.s.match - x.s.match));
        const nMatch = rows.filter((x) => x.s.match).length;
        return `<details ${idx === 0 ? "open" : ""}>
          <summary><b>${esc(r.name || r.tag)}</b> <span class="muted small">${esc((r.date || "").slice(0, 10))}</span>
            ${S.rec ? (nMatch ? `<span class="pill ok">${nMatch} match</span>` : '<span class="pill">no match</span>') : ""}</summary>
          <table class="tbl small">${rows.map(({ a, s }) => `
            <tr class="${s.match ? "match" : ""}"><td>${esc(a.name)}<br><span class="muted">${esc(s.label)} · ${mib(a.size)}</span></td>
            <td>${s.best ? '<span class="pill ok">best</span>' : s.match ? '<span class="pill ok">match</span>' : ""}</td>
            <td><button class="small" data-dl="${esc(a.url)}" data-name="${esc(a.name)}" data-sha="${esc(a.sha256 || "")}">Download</button></td></tr>`).join("")}
          </table></details>`;
      }).join("") || '<p class="muted">No image files found.</p>';
    } catch (err) {
      out.innerHTML = `<p class="muted">${esc(err.message)}</p>`;
    }
  }
  const d = e.target.closest("[data-dl]");
  if (d) startDownload(d.dataset.dl, d.dataset.name, d.dataset.sha);
});

function startDownload(url, name, sha256) {
  log(`Starting download of ${name || url}`);
  const params = { url };
  if (name) params.name = name;
  if (sha256) params.sha256 = sha256;
  runAction("download", params, (j) => {
    loadImages();
    if (j.result && j.result.file) selectImage(j.result.file);
  });
}
$("#btnDownload").addEventListener("click", () => {
  const url = $("#dlUrl").value.trim();
  if (url) startDownload(url);
});

async function loadImages() {
  try {
    S.images = await api("/api/images");
  } catch (e) {
    log("!!! " + e.message);
    return;
  }
  const t = $("#imageTable");
  if (!S.images.length) {
    t.innerHTML = '<tr><td class="muted">No files yet.</td></tr>';
  } else {
    t.innerHTML = "<tr><th>File</th><th>Folder</th><th>Size</th><th>Variant</th><th></th></tr>" +
      S.images.map((f) => {
        const s = assetScore(f.name);
        return `<tr class="${f.name === S.image ? "selected" : ""}">
          <td>${esc(f.name)} ${f.name === S.image ? '<span class="pill ok">selected</span>' : ""}</td>
          <td>${esc(f.folder)}</td><td>${mib(f.size)}</td>
          <td class="small">${esc(s.label)} ${s.match ? '<span class="pill ok">match</span>' : ""}${f.kind ? ` · ${esc(f.kind)}` : ""}${f.fs_size ? ` · fs ${mib(f.fs_size)}` : ""}${f.sha256 ? `<br><span class="muted" title="SHA-256">${esc(f.sha256.slice(0, 16))}…</span>` : ""}</td>
          <td><button class="small" data-select="${esc(f.name)}">Use this</button>
              ${/\.(xz|gz|zip)$/i.test(f.name) ? `<button class="small" data-prepare="${esc(f.name)}">Decompress</button>` : ""}</td></tr>`;
      }).join("");
  }
  const vb = $("#optVbmeta");
  const cur = vb.value;
  vb.innerHTML = '<option value="">none</option>' + S.images.filter((f) => /vbmeta/i.test(f.name))
    .map((f) => `<option ${f.name === cur ? "selected" : ""}>${esc(f.name)}</option>`).join("");
}
function selectImage(name) {
  S.image = name;
  localStorage.setItem("image", name);
  log(`Selected image: ${name}`);
  loadImages();
}
$("#imageTable").addEventListener("click", (e) => {
  const s = e.target.closest("[data-select]");
  if (s) selectImage(s.dataset.select);
  const p = e.target.closest("[data-prepare]");
  if (p) runAction("prepare", { image: p.dataset.prepare }, (j) => {
    if (j.result && j.result.image) selectImage(j.result.image);
  });
});
$("#btnRefreshImages").addEventListener("click", loadImages);

// ------------------------------------------------------------------ step 5: flash
function renderSummary() {
  const img = S.images.find((f) => f.name === S.image);
  const s = img ? assetScore(img.name) : null;
  const fbDev = S.status ? S.status.fastboot_devices : [];
  const unl = S.fb ? (S.fb.vars.unlocked || "not reported") : "unknown (read it in step 3)";
  $("#flashSummary").innerHTML = `
    <dt>Phone</dt><dd>${S.info ? esc(`${S.info.brand} ${S.info.model}, Android ${S.info.android}`) : '<span class="muted">not inspected</span>'}</dd>
    <dt>Needed variant</dt><dd>${S.rec ? esc(S.rec.variant) : "—"}</dd>
    <dt>Fastboot mode</dt><dd>${fbDev.length ? '<span class="pill ok">yes</span>' : '<span class="pill bad">no</span> use "Reboot to bootloader" in step 3'}</dd>
    <dt>Bootloader unlocked</dt><dd>${esc(unl)}</dd>
    <dt>Image</dt><dd>${img ? `${esc(img.name)} (${mib(img.size)}) ${s.match ? '<span class="pill ok">matches</span>' : S.rec ? '<span class="pill warn">variant not recognised: double-check</span>' : ""}` : '<span class="pill bad">none selected</span> choose one in step 4'}</dd>
    <dt>Mode</dt><dd>${dry.checked ? '<span class="pill warn">dry run</span> nothing will be written' : '<span class="pill bad">LIVE</span> the phone will be changed'}</dd>`;
}
const flashInput = $("#flashConfirm");
flashInput.addEventListener("input", () => ($("#btnFlash").disabled = flashInput.value !== "FLASH"));
$("#btnFlash").addEventListener("click", () => {
  if (!S.image) return alert("Select an image in step 4 first.");
  if (!dry.checked && !confirm(`Flash ${S.image} to the phone's system partition?\n\nThis replaces the OS${$("#optWipe").checked ? " and ERASES ALL DATA" : ""}.`)) return;
  const params = {
    confirm: flashInput.value,
    image: S.image,
    wipe: $("#optWipe").checked,
    reboot: $("#optReboot").checked,
  };
  if ($("#optVbmeta").value) params.vbmeta = $("#optVbmeta").value;
  runAction("flash", params, () => loadImages());
  flashInput.value = "";
  $("#btnFlash").disabled = true;
});

$("#btnClearLog").addEventListener("click", () => (logEl.textContent = ""));
dry.addEventListener("change", () => $("main section[data-step='5']").classList.contains("active") && renderSummary());
log("AX5 Flasher ready. Connect the phone (step 1).");
