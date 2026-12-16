"use strict";
// Mostik dashboard: decrypts data.enc in the browser (AES-GCM, key from the password via PBKDF2) and draws 7 tabs.
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const nf = new Intl.NumberFormat("en-US");
const fmt = (v, d = 0) => (v == null || Number.isNaN(v) ? "–" : nf.format(Number(v.toFixed ? v.toFixed(d) : v)));
const KEY = "mostik-dash-pw";
let D = null;

// ── unlock ────────────────────────────────────────────────────────────────
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function decrypt(pw) {
  const r = await fetch("data.enc?t=" + Date.now(), { cache: "no-store" });
  if (!r.ok) throw new Error("No data yet (" + r.status + ")");
  const e = await r.json();
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: b64(e.salt), iterations: e.iter, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(e.iv) }, key, b64(e.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function open(pw, remember) {
  try {
    D = await decrypt(pw);
  } catch (err) {
    $("#lockmsg").textContent = err.name === "OperationError" ? "Wrong password." : err.message;
    localStorage.removeItem(KEY);
    return;
  }
  if (remember) localStorage.setItem(KEY, pw);
  $("#lock").hidden = true; $("#app").hidden = false;
  render();
}
$("#unlock").addEventListener("submit", (e) => { e.preventDefault(); $("#lockmsg").textContent = "Opening…"; open($("#pw").value, $("#remember").checked); });
$("#lockbtn").addEventListener("click", () => { localStorage.removeItem(KEY); location.reload(); });
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".tabs button").forEach((x) => x.setAttribute("aria-selected", x === b));
  document.querySelectorAll(".tab").forEach((t) => (t.hidden = t.id !== b.dataset.tab));
  history.replaceState(null, "", "#" + b.dataset.tab);
}));
let RZ; addEventListener("resize", () => { clearTimeout(RZ); RZ = setTimeout(() => { if (D) { renderToday(D.metrics); renderConversion(); renderTikTok(); } }, 250); });
if (localStorage.getItem(KEY)) open(localStorage.getItem(KEY), true);

// ── charts (plain SVG) ────────────────────────────────────────────────────
const CW = () => Math.max(300, Math.min(1000, (document.querySelector("main")?.clientWidth || innerWidth) - 40));
function lineChart(pts, { h = 190, dashedKey } = {}) {
  const w = CW(), pl = 44, pr = 12, pt = 12, pb = 26;
  const ys = pts.map((p) => p.y).filter((v) => v != null);
  if (!ys.length) return "<p class='muted'>No data yet.</p>";
  let lo = Math.min(...ys), hi = Math.max(...ys);
  if (hi === lo) { hi += 1; lo -= 1; }
  const pad = (hi - lo) * 0.12; lo = Math.max(0, lo - pad); hi += pad;
  const X = (i) => pl + (i * (w - pl - pr)) / Math.max(1, pts.length - 1);
  const Y = (v) => pt + (1 - (v - lo) / (hi - lo)) * (h - pt - pb);
  let solid = "", dashed = "";
  pts.forEach((p, i) => {
    if (p.y == null || i === 0) return;
    const a = pts[i - 1]; if (a.y == null) return;
    const seg = `M${X(i - 1)},${Y(a.y)}L${X(i)},${Y(p.y)}`;
    if (dashedKey && (p[dashedKey] || a[dashedKey])) dashed += seg; else solid += seg;
  });
  const ticks = [lo, (lo + hi) / 2, hi].map((v) => `<text x="${pl - 6}" y="${Y(v) + 4}" text-anchor="end">${fmt(v)}</text><line x1="${pl}" x2="${w - pr}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--line)" />`).join("");
  const step = Math.ceil(pts.length / (w < 500 ? 4 : 7));
  const xl = pts.map((p, i) => (i % step === 0 || i === pts.length - 1) ? `<text x="${X(i)}" y="${h - 6}" text-anchor="middle">${esc(p.x)}</text>` : "").join("");
  const dots = pts.map((p, i) => p.y != null && p.mark ? `<circle cx="${X(i)}" cy="${Y(p.y)}" r="3.5" fill="var(--primary)" />` : "").join("");
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="line chart">${ticks}${xl}
    <path d="${dashed}" stroke="var(--primary)" stroke-width="2.5" fill="none" stroke-dasharray="5 5" opacity=".6"/>
    <path d="${solid}" stroke="var(--primary)" stroke-width="3" fill="none" stroke-linecap="round"/>${dots}</svg>`;
}
function barChart(pts, { h = 160, dec = 0 } = {}) {
  const w = CW(), pl = 44, pr = 8, pt = 10, pb = 26;
  const hi = Math.max(1, ...pts.map((p) => p.y || 0)) * 1.1;
  const bw = (w - pl - pr) / pts.length;
  const Y = (v) => pt + (1 - v / hi) * (h - pt - pb);
  const step = Math.ceil(pts.length / (w < 500 ? 4 : 7));
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="bar chart">
    ${[0, hi / 2, hi].map((v) => `<text x="${pl - 6}" y="${Y(v) + 4}" text-anchor="end">${fmt(v, dec)}</text><line x1="${pl}" x2="${w - pr}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--line)"/>`).join("")}
    ${pts.map((p, i) => `<rect x="${pl + i * bw + bw * 0.15}" y="${Y(p.y || 0)}" width="${bw * 0.7}" height="${Math.max(0, h - pb - Y(p.y || 0))}" rx="3" fill="var(--primary)" opacity="${p.dim ? 0.45 : 1}"><title>${esc(p.x)}: ${fmt(p.y, dec)}</title></rect>${(i % step === 0 || i === pts.length - 1) ? `<text x="${pl + i * bw + bw / 2}" y="${h - 6}" text-anchor="middle">${esc(p.x)}</text>` : ""}`).join("")}
  </svg>`;
}

// ── helpers ───────────────────────────────────────────────────────────────
const short = (d) => { const [, m, dd] = d.split("-"); return `${+dd} ${["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"][+m - 1]}`; };
const pct = (v) => v == null ? "<span class='muted'>–</span>" : v >= 200 ? `<span class="up">▲ ×${fmt(1 + v / 100, 0)}</span>` : `<span class="${v >= 0 ? "up" : "down"}">${v >= 0 ? "▲" : "▼"} ${fmt(Math.abs(v), Math.abs(v) < 10 ? 1 : 0)}%</span>`;
const FMT = { reel: "Reel", trial_reel: "Trial Reel", carousel: "Carousel", image: "Image", story: "Story" };
const titleOf = (p) => p.topic ? `«${p.topic}»` : (p.caption || "").split("\n")[0].slice(0, 80) || "(no caption)";
const vsBadge = (v) => v == null ? "" : `<span class="pill ${v >= 1.5 ? "ok" : v < 0.67 ? "bad" : ""}">${v >= 1 ? "×" + fmt(v, 1) : "×" + fmt(v, 2)} vs typical</span>`;

// ── render ────────────────────────────────────────────────────────────────
function render() {
  const m = D.metrics;
  $("#updated").textContent = " · updated " + new Date(m.updated_at).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  $("#srcnote").textContent = "dashed line = estimated between measured counts";
  renderToday(m); renderPosts(); renderConversion(); renderWorks(); renderAudience(); renderYouTube(); renderTikTok();
  const t = location.hash.slice(1); const b = document.querySelector(`.tabs [data-tab="${t}"]`); if (b) b.click();
}

function renderToday(m) {
  const daily = m.daily || [];
  const last7 = D.posts.filter((p) => (Date.now() - Date.parse(p.published_at)) / 864e5 <= 7 && p.reach != null);
  const best = [...last7].sort((a, b) => b.reach - a.reach)[0];
  const worst = [...last7].filter((p) => p.format !== "carousel").sort((a, b) => a.reach - b.reach)[0];
  const pub = m.publishing || {};
  // alerts
  const al = [];
  (pub.today || []).filter((s) => s.status === "error" || s.status === "missing").forEach((s) => al.push(["bad", `${s.at} ${FMT[s.type] || s.type} did not post (${s.status}).`]));
  if (pub.failed_last_7d) al.push(["warn", `${pub.failed_last_7d} failed post(s) in the last 7 days (re-slotted automatically; causes in the Conversion tab).`]);
  Object.entries(pub.queue_days || {}).forEach(([k, v]) => { if (v < 3) al.push(["bad", `Queue low: ${v} days of ${FMT[k] || k}s left.`]); });
  const y = daily[daily.length - 1], avg7 = daily.slice(-8, -1).reduce((s, d) => s + (d.reach || 0), 0) / Math.max(1, daily.slice(-8, -1).length);
  if (y && avg7 && y.reach < avg7 * 0.6) al.push(["warn", `Reach yesterday ${fmt(y.reach)} is ${fmt(100 - 100 * y.reach / avg7)}% under the 7-day average.`]);
  const real = (m.goals || []).find((g) => g.name === "realistic");
  if (real && m.pace_followers_per_day != null && m.pace_followers_per_day < real.needed_per_day) al.push(["warn", `Follower pace ${fmt(m.pace_followers_per_day, 1)}/day is below the ${fmt(real.needed_per_day, 0)}/day needed for ${real.label}.`]);
  (D.youtube?.alerts || []).filter(([c]) => c !== "info").forEach(([c, t]) => al.push([c, "YouTube: " + t]));
  (D.tiktok?.alerts || []).filter(([c]) => c !== "info").forEach(([c, t]) => al.push([c, t.startsWith("TikTok") ? t : "TikTok: " + t]));
  if (!al.length) al.push(["ok", "All good: nothing needs you today."]);

  const goals = (m.goals || []).map((g) => {
    const p = Math.min(100, 100 * m.followers / g.target), pr = Math.min(100, 100 * (g.projected_at_date || 0) / g.target);
    return `<div class="goal"><div class="goal-head"><span>${esc(g.label)}</span><span class="muted">${fmt(m.followers)} / ${fmt(g.target)}</span></div>
      <div class="bar" aria-hidden="true"><i style="width:${p}%"></i><b style="left:${pr}%" title="projected"></b></div>
      <div class="small muted">Need ${fmt(g.needed_per_day, 0)} a day for ${g.days_left} days · at today's pace: ~${fmt(g.projected_at_date)} on ${short(g.by)}</div></div>`;
  }).join("");
  const k = (label, key) => `<div class="kpi"><div class="l">${label}</div><div class="v">${fmt(m.this_week[key])}</div><div class="small">${pct(m.week_over_week_pct[key])} <span class="muted">vs last week</span></div></div>`;
  const slot = (s) => `<div class="slot ${esc(s.status)}"><span class="t">${esc(s.at)}</span><span class="small">${FMT[s.type] || esc(s.type)}</span><span class="small">${{ ok: "✓ posted", due: "◷ due", error: "✕ failed", missing: "✕ missing", "skipped-late": "↪ moved" }[s.status] || esc(s.status)}</span></div>`;
  $("#today").innerHTML = `
  <div class="grid g2">
    <div class="card hero"><div class="small muted">Followers</div>
      <div class="row"><span class="big">${fmt(m.followers)}</span><span class="pill ${m.pace_followers_per_day > 0 ? "ok" : ""}">+${fmt(m.pace_followers_per_day, 1)} a day</span></div>
      ${goals}</div>
    <div class="card"><h2>Needs you</h2><ul class="alerts">${al.map(([c, t]) => `<li class="${c}">${esc(t)}</li>`).join("")}</ul></div>
  </div>
  <div class="card"><h2>Followers, last ${daily.length} days</h2>${lineChart(daily.map((d) => ({ x: short(d.date), y: d.followers, est: d.followers_source === "estimate", mark: d.followers_source && d.followers_source !== "estimate" })), { dashedKey: "est" })}
    <div class="legend"><span><i style="background:var(--primary)"></i>measured</span><span><i style="background:var(--primary);opacity:.5"></i>estimated</span></div></div>
  <div class="card"><h2>Last 7 days</h2><div class="kpis">${k("Views", "views")}${k("Reach", "reach")}${k("Profile visits", "profile_visits")}${k("Engaged accounts", "accounts_engaged")}${k("Interactions", "total_interactions")}</div></div>
  <div class="card"><h2>Reach per day</h2>${barChart(daily.map((d) => ({ x: short(d.date), y: d.reach, dim: !d.final })))}<p class="note">Lighter bars: the last 3 days, Instagram may still add to them.</p></div>
  <div class="grid g2">
    <div class="card"><h2>Today's posts</h2><div class="slots">${(pub.today || []).map(slot).join("") || "<p class='muted'>No schedule data.</p>"}</div>
      <p class="note">Queued ahead: ${Object.entries(pub.queued_ahead || {}).map(([k, v]) => `${v} ${FMT[k] || k}s (${fmt(pub.queue_days[k], 1)} days)`).join(" · ") || "–"}</p></div>
    <div class="card"><h2>This week's best and weakest</h2>${best ? postCard(best, "top") : ""}${worst && worst !== best ? postCard(worst, "low") : ""}</div>
  </div>`;
}

function postCard(p, cls = "") {
  const reel = p.format === "reel" || p.format === "trial_reel";
  const n = (v, l, d = 0) => `<div><div class="n">${fmt(v, d)}</div><div class="nl">${l}</div></div>`;
  return `<article class="post ${cls}"><div class="head"><div><div class="title">${esc(titleOf(p))}</div>
    <div class="small muted">${esc(p.published_msk)} · <span class="pill brand">${FMT[p.format] || esc(p.format)}</span>${p.style ? ` · ${esc(p.style)}` : ""}${p.experiment ? ` · ${esc(p.experiment)}` : ""}</div></div>
    <a class="small" style="white-space:nowrap" href="${esc(p.permalink)}" target="_blank" rel="noopener">Open ↗</a></div>
    <div class="nums">${n(p.views, "views")}${n(p.reach, "reach")}${reel ? n(p.avg_watch_time_s, "avg watch s", 1) + n(p.three_sec_view_rate, "3-s view %", 0) : n(p.follows_gained, "follows") + n(p.profile_visits, "profile visits")}${n(p.saves, "saves")}${n(p.shares, "shares")}${n(p.engagement_rate, "engagement %", 1)}${n(p.saves_shares_per_1k_reach, "saves+shares /1k", 0)}</div>
    <div class="vs">${vsBadge(p.vs_median?.reach)}</div></article>`;
}

let PF = { fmt: "all", sort: "date" };
function renderPosts() {
  const fmts = ["all", ...new Set(D.posts.map((p) => p.format))];
  let ps = D.posts.filter((p) => PF.fmt === "all" || p.format === PF.fmt);
  const sorters = { date: (a, b) => b.published_at.localeCompare(a.published_at), reach: (a, b) => (b.reach || 0) - (a.reach || 0),
    saves: (a, b) => (b.saves_shares_per_1k_reach || 0) - (a.saves_shares_per_1k_reach || 0), watch: (a, b) => (b.avg_watch_time_s || 0) - (a.avg_watch_time_s || 0) };
  ps = [...ps].sort(sorters[PF.sort]);
  const ranked = [...ps].filter((p) => p.reach != null).sort((a, b) => b.reach - a.reach);
  const top = new Set(ranked.slice(0, 5).map((p) => p.id)), low = new Set(ranked.slice(-5).map((p) => p.id));
  $("#posts").innerHTML = `<div class="filters">${fmts.map((f) => `<button type="button" data-f="${f}" aria-pressed="${PF.fmt === f}">${f === "all" ? "All" : FMT[f] || f}</button>`).join("")}
    <label class="small muted">Sort <select id="psort">${[["date", "Newest"], ["reach", "Reach"], ["saves", "Saves+shares /1k"], ["watch", "Watch time"]].map(([v, l]) => `<option value="${v}" ${PF.sort === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <span class="small muted">${ps.length} posts · green border = top 5 by reach</span></div>
    <div class="plist">${ps.map((p) => postCard(p, top.has(p.id) ? "top" : low.has(p.id) ? "low" : "")).join("")}</div>`;
  $("#posts").querySelectorAll("[data-f]").forEach((b) => b.addEventListener("click", () => { PF.fmt = b.dataset.f; renderPosts(); }));
  $("#psort").addEventListener("change", (e) => { PF.sort = e.target.value; renderPosts(); });
}

// ── conversion: reach → profile visits → follows / link taps, by week ────
function renderConversion() {
  const m = D.metrics, W = (m.conversion_weekly || []).filter((w) => !w.too_small);
  const pub = m.publishing || {}, F = pub.failed || [];
  const last = W[W.length - 1], prev = W[W.length - 2];
  const r = (v, d = 1) => v == null ? "–" : fmt(v, d) + "%";
  const wl = (w) => `${short(w.from)}–${short(w.to)}${w.partial ? ` <span class="pill warn">${w.days} days</span>` : ""}`;
  const kp = (label, key, d = 1, help = "") => `<div class="kpi"><div class="l">${label}</div><div class="v">${key.endsWith("1k_reach") ? fmt(last?.[key], 1) : r(last?.[key], d)}</div>
    <div class="small">${prev && last?.[key] != null && prev[key] ? pct(100 * (last[key] - prev[key]) / prev[key]) + ' <span class="muted">vs week before</span>' : '<span class="muted">' + help + "</span>"}</div></div>`;
  const funnel = last ? [["Reach", last.reach], ["Profile visits", last.profile_visits], ["Net new followers", last.net_follows], ["Bio link taps", last.website_clicks]] : [];
  const fmax = Math.max(1, ...funnel.map((f) => f[1] || 0));
  const stage = (l, v) => `<tr><td>${l}</td><td><div class="row" style="flex-wrap:nowrap;align-items:center"><div class="hbar" style="width:${Math.max(2, Math.round((CW() < 600 ? 120 : 220) * Math.sqrt((v || 0) / fmax)))}px"></div><span class="small">${fmt(v)}</span></div></td></tr>`;
  const st = { error: "✕ failed", "skipped-late": "↪ skipped (late)" };
  const now = (f) => f.posted_later_at_msk ? `posted ${esc(f.posted_later_at_msk)}` : f.rescheduled_at_msk ? `re-slotted to ${esc(f.rescheduled_at_msk)}` : "held (needs a fix first)";
  $("#conversion").innerHTML = !last ? "<div class='card'><p class='muted'>Not enough weeks yet.</p></div>" : `
  <div class="card"><h2>Week of ${wl(last)}</h2><div class="kpis">
    ${kp("Profile visits / reach", "profile_visits_per_reach_pct", 2)}
    ${kp("Follows / profile visits", "follows_per_profile_visit_pct", 1)}
    ${kp("Link taps / profile visits", "link_clicks_per_profile_visit_pct", 1, "no bio link yet")}
    ${kp("Follows per 1,000 reach", "follows_per_1k_reach")}</div>
    <div class="scroll" style="margin-top:12px"><table class="tbl"><tbody>${funnel.map(([l, v]) => stage(l, v)).join("")}</tbody></table></div>
    <p class="note">Bars are square-root scaled so the small steps stay visible. Net new followers = follower count change over the week (${esc(last.net_follows_source)}), so unfollows are already taken off.</p></div>
  <div class="grid g2">
    <div class="card"><h2>Profile visits per 100 reached</h2>${barChart(W.map((w) => ({ x: short(w.from), y: w.profile_visits_per_reach_pct, dim: w.partial })), { dec: 2 })}</div>
    <div class="card"><h2>Follows per 100 profile visits</h2>${barChart(W.map((w) => ({ x: short(w.from), y: w.follows_per_profile_visit_pct, dim: w.partial || w.net_follows_source !== "measured" })), { dec: 0 })}<p class="note">Can pass 100%: people also follow straight from a Reel without opening the profile.</p></div>
  </div>
  <div class="card"><h2>By week</h2><div class="scroll"><table class="tbl"><thead><tr><th>Week</th><th class="num">Reach</th><th class="num">Profile visits</th><th class="num">Visits / reach</th><th class="num">Net follows</th><th class="num">Follows / visits</th><th class="num">Link taps</th><th class="num">Taps / visits</th></tr></thead><tbody>
    ${[...W].reverse().map((w) => `<tr><td>${wl(w)}</td><td class="num">${fmt(w.reach)}</td><td class="num">${fmt(w.profile_visits)}</td><td class="num">${r(w.profile_visits_per_reach_pct, 2)}</td>
      <td class="num">${fmt(w.net_follows)}${w.net_follows_source !== "measured" ? ' <span class="pill">est.</span>' : ""}</td><td class="num">${r(w.follows_per_profile_visit_pct)}</td><td class="num">${fmt(w.website_clicks)}</td><td class="num">${r(w.link_clicks_per_profile_visit_pct)}</td></tr>`).join("")}
  </tbody></table></div><p class="note">Lighter bars and "days" = a week that isn't over yet. Weeks before the account restarted (under 500 reach) are left out. Link taps stay 0 until the bio has a link.</p></div>
  <div class="card"><h2>Failed posts</h2>${F.length && CW() < 600 ? F.map((f) => `<article class="post"><div class="title">${esc(f.at_msk)} · ${FMT[f.type] || esc(f.type)} <span class="small ${f.status === "error" ? "down" : "muted"}">${st[f.status] || esc(f.status)}</span></div>
    <p class="small" style="margin:6px 0"><b>Why:</b> ${esc(f.cause)}</p><p class="small" style="margin:6px 0"><b>What changed:</b> ${esc(f.fix)}</p><p class="small" style="margin:6px 0"><b>Now:</b> ${now(f)}</p></article>`).join("") : F.length ? `<div class="scroll"><table class="tbl"><thead><tr><th>Slot</th><th>What</th><th>Why it failed</th><th>What changed</th><th>Now</th></tr></thead><tbody>
    ${F.map((f) => `<tr><td style="white-space:nowrap">${esc(f.at_msk)}</td><td>${FMT[f.type] || esc(f.type)}<br><span class="small ${f.status === "error" ? "down" : "muted"}">${st[f.status] || esc(f.status)}</span></td><td class="small">${esc(f.cause)}</td><td class="small">${esc(f.fix)}</td><td class="small">${now(f)}</td></tr>`).join("")}
  </tbody></table></div>` : "<p class='muted'>No failed posts.</p>"}</div>`;
}

function groupTable(title, rows, label = (g) => g, note = "") {
  if (!rows?.length) return `<div class="card"><h2>${title}</h2><p class="muted">Not enough labelled posts yet.</p></div>`;
  const max = Math.max(...rows.map((r) => r.avg_reach || 0));
  return `<div class="card"><h2>${title}</h2><div class="scroll"><table class="tbl"><thead><tr><th>Group</th><th class="num">Posts</th><th>Avg reach</th><th class="num">Saves+shares /1k</th><th class="num">Avg watch s</th><th class="num">3-s view %</th></tr></thead><tbody>
    ${rows.map((r) => `<tr><td>${esc(label(r.group))}${r.small_sample ? ' <span class="pill warn">few</span>' : ""}</td><td class="num">${r.n}</td>
      <td><div class="row" style="flex-wrap:nowrap;align-items:center"><div class="hbar" style="width:${Math.round(90 * (r.avg_reach || 0) / max)}px"></div><span class="small">${fmt(r.avg_reach)}</span></div></td>
      <td class="num">${fmt(r.avg_saves_shares_per_1k_reach, 1)}</td><td class="num">${fmt(r.avg_avg_watch_time_s, 1)}</td><td class="num">${fmt(r.avg_three_sec_view_rate, 0)}</td></tr>`).join("")}
    </tbody></table></div>${note ? `<p class="note">${note}</p>` : ""}</div>`;
}
function renderWorks() {
  const g = D.groups;
  const hours = [...(g.hour || [])].sort((a, b) => a.group - b.group);
  $("#works").innerHTML = `<div class="grid g2">
    ${groupTable("By format", g.format, (x) => FMT[x] || x)}
    ${groupTable("By posting hour (Moscow)", hours, (x) => String(x).padStart(2, "0") + ":00", "Older posts from before the 7-a-day plan are included.")}
    ${groupTable("By animation style", g.style, (x) => x, "Only posts with a known style. 'few' = under 5 posts, don't trust it yet.")}
    ${groupTable("By pillar", g.pillar)}
    <div class="span2">${groupTable("Experiments", g.experiment, (x) => x, "Each experiment tests one variable; verdicts are in the experiment log.")}</div></div>`;
}
function renderAudience() {
  const a = D.audience;
  if (!a) { $("#audience").innerHTML = "<div class='card'><p class='muted'>Audience data comes once a week.</p></div>"; return; }
  const bars = (obj, lbl = (k) => k, n = 10) => {
    const e = Object.entries(obj || {}).sort((x, y) => y[1] - x[1]).slice(0, n); const max = Math.max(1, ...e.map((x) => x[1]));
    const tot = Object.values(obj || {}).reduce((s, v) => s + v, 0);
    return `<table class="tbl"><tbody>${e.map(([k, v]) => `<tr><td>${esc(lbl(k))}</td><td><div class="row" style="flex-wrap:nowrap;align-items:center"><div class="hbar" style="width:${Math.round(140 * v / max)}px"></div><span class="small">${fmt(v)} · ${fmt(100 * v / tot, 0)}%</span></div></td></tr>`).join("")}</tbody></table>`;
  };
  const cn = new Intl.DisplayNames(["en"], { type: "region" });
  const ages = Object.fromEntries(Object.entries(a.age || {}).sort());
  $("#audience").innerHTML = `<div class="grid g2">
    <div class="card"><h2>Top countries</h2>${bars(a.country, (k) => { try { return cn.of(k); } catch { return k; } })}</div>
    <div class="card"><h2>Age</h2>${bars(ages, (k) => k, 10)}<h2 style="margin-top:18px">Gender</h2>${bars(a.gender, (k) => ({ F: "Women", M: "Men", U: "Not given" }[k] || k))}</div></div>
    <p class="note">Followers' profile data from Instagram, updated weekly (${esc((a.captured_at || "").slice(0, 10))}). Country level only.</p>`;
}

// ── YouTube ───────────────────────────────────────────────────────────────
let YF = { kind: "all", sort: "date" };
function renderYouTube() {
  const y = D.youtube;
  if (!y) { $("#youtube").innerHTML = "<div class='card'><p class='muted'>YouTube numbers start with the next daily build.</p></div>"; return; }
  const q = y.queue || {}, KIND = { short: "Short", long: "Long video" };
  const kpi = (l, v, sub = "") => `<div class="kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="small muted">${sub}</div></div>`;
  const cov = (k) => q.covered_until?.[k] ? `until ${short(q.covered_until[k])}` : "nothing scheduled";
  let vs = (y.videos || []).filter((v) => YF.kind === "all" || v.kind === YF.kind);
  const sorters = { date: (a, b) => b.published_at.localeCompare(a.published_at), views: (a, b) => (b.views || 0) - (a.views || 0),
    vpd: (a, b) => (b.views_per_day || 0) - (a.views_per_day || 0) };
  vs = [...vs].sort(sorters[YF.sort]);
  const n = (v, l, d = 0) => `<div><div class="n">${fmt(v, d)}</div><div class="nl">${l}</div></div>`;
  const card = (v) => `<article class="post ${v.vs_median_views >= 1.5 ? "top" : v.vs_median_views != null && v.vs_median_views < 0.67 ? "low" : ""}"><div class="head"><div>
      <div class="title">${v.number ? `#${esc(v.number)} · ` : ""}${esc(v.title)}</div>
      <div class="small muted">${esc(v.published_msk)} · <span class="pill brand">${KIND[v.kind] || esc(v.kind)}</span>${v.level ? ` · ${esc(v.level)}` : ""}</div></div>
      <a class="small" style="white-space:nowrap" href="${esc(v.url)}" target="_blank" rel="noopener">Open ↗</a></div>
    <div class="nums">${n(v.views, "views")}${n(v.views_per_day, "views a day", 0)}${n(v.likes, "likes")}${v.comments != null ? n(v.comments, "comments") : ""}${v.avg_view_pct != null ? n(v.avg_view_pct, "% watched", 0) : ""}${v.subs_gained != null ? n(v.subs_gained, "subscribers") : ""}${v.ig_views != null ? n(v.ig_views, "same Reel on Instagram") : ""}</div>
    <div class="vs">${v.vs_median_views == null ? "" : `<span class="pill ${v.vs_median_views >= 1.5 ? "ok" : v.vs_median_views < 0.67 ? "bad" : ""}">×${fmt(v.vs_median_views, v.vs_median_views >= 1 ? 1 : 2)} vs typical ${v.kind === "long" ? "long video" : "Short"}</span>`}</div></article>`;
  const daily = (y.daily || []).filter((d) => d.views_gained != null);
  const subs = (y.daily || []).filter((d) => d.subscribers != null);
  const ad = y.analytics_daily || [];
  $("#youtube").innerHTML = `
  <div class="grid g2">
    <div class="card hero"><div class="small muted">YouTube · Mostik</div>
      <div class="row"><span class="big">${y.subscribers != null ? fmt(y.subscribers) : fmt(y.views_last_7d)}</span><span class="pill">${y.subscribers != null ? "subscribers" : "views, last 7 days"}</span></div>
      <div class="kpis" style="margin-top:12px">${y.subscribers != null ? kpi("Views, 7 days", fmt(y.views_last_7d)) : kpi("Typical Short", fmt(y.median_views?.short), "median views, 2+ days old")}${kpi("Public videos", fmt(y.public_videos), `${fmt(y.shorts)} Shorts · ${fmt(y.longs)} long`)}
        ${kpi("Shorts queued", fmt(q.scheduled_ahead?.short || 0), cov("short"))}${kpi("Long queued", fmt(q.scheduled_ahead?.long || 0), cov("long"))}
        ${kpi("Still to upload", fmt((q.to_upload?.short || 0) + (q.to_upload?.long || 0)), `${fmt(q.to_upload?.short || 0)} Shorts · ${fmt(q.to_upload?.long || 0)} long`)}</div></div>
    <div class="card"><h2>Needs you</h2><ul class="alerts">${(y.alerts?.length ? y.alerts : [["ok", "All good on YouTube."]]).map(([c, t]) => `<li class="${c === "info" ? "" : c}">${esc(t)}</li>`).join("")}</ul>
      <h2 style="margin-top:16px">Next up</h2>${(q.next || []).length ? `<table class="tbl"><tbody>${q.next.map(([at, k, t]) => `<tr><td style="white-space:nowrap">${esc(at.slice(5))}</td><td><span class="pill brand">${KIND[k] || esc(k)}</span></td><td class="small">${esc(t)}</td></tr>`).join("")}</tbody></table>` : "<p class='muted'>Nothing scheduled.</p>"}</div>
  </div>
  <div class="card"><h2>New views per day</h2>${daily.length ? barChart(daily.map((d) => ({ x: short(d.date), y: d.views_gained }))) : "<p class='muted'>Starts the day after the first video goes public.</p>"}
    <p class="note">${y.source === "api" ? "Counted from the YouTube Data API." : "Counted from YouTube's public feed (the last 15 public videos). The free API key adds subscribers, comments and every video."}</p></div>
  ${subs.length > 1 ? `<div class="card"><h2>Subscribers</h2>${lineChart(subs.map((d) => ({ x: short(d.date), y: d.subscribers, mark: true })))}</div>` : ""}
  ${ad.length ? `<div class="card"><h2>Watch time per day (minutes)</h2>${barChart(ad.map((d) => ({ x: short(d.date), y: d.watch_minutes, dim: !d.final })))}<p class="note">From YouTube Analytics; the last 3 days can still change.</p></div>` : ""}
  <div class="filters">${["all", "short", "long"].map((k) => `<button type="button" data-yk="${k}" aria-pressed="${YF.kind === k}">${k === "all" ? "All" : KIND[k] + "s"}</button>`).join("")}
    <label class="small muted">Sort <select id="ysort">${[["date", "Newest"], ["views", "Views"], ["vpd", "Views a day"]].map(([v, l]) => `<option value="${v}" ${YF.sort === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <span class="small muted">${vs.length} videos · green border = 1.5× the typical views</span></div>
  <div class="plist">${vs.map(card).join("") || "<div class='card'><p class='muted'>No public videos yet: the first Short goes public on 12 Dec at 10:00 MSK.</p></div>"}</div>`;
  $("#youtube").querySelectorAll("[data-yk]").forEach((b) => b.addEventListener("click", () => { YF.kind = b.dataset.yk; renderYouTube(); }));
  $("#ysort").addEventListener("change", (e) => { YF.sort = e.target.value; renderYouTube(); });
}

// ── TikTok (read on the laptop from TikTok Studio by social-bridge tt_stats.py) ──
let TF = { state: "all", sort: "date" };
function renderTikTok() {
  const t = D.tiktok;
  if (!t) { $("#tiktok").innerHTML = "<div class='card'><h2>TikTok</h2><p class='muted'>No TikTok numbers yet. The laptop reads them from TikTok Studio every morning (push.sh at 07:25); the first posts go live on 14 Dec at 10:00 MSK.</p></div>"; return; }
  const q = t.queue || {}, ST = { published: "Published", scheduled: "Scheduled", missing: "Gone" };
  const kpi = (l, v, sub = "") => `<div class="kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="small muted">${sub}</div></div>`;
  const pace = (v, unit) => v == null ? "–" : `${v >= 0 ? "+" : ""}${fmt(v, 1)}`;
  const read = new Date(t.captured_at).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  let ps = (t.posts || []).filter((p) => TF.state === "all" || p.state === TF.state);
  const sorters = { date: (a, b) => (b.publish_at || "").localeCompare(a.publish_at || ""), views: (a, b) => (b.views || 0) - (a.views || 0),
    vpd: (a, b) => (b.views_per_day || 0) - (a.views_per_day || 0) };
  ps = [...ps].sort(sorters[TF.sort]);
  const stPill = (p) => `<span class="pill ${p.state === "published" ? "ok" : p.state === "missing" ? "bad" : "brand"}">${ST[p.state] || esc(p.state)}</span>`;
  const priv = (p) => p.privacy && p.privacy !== "Everyone" ? `<span class="pill warn">${esc(p.privacy)}</span>` : `<span class="small muted">${esc(p.privacy || "–")}</span>`;
  const title = (p) => `${p.n ? `#${esc(p.n)} · ` : ""}${esc(p.title || (p.caption || "").slice(0, 80))}`;
  const open = (p) => p.state === "published" ? `<a class="small" style="white-space:nowrap" href="${esc(p.url)}" target="_blank" rel="noopener">Open ↗</a>` : "";
  const z = (p, k) => p.state === "scheduled" ? "<span class='muted'>–</span>" : fmt(p[k]);
  const n = (v, l, d = 0) => `<div><div class="n">${v}</div><div class="nl">${l}</div></div>`;
  const card = (p) => `<article class="post ${p.vs_median_views >= 1.5 ? "top" : ""}"><div class="head"><div>
      <div class="title">${title(p)}</div>
      <div class="small muted">${esc(p.publish_msk || "")} · ${stPill(p)}${p.level ? ` · ${esc(p.level)}` : ""} · ${priv(p)}</div></div>${open(p)}</div>
    ${p.state === "scheduled" ? "" : `<div class="nums">${n(fmt(p.views), "views")}${n(fmt(p.views_per_day, 0), "views a day")}${n(fmt(p.likes), "likes")}${n(fmt(p.comments), "comments")}${n(fmt(p.shares), "shares")}${n(fmt(p.saves), "saves")}${p.ig_views != null ? n(fmt(p.ig_views), "same Reel on Instagram") : ""}</div>`}
    <div class="vs">${p.vs_median_views == null ? "" : `<span class="pill ${p.vs_median_views >= 1.5 ? "ok" : p.vs_median_views < 0.67 ? "bad" : ""}">×${fmt(p.vs_median_views, p.vs_median_views >= 1 ? 1 : 2)} vs typical post</span>`}</div></article>`;
  const table = `<div class="card"><div class="scroll"><table class="tbl"><thead><tr><th>Post</th><th>When (MSK)</th><th>State</th><th>Privacy</th><th class="num">Views</th><th class="num">Views a day</th><th class="num">Likes</th><th class="num">Comments</th><th class="num">Shares</th><th class="num">Same Reel on IG</th><th></th></tr></thead><tbody>
    ${ps.map((p) => `<tr><td>${title(p)}${p.level ? ` <span class="pill">${esc(p.level)}</span>` : ""}${p.vs_median_views >= 1.5 ? ` <span class="pill ok">×${fmt(p.vs_median_views, 1)}</span>` : ""}</td><td style="white-space:nowrap">${esc(p.publish_msk || "–")}</td><td>${stPill(p)}</td><td>${priv(p)}</td>
      <td class="num">${z(p, "views")}</td><td class="num">${p.state === "published" ? fmt(p.views_per_day, 0) : "<span class='muted'>–</span>"}</td><td class="num">${z(p, "likes")}</td><td class="num">${z(p, "comments")}</td><td class="num">${z(p, "shares")}</td><td class="num">${fmt(p.ig_views)}</td><td>${open(p)}</td></tr>`).join("")}
  </tbody></table></div></div>`;
  const daily = (t.daily || []).filter((d) => d.views_gained != null);
  const fol = (t.daily || []).filter((d) => d.followers != null);
  const alerts = (t.alerts || []).length ? t.alerts : [["ok", "All good on TikTok."]];
  $("#tiktok").innerHTML = `
  <div class="grid g2">
    <div class="card hero" style="align-content:start"><div class="small muted">TikTok · <a href="${esc(t.profile_url)}" target="_blank" rel="noopener">@${esc(t.account)}</a> · read ${esc(read)}</div>
      <div class="row"><span class="big">${fmt(t.followers)}</span><span class="muted">followers</span><span class="pill ${t.pace_followers_per_day > 0 ? "ok" : ""}">${t.pace_followers_per_day != null ? pace(t.pace_followers_per_day) + " a day" : "–"}</span></div>
      <div class="kpis" style="margin-top:12px;grid-template-columns:repeat(auto-fit,minmax(128px,1fr))">${kpi("Likes", fmt(t.likes_total), "on all posts")}${kpi("Views", fmt(t.views_total), t.views_last_7d != null ? `${fmt(t.views_last_7d)} in 7 days` : "published posts")}
        ${kpi("Published", fmt(t.published), `${fmt(t.comments_total)} comments`)}${kpi("Scheduled", fmt(t.scheduled), q.covered_until ? `until ${short(q.covered_until)}` : "nothing scheduled")}
        ${kpi("Views a day", t.pace_views_per_day != null ? pace(t.pace_views_per_day) : "–", "pace, last ~7 days")}</div></div>
    <div class="card"><h2>Needs you</h2><ul class="alerts">${alerts.map(([c, x]) => `<li class="${c === "info" ? "" : c}">${esc(x)}</li>`).join("")}</ul>
      <h2 style="margin-top:16px">Next up</h2>${(q.next || []).length ? `<table class="tbl"><tbody>${q.next.map(([at, nn, ti]) => `<tr><td style="white-space:nowrap">${esc((at || "").slice(5))}</td><td class="small">${nn ? "#" + esc(nn) + " · " : ""}${esc(ti)}</td></tr>`).join("")}</tbody></table>` : "<p class='muted'>Nothing scheduled.</p>"}
      <p class="note">${fmt(q.scheduled_ahead || 0)} scheduled (${fmt(q.days_covered, 1)} days at ${q.per_day || 5} a day) · ${fmt(q.to_schedule || 0)} more in our queue to schedule.</p></div>
  </div>
  <div class="card"><h2>New views per day</h2>${daily.length ? barChart(daily.map((d) => ({ x: short(d.date), y: d.views_gained }))) : "<p class='muted'>Starts the day after the first post goes public.</p>"}</div>
  ${fol.length > 1 ? `<div class="card"><h2>Followers</h2>${lineChart(fol.map((d) => ({ x: short(d.date), y: d.followers, mark: true })))}</div>` : ""}
  <div class="filters">${["all", "published", "scheduled"].map((k) => `<button type="button" data-ts="${k}" aria-pressed="${TF.state === k}">${k === "all" ? "All" : ST[k]} (${k === "all" ? (t.posts || []).length : (t.posts || []).filter((p) => p.state === k).length})</button>`).join("")}
    <label class="small muted">Sort <select id="tsort">${[["date", "Newest"], ["views", "Views"], ["vpd", "Views a day"]].map(([v, l]) => `<option value="${v}" ${TF.sort === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <span class="small muted">Scheduled posts show no numbers until they go live.</span></div>
  ${!ps.length ? "<div class='card'><p class='muted'>No posts in this view.</p></div>" : CW() < 600 ? `<div class="plist">${ps.map(card).join("")}</div>` : table}
  <p class="note">Read once a day on the laptop from TikTok Studio (no TikTok API for us). "Same Reel on IG" = that video's views on Instagram.</p>`;
  $("#tiktok").querySelectorAll("[data-ts]").forEach((b) => b.addEventListener("click", () => { TF.state = b.dataset.ts; renderTikTok(); }));
  $("#tsort").addEventListener("change", (e) => { TF.sort = e.target.value; renderTikTok(); });
}
