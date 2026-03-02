
const $ = (sel, root=document) => root.querySelector(sel);
const $$ = (sel, root=document) => Array.from(root.querySelectorAll(sel));

function extractDomain(email) {
  const m = String(email||"").toLowerCase().match(/@([a-z0-9.-]+\.[a-z]{2,})/);
  return m ? m[1] : "";
}

function extractUrls(text) {
  const t = String(text||"");
  const re = /\bhttps?:\/\/[^\s)>"']+/gi;
  return (t.match(re) || []).map(u => u.replace(/[),.]+$/g, ""));
}

function hasUnsubscribe(text) {
  const t = String(text||"").toLowerCase();
  return t.includes("unsubscribe") || t.includes("manage preferences") || t.includes("email preferences");
}

function suspiciousTld(domain) {
  const risky = ["xyz","top","live","ru","cn","tk","ml","ga","gq","cf","work","click","monster","biz"];
  const parts = String(domain||"").toLowerCase().split(".").filter(Boolean);
  const tld = parts[parts.length-1] || "";
  return risky.includes(tld);
}

function gibberishDomain(domain) {
  const d = String(domain||"").toLowerCase();
  const parts = d.split(".").filter(Boolean);
  if (parts.length < 2) return false;
  const labels = parts.slice(0,-1);
  for (const label of labels) {
    if (label.length >= 10) {
      const vowels = (label.match(/[aeiou]/g) || []).length;
      const vowelRatio = vowels / label.length;
      const digits = (label.match(/[0-9]/g) || []).length;
      if (vowelRatio < 0.18) return true;
      if (digits >= 4 && digits/label.length > 0.35) return true;
    }
    if (/(.)\1{3,}/.test(label)) return true;
  }
  return false;
}

function securityDisclaimer(text) {
  const t = String(text||"").toLowerCase();
  return /\b(we\s+will\s+never\s+ask|never\s+ask|do\s+not\s+share|never\s+share)\b.{0,80}\b(password|passcode|otp|pin|verification\s*code|security\s*code)\b/i.test(t);
}

function credentialRequest(text) {
  const t = String(text||"").toLowerCase();
  if (securityDisclaimer(t)) return false;

  // Require an action + a sensitive target. This avoids flagging most legit security notices.
  const action = /\b(verify|confirm|update|reset|sign\s*in|log\s*in|login|unlock|validate|re-?authenticate)\b/i.test(t);
  const target = /\b(password|passcode|otp|pin|verification\s*code|security\s*code|bank|payment|billing)\b/i.test(t);
  return action && target;
}

function urgency(text) {
  const t = String(text||"").toLowerCase();
  return /\b(urgent|immediately|within\s+\d+\s*(minutes?|hours?)|account\s+(suspended|locked)|final\s+notice|act\s+now)\b/i.test(t);
}

function rewardLanguage(text) {
  const t = String(text||"").toLowerCase();
  // Trigger only for "win/claim" style, not generic "rewards program" marketing.
  return /\b(you\s+won|congratulations|claim\s+your|gift\s*card|free\s+\$?\d+|prize)\b/i.test(t);
}

function pharmaSpam(text) {
  const t = String(text||"").toLowerCase();
  return /\b(ozempic|viagra|cialis|weight\s+loss|pharmacy|rx)\b/i.test(t);
}

function adultSpam(text) {
  const t = String(text||"").toLowerCase();
  return /\b(sexy|private\s+pics|lonely|hookup|adult|porn)\b/i.test(t);
}

function iptvSpam(text) {
  const t = String(text||"").toLowerCase();
  return /\b(iptv|live\s+channels?|10,?000\+?\s+live\s+channels|premium\s+iptv|stream\s+live\s+tv)\b/i.test(t);
}

function dangerousAttachment(text) {
  const t = String(text||"").toLowerCase();
  return /\b(\.exe|\.scr|\.js|\.vbs|\.bat|\.cmd|\.zip|\.rar|\.7z|\.html)\b/i.test(t) && /\b(attach|attachment|invoice|document)\b/i.test(t);
}

function subjectBrandClaim(subject) {
  const s = String(subject||"");
  // Conservative: only take prefix claims, e.g. "[GitHub]" or "PayPal:".
  const m = s.match(/^\s*(\[[^\]]+\]|[A-Za-z][A-Za-z0-9& ]{2,20}:)\s*/);
  if (!m) return "";
  return m[0].replace(/[\[\]:]/g,"").trim().toLowerCase();
}

function baseDomain(domain) {
  const parts = String(domain||"").toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  return parts.slice(-2).join(".");
}

function linkAlignment(fromDomain, urls) {
  const fromBase = baseDomain(fromDomain);
  if (!fromBase) return {ratio:0, mismatched:0, total: urls.length};
  let mismatched = 0;
  for (const u of urls) {
    let d = "";
    try { d = new URL(u).hostname.toLowerCase(); } catch {}
    if (!d) continue;
    const b = baseDomain(d);
    // Consider common tracking subdomains as "aligned" if they still end with the brand base.
    if (b && b !== fromBase) mismatched++;
  }
  const total = urls.length || 1;
  const ratio = mismatched / total;
  return {ratio, mismatched, total: urls.length};
}

function analyzeEmail(email) {
  const fromDomain = extractDomain(email.fromEmail);
  const text = `${email.subject}\n${email.body}`;
  const urls = extractUrls(text);

  let identity = 0, content = 0, technical = 0;
  const factors = [];

  const tldRisk = suspiciousTld(fromDomain);
  const gib = gibberishDomain(fromDomain);
  if (tldRisk) { identity += 20; technical += 10; factors.push("Risky TLD detected"); }
  if (gib) { identity += 15; technical += 10; factors.push("Suspicious/random-looking sender domain"); }

  const att = dangerousAttachment(text);
  if (att) { content += 25; factors.push("Potentially dangerous attachment pattern"); }

  const cred = credentialRequest(text);
  const urg = urgency(text);
  const rew = rewardLanguage(text);
  const pharm = pharmaSpam(text);
  const adult = adultSpam(text);
  const iptv = iptvSpam(text);

  if (urg) { content += 10; factors.push("Urgency / account threat language"); }
  if (rew) { content += 12; factors.push("Prize/gift-card claim language"); }
  if (pharm) { content += 18; factors.push("Pharma/weight-loss spam indicators"); }
  if (adult) { content += 18; factors.push("Adult/dating spam indicators"); }
  if (iptv) { content += 18; factors.push("IPTV spam indicators"); }

  const align = linkAlignment(fromDomain, urls);
  if (urls.length > 0 && align.ratio >= 0.6) { technical += 18; factors.push("Link domain mismatch (many links go off-domain)"); }
  else if (urls.length > 0 && align.ratio >= 0.3) { technical += 8; factors.push("Some links go off-domain"); }

  // Brand mismatch: only based on subject prefix claim
  const brand = subjectBrandClaim(email.subject);
  if (brand) {
    const fromBase = baseDomain(fromDomain);
    // if the claimed brand isn't contained in the domain at all, add modest risk
    if (fromBase && !fromBase.includes(brand.split(" ")[0])) {
      identity += 10;
      factors.push("Subject brand claim does not match sender domain");
    }
  }

  // High-confidence phishing triggers
  const highConfidence =
    (cred && urls.length > 0 && (tldRisk || gib || align.ratio >= 0.6)) ||
    (att && urls.length > 0) ||
    ((pharm || adult || iptv) && urls.length > 0 && (tldRisk || gib));

  if (cred) {
    content += 22;
    factors.push("Credential request pattern (action + sensitive target)");
  }

  // Legitimacy heuristics (no explicit allowlist)
  const legitSignals =
    (!tldRisk && !gib && (urls.length === 0 || align.ratio < 0.35) && hasUnsubscribe(text));

  let raw = Math.min(100, Math.round(identity*0.9 + content*0.9 + technical*0.9));
  let score = raw;

  if (legitSignals && !highConfidence) {
    // De-emphasize content for newsletter/security notices
    score = Math.min(49, Math.round(score * 0.65));
  }

  if (highConfidence) {
    score = Math.max(score, 75);
    if (!factors.some(f => f.toLowerCase().includes("high-confidence"))) {
      factors.unshift("High-confidence phishing indicators present");
    }
  }

  const verdict = score >= 65 ? "High Risk" : score >= 30 ? "Suspicious" : "Safe";

  return {
    fromDomain, urls, align,
    score, verdict, raw,
    identityRisk: Math.min(100, Math.round(identity*3)),
    contentRisk: Math.min(100, Math.round(content*3)),
    technicalRisk: Math.min(100, Math.round(technical*3)),
    factors
  };
}

function badgeClass(verdict) {
  if (verdict === "Safe") return "safe";
  if (verdict === "Suspicious") return "suspicious";
  return "risky";
}

let EMAILS = [];
let SELECTED = null;


function updateAccuracy() {
  let correct = 0, total = 0;
  for (const e of EMAILS) {
    if (!e.expected || e.expected === "(custom)") continue;
    const a = analyzeEmail(e);
    total++;
    if (e.expected === "Safe") {
      // Count as correct if not High Risk
      if (a.verdict !== "High Risk") correct++;
    } else if (e.expected === "High Risk") {
      if (a.verdict === "High Risk") correct++;
    }
  }
  const pill = document.getElementById("accPill");
  if (!pill) return;
  if (total === 0) { pill.textContent = "Inbox-style demo page • safe to share (no real emails)"; return; }
  const pct = Math.round((correct/total)*100);
  pill.textContent = `Inbox-style demo page • test set: ${correct}/${total} (${pct}%)`;
}


async function init() {
  const res = await fetch("emails.json");
  EMAILS = await res.json();
  renderList();
  updateAccuracy();
  selectEmail(EMAILS[0].id);
}

function renderList() {
  const list = $("#emailList");
  list.innerHTML = "";
  for (const e of EMAILS) {
    const a = analyzeEmail(e);
    const item = document.createElement("div");
    item.className = "item";
    item.dataset.id = e.id;
    item.innerHTML = `
      <div class="top">
        <div class="from">${escapeHtml(e.fromName)}</div>
        <div class="badge ${badgeClass(a.verdict)}">${a.verdict} • ${a.score}/100</div>
      </div>
      <div class="subj">${escapeHtml(e.subject)}</div>
      <div class="snippet">${escapeHtml(e.body.slice(0,140))}</div>
    `;
    item.addEventListener("click", () => selectEmail(e.id));
    list.appendChild(item);
  }
}

function selectEmail(id) {
  SELECTED = EMAILS.find(e => e.id === id) || EMAILS[0];
  $$(".item").forEach(n => n.style.outline = n.dataset.id === id ? "2px solid #2563eb" : "none");

  const a = analyzeEmail(SELECTED);
  $("#detailTitle").textContent = SELECTED.subject;
  $("#detailMeta").innerHTML = `
    <span><b>From:</b> ${escapeHtml(SELECTED.fromName)} &lt;${escapeHtml(SELECTED.fromEmail)}&gt;</span>
    <span><b>Verdict:</b> <code>${a.verdict}</code></span>
    <span><b>Score:</b> <code>${a.score}/100</code></span>
    <span><b>Raw:</b> <code>${a.raw}/100</code></span>
  `;
  $("#detailBody").textContent = SELECTED.body;

  $("#kv").innerHTML = `
    <div class="kv"><span>Identity risk</span><span><b>${a.identityRisk}/100</b></span></div>
    <div class="kv"><span>Content risk</span><span><b>${a.contentRisk}/100</b></span></div>
    <div class="kv"><span>Technical risk</span><span><b>${a.technicalRisk}/100</b></span></div>
    <div class="kv"><span>Links found</span><span><b>${a.urls.length}</b></span></div>
    <div class="kv"><span>Off-domain link ratio</span><span><b>${Math.round(a.align.ratio*100)}%</b></span></div>
    <div class="kv"><span>Sender domain</span><span><b>${escapeHtml(a.fromDomain || "(unknown)")}</b></span></div>
  `;

  const factors = a.factors.slice(0,8);
  $("#factors").innerHTML = factors.length ? factors.map(f => `<li>${escapeHtml(f)}</li>`).join("") : "<li>No major risk signals detected</li>";

  $("#expected").textContent = SELECTED.expected || "—";
}

function escapeHtml(s) {
  return String(s||"").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// Modal: add custom email
function openModal() {
  $("#backdrop").style.display = "flex";
  $("#m_from").value = "";
  $("#m_subj").value = "";
  $("#m_body").value = "";
}
function closeModal() {
  $("#backdrop").style.display = "none";
}
function addCustom() {
  const from = $("#m_from").value.trim();
  const subj = $("#m_subj").value.trim();
  const body = $("#m_body").value.trim();
  if (!from || !subj || !body) {
    alert("Please fill From Email, Subject, and Body.");
    return;
  }
  const id = "custom_" + Math.random().toString(16).slice(2);
  EMAILS.unshift({
    id,
    label:"Custom",
    fromName: from.split("@")[0] || "Sender",
    fromEmail: from,
    subject: subj,
    body: body,
    expected:"(custom)"
  });
  closeModal();
  renderList();
  updateAccuracy();
  selectEmail(id);
}

window.addEventListener("DOMContentLoaded", () => {
  $("#btnAdd").addEventListener("click", openModal);
  $("#btnClose").addEventListener("click", closeModal);
  $("#backdrop").addEventListener("click", (e) => { if (e.target.id === "backdrop") closeModal(); });
  $("#btnAddEmail").addEventListener("click", addCustom);
  init();
});
