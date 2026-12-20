import "dotenv/config";
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import admin from "firebase-admin";

// --- 1. Firebase Admin Init ---
//const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "{}");
//if (!admin.apps.length) {
//  admin.initializeApp({
//    credential: admin.credential.cert(serviceAccount),
//    projectId: "gen-lang-client-0224551248",
//  });
//}
//const db = admin.firestore();
const rawSa = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
if (!rawSa) {
  throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON belum diset di Environment Render");
}
const serviceAccount = JSON.parse(rawSa);
if (serviceAccount.private_key) {
  serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, "\n");
}
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

const app = express();
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(express.json({ limit: "2mb" }));

// --- 2. Helpers: Auth, Domain Allowlist, RAG, Credits ---
async function requireFirebaseOwner(req, res, next) {
  try {
    const token = req.header("X-Firebase-Auth");
    if (!token) return res.status(401).json({ error: "Missing X-Firebase-Auth header" });
    req.user = await admin.auth().verifyIdToken(token);
    return next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid Firebase token" });
  }
}

function getRequestHost(req) {
  const origin = req.header("Origin") || req.header("Referer") || "";
  if (!origin) return "";
  try {
    return new URL(origin).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isDomainAllowed(req, allowedDomains = []) {
  // Jika whitelist kosong, izinkan hanya untuk tahap dev/testing; wajib isi di produksi!
  if (!Array.isArray(allowedDomains) || allowedDomains.length === 0) return true;
  const host = getRequestHost(req);
  if (!host) return false;
  return allowedDomains.some((d) => {
    const clean = String(d).toLowerCase().replace(/^https?:\/\//, "").split("/")[0].trim();
    return clean && (host === clean || host.endsWith("." + clean));
  });
}

function setDynamicCors(req, res) {
  const origin = req.header("Origin");
  if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

const STOPWORDS = new Set([
  "dan","yang","di","ke","dari","untuk","dengan","pada","adalah","ini","itu",
  "saya","aku","kamu","anda","bisa","apa","bagaimana","gimana","berapa","mau",
  "the","and","for","with","that","this","from","are","is","in","on","to","can","how","what"
]);

function tokenize(str = "") {
  return str
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2 && !STOPWORDS.has(w));
}

function retrieveRag(query, bot, topK = 5) {
  const qTokens = tokenize(query);
  if (!qTokens.length) return [];
  const candidates = [];

  for (const faq of bot.faqs || []) {
    if (faq?.question && faq?.answer) {
      candidates.push({
        label: `FAQ: ${faq.question.slice(0, 36)}`,
        content: `Q: ${faq.question}\nA: ${faq.answer}`,
      });
    }
  }
  if (bot.products_pricing) candidates.push({ label: "Produk & Harga", content: bot.products_pricing });
  if (bot.shipping_refund_policy) candidates.push({ label: "Kebijakan Pengiriman & Refund", content: bot.shipping_refund_policy });
  if (bot.operating_hours) candidates.push({ label: "Jam Operasional", content: bot.operating_hours });
  if (bot.website_docs_content) {
    String(bot.website_docs_content)
      .split(/\n{2,}/)
      .filter((p) => p.trim().length > 20)
      .forEach((p, idx) => candidates.push({ label: `Dokumen KB #${idx + 1}`, content: p.slice(0, 700) }));
  }

  return candidates
    .map((c) => {
      const text = `${c.label} ${c.content}`.toLowerCase();
      const cTokens = new Set(tokenize(text));
      let matched = 0;
      for (const t of qTokens) {
        if (cTokens.has(t)) matched += 1;
        else if (text.includes(t)) matched += 0.4;
      }
      return { ...c, score: matched / qTokens.length };
    })
    .filter((c) => c.score > 0.15)
    .sort((a, b) => b.score - a.score)
    .slice(0, topK);
}

function buildSystemPrompt(bot, snippets) {
  const kb = snippets.length
    ? snippets.map((s) => `[${s.label}]\n${s.content}`).join("\n\n---\n\n")
    : "(Tidak ditemukan informasi spesifik di Knowledge Base.)";

  const handoffChannels = [
    bot.escalation_whatsapp && `WhatsApp: ${bot.escalation_whatsapp}`,
    bot.escalation_email && `Email: ${bot.escalation_email}`,
    bot.escalation_ticket_url && `Tiket: ${bot.escalation_ticket_url}`,
  ].filter(Boolean).join(" | ") || "Tim CS manusia";

  return [
    `Anda adalah CS resmi untuk "${bot.business_name || bot.name}".`,
    `Bahasa: ikuti bahasa pelanggan (default: ${bot.default_language || "id"}).`,
    `Nada bicara: ${bot.tone || "friendly"}.`,
    bot.strict_grounding
      ? "KETAT: Hanya jawab dari BASIS PENGETAHUAN RESMI di bawah. Jangan mengarang harga, promo, atau kebijakan."
      : "Utamakan BASIS PENGETAHUAN RESMI di bawah.",
    bot.forbidden_topics ? `Topik terlarang: ${bot.forbidden_topics}` : "",
    `Jika jawaban tidak ada di KB, ada komplain sensitif, atau pelanggan minta bicara dengan staf: jawab singkat dengan empati, tawarkan eskalasi (${handoffChannels}), lalu akhiri baris terakhir dengan:`,
    `[HANDOFF_REQUIRED]`,
    `[HANDOFF_SUMMARY: ringkasan 1 kalimat kebutuhan pelanggan]`,
    `\nBASIS PENGETAHUAN RESMI:\n${kb}`,
  ].filter(Boolean).join("\n");
}

function countWords(text = "") {
  return text.trim().split(/\s+/).filter(Boolean).length;
}

function calcCost(words) {
  const per250 = Number(process.env.CHAT_COST_PER_250_WORDS || "0.166875");
  if (words <= 0 || per250 <= 0) return 0;
  return Math.ceil(words / 25) * (per250 / 10);
}

async function deductOwnerCredits(ownerUid, botName, cost, words) {
  if (cost <= 0) return true;
  const userRef = db.collection("users").document ? db.collection("users").doc(ownerUid) : db.collection("users").doc(ownerUid);
  return db.runTransaction(async (tx) => {
    const snap = await tx.get(userRef);
    const current = Number(snap.data()?.userTokens || 0);
    if (current < cost) return false;
    tx.update(userRef, {
      userTokens: current - cost,
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    });
    const usageRef = userRef.collection("token_usages").doc();
    tx.set(usageRef, {
      featureType: "Website Chatbot Widget",
      detail: `${botName} | ${words} words`,
      tokenCost: cost,
      timestamp: Date.now(),
    });
    return true;
  });
}

// --- 3. Rate Limiter for Public Widget ---
const widgetLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20, // maks 20 pesan per menit per IP
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Terlalu banyak permintaan. Coba lagi sebentar." },
});

// --- 4. Owner Endpoints (from Android App) ---
app.post("/api/bots", requireFirebaseOwner, async (req, res) => {
  try {
    const body = req.body || {};
    const botId = String(body.bot_id || "").trim();
    if (!botId || !/^[a-zA-Z0-9_-]{4,64}$/.test(botId)) {
      return res.status(400).json({ error: "Invalid bot_id" });
    }
    const ref = db.collection("chatbots").doc(botId);
    const existing = await ref.get();
    if (existing.exists && existing.data().ownerUid !== req.user.uid) {
      return res.status(403).json({ error: "Bot ID owned by another user" });
    }
    await ref.set({
      ...body,
      bot_id: botId,
      ownerUid: req.user.uid,
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    }, { merge: true });
    return res.json({ ok: true, bot_id: botId });
  } catch (err) {
    return res.status(500).json({ error: "Failed to save bot" });
  }
});

app.get("/api/bots", requireFirebaseOwner, async (req, res) => {
  const snap = await db.collection("chatbots").where("ownerUid", "==", req.user.uid).get();
  return res.json({ bots: snap.docs.map((d) => d.data()) });
});

app.delete("/api/bots/:botId", requireFirebaseOwner, async (req, res) => {
  const ref = db.collection("chatbots").doc(req.params.botId);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: "Bot not found" });
  if (snap.data().ownerUid !== req.user.uid) return res.status(403).json({ error: "Forbidden" });
  await ref.delete();
  return res.json({ ok: true });
});

// --- 5. Public Widget Endpoints ---
app.options("/api/widget/*", (req, res) => {
  setDynamicCors(req, res);
  return res.sendStatus(204);
});

app.get("/api/widget/config/:botId", async (req, res) => {
  setDynamicCors(req, res);
  const snap = await db.collection("chatbots").doc(req.params.botId).get();
  if (!snap.exists) return res.status(404).json({ error: "Bot not found" });
  const bot = snap.data();
  if (!isDomainAllowed(req, bot.allowed_domains)) {
    return res.status(403).json({ error: "Domain not allowed" });
  }
  return res.json({
    bot_id: bot.bot_id,
    name: bot.name || "CS Assistant",
    greeting: bot.greeting || "Halo! Ada yang bisa saya bantu?",
    primary_color: bot.primary_color || "#0F766E",
    widget_position: bot.widget_position || "bottom-right",
  });
});

app.post("/api/widget/chat", widgetLimiter, async (req, res) => {
  setDynamicCors(req, res);
  try {
    const { bot_id, message, history = [] } = req.body || {};
    const userMsg = String(message || "").trim();
    if (!bot_id || !userMsg) return res.status(400).json({ error: "bot_id and message required" });

    const snap = await db.collection("chatbots").doc(String(bot_id)).get();
    if (!snap.exists) return res.status(404).json({ error: "Bot not found" });
    const bot = snap.data();
    if (!isDomainAllowed(req, bot.allowed_domains)) {
      return res.status(403).json({ error: "Domain not allowed" });
    }

    // Minimal balance check before calling LLM
    const minCost = calcCost(25);
    const ownerSnap = await db.collection("users").doc(bot.ownerUid).get();
    if (Number(ownerSnap.data()?.userTokens || 0) < minCost) {
      return res.status(402).json({ error: "Kuota chatbot sedang habis. Silakan hubungi admin toko." });
    }

    const snippets = retrieveRag(userMsg, bot, 5);
    const systemPrompt = buildSystemPrompt(bot, snippets);
    const safeHistory = (Array.isArray(history) ? history : []).slice(-8).map((h) => ({
      role: h.role === "assistant" ? "assistant" : "user",
      content: String(h.content || "").slice(0, 1500),
    }));

    const llmResp = await fetch(process.env.LLM_BASE_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${process.env.LLM_API_KEY}`,
      },
      body: JSON.stringify({
        model: process.env.LLM_MODEL || "gpt-4o-mini",
        messages: [
          { role: "system", content: systemPrompt },
          ...safeHistory,
          { role: "user", content: userMsg },
        ],
        temperature: 0.3,
      }),
    });
    if (!llmResp.ok) {
      return res.status(502).json({ error: "Upstream AI error" });
    }
    const llmJson = await llmResp.json();
    const rawReply = llmJson?.choices?.[0]?.message?.content || "";

    const summaryMatch = rawReply.match(/\[HANDOFF_SUMMARY:\s*([^\]]+)\]/i);
    const needsHandoff = /\[HANDOFF_REQUIRED\]/i.test(rawReply);
    const cleanReply = rawReply
      .replace(/\[HANDOFF_REQUIRED\]/gi, "")
      .replace(/\[HANDOFF_SUMMARY:\s*[^\]]+\]/gi, "")
      .trim();

    const words = countWords(cleanReply);
    const cost = calcCost(words);
    await deductOwnerCredits(bot.ownerUid, bot.name || bot.bot_id, cost, words);

    // Save eval log (unanswered & top questions)
    await db.collection("chatbots").doc(bot.bot_id).collection("eval_logs").add({
      question: userMsg.slice(0, 500),
      answerPreview: cleanReply.slice(0, 200),
      wasUnanswered: needsHandoff || snippets.length === 0,
      sources: snippets.map((s) => s.label),
      timestamp: Date.now(),
    });

    return res.json({
      reply: cleanReply,
      needs_handoff: needsHandoff,
      handoff_summary: summaryMatch?.[1]?.trim() || `Pelanggan bertanya: ${userMsg.slice(0, 120)}`,
      sources: snippets.map((s) => s.label),
      escalation: {
        whatsapp: bot.escalation_whatsapp || "",
        email: bot.escalation_email || "",
        ticket_url: bot.escalation_ticket_url || "",
      },
    });
  } catch (err) {
    return res.status(500).json({ error: "Internal chatbot error" });
  }
});

// --- 6. Embed Script (/widget/chatbot.js) ---
app.get("/widget/chatbot.js", (req, res) => {
  res.type("application/javascript");
  res.send(`(function(){
    var s = document.currentScript;
    if (!s) return;
    var botId = s.getAttribute("data-bot-id");
    var color = s.getAttribute("data-primary-color") || "#0F766E";
    var pos = s.getAttribute("data-position") || "bottom-right";
    var origin = new URL(s.src).origin;
    if (!botId) return;

    var btn = document.createElement("button");
    btn.textContent = "Chat CS";
    btn.style.cssText = "position:fixed;bottom:20px;" + (pos==="bottom-left"?"left:20px;":"right:20px;") +
      "z-index:99999;background:" + color + ";color:#fff;border:none;border-radius:999px;" +
      "padding:12px 18px;font-weight:700;cursor:pointer;box-shadow:0 6px 20px rgba(0,0,0,.22);";

    var box = document.createElement("div");
    box.style.cssText = "display:none;position:fixed;bottom:76px;" + (pos==="bottom-left"?"left:20px;":"right:20px;") +
      "width:340px;max-width:calc(100vw - 32px);height:480px;background:#fff;border-radius:16px;" +
      "box-shadow:0 12px 36px rgba(0,0,0,.2);z-index:99999;overflow:hidden;border:1px solid #e5e7eb;";

    var frame = document.createElement("iframe");
    frame.src = origin + "/embed/" + encodeURIComponent(botId);
    frame.style.cssText = "width:100%;height:100%;border:none;";
    box.appendChild(frame);

    btn.onclick = function(){ box.style.display = box.style.display === "none" ? "block" : "none"; };
    document.body.appendChild(btn);
    document.body.appendChild(box);
  })();`);
});

// --- 7. Inline Embed Page (/embed/:botId) ---
app.get("/embed/:botId", (req, res) => {
  const safeId = encodeURIComponent(req.params.botId);
  res.type("html").send(`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CS Chat</title>
<style>
  body{margin:0;font-family:system-ui,sans-serif;display:flex;flex-direction:column;height:100vh;background:#f8fafc}
  header{padding:12px 16px;background:#0f766e;color:#fff;font-weight:700}
  #msgs{flex:1;overflow:auto;padding:12px;display:flex;flex-direction:column;gap:8px}
  .b{max-width:85%;padding:10px 12px;border-radius:12px;font-size:14px;line-height:1.4;white-space:pre-wrap}
  .u{align-self:flex-end;background:#0f766e;color:#fff}
  .a{align-self:flex-start;background:#fff;color:#0f172a;border:1px solid #e2e8f0}
  form{display:flex;gap:8px;padding:10px;border-top:1px solid #e2e8f0;background:#fff}
  input{flex:1;padding:10px 12px;border:1px solid #cbd5e1;border-radius:10px;font-size:14px}
  button{padding:10px 14px;border:none;border-radius:10px;background:#0f766e;color:#fff;font-weight:600;cursor:pointer}
</style></head>
<body>
<header id="hdr">Customer Support</header>
<div id="msgs"></div>
<form id="f"><input id="inp" placeholder="Tulis pertanyaan..." required><button>Kirim</button></form>
<script>
  const botId = decodeURIComponent("${safeId}");
  const msgs = document.getElementById("msgs"), hdr = document.getElementById("hdr"), history = [];
  function add(text, cls){ const d=document.createElement("div"); d.className="b "+cls; d.textContent=text; msgs.appendChild(d); msgs.scrollTop=msgs.scrollHeight; }
  fetch("/api/widget/config/"+encodeURIComponent(botId)).then(r=>r.json()).then(c=>{
    if(c.name) hdr.textContent=c.name;
    if(c.primary_color){ hdr.style.background=c.primary_color; document.querySelector("button").style.background=c.primary_color; }
    add(c.greeting || "Halo! Ada yang bisa saya bantu?", "a");
  });
  document.getElementById("f").onsubmit = async (e)=>{
    e.preventDefault();
    const inp=document.getElementById("inp"), text=inp.value.trim(); if(!text) return; inp.value="";
    add(text,"u");
    const r = await fetch("/api/widget/chat",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({bot_id:botId,message:text,history})});
    const j = await r.json();
    const reply = j.reply || j.error || "Terjadi kesalahan.";
    add(reply,"a");
    history.push({role:"user",content:text},{role:"assistant",content:reply});
    if(j.needs_handoff && j.escalation && j.escalation.whatsapp){
      const a=document.createElement("a");
      a.href="https://wa.me/"+j.escalation.whatsapp.replace(/\\D/g,"")+"?text="+encodeURIComponent(j.handoff_summary||text);
      a.target="_blank"; a.textContent="Lanjut ke WhatsApp CS →"; a.className="b a"; a.style.color="#0f766e"; a.style.fontWeight="700";
      msgs.appendChild(a);
    }
  };
</script></body></html>`);
});

const port = process.env.PORT || 8080;
app.listen(port, () => console.log("useedy chatbot proxy listening on :" + port));
