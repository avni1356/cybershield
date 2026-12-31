// CyberShield front-end analysis. This is a rule-based educational detector,
// not an AI classifier and not a substitute for checking with the real organisation.
const CLIENT_ID = "504072562763-r64s5edpjqgf6lbsmp7k8b2agp8gqe1u.apps.googleusercontent.com";
const API = "https://gmail.googleapis.com/gmail/v1/users/me/messages";
const $ = id => document.getElementById(id);
const EMAIL_LABELS = ["High risk", "Suspicious", "Low risk"];
const SMS_LABELS = ["High risk", "Suspicious", "Low risk"];
const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","cutt.ly","rb.gy","is.gd","ow.ly","tiny.cc"]);
const stats = {total:0, high:0, mid:0, low:0};
const historyItems = [];

function extractHosts(text) {
  const found = [];
  const full = text.match(/https?:\/\/[^\s"'<>]+/gi) || [];
  for (const item of full) {
    try { found.push({host:new URL(item).hostname.toLowerCase(), url:item}); } catch {}
  }
  const bare = text.match(/\b(?:[a-z0-9-]+\.)+(?:xyz|top|click|info|online|site|icu|vip|buzz|cc|live|shop|link|work|zip|mov|tk|ml|ga|cf)\b(?:\/[^\s"'<>)]*)?/gi) || [];
  for (const item of bare) {
    const host = item.split("/")[0].toLowerCase();
    if (!found.some(x => x.host === host)) found.push({host,url:""});
  }
  return found;
}

// Safety warnings such as "never share your OTP" must not count as requests.
const SAFETY_WARNING = /\b(?:do not|don['’]?t|never|should not|will not|won['’]t)\s+(?:ever\s+)?(?:(?:ask|request)s?\s+(?:you\s+)?(?:to\s+|for\s+)?)?(?:share|send|provide|enter|confirm|disclose|reveal|click|tap|open)\b(?:(?!\b(?:but|unless|except|instead)\b)[^.!?;\n])*/gi;

function analyse(message, sender="") {
  let score = 0;
  const reasons = [];
  const text = String(message || "");
  const checked = text.replace(SAFETY_WARNING, " ");
  for (const rule of rules) {
    if (rule.patterns.some(pattern => pattern.test(checked))) {
      score += rule.points;
      reasons.push(rule.why);
    }
  }

  const linkFindings = [];
  const hosts = extractHosts(text);
  for (const {host,url} of hosts) {
    if (url.startsWith("http://")) linkFindings.push("Link is not encrypted (HTTP): " + host);
    if (SHORTENERS.has(host)) linkFindings.push("A URL shortener hides the final destination: " + host);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) linkFindings.push("Link uses an IP address instead of a domain name.");
    if (/(^|[-.])(verify|secure|account|kyc|login|update|bank)([-.]|$)/i.test(host) && !/\b(official|trusted)\b/i.test(host)) {
      linkFindings.push("Link domain contains account/security-related wording; verify the exact domain independently.");
    }
    if (/\.(xyz|top|click|icu|vip|buzz|tk|ml|ga|cf)$/i.test(host)) linkFindings.push("Link uses a domain ending that deserves extra scrutiny: " + host);
  }
  score += Math.min(linkFindings.length * 18, 36);
  reasons.push(...linkFindings);

  // A genuine OTP notification often explicitly warns users not to share the code.
  const protectiveOtpNotice = /\b(otp|one[- ]time password|verification code)\b/i.test(text)
    && /\b(do not|don't|never)\s+share\b/i.test(text)
    && !/\b(click|tap|open)\b/i.test(text)
    && hosts.length === 0;
  if (protectiveOtpNotice) {
    score = Math.max(0, score - 24);
    reasons.push("The message warns you not to share the OTP; this is a protective sign, not proof of authenticity.");
  }

  // A sender name or number alone is not proof that a message is genuine.
  if (sender.trim() && /^(\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$/.test(sender.trim()) && score >= 18) {
    score += 8;
    reasons.push("Sender appears to be an ordinary mobile number; this alone does not prove fraud.");
  }

  score = Math.max(0, Math.min(100, score));
  const level = score >= 60 ? "high" : score >= 30 ? "mid" : "low";
  if (!reasons.length) reasons.push("No matching warning patterns were found. This does not guarantee the message is safe.");
  return {score, level, reasons};
}

function add(parent, tag, text, className="") {
  const el = document.createElement(tag);
  el.textContent = text;
  if (className) el.className = className;
  parent.appendChild(el);
  return el;
}

function updateStats() {
  $("totalScanned").textContent = stats.total;
  $("highCount").textContent = stats.high;
  $("midCount").textContent = stats.mid;
  $("lowCount").textContent = stats.low;
}

function remember(title, from, result) {
  stats.total++;
  stats[result.level]++;
  updateStats();
  historyItems.unshift({title,from,score:result.score,level:result.level});
  historyItems.splice(12);
  renderHistory();
}

function renderHistory() {
  const box = $("history");
  box.textContent = "";
  if (!historyItems.length) { add(box,"p","No messages scanned yet.","muted"); return; }
  historyItems.forEach(item => {
    const row = add(box,"div","");
    row.className = "history-item";
    add(row,"strong",item.title);
    add(row,"span",` — ${item.score}/100 (${item.level.toUpperCase()})`);
    if (item.from) add(row,"div",item.from,"muted");
  });
}

function card(parent, title, from, result, labels, count=true) {
  const el = add(parent,"article","");
  el.className = result.level;
  add(el,"h3",title);
  if (from) add(el,"div",from,"muted");
  add(el,"div",`${labels[result.level === "high" ? 0 : result.level === "mid" ? 1 : 2]}: ${result.score}/100`,"score");
  const ul = add(el,"ul","");
  result.reasons.forEach(reason => add(ul,"li",reason,"reason"));
  add(el,"small","A low score does not guarantee safety. Do not share OTPs, PINs or passwords.");
  if (count) remember(title,from,result);
}

function readBody(part) {
  let out = "";
  if (part.body && part.body.data) {
    try {
      const data = part.body.data.replace(/-/g,"+").replace(/_/g,"/");
      const bytes = Uint8Array.from(atob(data),c=>c.charCodeAt(0));
      const raw = new TextDecoder().decode(bytes);
      if (part.mimeType === "text/html") {
        const doc = new DOMParser().parseFromString(raw,"text/html");
        doc.querySelectorAll("style,script").forEach(e=>e.remove());
        const hrefs = [...doc.querySelectorAll("a[href]")].map(a=>a.getAttribute("href"));
        out = (doc.body ? doc.body.textContent : "") + " " + hrefs.join(" ");
      } else out = raw;
    } catch { out = ""; }
  }
  for (const child of part.parts || []) out += " " + readBody(child);
  return out;
}

async function getJson(url,token) {
  const res = await fetch(url,{headers:{Authorization:"Bearer "+token}});
  if (!res.ok) throw new Error("Gmail returned error "+res.status);
  return res.json();
}

function show(mail) {
  const header = name => (mail.payload.headers.find(h=>h.name.toLowerCase()===name) || {}).value || "";
  const subject = header("subject") || "(no subject)";
  const from = header("from");
  const result = analyse(subject+" "+readBody(mail.payload),from);
  card($("list"),subject,"From: "+from,result,EMAIL_LABELS);
}

async function scan(token) {
  $("list").textContent = "";
  $("status").textContent = "Checking up to 10 inbox messages…";
  try {
    const data = await getJson(API+"?maxResults=10&labelIds=INBOX",token);
    for (const item of data.messages || []) {
      const mail = await getJson(API+"/"+item.id+"?format=full",token);
      show(mail);
    }
    $("status").textContent = `Finished. Scanned ${(data.messages || []).length} email(s).`;
  } catch (error) {
    $("status").textContent = error.message+". Check your Google OAuth setup and try again.";
  }
}

$("checkSms").addEventListener("click",()=>{
  const out = $("smsResult");
  out.textContent = "";
  const message = $("smsText").value.trim();
  if (!message) { add(out,"p","Paste a message first."); return; }
  const sender = $("smsSender").value.trim();
  card(out,"Text message",sender ? "Sender: "+sender : "",analyse(message,sender),SMS_LABELS);
});

$("clearSms").addEventListener("click",()=>{
  $("smsText").value = "";
  $("smsSender").value = "";
  $("smsResult").textContent = "";
});

$("clearHistory").addEventListener("click",()=>{
  historyItems.length = 0;
  stats.total = stats.high = stats.mid = stats.low = 0;
  updateStats();
  renderHistory();
  $("list").textContent = "";
  $("status").textContent = "Session history cleared.";
});

$("signin").addEventListener("click",()=>{
  if (!window.google) { $("status").textContent = "Google sign-in has not loaded. Check your internet connection."; return; }
  google.accounts.oauth2.initTokenClient({
    client_id:CLIENT_ID,
    scope:"https://www.googleapis.com/auth/gmail.readonly",
    callback:res=>res.access_token ? scan(res.access_token) : ($("status").textContent="Google permission was not granted.")
  }).requestAccessToken();
});

updateStats();
renderHistory();
$("checkLink").addEventListener("click", () => {
  const out = $("linkResult");
  out.textContent = "";
  const raw = $("linkText").value.trim();
  let url;
  try { url = new URL(/^https?:\/\//i.test(raw) ? raw : "https://" + raw); } catch {}
  if (!url || /\s/.test(raw) || !url.hostname.includes(".")) {
    add(out, "p", "Paste one valid link.");
    return;
  }
  const result = analyse(url.href);
  const extra = [];
  if (url.username) extra.push("The link uses an @ trick that can hide the real website.");
  if (url.hostname.includes("xn--")) extra.push("The domain uses special characters that can imitate another name.");
  if (result.score > 0 || extra.length) {
    if (result.score === 0) result.reasons = [];
    result.reasons.push(...extra);
    result.score = Math.min(100, Math.max(30, result.score + extra.length * 30));
    result.level = result.score >= 60 ? "high" : "mid";
  }
  card(out, "Link to " + url.hostname, "", result, SMS_LABELS);
});
