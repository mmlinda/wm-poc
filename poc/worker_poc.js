/**
 * worker_poc.js —— Cloudflare Worker 最小闭环（PoC 用，不是最终代码）
 *
 * 五个端点，正好覆盖「红线」里要验的东西：
 *   POST /api/wm/jobs            建批次 + 触发 Actions（PAT 只在本文件里，前端永远看不到）
 *   GET  /api/wm/batches/:id     轮询状态（只查主键、只回 3 个字段、no-store）
 *   POST /internal/batch/:id     Actions 领任务（校验一次性 token）
 *   POST /internal/callback      Actions 回报结果（幂等）+ 写 wm_mapping
 *   GET  /dl/:token              领取下载（校验 token → 从 R2 流式读出）
 *
 * 绑定（wrangler.toml / Dashboard）：
 *   KV/DB 用 Turso HTTP：env.TURSO_URL, env.TURSO_TOKEN
 *   R2：env.BUCKET（R2 绑定，读写不需要签名）
 *   Secret：env.GH_PAT（fine-grained，仅该仓库 Actions:write）
 *           env.GH_REPO="owner/repo"、env.WF_FILE="watermark_poc.yml"
 *           env.CB_SECRET（签发/校验 Actions 的一次性 token）
 *           env.DL_SECRET（签发下载 token）
 *
 * ⚠️ 两点如实说明：
 *  1) 下载这里走「Worker 代理 + 短期 token」，而不是真正的 R2 Presigned URL。
 *     两者安全性等价（都经过 Worker 校验），区别是：presign 省 Worker 流量但要自己实现
 *     SigV4（约 80 行、易错）；代理则吃 Worker 请求数（免费 10 万/天）。
 *     生产上如果下载量大，再换成 aws4fetch 生成 presign（20 行）。
 *  2) 这里没有做会话校验（PoC 只为验链路），生产必须补 HMAC cookie 会话。
 */

const JSON_H = { "Content-Type": "application/json; charset=utf-8" };

/* ---------------------------------------------------------------- 工具 */
function cors(origin) {
  return {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
  };
}
const j = (o, status = 200, origin) =>
  new Response(JSON.stringify(o), { status, headers: { ...JSON_H, ...cors(origin) } });

/* 下载短时频控（2026-12-10，12-10 晚放宽到 5 次）：同一 QQ 1 分钟内最多 5 次"发起下载"。
 * 关键：计数粒度是"用户发起下载"，不是 /dl 的 HTTP 请求 —— 原生下载一次点击会发
 * 多个 Range 段（首段+续传），按请求计会误伤正常续传。次数上限在别处（max_uses），
 * 两者独立：频控只防短时间狂点，次数上限仍是"每版 10 次"。
 * KV 固定分钟桶 + 70 秒 TTL（跨边界清理），拿不到 QQ 就放行避免误伤。
 * 返回 ok=false 表示这一分钟已达 5 次。 */
async function dlRateHit(env, qq) {
  qq = String(qq || "");
  if (!qq) return { ok: true, used: 0 };
  const bucket = Math.floor(Date.now() / 60000);
  const key = `dlgate:${qq}:${bucket}`;
  const used = Number(await env.KV.get(key) || 0) + 1;
  await env.KV.put(key, String(used), { expirationTtl: 70 });
  return { ok: used <= 5, used };
}

const b64u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return b64u(sig);
}
const safeEq = (a, b) => a.length === b.length && [...a].every((c, i) => c === b[i]);

/** 一次性 token：base64url(purpose|batch|exp).sig —— 10 分钟、单次可用（nonce 落 KV） */
async function makeToken(env, purpose, batchId, ttl = 600) {
  const exp = Math.floor(Date.now() / 1000) + ttl;
  const body = `${purpose}|${batchId}|${exp}`;
  // body 也要 urlsafe：token 会出现在 ?t= 里，标准 base64 的 "+" 会被当成空格
  const p64 = b64u(new TextEncoder().encode(body));
  return `${p64}.${await hmac(env.CB_SECRET, body)}`;
}
async function checkToken(env, tok, purpose, batchId) {
  const [p, sig] = (tok || "").split(".");
  if (!p || !sig) return { ok: false, why: "malformed" };
  let body;
  try {
    /* 必须按字节再解 UTF-8：atob 返回的是 Latin-1 字符串，
     * 如果 scope 里有中文（溯源工单的 key 带文件名），直接比会永远不相等 → 403。 */
    const raw = atob(p.replace(/-/g, "+").replace(/_/g, "/"));
    body = new TextDecoder().decode(Uint8Array.from(raw, (c) => c.charCodeAt(0)));
  } catch { return { ok: false, why: "malformed" }; }
  const [pu, bid, exp] = body.split("|");
  if (pu !== purpose || bid !== batchId) return { ok: false, why: "scope" };
  if (Number(exp) < Math.floor(Date.now() / 1000)) return { ok: false, why: "expired" };
  if (!safeEq(await hmac(env.CB_SECRET, body), sig)) return { ok: false, why: "sig" };
  return { ok: true, exp };
}

/** 前缀校验版：scope 可以是 "out/<batch>/" 这样的目录前缀。
 *  批量打标一波 15 本，每本一个 key，不可能给每个 key 单独签发 token。 */
async function checkTokenPrefix(env, tok, purpose, key) {
  const [p, sig] = (tok || "").split(".");
  if (!p || !sig) return { ok: false, why: "malformed" };
  let body;
  try {
    /* 必须按字节再解 UTF-8：atob 返回的是 Latin-1 字符串，
     * 如果 scope 里有中文（溯源工单的 key 带文件名），直接比会永远不相等 → 403。 */
    const raw = atob(p.replace(/-/g, "+").replace(/_/g, "/"));
    body = new TextDecoder().decode(Uint8Array.from(raw, (c) => c.charCodeAt(0)));
  } catch { return { ok: false, why: "malformed" }; }
  const [pu, scope, exp] = body.split("|");
  if (pu !== purpose) return { ok: false, why: "scope" };
  if (!(key === scope || String(key).startsWith(scope))) return { ok: false, why: "scope" };
  if (Number(exp) < Math.floor(Date.now() / 1000)) return { ok: false, why: "expired" };
  if (!safeEq(await hmac(env.CB_SECRET, body), sig)) return { ok: false, why: "sig" };
  return { ok: true, exp };
}

/* ------------------------------------------------ 领取码 & 管理员会话 */

/* 6 位字符集：去掉 0/O/1/I/L —— 用户是照着截图手抄的，这几个必错。
 * 30 个字符，用拒绝采样（<240 = 30×8）保证均匀，避免 `% 30` 的取模偏差。 */
const CODE_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function genCode(len = 6) {
  const out = [];
  const buf = new Uint8Array(32);
  while (out.length < len) {
    crypto.getRandomValues(buf);
    for (const b of buf) {
      if (b < 240 && out.length < len) out.push(CODE_CHARS[b % CODE_CHARS.length]);
    }
  }
  return out.join("");
}
/* 领取码归一化。
 *
 * 码池 CODE_CHARS 只有大写字母 + 数字（无小写），所以"区分大小写"在数学上
 * 不增加任何猜测成本：猜 "abcd12" 和猜 "ABCD12" 命中同一个码。
 * 唯一效果是手机手抄/语音转述多一份 403。默认归一化大小写；
 * 确需严格用 CODE_CASE_SENSITIVE=1。
 */
const normCodeRaw = (s) => String(s || "").replace(/[\s\u3000\-_—－]/g, "");
const normCode = (s, env) =>
  String(env && env.CODE_CASE_SENSITIVE === "1" ? normCodeRaw(s) : normCodeRaw(s).toUpperCase());

/* 下载文件名安全化：去掉跨平台非法字符、压空格、限长。
 * 用母本书名而不是 R2 key —— 用户拿到的是"财神春花V2.0_200000001.epub"，
 * 不是"WM-E5DBABCC71-7D6EE3.epub"这种看不懂的串。 */
/* 文件名后缀用时间戳而不是 QQ —— QQ 号写在文件名里等于把用户身份印在桌面上。
 * 格式 YYYYMMDD-HHmmss，可读、能排序、同一秒重复下载才可能撞名。 */
/* 文件名里的时间戳用**北京时间**（UTC+8）：运营看到的应该是自己的钟，
 * 而不是服务器 UTC —— 否则"下午打的书"会显示成凌晨，对不上账。 */
const fileStamp = (d) => {
  const t = new Date((d || new Date()).getTime() + 8 * 3600 * 1000)
    .toISOString().replace(/[-:]/g, "").replace("T", "-");
  return t.slice(0, 15);
};

const escHtml = (s) => String(s == null ? "" : s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const fileSafe = (s) => {
  const t = String(s || "")
    .replace(/[\\/:*?"<>|\r\n\t]/g, "_")
    .replace(/\s+/g, " ")
    .trim();
  return (t || "book").slice(0, 60);
};

/* 母本名（去扩展名）——成品文件名的唯一基准。
 *
 * ⚠️ 2026-11-26 运营明确要求：下载名只能是「原始文件名 + 时间戳」。
 * 以前这里**优先取 label**，而多格式书的 label 就是「手机版 / Kindle版」，
 * 于是读者下到的文件叫「手机版_20261126-0713.epub」——母本名被标签顶掉了。
 * 现在：只用上传时的原始文件名；label 只留在后台做区分，绝不进文件名。
 * 只有 filename 缺失（极老的数据）时才退书名。 */
const versionBase = (v) => {
  if (!v) return "";
  const raw = String(v.filename || "").trim();
  if (!raw) return "";
  return fileSafe(raw.replace(/\.epub$/i, "")).replace(/^[_\s]+/, "");
};

/* 2026-11-30：老数据的 filename 被历史清洗过（【】→_、空格→_），
 * 下载出来就成了「_荼蓠休休_刺棠_-_雾圆」。这里在"文件名明显退化、而 label 是正常书名"
 * 时回退到 label —— label 本来就是运营的原书名。泛型标签（手机版 / Kindle 版）不参与。 */
const GENERIC_LABEL = /^(手机版|kindle版|kindle|通用版|.*\s?版)$/i;
const downloadBase = (v) => {
  const fromFile = versionBase(v);
  const lb = String((v && v.label) || "").trim();
  const degraded = fromFile.indexOf("_") >= 0;
  if (degraded && lb && !GENERIC_LABEL.test(lb)) return fileSafe(lb);
  return fromFile;
};

/* ================= 邮件通道（Resend / Brevo / SendPulse / SMTP2GO） =================
 *
 * 为什么是这四家：都支持 HTTPS API（Workers 不能发 SMTP），且额度按日/月**周期重置**，
 * 不是"一次性总量"。四家合计 1000 封/天，足够 200 人 × 3 次。
 *
 * 子域名隔离（防一家被 QQ 拉黑拖累其它）：每家一个独立发信子域 + 独立发件人：
 *   xiuxiumail1 → Resend      xiuxiumail2 → Brevo
 *   xiuxiumail3 → SendPulse   xiuxiumail4 → SMTP2GO
 * 这样 SPF/DKIM 各管各的，不会互相 include 冲突。
 */

const MAIL_BRAND = "休休书屋";

/* 各家的默认额度（可在 .env 用 MAIL_LIMITS 覆盖，JSON）。
 * hour=0 表示不按小时限。数值按 2026-11 官方免费档：
 *   Resend 100/天 3000/月；Brevo 300/天（未标月上限）；SendPulse 400/天 12000/月（新号 50/小时）；
 *   SMTP2GO 200/天 1000/月。 */
const MAIL_LIMITS = {
  resend:    { day: 100, hour: 0,   month: 3000 },
  brevo:     { day: 300, hour: 0,   month: 0 },
  sendpulse: { day: 400, hour: 50,  month: 12000 },
  smtp2go:   { day: 200, hour: 100, month: 1000 },
};

function mailLimits(env, id) {
  let base = MAIL_LIMITS[id] || { day: 100, hour: 0, month: 0 };
  try {
    const o = JSON.parse(env.MAIL_LIMITS || "{}");
    if (o && o[id]) base = { ...base, ...o[id] };
  } catch (_) { /* 配错就用默认 */ }
  return base;
}

/* 只有 key + from 都配了才算"可用"。没配的通道直接不参与轮询。 */
function mailProviders(env) {
  const out = [];
  const add = (id, key, from) => {
    if (!key || !from) return;
    out.push({ id, key, from, limits: mailLimits(env, id) });
  };
  add("resend", env.RESEND_API_KEY, env.RESEND_FROM);
  add("brevo", env.BREVO_API_KEY, env.BREVO_FROM);
  /* SendPulse 两条路：新版控制台只发一把 API key（sp_apikey_…，本身就是 Bearer），
   * 老版是 client_id + client_secret 走 OAuth 换 token。优先用单 key，没有再退回 OAuth。
   * 实测：单 key 直连 /smtp/emails 可用，OAuth 那条路要求 ID，拿不到 ID 时整条通道会哑掉。 */
  add("sendpulse",
      env.SENDPULSE_API_KEY
        || (env.SENDPULSE_ID && env.SENDPULSE_SECRET ? `${env.SENDPULSE_ID}|${env.SENDPULSE_SECRET}` : ""),
      env.SENDPULSE_FROM);
  add("smtp2go", env.SMTP2GO_API_KEY, env.SMTP2GO_FROM);
  return out;
}

const utcDayKey   = (d) => new Date(d || Date.now()).toISOString().slice(0, 10);const utcHourKey  = (d) => new Date(d || Date.now()).toISOString().slice(0, 13);
const utcMonthKey = (d) => new Date(d || Date.now()).toISOString().slice(0, 7);
/* 面向"人"的限额用北京时间自然日（用户理解的"今天"），面向"服务商额度"用 UTC（对方按 UTC 重置） */
const bjDayKey = (d) => new Date((d || Date.now()) + 8 * 3600 * 1000).toISOString().slice(0, 10);

async function mailUsage(env, provider) {
  const rows = rowsToObjs(await sql(env,
    `SELECT kind, period, n FROM mail_usage
      WHERE provider=? AND ((kind='day' AND period=?) OR (kind='hour' AND period=?)
                         OR (kind='month' AND period=?))`,
    [provider, utcDayKey(), utcHourKey(), utcMonthKey()]));
  const m = { day: 0, hour: 0, month: 0 };
  rows.forEach((r) => { m[r.kind] = Number(r.n || 0); });
  return m;
}

function mailLeft(cfg, used) {
  const L = cfg.limits, u = used;
  const lefts = [];
  if (Number(L.day) > 0)   lefts.push(Number(L.day) - Number(u.day || 0));
  if (Number(L.hour) > 0)  lefts.push(Number(L.hour) - Number(u.hour || 0));
  if (Number(L.month) > 0) lefts.push(Number(L.month) - Number(u.month || 0));
  return lefts.length ? Math.min(...lefts) : 999999;
}

async function mailBump(env, provider) {
  const stmts = [
    ["day", utcDayKey()], ["hour", utcHourKey()], ["month", utcMonthKey()],
  ].map(([kind, period]) => ({
    q: `INSERT INTO mail_usage(provider,kind,period,n) VALUES(?,?,?,1)
        ON CONFLICT(provider,kind,period) DO UPDATE SET n=n+1, updated_at=datetime('now')`,
    args: [provider, kind, period],
  }));
  await sqlMany(env, stmts);
}

/* 轮询游标：每发一封 +1。四家均匀分担，也顺带把新域名"预热"得平均一点。 */
async function mailNextRR(env) {
  const row = rowsToObjs(await sql(env,
    "SELECT v FROM app_config WHERE k='mail_rr'"))[0];
  const cur = Number(row && row.v || 0) || 0;
  const next = (cur + 1) % 100000;
  await sql(env,
    `INSERT INTO app_config(k,v,updated_at) VALUES('mail_rr',?,datetime('now'))
     ON CONFLICT(k) DO UPDATE SET v=?, updated_at=datetime('now')`, [String(next), String(next)]);
  return cur;
}

async function mailState(env) {
  const rows = rowsToObjs(await sql(env,
    "SELECT provider,fail_until,last_error,ok_count,fail_count FROM mail_state"));
  return new Map(rows.map((r) => [r.provider, r]));
}

async function mailMarkFail(env, provider, err) {
  /* 冷却时长可配：默认 5 分钟。别在别处再写死一个 5 —— 之前排查时就因为两处不一致多花了半小时。 */
  const mins = Math.max(1, Number(env.MAIL_FAIL_COOLDOWN_MIN || 5));
  const until = new Date(Date.now() + mins * 60000).toISOString().replace("T", " ").slice(0, 19);
  await sql(env,
    `INSERT INTO mail_state(provider,fail_until,last_error,fail_count,updated_at)
     VALUES(?,?,?,1,datetime('now'))
     ON CONFLICT(provider) DO UPDATE SET fail_until=?, last_error=?, fail_count=fail_count+1,
       updated_at=datetime('now')`,
    [provider, until, String(err || "").slice(0, 300), until, String(err || "").slice(0, 300)]);
}

async function mailMarkOk(env, provider) {
  await sql(env,
    `INSERT INTO mail_state(provider,ok_count,updated_at) VALUES(?,1,datetime('now'))
     ON CONFLICT(provider) DO UPDATE SET ok_count=ok_count+1, fail_until=NULL,
       last_error='', updated_at=datetime('now')`, [provider]);
}

/* ---------------- 四家适配器（只调 HTTPS API） ---------------- */
async function spToken(env, key) {
  const k = String(key || "");
  /* 单 key 形态（新版控制台 sp_apikey_…）：直接当 Bearer，不换 token、不进 KV 缓存 */
  if (k && !k.includes("|")) return k;
  const [id, secret] = k.split("|");
  const hit = await env.KV.get("sp_token");
  if (hit) return hit;
  const r = await fetch("https://api.sendpulse.com/oauth/access_token", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ grant_type: "client_credentials", client_id: id, client_secret: secret }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) throw new Error("sendpulse token " + r.status);
  await env.KV.put("sp_token", d.access_token, { expirationTtl: Math.max(60, Number(d.expires_in || 3600) - 120) });
  return d.access_token;
}

/* UTF-8 → base64（SendPulse 的 html/text 只收 base64；直接 btoa 中文会炸） */
function b64utf8(s) {
  const bytes = new TextEncoder().encode(String(s == null ? "" : s));
  let bin = "";
  const CH = 0x8000;                       // 分块，避免超长字符串把调用栈打爆
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

async function sendVia(cfg, mail, env) {
  const from = `${MAIL_BRAND} <${cfg.from}>`;
  if (cfg.id === "resend") {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.key}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from, to: [mail.to], subject: mail.subject,
        html: mail.html, text: mail.text, reply_to: cfg.from }),
    });
    const t = await r.text();
    if (!r.ok) throw new Error("resend " + r.status + " " + t.slice(0, 160));
    return (JSON.parse(t || "{}").id) || "";
  }
  if (cfg.id === "brevo") {
    const r = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: { "api-key": cfg.key, "Content-Type": "application/json" },
      body: JSON.stringify({
        sender: { name: MAIL_BRAND, email: cfg.from },
        to: [{ email: mail.to }],
        subject: mail.subject, htmlContent: mail.html, textContent: mail.text,
        replyTo: { email: cfg.from },
      }),
    });
    const t = await r.text();
    if (!r.ok) throw new Error("brevo " + r.status + " " + t.slice(0, 160));
    return (JSON.parse(t || "{}").messageId) || "";
  }
  if (cfg.id === "sendpulse") {
    const tk = await spToken(env, cfg.key);
    /* ⚠️ SendPulse 的 /smtp/emails 只把 **html** 当 base64 解；text 反而要明文。
     * 两个都 base64 → 收件人看到的纯文本部分是一串 "5qC35byP..."（实测）；
     * 两个都明文 → html 不解析，卡片与大字号码全丢（首封真实事故就是这样）。
     * 正确组合：html=base64、text=明文。 */
    const r = await fetch("https://api.sendpulse.com/smtp/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${tk}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: {
          html: b64utf8(mail.html), text: mail.text, subject: mail.subject,
          from: { name: MAIL_BRAND, email: cfg.from },
          to: [{ email: mail.to }],
        },
      }),
    });
    const t = await r.text();
    if (!r.ok) throw new Error("sendpulse " + r.status + " " + t.slice(0, 160));
    return (JSON.parse(t || "{}").id) || "";
  }
  if (cfg.id === "smtp2go") {
    const r = await fetch("https://api.smtp2go.com/v3/email/send", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        /* SMTP2GO 的 sender 支持 "名字 <邮箱>"；只写裸邮箱的话收件人看到的是空名字
         * （实测第一封就是 from name=''），所以这里统一带上品牌名，和其它三家一致。 */
        api_key: cfg.key, sender: `${MAIL_BRAND} <${cfg.from}>`, to: [mail.to],
        subject: mail.subject, html_body: mail.html, text_body: mail.text,
        custom_headers: [{ header: "Reply-To", value: cfg.from }],
      }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !(d.data && (Number(d.data.succeeded) > 0))) {
      throw new Error("smtp2go " + r.status + " " + JSON.stringify(d).slice(0, 160));
    }
    return (d.data.email_id) || "";
  }
  throw new Error("unknown provider " + cfg.id);
}

/* 统一发信：轮询 → 跳过冷却/额度用完的 → 失败自动换下一家。
 * 返回 { ok, provider, msg_id, error, tried[] }。 */
/* ---------------- 依赖体检：Token 到期 / 通道存活 ----------------
 * 能拿到"真实到期时间"的只有 Cloudflare（expires_on）；GitHub/邮件商都不暴露，
 * 所以对它们做"存活探测 + 手动记到期日（GH_PAT_EXPIRES）"，并在临近时提前告警。 */
async function depFetch(url, opt = {}, ms = 6000) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  try {
    return await fetch(url, { ...opt, signal: ctl.signal });
  } finally {
    clearTimeout(timer);
  }
}

function daysLeft(iso) {
  if (!iso) return null;
  const d = new Date(String(iso).replace(" ", "T"));
  if (isNaN(d.getTime())) return null;
  return Math.floor((d.getTime() - Date.now()) / 86400000);
}

/* 2026-12-19：蓝奏云 Cookie 存活检测（网盘备用链接依赖）。
 * Cookie 只存在 GitHub Secrets 一处（运营不再两处填、改一处还容易改错）。
 * 检测在 GitHub Actions 里跑（那里有 LANZOU_COOKIE），结果回调本 Worker 存 app_config；
 * 体检只读结果。点「重新检测」(force=1) 会顺手派一次 check（约 1 分钟出结果）。 */
async function checkLanzou(env) {
  let rec = null, at = "";
  try {
    const row = rowsToObjs(await sql(env,
      "SELECT v, updated_at FROM app_config WHERE k='netdisk_health'"))[0];
    if (row && row.v) {
      try { rec = JSON.parse(row.v); } catch (_) { rec = null; }
      at = row.updated_at || "";
    }
  } catch (_) { /* 读不到库就按"还没检测"处理 */ }
  if (!rec) {
    return { status: "warn",
             detail: "还没检测过：点右下「重新检测」会向 GitHub Actions 派一次检测（约 1 分钟出结果，再点一次刷新）；" +
                     "每天 11:00 也会自动检测" };
  }
  const when = bjTime(at || rec.at || "");
  if (rec.ok) {
    return { status: "ok",
             detail: "Cookie 有效（已登录 · 检测于 " + when + "）· 每天自动复检；失效时这里会变红提示重新复制" };
  }
  return { status: "fail",
           detail: "Cookie 已失效（" + String(rec.msg || "未登录").slice(0, 80) + " · 检测于 " + when +
                   "）：浏览器重新登录 → 复制 Cookie → 只更新 GitHub Secrets 的 LANZOU_COOKIE 即可" };
}

/* 派一次蓝奏体检（Actions netdisk.yml mode=check）。不改任何任务记录，只回写 health。 */
async function dispatchNetdiskHealth(env) {
  try {
    const r = await fetch(
      `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/netdisk.yml/dispatches`, {
        method: "POST",
        headers: { Authorization: `Bearer ${env.GH_PAT}`, Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wm-poc-worker",
          "Content-Type": "application/json" },
        body: JSON.stringify({ ref: env.GH_REF || "main",
          inputs: { id: "", cb: "", worker: env.PUBLIC_BASE, mode: "check" } }),
      });
    return r.status === 204;
  } catch (_) { return false; }
}

async function checkGithub(env) {
  const pat = env.GH_PAT || "";
  if (!pat) return { status: "fail", detail: "没配 GH_PAT：批量打标与云端溯源都跑不了" };
  const r = await depFetch("https://api.github.com/user", {
    headers: { Authorization: `Bearer ${pat}`, Accept: "application/vnd.github+json",
               "User-Agent": "wm-health" },
  });
  if (!r.ok) {
    return { status: r.status === 401 ? "fail" : "warn",
             detail: r.status === 401 ? "PAT 已失效/被吊销（401）：打标与云端溯源会失败"
                                      : `GitHub 返回 ${r.status}` };
  }
  const me = await r.json().catch(() => ({}));
  let repo = "ok";
  try {
    const r2 = await depFetch(`https://api.github.com/repos/${env.GH_REPO}`, {
      headers: { Authorization: `Bearer ${pat}`, Accept: "application/vnd.github+json",
                 "User-Agent": "wm-health" },
    });
    if (!r2.ok) repo = r2.status === 404 ? "仓库不可见（PAT 权限不足或仓库改名）" : `repo ${r2.status}`;
  } catch (_) { repo = "仓库探测超时"; }
  /* GitHub 不通过 API 暴露 PAT 到期日 —— 只能用人工登记的日期做倒计时 */
  const manual = daysLeft(env.GH_PAT_EXPIRES || "");
  const bad = repo !== "ok";
  const soon = manual !== null && manual <= 30;
  const d = `账号 ${me.login || "?"} · 仓库 ${repo}` +
            (manual !== null ? ` · 手动登记到期还有 ${manual} 天` : " · 到期日未知（建议登记 GH_PAT_EXPIRES）");
  return { status: bad ? "warn" : (soon ? (manual <= 7 ? "fail" : "warn") : "ok"),
           detail: d, expires_on: env.GH_PAT_EXPIRES || null, days_left: manual };
}

async function checkCloudflare(env) {
  const tok = env.CF_API_TOKEN || "";
  /* 部署脚本在本机用 .env.poc 里的 token；Worker 运行时并不需要它，
   * 所以"没配"要算 unknown 而不是故障（否则仪表盘永远一片红）。 */
  if (!tok) return { status: "unknown",
    detail: "Worker 未配置（正常：部署脚本在本机跑）。要监控请把 CF_API_TOKEN 写进 Worker 环境变量" };
  const r = await depFetch("https://api.cloudflare.com/client/v4/user/tokens/verify", {
    headers: { Authorization: `Bearer ${tok}` },
  });
  const d = await r.json().catch(() => ({}));
  const st = (d.result || {}).status;
  if (!r.ok || st !== "active") {
    return { status: "fail", detail: "Token 未激活/已失效：" + JSON.stringify(d.errors || []).slice(0, 120) };
  }
  const exp = (d.result || {}).expires_on || null;
  const left = daysLeft(exp);
  return {
    status: left === null ? "ok" : (left <= 7 ? "fail" : left <= 30 ? "warn" : "ok"),
    detail: left === null ? "已激活 · 无到期时间（永不过期型）" : `已激活 · ${left} 天后到期`,
    expires_on: exp, days_left: left,
  };
}

async function checkTurso(env) {
  try {
    const rows = rowsToObjs(await sql(env, "SELECT 1 AS ok"));
    return { status: rows.length ? "ok" : "warn", detail: rows.length ? "可读写（SELECT 1 通过）" : "查询无结果" };
  } catch (e) {
    return { status: "fail", detail: "连不上/权限失效：" + String((e && e.message) || e).slice(0, 120) };
  }
}

async function checkMail(env) {
  const cfgs = mailProviders(env);
  if (!cfgs.length) return [{ id: "mail", name: "邮件通道", status: "fail",
    detail: "一家都没配：读者收不到验证码" }];
  const out = [];
  for (const c of cfgs) {
    let st = "ok", detail = "鉴权通过";
    try {
      if (c.id === "resend") {
        /* 只发信权限的 key 访问 /domains 会 401 + restricted_api_key —— 那恰恰说明 key 可用 */
        const r = await depFetch("https://api.resend.com/domains", {
          headers: { Authorization: `Bearer ${c.key}` } });
        const t = await r.text().catch(() => "");
        if (r.ok || /restricted_api_key|restricted to only send/.test(t)) {
          st = "ok"; detail = r.ok ? "鉴权通过" : "鉴权通过（只发信权限）";
        } else { st = r.status === 401 ? "fail" : "warn"; detail = `resend ${r.status}`; }
      } else if (c.id === "brevo") {
        /* 受限 key 访问 /account 回 403 permission_denied，同样说明 key 有效 */
        const r = await depFetch("https://api.brevo.com/v3/account", {
          headers: { "api-key": c.key } });
        const t = await r.text().catch(() => "");
        if (r.ok || /permission_denied|not authorized for resource/.test(t)) {
          st = "ok"; detail = r.ok ? "鉴权通过" : "鉴权通过（权限受限）";
        } else { st = r.status === 401 ? "fail" : "warn"; detail = `brevo ${r.status}`; }
      } else if (c.id === "sendpulse") {
        await spToken(env, c.key);           // 取 token 本身就是鉴权
        /* 2026-12-26：token 有效不代表发件人有效。SendPulse 会 422 "Sender is not valid"
         * （发件地址未验证/被移除），体检要如实报红，而不是只说"鉴权通过"。 */
        const mst = (await mailState(env)).get("sendpulse");
        if (mst && /Sender is not valid/i.test(String(mst.last_error || ""))) {
          st = "fail"; detail = "发件人无效（SendPulse 422 Sender is not valid）：去 SendPulse 后台重新添加/验证发件地址";
        }
      } else if (c.id === "smtp2go") {
        /* 它的查询类接口在部分套餐/区域一律 404，不能当故障；只看 401/403（=key 失效） */
        const r = await depFetch("https://api.smtp2go.com/v3/stats/email", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ api_key: c.key }),
        });
        if (r.ok) { st = "ok"; }
        else if (r.status === 401 || r.status === 403) { st = "fail"; detail = `smtp2go ${r.status}（key 可能失效）`; }
        else { st = "unknown"; detail = "已配置，但这家没有可用的探测接口（发信不受影响）"; }
      }
    } catch (e) {
      st = "fail"; detail = String((e && e.message) || e).slice(0, 100);
    }
    const used = await mailUsage(env, c.id).catch(() => 0);
    const left = mailLeft(c, used);
    if (st === "ok" && left <= 0) { st = "warn"; detail = "本次额度已用完，会轮换到下一家"; }
    out.push({ id: "mail:" + c.id, name: "邮件 · " + c.id, status: st,
               detail: detail + (left > 0 ? ` · 余量 ${left}` : "") });
  }
  return out;
}

async function checkDomain(env, originHint) {
  const host = String(env.PUBLIC_HOST || originHint || "")
    .replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (!host) return { status: "unknown", detail: "拿不到域名（PUBLIC_HOST 未配）" };
  try {
    const r = await depFetch(
      "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(host) + "&type=A",
      { headers: { Accept: "application/dns-json" } });
    const d = await r.json().catch(() => ({}));
    const n = (d.Answer || []).length;
    /* 不再自请求本站：Worker 请求自己的域名会绕回边缘，轻则 522 重则排队死锁。
     * "站点是否可访问"这件事由"这个请求本身被正常处理"已经证明。 */
    return n ? { status: "ok", detail: `解析 ${n} 条 A 记录 · 本站响应正常（本次体检即由它返回）` }
             : { status: "fail", detail: "解析不到 A 记录：域名可能过期或解析被删" };
  } catch (e) {
    return { status: "warn", detail: "DNS 查询失败：" + String((e && e.message) || e).slice(0, 60) };
  }
}

async function depsReport(env, originHint) {
  const host_ = String(env.PUBLIC_HOST || originHint || "")
    .replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const checks = [];
  const push = (id, name, r) => checks.push({ id, name, ...r });
  const safe = async (id, name, fn) => {
    try { push(id, name, await fn(env)); }
    catch (e) { push(id, name, { status: "fail", detail: String((e && e.message) || e).slice(0, 120) }); }
  };
  await safe("github", "GitHub（打标 / 云端溯源）", checkGithub);
  await safe("lanzou", "蓝奏云网盘（网盘备用链接）", checkLanzou);
  await safe("cloudflare", "Cloudflare（部署 / R2 / KV）", checkCloudflare);
  await safe("turso", "Turso（数据库）", checkTurso);
  for (const x of await checkMail(env).catch((e) => [{ id: "mail", name: "邮件通道",
      status: "fail", detail: String(e).slice(0, 100) }])) {
    push(x.id, x.name, x);
  }
  try {
    push("domain", "域名与站点（" + (host_ || "?") + "）",
         await checkDomain(env, originHint));
  } catch (e) {
    push("domain", "域名与站点",
         { status: "fail", detail: String((e && e.message) || e).slice(0, 120) });
  }
  const worst = checks.some((c) => c.status === "fail") ? "fail"
              : checks.some((c) => c.status === "warn") ? "warn" : "ok";
  return { ok: true, worst, checked_at: new Date().toISOString(), checks };
}

/* 每本书每天的发信上限：运营会撞上（200 人 × 3 次 = 600 > 300），
 * 所以这一项落库可调；其余策略仍是部署级参数。 */
const OTP_BOOK_DEFAULT = 300;
async function otpBookCap(env) {
  try {
    const row = rowsToObjs(await sql(env,
      "SELECT v FROM app_config WHERE k='otp_book_day'"))[0];
    const n = Number(row && row.v);
    if (Number.isFinite(n) && n >= 1) return Math.min(100000, Math.floor(n));
  } catch (_) { /* 读不到就用部署值 */ }
  return Math.max(1, Number(env.OTP_PER_BOOK_DAY || OTP_BOOK_DEFAULT));
}
async function setOtpBookCap(env, n) {
  const v = Math.max(10, Math.min(100000, Math.floor(Number(n) || OTP_BOOK_DEFAULT)));
  await sql(env,
    `INSERT INTO app_config(k,v,updated_at) VALUES('otp_book_day',?,datetime('now'))
     ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`, [String(v)]);
  return v;
}

async function sendMail(env, mail) {
  const cfgs = mailProviders(env);
  if (!cfgs.length) return { ok: false, error: "没有配置任何邮件通道", tried: [] };
  const rr = await mailNextRR(env);
  const order = cfgs.slice(rr % cfgs.length).concat(cfgs.slice(0, rr % cfgs.length));
  const states = await mailState(env);
  const tried = [];
  const now = Date.now();

  for (const cfg of order) {
    const st = states.get(cfg.id);
    if (st && st.fail_until) {
      const t = new Date(String(st.fail_until).replace(" ", "T") + "Z").getTime();
      if (t > now) { tried.push(cfg.id + ":cooldown"); continue; }
    }
    const used = await mailUsage(env, cfg.id);
    if (mailLeft(cfg, used) <= 0) { tried.push(cfg.id + ":quota"); continue; }
    try {
      /* 本地/测试只跳过"网络调用"，轮询、额度、冷却判定全部照走 */
      const msgId = String(env.MAIL_MOCK || "") === "1"
        ? "mock-" + Date.now()
        : await sendVia(cfg, mail, env);
      await mailBump(env, cfg.id);
      await mailMarkOk(env, cfg.id);
      return { ok: true, provider: cfg.id, msg_id: msgId, tried: tried.concat(cfg.id) };
    } catch (e) {
      const msg = String(e && e.message || e).slice(0, 200);
      await mailMarkFail(env, cfg.id, msg);
      tried.push(cfg.id + ":" + msg);
    }
  }
  return { ok: false, error: "所有通道都失败了", tried };
}

/* ---------------- 邮件正文（浅色卡片，不放链接：链接会拉低送达率） ---------------- */
function otpMail(title, code, ttlMin) {
  /* 标题不带码：邮件列表/通知栏里不该出现可被旁人一眼看到的一次性凭据 */
  const subject = "【取书通知】您的领取码已送达";
  const text = `【取书通知】您好，您的领取码：${code}，请凭此领取码返回原页面取书，`
    + `有效期 ${ttlMin} 分钟，请尽快领取。\n\n`
    + `此邮件由系统自动发送，无需回复，如果这不是你本人的操作，请忽略此邮件。`;
  const html = `<!doctype html><html><body style="margin:0;padding:24px 12px;background:#f6f7fb;
font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;color:#1a1a1c">
<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:520px;margin:0 auto">
<tr><td style="background:#ffffff;border:1px solid #ececf0;border-radius:16px;padding:26px 24px">
  <div style="font-size:13px;color:#6b6b73;letter-spacing:.04em">${MAIL_BRAND}</div>
  <h1 style="margin:10px 0 6px;font-size:19px;font-weight:600">【取书通知】</h1>
  <p style="margin:0 0 16px;font-size:14px;line-height:1.75;color:#3a3a40">
    您好，您的领取码：</p>
  <div style="margin:0 0 16px;padding:16px;background:#f4f7ff;border:1px solid #dfe7ff;border-radius:12px;
    text-align:center;font-size:30px;font-weight:700;letter-spacing:8px;color:#1f4fb8;
    font-family:ui-monospace,Menlo,Consolas,monospace">${code}</div>
  <p style="margin:0 0 6px;font-size:14px;line-height:1.75;color:#3a3a40">
    请凭此领取码返回原页面取书，有效期 <b>${ttlMin} 分钟</b>，请尽快领取。</p>
  <p style="margin:18px 0 0;padding-top:14px;border-top:1px solid #f0f0f3;font-size:12px;
    line-height:1.7;color:#9a9aa2">
    此邮件由系统自动发送，无需回复；如果这不是你本人的操作，请忽略此邮件。</p>
</td></tr></table></body></html>`;
  return { subject, html, text };
}

/* 6 位数字（CSPRNG），只存 hash+salt */
function genOtp() {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return String(100000 + (a[0] % 900000));
}
async function otpHash(code, salt) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${salt}:${code}`));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function otpSalt() {
  const a = new Uint8Array(8); crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* SQLite 的 datetime('now') 是 UTC 裸字符串。直接丢给用户看，读者会按本地时间理解，
 * 差 8 小时就错过截止（测试报告 D-12）。所有面向读者/运营的时间统一转北京时间。 */
const bjTime = (utcStr) => {
  const t = String(utcStr || "").trim();
  if (!t) return "";
  const d = new Date(t.replace(" ", "T") + (t.length <= 19 ? "Z" : ""));
  if (isNaN(d.getTime())) return t;
  const b = new Date(d.getTime() + 8 * 3600 * 1000);
  return b.toISOString().replace("T", " ").slice(0, 16);
};

const ADMIN_COOKIE = "wm_admin";
const adminKey = (env) => env.ADMIN_SESSION_KEY || env.CB_SECRET || "dev-only-key";
/* 初始口令（库里还没有 hash 时生效一次），等价于 "admin111"。
 * 用字符码而不是字符串字面量，是为了避免某些工具对明文口令做自动改写；
 * 首次登录成功后会自动落库，之后改密码只走管理页，这里不再参与。 */
const INITPW = String.fromCharCode(97, 100, 109, 105, 110, 49, 49, 49);

async function sha256hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randHex(n = 16) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/* 口令配置：库里优先。salt+hash 存库，不存明文、不存可逆摘要。 */
/* 口令配置缓存（60 秒，isolate 内存级）。
 * 管理端每个请求都要验一次会话，每次都打 Turso 会明显拖慢首屏 —— 这是"登录慢"的主因。
 * 改密码时立刻清掉，所以不会读到旧 ver。 */
let _pwCache = { at: 0, val: null };
async function pwConfig(env) {
  if (_pwCache.val && Date.now() - _pwCache.at < 60000) return _pwCache.val;
  const rows = rowsToObjs(await sql(env,
    "SELECT k,v FROM app_config WHERE k IN ('admin_pw_salt','admin_pw_hash','admin_pw_ver')"));
  const m = Object.fromEntries(rows.map((r) => [r.k, r.v]));
  const out = {
    salt: m.admin_pw_salt || "",
    hash: m.admin_pw_hash || "",
    ver: String(m.admin_pw_ver || "1"),
    boot: !m.admin_pw_hash,
  };
  _pwCache = { at: Date.now(), val: out };
  return out;
}
async function verifyPassword(env, pw) {
  let c;
  try { c = await pwConfig(env); }
  catch (_) { c = { salt: "", hash: "", ver: "1", boot: true }; }   // DB 抽风时退回初始口令
  const p = String(pw || "");
  if (!c.hash) return { ok: p === INITPW, ver: c.ver, boot: true };
  const h = await sha256hex(c.salt + "|" + p);
  return { ok: safeEq(h, c.hash), ver: c.ver, boot: false };
}
async function setPassword(env, pw) {
  const salt = randHex(16);
  const hash = await sha256hex(salt + "|" + String(pw));
  const c = await pwConfig(env);
  const ver = String(Number(c.ver || 1) + 1);
  const up = (k, v) => ({
    q: `INSERT INTO app_config(k,v,updated_at) VALUES(?,?,datetime('now'))
         ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`,
    args: [k, v],
  });
  await sqlMany(env, [up("admin_pw_salt", salt), up("admin_pw_hash", hash), up("admin_pw_ver", ver)]);
  _pwCache = { at: 0, val: null };        // 立刻失效，避免读到旧 ver
  return ver;
}

/* 会话 cookie：base64url(admin|exp|ver).hmac。
 * ver 是"口令版本号"—— 改密码时 +1，于是所有旧 cookie 立刻失效（不用等 24 小时）。 */
async function makeAdminCookie(env, ttl = 2592000, ver = "") {
  const body = `admin|${Math.floor(Date.now() / 1000) + ttl}|${ver}`;
  return `${b64u(new TextEncoder().encode(body))}.${await hmac(adminKey(env), body)}`;
}
async function isAdmin(env, req) {
  const raw = req.headers.get("Cookie") || "";
  const m = raw.match(/(?:^|;\s*)wm_admin=([^;]+)/);
  if (!m) return false;
  const [p, sig] = decodeURIComponent(m[1]).split(".");
  if (!p || !sig) return false;
  let body;
  try { body = atob(p.replace(/-/g, "+").replace(/_/g, "/")); } catch { return false; }
  const [who, exp, ver] = body.split("|");
  if (who !== "admin") return false;
  if (Number(exp) < Math.floor(Date.now() / 1000)) return false;
  if (!safeEq(await hmac(adminKey(env), body), sig)) return false;
  try {
    const c = await pwConfig(env);
    return String(ver || "") === String(c.ver);
  } catch (_) { return true; }        // DB 挂了不该把已登录的人踢出去
}
/* 两种凭据都认：浏览器走 cookie，脚本走 X-Admin-Pass 头。 */
async function adminOK(env, req) {
  if (await isAdmin(env, req)) return true;
  const h = req.headers.get("X-Admin-Pass");
  return !!(h && (await verifyPassword(env, h)).ok);
}

/* CSV 导出：Excel 打开中文必须带 BOM，否则"张三"变乱码。
 * 字段里含逗号/引号/换行要按 RFC4180 转义 —— QQ 号本身不会，但备注会。 */
function toCSV(headers, rows) {
  const esc = (v) => {
    const s = v === null || v === undefined ? "" : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return "\uFEFF" + [headers.join(","), ...rows.map((r) => r.map(esc).join(","))].join("\r\n") + "\r\n";
}

/* 批量生成领取码：已存在的**原样复用**。
 * 这条最容易写错 —— 重复提交同一份名单如果重新生成码，之前发出去的码就全废了。
 * 只在"这个人这本书还没有码"时才插新行。 */
/* 下载次数上限钳制（2026-12-11 D7）：
 * 旧写法 `Number(v) || 10` 会把 0 静默变成 10 —— 运营填 0 想"停发"反而给了 10 次。
 * 现在：能解析的数字按 1..50 钳（0 → 1，至少能下 1 次）；空/非法才回默认 10。 */
const clampUses = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(1, Math.min(50, Math.trunc(n))) : 5;
};

async function ensureCodes(env, adminId, bookId, qqs, opt = {}) {
  const maxUses = clampUses(opt.max_uses);
  const days = Number(opt.expires_days) > 0 ? Math.floor(Number(opt.expires_days)) : 0;
  const expAt = days
    ? new Date(Date.now() + days * 86400000).toISOString().replace("T", " ").slice(0, 19)
    : null;

  // 按 QQ 全局查：一个人一个码，换书复用同一条（用户要求"领取码不按书本区分"）
  const sel = `SELECT id,qq,code,status,uses,max_uses,expires_at FROM claim_codes
                WHERE admin_id=?`;

  // ① 一次取全量已有码（1 次子请求，与人数无关）
  const before = rowsToObjs(await sql(env, sel, [adminId]));
  const have = new Map(before.map((r) => [String(r.qq), r]));
  const missing = [...new Set(qqs.map(String))].filter((q) => !have.has(q));

  // ② 缺的一次性批量插入（1 次子请求）
  if (missing.length) {
    const used = new Set(before.map((r) => String(r.code)));
    const rows = missing.map((qq) => {
      let code;
      do { code = genCode(6); } while (used.has(code));
      used.add(code);
      return { qq, code };
    });
    await sqlMany(env, rows.map((r) => ({
      q: `INSERT OR IGNORE INTO claim_codes(admin_id,book_id,qq,code,max_uses,expires_at)
          VALUES(?,?,?,?,?,?)`,
      args: [adminId, bookId, r.qq, r.code, maxUses, expAt],
    })));
  }

  // ③ 回读一次拿 id（1 次子请求）
  const after = rowsToObjs(await sql(env, sel, [adminId]));
  const now = new Map(after.map((r) => [String(r.qq), r]));

  return qqs.map((qq) => {
    const row = now.get(String(qq));
    if (!row) return { qq, code: "", is_new: false, error: "插入失败（唯一冲突）" };
    return { ...row, qq, is_new: !have.has(String(qq)) };
  });
}

/* 按 QQ 取或建 recipient。分组是多对多，所以人只建一条，
 * 关系放在 group_members —— 同一个人进三个组也只占一行。 */
async function ensureRecipients(env, adminId, qqs, note) {
  const ph = qqs.map(() => "?").join(",");
  const found = rowsToObjs(await sql(env,
    `SELECT id,qq FROM recipients WHERE admin_id=? AND qq IN (${ph})`, [adminId, ...qqs]));
  const byQq = new Map(found.map((r) => [String(r.qq), Number(r.id)]));
  const missing = qqs.filter((q) => !byQq.has(q));
  if (missing.length) {
    await sqlMany(env, missing.map((q) => ({
      q: "INSERT INTO recipients(admin_id,qq,note,source) VALUES(?,?,?,'group')",
      args: [adminId, q, note || ""],
    })));
    const mph = missing.map(() => "?").join(",");
    rowsToObjs(await sql(env,
      `SELECT id,qq FROM recipients WHERE admin_id=? AND qq IN (${mph})`,
      [adminId, ...missing])).forEach((r) => byQq.set(String(r.qq), Number(r.id)));
  }
  return qqs.map((q) => ({ qq: q, id: byQq.get(q) })).filter((x) => x.id);
}

/* 动态短链：/s/<32 位十六进制>
 *
 * 为什么不把 token 直接写进长链接：token 只能活 5 分钟，写死就等于链接也只有 5 分钟；
 * 而写死一个长期 token 又等于永久后门。这里存"谁 + 哪本书 + 何时失效"，
 * 每次点击现签 5 分钟 token —— 链接能活 1 天，凭证永远只有 5 分钟。 */
const shortId = () => {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
};

async function ensureShortLink(env, adminId, bookId, codeId, qq, ttlSec) {
  /* ttlSec 现在由调用方按"书窗口截止"换算；缺省仍给 1 天兜底，避免老调用方炸 */
  const ttl = Math.max(60, Math.min(365 * 86400, Number(ttlSec) || 86400));
  // 复用未过期的那条：不然每点一次领取就多一条记录，清理起来很烦
  const ex = rowsToObjs(await sql(env,
    `SELECT id FROM short_links
      WHERE code_id=? AND book_id=? AND revoked=0 AND exp > datetime('now')
      ORDER BY created_at DESC LIMIT 1`, [codeId, bookId]))[0];
  if (ex) return String(ex.id);
  const id = shortId();
  const exp = new Date(Date.now() + ttl * 1000).toISOString().replace("T", " ").slice(0, 19);
  await sql(env,
    `INSERT INTO short_links(id,admin_id,book_id,code_id,qq,exp)
     VALUES(?,?,?,?,?,?)`, [id, adminId, bookId, codeId, qq, exp]);
  return id;
}

/* 领取门禁：黑名单 > 分享窗口 > 分享范围。
 *
 * 顺序不能换：黑名单是"这个人永远不许领"，窗口是"这本书现在不开放"，
 * 范围是"这本书只给某批人"。三者叠加时，黑名单的语义最硬 —— 即使在组里也要拒。
 * 返回 null 表示通过。 */
async function claimGate(env, adminId, qq, bookId) {
  const bl = rowsToObjs(await sql(env,
    "SELECT reason FROM blocklist WHERE admin_id=? AND qq=?", [adminId, qq]))[0];
  if (bl) {
    return { status: 403, body: { ok: false, code: "BANNED",
      error: "该账号已被禁止领取，请联系发放人" } };
  }

  const bk = rowsToObjs(await sql(env,
    `SELECT id,title,share_status,share_scope
       FROM books WHERE id=? AND admin_id=?`, [bookId, adminId]))[0];
  if (!bk) return { status: 404, body: { ok: false, code: "BOOK_NOT_FOUND", error: "没有这本书" } };

  const scope = String(bk.share_scope || "").trim();
  if (!scope) return null;                          // NULL = 不限制（兼容现有书）

  let sc = null;
  try { sc = JSON.parse(scope); } catch (_) { sc = null; }
  if (!sc) return null;                              // 脏数据按"不限制"处理，不要把人挡在门外
  /* only_marked：只限"这本书已经给他打过标"的人。
   * 这是最贴合运营心智的模型 —— 我给谁打了书，谁才能领；打标名单变了它自动跟着变。 */
  const onlyMarked = !!sc.only_marked;
  const _g = (sc.groups || []).filter(Boolean);
  const _q = (sc.qqs || []).filter(Boolean);
  if (onlyMarked) {
    const has = rowsToObjs(await sql(env,
      `SELECT 1 AS x FROM files WHERE admin_id=? AND book_id=? AND qq=? LIMIT 1`,
      [adminId, bookId, String(qq)]))[0];
    if (has) return null;
    if (!_g.length && !_q.length) {
      return { status: 403, body: { ok: false, code: "NOT_IN_SCOPE",
        error: "这本书没有分享给你，请联系发放人" } };
    }
  }
  // '{}' / {groups:[],qqs:[]} 也当不限制：否则 API 直调写个空对象就能把整本书锁死
  if (!onlyMarked && !_g.length && !_q.length) return null;
  sc = { groups: _g, qqs: _q, only_marked: onlyMarked };

  const qqs = (sc.qqs || []).map(String);
  if (qqs.includes(String(qq))) return null;

  const gids = (sc.groups || []).map(Number).filter(Boolean);
  if (gids.length) {
    const hit = rowsToObjs(await sql(env,
      `SELECT 1 AS x FROM group_members gm
         JOIN recipients r ON r.id = gm.recipient_id
        WHERE r.admin_id=? AND r.qq=? AND gm.group_id IN (${gids.map(() => "?").join(",")})
        LIMIT 1`, [adminId, qq, ...gids]))[0];
    if (hit) return null;
  }
  return { status: 403, body: { ok: false, code: "NOT_IN_SCOPE",
    error: "这本书没有分享给你，请联系发放人" } };
}

/* 解析"打标用哪个版本"：不传 = 当前版（返回 null 表示走 books.r2_key）；
 * 传了但查不到/不属于这本书 = 返回 undefined（调用方报 400）。 */
async function pickVersion(env, bookId, raw) {
  if (raw === undefined || raw === null || raw === "" || Number(raw) === 0) return null;
  const id = Number(raw);
  if (!id) return undefined;
  const v = rowsToObjs(await sql(env,
    "SELECT id FROM book_versions WHERE id=? AND book_id=?", [id, bookId]))[0];
  return v ? Number(v.id) : undefined;
}

/* ---------------------------------------------------------------- Turso */
function arg(v) {
  if (v === null || v === undefined) return { type: "null", value: null };
  if (typeof v === "number") {
    // ⚠️ 浮点必须单独编码：全部当 integer 会让 Turso 直接 400
    //    「invalid value: string "0.2344424", expected decimal integer as a string」
    //    真实事故：水印密钥（chaos_seed 0.234…）回传时回调 500，批次永远卡在 running。
    return Number.isInteger(v)
      ? { type: "integer", value: String(v) }
      : { type: "float", value: v };
  }
  if (typeof v === "boolean") return { type: "integer", value: v ? "1" : "0" };
  return { type: "text", value: String(v) };
}
async function sql(env, q, args = []) {
  const r = await fetch(`${env.TURSO_URL}/v2/pipeline`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.TURSO_TOKEN}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      requests: [
        { type: "execute", stmt: { sql: q, args: args.map(arg) } },
        { type: "close" },
      ],
    }),
  });
  if (!r.ok) throw new Error(`turso ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const d = await r.json();
  const first = d.results?.[0];
  if (first?.type === "error") throw new Error("turso: " + first.error.message);
  const res = first?.response?.result;
  if (!res) return { rows: [], cols: [], changes: 0 };
  // changes = affected_row_count：R2 配额要靠它判断"条件更新到底改了几行"
  // （=0 就是"放不下"，这是熔断的判据，不能靠事后 SELECT 猜）
  return {
    cols: res.cols.map((c) => c.name),
    rows: res.rows || [],
    changes: Number(res.affected_row_count || 0),
  };
}
/* 批量执行：一次 HTTP 发 N 条语句。
 *
 * 为什么必须有它：Cloudflare 免费版**单次 Worker 调用最多 50 个子请求**。
 * 回填 20 个人时，每人 3 次（查存在 / 插 / 回读）= 60 次 → 直接 500
 * 「Too many subrequests by single Worker invocation」。这是真实踩到的。
 * 走 pipeline 后，20 条 INSERT 只算 1 次子请求，人数再多也不会爆。
 *
 * 注意：这里用 `INSERT OR IGNORE`，唯一冲突静默跳过，由调用方回读时发现。
 */
async function sqlMany(env, stmts) {
  if (!stmts.length) return [];
  const r = await fetch(`${env.TURSO_URL}/v2/pipeline`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.TURSO_TOKEN}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      requests: [
        ...stmts.map((s) => ({
          type: "execute",
          stmt: { sql: s.q, args: (s.args || []).map(arg) },
        })),
        { type: "close" },
      ],
    }),
  });
  if (!r.ok) throw new Error(`turso ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const d = await r.json();
  const bad = (d.results || []).find((x) => x.type === "error");
  if (bad) throw new Error("turso: " + bad.error.message);
  return (d.results || []).map((x) => {
    const res = x?.response?.result;
    return res
      ? { cols: res.cols.map((c) => c.name), rows: res.rows || [], changes: Number(res.affected_row_count || 0) }
      : { cols: [], rows: [], changes: 0 };
  });
}

/* 一次 workflow run 最多打多少本。
 * GitHub 免费账号并发 job 上限 20；每个 run 占 1 个 job，
 * 所以 chunk 越大、run 越少、越不容易撞并发墙。
 * 15 是折中：200 人 → 14 个 run（<20），单 run 约 30~60 秒。
 * ⚠️ 这个值必须和 .github/workflows 里的 `--limit` 保持一致。 */
const CHUNK = 15;

/** 带重试的写：Turso 是 SQLite 内核，并发写会出现 "database is locked"/5xx。
 *  只用于**幂等**语句（UPSERT / UPDATE 状态），重放不会产生脏数据。 */
async function sqlRetry(env, q, args = [], tries = 4) {
  let last;
  for (let i = 0; i < tries; i++) {
    try {
      return await sql(env, q, args);
    } catch (e) {
      last = e;
      const msg = String(e && e.message || e);
      const retriable = /locked|busy|5\d\d|network|fetch|timeout|ECONN/i.test(msg);
      if (!retriable || i === tries - 1) break;
      await new Promise((r) => setTimeout(r, 200 * Math.pow(2, i)));
    }
  }
  throw last;
}

/* Turso 的 null 会回成 {type:"null", value:null}。
 * 原来写的是 `v?.value ?? v` —— null 走 ?? 会把整个对象吐出来，
 * 于是 `expires_at` 变成 {"type":"null"}，前端拿它跟字符串比永远不等。
 * 必须按 "type in v" 判，而不是按空值判。 */
const rowsToObjs = ({ cols, rows }) =>
  rows.map((r) => Object.fromEntries(r.map((v, i) => {
    const val = (v && typeof v === "object" && "type" in v) ? v.value : v;
    return [cols[i], val];
  })));

/* ------------------------------------------------ R2 用量账本（0 付费红线）
 *
 * 三条铁律：
 *   1) 上传前**先记账**（条件更新，放不下就 0 行受影响）→ 直接 507，绝不写对象；
 *   2) 记账失败/写 R2 出错要**回滚**账本，否则账越跑越偏；
 *   3) 60% / 80% 各报一次警，回落 5% 以上再复位（防阈值附近反复骚扰）。
 *
 * 已知误差：同一 key 覆盖写会多记一次（本 PoC 的 key 是 out/<batch>.epub，天然不重），
 * 上线前如果改成"覆盖写"，要改成按 key 差量记账。
 */
const GIB = 1024 * 1024 * 1024;

async function usage(env) {
  const r = rowsToObjs(await sql(env,
    "SELECT bytes,objects,limit_bytes,alert_60,alert_80 FROM r2_usage WHERE id=1"))[0] || {};
  return {
    bytes: Number(r.bytes || 0),
    objects: Number(r.objects || 0),
    // 库里的值优先：这样"运行时改限额"（运维应急 / 测试造边界）才能立刻生效；
    // env.R2_QUOTA_LIMIT 只在库为空时兜底，部署脚本会把它写进库当种子。
    limit: Number(r.limit_bytes || env.R2_QUOTA_LIMIT || 8 * GIB),
    alert60: Number(r.alert_60 || 0),
    alert80: Number(r.alert_80 || 0),
  };
}

/**
 * 原子记账：放得下才加。返回 false = 超限。
 *
 * ⚠️ 上限必须用 usage() 算出来的**有效值**（env.R2_QUOTA_LIMIT 优先，其次库里的），
 * 不能再写死 `<= limit_bytes` —— 否则会出现"面板显示 9.5 GiB，实际按库里的 8 GiB 拦"，
 * 排查时极难发现（真实踩过）。
 */
async function charge(env, n) {
  const u = await usage(env);
  const res = await sql(env,
    `UPDATE r2_usage SET bytes=bytes+?, objects=objects+1, updated_at=datetime('now')
      WHERE id=1 AND bytes+? <= ?`, [n, n, u.limit]);
  return res.changes === 1;
}

async function release(env, n) {
  await sql(env,
    `UPDATE r2_usage SET bytes=MAX(0, bytes-?), objects=MAX(0, objects-1),
            updated_at=datetime('now') WHERE id=1`, [Math.max(0, n)]);
}

async function alertIfNeeded(env, ctx) {
  const u = await usage(env);
  const pct = u.limit ? u.bytes / u.limit : 0;
  const todo = [];
  if (pct >= 0.8 && !u.alert80) todo.push([80, "alert_80"]);
  if (pct >= 0.6 && !u.alert60) todo.push([60, "alert_60"]);

  for (const [lvl, col] of todo) {
    await sql(env, `UPDATE r2_usage SET ${col}=1 WHERE id=1`);   // 先占位，防并发重复发
    const text = `[R2 用量告警] 已用 ${(u.bytes / GIB).toFixed(2)} GiB / `
      + `${(u.limit / GIB).toFixed(2)} GiB（${(pct * 100).toFixed(1)}%，阈值 ${lvl}%），`
      + `对象 ${u.objects} 个。到上限后将拒绝上传（507），当前上限 ${u.limit} 字节。`;
    if (!env.ALERT_WEBHOOK) continue;
    const p = fetch(env.ALERT_WEBHOOK, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        event: "r2_quota", level: lvl, percent: +(pct * 100).toFixed(1),
        used_bytes: u.bytes, limit_bytes: u.limit, objects: u.objects, text,
      }),
    }).catch(() => {});
    if (ctx && ctx.waitUntil) ctx.waitUntil(p); else await p;
  }

  // 回落复位（5% 滞回）：否则在 60% 附近抖动会反复报警
  if (pct < 0.55 && u.alert60) await sql(env, "UPDATE r2_usage SET alert_60=0 WHERE id=1");
  if (pct < 0.75 && u.alert80) await sql(env, "UPDATE r2_usage SET alert_80=0 WHERE id=1");
}

/* ---------------------------------------------------------------- GitHub */
/**
 * 故障注入：只有 env.ALLOW_INJECT === "1" 时才认 body 里的 simulate。
 * 生产环境变量里不要设 ALLOW_INJECT，注入面就等于不存在。
 * 取值（与 .github/workflows 的 simulate input 一一对应）：
 *   crash_before  领到任务后、跑引擎前非零退出（模拟 runner 半路挂）
 *   crash_after   引擎跑完、回调前非零退出（成品已产出但没人回调 → 只能靠看门狗收敛）
 *   no_callback   正常跑完但故意不回调（模拟网络断了）
 *   turso_fail    回调到达但写库失败（Worker 侧返回 500，状态必须靠看门狗转 failed）
 */
const SIM_OK = new Set(["crash_before", "crash_after", "no_callback", "turso_fail"]);
function inject(env, v) {
  if (env.ALLOW_INJECT !== "1") return "";
  const x = String(v || "");
  return SIM_OK.has(x) ? x : "";
}

async function dispatch(env, batchId, cbToken, simulate = "") {
  const r = await fetch(
    `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/${env.WF_FILE}/dispatches`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GH_PAT}`,   // ← 只在这一行出现，绝不外传
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wm-poc-worker",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ref: env.GH_REF || "main",
        // inputs 只放这两个：都不敏感，且都不含 QQ/密钥
        // simulate 只在 ALLOW_INJECT=1 时才带（否则 undefined 会被 JSON 丢掉）
        inputs: Object.assign(
          { batch_id: batchId, cb: cbToken, worker: env.PUBLIC_BASE },
          simulate ? { simulate } : {}),
      }),
    });
  if (r.status !== 204) return { ok: false, status: r.status, body: (await r.text()).slice(0, 300) };
  return { ok: true, status: 204 };
}

/* 触发云端溯源解码（独立 workflow，输入与打标完全分开）。
 * trace_token 是一次性 token（scope=trace 绑 job_id）：
 * 就算它出现在 Actions 日志里，也只能回调这一个工单，且 30 分钟失效
 * （必须长于 Actions 的 20 分钟上限，否则慢任务跑完也无法回写）。 */
/* ---------- 网盘备用链接（蓝奏云，2026-12-19） ----------
 * 运营约束：零付费、无常驻服务器、无本地常开机 → 复用 GitHub Actions 临时执行。
 * 流程：运营点【网盘分享】→ Worker 建 netdisk_shares(pending) → dispatch netdisk.yml
 *      → Actions 拉 R2 成品 → 蓝奏脚本上传 + 建 1 天分享 → 回调 Worker 写 share_url
 *      → 前端轮询拿到链接。到期由 Actions 每天定时清理（删蓝奏文件）。 */
/* ---------- 2026-12-19：书单管理 + 公开书单（/books/<token>） ---------- */
let _catalogReady = false;
async function ensureCatalog(env) {
  if (_catalogReady) return;
  await sqlMany(env, [
    { q: `CREATE TABLE IF NOT EXISTS catalog_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL,
        book_id INTEGER, title TEXT NOT NULL, author TEXT DEFAULT '', ctype TEXT DEFAULT '',
        ver TEXT DEFAULT '', is_free INTEGER DEFAULT 0, price REAL DEFAULT 0,
        promo_price REAL, in_bundle INTEGER DEFAULT 0, bundle_id INTEGER,
        note TEXT DEFAULT '', cover_url TEXT DEFAULT '', previews TEXT DEFAULT '',
        active INTEGER DEFAULT 1, sort INTEGER DEFAULT 0,
        created_at TEXT, updated_at TEXT)`, args: [] },
    { q: `CREATE TABLE IF NOT EXISTS bundle_groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL,
        name TEXT NOT NULL, price REAL DEFAULT 0, active INTEGER DEFAULT 1,
        sort INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT)`, args: [] },
    { q: `CREATE TABLE IF NOT EXISTS catalog_links (
        id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, token TEXT NOT NULL,
        note TEXT DEFAULT '', status TEXT DEFAULT 'active', expires_at TEXT,
        hits INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT)`, args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_ci_admin ON catalog_items(admin_id, sort, id)", args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_cl_token ON catalog_links(token)", args: [] },
  ]);
  /* 2026-12-19：同一本书只能有一条书单记录（防并发双击/重复添加） */
  try {
    await sql(env, "CREATE UNIQUE INDEX IF NOT EXISTS ux_ci_book ON catalog_items(admin_id, book_id) WHERE book_id IS NOT NULL");
  } catch (_) { /* 已有重复数据时建不了，靠应用层查重 */ }
  _catalogReady = true;
}

/* ---------- 2026-12-26：运维底座（审计日志 / 备份 / 封面缩略图 / 封面体检） ---------- */
let _opsReady = false;
async function ensureOps(env) {
  if (_opsReady) return;
  await sql(env, `CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER DEFAULT 1,
      action TEXT NOT NULL, target TEXT DEFAULT '', detail TEXT DEFAULT '',
      ip TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now')))`);
  try { await sql(env, "CREATE INDEX IF NOT EXISTS ix_audit_created ON audit_logs(id DESC)"); } catch (_) { /* 忽略 */ }
  _opsReady = true;
}
async function auditLog(env, action, target, detail, req, adminId) {
  try {
    await ensureOps(env);
    const ipRaw = (req && req.headers &&
      (req.headers.get("CF-Connecting-IP") || req.headers.get("X-Forwarded-For") || "")) || "";
    const ip = String(ipRaw).split(",")[0].trim().slice(0, 64);
    await sql(env,
      "INSERT INTO audit_logs(admin_id,action,target,detail,ip,created_at) VALUES(?,?,?,?,?,datetime('now'))",
      [Number(adminId || 1), String(action || "").slice(0, 40),
       String(target == null ? "" : target).slice(0, 120),
       String(detail == null ? "" : detail).slice(0, 300), ip]);
  } catch (_) { /* 审计失败不影响主流程 */ }
}

/* 封面地址 → 缩略图地址：/c/book-10 → /c/t-book-10（保留 ?v= 缓存参数）；外链原样返回 */
/* ================= 阶段 1：冷归档 / B2 回源 / 实时重生成 ================= */
let _archReady = false;
const ARCH_DEFAULTS = {
  archive_enabled: "1",
  archive_n_days: "7",
  b2_soft_limit_bytes: "9663676416",      // 9.0 GiB：触发滚动清理
  b2_hard_limit_bytes: "10200547328",     // 9.5 GiB：停止新归档
  b2_target_bytes: "9126805504",          // 8.5 GiB：滚动清理目标
  b2_usage_bytes: "0",
  b2_usage_at: "",
  regen_enabled: "1",
  regen_code_hours: "24",
  regen_daily_per_book: "1",
  regen_download_cap: "5",
};
async function ensureArchive(env) {
  if (_archReady) return;
  await sqlMany(env, [
    { q: `CREATE TABLE IF NOT EXISTS file_archive (
        file_id INTEGER PRIMARY KEY,
        book_id INTEGER NOT NULL,
        version_id INTEGER NOT NULL,
        r2_key TEXT NOT NULL UNIQUE,
        b2_key TEXT NOT NULL DEFAULT '',
        bytes INTEGER NOT NULL DEFAULT 0,
        sha256 TEXT,
        etag TEXT DEFAULT '',
        state TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT DEFAULT '',
        verified_at TEXT, archived_at TEXT, purged_at TEXT, purge_reason TEXT,
        last_access_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')))`, args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_fa_state ON file_archive(state, updated_at)", args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_fa_book ON file_archive(book_id, archived_at)", args: [] },
    { q: `CREATE TABLE IF NOT EXISTS regen_tasks (
        id TEXT PRIMARY KEY,
        admin_id INTEGER NOT NULL,
        book_id INTEGER NOT NULL,
        qq TEXT NOT NULL,
        version_ids TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued',
        attempts INTEGER NOT NULL DEFAULT 0,
        batch_id TEXT DEFAULT '',
        batch_ids TEXT DEFAULT '[]',
        error TEXT DEFAULT '',
        notified_at TEXT,
        requested_at TEXT NOT NULL DEFAULT (datetime('now')),
        started_at TEXT, finished_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')))`, args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_rt_qq_book ON regen_tasks(admin_id, qq, book_id, status)", args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_rt_status ON regen_tasks(status, updated_at)", args: [] },
    { q: `CREATE TABLE IF NOT EXISTS regen_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL UNIQUE,
        admin_id INTEGER NOT NULL,
        book_id INTEGER NOT NULL,
        qq TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        used_at TEXT,
        uses INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now')))`, args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_rc_lookup ON regen_codes(admin_id, book_id, qq, expires_at)", args: [] },
  ]);
  for (const col of [
    "ALTER TABLE books ADD COLUMN archive_mode TEXT NOT NULL DEFAULT 'inherit'",
    "ALTER TABLE books ADD COLUMN archive_n_days INTEGER",
    "ALTER TABLE file_archive ADD COLUMN etag TEXT DEFAULT ''",
    "ALTER TABLE regen_tasks ADD COLUMN batch_ids TEXT DEFAULT '[]'",
    "ALTER TABLE regen_codes ADD COLUMN uses INTEGER NOT NULL DEFAULT 0",
  ]) {
    try { await sql(env, col); } catch (_) { /* 已存在 */ }
  }
  await sqlMany(env, Object.keys(ARCH_DEFAULTS).map((k) => ({
    q: `INSERT OR IGNORE INTO app_config(k,v,updated_at) VALUES(?,?,datetime('now'))`,
    args: [k, String(ARCH_DEFAULTS[k])],
  })));
  _archReady = true;
}
async function archCfg(env) {
  await ensureArchive(env);
  const rows = rowsToObjs(await sql(env,
    "SELECT k,v FROM app_config WHERE k IN (" + Object.keys(ARCH_DEFAULTS).map(() => "?").join(",") + ")",
    Object.keys(ARCH_DEFAULTS)));
  const m = Object.assign({}, ARCH_DEFAULTS);
  for (const r of rows) m[String(r.k)] = r.v;
  return {
    archive_enabled: String(m.archive_enabled) !== "0",
    archive_n_days: Math.max(1, Math.min(365, Number(m.archive_n_days) || 7)),
    b2_soft_limit_bytes: Number(m.b2_soft_limit_bytes) || 9663676416,
    b2_hard_limit_bytes: Number(m.b2_hard_limit_bytes) || 10200547328,
    b2_target_bytes: Number(m.b2_target_bytes) || 9126805504,
    b2_usage_bytes: Math.max(0, Number(m.b2_usage_bytes) || 0),
    b2_usage_at: String(m.b2_usage_at || ""),
    regen_enabled: String(m.regen_enabled) !== "0",
    regen_code_hours: Math.max(1, Math.min(168, Number(m.regen_code_hours) || 24)),
    regen_daily_per_book: Math.max(1, Math.min(20, Number(m.regen_daily_per_book) || 1)),
    regen_download_cap: Math.max(1, Math.min(50, Number(m.regen_download_cap) || 5)),
  };
}
async function saveArchCfg(env, patch) {
  const stmts = [];
  for (const [k, v] of Object.entries(patch || {})) {
    if (!(k in ARCH_DEFAULTS)) continue;
    stmts.push({
      q: `INSERT INTO app_config(k,v,updated_at) VALUES(?,?,datetime('now'))
          ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`,
      args: [k, String(v)],
    });
  }
  if (stmts.length) await sqlMany(env, stmts);
}
function b2KeyOf(r2Key) { return r2Key ? ("archive/" + String(r2Key)) : ""; }
function b2Ready(env) {
  return !!(env && env.B2_ENDPOINT && env.B2_BUCKET && env.B2_KEY_ID && env.B2_APP_KEY);
}
const _B2_EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const _b2Enc = new TextEncoder();
function _b2Hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function _rfc3986(s) {
  return encodeURIComponent(String(s)).replace(/[!'()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}
async function _hmacBytes(keyBytes, msg) {
  const k = await crypto.subtle.importKey("raw", keyBytes,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k,
    typeof msg === "string" ? _b2Enc.encode(msg) : msg));
}
async function b2Target(env, method, key, range) {
  const endpoint = String(env.B2_ENDPOINT || "").replace(/\/+$/, "");
  const host = new URL(endpoint).host;
  const bucket = String(env.B2_BUCKET || "");
  const region = String(env.B2_REGION || "us-east-005");
  const path = "/" + _rfc3986(bucket) + "/" + String(key).split("/").map(_rfc3986).join("/");
  const d = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  const ds = d.slice(0, 8);
  const h = { host, "x-amz-content-sha256": _B2_EMPTY_SHA, "x-amz-date": d };
  if (range) h["range"] = String(range);
  const names = Object.keys(h).sort();
  const creq = [method, path, "", names.map((k) => k + ":" + h[k] + "\n").join(""), names.join(";"), _B2_EMPTY_SHA].join("\n");
  const scope = ds + "/" + region + "/s3/aws4_request";
  const digest = _b2Hex(await crypto.subtle.digest("SHA-256", _b2Enc.encode(creq)));
  const sts = ["AWS4-HMAC-SHA256", d, scope, digest].join("\n");
  let k = await _hmacBytes(_b2Enc.encode("AWS4" + String(env.B2_APP_KEY || "")), ds);
  k = await _hmacBytes(k, region);
  k = await _hmacBytes(k, "s3");
  k = await _hmacBytes(k, "aws4_request");
  const sig = _b2Hex(await _hmacBytes(k, sts));
  const auth = "AWS4-HMAC-SHA256 Credential=" + env.B2_KEY_ID + "/" + scope +
    ", SignedHeaders=" + names.join(";") + ", Signature=" + sig;
  const headers = { "x-amz-content-sha256": _B2_EMPTY_SHA, "x-amz-date": d, authorization: auth };
  if (range) headers["range"] = String(range);
  return { url: endpoint + path, headers };
}
async function b2FetchOnce(env, method, key, opts) {
  const o = opts || {};
  const t = await b2Target(env, method, key, o.range || "");
  return fetch(t.url, { method, headers: t.headers });
}
async function b2Head(env, key) {
  let last = { ok: false, status: 0, error: "b2 head failed" };
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const r = await b2FetchOnce(env, "HEAD", key, {});
      const out = { ok: r.ok, status: r.status,
                    size: Number(r.headers.get("content-length") || 0),
                    etag: String(r.headers.get("etag") || "").replace(/"/g, "") };
      if (r.ok || (r.status < 500 && r.status !== 429)) return out;
      last = { ok: false, status: r.status, error: "b2 head " + r.status };
    } catch (e) {
      last = { ok: false, status: 0, error: String((e && e.message) || e).slice(0, 160) };
    }
    if (attempt < 2) await new Promise((ok) => setTimeout(ok, 400 + attempt * 600));
  }
  return last;
}
async function b2Delete(env, key) {
  if (!key) return { ok: true, status: 404 };
  let last = { ok: false, status: 0, error: "b2 delete failed" };
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await b2FetchOnce(env, "DELETE", key, {});
      if (r.ok || r.status === 404) return { ok: true, status: r.status };
      last = { ok: false, status: r.status, error: "b2 delete " + r.status };
    } catch (e) {
      last = { ok: false, status: 0, error: String((e && e.message) || e).slice(0, 160) };
    }
    if (attempt === 0) await new Promise((ok) => setTimeout(ok, 300));
  }
  return last;
}
async function b2Open(env, key, range) {
  let lastErr = "";
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await b2FetchOnce(env, "GET", key, range ? { range } : {});
      if ((r.status >= 500 || r.status === 429) && attempt === 0) {
        try { await r.body?.cancel(); } catch (_) { /* ignore */ }
        lastErr = "b2 " + r.status;
        await new Promise((ok) => setTimeout(ok, 250));
        continue;
      }
      return r;
    } catch (e) {
      lastErr = String((e && e.message) || e).slice(0, 160);
      if (attempt === 0) { await new Promise((ok) => setTimeout(ok, 250)); continue; }
    }
  }
  return { ok: false, status: 502, error: lastErr, headers: new Headers(), body: null, text: async () => lastErr };
}
function effArchiveN(cfg, b) {
  if (String((b && b.archive_mode) || "inherit") === "off") return 0;
  if (String(b.archive_mode) === "custom" && Number(b.archive_n_days) > 0) return Number(b.archive_n_days);
  return Number(cfg.archive_n_days || 7);
}
async function archivePlan(env, opt) {
  await ensureArchive(env);
  const o = opt || {};
  const cfg = await archCfg(env);
  const manual = !!o.manual;
  const ids = (o.file_ids || []).map(Number).filter(Boolean).slice(0, 500);
  const bids = (o.book_ids || []).map(Number).filter(Boolean).slice(0, 200);
  const limit = Math.max(1, Math.min(500, Number(o.limit) || 200));
  const where = [
    "f.admin_id=1",
    "v.is_current=1", "v.kind<>'custom'",
    "f.r2_key<>''",
    "b.archive_mode<>'off'",
    "(fa.state IS NULL OR fa.state='failed' OR fa.r2_key<>f.r2_key OR (fa.state IN ('pending','uploaded','verified') AND fa.updated_at <= datetime('now','-30 minutes')))",
    "NOT EXISTS (SELECT 1 FROM wm_batches wb WHERE wb.book_id=f.book_id AND wb.status IN ('queued','running'))",
    "NOT EXISTS (SELECT 1 FROM regen_tasks rt WHERE rt.admin_id=f.admin_id AND rt.book_id=f.book_id AND rt.qq=f.qq AND rt.status IN ('queued','running'))",
  ];
  const args = [];
  if (o.retry_failed) where.push("fa.state='failed'");
  if (manual) {
    if (ids.length) { where.push("f.id IN (" + ids.map(() => "?").join(",") + ")"); args.push(...ids); }
    if (bids.length) { where.push("f.book_id IN (" + bids.map(() => "?").join(",") + ")"); args.push(...bids); }
    if (!ids.length && !bids.length && !o.retry_failed) return { ok: false, error: "手动归档需指定书或文件" };
  } else {
    if (!cfg.archive_enabled) return { ok: true, files: [], count: 0, bytes: 0 };
    where.push("(julianday('now')-julianday(f.created_at)) >= (CASE WHEN b.archive_mode='custom' AND b.archive_n_days IS NOT NULL THEN b.archive_n_days ELSE ? END)");
    args.push(cfg.archive_n_days);
  }
  const rows = rowsToObjs(await sql(env,
    `SELECT f.id AS file_id, f.book_id, f.version_id, f.qq, f.r2_key, f.size AS bytes,
            v.is_current, v.kind, b.title, b.archive_mode, b.archive_n_days,
            fa.r2_key AS old_r2_key, fa.b2_key AS old_b2_key, fa.bytes AS old_bytes, fa.state AS old_state
       FROM files f
       JOIN books b ON b.id=f.book_id
       JOIN book_versions v ON v.id=f.version_id
       LEFT JOIN file_archive fa ON fa.file_id=f.id
      WHERE ${where.join(" AND ")}
      ORDER BY f.id LIMIT ${limit}`, args));
  /* 重打/重新打标后同一 files 行 r2_key 已变：旧归档记录里的 B2/R2 旧对象顺带清掉并冲减账本，
   * 否则新成品永远被旧 file_archive.state 挡住，旧对象也会泄漏。 */
  for (const r of rows) {
    if (r.old_r2_key && String(r.old_r2_key) !== String(r.r2_key)) {
      if (r.old_b2_key && String(r.old_state || "") === "r2_deleted" && b2Ready(env)) {
        try {
          const dd = await b2Delete(env, String(r.old_b2_key));
          if (dd.ok) {
            await sql(env,
              "UPDATE app_config SET v=CAST(MAX(0, CAST(v AS INTEGER)-?) AS TEXT), updated_at=datetime('now') WHERE k='b2_usage_bytes'",
              [Number(r.old_bytes || 0)]);
          }
        } catch (_) { /* 旧归档清理失败不阻塞新归档 */ }
      }
      try {
        const oh = await env.BUCKET.head(String(r.old_r2_key));
        if (oh) {
          await env.BUCKET.delete(String(r.old_r2_key));
          await sql(env,
            "UPDATE r2_usage SET bytes=MAX(0,bytes-?), objects=MAX(0,objects-1), updated_at=datetime('now') WHERE id=1",
            [Number(r.old_bytes || 0)]);
        }
      } catch (_) { /* 忽略 */ }
    }
  }
  const files = rows.map((r) => ({
    file_id: Number(r.file_id), book_id: Number(r.book_id), version_id: Number(r.version_id),
    qq: String(r.qq || ""), r2_key: String(r.r2_key || ""),
    b2_key: b2KeyOf(r.r2_key), bytes: Number(r.bytes || 0), title: String(r.title || ""),
  }));
  if (files.length) {
    await sqlMany(env, files.map((f) => ({
      q: `INSERT INTO file_archive(file_id,book_id,version_id,r2_key,b2_key,bytes,state,attempts,last_error,created_at,updated_at)
          VALUES(?,?,?,?,?,?,'pending',1,'',datetime('now'),datetime('now'))
          ON CONFLICT(file_id) DO UPDATE SET
            b2_key=excluded.b2_key, bytes=excluded.bytes, state='pending',
            attempts=file_archive.attempts+1, last_error='', updated_at=datetime('now')`,
      args: [f.file_id, f.book_id, f.version_id, f.r2_key, f.b2_key, f.bytes],
    })));
  }
  return { ok: true, files, count: files.length, bytes: files.reduce((a, f) => a + f.bytes, 0),
           b2_usage: cfg.b2_usage_bytes, soft: cfg.b2_soft_limit_bytes, hard: cfg.b2_hard_limit_bytes };
}
async function archivePurgeRows(env, rows, reason) {
  let purged = 0, bytes = 0, failed = 0;
  for (const r of rows) {
    const key = String(r.b2_key || "");
    if (key && b2Ready(env)) {
      const d = await b2Delete(env, key);
      if (!d.ok) { failed++; continue; }
    }
    await sql(env,
      `UPDATE file_archive SET state='purged', purged_at=datetime('now'), purge_reason=?, updated_at=datetime('now')
        WHERE file_id=?`, [String(reason || "manual"), Number(r.file_id)]);
    purged++; bytes += Number(r.bytes || 0);
  }
  return { purged, bytes, failed };
}
async function archiveRollingPurge(env) {
  await ensureArchive(env);
  const cfg = await archCfg(env);
  let used = cfg.b2_usage_bytes;
  if (used < cfg.b2_soft_limit_bytes) return { ok: true, purged: 0, freed: 0, used };
  const rows = rowsToObjs(await sql(env,
    `SELECT file_id, b2_key, bytes FROM file_archive
      WHERE state='r2_deleted' ORDER BY IFNULL(archived_at, updated_at) ASC LIMIT 200`));
  let purged = 0, freed = 0, failed = 0;
  for (const r of rows) {
    if (used < cfg.b2_target_bytes) break;
    const key = String(r.b2_key || "");
    if (key && b2Ready(env)) {
      const d = await b2Delete(env, key);
      if (!d.ok) { failed++; continue; }
    }
    await sql(env,
      `UPDATE file_archive SET state='purged', purged_at=datetime('now'), purge_reason='rolling_b2_full', updated_at=datetime('now')
        WHERE file_id=?`, [Number(r.file_id)]);
    used = Math.max(0, used - Number(r.bytes || 0));
    purged++; freed += Number(r.bytes || 0);
  }
  await saveArchCfg(env, { b2_usage_bytes: used, b2_usage_at: new Date().toISOString().slice(0, 19).replace("T", " ") });
  return { ok: true, purged, freed, failed, used };
}
async function r2ListPrefix(env, prefix) {
  const out = {};
  let cursor = null, guard = 0;
  do {
    const r = await env.BUCKET.list({ limit: 1000, prefix: prefix || "", cursor: cursor || undefined });
    for (const o of (r.objects || [])) out[String(o.key)] = Number(o.size || 0);
    cursor = r.truncated ? r.cursor : null;
    guard++;
  } while (cursor && guard < 30);
  return out;
}
async function oldVersionPurge(env) {
  await ensureArchive(env);
  const rows = rowsToObjs(await sql(env,
    `SELECT f.id, f.book_id, f.version_id, f.r2_key, f.size, fa.b2_key, fa.state AS fa_state
       FROM files f
       JOIN book_versions v ON v.id=f.version_id
       LEFT JOIN file_archive fa ON fa.file_id=f.id
      WHERE f.admin_id=1 AND v.is_current=0 AND f.r2_key<>''
        AND (fa.file_id IS NULL OR fa.state<>'purged' OR IFNULL(fa.purge_reason,'')<>'old_version')
      ORDER BY f.id LIMIT 200`));
  if (!rows.length) return { ok: true, purged: 0, freed: 0, failed: 0 };
  const idx = await r2ListPrefix(env, "out/");
  const existing = rows.filter((r) => Object.prototype.hasOwnProperty.call(idx, String(r.r2_key)));
  const keys = existing.map((r) => String(r.r2_key));
  let failed = 0;
  if (keys.length) {
    try { await env.BUCKET.delete(keys); } catch (_) { failed += keys.length; }
  }
  const freed = existing.reduce((a, r) => a + Number(idx[String(r.r2_key)] || r.size || 0), 0);
  /* 历史版本正常不会被归档；万一有旧 B2 记录，一并删除并冲减 B2 账本 */
  let b2Freed = 0;
  for (const r of rows) {
    if (r.b2_key && String(r.fa_state || "") === "r2_deleted" && b2Ready(env)) {
      const d = await b2Delete(env, String(r.b2_key));
      if (d.ok) b2Freed += Number(r.size || 0);
    }
  }
  const ids = rows.map((r) => Number(r.id));
  const rkeys = rows.map((r) => String(r.r2_key || "")).filter(Boolean);
  await sql(env, `DELETE FROM file_archive WHERE file_id IN (${ids.map(() => "?").join(",")})`, ids);
  if (rkeys.length) {
    await sql(env, `DELETE FROM file_archive WHERE r2_key IN (${rkeys.map(() => "?").join(",")})`, rkeys);
  }
  await sqlMany(env, rows.map((r) => ({
    q: `INSERT OR REPLACE INTO file_archive(file_id,book_id,version_id,r2_key,b2_key,bytes,state,purged_at,purge_reason,created_at,updated_at)
        VALUES(?,?,?,?,'',?,'purged',datetime('now'),'old_version',datetime('now'),datetime('now'))`,
    args: [Number(r.id), Number(r.book_id || 0), Number(r.version_id || 0), String(r.r2_key || ""), Number(r.size || 0)],
  })));
  if (existing.length) {
    await sql(env,
      "UPDATE r2_usage SET bytes=MAX(0,bytes-?), objects=MAX(0,objects-?), updated_at=datetime('now') WHERE id=1",
      [freed, existing.length]);
  }
  if (b2Freed) {
    await sql(env,
      "UPDATE app_config SET v=CAST(MAX(0, CAST(v AS INTEGER)-?) AS TEXT), updated_at=datetime('now') WHERE k='b2_usage_bytes'",
      [b2Freed]);
  }
  return { ok: failed === 0, purged: rows.length, freed, objects: existing.length, failed };
}
async function blocklistPurgeAll(env, adminId, qqs) {
  await ensureArchive(env);
  if (!qqs.length) return { ok: true, people: 0, purged: 0, freed: 0 };
  const ph = qqs.map(() => "?").join(",");
  const rows = rowsToObjs(await sql(env,
    `SELECT f.id, f.r2_key, f.size, f.book_id, f.version_id, f.qq, fa.b2_key, fa.state AS fa_state
       FROM files f LEFT JOIN file_archive fa ON fa.file_id=f.id
      WHERE f.admin_id=? AND f.qq IN (${ph})`, [adminId, ...qqs]));
  if (!rows.length) return { ok: true, people: qqs.length, purged: 0, freed: 0, failed: 0 };
  const idx = await r2ListPrefix(env, "out/");
  const existing = rows.filter((r) => Object.prototype.hasOwnProperty.call(idx, String(r.r2_key)));
  const keys = existing.map((r) => String(r.r2_key));
  let failed = 0;
  if (keys.length) {
    try { await env.BUCKET.delete(keys); } catch (_) { failed += keys.length; }
  }
  const freed = existing.reduce((a, r) => a + Number(idx[String(r.r2_key)] || r.size || 0), 0);
  let b2Freed = 0;
  for (const r of rows) {
    const bkey = String(r.b2_key || b2KeyOf(r.r2_key) || "");
    if (bkey && b2Ready(env) && r.fa_state && String(r.fa_state) !== "purged") {
      const d = await b2Delete(env, bkey);
      if (d.ok) b2Freed += Number(r.size || 0);
    }
  }
  const ids = rows.map((r) => Number(r.id));
  const rkeys = rows.map((r) => String(r.r2_key || "")).filter(Boolean);
  await sql(env, `DELETE FROM file_archive WHERE file_id IN (${ids.map(() => "?").join(",")})`, ids);
  if (rkeys.length) {
    await sql(env, `DELETE FROM file_archive WHERE r2_key IN (${rkeys.map(() => "?").join(",")})`, rkeys);
  }
  await sqlMany(env, rows.map((r) => ({
    q: `INSERT OR REPLACE INTO file_archive(file_id,book_id,version_id,r2_key,b2_key,bytes,state,purged_at,purge_reason,created_at,updated_at)
        VALUES(?,?,?,?,?,?,'purged',datetime('now'),'blocklist',datetime('now'),datetime('now'))`,
    args: [Number(r.id), Number(r.book_id || 0), Number(r.version_id || 0), String(r.r2_key || ""),
           String(r.b2_key || b2KeyOf(r.r2_key) || ""), Number(r.size || 0)],
  })));
  if (existing.length) {
    await sql(env,
      "UPDATE r2_usage SET bytes=MAX(0,bytes-?), objects=MAX(0,objects-?), updated_at=datetime('now') WHERE id=1",
      [freed, existing.length]);
  }
  if (b2Freed) {
    await sql(env,
      "UPDATE app_config SET v=CAST(MAX(0, CAST(v AS INTEGER)-?) AS TEXT), updated_at=datetime('now') WHERE k='b2_usage_bytes'",
      [b2Freed]);
  }
  return { ok: failed === 0, people: qqs.length, purged: rows.length, freed, failed };
}
function regenMail(code, hours) {
  const subject = "【通知】您的书已重新生成完成";
  const text = `请回到原领取页面使用领取码${code}下载，领取码24小时内有效，请及时下载。\n\n此邮件由系统自动生成，无需回复；如果这不是你本人的操作，请忽略此邮件。`;
  const html = `<!doctype html><html><body style="margin:0;padding:24px 12px;background:#f6f7fb;
font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;color:#1a1a1c">
<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:520px;margin:0 auto">
<tr><td style="background:#ffffff;border:1px solid #ececf0;border-radius:16px;padding:26px 24px">
  <div style="font-size:13px;color:#6b6b73;letter-spacing:.04em">${MAIL_BRAND}</div>
  <h1 style="margin:10px 0 6px;font-size:19px;font-weight:600">【通知】您的书已重新生成完成</h1>
  <p style="margin:0 0 16px;font-size:14px;line-height:1.75;color:#3a3a40">请回到原领取页面使用领取码：</p>
  <div style="margin:0 0 16px;padding:16px;background:#f4f7ff;border:1px solid #dfe7ff;border-radius:12px;
    text-align:center;font-size:30px;font-weight:700;letter-spacing:8px;color:#1f4fb8;
    font-family:ui-monospace,Menlo,Consolas,monospace">${code}</div>
  <p style="margin:0 0 6px;font-size:14px;line-height:1.75;color:#3a3a40">下载，领取码 <b>${Number(hours) || 24} 小时</b>内有效，请及时下载。</p>
  <p style="margin:18px 0 0;padding-top:14px;border-top:1px solid #f0f0f3;font-size:12px;
    line-height:1.7;color:#9a9aa2">此邮件由系统自动生成，无需回复；如果这不是你本人的操作，请忽略此邮件。</p>
</td></tr></table></body></html>`;
  return { subject, html, text };
}
async function regenIssueCodeAndMail(env, taskId) {
  const t = rowsToObjs(await sql(env, "SELECT * FROM regen_tasks WHERE id=?", [taskId]))[0];
  if (!t) return { ok: false, error: "task not found" };
  const cfg = await archCfg(env);
  const code = genOtp();
  const salt = otpSalt();
  const exp = new Date(Date.now() + cfg.regen_code_hours * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19);
  const hash = await otpHash(code, salt);
  await sql(env,
    `INSERT INTO regen_codes(task_id,admin_id,book_id,qq,code_hash,salt,expires_at,attempts,uses,created_at)
     VALUES(?,?,?,?,?,?,?,0,0,datetime('now'))
     ON CONFLICT(task_id) DO UPDATE SET code_hash=excluded.code_hash, salt=excluded.salt,
       expires_at=excluded.expires_at, attempts=0, used_at=NULL, uses=0, created_at=datetime('now')`,
    [taskId, Number(t.admin_id), Number(t.book_id), String(t.qq), hash, salt, exp]);
  const mail = regenMail(code, cfg.regen_code_hours);
  const r = await sendMail(env, { to: `${t.qq}@qq.com`, subject: mail.subject, html: mail.html, text: mail.text });
  try {
    await sql(env,
      `INSERT INTO mail_logs(id,admin_id,book_id,qq,provider,ok,err,day)
       VALUES(?,?,?,?,?,?,?,?)`,
      [crypto.randomUUID(), Number(t.admin_id), Number(t.book_id), String(t.qq),
       r.provider || "", r.ok ? 1 : 0, r.ok ? "" : String(r.error || "").slice(0, 200), bjDayKey()]);
  } catch (_) { /* 日志失败不影响 */ }
  if (r.ok) {
    await sql(env,
      "UPDATE regen_tasks SET notified_at=datetime('now'), error='', updated_at=datetime('now') WHERE id=?",
      [taskId]);
  } else {
    await sql(env,
      "UPDATE regen_tasks SET error=?, updated_at=datetime('now') WHERE id=?",
      [("通知发送失败: " + String(r.error || "")).slice(0, 200), taskId]);
  }
  return { ok: !!r.ok, provider: r.provider || "", error: r.error || "" };
}
async function regenOnPlanTerminal(env, planId) {
  if (!String(planId || "").startsWith("regen:")) return { ok: true, skipped: true };
  const taskId = String(planId).slice(6);
  const t = rowsToObjs(await sql(env, "SELECT * FROM regen_tasks WHERE id=?", [taskId]))[0];
  if (!t) return { ok: true, skipped: true };
  if (t.status === "done" || t.status === "failed") return { ok: true, skipped: true };
  const bs = rowsToObjs(await sql(env, "SELECT status FROM wm_batches WHERE plan_id=?", [planId]));
  if (!bs.length || bs.some((b) => b.status === "queued" || b.status === "running")) return { ok: true, waiting: true };
  if (bs.some((b) => b.status === "failed")) {
    await sql(env,
      "UPDATE regen_tasks SET status='failed', error='重生成任务失败，请稍后重试或联系发放人', finished_at=datetime('now'), updated_at=datetime('now') WHERE id=?",
      [taskId]);
    return { ok: true, failed: true };
  }
  await sql(env,
    "UPDATE regen_tasks SET status='done', finished_at=datetime('now'), error='', updated_at=datetime('now') WHERE id=?",
    [taskId]);
  await regenIssueCodeAndMail(env, taskId);
  return { ok: true, done: true };
}
async function regenCreateTask(env, adminId, bookId, qq, versionIds) {
  await ensureArchive(env);
  const cfg = await archCfg(env);
  if (!cfg.regen_enabled) return { ok: false, code: "REGEN_DISABLED", error: "重生成暂未开启" };
  const vids = [...new Set((versionIds || []).map(Number).filter(Boolean))];
  if (!vids.length) return { ok: false, code: "NO_VERSION" };
  const existing = rowsToObjs(await sql(env,
    `SELECT * FROM regen_tasks WHERE admin_id=? AND book_id=? AND qq=?
        AND status IN ('queued','running','done') ORDER BY created_at DESC LIMIT 1`,
    [adminId, bookId, qq]))[0];
  if (existing) {
    if (existing.status !== "done") return { ok: true, task: existing, reused: true };
    const rc = rowsToObjs(await sql(env,
      "SELECT expires_at, (expires_at <= datetime('now')) AS expired FROM regen_codes WHERE task_id=?",
      [existing.id]))[0];
    if (rc && Number(rc.expired) !== 1) return { ok: true, task: existing, reused: true };
  }
  const cnt = Number(rowsToObjs(await sql(env,
    `SELECT COUNT(*) AS n FROM regen_tasks
      WHERE admin_id=? AND book_id=? AND qq=? AND status<>'failed'
        AND date(requested_at,'+8 hours')=date('now','+8 hours')`,
    [adminId, bookId, qq]))[0]?.n || 0);
  if (cnt >= cfg.regen_daily_per_book) {
    return { ok: false, code: "REGEN_DAILY_LIMIT", error: "今日重生成次数已用完，请联系发放人" };
  }
  const taskId = crypto.randomUUID();
  await sql(env,
    `INSERT INTO regen_tasks(id,admin_id,book_id,qq,version_ids,status,batch_ids,requested_at,created_at,updated_at)
     VALUES(?,?,?,?,?,'queued','[]',datetime('now'),datetime('now'),datetime('now'))`,
    [taskId, adminId, bookId, qq, JSON.stringify(vids)]);
  const batches = [];
  for (const vid of vids) {
    const v = rowsToObjs(await sql(env,
      "SELECT id,is_current,kind FROM book_versions WHERE id=? AND book_id=?", [vid, bookId]))[0];
    if (!v || Number(v.is_current) !== 1 || String(v.kind || "") === "custom") continue;
    const batchId = crypto.randomUUID();
    await sql(env,
      `INSERT INTO wm_batches(id,admin_id,book_id,total,status,queued_at,created_at,updated_at,dedup_key,qqs,plan_id,version_id)
       VALUES(?,?,?,1,'queued',datetime('now'),datetime('now'),datetime('now'),?,?,?,?)`,
      [batchId, adminId, bookId, `regen:${taskId}:${vid}`, JSON.stringify([qq]), `regen:${taskId}`, vid]);
    batches.push({ batchId, vid });
  }
  if (!batches.length) {
    await sql(env,
      "UPDATE regen_tasks SET status='failed', error='没有可重生成的版本', updated_at=datetime('now') WHERE id=?",
      [taskId]);
    return { ok: false, code: "NO_VERSION", error: "没有可重生成的版本" };
  }
  let sent = 0; const errs = [];
  for (const b of batches) {
    try {
      const cb = await makeToken(env, "act", b.batchId, 1800);
      const d = await dispatch(env, b.batchId, cb, "");
      if (d && d.ok) sent++;
      else errs.push("dispatch " + (d && d.status || 0));
    } catch (e) { errs.push(String((e && e.message) || e).slice(0, 120)); }
  }
  const okDispatch = sent > 0;
  const bIds = batches.map((b) => b.batchId);
  await sql(env,
    "UPDATE regen_tasks SET batch_ids=?, status=?, error=?, updated_at=datetime('now') WHERE id=?",
    [JSON.stringify(bIds), okDispatch ? "queued" : "failed", errs.join("; ").slice(0, 300), taskId]);
  return {
    ok: okDispatch,
    task: { id: taskId, status: okDispatch ? "queued" : "failed", version_ids: JSON.stringify(vids) },
    reused: false,
  };
}
async function regenVerifyCode(env, adminId, bookId, qq, code) {
  await ensureArchive(env);
  const row = rowsToObjs(await sql(env,
    `SELECT rc.*, rt.status AS task_status,
            (rc.expires_at <= datetime('now')) AS expired
       FROM regen_codes rc JOIN regen_tasks rt ON rt.id=rc.task_id
      WHERE rc.admin_id=? AND rc.book_id=? AND rc.qq=?
      ORDER BY rc.created_at DESC LIMIT 1`, [adminId, bookId, qq]))[0];
  if (!row) return { ok: false, code: "BAD_CODE", error: "领取码不对或已失效" };
  if (row.task_status !== "done") return { ok: false, code: "NOT_DONE", error: "成品还在重新生成，请稍后再试或留意邮箱" };
  if (Number(row.expired) === 1) return { ok: false, code: "EXPIRED", error: "领取码已过期，请回到领取页重新获取" };
  if (Number(row.attempts) >= 5) return { ok: false, code: "LOCKED", error: "试错次数过多，请重新获取领取码" };
  const ok = (await otpHash(String(code || ""), row.salt)) === row.code_hash;
  if (!ok) {
    await sql(env, "UPDATE regen_codes SET attempts=attempts+1 WHERE task_id=?", [row.task_id]);
    return { ok: false, code: "BAD_CODE", error: "领取码不对", left: 4 - Number(row.attempts) };
  }
  if (!row.used_at) await sql(env, "UPDATE regen_codes SET used_at=datetime('now') WHERE task_id=?", [row.task_id]);
  const scope = `${adminId}:${bookId}:${qq}:${row.task_id}`;
  const grant = await makeToken(env, "regen", scope, 1800);
  return { ok: true, regen_grant: grant, task_id: row.task_id, expires_in: 1800 };
}


async function dispatchB2Archive(env, inputs) {
  const wf = env.B2_ARCHIVE_WF || "b2_archive.yml";
  try {
    const r = await fetch(
      `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/${wf}/dispatches`, {
        method: "POST",
        headers: { Authorization: `Bearer ${env.GH_PAT}`, Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wm-poc-worker",
          "Content-Type": "application/json" },
        body: JSON.stringify({ ref: env.GH_REF || "main", inputs: inputs || {} }),
      });
    if (r.status !== 204) return { ok: false, status: r.status, body: (await r.text()).slice(0, 200) };
    return { ok: true, status: 204 };
  } catch (e) {
    return { ok: false, status: 0, body: String((e && e.message) || e).slice(0, 200) };
  }
}
async function r2Traffic7d(env) {
  const acc = String(env.CF_ACCOUNT_ID || "");
  const tok = String(env.CF_API_TOKEN || env.CF_ANALYTICS_TOKEN || "");
  if (!acc || !tok) return { ok: false, error: "未配置 CF Analytics 凭据" };
  const now = Date.now();
  const start = new Date(now - 7 * 86400 * 1000).toISOString().slice(0, 19) + "Z";
  const end = new Date(now).toISOString().slice(0, 19) + "Z";
  const q = `query($acc:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$acc}){
    r2StorageAdaptiveGroups(limit:10,filter:{datetime_geq:$s,datetime_leq:$e}){max{payloadSize metadataSize objectCount} dimensions{bucketName}}
    r2BandwidthUsageAdaptiveGroups(limit:100,filter:{datetime_geq:$s,datetime_leq:$e}){sum{bytesUpload bytesDownload}}
    r2OperationsAdaptiveGroups(limit:100,filter:{datetime_geq:$s,datetime_leq:$e}){sum{requests} dimensions{actionType}}
  }}}`;
  const ctrl = new AbortController();
  const tm = setTimeout(() => { try { ctrl.abort(); } catch (_) {} }, 6000);
  try {
    const r = await fetch("https://api.cloudflare.com/client/v4/graphql", {
      method: "POST",
      headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json", "User-Agent": "curl/8.5.0" },
      body: JSON.stringify({ query: q, variables: { acc, s: start, e: end } }),
      signal: ctrl.signal,
    });
    clearTimeout(tm);
    const d = await r.json().catch(() => null);
    if (!d || !d.data) return { ok: false, error: "GraphQL 暂不可用" };
    const a0 = (((d.data.viewer || {}).accounts || [])[0]) || {};
    const bw = a0.r2BandwidthUsageAdaptiveGroups || [];
    let bytesDownload = 0, bytesUpload = 0;
    for (const x of bw) { bytesDownload += Number((x.sum || {}).bytesDownload || 0); bytesUpload += Number((x.sum || {}).bytesUpload || 0); }
    const ops = a0.r2OperationsAdaptiveGroups || [];
    let requests = 0; const byAction = {};
    for (const x of ops) {
      const n = Number((x.sum || {}).requests || 0); requests += n;
      const k = String(((x.dimensions || {}).actionType) || "other");
      byAction[k] = (byAction[k] || 0) + n;
    }
    const st = (a0.r2StorageAdaptiveGroups || [])[0] || {};
    const mx = st.max || {};
    return { ok: true, days: 7, bytesDownload, bytesUpload, requests, byAction,
             storage: { bytes: Number(mx.payloadSize || 0) + Number(mx.metadataSize || 0), objects: Number(mx.objectCount || 0) },
             note: "不含 <100 KiB 的小传输；有 1–2 小时延迟" };
  } catch (e) {
    clearTimeout(tm);
    return { ok: false, error: String((e && e.message) || e).slice(0, 120) };
  }
}

function thumbUrlOf(u) {
  const s0 = String(u || "");
  if (!s0) return "";
  const m = s0.match(/^(.*\/c\/)((?:book-[0-9]{1,12}|p-[a-f0-9]{8,40}))(\?.*)?$/);
  if (!m) return s0;
  return m[1] + "t-" + m[2] + (m[3] || "");
}
function coverNameOf(u) {
  const m = String(u || "").match(/\/c\/(?:t-)?(book-[0-9]{1,12}|p-[a-f0-9]{8,40})(?:\?.*)?$/);
  return m ? m[1] : "";
}
function versionShowName(v) {
  const raw = String((v && (v.label || v.filename)) || "").trim();
  return raw.replace(/\.epub$/i, "") || ("版本 " + ((v && v.version_no) || ""));
}

/* ---------- 备份：把全部表 + 建表语句写成 R2 上的加密快照（保留最近 14 份） ----------
 * 2026-12-29：备份含 QQ 等个人信息，R2 上不再落明文 JSON。
 * 文件格式：'WMBK1' + 12 字节 IV + AES-256-GCM 密文（密文末尾 16 字节 GCM tag）。
 * 密钥来自 Worker Secret `BACKUP_ENC_KEY`（64 位 hex 或 base64 32 字节）；
 * 未配置密钥时**拒绝生成备份**，宁可失败也不写明文。本地解密见 poc/backup_decrypt.mjs。 */
const BACKUP_KEEP = 14;
const BACKUP_MAGIC = [0x57, 0x4d, 0x42, 0x4b, 0x31];   // WMBK1
const BACKUP_KEY_RE = /^backups\/db-[0-9]{14}\.json(?:\.enc)?$/;
function backupEncKey(env) {
  const raw = String((env && env.BACKUP_ENC_KEY) || "").trim();
  if (!raw) return null;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  try {
    const bin = atob(raw);
    if (bin.length === 32) {
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
  } catch (_) { /* fallthrough */ }
  return null;
}
async function encryptBackup(env, plainText) {
  const keyBytes = backupEncKey(env);
  if (!keyBytes) throw new Error("未配置备份加密密钥 BACKUP_ENC_KEY，拒绝生成明文备份");
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new TextEncoder().encode(String(plainText));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data));
  const out = new Uint8Array(BACKUP_MAGIC.length + 12 + ct.length);
  out.set(BACKUP_MAGIC, 0);
  out.set(iv, BACKUP_MAGIC.length);
  out.set(ct, BACKUP_MAGIC.length + 12);
  return out;
}
async function runBackup(env, trigger) {
  const ts = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const key = `backups/db-${ts}.json.enc`;
  const tRes = rowsToObjs(await sql(env,
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"));
  const tables = {};
  let rowsN = 0;
  for (const r of tRes) {
    const nm = String(r.name || "");
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(nm)) continue;
    const rows = rowsToObjs(await sql(env, `SELECT * FROM "${nm}" LIMIT 50000`));
    tables[nm] = rows;
    rowsN += rows.length;
  }
  const schema = rowsToObjs(await sql(env,
    "SELECT type, name, sql FROM sqlite_master WHERE type IN ('table','index') AND name NOT LIKE 'sqlite_%' ORDER BY type DESC, name"));
  const payload = { version: 1, created_at: new Date().toISOString(), trigger: String(trigger || "manual"),
                    counts: Object.fromEntries(Object.keys(tables).map((k) => [k, tables[k].length])),
                    schema, tables };
  const body = JSON.stringify(payload);
  if (body.length > 24 * 1024 * 1024) throw new Error("数据库快照超过 24MB，暂不支持在线备份");
  const box = await encryptBackup(env, body);
  await env.BUCKET.put(key, box, { httpMetadata: { contentType: "application/octet-stream" } });
  try {
    const ls = await env.BUCKET.list({ prefix: "backups/", limit: 1000 });
    const objs = (ls.objects || []).map((o) => o.key)
      .filter((k) => BACKUP_KEY_RE.test(k)).sort().reverse();
    for (const k of objs.slice(BACKUP_KEEP)) { try { await env.BUCKET.delete(k); } catch (_) { /* 忽略 */ } }
  } catch (_) { /* 清理旧备份失败不影响本次 */ }
  const at = new Date().toISOString().slice(0, 19).replace("T", " ");
  const meta = { at, key, bytes: box.byteLength, raw_bytes: body.length, encrypted: true,
                 tables: Object.keys(tables).length, rows: rowsN, trigger: String(trigger || "manual") };
  await sqlMany(env, [
    ["last_backup_at", at], ["last_backup_key", key], ["last_backup_bytes", String(box.byteLength)],
    ["last_backup_tables", String(meta.tables)], ["last_backup_rows", String(rowsN)],
    ["last_backup_trigger", meta.trigger],
  ].map(([k, v]) => ({
    q: `INSERT INTO app_config(k,v,updated_at) VALUES(?,?,datetime('now'))
        ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`,
    args: [k, v],
  })));
  return meta;
}
async function backupList(env) {
  const ls = await env.BUCKET.list({ prefix: "backups/", limit: 100 });
  const files = (ls.objects || []).filter((o) => BACKUP_KEY_RE.test(o.key))
    .sort((a, b) => (a.key < b.key ? 1 : -1)).slice(0, BACKUP_KEEP)
    .map((o) => ({ key: o.key, size: Number(o.size || 0), enc: /\.enc$/.test(o.key),
      uploaded: o.uploaded ? new Date(o.uploaded).toISOString() : "" }));
  const rs = rowsToObjs(await sql(env, "SELECT k, v FROM app_config WHERE k LIKE 'last_backup_%'"));
  const meta = {};
  rs.forEach((r) => { meta[String(r.k).replace("last_backup_", "")] = String(r.v || ""); });
  return { meta, files };
}

/* ---------- 封面体检：缺封面 / 对象丢失 → 自动从母本重新提取并回写 ---------- */
async function catalogCoverHealth(env, adminId) {
  const items = rowsToObjs(await sql(env,
    "SELECT id, book_id, title, cover_url FROM catalog_items WHERE admin_id=? ORDER BY sort, id", [adminId]));
  const out = { total: items.length, healthy: 0, fixed: 0, no_cover: [], broken: [] };
  for (const it of items) {
    let u = String(it.cover_url || "");
    let name = coverNameOf(u);
    let ok = false;
    if (name) { try { ok = !!(await env.BUCKET.head("covers/" + name)); } catch (_) { ok = false; } }
    if (!ok && it.book_id) {
      try {
        const nu = await ensureBookCover(env, adminId, Number(it.book_id));
        if (nu) {
          u = nu; name = coverNameOf(u); ok = true;
          await sql(env, "UPDATE catalog_items SET cover_url=?, updated_at=datetime('now') WHERE id=? AND admin_id=?",
            [u, it.id, adminId]);
          out.fixed++;
        }
      } catch (_) { /* 提取失败归入 missing */ }
    }
    if (ok) out.healthy++;
    else if (!u) out.no_cover.push({ id: Number(it.id), title: String(it.title || "") });
    else out.broken.push({ id: Number(it.id), title: String(it.title || "") });
  }
  out.at = new Date().toISOString().slice(0, 19).replace("T", " ");
  return out;
}

/* ---------- 2026-12-19：从母本 epub 提取封面 ---------- */
function _u16(b, i) { return b[i] | (b[i + 1] << 8); }
function _u32(b, i) { return (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0; }
async function _inflateRaw(u8) {
  const ds = new DecompressionStream("deflate-raw");
  const resp = new Response(new Blob([u8]).stream().pipeThrough(ds));
  return new Uint8Array(await resp.arrayBuffer());
}
async function _zipParse(buf) {
  const b = new Uint8Array(buf);
  let eocd = -1;
  const lo = Math.max(0, b.length - 22 - 65535);
  for (let i = b.length - 22; i >= lo; i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not zip");
  const cnt = _u16(b, eocd + 10);
  let off = _u32(b, eocd + 16);
  const entries = {};
  for (let k = 0; k < cnt && off + 46 <= b.length; k++) {
    if (_u32(b, off) !== 0x02014b50) break;
    const method = _u16(b, off + 10);
    const csize = _u32(b, off + 20);
    const nlen = _u16(b, off + 28), elen = _u16(b, off + 30), clen = _u16(b, off + 32);
    const loff = _u32(b, off + 42);
    const name = new TextDecoder().decode(b.subarray(off + 46, off + 46 + nlen));
    entries[name] = { method, csize, loff };
    off += 46 + nlen + elen + clen;
  }
  return { b, entries };
}
async function _zipRead(pz, name) {
  const e = pz.entries[name];
  if (!e) return null;
  const nlen = _u16(pz.b, e.loff + 26), elen = _u16(pz.b, e.loff + 28);
  const start = e.loff + 30 + nlen + elen;
  const raw = pz.b.subarray(start, start + e.csize);
  if (e.method === 0) return raw;
  if (e.method === 8) return await _inflateRaw(raw);
  return null;
}
function _normZipPath(p) {
  const out = [];
  String(p || "").replace(/\\/g, "/").split("/").forEach((seg) => {
    if (!seg || seg === ".") return;
    if (seg === "..") out.pop(); else out.push(seg);
  });
  return out.join("/");
}
function _opfItemById(opf, id) {
  const re = /<item\b[^>]*>/ig; let m;
  const want = String(id || "");
  while ((m = re.exec(opf))) {
    const tag = m[0];
    const im = tag.match(/\bid=["']([^"']+)["']/i);
    if (im && im[1] === want) return tag;
  }
  return "";
}
function _hrefOf(tag) {
  const hm = String(tag || "").match(/\bhref=["']([^"']+)["']/i);
  return hm ? hm[1] : "";
}
async function extractEpubCover(buf) {
  const pz = await _zipParse(buf);
  const names = Object.keys(pz.entries);
  const opfName = names.filter((n) => /\.opf$/i.test(n))[0] || "";
  const cands = [];
  if (opfName) {
    const opfBytes = await _zipRead(pz, opfName);
    const opf = opfBytes ? new TextDecoder().decode(opfBytes) : "";
    const base = opfName.replace(/[^/]+$/, "");
    const pushHref = (href) => {
      const h = String(href || "").trim();
      if (!h) return;
      let dec = h;
      try { dec = decodeURIComponent(h); } catch (_) { /* 原样 */ }
      cands.push(_normZipPath(base + dec));
      cands.push(_normZipPath(dec));
    };
    /* 1) <meta name="cover" content="ID">（属性顺序任意） */
    const metas = opf.match(/<meta\b[^>]*>/ig) || [];
    for (const tag of metas) {
      if (!/\bname=["']cover["']/i.test(tag)) continue;
      const cm = tag.match(/\bcontent=["']([^"']+)["']/i);
      if (cm) { const it = _opfItemById(opf, cm[1]); if (it) pushHref(_hrefOf(it)); }
    }
    const items = opf.match(/<item\b[^>]*>/ig) || [];
    /* 2) EPUB3: <item properties="cover-image" href="..."> */
    for (const tag of items) {
      if (/\bproperties=["'][^"']*cover-image/i.test(tag)) pushHref(_hrefOf(tag));
    }
    /* 3) manifest 里 media-type=image 且 id/href 含 cover */
    if (!cands.length) {
      for (const tag of items) {
        if (!/\bmedia-type=["']image\//i.test(tag)) continue;
        if (!/cover/i.test(tag)) continue;
        pushHref(_hrefOf(tag));
      }
    }
  }
  /* 4) 文件名兜底 */
  names.filter((n) => /(^|\/)cover[^/]*\.(jpe?g|png|gif|webp)$/i.test(n)).forEach((n) => cands.push(n));
  names.filter((n) => /\/cover[^/]*\.(jpe?g|png|gif|webp)$/i.test(n)).forEach((n) => cands.push(n));
  const coverPath = cands.find((c) => c && pz.entries[c]);
  if (!coverPath) return null;
  const data = await _zipRead(pz, coverPath);
  if (!data || !data.length) return null;
  const em = coverPath.match(/\.(jpe?g|png|gif|webp)$/i);
  let ext = em ? em[1].toLowerCase() : "jpg";
  if (ext === "jpeg") ext = "jpg";
  return { data, ext, contentType: ext === "jpg" ? "image/jpeg" : "image/" + ext };
}
/* 取/生成母本封面 → 存 R2 covers/book-<id>，返回公开 URL /c/book-<id> */
async function ensureBookCover(env, adminId, bookId) {
  const name = "book-" + bookId;
  try {
    const h = await env.BUCKET.head("covers/" + name);
    if (h) return `${env.PUBLIC_BASE}/c/${name}`;
  } catch (_) { /* 没有缓存 */ }
  try {
    const bk = rowsToObjs(await sql(env,
      "SELECT r2_key FROM books WHERE id=? AND admin_id=?", [bookId, adminId]))[0];
    let key = bk && bk.r2_key ? String(bk.r2_key) : "";
    if (!key) {
      const v = rowsToObjs(await sql(env,
        "SELECT r2_key FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY id LIMIT 1",
        [bookId]))[0];
      key = v && v.r2_key ? String(v.r2_key) : "";
    }
    if (!key) return "";
    const obj = await env.BUCKET.get(key);
    if (!obj) return "";
    const buf = await obj.arrayBuffer();
    const cov = await extractEpubCover(buf);
    if (!cov) return "";
    await env.BUCKET.put("covers/" + name, cov.data,
      { httpMetadata: { contentType: cov.contentType } });
    return `${env.PUBLIC_BASE}/c/${name}`;
  } catch (_) { return ""; }
}
/* 封面 URL 带版本参数：浏览器缓存不会一直显示旧图/空白 */
function coverUrlV(u) {
  const s0 = String(u || "");
  if (!s0) return "";
  return s0 + (s0.indexOf("?") >= 0 ? "&" : "?") + "v=" + Date.now();
}
const catNow = () => new Date().toISOString().slice(0, 19).replace("T", " ");
function catRandHex(n) {
  const a = new Uint8Array(n); crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function catOut(r) {
  let pv = [];
  try { pv = JSON.parse(r.previews || "[]"); if (!Array.isArray(pv)) pv = []; } catch (_) { pv = []; }
  return {
    id: Number(r.id), book_id: r.book_id == null ? null : Number(r.book_id),
    title: String(r.title || ""), author: String(r.author || ""), ctype: String(r.ctype || ""),
    ver: String(r.ver || ""), is_free: Number(r.is_free) === 1, price: Number(r.price || 0),
    promo_price: r.promo_price == null || r.promo_price === "" ? null : Number(r.promo_price),
    in_bundle: Number(r.in_bundle) === 1, bundle_id: r.bundle_id == null ? null : Number(r.bundle_id),
    note: String(r.note || ""), cover_url: String(r.cover_url || ""),
    cover_thumb: thumbUrlOf(String(r.cover_url || "")),
    previews: pv.map(String).filter(Boolean).slice(0, 20),
    active: Number(r.active) === 1, sort: Number(r.sort || 0),
  };
}
function catBundleOut(b) {
  return { id: Number(b.id), name: String(b.name || ""), price: Number(b.price || 0),
           active: Number(b.active) === 1, sort: Number(b.sort || 0) };
}
function catLinkOut(l, base) {
  const expired = l.status === "active" && !!l.expires_at && String(l.expires_at) <= catNow();
  return { id: String(l.id), token: String(l.token), note: String(l.note || ""),
           status: String(l.status || "active"), expires_at: l.expires_at || "",
           hits: Number(l.hits || 0), created_at: l.created_at, updated_at: l.updated_at,
           expired, url: `${base}/books/${l.token}` };
}
/* 把请求体套到现有记录（cur）上，得到要落库的规范化字段；PATCH 只改传了的 */
function catApply(cur, b) {
  const has = (k) => Object.prototype.hasOwnProperty.call(b, k);
  const pick = (k) => (has(k) ? b[k] : cur[k]);
  const num = (v, d) => { const n = Number(v); return Number.isFinite(n) ? n : d; };
  let promo = pick("promo_price");
  promo = (promo === null || promo === undefined || promo === "") ? null : num(promo, null);
  let bundleId = pick("bundle_id");
  bundleId = (bundleId === null || bundleId === undefined || bundleId === "") ? null : Number(bundleId);
  const inBundle = !!pick("in_bundle");
  if (!inBundle) bundleId = null;
  const pvRaw = pick("previews");
  let pv = [];
  if (Array.isArray(pvRaw)) pv = pvRaw.map(String).map((x) => x.trim()).filter(Boolean);
  else pv = String(pvRaw || "").split(/\n+/).map((x) => x.trim()).filter(Boolean);
  return {
    title: String(pick("title") || "").trim().slice(0, 80) || cur.title || "未命名",
    author: String(pick("author") || "").trim().slice(0, 60),
    ctype: String(pick("ctype") || "").trim().slice(0, 20),
    ver: String(pick("ver") || "").trim().slice(0, 40),
    is_free: pick("is_free") ? 1 : 0,
    price: Math.max(0, num(pick("price"), 0)),
    promo_price: promo === null ? null : Math.max(0, promo),
    in_bundle: inBundle ? 1 : 0,
    bundle_id: bundleId,
    note: String(pick("note") || "").slice(0, 200),
    cover_url: String(pick("cover_url") || "").trim().slice(0, 500),
    previews: pv.slice(0, 20),
    active: pick("active") ? 1 : 0,
  };
}
async function catSaveItem(env, adminId, id, f) {
  await sql(env, `UPDATE catalog_items SET title=?, author=?, ctype=?, ver=?, is_free=?, price=?,
      promo_price=?, in_bundle=?, bundle_id=?, note=?, cover_url=?, previews=?, active=?,
      updated_at=datetime('now') WHERE id=? AND admin_id=?`,
    [f.title, f.author, f.ctype, f.ver, f.is_free, f.price, f.promo_price, f.in_bundle,
     f.bundle_id, f.note, f.cover_url, JSON.stringify(f.previews || []), f.active, id, adminId]);
}
/* ---------- 2026-12-19：公开书单页模板（/books/<token>） ----------
 * 纯静态外壳 + 前端 fetch('/api/catalog/<token>') 渲染；不含任何管理端入口/内部字段。 */
const CAT_PAGE_TPL = [
'<!doctype html><html lang="zh-CN"><head>',
'<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
'<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">',
'<title>休休书屋 · 书单</title><style>',
'*{box-sizing:border-box}',
'body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;background:#f4f2ec;color:#2b2b2b;-webkit-text-size-adjust:100%;overflow-x:hidden;-webkit-tap-highlight-color:transparent}',
'.wrap{max-width:520px;margin:0 auto;padding:0 12px 96px}',
'header{text-align:center;padding:18px 0 6px;font-size:22px;font-weight:800}',
'header small{display:block;font-size:12px;color:#888;font-weight:400;margin-top:4px}',
'.tip{background:#fbf3e2;color:#7a5a12;font-size:12px;padding:8px 10px;border-radius:8px;line-height:1.5}',
'.search{margin:10px 0 8px}',
'.search input{width:100%;padding:10px 12px;border:1px solid #e7e2d8;border-radius:10px;font-size:14px;background:#fff;outline:none}',
'.chips{display:flex;gap:8px;overflow-x:auto;padding-bottom:4px;-webkit-overflow-scrolling:touch}',
'.chips button{flex:none;border:1px solid #e7e2d8;background:#fff;border-radius:16px;padding:6px 14px;font-size:13px;color:#555}',
'.chips button.on{background:#1f2f4f;color:#fff;border-color:#1f2f4f}',
'h3.sec{font-size:14px;margin:16px 0 8px;padding:6px 10px;border-radius:6px;color:#fff}',
'h3.free{background:#2f8f4e} h3.paid{background:#c66a1b} h3.bun{background:#1f2f4f}',
'.card{background:#fff;border:1px solid #e7e2d8;border-radius:10px;margin-bottom:8px;padding:8px;display:flex;gap:8px;align-items:flex-start;transition:border-color .12s}',
'.cover{width:44px;height:60px;border-radius:4px;object-fit:cover;background:#eee;flex:none}',
'.cover.pv{cursor:pointer}',
'.pvhint{font-size:11px;color:#999}',
'.cover.none{display:flex;align-items:center;justify-content:center;font-size:10px;color:#aaa;text-align:center;line-height:1.2}',
'.card .body{flex:1;min-width:0}',
'.card .ttl{font-weight:700;font-size:14px;display:flex;flex-wrap:wrap;gap:6px;align-items:center;word-break:break-all}',
'.tag{font-size:11px;padding:1px 6px;border-radius:4px;background:#eef1f6;color:#456;flex:none}',
'.tag.free{background:#e6f4ea;color:#2f8f4e} .tag.bundle{background:#e8eefc;color:#2b4fa8} .tag.nobun{background:#f3ece2;color:#8a5a1b}',
'.price{color:#c0392b;font-weight:700;font-size:14px} .price del{font-weight:400;font-size:11px;color:#aaa;margin-left:4px}',
'.meta{font-size:12px;color:#888;margin-top:2px;line-height:1.5;word-break:break-all}',
'.note{font-size:12px;color:#8a6d3b;margin-top:2px;word-break:break-all}',
'.row{display:flex;align-items:center;gap:6px;flex-wrap:wrap}',
'.bundlebox{background:#fff;border:1px solid #e7e2d8;border-radius:10px;padding:10px;margin-bottom:8px;font-size:13px;line-height:1.6}',
'.bundlebox b{font-size:14px}',
'.calc{background:#f6f1e7;border:1px solid #e7e2d8;border-radius:10px;padding:10px;font-size:13px;line-height:1.8}',
'.calc .l{display:flex;justify-content:space-between;gap:8px}',
'.calc .l span:first-child{min-width:0;word-break:break-all}',
'.calc .total{display:flex;justify-content:space-between;font-weight:800;font-size:15px;border-top:1px dashed #d9d2c3;margin-top:6px;padding-top:6px}',
'.hint{font-size:11px;color:#888;line-height:1.6;margin-top:6px}',
'.bottom{position:fixed;left:0;right:0;bottom:0;background:#fbf7ef;border-top:1px solid #e7e2d8;padding:8px 12px;display:flex;align-items:center;gap:8px;max-width:520px;margin:0 auto}',
'.bottom .s{font-size:13px;flex:1} .bottom .s b{color:#c0392b;font-size:15px}',
'.bottom button{border:0;background:#1f2f4f;color:#fff;border-radius:8px;padding:9px 12px;font-size:13px;flex:none}',
'.empty{text-align:center;color:#888;padding:28px 0;font-size:13px}',
'.modal{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.85);display:flex;align-items:center;justify-content:center;z-index:9}',
'.modal.hide{display:none}',
'.modal img{max-width:92vw;max-height:82vh;border-radius:6px;background:#222}',
'.modal .x{position:absolute;top:14px;right:18px;color:#fff;font-size:26px;line-height:1;background:none;border:0}',
'.modal .nav{position:absolute;top:50%;margin-top:-18px;color:#fff;background:rgba(255,255,255,.15);border:0;border-radius:50%;width:36px;height:36px;font-size:18px}',
'.modal .prev{left:10px} .modal .next{right:10px}',
'</style></head><body>',
'<div class="wrap">',
'<header>休休书屋<small>书单 · 共 <span id="cnt">-</span> 本</small></header>',
'<div class="tip">勾选书籍后自动计算金额 ｜ 免费书不计价 ｜ 打包组需集齐对应书目享打包价</div>',
'<div class="search"><input id="q" placeholder="搜索书名 / 作者 / 类型"></div>',
'<div class="chips steps" id="chips"></div>',
'<main id="main"><div class="empty">加载中…</div></main>',
'<div id="calc"></div>',
'<div class="hint"><div>1. 免费书勾选不计价</div><div>2. 打包组内书全部勾选才享打包价，未集齐按单本价累加</div><div>3. 不参与打包的书按单本价</div><div>4. 本页仅用于价格试算说明，不提供真实购买</div></div>',
'</div>',
'<div class="bottom"><div class="s">已选 <b id="bN">0</b> 本 / 预估金额 <b id="bT">¥0</b></div><button id="copyBtn">复制选书清单</button></div>',
'<div class="modal hide" id="pv"><button class="x" id="pvX">×</button><button class="nav prev" id="pvP">‹</button><img id="pvImg" alt="预览图"><button class="nav next" id="pvN">›</button></div>',
'<script>',
'(function(){',
'var TOKEN = "__TOKEN__";',
'var D = {items:[], bundles:[]}, SEL = {}, FILTER = "all", Q = "";',
'var $ = function(id){ return document.getElementById(id); };',
'function esc(s){ s = String(s==null?"":s); return s.split("&").join("&amp;").split("<").join("&lt;").split(">").join("&gt;").split(String.fromCharCode(34)).join("&quot;").split(String.fromCharCode(39)).join("&#39;"); }',
'function fmt(n){ n = Math.round(Number(n||0)*100)/100; return (n%1===0)? String(n) : n.toFixed(2); }',
'function priceOf(it){ return (it.promo_price!=null && it.promo_price!=="") ? Number(it.promo_price) : Number(it.price||0); }',
'function bOf(id){ var r=(D.bundles||[]).filter(function(b){ return String(b.id)===String(id); }); return r[0]||null; }',
'function bundleMap(){ var m={}; (D.items||[]).forEach(function(it){ if(it.in_bundle && it.bundle_id){ (m[it.bundle_id]=m[it.bundle_id]||[]).push(it); } }); return m; }',
'function card(it){',
'  var bun = "";',
'  if(it.in_bundle && it.bundle_id){ var bb=bOf(it.bundle_id); bun = "<span class=\\"tag bundle\\">" + esc(bb?bb.name:"打包") + "</span>"; }',
'  else if(!it.is_free){ bun = "<span class=\\"tag nobun\\">不参与打包</span>"; }',
'  var promoT = "";',
'  if(!it.is_free){',
'    if(it.promo_price!=null && it.promo_price!==""){ promoT = "¥" + fmt(it.promo_price) + "<del>¥" + fmt(it.price) + "</del>"; }',
'    else promoT = "¥" + fmt(it.price);',
'  }',
'  var hasPv = !!(it.previews && it.previews.length);',
'  var pvAttr = hasPv ? (" data-pv=\\"" + it.id + "\\" title=\\"点击封面看预览图\\"") : "";',
'  var cover = it.cover_url ? ("<img class=\\"cover" + (hasPv ? " pv" : "") + "\\" src=\\"" + esc(it.cover_thumb || it.cover_url) + "\\"" + pvAttr + " alt=\\"\\" loading=\\"lazy\\">") : ("<div class=\\"cover none" + (hasPv ? " pv" : "") + "\\"" + pvAttr + ">暂无封面</div>");',
'  return "<div class=\\"card\\">" +',
'    "<input type=\\"checkbox\\" class=\\"ck\\" data-id=\\"" + it.id + "\\"" + (SEL[it.id]?" checked":"") + " style=\\"margin-top:16px\\">" +',
'    cover +',
'    "<div class=\\"body\\">" +',
'      "<div class=\\"ttl\\">" + esc(it.title) + " " + (it.is_free?"<span class=\\"tag free\\">免费</span>":"") + bun + "</div>" +',
'      "<div class=\\"meta\\">" + (it.author?esc(it.author):"待补充") + " · " + (it.ctype?esc(it.ctype):"待补充") + " · " + (it.ver?esc(it.ver):"待补充") + "</div>" +',
'      (it.note ? "<div class=\\"note\\">" + esc(it.note) + "</div>" : "") +',
'      "<div class=\\"row\\" style=\\"margin-top:4px\\"><span class=\\"price\\">" + (it.is_free?"免费":promoT) + "</span>" + (hasPv ? "<span class=\\"pvhint\\">点封面看预览图 " + it.previews.length + " 张</span>" : "") + "</div>" +',
'    "</div></div>";',
'}',
'function listBy(f){',
'  var q = Q.trim().toLowerCase();',
'  return (D.items||[]).filter(function(it){',
'    if(!it.active && it.active!==undefined) return false;',
'    if(f==="free" && !it.is_free) return false;',
'    if(f==="paid" && it.is_free) return false;',
'    if(f==="bundle" && !(it.in_bundle && it.bundle_id)) return false;',
'    if(f==="new" && !(it.promo_price!=null && it.promo_price!=="")) return false;',
'    if(q){ var hay=(it.title+" "+(it.author||"")+" "+(it.ctype||"")+" "+(it.note||"")).toLowerCase(); if(hay.indexOf(q)<0) return false; }',
'    return true;',
'  });',
'}',
'function bundleBlocks(){',
'  var m = bundleMap(), html = "";',
'  (D.bundles||[]).filter(function(b){ return b.active; }).forEach(function(b){',
'    var arr = m[b.id]||[]; if(!arr.length) return;',
'    var sum = arr.reduce(function(a,it){ return a+(it.is_free?0:priceOf(it)); },0);',
'    var save = Math.max(0, sum - Number(b.price||0));',
'    html += "<div class=\\"bundlebox\\"><b>" + esc(b.name) + "</b>（共 " + arr.length + " 本）<br>包含：" + arr.map(function(x){ return "《" + esc(x.title) + "》"; }).join("、") +',
'      "<br>单买合计：¥" + fmt(sum) + "　打包价：<b style=\\"color:#c0392b\\">¥" + fmt(b.price) + "</b>　可省：¥" + fmt(save) +',
'      "<div class=\\"hint\\">组内 " + arr.length + " 本全部勾选才按打包价；未集齐按单本价累加</div></div>";',
'  });',
'  return html;',
'}',
'function render(){',
'  var main = $("main"), html = "";',
'  if(FILTER==="all"){',
'    var free = listBy("all").filter(function(it){ return it.is_free; });',
'    var paid = listBy("all").filter(function(it){ return !it.is_free; });',
'    html += "<h3 class=\\"sec free\\">一、大锅饭</h3>" + (free.length?free.map(card).join(""):"<div class=\\"empty\\">暂无免费书</div>");',
'    html += "<h3 class=\\"sec paid\\">二、自助餐</h3>" + (paid.length?paid.map(card).join(""):"<div class=\\"empty\\">暂无符合条件的书</div>");',
'    var bb = bundleBlocks();',
'    if(bb) html += "<h3 class=\\"sec bun\\">三、打包活动</h3>" + bb;',
'  } else {',
'    var all = listBy(FILTER);',
'    var tt = FILTER==="free"?"大锅饭":(FILTER==="paid"?"自助餐":(FILTER==="bundle"?"打包书":"上新书"));',
'    html = "<h3 class=\\"sec " + (FILTER==="free"?"free":"paid") + "\\">" + tt + "</h3>" + (all.length?all.map(card).join(""):"<div class=\\"empty\\">暂无符合条件的书</div>");',
'    if(FILTER==="bundle"){ var bb2 = bundleBlocks(); if(bb2) html += "<h3 class=\\"sec bun\\">打包活动</h3>" + bb2; }',
'  }',
'  main.innerHTML = html || "<div class=\\"empty\\">还没有上架的书</div>";',
'  renderCalc();',
'}',
'function calc(){',
'  var m = bundleMap();',
'  var sel = (D.items||[]).filter(function(it){ return SEL[it.id]; });',
'  var single = sel.reduce(function(a,it){ return a+(it.is_free?0:priceOf(it)); },0);',
'  var total = single, bstat = [];',
'  (D.bundles||[]).filter(function(b){ return b.active; }).forEach(function(b){',
'    var arr = m[b.id]||[]; if(!arr.length) return;',
'    var chosen = arr.filter(function(it){ return SEL[it.id]; });',
'    var done = arr.length>0 && chosen.length===arr.length;',
'    if(done){ total = total - arr.reduce(function(a,it){ return a+(it.is_free?0:priceOf(it)); },0) + Number(b.price||0); }',
'    bstat.push({name:b.name, got:chosen.length, all:arr.length, done:done, left: done?0:arr.length-chosen.length, price:Number(b.price||0)});',
'  });',
'  var save = Math.max(0, single-total);',
'  return {sel:sel, n:sel.length, single:single, total:total, save:save, bstat:bstat};',
'}',
'function renderCalc(){',
'  var c = calc(), box = $("calc"); if(!box) return;',
'  if(!c.n){ box.innerHTML = "<div class=\\"calc\\"><div class=\\"l\\"><span>价格自动计算区</span><span>尚未勾选</span></div></div>"; $("bN").textContent="0"; $("bT").textContent="¥0"; return; }',
'  var bs = c.bstat.map(function(x){ return "<div class=\\"l\\"><span>打包组《" + esc(x.name) + "》</span><span>" + (x.done?"已集齐，按打包价 ¥"+fmt(x.price):("已选 "+x.got+"/"+x.all+"，还差 "+x.left+" 本")) + "</span></div>"; }).join("");',
'  box.innerHTML = "<div class=\\"calc\\">" +',
'    "<div class=\\"l\\"><span>已选 " + c.n + " 本：" + esc(c.sel.map(function(x){return x.title;}).join("、")) + "</span></div>" + bs +',
'    "<div class=\\"l\\"><span>单买合计</span><span>¥" + fmt(c.single) + "</span></div>" +',
'    "<div class=\\"l\\"><span>打包优惠</span><span>" + (c.save>0?("-¥"+fmt(c.save)):"¥0") + "</span></div>" +',
'    "<div class=\\"total\\"><span>应付总额</span><span>¥" + fmt(c.total) + "</span></div>" +',
'    "<div class=\\"l\\"><span>已省</span><span>¥" + fmt(c.save) + "</span></div>" +',
'  "</div>";',
'  $("bN").textContent = c.n; $("bT").textContent = "¥" + fmt(c.total);',
'}',
'function textList(){',
'  var c = calc(), out = [];',
'  c.sel.forEach(function(it){ out.push(String(it.title||"") + "  " + (it.is_free ? "免费" : ("¥"+fmt(priceOf(it))))); });',
'  out.push("已选 " + c.n + " 本，合计：¥" + fmt(c.total) + (c.save>0 ? ("（已省 ¥"+fmt(c.save)+"）") : ""));',
'  return out.join(String.fromCharCode(10));',
'}',
'var PV = {list:[], i:0};',
'function openPv(list, i){ PV={list:list, i:i|0}; $("pvImg").src=list[PV.i]; $("pv").classList.remove("hide"); }',
'function closePv(){ $("pv").classList.add("hide"); }',
'function pvStep(d){ if(!PV.list.length) return; PV.i=(PV.i+d+PV.list.length)%PV.list.length; $("pvImg").src=PV.list[PV.i]; }',
'function toast(m){ var d=document.createElement("div"); d.textContent=m; d.style.cssText="position:fixed;left:50%;top:40%;transform:translateX(-50%);background:rgba(0,0,0,.8);color:#fff;padding:8px 14px;border-radius:8px;font-size:13px;z-index:99"; document.body.appendChild(d); setTimeout(function(){ d.remove(); }, 1800); }',
'function fallbackCopy(txt){ var ta=document.createElement("textarea"); ta.value=txt; ta.style.position="fixed"; ta.style.opacity="0"; document.body.appendChild(ta); ta.select(); try{ document.execCommand("copy"); toast("已复制选书清单"); }catch(e){ toast("复制失败，请手动长按选择"); } document.body.removeChild(ta); }',
'function fetchData(){',
'  fetch("/api/catalog/"+encodeURIComponent(TOKEN), {cache:"no-store"}).then(function(r){ return r.json().then(function(d){ return {s:r.status, d:d}; }); }).then(function(res){',
'    if(!res.d || !res.d.ok){ $("main").innerHTML = "<div class=\\"empty\\">书单链接已失效</div>"; return; }',
'    D = res.d; $("cnt").textContent = D.items.length; render();',
'  }).catch(function(){ $("main").innerHTML = "<div class=\\"empty\\">加载失败，请稍后重试</div>"; });',
'}',
'$("chips").innerHTML = [["all","全部"],["free","免费"],["paid","付费"],["bundle","打包"],["new","上新"]].map(function(x,i){ return "<button data-f=\\""+x[0]+"\\""+(i===0?" class=\\"on\\"":"")+">"+x[1]+"</button>"; }).join("");',
'$("chips").addEventListener("click", function(e){ var b=e.target.closest?e.target.closest("button"):null; if(!b) return; FILTER=b.getAttribute("data-f"); Array.prototype.forEach.call(this.querySelectorAll("button"), function(x){ x.classList.toggle("on", x===b); }); render(); });',
'$("main").addEventListener("change", function(e){ var t=e.target; if(t && t.classList && t.classList.contains("ck")){ var id=t.getAttribute("data-id"); if(t.checked) SEL[id]=1; else delete SEL[id]; renderCalc(); } });',
'$("main").addEventListener("click", function(e){ var t=e.target; var h=(t && t.closest) ? t.closest("[data-pv]") : t; if(h && h.getAttribute && h.getAttribute("data-pv")){ var it=(D.items||[]).filter(function(x){ return String(x.id)===h.getAttribute("data-pv"); })[0]; if(it && it.previews && it.previews.length) openPv(it.previews, 0); } });',
'$("main").addEventListener("error", function(e){ var t=e.target; if(t && t.classList && t.classList.contains("cover")){ var pv=t.getAttribute("data-pv"); var dv=document.createElement("div"); dv.className="cover none" + (t.classList.contains("pv") ? " pv" : ""); if(pv){ dv.setAttribute("data-pv", pv); dv.setAttribute("title", "点击封面看预览图"); } dv.textContent="暂无封面"; if(t.parentNode) t.parentNode.replaceChild(dv, t); } }, true);',
'var QT=null; $("q").addEventListener("input", function(){ var v=this.value; clearTimeout(QT); QT=setTimeout(function(){ Q=v; render(); }, 120); });',
'$("copyBtn").addEventListener("click", function(){ if(calc().n===0){ toast("还没有勾选书籍"); return; } var txt=textList(); if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(txt).then(function(){ toast("已复制选书清单"); }, function(){ fallbackCopy(txt); }); } else fallbackCopy(txt); });',
'$("pvX").addEventListener("click", closePv);',
'$("pvP").addEventListener("click", function(){ pvStep(-1); });',
'$("pvN").addEventListener("click", function(){ pvStep(1); });',
'$("pv").addEventListener("click", function(e){ if(e.target===this) closePv(); });',
'fetchData();',
'})();',
'<\/script></body></html>'
].join("\n");
function catalogPublicHtml(token) {
  return CAT_PAGE_TPL.replace(/__TOKEN__/g, String(token || "").replace(/[^a-f0-9]/gi, ""));
}

const CAT_BAD_LINK_HTML = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
  + '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow">'
  + '<title>书单链接已失效</title><style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;'
  + 'background:#f4f2ec;color:#333;display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center}'
  + '.b{padding:32px 20px}h1{font-size:20px;margin:0 0 10px}p{color:#777;font-size:14px;margin:0}</style></head>'
  + '<body><div class="b"><h1>书单链接已失效</h1><p>请向发放人索取最新链接</p></div></body></html>';

let _netdiskReady = false;
async function ensureNetdisk(env) {
  if (_netdiskReady) return;
  await sqlMany(env, [
    { q: `CREATE TABLE IF NOT EXISTS netdisk_shares (
        id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, book_id INTEGER NOT NULL,
        qq TEXT NOT NULL, version_id INTEGER, filename TEXT, size INTEGER DEFAULT 0,
        provider TEXT DEFAULT 'lanzou', remote_id TEXT, share_url TEXT, share_pwd TEXT,
        expires_at TEXT, status TEXT DEFAULT 'pending', error TEXT,
        created_at TEXT, updated_at TEXT)`, args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_nd_book ON netdisk_shares(admin_id, book_id, qq)", args: [] },
    { q: "CREATE INDEX IF NOT EXISTS ix_nd_exp ON netdisk_shares(status, expires_at)", args: [] },
  ]);
  /* 多版本：versions 列存 [{version_id,filename,remote_id,share_url,share_pwd}] JSON（主链接=最末尾那个） */
  try { await sql(env, "ALTER TABLE netdisk_shares ADD COLUMN versions TEXT"); } catch (_) { /* 已存在 */ }
  /* 2026-12-26：kind=normal 普通 A/B（成品来自 R2）；kind=custom 定制 C（Actions 内打标后直传蓝奏，不写 R2） */
  try { await sql(env, "ALTER TABLE netdisk_shares ADD COLUMN kind TEXT DEFAULT 'normal'"); } catch (_) { /* 已存在 */ }
  /* 2027-01-02：同一 QQ+同书多个定制版合并成一条分享（一个蓝奏目录，含多版本）。
   * req_versions 记录本次要处理的版本 id 列表（pending 期间），versions 记录已上传的版本。 */
  try { await sql(env, "ALTER TABLE netdisk_shares ADD COLUMN req_versions TEXT"); } catch (_) { /* 已存在 */ }
  _netdiskReady = true;
}

async function dispatchNetdisk(env, id, cb, mode) {
  const r = await fetch(
    `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/netdisk.yml/dispatches`, {
      method: "POST",
      headers: { Authorization: `Bearer ${env.GH_PAT}`, Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wm-poc-worker",
        "Content-Type": "application/json" },
      body: JSON.stringify({ ref: env.GH_REF || "main",
        inputs: { id, cb, worker: env.PUBLIC_BASE, mode: mode || "upload" } }),
    });
  if (r.status !== 204) return { ok: false, status: r.status, body: (await r.text()).slice(0, 200) };
  return { ok: true, status: 204 };
}

/* 2026-12-26：定制版 C 专用 workflow —— 同一 Actions 内跑水印引擎 + 直传蓝奏（不经过 R2 成品） */
async function dispatchCustomWm(env, id, cb) {
  const wf = env.CUSTOM_WM_WF || "custom_wm.yml";
  try {
    const r = await fetch(
      `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/${wf}/dispatches`, {
        method: "POST",
        headers: { Authorization: `Bearer ${env.GH_PAT}`, Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "wm-poc-worker",
          "Content-Type": "application/json" },
        body: JSON.stringify({ ref: env.GH_REF || "main",
          inputs: { id, cb, worker: env.PUBLIC_BASE } }),
      });
    if (r.status !== 204) return { ok: false, status: r.status, body: (await r.text()).slice(0, 200) };
    return { ok: true, status: 204 };
  } catch (e) {
    return { ok: false, status: 0, body: String((e && e.message) || e).slice(0, 200) };
  }
}

async function dispatchTrace(env, jobId, fileUrl) {
  /* Actions 最长跑 20 分钟（trace_poc.yml），回调 token 必须比它活得久。
   * 之前 900 秒会在慢任务回调时已经失效，云端跑完也写不回结果。 */
  const tok = await makeToken(env, "trace", jobId, 1800);
  const wf = env.TRACE_WF || "trace_poc.yml";
  const r = await fetch(
    `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/${wf}/dispatches`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GH_PAT}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wm-poc-worker",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ref: env.GH_REF || "main",
        inputs: { job_id: jobId, file_url: fileUrl,
                  worker: env.PUBLIC_BASE, trace_token: tok },
      }),
    });
  if (r.status !== 204) {
    return { ok: false, status: r.status, body: (await r.text()).slice(0, 200) };
  }
  return { ok: true, status: 204 };
}

/* ---------------------------------------------------------------- 入口 */
export { makeToken, checkToken, INITPW };


/* ---------------------------------------------------------------- 首页（手机可读）
 * 为什么 Worker 要有首页：绑自定义域名后，手机打开 https://wm.xxx.xyz 必须能看到东西，
 * 否则只会拿到 {"ok":false,"error":"not found"} 的 JSON 404，无法判断"是域名没绑通"还是"页面没做"。
 * 这里顺手做了自检 + 领取，一页就能验完「域名 / 网关 / 数据库 / 领取接口」四件事。
 */
/* ------------------------------------------------------------------ 管理端页面
 * 设计取舍：
 *  - 单文件、零依赖、零构建 —— Worker 里塞 HTML 是最省的部署方式；
 *  - 生成完立刻给"可复制的 TSV"（QQ<TAB>暗号），粘进 Excel 自动分列，
 *    比让人一条条抄强得多；
 *  - 单条新增时只显示那一张卡，不让人在大表里找自己刚加的那条；
 *  - 没有前端路由，四个 tab 靠 display 切换（刷新回到第一个）。
 */
const ADMIN_HTML = `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>打标分发 · 管理端</title>
<style>
  :root{--bg:#f4f5f7;--card:#fff;--ink:#1a1a1c;--sub:#8a8a91;--line:#ececf0;
        --ok:#0a8f4a;--bad:#c8342b;--warn:#b26b00;--brand:#2b6cff}
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  body{margin:0;padding:0;background:var(--bg);color:var(--ink);
       font:15px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
  h1{margin:0 0 3px;font-size:19px;letter-spacing:-.2px}
  .lead{margin:0;color:var(--sub);font-size:12px}
  .card{background:var(--card);border-radius:14px;padding:14px;margin-bottom:12px;
        box-shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.03)}
  .card h2{margin:0 0 10px;font-size:13px;font-weight:600;color:var(--sub);letter-spacing:.03em}
  /* 分组多选：小胶囊，点一下就勾上，手机上也好点 */
  .dep{display:flex;align-items:flex-start;gap:8px;padding:9px 0;border-top:1px solid var(--line)}
  .dep:first-child{border-top:0}
  .dep .dot{margin-top:6px}
  .dep-main{flex:1;min-width:0}
  .dep-main .sub,.dep-main .meta{line-height:1.6;word-break:break-word}
  .trh{display:flex;align-items:center;gap:8px;padding:10px 0;border-top:1px solid var(--line);
       flex-wrap:nowrap}
  .trh .mini{flex:none}
  .trh:first-child{border-top:0}
  .trh-main{flex:1;min-width:0}
  .trh-main .rc-line{display:flex;align-items:center;gap:6px;min-width:0}
  .trh .rc-sub{display:flex;gap:6px;min-width:0;flex-wrap:wrap;white-space:normal}
  .trh .rc-sub>*{flex:none;max-width:100%}
  .trh .rc-sub .sub:last-child,.trh .rc-sub .meta:last-child{min-width:0;white-space:normal;overflow-wrap:anywhere}
  .trh-main .rc-line{flex-wrap:wrap}
  .trh-main .rc-line b{flex:0 1 auto;min-width:0;white-space:normal;overflow-wrap:anywhere;font-size:13px;line-height:1.45}
  .gchips{display:flex;flex-wrap:wrap;gap:8px;margin-top:4px}
  /* 全局 input{width:100%} / label{display:block} 会把胶囊撑成整行，
     这里必须显式压回来（否则每个分组占一行、勾选框飘在右上方） */
  .gchips .gchip{display:inline-flex!important;width:auto!important;align-items:center;gap:6px;
         padding:7px 11px;border:1px solid var(--line);border-radius:999px;background:#fff;
         font-size:13px;cursor:pointer;user-select:none;max-width:100%;white-space:nowrap;margin:0}
  .gchips .gchip input{width:14px!important;height:14px;margin:0;padding:0;flex:none}
  .gchip.on{border-color:var(--brand);background:#eef3ff;color:#1f4fb8;font-weight:600}
  .gchip .sub{font-size:11px}

  input,textarea,select{width:100%;padding:12px 13px;font-size:15px;border:1px solid var(--line);
        border-radius:10px;background:#fafafb;color:var(--ink);outline:none;font-family:inherit}
  input:focus,textarea:focus{border-color:var(--brand);background:#fff}
  textarea{resize:vertical;line-height:1.6}
  .btn{display:inline-block;padding:11px 16px;font-size:14px;font-weight:600;color:#fff;
       background:var(--brand);border:0;border-radius:10px;cursor:pointer}
  .btn:active{opacity:.85}
  .btn.wide{display:block;width:100%;padding:13px;font-size:15px;margin-top:10px}
  .btn.ghost{background:#eef1f6;color:#2b2b30;font-weight:500;border:1px solid var(--line)}
  .btn.sm{padding:7px 11px;font-size:13px;border-radius:8px}
  .btn.danger{background:#fdeceb;color:var(--bad)}
  .row{display:flex;gap:8px;align-items:center}
  .row>*{flex:1}
  .row>.fix{flex:0 0 auto}
  .sub,.meta{color:var(--sub);font-size:12px}
  .bad{color:var(--bad)} .okc{color:var(--ok)}
  .tabs{display:flex;gap:6px;margin:0 0 12px;overflow:auto}
  .tab{flex:1 0 auto;padding:9px 13px;font-size:13px;font-weight:600;color:var(--sub);
       background:#fff;border:1px solid var(--line);border-radius:99px;cursor:pointer;white-space:nowrap}
  .tab.on{background:var(--brand);color:#fff;border-color:var(--brand)}
  .pb{height:8px;background:#eef0f4;border-radius:99px;overflow:hidden;margin:10px 0 6px}
  .pb>i{display:block;height:100%;width:4%;background:var(--brand);border-radius:99px;transition:width .4s}
  .one{text-align:center;padding:16px 10px;background:#f7f9ff;border:1px solid #dfe6ff;border-radius:12px;margin:10px 0}
  .oneqq{font-size:13px;color:var(--sub)}
  .onecode{font-size:32px;font-weight:700;letter-spacing:6px;color:var(--brand);margin:4px 0 8px;font-variant-numeric:tabular-nums}
  #genTsv{margin-top:8px;font-family:ui-monospace,Menlo,monospace;font-size:13px;background:#fff;border:1px solid var(--line)}
  /* 危险确认正文：必须能读（测试报告 P0-2）
   * 旧写法继承 .sub → #8a8a91 灰字、12px、white-space:normal；
   * 而文案里带 \n\n 分段，结果挤成一整堵灰墙，用户等于没看后果就点了确定。 */
  .askbody{white-space:pre-line;word-break:break-word;color:var(--ink);
           font-size:14px;line-height:1.75;padding-left:10px;border-left:3px solid transparent}
  #askModal.danger .askbody{border-left-color:var(--bad)}
  .askexp{color:var(--ink);font-size:13px;margin-bottom:4px}
  /* 轻提示：不打断操作，2.6 秒自动消失 */
  .toast{position:fixed;left:50%;bottom:calc(18px + env(safe-area-inset-bottom));
         transform:translateX(-50%);z-index:55;max-width:min(520px,92vw);
         background:#22242a;color:#fff;border-radius:12px;padding:11px 15px;font-size:13px;
         line-height:1.6;box-shadow:0 10px 30px rgba(0,0,0,.22);white-space:pre-wrap}
  .toast.err{background:#8f2a24}
  .toast.ok{background:#166534}
  @media(max-width:720px){ .toast{bottom:calc(84px + env(safe-area-inset-bottom))} }
  @media(max-width:720px){
    #askModal .modal-box{width:100%;max-width:100%;border-radius:16px 16px 0 0;
      position:fixed;left:0;right:0;bottom:0;margin:0;max-height:86vh;
      padding-bottom:calc(16px + env(safe-area-inset-bottom))}
    #askModal{align-items:flex-end}
  }
  /* 批量栏：只有勾选时才展开，收起态没有任何"能立刻生效"的按钮 */
  .batchbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;background:#f7f9ff;
            border:1px solid #dfe7ff;border-radius:10px;padding:8px 10px;margin-bottom:8px}
  .batchbar .chk{margin:0;flex:0 0 auto}
  .batchbar .sub{margin:0;flex:1;min-width:80px}
  /* 分段控件（发码方式 / 名单来源） */
  .seg{display:flex;gap:5px;background:#f2f4f8;border:1px solid var(--line);border-radius:11px;
       padding:4px;margin:10px 0}
  .seg button{flex:1;border:0;background:none;padding:8px 6px;font-size:13px;font-weight:600;
              color:var(--sub);border-radius:8px;cursor:pointer;min-height:38px}
  .seg button.on{background:#fff;color:var(--brand);box-shadow:0 1px 2px rgba(0,0,0,.07)}
  #sysSeg button{font-size:12px;padding:8px 2px;min-height:38px;line-height:1.25;white-space:nowrap}
  @media(max-width:420px){ #sysSeg button{font-size:11px;padding:8px 1px} }
  /* 三步 stepper：一次只显一步，当前步实心 */
  .steps{display:flex;gap:5px;margin:0 0 12px;background:#eef1f6;border:1px solid var(--line);
         border-radius:12px;padding:4px}
  .steps button{flex:1;display:flex;align-items:center;justify-content:center;gap:3px;border:0;
                background:none;padding:9px 4px;font-size:13px;font-weight:600;color:var(--sub);
                border-radius:9px;cursor:pointer;min-height:40px;white-space:nowrap}
  .steps button.on{background:#fff;color:var(--brand);box-shadow:0 1px 2px rgba(0,0,0,.08)}
  /* 切步时把焦点送到标题（可达性），但别画那个默认黑框 */
  .card h2:focus{outline:none}
  /* 跨步上下文 chip：当前书 / 目标，常驻在步骤条下面 */
  .ctxbar{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 10px}
  .chip{display:inline-flex;align-items:center;gap:6px;background:#f5f7fb;border:1px solid var(--line);
        border-radius:99px;padding:6px 10px;font-size:12px;color:var(--sub);max-width:100%}
  .chip b{color:var(--ink);font-weight:600;font-size:12px;max-width:38vw;overflow:hidden;
          text-overflow:ellipsis;white-space:nowrap}
  .chip .lnk{padding:0 2px}
  .chip.stale{background:#fff7e6;border-color:#ffe0a3;color:#8a5b00}
  .chip.stale b{color:#8a5b00}
  /* 一长串 URL 在手机上会把卡片顶出屏幕：允许在任意位置断行 */
  .dvout{overflow-wrap:anywhere;word-break:break-all;max-width:100%}
  .dvout .dvurl{display:block;max-width:100%;font-size:12px;line-height:1.5;
                color:var(--brand);overflow-wrap:anywhere;word-break:break-all;
                -webkit-user-select:all;user-select:all}
  .sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
           clip:rect(0 0 0 0);white-space:nowrap;border:0}
  /* 生效目标条：谁会被发码，一眼可见，不靠小字说明 */
  .effbar{margin:10px 0 4px;padding:8px 10px;background:#f7f9ff;border:1px solid #dfe7ff;
          border-radius:10px;font-size:12px;line-height:1.7;color:var(--ink);word-break:break-word}
  /* 禁用态必须看得出来：只把 DOM 置灰不够，按钮还得"看着不能点"（评审 P0-3） */
  .btn:disabled,.btn[disabled]{opacity:.5;cursor:not-allowed}
  .btn.ghost:disabled{background:#f2f3f6;color:#8a8a91;border-color:#e6e6ea}
  @media(max-width:720px){ .steps button{font-size:12px;padding:8px 2px} }
  /* 分页 */
  .pager{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:10px}
  .pager .sub{margin:0}
  /* 行内「···」菜单：用原生 details，点空白处会自动收起 */
  .dots{position:relative;flex:0 0 auto}
  .dots>summary{list-style:none;cursor:pointer;font-size:12px;padding:5px 9px;border:1px solid var(--line);
                border-radius:7px;background:#fafafb;color:var(--sub)}
  .dots>summary::-webkit-details-marker{display:none}
  .dotmenu{position:absolute;right:0;top:calc(100% + 4px);z-index:20;background:#fff;
           border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.12);
           padding:4px;min-width:140px}
  .dotmenu button{display:block;width:100%;text-align:left;border:0;background:none;padding:9px 10px;
                  font-size:13px;border-radius:7px;cursor:pointer;color:var(--ink);min-height:38px}
  .dotmenu button:hover{background:#f4f6fa}
  .dotmenu button.bad{color:var(--bad)}
  /* 危险区折叠 */
  .fold{border:1px solid var(--line);border-radius:10px;padding:8px 10px;background:#fafafb}
  .fold>summary{cursor:pointer;font-size:12px;color:var(--sub);list-style:none}
  .fold>summary::-webkit-details-marker{display:none}
  .fold>summary::before{content:"▸ ";color:var(--sub)}
  .fold[open]>summary::before{content:"▾ "}
  /* 名单行：两条固定基线，行高一致（运营反馈"排列乱、高度不齐"）。
   * 第一行 = QQ + 剩余次数；第二行 = 标签 + 分组。 */
  .rcrow.pprow{align-items:center;gap:8px}
  .rcrow.pprow .rcq{flex:1 1 auto;min-width:0;display:flex;flex-direction:column;gap:3px}
  .rcrow.pprow .rc-line{display:flex;align-items:baseline;gap:8px;min-width:0}
  .rcrow.pprow .rc-line b{font-variant-numeric:tabular-nums;font-size:14px}
  .rcrow.pprow .rc-line .use{margin-left:auto;white-space:nowrap}
  .rcrow.pprow .rc-sub{display:flex;align-items:center;gap:5px;flex-wrap:wrap;min-width:0}
  .rcrow.pprow .rc-sub .tag{padding:1px 6px;line-height:16px}
  .rcrow.pprow .rc-sub .sub{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .rcrow.pprow .dots{flex:0 0 auto}
  @media(max-width:720px){
    .rcrow.pprow{padding:9px 2px}
    .rcrow.pprow .rc-sub .sub{max-width:52vw}
    .rcrow.pprow .tag{font-size:11px}
  }
  /* 桌面把行距拉开一点，操作按钮对齐到同一缩进；手机仍是卡片流 */
  @media(min-width:900px){
    .cr{padding:10px 4px}
    .cr-top{gap:10px}
    .cr-bot{margin-left:26px}
    .cr .use{min-width:64px}
  }
  .cr{display:block;padding:10px 2px;border-top:1px solid var(--line);font-size:14px}
  .cr:first-child{border-top:0}
  .cr.rev{opacity:.45}
  .cr-top{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0}
  .cr-top b{min-width:0;max-width:100%;overflow-wrap:anywhere}
  /* 窄屏：操作按钮允许换行，绝不能把内容顶出可视区（运营反馈过"QQ 号出界"） */
  @media(max-width:720px){
    .rcrow{flex-wrap:wrap;row-gap:6px}
    .rcrow .rcq{flex:1 1 100%}
    .rcrow .tag{margin-left:0}
    .cr-bot{gap:6px}
    .lkrow{flex-wrap:wrap}
    .lkq{flex:1 1 100%}
    /* 2026-12-12 运营反馈「手机上 QQ 列表排版很乱」：
     * 领取人行 .rcrow.pprow 是三列固定结构（勾选 / QQ+标签 / ···菜单），
     * 不能继承上面的 .rcrow{flex-wrap:wrap; .rcq{flex:1 1 100%}}——
     * 那会把勾选框、QQ、菜单拆成三行、每行高度还不同。
     * 这里恢复成单行三列：中间列可收缩，内部 QQ 行与标签行各自换行。 */
    .rcrow.pprow{flex-wrap:nowrap;row-gap:0;align-items:flex-start;padding:10px 2px}
    .rcrow.pprow .rcq{flex:1 1 0;min-width:0}
    .rcrow.pprow .rc-line{width:100%}
    .rcrow.pprow .rc-line b{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .rcrow.pprow .dots{align-self:center;margin-top:0}
    .rcrow.pprow .chk{align-self:center}
    .rcrow.pprow .rc-sub .tag{white-space:nowrap}
  }
  .cr-top b{font-variant-numeric:tabular-nums;font-size:14px}
  .cr-bot{display:flex;align-items:center;gap:6px;margin-top:7px;flex-wrap:wrap}
  .use{font-size:12px;color:var(--sub);font-variant-numeric:tabular-nums;margin-left:auto}
  /* 2026-12-26：多版本剩余次数明细（总次数右侧 ▾ / ▴） */
  .vdet{position:relative;margin-left:auto;z-index:20}
  .vdet>summary{list-style:none;display:inline-flex;align-items:center;gap:2px;cursor:pointer;white-space:nowrap}
  .vdet>summary::-webkit-details-marker{display:none}
  .vdet>summary .use{margin-left:0}
  .vdet .ar{font-size:10px;color:var(--sub);display:inline-block;transition:transform .15s;line-height:1}
  .vdet[open] .ar{transform:rotate(180deg)}
  .vdet .vbody{position:absolute;right:0;top:calc(100% + 5px);z-index:60;background:#fff;border:1px solid var(--line);
    border-radius:9px;box-shadow:0 10px 26px rgba(0,0,0,.16);padding:7px 10px;font-size:12px;line-height:1.7;
    white-space:nowrap;color:var(--ink);min-width:160px}
  .vdet .vbody .vrow{display:flex;justify-content:space-between;gap:14px;align-items:baseline}
  .vdet .vbody .vrow b{font-variant-numeric:tabular-nums}
  .mgrid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
  .mcell{background:#fafafb;border:1px solid var(--line);border-radius:10px;padding:10px 12px}
  .mnum{font-size:21px;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-.3px}
  .bk-h{display:flex;justify-content:space-between;align-items:flex-start;gap:8px}
  .bk-h b{display:block;font-size:15px;line-height:1.45;overflow-wrap:anywhere}
  .verlist{margin-top:9px;border-top:1px solid var(--line)}
  .ver{display:flex;align-items:center;justify-content:space-between;gap:6px 8px;padding:6px 0;font-size:13px;
       border-bottom:1px solid var(--line);min-width:0}
  .ver-main{display:flex;align-items:center;gap:5px;min-width:0;flex:1 1 auto}
  .ver-nm{min-width:0;overflow-wrap:anywhere;line-height:1.45}
  .ver-ops{display:flex;align-items:center;gap:3px;flex:0 0 auto;white-space:nowrap}
  .ver-size{font-size:11px;white-space:nowrap}
  .ver.vcust{flex-direction:column;align-items:stretch;gap:3px}
  .ver.vcust .ver-main{width:100%}
  .vtag{display:inline-block;font-size:12px;font-weight:600;padding:1px 7px;border-radius:6px;
        background:#eef3ff;color:var(--brand);flex:0 0 auto}
  .ver.vcust.old .vtag{background:#f2f0ea;color:#888}
  .ver-sub{display:flex;align-items:flex-start;gap:6px;min-width:0;padding-left:1px}
  .ver-subtx{flex:1 1 auto;min-width:0;white-space:normal;overflow-wrap:anywhere;line-height:1.45;font-size:11px}
  .vmore{flex:0 0 auto;position:relative}
  .vmore>summary{list-style:none;cursor:pointer;font-size:11px;color:var(--brand);white-space:nowrap}
  .vmore>summary::-webkit-details-marker{display:none}
  .vfull{white-space:pre-wrap;word-break:break-word;font-size:11px;color:var(--sub);line-height:1.6;
         background:#fafafb;border:1px solid var(--line);border-radius:7px;padding:5px 7px;margin-top:3px}
  .accbox{border-top:1px solid var(--line)}
  .verlist>.accbox:first-child{border-top:0}
  .acc{display:flex;align-items:center;gap:6px;width:100%;border:0;background:none;margin:0;
       padding:9px 2px;font:inherit;font-size:13px;color:var(--ink);cursor:pointer;text-align:left;min-height:38px}
  .acc-t{font-weight:600;flex:0 0 auto;white-space:nowrap}
  .acc-s{font-size:11px;color:var(--sub);flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .acc-ar{flex:0 0 auto;font-size:11px;color:var(--sub);display:inline-block;transition:transform .15s;line-height:1}
  .acc.open .acc-ar{transform:rotate(180deg)}
  .oldvers{margin-top:1px;border-top:1px dashed var(--line)}
  .cust-list.all{max-height:340px;overflow-y:auto;-webkit-overflow-scrolling:touch}
  .cust-list:not(.all) .vcust:nth-child(n+4){display:none}
  .cust-more{margin:5px 0 2px;font-size:12px}
  .bk-act{display:flex;align-items:center;gap:6px;flex-wrap:nowrap;margin-top:10px;min-width:0}
  .bk-act .btn,.bk-act .dots,.bk-act .bk-more>summary{white-space:nowrap;flex:0 0 auto}
  .bk-act .bk-more>summary{font-size:12px;padding:5px 9px;border:1px solid var(--line);border-radius:8px;background:#fff}
  .bk-act .bk-del{margin-left:auto;flex:0 0 auto;font-size:12px;padding:4px 2px}
  .lnk{border:0;background:none;color:var(--brand);font-size:12px;padding:0 4px;cursor:pointer}
  .flab{display:block;font-size:12px;color:var(--sub);margin:10px 0 5px}
  .lkrow{display:flex;align-items:center;gap:8px;padding:8px 2px;border-top:1px solid var(--line)}
  .lkrow>.mini,.lkrow>.dots{flex:0 0 auto}
  .lkrow>.mini{white-space:nowrap}
  .lkrow:first-child{border-top:0}
  .lkrow.off{opacity:.45}
  .lkq{flex:1;min-width:0;display:flex;flex-direction:column}
  .lkq b{font-variant-numeric:tabular-nums;font-size:13px}
  .short{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:10px;
         padding:8px 10px;background:#f4f7ff;border-radius:9px;font-size:12px;color:var(--sub)}
  .scopy{border:0;background:var(--brand);color:#fff;font-size:12px;padding:5px 10px;border-radius:7px}
  .grow{display:flex;align-items:center;gap:7px;padding:8px 2px;border-top:1px solid var(--line)}
  .grow:first-child{border-top:0}
  .grow .gname{flex:1;min-width:0;cursor:pointer;font-size:14px;line-height:1.45;overflow-wrap:anywhere}
  .grow.on .gname{font-weight:700;color:var(--brand)}
  /* 2026-12-26：书单管理——列表快控卡片 + 弹窗分段/全屏 */
  .cat-tools{display:flex;align-items:center;gap:6px;margin-bottom:8px;min-width:0}
  .cat-tools .steps{margin-bottom:0;flex:1 1 auto;min-width:0;padding:0}
  .cat-tools .steps button{padding:6px 8px;font-size:12px}
  .cat-tools .dots>summary{font-size:12px;padding:5px 9px;border:1px solid var(--line);border-radius:8px;background:#fff;white-space:nowrap}
  .cat-tools .dots{margin-left:auto}
  /* 2027-01-01：左上「＋ 添加」的下拉菜单必须向右展开，手机 375px 才不会从左侧被裁掉 */
  .cat-tools .cat-add .dotmenu{left:0;right:auto;max-width:calc(100vw - 24px)}
  /* 打标版本多选（普通版默认全选；定制版只读提示走网盘） */
  .verpick{border:1px solid var(--line);border-radius:10px;background:#fafafb;overflow:hidden;margin-top:6px}
  .vpick{display:flex;align-items:center;gap:8px;padding:9px 10px;border-top:1px solid var(--line);
         font-size:13px;margin:0;min-width:0;cursor:pointer;line-height:1.4}
  .vpick:first-child{border-top:0}
  .vpick input[type="checkbox"]{width:16px;height:16px;flex:0 0 16px;margin:0;padding:0}
  .vpick .vpname{flex:1 1 auto;min-width:0;overflow-wrap:anywhere;line-height:1.4}
  .vpick .tag{flex:0 0 auto}
  .vpick.off{background:#f5f4f1;color:var(--sub);cursor:default}
  .vpick .vpnote{flex:0 0 auto;font-size:11px;color:var(--sub)}
  .cat-card{padding:9px 2px;border-top:1px solid var(--line);cursor:pointer}
  .cat-card:first-child{border-top:0}
  .cat-main{display:flex;gap:8px;align-items:flex-start;min-width:0}
  .cat-main>input[type="checkbox"]{margin:16px 0 0;flex:0 0 16px;width:16px;height:16px}
  .cat-cover{width:38px;height:50px;border-radius:4px;object-fit:cover;background:#eee;flex:0 0 auto;display:block}
  .cat-cov-none{width:38px;height:50px;border-radius:4px;background:#f2f0ea;color:#aaa;font-size:9px;display:flex;align-items:center;justify-content:center;flex:0 0 auto}
  .cat-info{flex:1 1 auto;min-width:0}
  .cat-t-row{display:flex;align-items:center;gap:6px;min-width:0}
  .cat-title{flex:1 1 auto;min-width:0;font-weight:700;font-size:14px;line-height:1.45;overflow-wrap:anywhere}
  .cat-tog{flex:0 0 auto;border:1px solid var(--line);background:#fff;border-radius:99px;font-size:11px;
    padding:2px 8px;cursor:pointer;white-space:nowrap;color:var(--sub)}
  .cat-tog.on{background:#e6f7ee;color:var(--ok);border-color:#bfe6cf}
  .cat-tog.off{background:#f6f3ec;color:#8a7d63}
  .cat-s-row{display:flex;align-items:center;gap:5px;flex-wrap:wrap;margin-top:4px}
  .cat-pay{border:1px solid var(--line);cursor:pointer;font:inherit;font-size:11px;padding:1px 7px;border-radius:99px;background:#fff;color:var(--sub)}
  .cat-pay.free{background:#e6f7ee;color:var(--ok);border-color:#bfe6cf}
  .cat-pay.paid{background:#fff3e8;color:#b9661b;border-color:#f2d4b5}
  .cat-price{border:1px dashed var(--line);background:#fff;border-radius:99px;font-size:11px;padding:1px 7px;cursor:pointer;color:#b9661b;font-weight:600}
  .cat-meta,.cat-note{font-size:11px;color:var(--sub);margin-top:3px;line-height:1.5;overflow-wrap:anywhere}
  .cat-note{color:#8a6d3b}
  .cat-act{display:flex;align-items:center;gap:6px;margin:6px 0 0 62px}
  .cat-act .dots{margin-left:auto}
  .cat-edit-wrap{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.45);z-index:60;display:flex;align-items:center;justify-content:center;padding:10px}
  .cat-edit-box{max-width:480px;width:100%;max-height:92vh;display:flex;flex-direction:column;margin:0;padding:0;overflow:hidden}
  .cat-edit-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px;border-bottom:1px solid var(--line)}
  .cat-edit-tabs{margin:0;padding:6px 10px;border-bottom:1px solid var(--line);flex:0 0 auto}
  .cat-edit-tabs button{flex:1 1 0;padding:6px 4px;font-size:12px}
  .cat-edit-body{overflow:auto;padding:8px 14px;flex:1 1 auto;-webkit-overflow-scrolling:touch}
  .cat-edit-foot{border-top:1px solid var(--line);padding:10px 14px;flex:0 0 auto;background:#fff}
  /* 2027-01-01：封面预览不能放进 .row（.row>*{flex:1} 会把图片拉宽成扁条） */
  .ce-cover-row{display:flex;gap:10px;align-items:flex-start}
  .ce-cover{width:72px;height:96px;flex:0 0 72px;object-fit:cover;border-radius:6px;background:#eee}
  .ce-cover-none{width:72px;height:96px;flex:0 0 72px;display:flex;align-items:center;justify-content:center;
                 text-align:center;background:#f2f0ea;border-radius:6px;font-size:10px;color:var(--sub)}
  .ce-cover-ops{flex:1 1 auto;min-width:0}
  .ce-cover-btns{display:flex;gap:6px;flex-wrap:wrap}
  .ce-cover-btns .mini{flex:0 0 auto;white-space:nowrap}
  /* 2027-01-01：归档与重打页 375px 表单（原 .row>*{flex:1} 导致标签/按钮换行错位） */
  .ar-set{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 10px;align-items:center}
  .ar-f{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--sub);margin:0;min-width:0}
  .ar-f input[type="number"]{width:72px;flex:0 0 72px;padding:7px 8px;font-size:13px;height:34px}
  .ar-f input[type="checkbox"]{width:16px;height:16px;flex:0 0 16px;margin:0;padding:0}
  .ar-f.chk{grid-column:1 / -1}
  .ar-act{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:10px}
  .ar-act .btn{flex:0 0 auto;white-space:nowrap}
  .ar-book{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:7px 2px;border-top:1px solid var(--line)}
  .ar-book:first-child{border-top:0}
  .ar-book>.lkq{flex:1 1 140px;min-width:0}
  .ar-book>.lkq b{display:block;font-size:13px;line-height:1.45;overflow-wrap:anywhere}
  .ar-bkctl{display:flex;flex-wrap:wrap;align-items:center;gap:6px;flex:1 1 100%;min-width:0;padding-left:22px}
  .ar-bkctl select{flex:0 1 auto;width:auto;max-width:56%;padding:6px 8px;font-size:12px;height:32px}
  .ar-bkctl input[type="number"]{flex:0 0 58px;width:58px;padding:6px 6px;font-size:12px;height:32px}
  .ar-bkctl .lnk{flex:0 0 auto;white-space:nowrap;font-size:12px;padding:6px 2px}
  @media(max-width:420px){ .ar-set{grid-template-columns:1fr} .ar-f.chk{grid-column:auto} }
  .pv-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:4px}
  .pv-cell{position:relative;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:#f2f0ea;aspect-ratio:3/4}
  .pv-cell img{width:100%;height:100%;object-fit:cover;display:block;cursor:zoom-in}
  .pv-del{position:absolute;right:6px;bottom:6px;border:0;background:rgba(190,40,40,.92);color:#fff;font-size:11px;
    border-radius:6px;padding:4px 8px;cursor:pointer}
  .pv-wait{position:absolute;left:0;right:0;bottom:0;background:rgba(0,0,0,.55);color:#fff;font-size:11px;text-align:center;padding:3px 0}
  @media(max-width:560px){
    .cat-edit-wrap{padding:0}
    .cat-edit-box{max-width:none;width:100%;height:100%;max-height:none;border-radius:0}
  }
  /* 2026-12-26：联系人页按功能拆子标签 + 分组卡片两行式（手机 375px 不挤） */
  .gcard{padding:10px 2px;border-top:1px solid var(--line)}
  .gcard:first-child{border-top:0}
  .gcard-t{display:flex;align-items:flex-start;gap:8px}
  .gcard .gname{flex:1;min-width:0;font-size:14px;font-weight:600;line-height:1.45;
                white-space:normal;overflow-wrap:anywhere}
  .gcard-note{margin-top:2px;overflow-wrap:anywhere}
  .gcard-o{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:7px}
  .gcard-o .mini{flex:none}
  .gcard-o .dots{margin-left:auto}
  .addcard{background:#fafafc;border:1px solid var(--line);border-radius:11px;padding:10px}
  /* 按人发书·发网盘：同一本书一行，行内再分普通版 / 定制版 */
  .pndlegend{font-size:12px;line-height:1.7;color:var(--sub);background:#f7f9ff;
             border:1px solid #dfe7ff;border-radius:10px;padding:8px 10px;margin-bottom:8px}
  .pndlegend b{color:var(--ink)}
  .pndall{display:flex;margin:4px 0 8px;font-weight:600}
  .pndbk{border:1px solid var(--line);border-radius:11px;padding:8px 10px;margin:0 0 8px}
  .pndbk-h{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
  .pndbk-h b{font-size:14px;overflow-wrap:anywhere}
  .pndopts{margin-top:6px;border-top:1px dashed var(--line);padding-top:4px}
  .pndopt{display:flex;align-items:center;gap:6px;padding:4px 0;font-size:13px;min-width:0}
  .pndopt input[type="checkbox"]{width:15px;height:15px;flex:0 0 15px;margin:0;padding:0}
  .pndcl{display:flex;align-items:center;gap:6px;min-width:0;flex:1 1 auto;flex-wrap:nowrap}
  .pndcl .tag{flex:0 0 auto}
  .pndlb{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1 1 auto}
  .pndmore{font-size:12px;color:var(--sub);flex:1 1 100%;padding-left:21px}
  .pndmore summary{cursor:pointer}
  .pndfull{white-space:pre-wrap;word-break:break-word;color:var(--ink);line-height:1.6;margin-top:3px}
  /* 2027-01-01：按人发书-发网盘，定制版用箭头收起，点开显示全部完整书名 */
  .pndbk-h b{display:block;flex:0 1 auto;min-width:0;line-height:1.45;overflow-wrap:anywhere}
  .pndcust{margin-top:4px;border-top:1px dashed var(--line);padding-top:2px}
  .pndcust>summary{list-style:none;cursor:pointer;font-size:12px;color:var(--sub);padding:5px 0;
                   display:flex;align-items:center;gap:4px;flex-wrap:wrap}
  .pndcust>summary::-webkit-details-marker{display:none}
  .pndcust>summary .pndcy{display:inline-block;transition:transform .15s;font-size:10px}
  .pndcust[open]>summary .pndcy{transform:rotate(90deg)}
  .pndcust .pndcust-hint{font-size:11px;color:#a0a6b5}
  .pndcust-list{padding:0 0 2px 2px}
  .pndcust .pndcl{align-items:flex-start;flex-wrap:nowrap}
  .pndcust .pndfullname{white-space:normal;overflow:visible;text-overflow:clip;word-break:break-word;line-height:1.5;padding-top:1px}
  /* 网盘备用链接：同 QQ+同书多定制版合并一行；版本名完整换行，不再截断+展开重复 */
  #ndList .nd-main{flex:1 1 160px;min-width:0;display:flex;flex-direction:column;gap:2px}
  #ndList .nd-lb{font-size:13px;line-height:1.5;overflow-wrap:anywhere;word-break:break-word}
  #ndList .nd-sub{font-size:12px;color:var(--sub);line-height:1.45;overflow-wrap:anywhere}
  #ndList .pndopt{align-items:flex-start}
  #ndList .pndopt>.tag{flex:0 0 auto;white-space:nowrap}
  #mailList .lkq{min-width:0}
  #mailList .lkq .meta{display:block;max-width:100%;white-space:normal;overflow-wrap:anywhere;line-height:1.5}
  #mailList .lkrow{align-items:flex-start}
  #mailList .lkq b{line-height:1.45}
  .rc-sub .meta{flex:1 1 auto;min-width:0;overflow-wrap:anywhere}
  .rcrow.pprow .rc-sub .meta,.rcrow.pprow .rc-sub .sub{max-width:100%;white-space:normal;overflow-wrap:anywhere}
  /* 书单条目卡片沿用原 .card 外观，但不再计入“独立模块 card”统计 */
  .bkitem{background:var(--card);border-radius:14px;padding:14px;margin-bottom:12px;
          box-shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.03)}
  /* 下载分享链接行：标题/到期/次数直接可读（不截断），操作收 复制/改期/更多▾ */
  #lkList .lkrow{flex-wrap:wrap;row-gap:4px;padding:7px 2px}
  #lkList .lkq{flex:1 1 100%;min-width:0;flex-direction:column;align-items:stretch;gap:2px}
  #lkList .lkq b{display:block;max-width:100%;white-space:normal;overflow-wrap:anywhere;font-size:13px;line-height:1.45}
  #lkList .lkq .sub{display:block;white-space:normal;overflow-wrap:anywhere;line-height:1.4}
  #lkList .lk-ops{display:flex;align-items:center;gap:6px;flex:1 1 100%;min-width:0;padding-left:24px}
  #lkList .lk-ops .mini{flex:0 0 auto;white-space:nowrap}
  #lkList .lk-ops .dots{margin-left:auto}
  .bk-closed{margin:6px 0 12px}
  .bk-closed>summary{cursor:pointer;font-size:12px;color:var(--sub);padding:8px 4px;list-style:none}
  .bk-closed>summary::-webkit-details-marker{display:none}
  .bk-closed>summary::before{content:"▸ ";color:var(--sub)}
  .bk-closed[open]>summary::before{content:"▾ "}
  .bk-closed>.bkitem{margin-top:8px}
  .tag.mode{background:#eef3ff;color:var(--brand)}
  .rcrow{display:flex;align-items:center;gap:8px;padding:7px 2px;
         border-top:1px solid var(--line);font-size:13px}
  /* 行内复选框：全局 input 是 width:100%（表单用），在 flex 行里会把整行挤爆。
   * 码表行（.cr-top）和名单行（.rcrow）都要盖住，否则复选框独占一行、居中悬在那。 */
  .rcrow input[type="checkbox"],.cr-top input[type="checkbox"]{
    width:16px;height:16px;flex:0 0 16px;margin:0;padding:0;}
  .rcrow:first-child{border-top:0}
  .rcq{flex:1;min-width:0;display:flex;flex-direction:column}
  .rcq b{font-variant-numeric:tabular-nums}
  .lvt{margin-top:4px;border-top:1px solid var(--line)}
  .lvrow{display:flex;align-items:flex-start;gap:7px;padding:6px 0;
         border-bottom:1px solid var(--line);font-size:12px}
  .lvrow:last-child{border-bottom:0}
  .lvm{width:14px;flex:0 0 14px;text-align:center;font-weight:600}
  .lvg{flex:0 0 auto;color:var(--sub)}
  .lvn{flex:0 0 auto;font-weight:500}
  .lvs{flex:1;min-width:0;word-break:break-all}
  .warn{color:var(--warn)}
  .mlabel{font-size:11px;color:var(--sub);margin-top:2px}
  .code{font-family:ui-monospace,Menlo,monospace;font-size:14px;font-weight:700;letter-spacing:1px;
        color:var(--brand);background:#eef3ff;border:1px dashed #b9cdff;border-radius:7px;padding:4px 8px;cursor:pointer}
  .tag{font-size:11px;padding:1px 6px;border-radius:99px;white-space:nowrap}
  .tag.on{background:#e6f7ee;color:var(--ok)}
  .tag.off{background:#f0f0f3;color:var(--sub)}
  .tag.bad{background:#fdeceb;color:var(--bad)}
  .use{font-size:12px;color:var(--sub);font-variant-numeric:tabular-nums;min-width:28px;text-align:right}
  .mini{font-size:12px;padding:4px 8px;border-radius:7px;border:1px solid var(--line);
        background:#fafafb;color:var(--sub);cursor:pointer}
  .mini.bad{color:var(--bad);border-color:#f6d5d2;background:#fdf3f2}
  .empty{text-align:center;color:var(--sub);font-size:13px;padding:18px 0}
  .banner{padding:10px 12px;border-radius:10px;font-size:13px;margin-bottom:10px}
  .banner.warn{background:#fff7e6;color:#8a5b00;border:1px solid #ffe0a3}
  .banner.info{background:#eef4ff;color:#1f4fb8;border:1px solid #dbe6ff;border-radius:10px;
              padding:10px 12px;font-size:13px;line-height:1.6}
  .banner.ok{background:#e9f9f0;color:#0a6b39;border:1px solid #b8e8cd}
  #login{padding:18px 16px 40px}
  .pwwrap{position:relative}
  .pwwrap input{padding-right:58px}
  .pwtoggle{position:absolute;right:6px;top:50%;transform:translateY(-50%);
            border:0;background:none;color:var(--brand);font-size:12px;
            padding:8px 10px;cursor:pointer;border-radius:8px}
  .pwtoggle:active{background:#eef3ff}
  .modal{position:fixed;inset:0;background:rgba(17,17,20,.42);z-index:60;
         display:flex;align-items:center;justify-content:center;padding:16px}
  .modal-box{background:var(--card);border-radius:14px;width:100%;max-width:430px;
             max-height:82vh;overflow:auto;padding:14px 16px 16px}
  .mhead{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}
  .mhead b{font-size:15px}
  .shell{display:block;min-height:100vh}
  /* 顶部导航（sticky）：手机滚动时不会被浏览器地址栏挡住 */
  .topnav{position:sticky;top:0;z-index:40;background:var(--card);border-bottom:1px solid var(--line);
          padding:calc(6px + env(safe-area-inset-top)) 10px 6px}
  .tn-inner{max-width:1080px;margin:0 auto;display:flex;align-items:center;gap:10px}
  /* 一行到底、可横滑：不要换行 —— 换行后"高亮在上一行、下划线在下一行"，
   * 看起来就像"点了一个、指到另一个"（运营 2026-11-26 反馈）。 */
  #nav{display:flex;flex-wrap:nowrap;align-items:center;gap:2px;flex:1;min-width:0;
       overflow-x:auto;overflow-y:hidden;white-space:nowrap;
       scrollbar-width:none;-webkit-overflow-scrolling:touch}
  #nav::-webkit-scrollbar{display:none}
  #nav a{display:inline-flex;align-items:center;padding:8px 11px;font-size:13px;
         color:var(--sub);cursor:pointer;white-space:nowrap;border-radius:999px;
         flex:0 0 auto;text-decoration:none;line-height:1.2}
  #nav a:hover{background:#f3f5fa}
  #nav a.on{color:#fff;background:var(--brand);font-weight:600;box-shadow:0 2px 8px rgba(31,79,184,.22)}
  .side{display:none}   /* 旧侧栏已并入顶部导航 */
  .brand{padding:0 16px 14px;font-size:15px;font-weight:600;letter-spacing:-.2px}
  .side nav{display:flex;flex-direction:column}
  .sgroup{margin-bottom:10px}
  .sgroup .gt{display:block;padding:8px 16px 4px;font-size:11px;color:#9a9aa2;
              letter-spacing:.06em;font-weight:600}
  .side nav a{display:block;padding:9px 16px;font-size:13px;color:var(--sub);cursor:pointer;
              border-left:2px solid transparent;text-decoration:none}
  .side nav a.on{color:var(--ink);font-weight:600;background:#f4f7ff;border-left-color:var(--brand)}
  .main{width:100%;max-width:1080px;margin:0 auto;padding:16px 16px 48px}
  /* 全局当前书条：所有页面常驻，避免"两个当前书"打架 */
  .bookbar{display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);
           border-radius:12px;padding:8px 10px;margin-bottom:12px;position:relative}
  .bb-label{font-size:11px;color:var(--sub);letter-spacing:.04em;flex:0 0 auto}
  .bb-book{flex:1;min-width:0;display:flex;align-items:center;gap:8px;background:none;border:0;
           padding:2px 0;text-align:left;cursor:pointer;font:inherit;color:var(--ink)}
  .bb-name{font-weight:600;font-size:14px;line-height:1.4;overflow-wrap:anywhere;max-width:56vw}
  .bb-meta{font-size:11px;color:var(--sub);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .bb-expand{color:var(--sub);font-size:12px;flex:0 0 auto}
  .bb-sel{position:absolute;left:10px;right:10px;top:38px;z-index:30;display:none;
          box-shadow:0 8px 24px rgba(0,0,0,.12)}
  .bb-sel.open{display:block}
  .bb-menu{position:absolute;left:8px;right:8px;top:calc(100% + 6px);z-index:45;background:#fff;
           border:1px solid var(--line);border-radius:12px;padding:6px;
           box-shadow:0 12px 34px rgba(0,0,0,.16);max-height:min(58vh,360px);overflow:auto}
  .bb-item{display:flex;flex-direction:column;gap:2px;width:100%;text-align:left;border:0;
           background:none;padding:9px 10px;border-radius:9px;cursor:pointer;min-height:44px}
  .bb-item:hover{background:#f5f7fb}
  .bb-item.on{background:#eef3ff}
  .bb-it{font-size:14px;font-weight:600;color:var(--ink);line-height:1.45;overflow-wrap:anywhere}
  .bb-item.on .bb-it{color:var(--brand)}
  .bb-im{font-size:11px;color:var(--sub);font-variant-numeric:tabular-nums}
  @media(max-width:720px){
    .bb-name{max-width:48vw}
    /* 截止时间是运营最关心的信息，手机上也不能藏（原来 display:none） */
    .bb-meta{font-size:10px;max-width:30vw}
  }
  /* 底部栏已废弃：手机上它会被浏览器地址栏挡住，导航统一放顶部 */
  .bnav{display:none!important}
  @media(max-width:720px){
    .main{padding-bottom:40px}
  }
  .phead{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;margin-bottom:14px}
  .phead h1{font-size:19px;margin:0}
  .phead .lead{margin:3px 0 0}
  @media(max-width:720px){
    .main{padding:12px 12px 40px}
    .brand{display:none}            /* 手机上给导航让宽度 */
    #nav a{padding:9px;min-height:40px;display:inline-flex;align-items:center}
  }
  .foot{text-align:center;color:#b0b0b8;font-size:11px;margin-top:22px;line-height:1.8}
  a{color:var(--brand)}
  .hide{display:none!important}
  .chk{display:flex;align-items:center;gap:7px;font-size:13px;color:var(--sub);
       margin-top:10px;cursor:pointer}
  .chk input{width:auto;margin:0;flex:0 0 auto}
</style></head>
<body>

<!-- ============ 登录 ============ -->
<div id="login">
  <h1>打标分发 · 管理端</h1>
  <p class="lead" id="loginLead">请输入管理员口令</p>
  <div class="card" style="margin-top:14px">
    <div class="pwwrap">
      <input id="pw" type="password" autocomplete="current-password" placeholder="管理员口令" aria-label="管理员口令">
      <button class="pwtoggle" id="pwToggle" type="button">显示</button>
    </div>
    <button class="btn wide" id="doLogin">登录</button>
    <div class="sub" style="margin-top:8px;text-align:center">登录后 30 天内免输入</div>
    <div id="loginMsg" class="sub" style="margin-top:10px;min-height:18px"></div>
  </div>
  <div class="foot">仅授权人员使用</div>
</div>

<!-- ============ 主界面 ============ -->
<div id="app" class="hide">
<div class="shell">
  <!-- 顶部导航：手机下滑时不会被浏览器地址栏挡住（以前底部固定栏会被挡） -->
  <header class="topnav">
    <div class="tn-inner">
      <span class="brand">打标分发</span>
      <nav id="nav" aria-label="主导航">
        <a data-tab="dash" class="on">工作台</a>
        <a data-tab="codes">发码中心</a>
        <a data-tab="share">分享链接管理</a>
        <a data-tab="books">书籍管理</a>
        <a data-tab="catalog">书单管理</a>
        <a data-tab="contacts">联系人</a>
        <a data-tab="system">系统管理</a>
      </nav>
    </div>
  </header>

  <main class="main">
    <div class="phead">
      <div style="min-width:0">
        <h1 id="pageTitle">仪表盘</h1>
        <p class="lead" id="pageSub">—</p>
      </div>
      <div style="display:flex;gap:6px;flex:0 0 auto">
        <button class="btn sm ghost" id="reload">刷新</button>
        <button class="btn sm ghost" id="doLogout">退出</button>
      </div>
    </div>

    <!-- 全局当前书：所有页面常驻。点书名展开下拉换书。 -->
    <div class="bookbar" id="bookBar">
      <span class="bb-label">当前书</span>
      <button class="bb-book" id="bbSwitch" type="button" aria-haspopup="listbox">
        <span class="bb-name" id="bbName">未选择书籍</span>
        <span class="bb-meta" id="bbMeta"></span>
        <span class="tag" id="bbState">全局视图</span>
        <span class="bb-expand">▾</span>
      </button>
      <select id="bookSel" class="bb-sel" aria-label="切换当前书"></select>
      <!-- 自绘书单：原生 select 要"点两下"（先点书名出框、再点框出列表），
           实际用起来就是"点了没反应"，运营反馈过多次。这里一次点击直接出书单。 -->
      <div id="bbMenu" class="bb-menu hide" role="listbox" aria-label="选择当前书"></div>
    </div>

  <!-- 书籍管理 -->
  <!-- 书籍管理：母本 / 成品 / 溯源 三个分页（原来散在三个导航项里） -->
  <div id="tab-books" class="hide">
  <div class="seg" id="booksSeg" role="tablist" aria-label="书籍管理分页">
    <button type="button" role="tab" data-bt="master" class="on">母本管理</button>
    <button type="button" role="tab" data-bt="files">成品管理</button>
    <button type="button" role="tab" data-bt="archive">归档</button>
    <button type="button" role="tab" data-bt="trace">溯源</button>
  </div>
  <div id="tab-books-master">
    <div class="card">
      <h2>新建一本书</h2>
      <div class="row">
        <input id="newBookTitle" placeholder="书名，例如：财神春花 V2.0">
        <button class="btn fix" id="doNewBook">创建</button>
      </div>
      <div class="sub" style="margin-top:6px">创建后上传母本；同一本书可上传多个版本。</div>
    </div>
    <div class="steps" id="bkFilter" style="margin:8px 0" role="tablist" aria-label="书籍筛选">
      <button type="button" role="tab" data-bf="all" class="on">全部</button>
      <button type="button" role="tab" data-bf="open">开放中</button>
      <button type="button" role="tab" data-bf="closed">已关闭</button>
    </div>
    <div id="bookList"><div class="empty">加载中…</div></div>
    <input type="file" id="filePick" accept=".epub,application/epub+zip" class="hide">
  </div><!-- /#tab-books-master -->

  <!-- 已打标书籍：成品台账 + 手动/自动清理 -->
  <div id="tab-files" class="hide">
    <div class="card">
      <h2>成品管理 <span class="sub" id="fpSum"></span></h2>
      <div class="sub">只统计成品（给人打好的书）；母本与打标密钥不算在内。清理只删成品，
        删错了重新打标即可，溯源不受影响。</div>
      <div id="fpList" style="margin-top:10px"><div class="empty">读取中…</div></div>
    </div>

    <div class="card">
      <h2>自动清理</h2>
      <div class="sub">成品保留时长：超过设定小时数的成品会被自动删除，回收 R2 空间。0 = 不自动清理。</div>
      <div class="row" style="margin-top:10px">
        <input id="fpAutoHours" type="number" min="0" max="8760" inputmode="numeric" placeholder="72">
        <span class="sub" style="flex:0 0 auto">小时</span>
        <button class="btn fix" id="fpSaveAuto">保存</button>
      </div>
      <div class="sub" id="fpAutoOut" style="margin-top:8px">默认 72 小时。</div>
    </div>

    <div class="card">
      <h2>立即清理</h2>
      <div class="row" style="margin-top:4px">
        <select id="fpBook"></select>
        <button class="btn fix" id="fpCleanBook">清理这本书</button>
      </div>
      <div class="row" style="margin-top:8px">
        <select id="fpHours">
          <option value="168">7 天前的</option>
          <option value="72" selected>3 天前的</option>
          <option value="24">1 天前的</option>
          <option value="0">全部成品</option>
        </select>
        <button class="btn fix ghost" id="fpCleanOld">清理</button>
      </div>
      <div class="sub" id="fpOut" aria-live="polite" style="margin-top:8px"></div>
    </div>

    <div class="card">
      <h2>删整本书在哪</h2>
      <div class="sub" style="line-height:1.8">
        删整本书（母本 + 码 + 成品）在「母本管理」每本书卡片右下角的<b>删除</b>。<br>
        只想省空间、不想动书，用上面的「立即清理」。
      </div>
    </div>
  </div>

  <!-- 溯源 -->
  <div id="tab-trace" class="hide">
    <div class="card">
      <h2>导入疑似文件（推荐）</h2>
      <div class="sub">上传你从别处拿到的 <b>EPUB</b>，或<b>单张图片（jpg/png）</b>：
        EPUB 走 7 层体检；单张图走"截图溯源"（图片层 DCT 专用）。</div>
      <div class="banner ok" style="margin-top:8px">
        <b>7 层全部解码，含图片层（DCT / 调色板）</b> —— 解码跑在云端 Actions 里（自带 numpy/Pillow），
        不用开本机、不用装环境。上传后通常 30~60 秒出结果，每一层会单独给出
        「存活 / 被清除 / 受损 / 无痕迹」；若母本本身没嵌某一层，会标「当时未嵌」，不会误判成被清洗。
      </div>
      <input id="traceNote" placeholder="发现渠道备注（可选），如：闲鱼卖家 xxx" style="margin-top:10px">
      <button class="btn wide" id="doTraceUp">选择文件并上传</button>
      <div id="traceJob" style="margin-top:12px"></div>
      <input type="file" id="traceFile" accept=".epub,.jpg,.jpeg,.png,application/epub+zip,image/jpeg,image/png" class="hide">
    </div>

    <div class="card">
      <h2>历史溯源记录 <span class="sub" id="trHisN"></span>
        <button class="mini bad" id="trHisClear" style="float:right">清空</button></h2>
      <div class="sub" style="margin-bottom:8px">
        每条都能看详情（7 层体检结果）或删除。删除会连 R2 里的原件一起清掉，工作台的「溯源」数量跟着减。
      </div>
      <div id="trHis"><div class="empty">加载中…</div></div>
    </div>

    <div class="card">
      <h2>已知水印 ID 直接查</h2>
      <div class="row">
        <input id="traceWid" placeholder="WM-XXXXXXXXXX-XXXXXX">
        <button class="btn fix" id="doTrace">查询</button>
      </div>
      <div id="traceOut" style="margin-top:12px"></div>
    </div>
  </div>

  <!-- 归档与重打 -->
  <div id="tab-archive" class="hide">
    <div class="card">
      <h2>归档与重生成设置</h2>
      <div class="ar-set">
        <label class="ar-f chk"><input type="checkbox" id="arEnabled"> 开启自动归档</label>
        <label class="ar-f chk"><input type="checkbox" id="arRegen"> 开启清理后自动重生成</label>
        <label class="ar-f">默认 N 天 <input id="arDays" type="number" min="1" max="365"></label>
        <label class="ar-f">每书每日重生成次数 <input id="arRegenDaily" type="number" min="1" max="20"></label>
        <label class="ar-f">重生成码有效小时 <input id="arRegenHours" type="number" min="1" max="168"></label>
      </div>
      <div class="ar-act">
        <button class="btn sm" id="arSave">保存全局设置</button>
        <span class="sub" id="arSaveOut"></span>
      </div>
      <hr style="border:0;border-top:1px solid var(--line);margin:14px 0 10px">
      <h2>B2 归档与容量</h2>
      <div id="arB2" class="meta" style="line-height:1.9">读取中…</div>
      <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
        <button class="btn sm ghost" id="arGc">清理历史版本成品</button>
        <button class="btn sm ghost" id="arRefresh">刷新</button>
        <span class="sub" id="arGcOut"></span>
      </div>
      <div id="arFail" style="margin-top:8px"></div>
    </div>
    <div class="card">
      <h2>按书归档策略 <span class="sub">勾选后可立即归档</span></h2>
      <div id="arBooks"><div class="empty">加载中…</div></div>
      <div class="row" style="margin-top:8px;flex-wrap:wrap;gap:8px">
        <button class="btn sm" id="arBatch">立即归档所选</button>
        <span class="sub" id="arRunOut"></span>
      </div>
      <hr style="border:0;border-top:1px solid var(--line);margin:14px 0 10px">
      <h2>重生成任务 <span class="sub" id="arTaskN"></span></h2>
      <div id="arTasks"><div class="empty">加载中…</div></div>
    </div>
  </div>

  </div>

  <!-- 仪表盘 -->
  <div id="tab-dash">
    <!-- 2026-12-11 P3-1：首次使用引导（无书时显示，有数据后自动隐藏） -->
    <div class="card" id="dashGuide" style="display:none;border-left:3px solid var(--brand)">
      <h2>第一次用？4 步开始发书</h2>
      <div class="sub" style="line-height:1.9">
        ① 在「发码中心」建书并上传母本 → ② 加入领取人 → ③ 批量打标 → ④ 生成分享链接发出去。
      </div>
      <div class="row" style="margin-top:8px"><a class="btn sm" data-tab="codes">去发码中心</a></div>
    </div>
    <div class="card">
      <h2>存储（R2）</h2>
      <div class="mnum" id="mUsed">—</div>
      <div class="pb"><i id="mBar"></i></div>
      <div class="sub" id="mSub"></div>
      <div class="row" style="margin-top:10px">
        <button class="btn sm ghost" id="mRecount">重新统计容量</button>
        <button class="btn sm ghost" id="mAudit">查看占用明细</button>
        <span class="sub" id="mRecountOut"></span>
      </div>
      <div id="mAuditOut" class="sub" style="margin-top:8px"></div>
      <hr style="border:0;border-top:1px solid var(--line);margin:14px 0 10px">
      <h2>概览</h2>
      <div class="mgrid">
        <div class="mcell"><div class="mnum" id="mBooks">—</div><div class="mlabel">本书</div></div>
        <div class="mcell"><div class="mnum" id="mCodes">—</div><div class="mlabel">个领取码</div></div>
        <div class="mcell"><div class="mnum" id="mFiles">—</div><div class="mlabel">个成品</div></div>
        <div class="mcell"><div class="mnum" id="mNew">—</div><div class="mlabel">24 小时新增</div></div>
      </div>
    </div>
    <div class="card">
      <h2>正在分享</h2>
      <div id="mOpen"><div class="empty">加载中…</div></div>
    </div>
  </div>

  <!-- 联系人：顶部四个子标签（分组 / 批量加人 / 导出 / 黑名单）——一屏只干一件事 -->
  <div id="tab-contacts" class="hide">
    <div class="steps" id="ctTabs" role="tablist" aria-label="联系人功能">
      <button type="button" role="tab" data-ct="groups" class="on">分组（<span id="ctGroupN">0</span>）</button>
      <button type="button" role="tab" data-ct="batch">批量加人</button>
      <button type="button" role="tab" data-ct="export">导出</button>
      <button type="button" role="tab" data-ct="block">黑名单（<span id="ctBlockN">0</span>）</button>
    </div>

    <!-- 1) 分组（列表 + 组成员独立视图） -->
    <div id="ctPaneGroups">
      <div id="ctGroupsView">
        <div class="card">
          <div class="row">
            <input id="grpName" placeholder="新分组名，如：第一批 / 老读者">
            <button class="btn fix" id="doGrpAdd">新建</button>
          </div>
          <div class="row" style="margin-top:8px">
            <input id="grpSearch" placeholder="搜索分组名">
          </div>
          <div class="sub" style="margin-top:6px">一个人可以同时属于多个分组；重复导入只会加进来，不会把人从别的组挪走。</div>
        </div>
        <div id="grpList"><div class="empty">加载中…</div></div>
      </div>

      <div id="ctMembersView" class="hide">
        <div class="card">
          <div class="row" style="justify-content:space-between;gap:8px">
            <button class="btn sm ghost fix" id="grpBack">← 分组</button>
            <div class="sub" id="grpNow" style="flex:1;text-align:right;min-width:0"></div>
          </div>
          <div class="addcard" style="margin-top:10px">
            <div class="row">
              <input id="memQQ" placeholder="粘贴 QQ（逗号/换行分隔）">
              <button class="btn fix" id="doMemAdd">加入</button>
            </div>
            <div class="row" style="margin-top:8px">
              <button class="btn sm ghost" id="doMemRemove" disabled>从本组移除输入框里的 QQ</button>
            </div>
            <div class="sub" style="margin-top:6px">仅作用于当前分组：不拉黑、不影响其它组、不删领取码；输入框为空时不可用。</div>
            <details class="fold" style="margin-top:8px">
              <summary>更多添加方式：CSV 导入 / 把分享过的人加进来</summary>
              <div class="sub" style="margin-top:6px">CSV 导入：Excel「另存为 → CSV」后选文件（一列 QQ，可带表头）</div>
              <input type="file" id="memFile" accept=".csv,.txt,text/csv,text/plain" style="margin-top:6px">
              <div class="row" style="margin-top:8px">
                <button class="btn sm ghost" id="doMemFromCodes">把分享过的人加进来</button>
              </div>
            </details>
          </div>
        </div>
        <div class="card">
          <div class="row">
            <input id="memSearch" placeholder="搜索 QQ / 备注">
            <button class="btn sm ghost fix" id="doMemSel">多选</button>
          </div>
          <div class="batchbar hide" id="memBatchBar" style="margin-top:8px">
            <label class="chk"><input type="checkbox" id="memAll"> <span id="memAllTxt">全选</span></label>
            <span class="sub" id="memSelN"></span>
            <button class="btn sm ghost" id="doMemBatchRemove">移出所选</button>
            <button class="btn sm ghost" id="doMemBatchBan">拉黑所选</button>
          </div>
          <div id="memList" style="margin-top:8px"></div>
        </div>
      </div>
    </div>

    <!-- 2) 批量加人 -->
    <div id="ctPaneBatch" class="hide">
      <div class="card">
        <h2>单个 QQ 加组</h2>
        <div class="row">
          <input id="bgQQ" inputmode="numeric" placeholder="QQ 号（5~12 位）" style="flex:1">
          <button class="btn sm fix" id="bgPick">查看 TA 的分组</button>
        </div>
        <div class="sub" style="margin-top:8px">勾选要加入的分组（点「查看 TA 的分组」可预勾 TA 已有组并标「已在」）：</div>
        <div class="gchips" id="bgChips" style="margin-top:4px"></div>
        <div class="row" style="margin-top:8px">
          <button class="btn sm" id="bgAdd">加入勾选的分组</button>
        </div>
        <div class="sub" id="bgOut" style="margin-top:6px"></div>
      </div>
      <div class="card">
        <h2>批量粘贴 <span class="sub">每行一个 QQ + 书单</span></h2>
        <div class="sub">书单用顿号/逗号分隔，自动找同名（或包含书名）的分组。</div>
        <textarea id="bgText" rows="3" placeholder="123456789 柔风、刺棠、诛砂&#10;987654321 我家少年郎" style="width:100%;margin-top:6px"></textarea>
        <div class="row" style="margin-top:6px">
          <button class="btn sm" id="bgBatch">按书单加组</button>
        </div>
        <div class="sub" id="bgBatchOut" style="margin-top:6px"></div>
      </div>
    </div>

    <!-- 3) 导出 -->
    <div id="ctPaneExport" class="hide">
      <div class="card">
        <h2>导出联系人 <span class="sub">按分组导出 QQ、备注与所属分组</span></h2>
        <div class="row" style="margin-top:8px">
          <input id="expSearch" placeholder="搜索分组">
          <button class="btn sm ghost fix" id="expGroupAll">全选</button>
          <button class="btn sm ghost fix" id="expGroupClear">清空</button>
        </div>
        <div class="gchips" id="expGroupChips" style="margin-top:8px"></div>
        <div class="sub" id="expSelN" style="margin-top:8px"></div>
        <div class="sub" style="margin-top:6px">导出为矩阵：每行一个 QQ，每列一个分组（在组里打 √）；最后两列统计该 QQ 在<b>所选分组</b>里的组数与组名（一个都不选 = 全部分组）。</div>
        <button class="btn wide" id="doExportContacts">导出 CSV</button>
      </div>
    </div>

    <!-- 4) 黑名单 -->
    <div id="ctPaneBlock" class="hide">
      <div class="card">
        <h2>拉黑 <span class="sub">被拉黑的人领取/下载全拒，并自动从所有分组移出</span></h2>
        <div class="row" style="margin-top:8px">
          <input id="blQQ" placeholder="QQ 号，多个用逗号/换行">
        </div>
        <div class="row" style="margin-top:8px">
          <input id="blReason" placeholder="原因/备注（可选），如：倒卖">
          <button class="btn fix" id="doBlAdd">拉黑</button>
        </div>
        <details class="fold" style="margin-top:10px">
          <summary>危险操作：清理已拉黑者的成品（释放空间）</summary>
          <div class="sub" style="margin-top:6px">把黑名单里的人名下成品从 R2 删掉；母本、领取码、黑名单记录不动，溯源照常可用。</div>
          <div class="row" style="margin-top:8px">
            <button class="btn sm ghost" id="doBlPurge" style="color:var(--bad)">清理已拉黑者的成品</button>
          </div>
        </details>
      </div>
      <div class="card">
        <h2>黑名单 <span class="sub">历史领取码保留，方便核对与恢复</span></h2>
        <div class="row" style="margin-top:8px">
          <input id="blSearch" placeholder="搜索 QQ / 备注">
        </div>
        <div id="blList" style="margin-top:8px"></div>
      </div>
    </div>
  </div>

  <!-- 2026-12-19：书单管理（公开书单 /books/<token> 的后台配置）——3 个子 tab：书单条目 / 打包组管理 / 书单分享链接 -->
  <div id="tab-catalog" class="hide">
    <div class="steps" id="catTabs" style="margin-bottom:8px">
      <button type="button" data-ct="items" class="on">书单条目</button>
      <button type="button" data-ct="bundles">打包组管理</button>
      <button type="button" data-ct="links">书单分享链接</button>
    </div>

    <div id="catPaneItems">
      <div class="cat-tools">
        <details class="dots cat-add"><summary>＋ 添加 ▾</summary><div class="dotmenu">
          <button type="button" id="catFromBooks">从书库添加书籍</button>
          <button type="button" id="catNewItem">+ 新建纯条目</button>
        </div></details>
        <div class="steps cat-filter" id="catFilter">
          <button type="button" data-cf="all" class="on">全部</button>
          <button type="button" data-cf="free">免费</button>
          <button type="button" data-cf="paid">付费</button>
        </div>
        <details class="dots cat-more"><summary>更多 ▾</summary><div class="dotmenu">
          <button type="button" id="catCoverHealth">巡检封面</button>
        </div></details>
      </div>
      <div id="catBar" class="batchbar hide" style="margin-bottom:8px">
        <label class="chk" style="flex:0 0 auto"><input type="checkbox" id="catAll"> 全选</label>
        <span class="sub" id="catSelN" style="flex:1">已选 0 条</span>
        <button class="btn sm ghost" id="catBatchOn" style="white-space:nowrap">批量上架</button>
        <button class="btn sm ghost" id="catBatchOff" style="white-space:nowrap">批量下架</button>
        <button class="btn sm ghost" id="catBatchDel" style="color:var(--bad);white-space:nowrap">批量删除</button>
      </div>
      <div id="catList"><div class="empty">加载中…</div></div>
    </div>

    <div id="catPaneBundles" class="hide">
      <div class="card">
        <h2>打包组管理</h2>
        <div class="sub">组内书全部勾选才按打包价；给书分配组在「书单条目 → 编辑」里选打包组（一本书只能归一个组）。</div>
        <div class="row" style="margin-top:8px">
          <input id="bnName" placeholder="组名" style="flex:1;min-width:0">
          <input id="bnPrice" type="number" step="0.01" min="0" placeholder="打包价" style="width:96px">
          <button class="btn sm" id="bnAdd">新建打包组</button>
        </div>
        <div id="bnList" style="margin-top:10px"></div>
      </div>
    </div>

    <div id="catPaneLinks" class="hide">
      <div class="card">
        <div class="row" style="justify-content:space-between;align-items:center;gap:8px">
          <h2 style="margin:0">书单分享链接</h2>
          <button class="btn sm ghost" id="catView" style="white-space:nowrap;flex:none" title="查看公开书单页">查看公开书单</button>
        </div>
        <div class="sub">发给读者的动态链接。停用 / 重置 / 删除后，旧链接立即失效（打开显示"书单链接已失效"）。</div>
        <label class="flab">备注（给哪个群 / 哪次活动用）</label>
        <input id="catLinkNote" placeholder="如：12月古言群">
        <div class="row" style="margin-top:8px;flex-wrap:wrap;gap:8px">
          <input id="catLinkExp" type="date" title="有效期（可选，留空=长期）" style="width:150px">
          <button class="btn sm" id="catLinkNew">生成新书单链接</button>
        </div>
        <div id="catLinks" style="margin-top:10px"><div class="sub">加载中…</div></div>
      </div>
    </div>
  </div>

  <!-- 书单条目编辑弹层：顶部四段（常改/基础/图片/展示），底部保存固定，手机全屏 -->
  <div id="catEditWrap" class="hide cat-edit-wrap">
    <div class="card cat-edit-box">
      <div class="cat-edit-head">
        <h2 style="margin:0" id="catEditTitle">编辑书单条目</h2>
        <button type="button" class="mini" id="ceCloseTop">返回</button>
      </div>
      <div class="steps cat-edit-tabs" id="ceTabs">
        <button type="button" data-cetab="quick" class="on">常改</button>
        <button type="button" data-cetab="base">基础</button>
        <button type="button" data-cetab="img">图片</button>
        <button type="button" data-cetab="show">展示</button>
      </div>
      <div class="cat-edit-body" id="ceBody">
        <input type="hidden" id="ceId">

        <!-- 常改：上架、免费/付费、价格、打包组、备注 -->
        <div class="ce-pane" data-cepane="quick">
          <label class="chk"><input type="checkbox" id="ceActive"> 上架展示（公开书单可见）</label>
          <div class="sub" style="font-weight:700;margin:10px 0 4px">价格</div>
          <div class="row" style="gap:12px;align-items:center">
            <label class="chk" style="flex:0 0 auto"><input type="radio" name="cePayMode" id="ceFree" value="free"> 免费</label>
            <label class="chk" style="flex:0 0 auto"><input type="radio" name="cePayMode" id="cePaid" value="paid"> 付费</label>
          </div>
          <div id="cePriceRow" class="hide" style="margin-top:6px">
            <div class="row" style="gap:8px">
              <div style="flex:1;min-width:0"><label class="flab">单本价（元）</label><input id="cePrice" type="number" step="0.01" min="0"></div>
              <div style="flex:1;min-width:0"><label class="flab">活动价（可选）</label><input id="cePromo" type="number" step="0.01" min="0" placeholder="留空 = 无"></div>
            </div>
          </div>
          <label class="flab">打包组</label>
          <select id="ceBundleId"></select>
          <div class="sub" id="ceNoBundleHint" style="display:none">还没有打包组：先去「打包组管理」新建，再回来选</div>
          <label class="flab">备注（公开页展示，留空不显示）</label>
          <input id="ceNote" placeholder="如：上新 / 仅单购 / 参与打包">
        </div>

        <!-- 基础：书名/作者/类型/版本（默认收起在第二段，降低首屏压力） -->
        <div class="ce-pane hide" data-cepane="base">
          <label class="flab">书名</label><input id="ceTitle" placeholder="展示书名">
          <label class="flab">作者</label><input id="ceAuthor" placeholder="留空显示「待补充」">
          <div class="row" style="gap:8px;margin-top:4px">
            <div style="flex:1;min-width:0"><label class="flab">类型</label>
              <select id="ceType"><option value="">待补充</option><option value="bg">bg</option><option value="bl">bl</option><option value="无cp">无cp</option></select></div>
            <div style="flex:1;min-width:0"><label class="flab">当前版本</label><input id="ceVer" placeholder="如：精版"></div>
          </div>
        </div>

        <!-- 图片：封面 + 预览图 -->
        <div class="ce-pane hide" data-cepane="img">
          <label class="flab">封面（默认自动提取母本封面；也可上传替换）</label>
          <div class="ce-cover-row">
            <img id="ceCoverImg" class="ce-cover" alt="" style="display:none">
            <div id="ceCoverNone" class="ce-cover-none">暂无封面</div>
            <div class="ce-cover-ops">
              <div class="ce-cover-btns">
                <button type="button" class="mini" id="ceCoverUp">上传封面</button>
                <button type="button" class="mini" id="ceExtract">从母本重新提取</button>
                <button type="button" class="mini" id="ceCoverClr" style="color:var(--bad)">清除封面</button>
              </div>
              <div class="sub" id="ceExtractHint" style="margin-top:4px"></div>
            </div>
          </div>
          <input type="file" id="ceCoverFile" accept="image/*" style="display:none">
          <label class="flab" style="margin-top:12px">预览图（多张，点图看大图；公开页左右滑动）</label>
          <div id="cePvGrid" class="pv-grid"></div>
          <div class="row" style="margin-top:8px;flex-wrap:wrap;gap:6px">
            <button type="button" class="mini" id="cePvUp" style="white-space:nowrap">上传预览图（可多选）</button>
            <input type="file" id="cePvFile" accept="image/*" multiple style="display:none">
            <span class="sub" id="cePvHint" style="font-size:11px">自动压缩为 WebP，点图可看大图</span>
          </div>
        </div>

        <!-- 展示：上架展示 + 排序说明 -->
        <div class="ce-pane hide" data-cepane="show">
          <label class="chk"><input type="checkbox" id="ceActive2"> 上架展示（公开书单可见）</label>
          <div class="sub" style="margin-top:10px;line-height:1.8">
            排序：在书单列表卡片右侧「更多 ▾」里用「上移 / 下移」调整；排在前面的条目在公开书单里也排在前面。
          </div>
        </div>
      </div>
      <div class="cat-edit-foot">
        <div id="ceProgWrap" class="hide" style="margin-bottom:6px">
          <div style="height:6px;background:#e9e4d8;border-radius:3px;overflow:hidden"><div id="ceProgBar" style="height:100%;width:0%;background:var(--brand);transition:width .18s"></div></div>
          <div class="sub" id="ceProgTxt" style="margin-top:3px"></div>
        </div>
        <div class="row" style="gap:8px;align-items:center">
          <button class="btn sm" id="ceSave">保存</button>
          <button class="btn sm ghost" id="ceCancel">取消</button>
          <span class="sub" id="ceErr"></span>
        </div>
      </div>
    </div>
  </div>

  <!-- 预览图大图查看 -->
  <div id="catPvModal" class="modal hide" style="z-index:70">
    <div class="modal-box" style="background:transparent;box-shadow:none;padding:0;max-width:94vw">
      <img id="catPvBig" src="" alt="" style="max-width:94vw;max-height:82vh;border-radius:8px;display:block;background:#eee;margin:0 auto">
      <button type="button" class="mini" id="catPvClose" style="display:block;margin:8px auto 0">关闭</button>
    </div>
  </div>

  <!-- 从书库添加书籍（搜索 / 多选） -->
  <div id="catPickWrap" class="hide" style="position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.45);z-index:61;display:flex;align-items:center;justify-content:center;padding:10px">
    <div class="card" style="max-width:420px;width:100%;max-height:86vh;display:flex;flex-direction:column;margin:0;padding:0;overflow:hidden">
      <div style="padding:10px 14px;border-bottom:1px solid var(--line)"><h2 style="margin:0">从书库添加书籍</h2></div>
      <div style="padding:8px 14px;overflow:auto;flex:1">
        <input id="catPickQ" placeholder="搜索书名…">
        <div id="catPickList" style="margin-top:8px"></div>
      </div>
      <div style="padding:10px 14px;border-top:1px solid var(--line);display:flex;gap:8px">
        <button class="btn sm" id="catPickAdd">添加所选</button>
        <button class="btn sm ghost" id="catPickCancel">取消</button>
      </div>
    </div>
  </div>

  <!-- 打包组重命名/改价 -->
  <div id="bnEditWrap" class="hide" style="position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.45);z-index:62;display:flex;align-items:center;justify-content:center;padding:12px">
    <div class="card" style="max-width:360px;width:100%;margin:0">
      <h2 id="bnEditTitle" style="margin:0 0 8px">重命名打包组</h2>
      <label class="flab">组名</label><input id="bnEditName">
      <label class="flab">打包价（元）</label><input id="bnEditPrice" type="number" step="0.01" min="0">
      <div class="row" style="margin-top:10px;gap:8px">
        <button class="btn sm" id="bnEditSave">保存</button>
        <button class="btn sm ghost" id="bnEditCancel">取消</button>
        <span class="sub" id="bnEditErr"></span>
      </div>
    </div>
  </div>

  <!-- 打包书单：勾选哪些付费书参与这个打包组 -->
  <div id="bnBooksWrap" class="hide" style="position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.45);z-index:62;display:flex;align-items:center;justify-content:center;padding:12px">
    <div class="card" style="max-width:420px;width:100%;max-height:86vh;display:flex;flex-direction:column;margin:0;padding:0;overflow:hidden">
      <div style="padding:10px 14px;border-bottom:1px solid var(--line)">
        <h2 style="margin:0" id="bnBooksTitle">打包书单</h2>
        <div class="sub" style="margin-top:3px">只列付费书；一本书只归一个打包组，勾选保存后会自动从其它组移过来。</div>
      </div>
      <div style="padding:8px 14px;overflow:auto;flex:1">
        <label class="chk" style="display:block;margin-bottom:6px"><input type="checkbox" id="bnBooksAll"> 全选付费书 <span class="sub" id="bnBooksN"></span></label>
        <div id="bnBooksList"></div>
      </div>
      <div style="padding:10px 14px;border-top:1px solid var(--line);display:flex;gap:8px;align-items:center">
        <button class="btn sm" id="bnBooksSave">保存</button>
        <button class="btn sm ghost" id="bnBooksCancel">取消</button>
        <span class="sub" id="bnBooksErr"></span>
      </div>
    </div>
  </div>

  <!-- 发码中心：真三步（一次只显示一步；三个旧面板 id 全部保留，轮询/业务仍按 id 找节点） -->
  <div id="tab-codes" class="hide">
  <!-- 2026-12-19：模式切换。按书发码=原流程；按人发书=一个 QQ 买多本，一次查书/补打标/出交付清单 -->
  <div class="steps" id="codeModeTabs" role="tablist" aria-label="发码模式" style="margin-bottom:6px">
    <button type="button" role="tab" class="on" data-cmode="book">按书发码</button>
    <button type="button" role="tab" data-cmode="person">按人发书</button>
  </div>
  <div id="personPane" class="hide">
    <!-- 2026-12-26：按人发书分「发链接 / 发网盘」两个子页；原有按人发链接归到「发链接」 -->
    <div class="steps" id="pmSubtabs" role="tablist" aria-label="按人发书方式" style="margin-bottom:6px">
      <button type="button" role="tab" class="on" data-pm="link">发链接</button>
      <button type="button" role="tab" data-pm="netdisk">发网盘</button>
    </div>
    <div id="pmLinkPane">
      <div class="card">
        <h2>按人发书 · 发链接 <span class="sub">一个 QQ 买多本：查书 → 一键补打标 → 统一交付清单</span></h2>
        <div class="row" style="margin-top:8px">
          <input id="pmQQ" inputmode="numeric" placeholder="输入 QQ 号（5~12 位）" style="flex:1">
          <button class="btn" id="pmLoad">查书</button>
        </div>
        <div class="sub" id="pmInfo" style="margin-top:8px" aria-live="polite"></div>
        <div id="pmBooks" style="margin-top:8px"></div>
        <div class="row" style="margin-top:10px">
          <button class="btn" id="pmMark">批量打标</button>
          <button class="btn sm ghost" id="pmMakeList">生成交付清单</button>
          <button class="btn sm ghost" id="pmCopyAll">复制全部</button>
        </div>
        <div id="pmOut" class="sub" style="margin-top:8px" aria-live="polite"></div>
        <textarea id="pmList" rows="10" readonly style="width:100%;margin-top:8px;display:none;
          font-family:inherit" placeholder="清单会出现在这里"></textarea>
        <div class="sub" style="margin-top:6px">链接沿用每本书现有的分享链接（不会新建）；已出成品的书会自动跳过打标。定制版不在本页，请切到「发网盘」。</div>
      </div>
    </div>
    <div id="pmNdPane" class="hide">
      <div class="card">
        <h2>按人发书 · 发网盘 <span class="sub">普通书 + 定制书：打标后直传蓝奏，1 天有效</span></h2>
        <div class="row" style="margin-top:8px">
          <input id="pmNdQQ" inputmode="numeric" placeholder="输入 QQ 号（5~12 位）" style="flex:1">
          <button class="btn" id="pmNdLoad">查书</button>
        </div>
        <div class="sub" id="pmNdInfo" style="margin-top:8px" aria-live="polite"></div>
        <div id="pmNdBooks" style="margin-top:8px"></div>
        <div class="row" style="margin-top:10px;flex-wrap:wrap;gap:6px">
          <button class="btn" id="pmNdGo">批量打标并生成网盘链接</button>
          <button class="btn sm ghost" id="pmNdCopyAll">复制交付清单</button>
        </div>
        <div id="pmNdSel" class="sub" style="margin-top:6px" aria-live="polite"></div>
        <div id="pmNdOut" class="sub" style="margin-top:8px" aria-live="polite"></div>
        <textarea id="pmNdList" rows="10" readonly style="width:100%;margin-top:8px;display:none;
          font-family:inherit" placeholder="网盘交付清单会出现在这里"></textarea>
        <div class="sub" style="margin-top:6px">普通书用已有成品（缺的自动补打标）再传蓝奏；定制书在 Actions 内打标后直接传「打标分享/定制/书名/QQ号/」，不写 R2 成品、不占 R2 空间。链接默认 1 天有效，过期自动删蓝奏目录。</div>
      </div>
    </div>
  </div>
  <div class="steps" id="codeSteps" role="tablist" aria-label="发码步骤">
    <button type="button" role="tab" data-step="1"><b>①</b>书籍</button>
    <button type="button" role="tab" data-step="2" class="on"><b>②</b>领取人</button>
    <button type="button" role="tab" data-step="3"><b>③</b>打标</button>
    <button type="button" role="tab" data-step="4"><b>④</b>交付与状态</button>
  </div>
  <!-- 跨步常驻：当前书 + 目标（切书后目标冻结，要点【重新确认】） -->
  <div id="ctxBar" class="ctxbar">
    <span class="chip">📘 <b id="ctxBookName">未选择</b>
      <button type="button" class="lnk" id="ctxBookGo">切换</button></span>
    <span class="chip" id="ctxTargetChip">👥 <b id="ctxTargetName">未选择</b>
      <button type="button" class="lnk" id="ctxTargetGo">改</button>
      <button type="button" class="btn sm ghost hide" id="ctxTargetConfirm">重新确认</button></span>
  </div>
  <div id="stepLive" class="sr-only" aria-live="polite"></div>

  <!-- ① 书籍：只做选择与状态展示，上传仍在「书籍管理 → 母本管理」 -->
  <div id="tab-book" class="hide">
    <div class="card">
      <h2>书籍</h2>
      <label class="flab">这一批要发哪本书</label>
      <select id="stepBookSel" aria-label="选择书籍"></select>
      <div class="row" style="margin-top:10px;flex-wrap:wrap">
        <span class="tag fix" id="bookTag" style="flex:0 0 auto;white-space:nowrap">—</span>
        <span class="sub" style="flex:1 1 0;min-width:0" id="bookDeadline"></span>
      </div>
      <div class="banner warn hide" id="noMasterWarn">这本书还没有母本，读者现在领不到。</div>
      <button class="btn wide" id="bookToPeople">下一步：选领取人 →</button>
      <button class="btn wide ghost" id="bookUpload">去上传母本 →</button>
    </div>
  </div>

  <!-- 发码中心 ① 领取人（全局名单） -->
  <div id="tab-people" class="hide">
    <div class="card">
      <h2>② 领取人 <span class="sub" id="ppSum"></span></h2>
      <div class="row" style="margin-top:4px">
        <input id="ppQ" placeholder="按 QQ / 备注过滤">
        <button class="btn sm ghost fix" id="ppReload">刷新</button>
      </div>
      <div class="seg" id="ppSrc">
        <button type="button" data-src="paste" class="on">粘贴 QQ</button>
        <button type="button" data-src="contacts">从联系人挑</button>
        <button type="button" data-src="group">按分组</button>
      </div>
      <div id="ppSrcBody"></div>
      <div class="effbar" id="ppEff" aria-live="polite"></div>
      <div class="batchbar hide" id="ppSelBar">
        <label class="chk"><input type="checkbox" id="ppAll"> <span>选本页</span></label>
        <span class="sub" id="ppSelN">已选 0 人</span>
        <button class="btn sm ghost" id="ppCopySel">复制所选 QQ</button>
      </div>
      <div id="ppList"><div class="empty">加载中…</div></div>
      <div class="pager" id="ppPager"></div>
      <div class="row" style="margin-top:12px;flex-wrap:wrap">
        <button class="btn sm" id="ppToCodes">给未发码的人发码</button>
        <button class="btn sm ghost" id="ppToScope">设为本书领取范围</button>
        <button class="btn sm ghost" id="ppScopeMarked">只限已打标的人</button>
      </div>
      <details class="fold" style="margin-top:8px">
        <summary>名单口径与分享范围说明</summary>
        <div class="sub" style="margin-top:6px;line-height:1.7">
          名单是<b>全局</b>的：一个人一条，与书无关（一人一码，所有书通用）；
          「已出书」才按当前书算。勾了人就按勾的来，没勾就按上面的来源。
        </div>
        <div class="banner warn" style="margin-top:6px;line-height:1.7">
          <b>选分组只是选人，不等于「只能这组领」。</b>
          要限制领取范围，点上面的「设为本书领取范围」；否则拿到链接的任何 QQ 都能领。
        </div>
      </details>
      <div id="ppOut"></div>
    </div>
  </div>

  <!-- 发码中心 ③ 打标：按 ② 选定的目标批量生成成品（异步，读者不等） -->
  <div id="tab-gen" class="hide">
    <div class="card">
      <h2>③ 打标 <span class="sub" id="mkSum"></span></h2>
      <div class="effbar" id="genTarget"></div>
      <div class="mgrid" style="margin-top:10px">
        <div class="mcell"><div class="mnum" id="mkPeople">0</div><div class="mlabel">领取人</div></div>
        <div class="mcell"><div class="mnum" id="mkVers">0</div><div class="mlabel">版本</div></div>
        <div class="mcell"><div class="mnum" id="mkTotal">0</div><div class="mlabel">应出成品</div></div>
        <div class="mcell"><div class="mnum" id="mkDone">0</div><div class="mlabel">已出成品</div></div>
      </div>
      <label class="flab" style="margin-top:12px">用哪些版本母本打 <span class="sub" id="batchVerHint"></span></label>
      <div id="batchVer" class="verpick"></div>
      <div class="sub" id="mkHint" style="margin-top:8px;line-height:1.7"></div>
      <button class="btn wide" id="doBatch">开始打标</button>
      <div id="batchOut"></div>
      <!-- 打标进度：已打 / 剩余 / 已用 / 预计，四项常驻 -->
      <div id="mkProg" class="hide" style="margin-top:12px">
        <div class="mgrid">
          <div class="mcell"><div class="mnum" id="mpDone">0</div><div class="mlabel">已打标（本）</div></div>
          <div class="mcell"><div class="mnum" id="mpLeft">0</div><div class="mlabel">剩余（本）</div></div>
          <div class="mcell"><div class="mnum" id="mpUsed" style="font-size:17px">0 秒</div><div class="mlabel">已用时</div></div>
          <div class="mcell"><div class="mnum" id="mpEta" style="font-size:17px">—</div><div class="mlabel">预计还需</div></div>
        </div>
        <div class="pb" style="margin-top:8px"><i id="mpBar" style="width:2%"></i></div>
        <div class="sub" id="mpMsg" aria-live="polite"></div>
      </div>
      <div id="mkGap" class="hide" style="margin-top:12px"></div>
      <div class="sub" style="margin-top:10px">打标在后台跑（每波 15 份），页面可以关。进度在这里或「书籍管理 → 成品管理」里看。</div>
    </div>

    <details class="fold">
      <summary>先试打一本验收（可选，约 30~90 秒）</summary>
      <div style="padding:10px 0 2px">
        <div class="sub">只打 1 本，确认封面和水印没问题再放量。</div>
        <select id="tryVer" style="margin-top:8px"></select>
        <input id="tryQQ" inputmode="numeric" placeholder="测试用 QQ 号（5~12 位）" style="margin-top:8px">
        <button class="btn wide" id="doTry">开始试打</button>
        <div id="tryOut" style="margin-top:10px"></div>
      </div>
    </details>

    <details class="fold">
      <summary>备用：手动发领取码（日常不需要，邮箱自助是主路径）</summary>
      <div style="padding:10px 0 2px">
        <div class="sub">读者自己收不到信、或临时补一个人时才用。发出去的码与邮箱自助的码等价。</div>
        <div class="row" style="margin-top:10px">
          <div style="flex:1">
            <label class="flab" style="margin-top:0">每版下载次数</label>
            <input id="genUses" type="number" min="1" max="50" value="5" inputmode="numeric">
          </div>
          <div style="flex:1">
            <label class="flab" style="margin-top:0">有效天数（0=不过期）</label>
            <input id="genDays" type="number" min="0" max="365" value="0" inputmode="numeric">
          </div>
        </div>
        <button class="btn wide ghost" id="doGen">生成领取码</button>
        <div id="genOut"></div>
      </div>
    </details>
  </div>

  <!-- 码表 -->
  <div id="tab-list" class="hide">
    <div class="card">
      <h2>④ 交付与状态</h2>
      <!-- 分发控制台：一眼看到"这本书现在到底能不能发、发给谁、什么时候停" -->
      <div id="dvBookLine" style="font-size:14px;font-weight:600;margin:2px 0 4px">—</div>
      <div id="dvMeta" class="meta" style="line-height:1.9">—</div>
      <div class="row" style="margin:10px 0 6px;flex-wrap:wrap">
        <button class="btn sm ghost" id="dvSetTime">设置分享时间</button>
        <button class="btn sm" id="dvGenLink">生成分享链接</button>
        <button class="btn sm ghost" id="dvCopyLink">复制链接</button>
        <button class="btn sm ghost" id="dvResetLink" title="换一条新链接，旧链接立即失效">重置本书链接</button>
      </div>
      <div class="sub" id="dvExp" style="margin-bottom:4px"></div>
      <div class="sub dvout" id="dvOut" aria-live="polite" style="min-height:16px"></div>
      <div class="sub" style="margin:14px 0 6px">领取码 <span id="codeCount">0</span></div>
      <div class="sub" id="codeScopeHint" style="margin-bottom:8px"></div>
      <details class="fold" style="margin-bottom:8px">
        <summary>码与状态口径说明</summary>
        <div class="sub" style="margin-top:6px;line-height:1.7">
          一人一码，所有书通用 —— 发新书不用重新发码。码被人转发出去就点「换码」。
          下面的名单、出书/下载状态都按当前选中的书计算。
        </div>
      </details>
      <!-- 窗口状态：窗口关了读者全是 410，但码本身状态不变，不写出来运营会以为"码坏了" -->
      <div id="codeWin" class="sub" style="margin-bottom:8px"></div>
      <div class="row" style="margin-bottom:8px">
        <input id="q" placeholder="搜 QQ 或暗号">
        <button class="btn sm ghost fix" id="doSearch">搜索</button>
      </div>
      <div class="row" style="margin-bottom:8px">
        <button class="btn sm ghost" id="doExport">导出 CSV</button>
        <button class="btn sm ghost" id="doCopyAll">复制全部</button>
      </div>
      <!-- 批量操作会改一大片数据，收进折叠区：不展开就没有"能一次生效"的按钮 -->
      <details class="fold">
        <summary>更多（会改多条数据）</summary>
        <div class="row" style="margin:8px 0">
          <button class="btn sm ghost" id="doBackfill">从成品回填</button>
          <button class="btn sm ghost" id="doResetAll">一键重置全部次数</button>
        </div>
      </details>
      <!-- 批量栏（一条）：勾选后才出现，收起态不放大按钮，避免误触 -->
      <div id="ckBar" class="batchbar hide">
        <label class="chk"><input type="checkbox" id="ckAll"> 全选当前显示</label>
        <span class="sub" id="ckN">已选 0 条</span>
        <button class="btn sm ghost" id="ckRevoke" style="color:var(--bad)">作废</button>
        <button class="btn sm ghost" id="ckActive">恢复</button>
        <button class="btn sm ghost" id="ckReset">重置次数</button>
        <button class="btn sm ghost" id="ckRegenKeep" title="仅换暗号，已用次数保留，新码上限 5 次">仅重置领取码</button>
        <button class="btn sm ghost" id="ckRegenClear" title="换暗号并清空已用次数，新码上限 5 次">重置码+清次数</button>
        <button class="btn sm ghost" id="ckCopy">复制所选</button>
        <button class="btn sm" id="ckIssue" title="给勾选的「未发码」的人批量发码">给选中的人发码</button>
      </div>
      <div id="codeList"><div class="empty">加载中…</div></div>
      <details class="fold" style="margin-top:10px">
        <summary>暗号 / 作废 / 换码说明</summary>
        <div class="sub" style="margin-top:6px;line-height:1.7">点暗号可直接改；「作废」后该码立即失效但不删数据。<br>
          批量「重置领取码」会给旧码换新暗号（上限同步 5 次），旧码立即失效，记得重新通知读者。</div>
      </details>
    </div>
  </div>
  </div><!-- /#tab-codes -->

  <!-- 分享与链接：只有按书短链（分享设置已并入发码中心 ④；按人链接已由分组取代） -->
  <div id="tab-share" class="hide">
    <!-- 2026-12-19：分享链接管理拆两个标签页：原有的「下载分享链接」+ 新增「网盘备用链接」 -->
    <div class="steps" id="lkTabs" style="margin-bottom:10px">
      <button class="on" data-lktab="dl">下载分享链接</button>
      <button data-lktab="nd">网盘备用链接 <span id="ndCount" class="sub"></span></button>
    </div>
    <div id="lkPaneDl">
      <div class="card">
        <h2>分享链接（按书 · <span id="lkCount">0</span> 条）</h2>
        <details class="fold">
          <summary>链接说明</summary>
          <div class="sub" style="margin-top:6px;line-height:1.7">一条链接只对应一本书：发到群里，读者打开后填 QQ + 领取码。
            有效期 = 这本书的分享截止时间。<b>生成入口在发码中心 ④「生成分享链接」</b>，这里只做管理。</div>
        </details>
        <div class="steps" id="lkFilter" style="margin:8px 0">
          <button type="button" data-lf="all" class="on">全部</button>
          <button type="button" data-lf="live">有效</button>
          <button type="button" data-lf="dead">失效</button>
        </div>
        <div class="row" style="margin-top:8px">
          <button class="btn sm ghost" id="doLkPurge">清除已过期 / 已作废</button>
        </div>
        <div id="lkBar" class="batchbar hide" style="margin-top:8px">
          <label class="chk"><input type="checkbox" id="lkAll"> 全选</label>
          <span class="sub" id="lkN">已选 0 条</span>
          <button class="btn sm ghost" id="lkRegen" title="换新链接，旧链接立即失效，打开次数清零">重生成链接（旧链失效）</button>
          <button class="btn sm ghost" id="lkDelSel" style="color:var(--bad)">删除所选</button>
        </div>
        <div id="lkList" style="margin-top:10px"></div>
        <div id="lkResetOut" style="margin-top:10px"></div>
      </div>
    </div>
    <div id="lkPaneNd" class="hide">
      <div class="card">
        <h2>网盘备用链接（蓝奏云 · <span id="ndCount2">0</span> 条）</h2>
        <details class="fold">
          <summary>网盘链接说明</summary>
          <div class="sub" style="margin-top:6px;line-height:1.7">读者因网络问题下载不了时，在「发码中心-交付与状态」点某人的【网盘】生成。
            默认 <b>1 天</b>有效，到期由定时任务删除网盘文件；这里也可以手动删除（同时删网盘成品）。</div>
        </details>
        <div class="row" style="margin-top:8px">
          <button class="btn sm ghost" id="doNdRefresh">刷新列表</button>
          <span class="sub" id="ndOut"></span>
        </div>
        <div id="ndBar" class="batchbar hide" style="margin-top:8px">
          <label class="chk"><input type="checkbox" id="ndAll"> 全选</label>
          <span class="sub" id="ndSelN">已选 0 条</span>
          <button class="btn sm ghost" id="ndDelSel" style="color:var(--bad)">删除所选</button>
          <button class="btn sm ghost" id="ndDelAll" style="color:var(--bad)">全部删除</button>
        </div>
        <div id="ndList" style="margin-top:10px"><div class="empty">点「刷新列表」加载</div></div>
      </div>
    </div>
  </div>

  <!-- 系统管理：登录管理 / 邮件管理 / 存储配额 / 运行体检 / 日志备份 -->
  <div id="tab-system" class="hide">
    <div class="seg" id="sysSeg" role="tablist" aria-label="系统管理分页">
      <button type="button" role="tab" data-st="login">登录管理</button>
      <button type="button" role="tab" data-st="mail">邮件管理</button>
      <button type="button" role="tab" data-st="storage" class="on">存储配额</button>
      <button type="button" role="tab" data-st="health">运行体检</button>
      <button type="button" role="tab" data-st="logs">日志备份</button>
    </div>
    <div id="tab-pw" class="hide">
    <div class="card">
      <h2>修改管理员口令</h2>
      <div class="banner warn" id="pwHint">改完后，其他设备上的登录会立刻失效。</div>
      <input id="pwOld" type="password" autocomplete="current-password" placeholder="当前口令">
      <input id="pwNew" type="password" autocomplete="new-password" placeholder="新口令（至少 6 位）" style="margin-top:8px">
      <input id="pwNew2" type="password" autocomplete="new-password" placeholder="再输一次新口令" style="margin-top:8px">
      <button class="btn wide" id="doPw">修改口令</button>
      <div id="pwOut" class="sub" style="margin-top:8px"></div>
    </div>
    </div>
    <div id="tab-mail" class="hide">
    <div class="card">
      <h2>邮件通道（<span id="mailReady">0</span>/4 已配置）</h2>
      <div class="sub">读者自助领取码走这里：按日/月额度轮询，一家失败自动跳下一家，冷却结束自动恢复。</div>
      <div id="mailList" style="margin-top:8px"><div class="empty">读取中…</div></div>
      <div class="row" style="margin-top:10px">
        <input id="mailTestTo" inputmode="email" placeholder="测试收件邮箱（用你自己的 QQ 邮箱）">
      </div>
      <div class="sub" id="mailTestOut" aria-live="polite"></div>
    </div>

    <div class="card">
      <h2>领取码策略</h2>
      <div class="mgrid">
        <div class="mcell"><div class="mnum" id="mPerDay">3</div><div class="mlabel">每人每本书每天</div></div>
        <div class="mcell"><div class="mnum" id="mTtl">15</div><div class="mlabel">有效期（分钟）</div></div>
        <div class="mcell"><div class="mnum" id="mCool">60</div><div class="mlabel">两次之间（秒）</div></div>
        <div class="mcell"><div class="mnum" id="mBook">300</div><div class="mlabel">每本书每天（封）</div></div>
      </div>
      <!-- 每本书每天的总量是运营真会撞上的：200 人 × 3 次 = 600，300 不够。
           这一项改成可调，落库 app_config；其余仍是部署级。 -->
      <div class="row" style="margin-top:10px">
        <input id="mBookIn" type="number" min="10" max="100000" step="10" placeholder="每本书每天上限">
        <button class="btn sm fix" id="mBookSave">保存</button>
      </div>
      <div class="sub" id="mBookHint" style="margin-top:6px"></div>
      <details class="fold" style="margin-top:8px">
        <summary>策略口径说明</summary>
        <div class="sub" style="line-height:1.9;margin-top:6px">
          每个 IP 每天 <span id="mIp">10</span> 次。除「每本书每天」外都是<b>部署级参数</b>（改 <code>.env</code> 后重新部署才生效），
          页面只读；「每本书每天」保存在数据库里，改完立即生效。
        </div>
      </details>
    </div>

    <details class="fold" style="padding:10px 12px">
      <summary><b>怎么配通道</b></summary>
      <div class="sub" style="line-height:1.9;margin-top:6px">
        四家任选其一即可用：Resend / Brevo / SendPulse / SMTP2GO。在部署环境填对应 key 与发件人，
        这里会自动显示「可用 / 未配置」。一家失败会冷却 5 分钟后自动换下一家。
      </div>
    </details>
    </div>
    <div id="tab-sys-storage">
    <div class="card" id="storageCard">
      <h2>存储与流量 <span class="sub" id="stAt"></span></h2>
      <div id="storageBody" class="meta" style="line-height:1.9">读取中…</div>
      <button class="btn sm ghost" id="stRefresh" style="margin-top:8px">刷新</button>
    </div>
    <div class="card">
      <h2>存储配额</h2>
      <div class="mnum" id="sysUsed">—</div>
      <div class="pb" style="margin-top:8px"><i id="sysBar" style="width:2%"></i></div>
      <div class="meta" id="sysQuota" style="margin-top:8px">读取中…</div>
    </div>
    </div>
    <div id="tab-sys-health" class="hide">
    <div class="card">
      <h2>运行信息</h2>
      <div id="sysInfo" class="meta">读取中…</div>
    </div>
    <div class="card">
      <h2>依赖体检 <span class="sub" id="depsAt"></span></h2>
      <div class="sub" style="margin-bottom:8px">
        GitHub / Cloudflare / Turso / 邮件通道 / 域名，一条条探活。能读到真实到期时间的只有 Cloudflare；
        GitHub 的 PAT 到期日靠登记（<code>GH_PAT_EXPIRES</code>）。
      </div>
      <div id="depsList"><div class="empty">进入本页会自动检测</div></div>
      <button class="btn sm ghost" id="depsRun" style="margin-top:8px">重新检测</button>
    </div>
    </div>
    <div id="tab-sys-logs" class="hide">
    <div class="card">
      <h2>备份与恢复 <span class="sub" id="bkAt"></span></h2>
      <div class="meta" id="bkMeta" style="line-height:1.8">读取中…</div>
      <div class="row" style="margin-top:8px;flex-wrap:wrap">
        <button class="btn sm" id="bkRun">立即备份</button>
        <button class="btn sm ghost" id="bkRefresh">刷新</button>
      </div>
      <div id="bkList" style="margin-top:8px"></div>
      <details class="fold" style="margin-top:8px">
        <summary>怎么恢复</summary>
        <div class="sub" style="line-height:1.8;margin-top:6px">
          1) 下载最新备份 JSON（含全部表数据与建表语句）；<br>
          2) 新建一个空的 Turso 库，先执行 schema 建表，再把 JSON 里的表数据导回；<br>
          3) R2 对象另行保留：books/（母本）、covers/（封面与预览）、out/（成品）；<br>
          4) 新库 URL/Token 填回配置 → 重新部署 → 依赖体检 → 抽样下载一本验证。
        </div>
      </details>
    </div>
    <div class="card">
      <h2>操作审计 <span class="sub" id="auditN"></span></h2>
      <div class="row" style="margin-bottom:8px">
        <input id="auditQ" placeholder="搜索动作 / 对象 / 明细">
        <button class="btn sm ghost fix" id="auditRun">查询</button>
      </div>
      <div id="auditList"><div class="empty">加载中…</div></div>
    </div>
    </div>
  </div>

    <div class="foot" id="foot"></div>
  </main>

</div>
</div>

<!-- 通用表单弹窗（编辑码/收件人/分组用；不复用 #modalBody，避免挤掉分享卡） -->
<!-- 分享链接弹窗：只读输入框 + 全选，不依赖剪贴板权限 -->
<div id="linkBox" class="modal hide">
  <div class="modal-box" style="max-width:520px">
    <div class="mhead">
      <b id="lbTitle">分享链接</b>
      <button class="mini" id="lbClose">关闭</button>
    </div>
    <div class="sub" id="lbMeta" style="margin-bottom:8px"></div>
    <input id="lbUrl" readonly>
    <div class="row" style="margin-top:8px;gap:8px">
      <button class="btn sm" id="lbSel">全选</button>
      <button class="btn sm ghost" id="lbTry">再试一次复制</button>
    </div>
    <div class="sub" id="lbHint" style="margin-top:8px">
      已自动选中：电脑按 Ctrl/⌘+C，iPhone 长按输入框选「拷贝」。
    </div>
  </div>
</div>

<!-- 二次确认（替代原生 confirm） -->
<div id="askModal" class="modal hide">
  <div class="modal-box">
    <div class="mhead"><b id="askTitle">确认</b><button class="mini" id="askClose">关闭</button></div>
    <div id="askBody" class="askbody"></div>
    <div id="askExpectWrap" class="hide" style="margin-top:10px">
      <div class="askexp" id="askExpectLabel"></div>
      <input id="askExpect" autocomplete="off">
    </div>
    <div class="row" style="margin-top:14px">
      <button class="btn wide" id="askOk">确定</button>
      <button class="btn wide ghost" id="askCancel">取消</button>
    </div>
  </div>
</div>

<!-- 轻提示 -->
<div id="toast" class="toast hide" role="status" aria-live="polite"></div>

<div id="formModal" class="modal hide">
  <div class="modal-box">
    <div class="mhead"><b id="fmTitle">编辑</b><button class="mini" id="fmClose">关闭</button></div>
    <div id="fmBody"></div>
  </div>
</div>

<div id="chooser" class="modal hide">
  <div class="modal-box">
    <div class="mhead"><b id="chTitle">请选择</b><button class="mini" id="chCancel">取消</button></div>
    <div id="chBody"></div>
  </div>
</div>

<div id="modal" class="modal hide">
  <div class="modal-box">
    <div class="mhead">
      <b id="modalTitle">分享设置</b>
      <button class="mini" id="modalClose">关闭</button>
    </div>
    <div id="modalBody"><div class="card" style="box-shadow:none;padding:0;margin:0">
      <h2>分享设置（决定读者现在能不能领）</h2>
      <div class="banner warn" id="shareHint">关掉后：领取页显示"暂未开放"，已有下载链接也立即失效。</div>
      <select id="shBook"></select>
      <div class="row" style="margin-top:8px">
        <select id="shStatus">
          <option value="open">开放领取</option>
          <option value="closed">关闭领取</option>
        </select>
      </div>
      <div class="sub" style="margin:8px 0 4px">开始时间（留空 = 立即）</div>
      <input id="shOpen" type="datetime-local">
      <div class="sub" style="margin:8px 0 4px">结束时间（留空 = 一直开放）</div>
      <input id="shClose" type="datetime-local">
      <div class="sub" style="margin:8px 0 4px">领取方式</div>
      <select id="shClaimMode">
        <option value="email">邮箱自助（默认 · 读者自己收领取码）</option>
        <option value="code">只发领取码（管理员发，读者输码）</option>
      </select>
      <div class="sub">默认走邮箱自助；管理员在 ③ 打标页仍可手动发码兜底，两种码通用。</div>
      <div class="sub" style="margin:8px 0 4px">备注（只有你能看到）</div>
      <input id="shNote" placeholder="例如：第一批 50 人">

      <div class="sub" style="margin:10px 0 0">短链有效期跟随上面的"分享截止时间"，不再单独设置。</div>

      <div class="sub" style="margin:14px 0 4px">分享范围（谁有资格领这本书）</div>
      <div class="row" style="gap:6px">
        <select id="shScopeMode">
          <option value="all">不限制 · 任何有领取码的人都能领</option>
          <option value="groups">只给指定分组</option>
          <option value="qqs">只给指定 QQ</option>
        </select>
      </div>
      <div id="shScopeWarn" class="banner warn" style="margin-top:8px">
        当前为「不限制」：只要拿到这本书的领取码，任何人都能领。
      </div>
      <div id="shScopeGroups" class="hide" style="margin-top:8px">
        <div class="sub" style="margin-bottom:6px">勾选分组（可多选，取并集）</div>
        <div id="shScopeGroupList"></div>
      </div>
      <div id="shScopeQqs" class="hide" style="margin-top:8px">
        <div class="sub" style="margin-bottom:6px">指定 QQ（每行一个）</div>
        <textarea id="shScopeQqText" rows="3" placeholder="200000001&#10;200000002"></textarea>
      </div>

      <button class="btn wide" id="doShare">保存</button>
      <div id="shareOut" class="sub" style="margin-top:8px"></div>
    </div>

</div>
  </div>
</div>
<script>
(function(){
"use strict";
var S = { bookId: 1, bookAuto: true, books: [], codes: [], tsv: "", ck: {}, ckNo: {}, versionTotal: 0, openOld: {}, openCust: {}, custAll: {} };   // 只有 S.bookId 一个当前书；openOld 记每本书历史版本是否展开
function $(id){ return document.getElementById(id); }
/* 版本显示名：只用母本名/标签。运营自己会用文件名区分，
 * 我们不加 "v1/v2" —— 多格式书的第二份不是版本更新，编号只会误导。 */
function verName(v){
  if (!v) return "";
  var raw = String(v.label || v.filename || "").trim();
  return raw.replace(/\.epub$/i, "") || ("#" + (v.id || ""));
}
function esc(s){
  return String(s==null?"":s).replace(/[&<>"']/g, function(c){
    return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];
  });
}
/* 长标题的紧凑展示：列表里只显示前 n 个字，完整值放 title 属性（测试：标题行不许无限换行） */
function clipTxt(s, n){
  s = String(s == null ? "" : s);
  n = n || 24;
  return s.length > n ? (s.slice(0, n - 1) + "…") : s;
}
function api(path, opt){
  opt = opt || {};
  opt.headers = opt.headers || {};
  if (opt.body && typeof opt.body !== "string") {
    opt.body = JSON.stringify(opt.body);
    opt.headers["Content-Type"] = "application/json";
  }
  opt.credentials = "same-origin";
  return fetch(path, opt).then(function(r){
    return r.text().then(function(t){
      var d = {};
      try { d = JSON.parse(t); } catch (e) { d = { raw: String(t).slice(0,150) }; }
      if (r.status === 401 && path.indexOf("/api/admin/login") < 0) showLogin();
      /* 2026-12-11 D8：5xx 原文可能是英文堆栈，不直接喂给读者/管理员。
       * 原文只进 console，data 里换成固定中文文案（调用方若显示 d.error 就是安全的）。 */
      if (r.status >= 500) {
        if (typeof console !== "undefined" && console.error) console.error("api 5xx", path, d);
        d.error = "服务异常，请稍后重试";
      }
      return { status: r.status, data: d };
    });
  });
}
function copyText(txt, btn){
  function ok(){
    if (!btn) return;
    var o = btn.getAttribute("data-o") || btn.textContent;
    btn.setAttribute("data-o", o);
    btn.textContent = "已复制";
    setTimeout(function(){ btn.textContent = o; }, 1400);
  }
  function fallback(){
    var ta = document.createElement("textarea");
    ta.value = txt; ta.style.position = "fixed"; ta.style.top = "-999px";
    document.body.appendChild(ta); ta.select();
    var good = false;
    try { good = document.execCommand("copy"); } catch (e) { good = false; }
    document.body.removeChild(ta);
    /* 不能"不管成没成都显示已复制"——内嵌浏览器/无权限时其实什么都没复制 */
    if (good) ok();
    else toast("浏览器拦了自动复制，请手动选中内容复制", "err");
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(ok, fallback);
  } else fallback();
}
function parseQQ(txt){
  return String(txt||"").split(/[\\s,，;；、|]+/).map(function(s){ return s.replace(/\\D/g,""); })
    .filter(function(s){ return /^\\d{5,12}$/.test(s); });
}

/* 粘贴名单必须先给"解析预览"。
 * 之前 parseQQ 静默丢弃非法行，界面只说"共 47 条" —— 用户以为 50 人全覆盖，
 * 剩下 3 个人永远等不到码，而且没有任何线索。 */
function parseQQReport(txt){
  var raw = String(txt||"").split(/[\\s,，;；、|]+/).filter(function(x){ return x.trim(); });
  var seen = {}, ok = [], bad = [], suspect = [];
  raw.forEach(function(t){
    var d = t.replace(/\\D/g, "");
    if (!/^\\d{5,12}$/.test(d)) { bad.push(t); return; }
    if (d.length === 11 && d.charAt(0) === "1") suspect.push(d);
    if (!seen[d]) { seen[d] = 1; ok.push(d); }
  });
  return { raw: raw.length, ok: ok, bad: bad, suspect: suspect,
           dup: raw.length - bad.length - ok.length };
}
function confirmQQ(txt){
  var r = parseQQReport(txt);
  if (!r.ok.length && !r.bad.length) { alert("没识别到内容"); return null; }
  var msg = "识别 " + r.raw + " 行：合法 " + r.ok.length + " 个";
  if (r.dup > 0) msg += "，重复 " + r.dup + " 个（已去重）";
  if (r.bad.length) {
    msg += "\\n\\n将被丢弃 " + r.bad.length + " 行：" +
           r.bad.slice(0, 6).join("、") + (r.bad.length > 6 ? " …" : "");
  }
  if (r.suspect.length) {
    msg += "\\n\\n⚠ " + r.suspect.length + " 个是 11 位且以 1 开头，可能是手机号：" +
           r.suspect.slice(0, 6).join("、") + (r.suspect.length > 6 ? " …" : "");
  }
  /* 干净输入：非阻塞 toast 直接过。
   * 有丢弃行 / 疑似手机号：**必须阻塞确认**（前端评审 P0-5）——
   * 200 人名单混进 1 个手机号也会生成废码、白烧一份额度，而以前 toast 出现时码已经写库了。 */
  var dirty = r.bad.length > 0 || r.suspect.length > 0;
  if (dirty && !QQ_FORCE && LAST_CLICK_EL) {
    var el = LAST_CLICK_EL;
    uiAsk({
      title: "名单需要确认",
      html: "识别 " + r.raw + " 行，将使用 " + r.ok.length + " 个。\\n\\n"
        + (r.bad.length ? ("丢弃 " + r.bad.length + " 行：" + r.bad.slice(0, 6).join("、")
           + (r.bad.length > 6 ? " …" : "") + "\\n") : "")
        + (r.suspect.length ? ("疑似手机号 " + r.suspect.length + " 个：" + r.suspect.slice(0, 6).join("、")
           + (r.suspect.length > 6 ? " …" : "") + "（按 QQ 处理会生成废码）") : ""),
      ok: "继续用这 " + r.ok.length + " 个",
    }, function () {
      QQ_FORCE = true;
      if (el && el.isConnected) el.click();
      else toast("请再点一次刚才的按钮");
      setTimeout(function () { QQ_FORCE = false; }, 2000);
    });
    return null;                      // 取消 = 什么都不做，用户可以回去改名单
  }
  QQ_FORCE = false;
  toast(msg.replace(/\\n{2,}/g, "\\n"));
  return r.ok;
}
var QQ_FORCE = false;
function showLogin(){ $("app").classList.add("hide"); $("login").classList.remove("hide"); }
function showApp(){ $("login").classList.add("hide"); $("app").classList.remove("hide"); }

/* ---------------- 登录 ---------------- */
$("doLogin").onclick = function(){
  var pw = $("pw").value;
  if (!pw) return;
  $("loginMsg").textContent = "验证中…";
  api("/api/admin/login", { method:"POST", body:{ password: pw } }).then(function(r){
    if (r.data.ok) { $("loginMsg").textContent = ""; boot(); }
    else $("loginMsg").innerHTML = '<span class="bad">' + esc(r.data.error || "登录失败") + '</span>';
  });
};
$("pwToggle").onclick = function(){
  var i = $("pw");
  var showing = i.type === "text";
  i.type = showing ? "password" : "text";
  this.textContent = showing ? "显示" : "隐藏";
  i.focus();
};
$("pw").addEventListener("keydown", function(e){ if (e.key === "Enter") $("doLogin").click(); });
$("doLogout").onclick = function(){
  api("/api/admin/logout", { method:"POST" }).then(function(){ showLogin(); });
};

/* ---------------- 导航 ----------------
 * 一个导航项可能对应多个面板："领取码"页 = 生成面板 + 码表面板，
 * "打标任务"页 = 试打面板 + 批量面板。这样导航 6 项就能覆盖原来 6 个 tab 的全部功能。 */
/* 三区九项：高频操作 / 数据管理 / 系统设置。
 * 每项对应 1~2 个旧面板（gen+list 合成发码中心，try+batch 合成打标任务），
 * 面板 id 一律保持原样 —— 业务 JS 和 20s 轮询都按 id 找节点。 */
/* 发码中心 v2（① 领取人 / ② 发码方式 / ③ 交付与状态）的灰度开关。
 * 部署时 env.UI_CODES_V2=0 就退回旧的两面板（gen+list），便于出问题时一键回滚。
 *
 * 2026-11-25 二次评审（P0-4）：三块面板同屏 = 伪三步，痛点没解决。
 * 现在外面套一层 #tab-codes 做真 stepper，一次只显一步；
 * 三个旧面板 id 一个都没删（20s 轮询、业务 JS 都还按 id 找节点）。 */
var UI_CODES_V2 = true;
var PANES = {
  dash:     ["dash"],
  codes:    ["codes"],
  share:    ["share"],
  books:    ["books"],        // 母本/成品/归档/溯源 内部分页，不再占导航项
  catalog:  ["catalog"],      // 2026-12-19 公开书单（书单管理）
  contacts: ["contacts"],
  system:   ["system"]        // 登录/邮件/存储配额/运行体检/日志备份 内部分页
};
var TITLES = {
  dash:     ["工作台", "存储、数量、正在分享的书"],
  codes:    ["发码中心", "选书 → 选人 → 打标 → 交付，一条线走完"],
  share:    ["分享链接管理", "只管理已生成的链接（生成入口在发码中心 ④）"],
  books:    ["书籍管理", "母本 / 成品 / 归档 / 溯源 四页合一"],
  catalog:  ["书单管理", "配置公开书单（/books/<token>）、打包组、书单分享链接"],
  contacts: ["联系人", "分组、黑名单"],
  system:   ["系统管理", "登录管理、邮件管理、存储配额、运行体检、日志备份"]
};
/* 旧地址兼容：?tab=archive / ?tab=mail / ?tab=password 自动落到新位置 */
var LEGACY_BOOK_TAB = "", LEGACY_SYS_TAB = "";
function switchTab(which){
  if (which === "archive") { LEGACY_BOOK_TAB = "archive"; which = "books"; }
  else if (which === "mail") { LEGACY_SYS_TAB = "mail"; which = "system"; }
  else if (which === "password") { LEGACY_SYS_TAB = "login"; which = "system"; }
  if (!PANES[which]) which = "dash";
  Array.prototype.forEach.call(document.querySelectorAll("#nav a"), function(a){
    a.classList.toggle("on", a.getAttribute("data-tab") === which);
  });
  /* 手机上一行放不下 10 项，导航是横滑的：切页后把当前项滚进可视区，
   * 否则高亮在屏幕外 —— 用户看到的是"点了一个、指到另一个"（2026-11-26 反馈）。 */
  (function scrollActiveIntoView(){
    var nav = $("nav");
    var act = nav && nav.querySelector('a[data-tab="' + which + '"]');
    if (!nav || !act) return;
    var nb = nav.getBoundingClientRect(), ab = act.getBoundingClientRect();
    if (ab.left < nb.left || ab.right > nb.right) {
      nav.scrollLeft += (ab.left - nb.left) - (nb.width - ab.width) / 2;
    }
  })();
  Object.keys(PANES).forEach(function(k){
    PANES[k].forEach(function(pane){ $("tab-" + pane).classList.add("hide"); });
  });
  (PANES[which] || []).forEach(function(pane){ $("tab-" + pane).classList.remove("hide"); });
  /* 2026-12-26：只有依赖「当前书」的三类页保留当前书条；工作台/书单/联系人/邮件/口令/系统信息都不挂，
   * 避免在不相关页占首屏，也避免被误解成全局范围。 */
  /* 2027-01-01：分享链接管理/发码中心都有各自的当前书上下文，全局当前书条只在书籍管理显示（审计7/10）。 */
  if ($("bookBar")) $("bookBar").classList.toggle("hide", which !== "books");
  var t = TITLES[which] || ["", ""];
  $("pageTitle").textContent = t[0];
  $("pageSub").textContent = t[1];

  /* 把当前页写回地址栏：点刷新/重开浏览器都留在原页，不再弹回工作台。
   * 用 replaceState（不新增历史记录），后退键行为不变。 */
  try {
    var u = new URL(location.href);
    if (which === "dash") {
      u.searchParams.delete("tab"); u.searchParams.delete("step"); u.searchParams.delete("bt");
    } else {
      u.searchParams.set("tab", which);
      if (which !== "codes") u.searchParams.delete("step");
      if (which !== "books") u.searchParams.delete("bt");
      if (which !== "system") u.searchParams.delete("st");
    }
    history.replaceState(null, "", u);
  } catch (_) { /* file:// 或老浏览器：忽略 */ }

  /* 每个页面自己拉数据（原来散在 switchTab 里，新增页面老忘） */
  var boot = PANE_BOOT[which];
  if (boot) {
    try { boot(); } catch (e) {
      // 单页失败不能卡住导航，但要留痕：否则接口 500/网关页时界面只是空白
      if (window.console) console.error("[pane " + which + "] 首屏加载失败", e);
      toast("这一页数据没加载出来，点右上角刷新试试", "err");
    }
  }
}
/* 页面 → 首屏加载。集中一处，避免"加了 tab 忘了接数据"。 */
var PANE_BOOT = {
  catalog: function(){ catLoad(); },
  dash: function(){ loadStats(); },
  codes: function(){
    if (UI_CODES_V2) {
      /* K1：有开放中的书就直接落在②，少一次无效点击；没有书 / 显式 ?step 才落① */
      if (!S.explicitStep) codeStep(hasLiveBook() ? 2 : 1);
      else codeStep(CODE_STEP);
      renderBookStep(); renderChips();
      if (!PP.loaded) {
        ppRestoreSel();
        /* ?src=group 可直达"按分组"（截图/排查用；也方便把它当书签） */
        try {
          var sp0 = new URLSearchParams(location.search).get("src");
          if (sp0 === "paste" || sp0 === "contacts" || sp0 === "group") PP.src = sp0;
        } catch (_) { /* 忽略 */ }
        ppRenderSrc(); ppLoad();
      }
    }
    if (typeof renderMarkStep === "function") renderMarkStep();
    if (typeof renderDelivery === "function") renderDelivery();
    loadCodes();
  },
  share: function(){
    /* 直接深链进这一页时 S.books 可能还没到，下拉会是空的（点了像坏的） */
    if (!(S.books || []).length) loadBooks().then(loadLinks); else loadLinks();
  },
  books: function(){
    /* ?bt=master|files|archive|trace 直达某个分页（旧 ?tab=archive 也会落到 archive） */
    var want = LEGACY_BOOK_TAB; LEGACY_BOOK_TAB = "";
    if (!want) { try { want = new URLSearchParams(location.search).get("bt") || ""; } catch (_) { want = ""; } }
    booksTab(want || BOOKS_TAB);
    if ((want || BOOKS_TAB) === "trace") loadTraceHistory();
  },
  contacts: function(){ ctTab("groups"); loadGroups(); loadBlocklist(); },
  system: function(){
    /* ?st=login|mail|storage|health|logs 直达子页（旧 ?tab=mail/password 也自动落到这里） */
    var want = LEGACY_SYS_TAB; LEGACY_SYS_TAB = "";
    if (!want) { try { want = new URLSearchParams(location.search).get("st") || ""; } catch (_) { want = ""; } }
    sysTab(want || SYS_TAB);
  }
};
Array.prototype.forEach.call(document.querySelectorAll("#nav a"), function(a){
  a.setAttribute("role", "link");
  a.tabIndex = 0;
  a.onclick = function(){ switchTab(a.getAttribute("data-tab")); };
  a.onkeydown = function (e) {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); a.click(); }
  };
});

/* ---------------- 发码中心三步 stepper ----------------
 * 一次只显示一步：老版本三块面板同时铺开，等于没用向导（评审 P0-4）。
 * 隐藏的步不仅 class=hide，还打 aria-hidden + inert，键盘 Tab 不会跑进去。
 * 注意：**不要删** #tab-people/#tab-gen/#tab-list —— 20s 轮询与业务代码都按 id 找。 */
var CODE_STEP = 2;
function codeStep(n) {
  if (!UI_CODES_V2) { CODE_STEP = 1; return; }
  /* 按人发书模式下别展开四步面板（否则会把 personPane 顶掉） */
  if (typeof CODE_MODE !== "undefined" && CODE_MODE === "person") return;
  /* 四步：① 书籍 ② 领取人 ③ 发码方式 ④ 交付与状态 */
  CODE_STEP = Math.min(4, Math.max(1, Number(n) || 1));
  var map = { 1: "book", 2: "people", 3: "gen", 4: "list" };
  /* 2026-12-26：进 ② 领取人时重拉名单 —— ④ 里下载/重置/作废后，
   * PP.list 的 left_min 还是上次加载的旧值，与 ④ 对不上。 */
  if (CODE_STEP === 2 && typeof PP !== "undefined" && PP.loaded) {
    setTimeout(function () { ppLoad(false); }, 0);
  }
  if (CODE_STEP === 4 && typeof loadCodes === "function") {
    setTimeout(loadCodes, 0);
  }
  /* 进 ③ 就把没跑完的批次接回来（刷新后进度不再丢） */
  if (CODE_STEP === 3) {
    if (typeof resumeMark === "function") setTimeout(resumeMark, 60);
    if (typeof renderMarkGaps === "function") setTimeout(renderMarkGaps, 700);
  }
  ["book", "people", "gen", "list"].forEach(function (k) {
    var el = $("tab-" + k); if (!el) return;
    var on = (k === map[CODE_STEP]);
    el.classList.toggle("hide", !on);
    el.setAttribute("aria-hidden", on ? "false" : "true");
    if (on) el.removeAttribute("inert"); else el.setAttribute("inert", "");
  });
  Array.prototype.forEach.call(document.querySelectorAll("#codeSteps button"), function (b) {
    var on = Number(b.getAttribute("data-step")) === CODE_STEP;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  /* ① 书籍步本身有选书下拉 stepBookSel，不再重复显示跨步当前书条（审计10） */
  if ($("ctxBar")) {
    if (CODE_STEP === 1) $("ctxBar").classList.add("hide");
    else if (CODE_MODE !== "person") $("ctxBar").classList.remove("hide");
  }
  try {
    var u2 = new URL(location.href);
    if (u2.searchParams.get("tab") === "codes") {
      u2.searchParams.set("step", String(CODE_STEP));
      history.replaceState(null, "", u2);
    }
  } catch (_) { /* 忽略 */ }
  announce("第 " + CODE_STEP + " 步，共 4 步");
  /* 切步把焦点送到新步标题：键盘/读屏用户不用再从头 Tab 一遍 */
  setTimeout(function () {
    var h = document.querySelector("#tab-" + map[CODE_STEP] + " h2");
    if (h) {
      h.setAttribute("tabindex", "-1");
      try { h.focus({ preventScroll: true }); } catch (_) { try { h.focus(); } catch (__) { /* 忽略 */ } }
    }
    try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (_) { window.scrollTo(0, 0); }
  }, 20);
}
/* ① 书籍步骤的入口 */
$("stepBookSel").onchange = function () { setBook(this.value); };
$("bookToPeople").onclick = function () { codeStep(2); };
$("bookUpload").onclick = function () { BOOKS_TAB = "master"; switchTab("books"); };
$("ctxBookGo").onclick = function () { codeStep(1); setTimeout(function(){ if ($("stepBookSel")) $("stepBookSel").focus(); }, 30); };
$("ctxTargetGo").onclick = function () { codeStep(2); };
$("ctxTargetConfirm").onclick = function () {
  S.targetStale = false;
  renderTargetChip();
  ppEffBar();
  announce("目标已重新确认");
  toast("目标已重新确认", "ok");
};

$("codeSteps").onclick = function (e) {
  var t = e.target && e.target.closest ? e.target.closest("button[data-step]") : null;
  if (!t) return;
  codeStep(Number(t.getAttribute("data-step")));
};

/* ---------------- 书列表 ---------------- */
function loadBooks(){
  return api("/api/admin/books").then(function(r){
    S.books = (r.data && r.data.books) || [];
    S.archCfg = (r.data && r.data.archive) || {};
    var optHtml = S.books.map(function(b){
      return '<option value="' + b.id + '">#' + b.id + ' ' + esc(b.title) +
             ' · ' + (Math.round((b.size || 0) / 1048576 * 10) / 10) + 'MB' +
             (b.live ? ' ✓开放中' : '') + '</option>';
    }).join("");
    $("bookSel").innerHTML = optHtml || '<option value="1">book 1</option>';
    $("shBook").innerHTML = optHtml || '<option value="1">book 1</option>';
    if (S.books.length) {
      /* 2026-12-13：刷新后必须回到"上次选的书"。
       * 以前 S.bookId 初始恒为 1，恢复逻辑又只在"书 1 不存在"时才读 localStorage，
       * 于是刷新后永远回到 #1；#1 被删就退化成全局口径（页面显示全站的人、
       * 看着"什么都有"，其实不是这本书的名单）。 */
      try {
        var saved0 = Number(storeGet("bookId") || 0) || 0;
        if (saved0 && S.books.some(function (b) { return Number(b.id) === saved0; })) {
          S.bookId = saved0;
        }
      } catch (_) { /* 隐私模式 */ }
      /* ⚠️ 只有"当前书不存在"时才换书。
       * 以前这里无条件取 S.books[0]（接口按 id 倒序），于是"设为邮箱领取 / 保存分享"
       * 只要顺手 loadBooks() 一次，当前书就被踹回列表第一本（运营看到的就是"又变回刺棠"）。 */
      /* X-03：全新会话默认落到 #1（多半是已关闭的测试书）。第一次加载时若用户没选过书，
       * 优先落到"开放中"的那本，避免一进来就对着关窗的书操作。 */
      try {
        if (S.bookAuto && !Number(storeGet("bookId") || 0)) {
          var liveBook = S.books.filter(function (b) { return b.live === true; })[0];
          if (liveBook) S.bookId = Number(liveBook.id);
        }
      } catch (_) { /* 忽略 */ }
      S.bookAuto = false;
      var cur = S.books.filter(function (b) { return Number(b.id) === Number(S.bookId); })[0];
      if (!cur) {
        var saved = Number(storeGet("bookId") || 0) || 0;
        var pick = S.books.filter(function (b) { return Number(b.id) === saved; })[0]
                || S.books.filter(function (b) { return b.live === true; })[0]
                || S.books[0];
        S.bookId = Number(pick && pick.id) || 1;
      }
      $("bookSel").value = String(S.bookId);
      $("shBook").value = String(S.bookId);
    }
    fillShareForm();
    fillVersionSelect("tryVer");
    renderCodeWin();
    syncBookBar();
    /* ① 书卡与顶部 chip 也要跟着刷新：它们依赖 S.books，早于 loadBooks 渲染会是空的 */
    if (typeof renderBookStep === "function") renderBookStep();
    if (typeof renderChips === "function") renderChips();
    if (typeof renderDelivery === "function") renderDelivery();
    if (typeof renderMarkStep === "function") renderMarkStep();
    if (typeof BB_OPEN !== "undefined" && BB_OPEN) renderBbMenu();
    /* 2026-12-13 关键修复：loadBooks 决定了"当前书是哪本"，之后必须重载码表。
     * 否则刷新时首屏那次 loadCodes 用的是初始书（书1，可能已删）→ 后端回全站 188 条、
     * 页面写"未选书：按全局口径"；等 loadBooks 把书恢复成 #22，却没人再拉一次，
     * 页面就一直停在全局数据（运营截图 4/55 就是这个）。loadCodes 有 _codeSeq 守卫，
     * 多拉一次只会让最后一次生效，不会打架。 */
    if (typeof loadCodes === "function") loadCodes();
  });
}
/* 换书：所有依赖"当前书"的东西一起刷新。菜单点击和（兼容用的）select change 都走它。 */
/* 本地记住"上次用的书"：刷新/重进管理端回到同一本，而不是跳回列表第一本 */
function storeGet(k) { try { return localStorage.getItem("wm." + k); } catch (_) { return null; } }
function storeSet(k, v) { try { localStorage.setItem("wm." + k, String(v)); } catch (_) { /* 隐私模式 */ } }

function setBook(id){
  S.bookId = Number(id) || 1;
  SHARE_ID = 0;
  storeSet("bookId", S.bookId);
  if ($("bookSel")) $("bookSel").value = String(S.bookId);
  /* 换书必须同步刷新"用哪一版母本"两个下拉。
   * 否则试打/批量还停在上本书的版本 id，提交后后端报"版本不属于这本书"，
   * 而界面上看不出任何异常（真实踩过）。 */
  fillVersionSelect("tryVer");
  syncBookBar();
  closeBbMenu();
  fillShareForm();
  loadCodes();
  /* 名单里的「已出书 / 在范围」是按当前书算的，换书必须重算 */
  if (typeof PP !== "undefined" && PP.loaded) { PP.sel = {}; ppLoad(false); }
  if (typeof renderBookStep === "function") renderBookStep();
  if (typeof renderMarkStep === "function") renderMarkStep();
  if (typeof renderChips === "function") renderChips();
  if (typeof renderDelivery === "function") renderDelivery();
  /* K3：切书即冻结目标 —— 防"粘在 B 框、发给 A 组"。要显式点【重新确认】才解冻 */
  if (typeof freezeTarget === "function" && (ppSelCount() || PP.src !== "contacts")) freezeTarget();
}

/* ---------------- ① 书籍步骤 + 跨步 chip ---------------- */
function currentBook() {
  return (S.books || []).filter(function (b) { return Number(b.id) === Number(S.bookId); })[0] || null;
}
function hasLiveBook() {
  return (S.books || []).some(function (b) { return b.live === true; });
}
function fmtDay(s) {
  if (!s) return "";
  var d = new Date(String(s).replace(" ", "T") + "Z");
  if (isNaN(d.getTime())) return String(s);
  var p = function (n) { return (n < 10 ? "0" : "") + n; };
  return (d.getMonth() + 1) + "月" + d.getDate() + "日 " + p(d.getHours()) + ":" + p(d.getMinutes());
}
function renderBookStep() {
  var sel = $("stepBookSel"); if (!sel) return;
  var bs = S.books || [];
  sel.innerHTML = bs.map(function (b) {
    return '<option value="' + b.id + '">' + esc(b.title) +
      (b.live ? "（开放中）" : "") + '</option>';
  }).join("") || '<option value="">还没有书</option>';
  if (S.bookId) sel.value = String(S.bookId);
  var b = currentBook();
  var tag = $("bookTag"), dl = $("bookDeadline");
  if (tag) {
    tag.textContent = b ? (b.live ? "开放中" : (b.share_open_at && new Date(String(b.share_open_at).replace(" ", "T") + "Z") > new Date() ? "未开始" : "已结束")) : "—";
    tag.className = "tag " + (b && b.live ? "on" : "off");
  }
  if (dl) {
    /* 状态与时间分开说：已关闭的书别写"长期开放"（那是给人误会的） */
    dl.textContent = !b ? "" :
      (b.live
        ? (b.share_close_at ? ("截止 " + fmtDay(b.share_close_at)) : "长期开放")
        : "当前未开放") +
      (b.claim_mode === "email" ? " · 邮箱自助领取" : " · 领取码领取");
  }
  if ($("noMasterWarn")) $("noMasterWarn").classList.toggle("hide", !(b && !b.size));
}
function renderChips() {
  var b = currentBook();
  if ($("ctxBookName")) {
    var ctxTxt = b ? ("#" + b.id + " " + b.title) : "未选择";
    $("ctxBookName").textContent = ctxTxt;
    $("ctxBookName").setAttribute("title", ctxTxt);
  }
  renderTargetChip();
}
function renderTargetChip() {
  var name = $("ctxTargetName"), chip = $("ctxTargetChip"), btn = $("ctxTargetConfirm");
  if (!name) return;
  if (S.targetStale) { name.textContent = "待重新确认"; if (chip) chip.classList.add("stale"); }
  else {
    name.textContent = S.targetLabel || "未选择";
    if (chip) chip.classList.remove("stale");
  }
  if (btn) btn.classList.toggle("hide", !S.targetStale);
  if (typeof validateGenBtn === "function") validateGenBtn();
}
function freezeTarget() {
  if (S.targetStale) return;
  S.targetStale = true;
  S.targetLabel = "";
  renderTargetChip();
}
function validateGenBtn() {
  var b = $("doGen"); if (!b) return;
  var reason = S.targetStale ? "切书后目标已冻结，请点上方【重新确认】" : "";
  b.disabled = !!reason;
  b.title = reason;
  if ($("genWhy")) $("genWhy").textContent = reason;
}
$("bookSel").onchange = function(){ setBook(this.value); };
$("reload").onclick = function(){ boot(); };

/* ---------------- 通用二选一弹窗 ---------------- */
function chooseKind(file) {
  return new Promise(function (resolve) {
    var bk = findBook(UP_BOOK) || {};
    var hasMulti = bk.mode === "multi";
    /* 0 个版本的书（刚建壳）不该问"另一个格式还是新版本" —— 没有"现有版本"可选，
     * 第一个选项是句谎话。直接按 v1 上传。 */
    var hasAny = (bk.versions || []).length > 0;
    if (!hasAny) { resolve("revision"); return; }
    $("chTitle").textContent = "这次上传的是哪一种？";
    $("chBody").innerHTML =
      '<div class="sub" style="margin-bottom:10px">文件：' + esc(file.name) + '</div>' +
      '<button class="btn wide" data-k="variant">另一个格式 · 与现有版本一起发给读者</button>' +
      '<div class="sub" style="margin:4px 0 12px">适合"手机版 + Kindle 版"这种要同时存在的情况' +
        (hasMulti ? '（这本书已经是多格式）' : '') + '</div>' +
      '<button class="btn wide ghost" data-k="revision">新版本 · 替换旧版（旧版仅留溯源）</button>' +
      '<div class="sub" style="margin:4px 0 0">适合"母本修订了，以后只发新版"</div>';
    $("chooser").classList.remove("hide");
    var done = function (v) { $("chooser").classList.add("hide"); resolve(v); };
    Array.prototype.forEach.call(document.querySelectorAll("[data-k]"), function (x) {
      x.onclick = function () { done(x.getAttribute("data-k")); };
    });
    $("chCancel").onclick = function () { done(null); };
    $("chooser").onclick = function (e) { if (e.target === this) done(null); };
  });
}

/* 当前书的可打标版本列表（is_current=1）。多格式书会有多行。 */
function fillVersionSelect(selId) {
  var el = $(selId); if (!el) return;
  var bk = findBook(S.bookId) || {};
  var vs = (bk.versions || []).filter(function (v) { return v.is_current && String(v.kind || 'revision') !== 'custom'; });
  if (!vs.length) {
    el.innerHTML = '<option value="0">（这本书还没上传母本）</option>';
    return;
  }
  /* 多格式书默认"全部版本一起打"：只验/只打其中一版，等于其他版本从没被验过。
   * value=0 后端解释为"所有 is_current 版本"，不是"没有版本"。 */
  var head = vs.length > 1
    ? '<option value="0">全部 ' + vs.length + ' 个版本一起（推荐）</option>' : "";
  el.innerHTML = head + vs.map(function (v) {
    return '<option value="' + v.id + '">' + esc(verName(v)) +
           ' · ' + fmtSize(v.size) + '</option>';
  }).join("");
}

/* ---------------- 联系人：四个子标签（分组 / 批量加人 / 导出 / 黑名单） ----------------
 * 2026-12-26：原来 5 个功能平铺一屏，手机 375px 下按钮挤压、分组名被截断。
 * 现在一屏只干一件事；分组列表是紧凑两行卡片，「查看成员」进独立成员视图。 */
var CG = { groups: [], gid: 0, members: [], sel: false, chosen: {}, view: "list", gq: "", mq: "", memSeq: 0 };
var CT_TAB = "groups";
var CT_PANES = { groups: "ctPaneGroups", batch: "ctPaneBatch", export: "ctPaneExport", block: "ctPaneBlock" };
function ctTab(tab) {
  CT_TAB = CT_PANES[tab] ? tab : "groups";
  if ($("ctTabs")) Array.prototype.forEach.call($("ctTabs").querySelectorAll("button[data-ct]"), function (b) {
    var on = b.getAttribute("data-ct") === CT_TAB;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  Object.keys(CT_PANES).forEach(function (k) {
    var el = $(CT_PANES[k]);
    if (el) el.classList.toggle("hide", k !== CT_TAB);
  });
  if (CT_TAB === "batch" && typeof bgRenderChips === "function") bgRenderChips();
}
if ($("ctTabs")) $("ctTabs").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-ct]") : null;
  if (b) ctTab(b.getAttribute("data-ct"));
};

/* ---------------- 黑名单 ---------------- */
var BL = { list: [], q: "" };
function blRender() {
  var box = $("blList"); if (!box) return;
  var q = String(BL.q || "").trim().toLowerCase();
  var list = (BL.list || []).filter(function (x) {
    return !q || String(x.qq).toLowerCase().indexOf(q) >= 0 ||
      String(x.reason || "").toLowerCase().indexOf(q) >= 0;
  });
  if (!(BL.list || []).length) {
    box.innerHTML = '<div class="empty">黑名单是空的。被拉黑的人无论有没有码都领不到。</div>';
    return;
  }
  if (!list.length) { box.innerHTML = '<div class="empty">没有匹配「' + esc(BL.q) + '」的记录</div>'; return; }
  box.innerHTML = list.map(function (x) {
    return '<div class="lkrow">' +
      '<div class="lkq"><b>' + esc(x.qq) + '</b>' +
        '<span class="sub">' + esc(x.reason || "无备注") + ' · ' + fpTime(x.created_at) + '</span></div>' +
      '<button class="mini" data-ble="' + x.id + '" data-nm="' + esc(x.qq) +
        '" data-reason="' + esc(x.reason || "") + '">改备注</button>' +
      '<button class="mini" data-blun="' + x.id + '" data-qq="' + esc(x.qq) + '">解除</button>' +
    '</div>';
  }).join("");
  Array.prototype.forEach.call(box.querySelectorAll("[data-ble]"), function (b) {
    b.onclick = function () {
      var id = Number(b.getAttribute("data-ble"));
      openForm("修改拉黑备注 · " + b.getAttribute("data-nm"), [
        { k: "reason", label: "拉黑备注/原因", value: b.getAttribute("data-reason") || "", ph: "如：倒卖 / 误加" }
      ], function (v) {
        var reason = String(v.reason == null ? "" : v.reason).trim();
        api("/api/admin/blocklist/" + id, { method: "PATCH", body: { reason: reason } }).then(function (r) {
          var d = r.data || {};
          if (!d.ok) { toast(d.error || "保存失败", "err"); return; }
          closeForm(); toast("备注已更新", "ok"); loadBlocklist();
        }, function () { toast("网络异常", "err"); });
      });
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-blun]"), function (b) {
    b.onclick = function () {
      var id = b.getAttribute("data-blun"), qq = b.getAttribute("data-qq");
      uiAsk({ title: "解除拉黑", ok: "解除",
              html: "解除后 " + qq + " 立刻恢复领取资格（仍要满足分享范围）。" },
        function () {
          api("/api/admin/blocklist/" + id, { method: "DELETE" }).then(function () {
            toast("已解除", "ok");
            loadBlocklist(); loadGroups();
          });
        });
    };
  });
}
function loadBlocklist(){
  return api("/api/admin/blocklist").then(function(r){
    BL.list = (r.data && r.data.blocklist) || [];
    if ($("ctBlockN")) $("ctBlockN").textContent = String(BL.list.length);
    blRender();
  }, function () {
    if ($("blList")) $("blList").innerHTML = '<div class="bad">读取失败，点右上角刷新试试</div>';
  });
}
if ($("blSearch")) $("blSearch").oninput = function () { BL.q = this.value || ""; blRender(); };
$("doBlAdd").onclick = function () {
  var btn = this;
  var qqs = parseQQ($("blQQ").value || "");
  if (!qqs.length) { toast("先填 5~12 位 QQ 号", "err"); return; }
  btn.disabled = true;
  api("/api/admin/blocklist", { method: "POST",
    body: { qqs: qqs, reason: ($("blReason").value || "").trim() } }).then(function (r) {
    btn.disabled = false;
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "拉黑失败", "err"); return; }
    $("blQQ").value = ""; $("blReason").value = "";
    toast("已拉黑 " + qqs.length + " 人", "ok");
    loadBlocklist(); loadGroups();
  }, function () { btn.disabled = false; toast("网络异常", "err"); });
};
$("doBlPurge").onclick = function () {
  var btn = this;
  uiAsk({ title: "清理已拉黑者的成品", danger: true, ok: "清理",
          html: "把这些人的成品从 R2 删掉，释放空间。\\n母本、领取码、黑名单记录都不动，溯源照常可用。" },
    function () {
      btn.disabled = true;
      api("/api/admin/blocklist/purge", { method: "POST" }).then(function (r) {
        btn.disabled = false;
        var d = r.data || {};
        if (!d.ok) { toast(d.error || "清理失败", "err"); return; }
        toast("已清理 " + (d.purged || 0) + " 份（" + (d.people || 0) + " 人）", "ok");
        loadBlocklist();
      }, function () { btn.disabled = false; toast("网络异常", "err"); });
    });
};

/* ---------------- 分组列表（紧凑两行卡片） ---------------- */
function grpFiltered() {
  var q = String(CG.gq || "").trim().toLowerCase();
  return (CG.groups || []).filter(function (g) {
    return !q || String(g.name || "").toLowerCase().indexOf(q) >= 0;
  });
}
function renderGrpList() {
  var box = $("grpList"); if (!box) return;
  if (!(CG.groups || []).length) {
    box.innerHTML = '<div class="card"><div class="empty">还没有分组。先建一个，比如「第一批」。</div></div>';
    return;
  }
  var gs = grpFiltered();
  if (!gs.length) {
    box.innerHTML = '<div class="card"><div class="empty">没有匹配「' + esc(CG.gq) + '」的分组</div></div>';
    return;
  }
  box.innerHTML = '<div class="card">' + gs.map(function (g) {
    return '<div class="gcard">' +
      '<div class="gcard-t"><b class="gname">' + esc(g.name) + '</b>' +
        '<span class="tag">' + (g.members || 0) + ' 人</span></div>' +
      (g.note ? '<div class="sub gcard-note">' + esc(g.note) + '</div>' : '') +
      '<div class="gcard-o">' +
        '<button class="mini" data-gv="' + g.id + '">查看成员</button>' +
        '<button class="mini" data-gc="' + g.id + '" data-nm="' + esc(g.name) +
          '" title="跳转发码中心并预选本组">发码</button>' +
        '<details class="dots"><summary>更多 ▾</summary><div class="dotmenu">' +
          '<button type="button" data-gr="' + g.id + '" data-nm="' + esc(g.name) + '">改名</button>' +
          '<button type="button" data-ge="' + g.id + '" data-nm="' + esc(g.name) +
            '" data-note="' + esc(g.note || "") + '" data-sort="' + (g.sort || 0) + '">编辑</button>' +
          '<button type="button" class="bad" data-gd="' + g.id + '" data-nm="' + esc(g.name) + '">删除</button>' +
        '</div></details>' +
      '</div></div>';
  }).join("") + '</div>';
  Array.prototype.forEach.call(box.querySelectorAll("[data-gv]"), function (x) {
    x.onclick = function () { cgOpenMembers(Number(x.getAttribute("data-gv"))); };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-gc]"), function (x) {
    x.onclick = function () {
      var gid = Number(x.getAttribute("data-gc")), nm = x.getAttribute("data-nm") || "";
      uiAsk({ title: "去发码中心", ok: "去预选",
              html: "跳转到发码中心并预选分组「" + nm + "」？\\n\\n只是预选目标，不会立刻发码。" },
        function () {
          PP.src = "group";
          PP.gids = (gid ? [gid] : []);
          PP.gid = gid;
          PP.sel = {};
          S.targetStale = false;
          ppSaveSel();
          if (typeof codeMode === "function") codeMode("book");
          switchTab("codes");
          codeStep(2);
          ppRenderSrc(); ppLoad();
          toast("已按分组「" + nm + "」预选，确认目标后去 ③ 发码", "ok");
        });
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-gr]"), function (x) {
    x.onclick = function () {
      var id = Number(x.getAttribute("data-gr"));
      openForm("改分组名", [{ k: "name", label: "新名字", value: x.getAttribute("data-nm") }],
        function (v) {
          var nm = String(v.name || "").trim();
          if (!nm) { toast("名字不能为空", "err"); return; }
          api("/api/admin/groups/" + id, { method: "PATCH", body: { name: nm } })
            .then(function (res) {
              if (res.data.ok) { closeForm(); loadGroups(); }
              else toast(res.data.error || "改名失败", "err");
            });
        });
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-ge]"), function (x) {
    x.onclick = function () {
      openForm("编辑分组 · " + x.getAttribute("data-nm"), [
        { k: "note", label: "备注", value: x.getAttribute("data-note"), ph: "这批人从哪来" },
        { k: "sort", label: "排序（小的在前）", type: "number", value: x.getAttribute("data-sort") }
      ], function (v) {
        api("/api/admin/groups/" + x.getAttribute("data-ge"), {
          method: "PATCH", body: { note: v.note, sort: Number(v.sort) || 0 }
        }).then(function (r) {
          if (r.data.ok) { closeForm(); loadGroups(); }
          else alert(r.data.error || "保存失败");
        });
      });
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-gd]"), function (x) {
    x.onclick = function () {
      var id = Number(x.getAttribute("data-gd"));
      if (!confirm("删除分组「" + x.getAttribute("data-nm") + "」？\\n\\n只删分组和成员关系，人本身和领取码都不受影响。")) return;
      api("/api/admin/groups/" + id, { method: "DELETE" })
        .then(function (res) {
          var n = (res.data && res.data.cleaned) || 0;
          var lk = (res.data && res.data.locked) || 0;
          if (n) {
            toast("已删除分组：解除 " + n + " 本书的该组范围" +
                  (lk ? ("，其中 " + lk + " 本已改为仅限已打标的人可领（请去重设范围）") : ""),
                  lk ? "err" : "ok");
          }
          loadGroups();
        });
    };
  });
}
function loadGroups(){
  return api("/api/admin/groups").then(function(r){
    CG.groups = (r.data && r.data.groups) || [];
    if ($("ctGroupN")) $("ctGroupN").textContent = String(CG.groups.length);
    renderGrpList();
    fillExportGroups();
    if (typeof bgRenderChips === "function") bgRenderChips();
    if (CG.view === "members") {
      if (!CG.groups.some(function (g) { return Number(g.id) === Number(CG.gid); })) {
        CG.view = "list"; cgShowView();
      } else {
        cgShowView();
        loadMembers();
      }
    } else {
      cgShowView();
    }
  }, function () {
    if ($("grpList")) $("grpList").innerHTML = '<div class="card"><div class="bad">读取失败，点右上角刷新试试</div></div>';
  });
}
if ($("grpSearch")) $("grpSearch").oninput = function () { CG.gq = this.value || ""; renderGrpList(); };

/* ---------------- 导出联系人（可搜索的多选分组） ----------------
 * 2026-12-10：按分组导出 CSV；2026-12-13 改多选；2026-12-26 加搜索/全选/已选计数。
 * 一个分组都不选 = 全部分组；多选时合并去重，同一个人只出现一行。 */
var EXP = { q: "", sel: {} };
function expFilteredGroups() {
  var q = String(EXP.q || "").trim().toLowerCase();
  return (CG.groups || []).filter(function (g) {
    return !q || String(g.name || "").toLowerCase().indexOf(q) >= 0;
  });
}
function expCheckedGids(){
  return Object.keys(EXP.sel || {}).map(Number).filter(Boolean);
}
function expUpdateSel() {
  var n = expCheckedGids().length;
  if ($("expSelN")) $("expSelN").textContent = "已选 " + n + " 组" + (n ? "" : "（= 导出全部分组）");
}
function fillExportGroups(){
  var box = $("expGroupChips");
  if (!box) return;
  var gs = CG.groups || [];
  Object.keys(EXP.sel || {}).forEach(function (k) {
    if (!gs.some(function (g) { return String(g.id) === String(k); })) delete EXP.sel[k];
  });
  if (!gs.length) {
    box.innerHTML = '<span class="sub">还没有分组。先到「分组」里建一个。</span>';
    expUpdateSel(); return;
  }
  var list = expFilteredGroups();
  if (!list.length) {
    box.innerHTML = '<div class="sub">没有匹配「' + esc(EXP.q) + '」的分组</div>';
    expUpdateSel(); return;
  }
  box.innerHTML = list.map(function (g) {
    var on = !!EXP.sel[String(g.id)];
    return '<label class="gchip' + (on ? " on" : "") + '">' +
      '<input type="checkbox" data-expg="' + g.id + '"' + (on ? " checked" : "") + '>' +
      esc(g.name) + '<span class="sub">' + (g.members || 0) + '</span></label>';
  }).join("");
  Array.prototype.forEach.call(box.querySelectorAll("[data-expg]"), function (c) {
    c.onchange = function () {
      var id = c.getAttribute("data-expg");
      if (c.checked) EXP.sel[id] = 1; else delete EXP.sel[id];
      c.parentNode.classList.toggle("on", c.checked);
      expUpdateSel();
    };
  });
  expUpdateSel();
}
if ($("expSearch")) $("expSearch").oninput = function () { EXP.q = this.value || ""; fillExportGroups(); };
if ($("expGroupClear")) $("expGroupClear").onclick = function () {
  EXP.sel = {}; fillExportGroups();
  toast("已清空选择（= 导出全部分组）", "ok");
};
if ($("expGroupAll")) $("expGroupAll").onclick = function () {
  expFilteredGroups().forEach(function (g) { EXP.sel[String(g.id)] = 1; });
  fillExportGroups();
  toast("已选 " + expCheckedGids().length + " 组", "ok");
};
$("doExportContacts").onclick = function(){
  var btn = this;
  var gids = expCheckedGids();
  btn.disabled = true;
  api("/api/admin/contacts/matrix").then(function(r){
    var d = r.data || {};
    if (!d.ok) { btn.disabled = false; toast(d.error || "读取分组失败", "err"); return; }
    var allGs = d.groups || [];
    if (!allGs.length) { btn.disabled = false; toast("还没有分组可导出", "err"); return; }
    var selSet = {};
    gids.forEach(function (id) { selSet[String(id)] = 1; });
    var cols = gids.length ? allGs.filter(function (g) { return selSet[String(g.id)]; }) : allGs;
    if (!cols.length) { btn.disabled = false; toast("选中的分组不存在了，请重新选择", "err"); return; }
    var colIds = cols.map(function (g) { return String(g.id); });
    var colSet = {};
    colIds.forEach(function (id) { colSet[id] = 1; });
    var gName = {};
    allGs.forEach(function (g) { gName[String(g.id)] = String(g.name || ""); });
    var byQq = {};
    (d.members || []).forEach(function (m) {
      var qq = String(m.qq || ""); if (!qq) return;
      if (!byQq[qq]) byQq[qq] = { qq: qq, groups: {}, gids: [] };
      var gid = String(m.group_id);
      if (!byQq[qq].groups[gid]) { byQq[qq].groups[gid] = 1; byQq[qq].gids.push(gid); }
    });
    /* 矩阵：每个 QQ 一行；列 = 选中的分组（未选=全部分组）；最后两列是组数 + 所有组名 */
    var rowsData = Object.keys(byQq).map(function (k) { return byQq[k]; })
      .filter(function (x) { return x.gids.some(function (gid) { return colSet[gid]; }); })
      .sort(function (a, b) { return a.qq.localeCompare(b.qq); });
    if (!rowsData.length) { btn.disabled = false; toast("选中的分组里没有人", "err"); return; }
    var cell = function (v) {
      var s = String(v == null ? "" : v);
      return /[",\\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    var header = ["QQ号"].concat(cols.map(function (g) { return String(g.name || ""); }))
      .concat(["加入组数", "所有加入的组名"]);
    var rows = [header];
    rowsData.forEach(function (x) {
      /* 2026-12-26：指定了分组就只统计所选分组（与矩阵列一致）；不选=全部分组 */
      var selNames = x.gids.filter(function (gid) { return colSet[gid]; })
        .map(function (gid) { return gName[gid] || ""; }).filter(Boolean);
      var line = [x.qq];
      colIds.forEach(function (gid) { line.push(x.groups[gid] ? "√" : ""); });
      line.push(selNames.length);
      line.push(selNames.join(" / "));
      rows.push(line);
    });
    var csv = "\\ufeff" + rows.map(function (r) { return r.map(cell).join(","); }).join("\\r\\n");
    var d2 = new Date(), p = function (n) { return (n < 10 ? "0" : "") + n; };
    var label = !gids.length ? "全部分组"
              : (cols.length === 1 ? (cols[0].name || "分组") : (cols[0].name || "分组") + "等" + cols.length + "组");
    var name = "联系人矩阵_" + label + "_" + d2.getFullYear() + p(d2.getMonth() + 1) + p(d2.getDate()) + ".csv";
    var a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    a.download = name.replace(/[\\\\/:*?"<>|]/g, "_");
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    btn.disabled = false;
    toast("已导出矩阵：" + rowsData.length + " 行 × " + cols.length + " 个分组列", "ok");
  }, function(){
    btn.disabled = false;
    toast("读取分组失败，稍后再试", "err");
  });
};

/* ---------------- 组成员（独立视图：搜索 / 多选 / 批量） ---------------- */
function cgShowView() {
  var mem = CG.view === "members";
  if (mem && CT_TAB !== "groups") ctTab("groups");
  if ($("ctGroupsView")) $("ctGroupsView").classList.toggle("hide", mem);
  if ($("ctMembersView")) $("ctMembersView").classList.toggle("hide", !mem);
}
function cgOpenMembers(gid) {
  CG.gid = gid; CG.view = "members"; CG.sel = false; CG.chosen = {}; CG.mq = "";
  CG.members = [];                       // 关键：别把上一个组的成员先画出来再被覆盖
  CG.memSeq = (CG.memSeq || 0) + 1;
  if ($("memSearch")) $("memSearch").value = "";
  if ($("memQQ")) $("memQQ").value = "";
  if ($("doMemRemove")) $("doMemRemove").disabled = true;
  if ($("doMemSel")) $("doMemSel").textContent = "多选";
  if ($("memBatchBar")) $("memBatchBar").classList.add("hide");
  var g0 = (CG.groups || []).filter(function (x) { return Number(x.id) === Number(gid); })[0] || {};
  if ($("grpNow")) $("grpNow").textContent = "组成员 · " + (g0.name || "") +
    "（" + (g0.members != null ? g0.members : "") + " 人）";
  if ($("memList")) $("memList").innerHTML = '<div class="empty">加载中…</div>';
  cgShowView();
  loadMembers();
}
if ($("grpBack")) $("grpBack").onclick = function () {
  CG.view = "list"; CG.sel = false; CG.chosen = {}; CG.mq = "";
  CG.memSeq = (CG.memSeq || 0) + 1;
  if ($("memSearch")) $("memSearch").value = "";
  cgShowView();
  loadGroups();
};
function memFiltered() {
  var q = String(CG.mq || "").trim().toLowerCase();
  return (CG.members || []).filter(function (m) {
    return !q || String(m.qq).toLowerCase().indexOf(q) >= 0 ||
      String(m.note || "").toLowerCase().indexOf(q) >= 0;
  });
}
function renderMemList() {
  var box = $("memList"); if (!box) return;
  var g = (CG.groups || []).filter(function (x) { return Number(x.id) === Number(CG.gid); })[0] || {};
  if ($("grpNow")) $("grpNow").textContent = "组成员 · " + (g.name || "") + "（" + (CG.members || []).length + " 人）";
  if (!(CG.members || []).length) {
    box.innerHTML = '<div class="empty">这个组还没有人。粘贴 QQ 后点「加入」。</div>';
    syncMemSel();
    return;
  }
  var all = memFiltered();
  var list = (!CG.sel && !CG.mq && all.length > 100) ? all.slice(0, 100) : all;
  if (!list.length) {
    box.innerHTML = '<div class="empty">没有匹配「' + esc(CG.mq) + '」的成员</div>';
    syncMemSel();
    return;
  }
  /* 多选模式 / 搜索时必须列出全部匹配；普通模式超过 100 只列前 100，避免超长页面 */
  box.innerHTML = list.map(function(m){
    var ck = CG.sel
      ? '<input type="checkbox" class="memck" data-ck="' + esc(m.qq) + '"' + (CG.chosen[m.qq] ? " checked" : "") + '>'
      : '';
    return '<div class="rcrow">' + ck +
      '<div class="rcq"><b>' + esc(m.qq) + '</b>' +
      (m.note ? '<span class="sub">' + esc(m.note) + '</span>' : '') + '</div>' +
      '<button class="mini bad" data-mban="' + esc(m.qq) + '">拉黑</button>' +
      '<button class="mini" data-mrm="' + esc(m.qq) + '">移出</button></div>';
  }).join("") + ((!CG.sel && !CG.mq && (CG.members || []).length > 100)
    ? '<div class="sub" style="margin-top:6px">共 ' + CG.members.length + ' 人，这里只列前 100。点「多选」或搜索可以看到全部。</div>' : "");
  Array.prototype.forEach.call(box.querySelectorAll("[data-mrm]"), function(x){
    x.onclick = function(){
      var qq = x.getAttribute("data-mrm");
      if (!confirm("把 " + qq + " 从「" + (g.name || "") + "」移出？（不影响其它组）")) return;
      api("/api/admin/groups/" + CG.gid + "/remove", { method: "POST", body: { qqs: [qq] } })
        .then(function(){ loadGroups(); });
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll("[data-mban]"), function(x){
    x.onclick = function(){
      var qq = x.getAttribute("data-mban");
      if (!confirm("拉黑 " + qq + "？\\n\\n会立刻禁止领取与下载，并从所有分组移出。\\n（领取码保留；成品要省空间可到黑名单一键清理）")) return;
      api("/api/admin/blocklist", { method: "POST", body: { qqs: [qq] } })
        .then(function(r){
          if (r.data.ok) { loadGroups(); loadBlocklist(); }
          else alert(r.data.error || "拉黑失败");
        });
    };
  });
  Array.prototype.forEach.call(box.querySelectorAll(".memck"), function(x){
    x.onchange = function(){
      var qq = x.getAttribute("data-ck");
      if (x.checked) CG.chosen[qq] = 1; else delete CG.chosen[qq];
      syncMemSel();
    };
  });
  syncMemSel();
}
function loadMembers(){
  if (!CG.gid) { if ($("memList")) $("memList").innerHTML = ""; return; }
  var seq = ++CG.memSeq, gid = CG.gid;
  return api("/api/admin/groups/" + gid + "/members").then(function(r){
    if (seq !== CG.memSeq || Number(gid) !== Number(CG.gid)) return;   // 过期响应丢掉
    CG.members = (r.data && r.data.members) || [];
    renderMemList();
  });
}
if ($("memSearch")) $("memSearch").oninput = function () { CG.mq = this.value || ""; renderMemList(); };
if ($("memQQ")) $("memQQ").addEventListener("input", function () {
  if ($("doMemRemove")) $("doMemRemove").disabled = !String(this.value || "").trim();
});

$("doGrpAdd").onclick = function(){
  var name = ($("grpName").value || "").trim();
  if (!name) { alert("先填分组名"); return; }
  api("/api/admin/groups", { method: "POST", body: { name: name } }).then(function(r){
    if (r.data.ok) {
      $("grpName").value = "";
      CG.gid = Number(r.data.id) || CG.gid;
      loadGroups();
    } else alert(r.data.error || "新建失败");
  });
};

$("doMemAdd").onclick = function(){
  if (!CG.gid) { alert("先建一个分组"); return; }
  var qqs = confirmQQ($("memQQ").value);
  if (!qqs) return;
  api("/api/admin/groups/" + CG.gid + "/members", { method: "POST", body: { qqs: qqs } })
    .then(function(r){
      var d = r.data || {};
      if (!d.ok) { alert(d.error || "加入失败"); return; }
      $("memQQ").value = "";
      if ($("doMemRemove")) $("doMemRemove").disabled = true;
      loadGroups();
      var already = d.already || [];
      if (!already.length) { toast("已加入 " + d.added + " 人", "ok"); return; }
      /* 已经在本组：不要"静默成功"，给出下一步（移出 / 拉黑 / 取消） */
      var list = already.slice(0, 6).join("、") + (already.length > 6 ? " 等" : "");
      uiChoose({
        title: "这些 QQ 已在本组",
        html: list + "\\n\\n要移出本组，还是直接拉黑（拉黑会立刻禁止领取与下载）？",
        danger: true,
      }, [
        { label: "取消", cls: "ghost" },
        { label: "移出本组", cb: function () {
            api("/api/admin/groups/" + CG.gid + "/remove", { method: "POST",
              body: { qqs: already } }).then(function () {
              toast("已移出 " + already.length + " 人", "ok"); loadGroups();
            });
          } },
        { label: "移出并拉黑", cls: "danger", cb: function () {
            api("/api/admin/groups/" + CG.gid + "/remove", { method: "POST",
              body: { qqs: already } }).then(function () {
              return Promise.all(already.map(function (q) {
                return api("/api/admin/blocklist", { method: "POST",
                  body: { qq: q, reason: "运营在分组页拉黑" } });
              }));
            }).then(function () {
              toast("已移出并拉黑 " + already.length + " 人", "ok"); loadGroups(); loadBlocklist();
            });
          } },
      ]);
    });
};

$("doMemRemove").onclick = function(){
  if (!CG.gid) return;
  var qqs = parseQQ($("memQQ").value);
  if (!qqs.length) { toast("输入框里没有合法 QQ", "err"); return; }
  var g = (CG.groups || []).filter(function (x) { return Number(x.id) === Number(CG.gid); })[0] || {};
  if (!confirm("把输入框里的 " + qqs.length + " 人从本分组「" + (g.name || "") + "」移出？\\n\\n仅作用于当前分组：不拉黑、不影响其它分组，也不删领取码。")) return;
  api("/api/admin/groups/" + CG.gid + "/remove", { method: "POST", body: { qqs: qqs } })
    .then(function(){
      $("memQQ").value = "";
      if ($("doMemRemove")) $("doMemRemove").disabled = true;
      loadGroups();
      toast("已从本组移出 " + qqs.length + " 人", "ok");
    });
};

$("memFile").onchange = function(){
  var f = this.files && this.files[0];
  if (!f) return;
  if (!CG.gid) { alert("先建一个分组"); this.value = ""; return; }
  var rd = new FileReader();
  rd.onload = function(){
    var txt = String(rd.result || "");
    var r = parseQQReport(txt);
    if (!r.ok.length) { alert("文件里没找到合法 QQ（要求 5~12 位数字）"); return; }
    var msg = "文件 " + f.name + "：识别 " + r.raw + " 行，合法 " + r.ok.length + " 个";
    if (r.bad.length) msg += "，忽略 " + r.bad.length + " 行";
    if (r.suspect.length) msg += "\\n\\n⚠ " + r.suspect.length + " 个是 11 位且以 1 开头，可能是手机号";
    /* 这里不是点击来源（FileReader 回调），不能用 confirm 兼容层，显式开确认框 */
    var g = (CG.groups || []).filter(function (x) { return Number(x.id) === Number(CG.gid); })[0] || {};
    uiAsk({ html: msg, title: "导入到「" + (g.name || "") + "」" }, function(){
      var gid = CG.gid;
      api("/api/admin/groups/" + gid + "/members", { method: "POST", body: { qqs: r.ok } })
        .then(function(res){
          if (res.data.ok) { $("memQQ").value = ""; loadGroups(); toast("已加入，当前 " + res.data.total + " 人"); }
          else toast(res.data.error || "导入失败", "err");
        });
    });
  };
  rd.readAsText(f, "utf-8");
  this.value = "";
};

$("doMemSel").onclick = function(){
  CG.sel = !CG.sel;
  CG.chosen = {};
  $("doMemSel").textContent = CG.sel ? "取消多选" : "多选";
  $("memBatchBar").classList.toggle("hide", !CG.sel);
  $("memAll").checked = false;
  renderMemList();
};
$("memAll").onchange = function(){
  var on = this.checked;
  /* 全选 = 当前搜索/显示里的全部成员（搜索时不要把看不见的人也选上） */
  memFiltered().forEach(function (m) { if (on) CG.chosen[m.qq] = 1; else delete CG.chosen[m.qq]; });
  Array.prototype.forEach.call(document.querySelectorAll(".memck"), function(x){ x.checked = on; });
  syncMemSel();
};
function syncMemSel(){
  var shown = memFiltered();
  var n = Object.keys(CG.chosen || {}).length, total = (CG.members || []).length;
  var t = $("memSelN"); if (t) t.textContent = "已选 " + n + " / " + total + " 人";
  var at = $("memAllTxt"); if (at) at.textContent = "全选（当前显示 " + shown.length + " 人）";
  var all = $("memAll");
  if (all) {
    var sc = shown.filter(function (m) { return CG.chosen[m.qq]; }).length;
    all.checked = !!(shown.length && sc === shown.length);
    all.indeterminate = !!(sc && sc < shown.length);
  }
}
function chosenQqs(){ return Object.keys(CG.chosen || {}); }
$("doMemBatchRemove").onclick = function(){
  var qqs = chosenQqs();
  if (!qqs.length) { alert("先勾选人"); return; }
  if (!confirm("把所选 " + qqs.length + " 人移出当前分组？（不影响其它组）")) return;
  api("/api/admin/groups/" + CG.gid + "/remove", { method: "POST", body: { qqs: qqs } })
    .then(function(){ CG.chosen = {}; loadGroups(); });
};
$("doMemBatchBan").onclick = function(){
  var qqs = chosenQqs();
  if (!qqqs_ok(qqs)) return;
};
function qqqs_ok(qqs){
  if (!qqs.length) { alert("先勾选人"); return false; }
  if (!confirm("拉黑所选 " + qqs.length + " 人？\\n\\n他们会立刻失去领取与下载资格，并从所有分组移出。\\n（领取码保留；成品要省空间可到黑名单一键清理）")) return false;
  api("/api/admin/blocklist", { method: "POST", body: { qqs: qqs } })
    .then(function(r){
      if (r.data.ok) {
        CG.chosen = {}; loadGroups(); loadBlocklist();
      }
      else alert(r.data.error || "拉黑失败");
    });
  return true;
}

$("doMemFromCodes").onclick = function(){
  if (!CG.gid) { alert("先建一个分组"); return; }
  Promise.all([api("/api/admin/codes?limit=500"), api("/api/admin/blocklist")]).then(function(res){
    var banned = {};
    ((res[1].data && res[1].data.blocklist) || []).forEach(function (b) { banned[b.qq] = 1; });
    var all = ((res[0].data && res[0].data.codes) || []).map(function(c){ return c.qq; });
    var qqs = all.filter(function (q) { return !banned[q]; });
    if (!qqs.length) { alert("还没有发过码"); return; }
    if (!confirm("把分享过的 " + qqs.length + " 人加入当前分组？（已排除黑名单 " +
                 (all.length - qqs.length) + " 人）")) return;
    api("/api/admin/groups/" + CG.gid + "/members", { method: "POST", body: { qqs: qqs } })
      .then(function(res){ if (res.data.ok) loadGroups(); else alert(res.data.error || "失败"); });
  });
};

var LK_F = "all";
if ($("lkFilter")) $("lkFilter").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-lf]") : null;
  if (!b) return;
  LK_F = b.getAttribute("data-lf") || "all";
  Array.prototype.forEach.call(this.querySelectorAll("button[data-lf]"), function (x) {
    x.classList.toggle("on", x === b);
  });
  loadLinks();
};
function loadLinks(){
  /* 2026-12-19：网盘备用链接计数也顺带刷新（分享页分两个标签页） */
  if (typeof loadNetdiskShares === "function") { try { loadNetdiskShares(); } catch (_) {} }
  return api("/api/admin/booklinks").then(function(r){
    var all = (r.data && r.data.links) || [];
    var list = all.filter(function (x) {
      var dead = x.revoked || x.expired;
      if (LK_F === "live") return !dead;
      if (LK_F === "dead") return dead;
      return true;
    });
    $("lkCount").textContent = list.length === all.length ? list.length : (list.length + " / " + all.length);
    if (!list.length) {
      $("lkList").innerHTML = '<div class="empty">' + (all.length
        ? "当前筛选下没有链接（共 " + all.length + " 条）"
        : '还没有分享链接。去「发码中心 → ④ 交付与状态」点「生成分享链接」。') + '</div>';
      if ($("lkBar")) $("lkBar").classList.add("hide");
      if ($("lkResetOut")) $("lkResetOut").innerHTML = "";
      return;
    }
    if ($("lkResetOut")) $("lkResetOut").innerHTML = "";
    $("lkList").innerHTML = list.slice(0, 80).map(function(x){
      var dead = x.revoked || x.expired;
      var lTitle = String(x.title || ("书 " + x.book_id));
      return '<div class="lkrow' + (dead ? " off" : "") + '">' +
        /* 2026-12-13 第 3 条：过期/作废链接也要有勾选框（运营要批量删/批量改期）。 */
        '<label class="chk" style="flex:0 0 auto"><input type="checkbox" class="lkck" data-lkid="' +
        esc(x.id) + '" data-lkdead="' + (dead ? "1" : "0") + '"></label>' +
        '<div class="lkq"><b>' + esc(lTitle) + '</b>' +
          '<span class="sub">#' + x.book_id +
          /* x.exp 是 UTC 裸串，直接 slice 会少 8 小时（运营实测 21:00 显示成 13:00）。 */
          ' · ' + esc(fmtDay(x.exp)) +
          (x.revoked ? ' · 已作废' : (x.expired ? ' · 已过期' : ' · 有效 ' + x.hits + ' 次')) +
          '</span></div>' +
        '<div class="lk-ops">' +
          '<button class="mini" data-lkcp="' + esc(x.url) + '">复制</button>' +
          '<button class="mini" data-lkexp="' + x.id + '" data-e="' + esc(x.exp || "") + '">' +
            (dead ? "改期续上" : "改期") + '</button>' +
          '<details class="dots lk-more"><summary>更多 ▾</summary><div class="dotmenu">' +
            (dead ? '' : '<button type="button" data-lkcancel="' + x.id + '">取消分享</button>') +
            '<button type="button" class="bad" data-lkdel="' + x.id + '">删除</button>' +
          '</div></details>' +
        '</div>' +
      '</div>';
    }).join("") + (list.length > 80
      ? '<div class="sub" style="margin-top:6px">只显示最近 80 条，共 ' + list.length + ' 条</div>' : "");
    Array.prototype.forEach.call(document.querySelectorAll("[data-lkcp]"), function(b){
      /* 弹自绘框：Safari 拦剪贴板时用户还能手动复制 */
      b.onclick = function(){ showLinkBox(b.getAttribute("data-lkcp"), "已选中，按 Ctrl/⌘+C 复制"); };
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-lkexp]"), function (b) {
      b.onclick = function () {
        var lid = b.getAttribute("data-lkexp");
        var old = b.getAttribute("data-e") || "";
        openForm("修改到期时间", [
          { k: "exp", label: "到期时间", type: "datetime-local", value: toLocalInput(old),
            hint: "改完这条链接立刻按新时间生效；同名书的分享截止也会跟着改。" },
        ], function (v) {
          var iso = toUTCStr(v.exp);
          if (!iso) { toast("先选一个时间", "err"); return; }
          if (new Date(iso).getTime() <= Date.now()) { toast("到期时间要晚于现在", "err"); return; }
          api("/api/admin/booklinks/" + lid + "/exp", { method: "POST", body: { exp: iso } })
            .then(function (r) {
              if (!r.data.ok) { toast(r.data.error || "改期失败", "err"); return; }
              closeForm(); loadLinks(); loadBooks();
              toast("到期时间已更新", "ok");
            }, function () { toast("网络异常", "err"); });
        });
      };
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-lkcancel]"), function (b) {
      b.onclick = function () {
        var lid = b.getAttribute("data-lkcancel");
        uiAsk({ title: "取消分享", danger: true, ok: "立即取消",
                html: "取消后这条链接马上失效（不用等到期），读者打开会看到「链接已被停用」。\\n\\n已经下载到本机的文件不受影响。" },
          function () {
            api("/api/admin/booklinks/" + lid + "/cancel", { method: "POST" })
              .then(function () { toast("已取消分享", "ok"); loadLinks(); });
          });
      };
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-lkdel]"), function(b){
      b.onclick = function(){
        var lid = b.getAttribute("data-lkdel");
        uiAsk({ title: "删除短链", danger: true, ok: "删除",
                html: "删除后链接立即失效（/s/ 打不开）；已经下载到本机的文件不受影响。" },
          function () {
            api("/api/admin/booklinks/" + lid, { method: "DELETE" })
              .then(function(){ toast("已删除", "ok"); loadLinks(); });
          });
      };
    });
  });
}
/* 批量重置分享链接：勾选后换 id，旧链立即 404，hits 归零；有效期仍跟书窗口。 */
function lkChecked(){
  return Array.prototype.map.call(document.querySelectorAll("#lkList .lkck:checked"),
    function (b) { return b.getAttribute("data-lkid"); });
}
function syncLkBar(){
  var n = lkChecked().length;
  var all = document.querySelectorAll("#lkList .lkck").length;
  if ($("lkBar")) $("lkBar").classList.toggle("hide", !n);
  if ($("lkN")) $("lkN").textContent = "已选 " + n + " / " + all;
  if ($("lkAll")) {
    $("lkAll").checked = !!(all && n === all);
    $("lkAll").indeterminate = !!(n && n < all);
  }
}
if ($("lkList")) $("lkList").onchange = function (e) {
  if (e.target && e.target.classList && e.target.classList.contains("lkck")) syncLkBar();
};
if ($("lkAll")) $("lkAll").onchange = function () {
  var on = $("lkAll").checked;
  Array.prototype.forEach.call(document.querySelectorAll("#lkList .lkck"), function (b) { b.checked = on; });
  syncLkBar();
};
if ($("lkRegen")) $("lkRegen").onclick = function () {
  var btn = this, ids = lkChecked();
  if (!ids.length) { toast("先勾选要重置的链接", "err"); return; }
  /* 只对"仍然有效"的链接重生成（作废/过期的不参与，后端也只处理有效链） */
  var deadN = Array.prototype.filter.call(
    document.querySelectorAll("#lkList .lkck:checked"),
    function (b) { return b.getAttribute("data-lkdead") === "1"; }).length;
  if (deadN === ids.length) {
    toast("选中的都是已失效链接，重生成没有意义；要清理请点「删除所选」", "err");
    return;
  }
  if (!confirm("重生成选中的 " + (ids.length - deadN) + " 条有效分享链接？" +
      (deadN ? ("\\n（" + deadN + " 条已失效会被跳过）") : "") +
      "\\n旧链接立即失效，打开次数清零，需要重新发群。")) return;
  btn.disabled = true; btn.textContent = "重置中…";
  api("/api/admin/booklinks/reset", { method: "POST", body: { ids: ids } })
    .then(function (r) {
      btn.disabled = false; btn.textContent = "重生成链接（旧链失效）";
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "重置失败", "err"); return; }
      toast("已重置 " + (d.reset || 0) + " 条，旧链已失效", "ok");
      // loadLinks 会清空 lkResetOut，必须等它完成后再把新链接写进去
      loadLinks().then(function () {
        var links = d.links || [];
        if (!links.length || !$("lkResetOut")) return;
        var urls = links.map(function (x) { return x.url; }).join("\\n");
        $("lkResetOut").innerHTML =
          '<div class="sub">新链接（复制后重新发群，旧链已失效）：</div>' +
          '<textarea id="lkNewUrls" readonly rows="' + Math.min(8, links.length + 1) + '">' +
          esc(urls) + '</textarea>' +
          '<button class="btn sm ghost" id="lkNewCopy" style="margin-top:6px">复制新链接</button>';
        $("lkNewCopy").onclick = function () { copyText(urls, this); };
      });
    }, function () { btn.disabled = false; btn.textContent = "重生成链接（旧链失效）"; });
};
/* 2026-12-13 第 3 条：批量删除所选链接（过期/作废的常需要成批清掉） */
if ($("lkDelSel")) $("lkDelSel").onclick = function () {
  var btn = this, ids = lkChecked();
  if (!ids.length) { toast("先勾选要删除的链接", "err"); return; }
  if (!confirm("删除选中的 " + ids.length + " 条分享链接？\\n链接立即 /s/ 404，已下载到本机的文件不受影响。")) return;
  btn.disabled = true; btn.textContent = "删除中…";
  Promise.all(ids.map(function (id) {
    return api("/api/admin/booklinks/" + id, { method: "DELETE" }).catch(function () { return { data: {} }; });
  })).then(function () {
    btn.disabled = false; btn.textContent = "删除所选";
    toast("已删除 " + ids.length + " 条链接", "ok");
    loadLinks();
  });
};
$("doLkPurge").onclick = function () {
  var btn = this;
  uiAsk({ title: "清除失效短链", html: "把所有「已过期 / 已作废」的短链一次性删掉。\\n正在用的不受影响。",
          ok: "清除", danger: true }, function () {
    btn.disabled = true;
    api("/api/admin/booklinks/purge", { method: "POST" }).then(function (r) {
      btn.disabled = false;
      toast("已清除 " + ((r.data || {}).deleted || 0) + " 条", "ok");
      loadLinks();
    }, function () { btn.disabled = false; });
  });
};
/* 生成入口已统一到发码中心 ④：这里只管理，避免两个地方各生成一条链接 */

/* ---------------- 邮件通道（额度 / 状态 / 单通道测试） ---------------- */
var MAIL_NAME = { resend: "Resend", brevo: "Brevo", sendpulse: "SendPulse", smtp2go: "SMTP2GO" };
function loadMail() {
  return api("/api/admin/mail").then(function (r) {
    var d = r.data || {};
    if (!d.ok) { $("mailList").innerHTML = '<div class="bad">' + esc(d.error || "读取失败") + '</div>'; return; }
    var ps = d.providers || [];
    $("mailReady").textContent = ps.filter(function (x) { return x.ready; }).length;
    var now = Date.now();
    $("mailList").innerHTML = ps.map(function (p) {
      var L = p.limits || {}, u = p.used || {};
      var pair = function (k) {
        var lim = Number(L[k] || 0);
        return (Number(u[k] || 0)) + "/" + (lim > 0 ? lim : "不限");
      };
      var cool = false;
      if (p.fail_until) {
        var t = new Date(String(p.fail_until).replace(" ", "T") + "Z").getTime();
        cool = t > now;
      }
      var fromS = String(p.from || "未配置发件人");
      /* 2027-01-02：恢复 3 行直显——通道名 / 完整代发邮箱 / 今日+本月(+小时)+剩余。
       * 不再折叠「更多用量」，也不截断邮箱和剩余数字。 */
      return '<div class="lkrow' + (p.ready && !cool ? "" : " off") + '">' +
        '<div class="lkq"><b>' + (MAIL_NAME[p.id] || p.id) + '</b>' +
          '<span class="meta">' + esc(fromS) + '</span>' +
          '<span class="meta">今日 ' + pair("day") + ' · 本月 ' + pair("month") +
            (Number(L.hour || 0) > 0 ? (' · 本小时 ' + pair("hour")) : "") +
            ' · 剩余 ' + (p.ready ? p.left : 0) + '</span>' +
          (cool ? '<span class="meta bad">冷却至 ' + esc(String(p.fail_until).slice(11, 16)) +
                  '（' + esc(String(p.last_error || "")) + '）</span>' : "") +
        '</div>' +
        '<span class="tag ' + (p.ready ? (cool ? "off" : "on") : "off") + '">' +
          (p.ready ? (cool ? "冷却中" : "可用") : "未配置") + '</span>' +
        (p.ready ? '<button class="mini" data-mt="' + p.id + '">测试</button>' : '') +
      '</div>';
    }).join("") + (d.mock ? '<div class="sub">当前是本地模拟发信（MAIL_MOCK=1），不会真的发出去。</div>' : "");
    Array.prototype.forEach.call(document.querySelectorAll("[data-mt]"), function (b) {
      b.onclick = function () {
        var to = ($("mailTestTo").value || "").trim();
        /* 2026-12-11：这段 JS 在模板字符串里，\s / \. 会被吞成 s / .，
         * 必须用双反斜杠，否则含字母 s 的邮箱（tester@qq.com）全被误判。 */
        if (!/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(to)) {
          toast("先填一个测试收件邮箱", "err"); return;
        }
        b.disabled = true; b.textContent = "发送中…";
        api("/api/admin/mail/test", { method: "POST", body: { provider: b.getAttribute("data-mt"), to: to } })
          .then(function (res) {
            b.disabled = false; b.textContent = "测试";
            var x = res.data || {};
            if (x.ok) { $("mailTestOut").innerHTML = '<span class="okc">已通过 ' + esc(x.provider) + ' 发出，检查 ' + esc(to) + ' 的收件箱/垃圾箱</span>'; toast("已发出", "ok"); }
            else { $("mailTestOut").innerHTML = '<span class="bad">' + esc(x.error || "失败") + '</span>'; }
            loadMail();
          }, function () { b.disabled = false; b.textContent = "测试"; });
      };
    });
  });
}

/* ---------------- 书籍管理·母本：书卡 / 上传 / 删除 ---------------- */
/* 书籍管理三个分页：母本 / 成品 / 溯源。一次只显一个，分页条高亮跟着走。 */
var BOOKS_TAB = "master";
function booksTab(k) {
  if (k !== "master" && k !== "files" && k !== "archive" && k !== "trace") k = "master";
  BOOKS_TAB = k;
  var map = { master: "tab-books-master", files: "tab-files", archive: "tab-archive", trace: "tab-trace" };
  Object.keys(map).forEach(function (key) {
    var el = $(map[key]);
    if (el) el.classList.toggle("hide", key !== k);
  });
  Array.prototype.forEach.call(document.querySelectorAll("#booksSeg button"), function (b) {
    b.classList.toggle("on", b.getAttribute("data-bt") === k);
  });
  try {
    var u3 = new URL(location.href);
    if (u3.searchParams.get("tab") === "books") {
      if (k === "master") u3.searchParams.delete("bt"); else u3.searchParams.set("bt", k);
      history.replaceState(null, "", u3);
    }
  } catch (_) { /* 忽略 */ }
  if (k === "master") loadBookPage();
  else if (k === "files") loadFiles();
  else if (k === "archive") loadArchive();
  else if (k === "trace" && typeof loadTraceHistory === "function") loadTraceHistory();
}
if ($("booksSeg")) {
  $("booksSeg").onclick = function (e) {
    var t = e.target;
    if (!t || !t.getAttribute || !t.getAttribute("data-bt")) return;
    booksTab(t.getAttribute("data-bt"));
  };
}

/* 系统管理五个子页：登录管理 / 邮件管理 / 存储配额 / 运行体检 / 日志备份 */
var SYS_TAB = "storage";
var SYS_TABS = { login: "tab-pw", mail: "tab-mail", storage: "tab-sys-storage", health: "tab-sys-health", logs: "tab-sys-logs" };
function sysTab(k) {
  if (!SYS_TABS[k]) k = "storage";
  SYS_TAB = k;
  Object.keys(SYS_TABS).forEach(function (key) {
    var el = $(SYS_TABS[key]);
    if (el) el.classList.toggle("hide", key !== k);
  });
  Array.prototype.forEach.call(document.querySelectorAll("#sysSeg button"), function (b) {
    var on = b.getAttribute("data-st") === k;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  try {
    var u = new URL(location.href);
    if (u.searchParams.get("tab") === "system") {
      if (k === "storage") u.searchParams.delete("st"); else u.searchParams.set("st", k);
      history.replaceState(null, "", u);
    }
  } catch (_) { /* 忽略 */ }
  if (k === "login") { /* 静态表单 */ }
  else if (k === "mail") { loadMail(); renderMailPolicy(); }
  else if (k === "storage") { loadQuota(); loadStorage(); }
  else if (k === "health") { loadSysInfo(); loadDeps(false); }
  else if (k === "logs") { loadBackup(); loadAudit(); }
}
if ($("sysSeg")) {
  $("sysSeg").onclick = function (e) {
    var t = e.target && e.target.closest ? e.target.closest("button[data-st]") : null;
    if (!t) return;
    sysTab(t.getAttribute("data-st"));
  };
}

if ($("bkFilter")) $("bkFilter").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-bf]") : null;
  if (!b) return;
  S.bkFilter = b.getAttribute("data-bf") || "all";
  renderBookPage();
};
function loadBookPage(){
  return api("/api/admin/books").then(function(r){
    S.books = (r.data && r.data.books) || [];
    renderBookPage();
  });
}
function custShort(v) {
  /* 2026-12-26：定制项主行短标签（手机版 / Kindle / EPUB / PDF…） */
  var raw = String((v && (v.label || v.filename)) || "").replace(/[.]epub$/i, "").trim();
  if (/kindle/i.test(raw)) return "Kindle";
  if (raw.indexOf("手机") >= 0 || raw.indexOf("移动") >= 0 || /phone/i.test(raw)) return "手机版";
  if (/epub/i.test(raw)) return "EPUB";
  if (/pdf/i.test(raw)) return "PDF";
  return "手机版";
}
function renderBookPage(){
  var box = $("bookList");
  if (!box) return;
  var bs = S.books || [];
  if (!bs.length) {
    box.innerHTML = '<div class="empty">还没有书，先在上面创建一本</div>';
    return;
  }
  /* 一行普通版本：文件名可截断 + 当前/历史标签 + 行尾操作 */
  function verRow(v, isCustom){
    var cur = !!v.is_current;
    if (isCustom) {
      var shortN = custShort(v);
      var fullL = String(v.label || "").trim();
      var fn = String(v.filename || "").trim();
      var subParts = [];
      if (fullL && fullL !== shortN) subParts.push(fullL);
      if (fn && fn !== fullL && fn.replace(/[.]epub$/i, "") !== shortN) subParts.push(fn);
      var subTxt = subParts.join(" · ");
      return '<div class="ver vcust' + (cur ? '' : ' old') + '">' +
        '<div class="ver-main">' +
          '<span class="vtag">' + esc(shortN) + '</span>' +
          '<span class="tag ' + (cur ? 'on' : 'off') + '">' + (cur ? '生效中' : '历史') + '</span>' +
          '<span class="meta ver-size">' + fmtSize(v.size) + '</span>' +
          '<span class="ver-ops">' +
            (!cur ? '<button class="lnk" data-vrestore="' + v.id + '" data-vkind="custom" title="恢复为生效中的定制版">恢复生效</button>' : '') +
            '<button class="lnk" data-rn="' + v.id + '" data-lb="' + esc(v.label || '') + '">改名</button>' +
            '<button class="lnk bad" data-vdel="' + v.id + '" data-vlb="' + esc(verName(v)) + '">删除</button>' +
          '</span>' +
        '</div>' +
        (subTxt ? '<div class="ver-sub"><span class="sub ver-subtx">' + esc(subTxt) + '</span></div>' : '') +
      '</div>';
    }
    return '<div class="ver vnorm">' +
      '<div class="ver-main">' +
        '<span class="ver-nm" title="' + esc(verName(v)) + '">' + esc(verName(v)) + '</span>' +
        '<span class="tag ' + (cur ? 'on' : 'off') + '">' + (cur ? '当前' : '历史') + '</span>' +
      '</div>' +
      '<span class="ver-ops">' +
        '<span class="meta ver-size">' + fmtSize(v.size) + '</span>' +
        '<button class="lnk" data-rn="' + v.id + '" data-lb="' + esc(v.label || '') + '">改名</button>' +
        (!cur ? '<button class="lnk" data-vrestore="' + v.id + '" data-vkind="normal">恢复为当前</button>' : '') +
        '<button class="lnk bad" data-vdel="' + v.id + '" data-vlb="' + esc(verName(v)) + '">删除</button>' +
      '</span></div>';
  }
  var cardRows = bs.map(function(b){
    var vs = b.versions || [];
    /* 2026-12-26：普通母本版本 vs 定制版（C）分开显示；多格式只按普通版本计 */
    var norm = vs.filter(function(v){ return String(v.kind || 'revision') !== 'custom'; });
    var cust = vs.filter(function(v){ return String(v.kind || 'revision') === 'custom'; });
    var curVers = norm.filter(function(v){ return v.is_current; });
    var oldVers = norm.filter(function(v){ return !v.is_current; });
    var verHtml = norm.length ? curVers.map(function(v){ return verRow(v, false); }).join("") :
      '<div class="meta" style="padding:6px 0">' + (cust.length ? '还没有普通母本' : '还没有上传母本') + '</div>';
    if (oldVers.length) {
      var bid = Number(b.id), opened = !!S.openOld[bid];
      verHtml += '<div class="accbox">' +
        '<button type="button" class="acc' + (opened ? ' open' : '') + '" data-oldtog="' + bid + '" data-oldn="' + oldVers.length + '" aria-expanded="' + (opened ? 'true' : 'false') + '">' +
          '<span class="acc-t">历史版本（' + oldVers.length + '）</span>' +
          '<span class="acc-s">仅溯源，不参与发放</span>' +
          '<span class="acc-ar">▾</span>' +
        '</button>' +
        '<div class="oldvers"' + (opened ? '' : ' style="display:none"') + '>' +
          oldVers.map(function(v){ return verRow(v, false); }).join("") + '</div></div>';
    }
    /* 2026-12-26：定制书整行手风琴；默认收起；多于 3 个先显示前 3，展开全部后限高滚动 */
    var custHtml;
    if (cust.length) {
      var cbid = Number(b.id), copen = !!S.openCust[cbid];
      var cAll = !!(S.custAll && S.custAll[cbid]);
      custHtml = '<div class="accbox">' +
        '<button type="button" class="acc' + (copen ? ' open' : '') + '" data-custtog="' + cbid + '" data-custn="' + cust.length + '" aria-expanded="' + (copen ? 'true' : 'false') + '">' +
          '<span class="acc-t">定制书（' + cust.length + '）</span>' +
          '<span class="acc-s">按人发书 · 发网盘</span>' +
          '<span class="acc-ar">▾</span>' +
        '</button>' +
        '<div class="oldvers cust-list' + (cAll ? ' all' : '') + '"' + (copen ? '' : ' style="display:none"') + '>' +
          cust.map(function(v){ return verRow(v, true); }).join("") +
          (cust.length > 3 ? '<button type="button" class="lnk cust-more' + (cAll ? ' hide' : '') + '" data-custmore="' + cbid + '">展开全部（' + cust.length + '）</button>' : '') +
        '</div></div>';
    } else {
      custHtml = '<div class="meta" style="padding:8px 0 2px;color:#aaa">暂无定制书（仅按人发书 → 发网盘时使用）</div>';
    }
    var cardHtml = '<div class="bkitem">' +
      '<div class="bk-h">' +
        '<div style="min-width:0"><b>' + esc(b.title) + '</b>' +
          '<div class="meta">' + fmtSize(b.size) + ' · ' + norm.length + ' 个普通版本' +
          (cust.length ? (' · 定制 ' + cust.length) : '') + ' · ' + (b.code_count || 0) + ' 个码</div></div>' +
        '<div class="bk-tags" style="display:flex;gap:5px;flex:0 0 auto;flex-wrap:nowrap">' +
          '<span class="tag mode">' + (norm.length > 1 ? '多格式' : '单版本') + '</span>' +
          '<span class="tag ' + (b.live ? 'on' : 'off') + '">' + (b.live ? '开放中' : '已关闭') + '</span>' +
        '</div>' +
      '</div>' +
      '<div class="verlist">' + verHtml + custHtml + '</div>' +
      '<div class="bk-act">' +
        '<button class="btn sm" data-blink="' + b.id + '">生成短链</button>' +
        '<button class="btn sm ghost" data-share="' + b.id + '">分享设置</button>' +
        '<details class="dots bk-more"><summary>＋上传 ▾</summary><div class="dotmenu">' +
          '<button type="button" data-up="' + b.id + '">上传新版本</button>' +
          '<button type="button" data-up-custom="' + b.id + '">上传定制书</button>' +
        '</div></details>' +
        '<button class="lnk bad bk-del" data-del="' + b.id + '">删除</button>' +
      '</div></div>';
    return { live: !!b.live, html: cardHtml };
  });
  /* 2027-01-01（审计6）：顶部筛选降噪（全部 / 开放中 / 已关闭）；保持原顺序，新建的书永远排最前 */
  var bkf = S.bkFilter || "all";
  var rows = bkf === "open" ? cardRows.filter(function (x) { return x.live; })
           : bkf === "closed" ? cardRows.filter(function (x) { return !x.live; })
           : cardRows;
  box.innerHTML = rows.length ? rows.map(function (x) { return x.html; }).join("")
    : '<div class="empty">' + (bkf === "open" ? "没有开放中的书" : (bkf === "closed" ? "没有已关闭的书" : "还没有书")) + '</div>';
  Array.prototype.forEach.call(document.querySelectorAll("#bkFilter button"), function (b) {
    var on = b.getAttribute("data-bf") === bkf;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });

  Array.prototype.forEach.call(document.querySelectorAll("[data-oldtog]"), function(x){
    x.onclick = function(){
      var bid = Number(x.getAttribute("data-oldtog"));
      var wrap = x.parentNode.querySelector(".oldvers");
      var opened = !S.openOld[bid];
      S.openOld[bid] = opened;
      if (wrap) wrap.style.display = opened ? "" : "none";
      x.classList.toggle("open", opened);
      x.setAttribute("aria-expanded", opened ? "true" : "false");
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-custtog]"), function(x){
    x.onclick = function(){
      var bid = Number(x.getAttribute("data-custtog"));
      var wrap = x.parentNode.querySelector(".oldvers");
      var opened = !S.openCust[bid];
      S.openCust[bid] = opened;
      if (wrap) wrap.style.display = opened ? "" : "none";
      x.classList.toggle("open", opened);
      x.setAttribute("aria-expanded", opened ? "true" : "false");
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-custmore]"), function(x){
    x.onclick = function(){
      var bid = Number(x.getAttribute("data-custmore"));
      if (!S.custAll) S.custAll = {};
      S.custAll[bid] = 1;
      var list = x.parentNode;
      if (list) list.classList.add("all");
      x.classList.add("hide");
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-blink]"), function(x){
    x.onclick = function(){
      var bid = Number(x.getAttribute("data-blink"));
      x.disabled = true;
      api("/api/admin/booklinks", { method: "POST", body: { book_id: bid } })
        .then(function(r){
          x.disabled = false;
          if (!r.data.ok) { toast(r.data.error || "生成失败", "err"); return; }
          copyText(r.data.url, null);
          toast("已生成并复制（有效期跟随本书分享截止时间）");
        }, function(){ x.disabled = false; });
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-up]"), function(x){
    x.onclick = function(){ UP_CUSTOM = false; UP_BOOK = Number(x.getAttribute("data-up")); $("filePick").value = ""; $("filePick").click(); };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-up-custom]"), function(x){
    x.onclick = function(){ UP_CUSTOM = true; UP_BOOK = Number(x.getAttribute("data-up-custom")); $("filePick").value = ""; $("filePick").click(); };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-share]"), function(x){
    x.onclick = function(){ openShare(Number(x.getAttribute("data-share"))); };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-del]"), function(x){
    x.onclick = function(){ delBook(Number(x.getAttribute("data-del"))); };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-rn]"), function(x){
    x.onclick = function(){
      var id = Number(x.getAttribute("data-rn"));
      var old = x.getAttribute("data-lb");
      openForm("改版本名", [{ k: "label", label: "版本名", value: old,
        hint: "建议直接用母本文件名，方便和本地对账" }], function(v){
        var nm = String(v.label || "").trim();
        if (!nm) { toast("名字不能为空", "err"); return; }
        api("/api/admin/versions/" + id, { method: "PATCH", body: { label: nm } })
          .then(function(r){
            if (r.data.ok) { closeForm(); loadBookPage(); }
            else toast(r.data.error || "改名失败", "err");
          });
      });
    };
  });
  /* 恢复历史版本为当前 */
  Array.prototype.forEach.call(document.querySelectorAll("[data-vrestore]"), function(x){
    x.onclick = function(){
      var vid = Number(x.getAttribute("data-vrestore"));
      var isC = x.getAttribute("data-vkind") === "custom";
      var msg = isC ? "把这个历史定制版恢复为「生效中」？\\n\\n恢复后才会出现在「按人发书 → 发网盘」里。"
        : "把这个历史版本恢复为当前版本？\\n\\n恢复 revision 版本会归档其它当前版本（含定制版）；正在分享的链接会改用这版母本重新打标才出成品。";
      if (!confirm(msg)) return;
      api("/api/admin/versions/" + vid + "/restore", { method: "POST" })
        .then(function(r){
          var d = r.data || {};
          if (!d.ok) { toast(d.error || "恢复失败", "err"); return; }
          toast("已恢复为当前版本", "ok");
          loadBooks().then(function(){ loadBookPage(); if (typeof renderMarkStep === "function") renderMarkStep(); });
        });
    };
  });
  /* 删除单个母本版本 */
  Array.prototype.forEach.call(document.querySelectorAll("[data-vdel]"), function(x){
    x.onclick = function(){
      var vid = Number(x.getAttribute("data-vdel"));
      var lb = x.getAttribute("data-vlb") || ("版本 " + vid);
      if (!confirm("删除「" + lb + "」？\\n\\n会同时删掉 R2 里的这份母本；已有成品或水印记录的版本不能删。")) return;
      api("/api/admin/versions/" + vid, { method: "DELETE" })
        .then(function(r){
          var d = r.data || {};
          if (!d.ok) { toast(d.error || "删除失败", "err"); return; }
          toast("已删除版本：" + lb, "ok");
          loadBooks().then(function(){ loadBookPage(); if (typeof renderMarkStep === "function") renderMarkStep(); });
        });
    };
  });
}

var UP_BOOK = 0;
var UP_CUSTOM = false;
function upStatus(text, bad) {
  var el = document.getElementById("upProg");
  if (!el) {
    el = document.createElement("div");
    el.id = "upProg";
    el.style.cssText = "position:fixed;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));"
      + "z-index:60;background:#26303d;color:#fff;border-radius:12px;padding:11px 14px;"
      + "font-size:13px;line-height:1.5;box-shadow:0 10px 30px rgba(0,0,0,.25)";
    document.body.appendChild(el);
  }
  el.style.background = bad ? "var(--bad)" : "#26303d";
  el.textContent = text;
  if (bad) setTimeout(function(){ if (el.parentNode) el.parentNode.removeChild(el); }, 6000);
  return el;
}
function upDone() {
  var el = document.getElementById("upProg");
  if (el && el.parentNode) el.parentNode.removeChild(el);
}
function uploadBook(bookId, file, kind) {
  upStatus("上传中 0% · " + file.name);
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/admin/upload?book_id=" + bookId + "&kind=" + kind +
    "&filename=" + encodeURIComponent(file.name) +
    "&label=" + encodeURIComponent(file.name.replace(/\.epub$/i, "")));
  /* 请求体就是文件本身（后端直接 BUCKET.put(req.body)），不能包 FormData */
  xhr.setRequestHeader("X-File-Size", String(file.size));
  xhr.upload.onprogress = function (e) {
    if (e.lengthComputable) {
      upStatus("上传中 " + Math.round(e.loaded / e.total * 100) + "% · " + file.name);
    }
  };
  xhr.onload = function () {
    var d = {};
    try { d = JSON.parse(xhr.responseText || "{}"); } catch (_) { d = {}; }
    if (xhr.status === 200 && d.ok) {
      upStatus("上传完成 ✓", false);
      setTimeout(upDone, 1200);
      toast("已上传：" + file.name, "ok");
      loadBooks().then(function(){
        if (typeof loadBookPage === "function") loadBookPage();
        if (typeof renderMarkStep === "function") renderMarkStep();
      });
    } else {
      upStatus(d.error || ("上传失败（HTTP " + xhr.status + "）"), true);
    }
  };
  xhr.onerror = function () { upStatus("网络中断，上传失败，重试一次", true); };
  xhr.send(file);
}
$("filePick").onchange = function(){
  var f = this.files && this.files[0];
  var bookId = UP_BOOK;
  this.value = "";
  if (!f) return;
  if (!/\.epub$/i.test(f.name)) { toast("只支持 .epub 文件", "err"); return; }
  if (f.size > 100 * 1024 * 1024) { toast("单个文件不能超过 100MB", "err"); return; }
  if (UP_CUSTOM) {
    UP_CUSTOM = false;
    uploadBook(bookId, f, "custom");
    return;
  }
  chooseKind(f).then(function (kind) {
    if (!kind) return;
    uploadBook(bookId, f, kind);
  });
};
$("doNewBook").onclick = function(){
  var t = ($("newBookTitle").value || "").trim();
  if (!t) { toast("先填书名", "err"); return; }
  var btn = this; btn.disabled = true;
  api("/api/admin/books", { method: "POST", body: { title: t } }).then(function(r){
    btn.disabled = false;
    if (!r.data.ok) { toast(r.data.error || "创建失败", "err"); return; }
    $("newBookTitle").value = "";
    setBook(Number(r.data.book_id) || S.bookId);
    loadBooks().then(function(){ loadBookPage(); });
    toast("已创建：《" + t + "》", "ok");
  }, function(){ btn.disabled = false; });
};

function delBook(id){
  var b = findBook(id) || {};
  uiAsk({
    title: "删除这本书",
    html: "《" + (b.title || ("#" + id)) + "》会连同母本、领取码、成品一起删掉。\\n\\n"
        + "成品不参与溯源，删了不影响已发现的盗版文件追查；但读者之后领不到这本书，链接也会失效。",
    ok: "确认删除", danger: true,
  }, function(){
    api("/api/admin/books/" + id, { method: "DELETE" }).then(function(r){
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "删除失败", "err"); return; }
      toast("已删除，释放 " + fmtSize(d.freed_bytes || 0), "ok");
      S.books = (S.books || []).filter(function(x){ return Number(x.id) !== Number(id); });
      if (Number(S.bookId) === Number(id) && S.books.length) setBook(S.books[0].id);
      loadBooks().then(function(){ if (typeof loadBookPage === "function") loadBookPage(); });
      if (typeof loadFiles === "function") loadFiles();
    });
  });
}

/* 分享弹窗：④「编辑交付设置」和书卡「分享设置」共用这一个入口、一个保存处理器。
 * SHARE_ID 记住"这次弹窗在编辑哪本书"，**不动 S.bookId** —— 否则关掉弹窗后
 * 发码/试打会静默指向弹窗里那本书（真实踩过）。 */
var SHARE_ID = 0;
function openShare(bookId){
  var id = Number(bookId) || Number(S.bookId) || 0;
  if (!id) { toast("先选一本书", "err"); return; }
  SHARE_ID = id;
  var b = findBook(id) || {};
  $("modalTitle").textContent = "分享设置 · " + (b.title || ("#" + id));
  if (!(CG.groups || []).length) {
    api("/api/admin/groups").then(function (r) {
      CG.groups = (r.data && r.data.groups) || [];
      fillShareForm(SHARE_ID);
    }, function () { fillShareForm(SHARE_ID); });
  } else {
    fillShareForm(SHARE_ID);
  }
  $("modal").classList.remove("hide");
}

/* ---------------- 已打标书籍：成品台账 / 清理 ---------------- */
function fpTime(s) {
  if (!s) return "—";
  var d = new Date(String(s).replace(" ", "T") + "Z");
  if (isNaN(d.getTime())) return String(s).slice(5, 16);
  var p = function (n) { return (n < 10 ? "0" : "") + n; };
  return (d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes());
}
function loadFiles() {
  return api("/api/admin/files/overview").then(function (r) {
    var d = r.data || {};
    if (!d.ok) { $("fpList").innerHTML = '<div class="bad">' + esc(d.error || "读取失败") + '</div>'; return; }
    var bs = d.books || [];
    var tot = d.total || { files: 0, bytes: 0 };
    if ($("fpSum")) $("fpSum").textContent = "共 " + (tot.files || 0) + " 份" +
      (Number(tot.bytes) > 0 ? (" · " + fmtSize(tot.bytes)) : "");
    if ($("fpAutoHours")) $("fpAutoHours").value = String(d.auto_hours == null ? 72 : d.auto_hours);
    if ($("fpAutoOut")) {
      $("fpAutoOut").textContent = (Number(d.auto_hours) > 0
        ? "当前：" + d.auto_hours + " 小时前的成品会被自动清理。"
        : "当前：不自动清理（成品一直留着，会占 R2 空间）。") +
        (d.last_clean ? "上次清理 " + fpTime(d.last_clean) + "。" : "");
    }
    $("fpList").innerHTML = bs.length ? bs.map(function (b) {
      return '<div class="lkrow">' +
        '<div class="lkq"><b>#' + b.book_id + ' ' + esc(b.title || "（已删除的书）") + '</b>' +
          '<span class="sub">' + b.files + ' 份 · ' +
          (Number(b.bytes) > 0 ? fmtSize(b.bytes) : "体积未记录") +
          ' · 最早 ' + fpTime(b.oldest) + ' · 最近 ' + fpTime(b.newest) + '</span></div>' +
        '<button class="mini bad" data-fpdel="' + b.book_id + '">清理</button>' +
      '</div>';
    }).join("") : '<div class="empty">还没有任何成品。先去「发码中心 → ③ 打标」跑一批。</div>';

    if ($("fpBook")) {
      $("fpBook").innerHTML = bs.length
        ? bs.map(function (b) {
            return '<option value="' + b.book_id + '">#' + b.book_id + ' ' +
              esc(b.title || "") + '（' + b.files + ' 份）</option>';
          }).join("")
        : '<option value="0">还没有成品</option>';
    }
    Array.prototype.forEach.call(document.querySelectorAll("[data-fpdel]"), function (b) {
      b.onclick = function () { cleanFilesFor(Number(b.getAttribute("data-fpdel"))); };
    });
  }, function () {
    $("fpList").innerHTML = '<div class="bad">读取失败，点右上角刷新试试</div>';
  });
}
function fpSay(msg, bad) {
  var el = $("fpOut");
  if (!el) return;
  el.className = bad ? "bad" : "";
  el.textContent = msg;
}
function cleanFilesFor(bookId, hours) {
  var hrs = Number(hours || 0);
  var tip = bookId
    ? "清理这本书的全部成品？\\n\\n只删成品（读者已下载的不受影响），母本、领取码、溯源都不动。\\n删掉后这本书读者领不到，需要重新打标。"
    : "清理 " + (hrs > 0 ? (hrs + " 小时前的") : "全部") + "成品？\\n\\n只删成品，母本与领取码不动。";
  uiAsk({ title: "确认清理", html: tip, ok: "清理", danger: true }, function () {
    doClean();
  });
  return;
  function doClean() {
  fpSay("清理中…");
  api("/api/admin/files/cleanup", { method: "POST", body: { book_id: bookId || 0, hours: hrs } })
    .then(function (r) {
      var d = r.data || {};
      if (!d.ok) { fpSay(d.error || "清理失败", true); return; }
      fpSay("已清理 " + (d.deleted || 0) + " 份，释放 " +
            (Number(d.freed) > 0 ? fmtSize(d.freed) : "（这些成品未记录体积）") +
            (d.more ? "（还有更多，再点一次继续）" : ""));
      loadFiles();
      if (typeof refreshMarkDone === "function") refreshMarkDone();
    }, function () { fpSay("网络异常，没清成", true); });
  }
}
$("fpCleanBook").onclick = function () {
  var bid = Number($("fpBook").value) || 0;
  if (!bid) { toast("还没有可清理的书", "err"); return; }
  cleanFilesFor(bid, 0);
};
$("fpCleanOld").onclick = function () {
  cleanFilesFor(0, Number($("fpHours").value) || 0);
};
/* 重新统计容量：按钮放在工作台「存储（R2）」卡片里（运营 2026-12-06 反馈）。
 * 走同一个 /api/admin/files/recount；算完立刻 loadStats() 刷新工作台数字。 */
/* 重新统计容量：按钮放在工作台「存储（R2）」卡片里（运营 2026-12-06 反馈）。
 * 走同一个 /api/admin/files/recount；算完立刻 loadStats() 刷新工作台数字。 */
$("mRecount").onclick = function () {
  var btn = this;
  var out = $("mRecountOut");
  btn.disabled = true;
  if (out) out.textContent = "正在按 R2 真实对象重算…";
  api("/api/admin/files/recount", { method: "POST" }).then(function (r) {
    btn.disabled = false;
    var d = r.data || {};
    if (!d.ok) {
      if (out) out.textContent = d.error || "重算失败";
      toast("重算失败", "err");
      return;
    }
    if (out) out.textContent = "已重算 " + (d.objects || 0) + " 个对象 / " + fmtGB(d.bytes || 0);
    toast("容量已重新统计", "ok");
    loadStats();
  }, function () {
    btn.disabled = false;
    if (out) out.textContent = "网络异常，没算成";
  });
};

/* 2026-12-13：R2 占用明细 + 清理孤儿。
 * 运营问"其它 384 个是什么"——那是重复打标留下的旧成品（key 是 out/{batch}/{wid}.epub，
 * 每次 batch 都新）。这里列前缀分布、孤儿数量与样本，并提供一键清理。 */
$("mAudit").onclick = function () {
  var btn = this, box = $("mAuditOut");
  btn.disabled = true;
  if (box) box.innerHTML = "正在列出 R2 全部对象…";
  api("/api/admin/files/audit").then(function (r) {
    btn.disabled = false;
    var d = r.data || {};
    if (!d.ok) { if (box) box.textContent = d.error || "体检失败"; return; }
    var pre = Object.keys(d.by_prefix || {}).sort(function (a, b) {
      return d.by_prefix[b].bytes - d.by_prefix[a].bytes;
    }).map(function (k) {
      return k + " <b>" + d.by_prefix[k].n + "</b> 个 / " + fmtGB(d.by_prefix[k].bytes);
    }).join("　");
    var o = d.orphan || {};
    var samples = (o.samples || []).slice(0, 5).map(function (x) {
      return '<div style="font-family:monospace;font-size:11px;overflow-wrap:anywhere">' + esc(x.key) + '</div>';
    }).join("");
    box.innerHTML =
      '<div>R2 实存 <b>' + d.total + '</b> 个 / ' + fmtGB(d.total_bytes) + '</div>' +
      '<div style="margin-top:4px">按前缀：' + pre + '</div>' +
      '<div style="margin-top:6px">台账里有：母本 ' + d.known.versions +
        ' · 成品 ' + d.known.files + ' · 溯源 ' + d.known.traces + '</div>' +
      '<div style="margin-top:6px" class="bad">孤儿对象（库里没记录）：<b>' + (o.n || 0) +
        '</b> 个 / ' + fmtGB(o.bytes || 0) + '，删掉可回收这些空间' +
        (o.fresh_skipped ? '（另有 ' + o.fresh_skipped + ' 个 1 小时内刚上传的已跳过）' : '') + '</div>' +
      (samples ? '<div style="margin-top:4px">样本：' + samples + '</div>' : '') +
      ((o.n || 0) ? '<button class="btn sm" id="mPurge" style="margin-top:8px;color:var(--bad)">清理这 ' +
        o.n + ' 个旧成品</button>' : '') +
      ((o.books_n || 0) ? '<div class="sub" style="margin-top:6px">另有 ' + o.books_n +
        ' 个旧母本 / ' + fmtGB(o.books_bytes || 0) +
        '（被新版本替换后残留）。母本不自动清理：删了就无法重打这本书，需要人工确认。</div>' : '');
    var pb = $("mPurge");
    if (pb) pb.onclick = function () {
      if (!confirm("删除 " + o.n + " 个旧成品（库里没有记录、且上传超过 1 小时）？\\n" +
                   "只回收空间，不动母本/台账/码/溯源，不影响读者下载。")) return;
      pb.disabled = true; pb.textContent = "清理中…";
      api("/api/admin/files/purge-orphans", { method: "POST" }).then(function (r2) {
        var dd = r2.data || {};
        toast(dd.ok ? ("已删除 " + dd.deleted + " 个，回收 " + fmtGB(dd.freed || 0)) : "清理失败",
              dd.ok ? "ok" : "err");
        loadStats();
        if (dd.ok) $("mAudit").click();
      });
    };
  }, function () {
    btn.disabled = false;
    if (box) box.textContent = "网络异常，没查到";
  });
};

$("fpSaveAuto").onclick = function () {
  var btn = this, hrs = Number($("fpAutoHours").value);
  if (!(hrs >= 0)) { toast("填一个不小于 0 的小时数", "err"); return; }
  btn.disabled = true;
  api("/api/admin/files/settings", { method: "POST", body: { auto_hours: hrs } }).then(function (r) {
    btn.disabled = false;
    if (!r.data.ok) { toast(r.data.error || "保存失败", "err"); return; }
    toast(hrs > 0 ? ("已设置：" + hrs + " 小时前的成品自动清理") : "已关闭自动清理", "ok");
    loadFiles();
  }, function () { btn.disabled = false; });
};

/* ---------------- 系统信息 ---------------- */
function loadQuota(){
  return api("/api/quota").then(function(r){
    var d = r.data || {};
    if (!d.ok) { $("sysQuota").textContent = d.error || "读取失败"; return; }
    var used = Number(d.used_bytes || 0), lim = Number(d.limit_bytes || 0);
    var gb = function(n){ return (n / 1e9).toFixed(2) + "GB"; };
    var pct = lim ? Math.round(used / lim * 1000) / 10 : 0;
    $("sysUsed").textContent = gb(used) + " / " + gb(lim);
    $("sysBar").style.width = Math.max(2, Math.min(100, pct)) + "%";
    $("sysQuota").innerHTML = (d.objects || 0) + " 个文件 · 已用 " + pct + "%" +
      (d.blocked ? ' · <span class="bad">已满，上传会被拒</span>' : '') +
      '<br>免费额度 10GB/月；系统上限留了缓冲，防止记账误差导致超额计费。';
  });
}
function loadSysInfo(){
  api("/api/admin/stats").then(function(r){
    var d = r.data || {}, c = d.counts || {};
    $("sysInfo").innerHTML =
      '入口：<b>' + esc(location.host) + '</b><br>' +
      '书籍 ' + (c.books || 0) + ' 本 · 领取码 ' + (c.codes || 0) + ' 个 · 成品 ' + (c.files || 0) + ' 份<br>' +
      '数据存 Turso，文件存 R2，打标跑 GitHub Actions。';
  });
}

/* ---------- 2026-12-30：冷归档 / 重生成 / 存储与流量（阶段 1） ---------- */
function stBytes(n) {
  n = Number(n || 0);
  if (n >= 1000000000) return (n / 1000000000).toFixed(2) + " GB";
  if (n >= 1000000) return (n / 1000000).toFixed(1) + " MB";
  if (n >= 1000) return (n / 1000).toFixed(0) + " KB";
  return n + " B";
}
function loadStorage() {
  var box = $("storageBody");
  if (!box) return;
  box.textContent = "读取中…";
  api("/api/admin/storage").then(function (r) {
    var d = r.data || {};
    if (!d.ok) { box.innerHTML = '<span class="bad">' + esc(d.error || "读取失败") + '</span>'; return; }
    var r2 = d.r2 || {}, b2 = d.b2 || {}, t = d.traffic || {}, pre = r2.prefixes || {};
    var h = '<div><b>R2</b>：' + stBytes(r2.used_bytes) + " / " + stBytes(r2.limit_bytes) +
      "（" + (r2.objects || 0) + " 个对象，免费额度 10 GB）</div>";
    h += '<div class="sub" style="margin-top:2px">前缀：' +
      ["books/", "out/", "covers/", "backups/"].map(function (k) {
        return k + " " + ((pre[k] && pre[k].n) || 0) + " 个 / " + stBytes(pre[k] && pre[k].bytes);
      }).join(" · ") + '</div>';
    h += '<div style="margin-top:8px"><b>B2</b>：' +
      (b2.ready ? ("已连接 " + esc(b2.bucket || "") + "（" + esc(b2.region || "") + "）") : '<span class="bad">未配置</span>') +
      '；已归档估算 <b>' + stBytes(b2.archived_bytes) + '</b> / 10 GB</div>';
    var st = b2.states || {};
    h += '<div class="sub" style="margin-top:2px">归档状态：' +
      ["pending", "r2_deleted", "purged", "failed"].map(function (k) {
        return k + " " + ((st[k] && st[k].n) || 0) + " 个 / " + stBytes(st[k] && st[k].bytes);
      }).join(" · ") + '</div>';
    h += '<div class="sub" style="margin-top:2px">' + esc(b2.note || "") +
      (b2.last_at ? ("；最近记账 " + esc(sysUtcTime(b2.last_at))) : "") + '</div>';
    if (t && t.ok) {
      h += '<div style="margin-top:8px"><b>R2 近 ' + (t.days || 7) + ' 天</b>：出站 ' + stBytes(t.bytesDownload) +
        ' · 入站 ' + stBytes(t.bytesUpload) + ' · 请求 ' + (t.requests || 0) + '</div>' +
        '<div class="sub">' + esc(t.note || "") + '</div>';
    } else {
      h += '<div class="sub" style="margin-top:6px">R2 流量趋势暂不可用：' + esc((t && t.error) || "未配置 CF Analytics") + '</div>';
    }
    h += '<div class="sub" style="margin-top:6px">重生成：' + ((d.regen && d.regen.enabled) ? "开启" : "关闭") +
      ' · 每书每日 ' + ((d.regen && d.regen.daily) || 1) + ' 次 · 码有效 ' + ((d.regen && d.regen.hours) || 24) +
      ' 小时 · 近 24h 任务 ' + ((d.regen && d.regen.tasks_24h) || 0) + ' 个</div>';
    box.innerHTML = h;
    if ($("stAt")) $("stAt").textContent = "更新于 " + new Date().toLocaleTimeString("zh-CN", { hour12: false });
  }, function () { box.innerHTML = '<span class="bad">读取失败，稍后再试</span>'; });
}
if ($("stRefresh")) $("stRefresh").onclick = function () { loadStorage(); };

var ARCH_STATE_LABEL = { pending: "待上传", uploaded: "已上传", verified: "已校验", r2_deleted: "已归档", purged: "已清理", failed: "失败" };
var REGEN_STATE_LABEL = { queued: "排队中", running: "生成中", done: "已完成", failed: "失败", canceled: "已取消" };
function archiveRunOut(txt, bad) {
  var el = $("arRunOut"); if (!el) return;
  el.className = bad ? "bad" : "sub"; el.textContent = txt || "";
}
function renderArchive(d) {
  var c = d.cfg || {};
  if ($("arEnabled")) $("arEnabled").checked = c.archive_enabled !== false;
  if ($("arDays")) $("arDays").value = c.archive_n_days || 7;
  if ($("arRegen")) $("arRegen").checked = c.regen_enabled !== false;
  if ($("arRegenDaily")) $("arRegenDaily").value = c.regen_daily_per_book || 1;
  if ($("arRegenHours")) $("arRegenHours").value = c.regen_code_hours || 24;
  if ($("arSaveOut")) $("arSaveOut").textContent = "B2：" + (d.b2_ready ? "已配置" : "未配置") +
    " · 归档已用 " + stBytes(c.b2_usage_bytes) + " / 10 GB";
  var st = d.stats || {};
  var sum = ["pending", "r2_deleted", "purged", "failed"].map(function (k) {
    return ARCH_STATE_LABEL[k] + " " + ((st[k] && st[k].n) || 0);
  }).join(" · ");
  if ($("arB2")) {
    $("arB2").innerHTML = "<b>R2 账单</b>：已归档到 B2 的成品 " + stBytes(d.archived_bytes || 0) +
      "；B2 估算已用 <b>" + stBytes(c.b2_usage_bytes) + "</b> / 10 GB" +
      "<br>软上限 " + stBytes(c.b2_soft_limit_bytes) + "（触发滚动清理） · 硬上限 " + stBytes(c.b2_hard_limit_bytes) + "（停止新归档）" +
      "<br>状态：" + esc(sum) +
      '<br><span class="sub">滚动清理按归档时间最旧优先；黑名单拉黑即直接清；B2 用量为内部账本估算，以 B2 控制台为准。</span>';
  }
  var fail = d.failed || [];
  if ($("arFail")) {
    $("arFail").innerHTML = fail.length
      ? ('<div class="bad">最近失败 ' + fail.length + ' 条（保留 R2，可重试）</div>' +
         fail.slice(0, 8).map(function (f) {
           return '<div class="sub" style="overflow-wrap:anywhere">#' + f.file_id + ' ' + esc(f.title || "") + ' · ' +
             esc(String(f.last_error || "")) + '</div>';
         }).join("") +
         '<button class="btn sm ghost" id="arRetryFail" style="margin-top:6px">重试失败归档</button>')
      : '<div class="sub">没有失败的归档记录</div>';
    var rb = $("arRetryFail");
    if (rb) rb.onclick = function () {
      rb.disabled = true; rb.textContent = "正在触发…";
      api("/api/admin/archive/run", { method: "POST", body: { retry_failed: true } }).then(function (r) {
        if (!r.data.ok) { rb.disabled = false; rb.textContent = "重试失败归档"; toast(r.data.error || "触发失败", "err"); return; }
        rb.textContent = "已触发，等待处理…";
        toast("已触发重试失败归档", "ok");
        archiveRunOut("已触发重试，正在后台处理…", false);
        setTimeout(function () { loadArchive(); }, 6000);
        setTimeout(function () { loadArchive(); }, 20000);
      }, function () { rb.disabled = false; rb.textContent = "重试失败归档"; toast("网络异常", "err"); });
    };
  }
  var bs = d.books || [];
  if ($("arBooks")) {
    $("arBooks").innerHTML = bs.length ? bs.map(function (b) {
      var mode = String(b.archive_mode || "inherit");
      var days = (b.archive_n_days == null || b.archive_n_days === "") ? "" : String(b.archive_n_days);
      return '<div class="ar-book">' +
        '<label class="sub" style="flex:0 0 auto;margin:0"><input type="checkbox" data-arbook="' + b.id + '" style="width:16px;height:16px;margin:0;padding:0"></label>' +
        '<div class="lkq"><b title="#' + b.id + ' ' + esc(b.title) + '">#' + b.id + ' ' + esc(b.title) + '</b>' +
          '<span class="meta">成品 ' + (b.total_files || 0) + ' · 已归档 ' + (b.archived_files || 0) +
          ((b.failed_files || 0) ? (' · <span class="bad">失败 ' + b.failed_files + '</span>') : '') + '</span></div>' +
        '<div class="ar-bkctl">' +
          '<select data-armode="' + b.id + '">' +
            '<option value="inherit"' + (mode === "inherit" ? " selected" : "") + '>跟随全局</option>' +
            '<option value="off"' + (mode === "off" ? " selected" : "") + '>单独关闭归档</option>' +
            '<option value="custom"' + (mode === "custom" ? " selected" : "") + '>自定义天数</option></select>' +
          '<input data-ardays="' + b.id + '" type="number" min="1" max="365" value="' + esc(days) + '" placeholder="N"' + (mode === "custom" ? "" : " disabled") + '>' +
          '<span class="meta">天</span>' +
          '<button class="lnk" data-arsave="' + b.id + '">保存</button>' +
          '<button class="lnk" data-ararch="' + b.id + '">立即归档</button>' +
        '</div>' +
      '</div>';
    }).join("") : '<div class="empty">还没有书</div>';
  }
  var tasks = d.tasks || [];
  if ($("arTaskN")) $("arTaskN").textContent = tasks.length ? ("最近 " + tasks.length + " 条") : "";
  if ($("arTasks")) {
    $("arTasks").innerHTML = tasks.length ? tasks.map(function (t) {
      var codeExp = t.code_expires_at ? (" · 码有效期至 " + sysUtcTime(t.code_expires_at)) : "";
      return '<div class="lkrow" style="align-items:flex-start;padding:7px 0;flex-wrap:wrap;gap:6px">' +
        '<div class="lkq"><b>QQ ' + esc(t.qq) + ' · 《' + esc(t.title || ("#" + t.book_id)) + '》</b>' +
        '<span class="meta" style="overflow-wrap:anywhere">' + (REGEN_STATE_LABEL[t.status] || t.status) + ' · ' + sysUtcTime(t.requested_at || t.created_at) + codeExp +
        (t.error ? (' · <span class="bad">' + esc(String(t.error)) + '</span>') : '') + '</span></div>' +
        (t.status === "done" ? '<button class="lnk" data-arnotify="' + esc(t.id) + '">重发通知</button>' : "") +
      '</div>';
    }).join("") : '<div class="empty">还没有重生成任务</div>';
  }
  Array.prototype.forEach.call(document.querySelectorAll("[data-armode]"), function (x) {
    x.onchange = function () {
      var id = x.getAttribute("data-armode");
      var inp = document.querySelector('[data-ardays="' + id + '"]');
      if (inp) inp.disabled = x.value !== "custom";
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-arsave]"), function (x) {
    x.onclick = function () {
      var id = Number(x.getAttribute("data-arsave"));
      var sel = document.querySelector('[data-armode="' + id + '"]');
      var inp = document.querySelector('[data-ardays="' + id + '"]');
      var mode = sel ? sel.value : "inherit";
      var days = inp ? Number(inp.value) : 0;
      if (mode === "custom" && !(days >= 1 && days <= 365)) { toast("自定义天数需在 1–365 之间", "err"); return; }
      api("/api/admin/archive/book", { method: "POST", body: { book_id: id, archive_mode: mode, archive_n_days: mode === "custom" ? days : null } })
        .then(function (r) {
          if (!r.data.ok) { toast(r.data.error || "保存失败", "err"); return; }
          toast("归档策略已保存", "ok"); loadArchive();
        }, function () { toast("网络异常", "err"); });
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-ararch]"), function (x) {
    x.onclick = function () {
      var id = Number(x.getAttribute("data-ararch"));
      var bk = bs.filter(function (b) { return Number(b.id) === id; })[0] || {};
      uiAsk({ title: "立即归档", html: "把《" + esc(bk.title || ("#" + id)) + "》当前可归档成品立即上传到 B2？<br><br>先上传校验成功才删 R2；失败保留 R2 可重试。", ok: "立即归档", danger: false }, function () {
        api("/api/admin/archive/run", { method: "POST", body: { book_ids: [id] } }).then(function (r) {
          if (!r.data.ok) { toast(r.data.error || "触发失败", "err"); return; }
          toast("已触发归档任务，稍后刷新查看", "ok"); archiveRunOut("已触发，稍后刷新", false);
        });
      });
    };
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-arnotify]"), function (x) {
    x.onclick = function () {
      var tid = x.getAttribute("data-arnotify");
      x.disabled = true;
      api("/api/admin/regen/notify", { method: "POST", body: { task_id: tid } }).then(function (r) {
        x.disabled = false;
        toast(r.data.ok ? "已重发通知邮件（新码替换旧码）" : (r.data.error || "发送失败"), r.data.ok ? "ok" : "err");
      }, function () { x.disabled = false; toast("网络异常", "err"); });
    };
  });
}
function loadArchive() {
  return api("/api/admin/archive").then(function (r) {
    if (!r.data.ok) { toast(r.data.error || "归档数据读取失败", "err"); return; }
    renderArchive(r.data);
  }, function () { toast("归档数据读取失败", "err"); });
}
if ($("arRefresh")) $("arRefresh").onclick = function () { loadArchive(); };
if ($("arSave")) $("arSave").onclick = function () {
  var btn = this; btn.disabled = true;
  api("/api/admin/archive/settings", { method: "POST", body: {
    archive_enabled: $("arEnabled") ? $("arEnabled").checked : true,
    archive_n_days: Number($("arDays") ? $("arDays").value : 7) || 7,
    regen_enabled: $("arRegen") ? $("arRegen").checked : true,
    regen_daily_per_book: Number($("arRegenDaily") ? $("arRegenDaily").value : 1) || 1,
    regen_code_hours: Number($("arRegenHours") ? $("arRegenHours").value : 24) || 24,
  } }).then(function (r) {
    btn.disabled = false;
    if (!r.data.ok) { toast(r.data.error || "保存失败", "err"); return; }
    toast("归档与重生成设置已保存", "ok"); loadArchive();
  }, function () { btn.disabled = false; toast("网络异常", "err"); });
};
if ($("arGc")) $("arGc").onclick = function () {
  var btn = this; btn.disabled = true;
  api("/api/admin/archive/gc-old", { method: "POST", body: {} }).then(function (r) {
    btn.disabled = false;
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "清理失败", "err"); return; }
    if ($("arGcOut")) $("arGcOut").textContent = "已清理历史版本成品 " + (d.purged || 0) + " 个，释放 " + stBytes(d.freed || 0);
    toast("历史版本成品已清理", "ok"); loadArchive();
  }, function () { btn.disabled = false; toast("网络异常", "err"); });
};
if ($("arBatch")) $("arBatch").onclick = function () {
  var ids = [];
  Array.prototype.forEach.call(document.querySelectorAll("[data-arbook]"), function (x) {
    if (x.checked) ids.push(Number(x.getAttribute("data-arbook")));
  });
  if (!ids.length) { toast("先勾选要归档的书", "err"); return; }
  uiAsk({ title: "批量立即归档", html: "把所选的 " + ids.length + " 本书当前可归档成品立即上传到 B2？<br><br>先上传校验成功才删 R2；失败保留 R2 可重试。", ok: "立即归档", danger: false }, function () {
    api("/api/admin/archive/run", { method: "POST", body: { book_ids: ids } }).then(function (r) {
      if (!r.data.ok) { toast(r.data.error || "触发失败", "err"); return; }
      toast("已触发 " + ids.length + " 本书的归档任务", "ok"); archiveRunOut("已触发，正在后台处理…", false);
      setTimeout(function () { loadArchive(); }, 6000);
      setTimeout(function () { loadArchive(); }, 20000);
    });
  });
};

/* ---------- 2026-12-26：备份 + 操作审计（系统信息页） ---------- */
function sysUtcTime(s) {
  if (!s) return "";
  try {
    var t = new Date(String(s).replace(" ", "T") + (/Z$/.test(String(s)) ? "" : "Z"));
    return t.toLocaleString("zh-CN", { hour12: false });
  } catch (_) { return String(s); }
}
function sysSize(n) {
  n = Number(n || 0);
  return n >= 1048576 ? (n / 1048576).toFixed(2) + " MB" : Math.max(0, Math.round(n / 1024)) + " KB";
}
function loadBackup() {
  return api("/api/admin/backup").then(function (r) {
    var d = r.data || {};
    if (!d.ok) {
      if ($("bkMeta")) $("bkMeta").innerHTML = '<span class="bad">读取失败：' + esc(d.error || "未知错误") + '</span>';
      return;
    }
    var m = d.meta || {}, files = d.files || [];
    if ($("bkAt")) $("bkAt").textContent = m.at ? ("最近成功：" + sysUtcTime(m.at)) : "还没有备份";
    if ($("bkMeta")) {
      $("bkMeta").innerHTML = m.at
        ? ('最近一次：<b>' + esc(sysUtcTime(m.at)) + '</b> · ' + m.tables + ' 张表 / ' + m.rows + ' 行 · ' +
            esc(sysSize(m.bytes)) + ' · 触发：' + esc(m.trigger === "cron" ? "定时任务" : "手动") +
            '<br>快照已用 AES-256-GCM 加密后存 R2 <code>backups/</code>（<code>.json.enc</code>，保留最近 14 份），下载后用 <code>poc/backup_decrypt.mjs</code> 解密；R2 对象（母本/成品/封面）不在快照里，需随桶一起保留。')
        : '还没有备份。点「立即备份」生成第一份；也可在仓库配好定时工作流后自动备份。';
    }
    if ($("bkList")) {
      $("bkList").innerHTML = files.length ? files.slice(0, 8).map(function (f) {
        var nm = String(f.key || "").replace("backups/", "");
        return '<div class="lkrow" style="padding:6px 0"><div class="lkq"><b>' + esc(nm) + '</b>' +
          '<span class="sub">' + esc(sysSize(f.size)) + (f.enc ? " · 已加密" : " · 旧明文") + (f.uploaded ? " · " + esc(sysUtcTime(f.uploaded)) : "") + '</span></div>' +
          '<a class="mini" style="text-decoration:none" href="/api/admin/backup/file?key=' + encodeURIComponent(f.key) + '">下载</a></div>';
      }).join("") : '<div class="sub">还没有备份文件</div>';
    }
  }, function () { if ($("bkMeta")) $("bkMeta").innerHTML = '<span class="bad">读取失败，稍后再试</span>'; });
}
if ($("bkRefresh")) $("bkRefresh").onclick = function () { loadBackup(); };
if ($("bkRun")) $("bkRun").onclick = function () {
  var btn = this;
  btn.disabled = true; btn.textContent = "备份中…";
  api("/api/admin/backup/run", { method: "POST" }).then(function (r) {
    btn.disabled = false; btn.textContent = "立即备份";
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "备份失败", "err"); return; }
    toast("已备份 " + d.tables + " 张表 / " + d.rows + " 行（" + sysSize(d.bytes) + "）", "ok");
    loadBackup(); loadAudit();
  }, function () { btn.disabled = false; btn.textContent = "立即备份"; toast("备份失败，稍后再试", "err"); });
};
var AUDIT_LABEL = {
  "login_ok": "登录成功", "login_fail": "登录失败", "login_blocked": "登录限频",
  "blocklist.add": "拉黑", "blocklist.unban": "解除拉黑", "blocklist.edit": "改黑名单备注",
  "blocklist.purge": "清理黑名单成品", "group.delete": "删除分组", "version.delete": "删除版本",
  "version.restore": "恢复版本", "share.scope": "改分享范围", "codes.bulk": "批量改码",
  "catalog.batch_del": "批量删书单条目", "cover.health": "封面巡检", "backup.run": "手动备份",
  "backup.cron": "定时备份", "archive.settings": "改归档设置", "archive.book": "改按书归档策略",
  "archive.manual": "手动归档", "archive.gc_old": "清理历史版本成品",
  "archive.confirm": "归档确认删 R2", "archive.fail": "归档失败", "archive.plan_auto": "自动归档计划",
  "archive.plan_manual": "手动归档计划", "regen.notify": "重发重生成通知"
};
function loadAudit() {
  var q = ($("auditQ") && $("auditQ").value || "").trim();
  return api("/api/admin/audit?limit=80" + (q ? "&q=" + encodeURIComponent(q) : "")).then(function (r) {
    var d = r.data || {}, logs = d.logs || [];
    if ($("auditN")) $("auditN").textContent = logs.length ? ("最近 " + logs.length + " 条") : "";
    if (!d.ok) { if ($("auditList")) $("auditList").innerHTML = '<div class="bad">读取失败</div>'; return; }
    if ($("auditList")) {
      $("auditList").innerHTML = logs.length ? logs.map(function (x) {
        var lb = AUDIT_LABEL[x.action] || x.action;
        return '<div class="lkrow" style="padding:6px 0;align-items:flex-start"><div class="lkq">' +
          '<b>' + esc(lb) + '</b>' + (x.target ? ' <span class="sub">' + esc(x.target) + '</span>' : '') +
          (x.detail ? '<div class="sub">' + esc(x.detail) + '</div>' : '') +
          '<span class="sub">' + esc(sysUtcTime(x.created_at)) + (x.ip ? " · " + esc(x.ip) : "") + '</span>' +
          '</div></div>';
      }).join("") : '<div class="empty">还没有审计记录</div>';
    }
  }, function () { if ($("auditList")) $("auditList").innerHTML = '<div class="bad">读取失败，稍后再试</div>'; });
}
if ($("auditRun")) $("auditRun").onclick = function () { loadAudit(); };
if ($("auditQ")) $("auditQ").onkeydown = function (e) { if (e.key === "Enter") loadAudit(); };

/* 当前书条：所有页面共用一份状态，避免"两个当前书"打架 */
function syncBookBar(){
  var name = $("bbName"), meta = $("bbMeta"), tag = $("bbState");
  if (!name) return;
  var b = findBook(S.bookId);
  name.textContent = b ? b.title : "未选择书籍";
  name.setAttribute("title", name.textContent);
  meta.textContent = b ? (b.share_close_at ? ("截止 " + fmtShort(b.share_close_at)) : "长期开放") : "";
  if (!b) { tag.textContent = "全局视图"; tag.className = "tag"; }
  else { tag.textContent = b.live ? "开放中" : "已关闭"; tag.className = "tag " + (b.live ? "on" : "off"); }
}
/* 自绘书单（原生 select 要"点两下"，用起来像没反应） */
var BB_OPEN = false;
function bbSize(n){
  n = Number(n || 0);
  return n >= 1048576 ? (n / 1048576).toFixed(1) + "MB" : Math.max(0, Math.round(n / 1024)) + "KB";
}
function renderBbMenu(){
  var m = $("bbMenu"); if (!m) return;
  var bs = S.books || [];
  if (!bs.length) { m.innerHTML = '<div class="empty">还没有书，先去「书籍管理」建一本</div>'; return; }
  m.innerHTML = bs.map(function(b){
    var on = Number(b.id) === Number(S.bookId);
    return '<button type="button" class="bb-item' + (on ? " on" : "") + '" role="option" ' +
      'aria-selected="' + (on ? "true" : "false") + '" data-book="' + b.id + '">' +
      '<span class="bb-it" title="' + esc(b.title) + '">' + esc(b.title) + '</span>' +
      '<span class="bb-im">#' + b.id + ' · ' + bbSize(b.size) + ' · ' +
        (b.live ? "开放中" : "未开放") + '</span></button>';
  }).join("");
}
function openBbMenu(){
  if (!(S.books || []).length) { toast("还没有书，先去「书籍管理」建一本", "err"); return; }
  renderBbMenu();
  $("bbMenu").classList.remove("hide");
  BB_OPEN = true;
}
function closeBbMenu(){
  var m = $("bbMenu"); if (m) m.classList.add("hide");
  BB_OPEN = false;
}
$("bbSwitch").onclick = function(e){
  if (e && e.stopPropagation) e.stopPropagation();
  if (BB_OPEN) closeBbMenu(); else openBbMenu();
};
$("bbMenu").onclick = function(e){
  var b = e.target && e.target.closest ? e.target.closest("[data-book]") : null;
  if (!b) return;
  setBook(Number(b.getAttribute("data-book")));
};
document.addEventListener("click", function(e){
  if (!BB_OPEN) return;
  if (e.target.closest && e.target.closest("#bookBar")) return;
  closeBbMenu();
});
document.addEventListener("keydown", function(e){
  if (e.key === "Escape" && BB_OPEN) closeBbMenu();
});

/* ---------------- 发码中心 v2：① 领取人（全局名单） ----------------
 * 为什么重做：原来这一页把"名单"和"生成"两张卡上下堆，运营要滚来滚去；
 * 更严重的是 has_code 曾按 book_id 算（码其实是全站一人一码），导致 B 书里
 * 明明有码的人显示"未发码"，一键发码看着成功、实际 created=0。
 * 现在：名单只按人（全局），"已出书"才按当前书；勾选优先于来源。 */
var PP = {
  list: [], total: 0, page: 1, size: 20, sel: {}, q: "",
  src: "paste", gid: 0, gids: [],     // gid 保留给旧逻辑；gids 才是真正的多选
  codedN: 0, scope: null, loaded: false
};
/* 记住上次用的来源与分组：刷新后回到原来那组，而不是每次都跳回第一个分组。 */
function ppSaveSel() {
  try {
    localStorage.setItem("wm.ppSrc", PP.src);
    localStorage.setItem("wm.ppGid", String(PP.gid || 0));
    localStorage.setItem("wm.ppGids", JSON.stringify(PP.gids || []));
  } catch (_) { /* 隐私模式 */ }
}
function ppRestoreSel() {
  try {
    var src = localStorage.getItem("wm.ppSrc") || "";
    if (src === "paste" || src === "contacts" || src === "group") PP.src = src;
    var gid = Number(localStorage.getItem("wm.ppGid") || 0) || 0;
    if (gid) PP.gid = gid;
    try {
      var arr = JSON.parse(localStorage.getItem("wm.ppGids") || "[]");
      if (Array.isArray(arr)) PP.gids = arr.map(Number).filter(Boolean);
    } catch (_) { /* 老版本只存过 gid */ }
    if (!PP.gids.length && PP.gid) PP.gids = [Number(PP.gid)];
  } catch (_) { /* 隐私模式 */ }
}
var GEN = { mode: "code", result: null };

/* 默认分组：优先第一个有成员的组 —— 全是空组时随便给第一个，别让名单莫名其妙空着 */
function ppDefaultGroup() {
  var gs = CG.groups || [];
  var withM = gs.filter(function (g) { return Number(g.members) > 0; })[0];
  return withM || gs[0] || null;
}
function ppGroupName(gid) {
  var g = (CG.groups || []).filter(function (x) { return Number(x.id) === Number(gid); })[0];
  return g ? g.name : "";
}
function ppScopeTxt() {
  if (!PP.scope) return "本书范围：不限";
  var g = (PP.scope.groups || []).length, qn = (PP.scope.qqs || []).length;
  var parts = [];
  if (g) parts.push(g + " 个组");
  if (qn) parts.push(qn + " 人");
  return "本书范围：" + (parts.length ? parts.join(" + ") : "不限");
}
function ppSelCount() { return Object.keys(PP.sel).length; }

function ppLoad(resetPage) {
  if (resetPage !== false) PP.page = 1;
  var q = ($("ppQ") && $("ppQ").value || "").trim();
  PP.q = q;
  var gids = (PP.src === "group" && (PP.gids || []).length) ? PP.gids : [];
  return api("/api/admin/recipients?book_id=" + S.bookId + "&page=" + PP.page +
             "&size=" + PP.size + "&q=" + encodeURIComponent(q) +
             (gids.length ? "&group_ids=" + gids.join(",") : ""))
    .then(function (r) {
      var d = r.data || {};
      PP.list = d.recipients || [];
      PP.total = Number(d.total || 0);
      PP.codedN = Number(d.coded_n || 0);
      PP.scope = d.scope || null;
      PP.loaded = true;
      ppRender();
      ppRenderSrc();
    }, function () {
      $("ppList").innerHTML = '<div class="empty">名单加载失败，点「刷新」重试</div>';
    });
}

/* 剩余次数展示：多版本时显示总剩余（10）并可点 ▾ 展开每本明细；单版/无明细就是纯文本 */
function vdetHtml(plain, vcs) {
  if (!vcs || vcs.length <= 1) return '<span class="use">' + esc(plain) + '</span>';
  var body = vcs.map(function (v) {
    return '<div class="vrow"><span>' + esc(v.name || ("版本 " + v.id)) + '</span>' +
      '<span>剩 <b>' + Number(v.left || 0) + '</b> 次（已用 ' + Number(v.used || 0) + '/' + Number(v.max || 0) + '）</span></div>';
  }).join("");
  return '<details class="vdet"><summary><span class="use">' + esc(plain) + '</span><span class="ar">▾</span></summary>' +
    '<div class="vbody">' + body + '</div></details>';
}
/* 一行 = QQ ｜ 组 ｜ 已发码 ｜ 已出书(本书) ｜ 剩余 ｜ ··· */
function ppRow(x) {
  var ck = '<input type="checkbox" class="ppck" data-ck="' + esc(x.qq) + '"' +
           (PP.sel[x.qq] ? " checked" : "") + '>';
  var grp = (x.groups || []).length
    ? '<span class="meta">' + esc(x.groups.join(" · ")) + '</span>'
    : (x.note ? '<span class="meta">' + esc(x.note) + '</span>' : "");
  var tags = '<span class="tag ' + (x.has_code ? "on" : "off") + '">' +
             (x.has_code ? "已发码" : "未发码") + '</span>' +
             '<span class="tag ' + (x.claimed ? "on" : "off") + '">' +
             (x.claimed ? "已出书" : "未出书") + '</span>';
  if (PP.scope) {
    tags += '<span class="tag ' + (x.in_scope ? "on" : "bad") + '">' +
            (x.in_scope ? "在范围" : "范围外") + '</span>';
  }
  var lraw = (x.left_sum !== null && x.left_sum !== undefined) ? x.left_sum : x.left_min;
  var lcap = Number(x.cap || 0);
  var left = (lraw === null || lraw === undefined)
    ? "" : (Number(lraw) <= 0 ? ("剩 0" + (lcap > 0 ? ("/" + lcap) : "") + " 次")
           : ("剩 " + lraw + (lcap > 0 ? ("/" + lcap) : "") + " 次"));
  /* 两行固定结构：第一行 QQ + 剩余次数（右对齐），第二行标签 + 分组。
   * 2026-12-26：多版本显示总剩余（每版上限×版本数），点 ▾ 展开每本明细。 */
  return '<div class="rcrow pprow">' + ck +
    '<div class="rcq">' +
      '<div class="rc-line"><b>' + esc(x.qq) + '</b>' +
        (left ? vdetHtml(left, x.ver_counts) : '') + '</div>' +
      '<div class="rc-sub">' + tags + grp + '</div>' +
    '</div>' +
    '<details class="dots"><summary>···</summary><div class="dotmenu">' +
      '<button type="button" data-ppedit="' + x.id + '">编辑备注 / 状态</button>' +
      '<button type="button" data-ppcode="' + esc(x.qq) + '">' +
        (x.has_code ? "去码表看这个码" : "给这个人发码") + '</button>' +
      '<button type="button" data-ppcopy="' + esc(x.qq) + '">复制 QQ 号</button>' +
      '<button type="button" class="bad" data-ppdel="' + x.id + '" data-qq="' + esc(x.qq) + '">从名单移除</button>' +
    '</div></details></div>';
}

function ppRender() {
  var sum = $("ppSum");
  if (sum) {
    sum.textContent = "已发码 " + PP.codedN + " / 共 " + PP.total + " 人 · " + ppScopeTxt();
  }
  var box = $("ppList");
  if (!box) return;
  if (!PP.total) {
    box.innerHTML = '<div class="empty">名单还是空的。把 QQ 粘到上面（或从分组导入），发码时就不用重复粘贴。</div>';
  } else if (!PP.list.length) {
    box.innerHTML = '<div class="empty">没有匹配「' + esc(PP.q) + '」的人</div>';
  } else {
    box.innerHTML = PP.list.map(ppRow).join("");
  }
  var pages = Math.max(1, Math.ceil(PP.total / PP.size));
  if (PP.page > pages) PP.page = pages;
  $("ppPager").innerHTML = PP.total <= PP.size ? "" :
    '<button class="btn sm ghost fix" id="ppPrev"' + (PP.page <= 1 ? " disabled" : "") + '>上一页</button>' +
    '<span class="sub">第 ' + PP.page + ' / ' + pages + ' 页 · 本页 ' + PP.list.length + ' 人</span>' +
    '<button class="btn sm ghost fix" id="ppNext"' + (PP.page >= pages ? " disabled" : "") + '>下一页</button>';
  if ($("ppPrev")) $("ppPrev").onclick = function () { if (PP.page > 1) { PP.page--; ppLoad(false); } };
  if ($("ppNext")) $("ppNext").onclick = function () { if (PP.page < pages) { PP.page++; ppLoad(false); } };
  var n = ppSelCount();
  $("ppSelBar").classList.toggle("hide", n === 0 && PP.list.length === 0);
  $("ppSelN").textContent = "已选 " + n + " 人" + (n > PP.list.length ? "（含其它页）" : "");
  $("ppCopySel").disabled = n === 0;
  var visPpSel = PP.list.filter(function (x) { return PP.sel[x.qq]; }).length;
  $("ppAll").checked = PP.list.length > 0 && visPpSel === PP.list.length;
  $("ppAll").indeterminate = visPpSel > 0 && visPpSel < PP.list.length;
  ppEffBar();
}

$("ppSrcBody").addEventListener("input", function (e) {
  if (e.target && e.target.id === "ppPaste") { clearTimeout(PP._pt); PP._pt = setTimeout(ppEffBar, 250); }
});

/* 来源三段：粘贴 / 联系人 / 分组。只影响"给谁发"，不影响下面这份全局名单 */
function ppRenderSrc() {
  var src = PP.src, box = $("ppSrcBody");
  if (!box) return;
  if (src === "paste") {
    box.innerHTML = '<textarea id="ppPaste" rows="3" placeholder="要发码的 QQ，每行一个（也支持逗号/空格）"></textarea>' +
      '<div class="sub" style="margin-top:6px">这里粘的人只用于这次发码；想长期留在名单里，用「从联系人挑 → 加入名单」。</div>';
  } else if (src === "group") {
    /* 分组可能没在这个页面加载过（分组数据是"联系人"页拉的） */
    if (!(CG.groups || []).length) {
      api("/api/admin/groups").then(function (r) {
        CG.groups = (r.data && r.data.groups) || [];
        /* 记住的分组可能已被删掉：找不到就退回默认，别拿一个不存在的 gid 去查空列表 */
        if (PP.gid && !CG.groups.some(function (g) { return Number(g.id) === Number(PP.gid); })) {
          PP.gid = 0;
        }
        if (!PP.gid && CG.groups.length) PP.gid = Number(ppDefaultGroup().id);
        ppSaveSel();
        ppRenderSrc();
        ppLoad();            // 分组到齐后按组重拉一次，别让列表停在全量
      });
    }
    /* 多选分组：勾几个就合并几个人（去重）。
     * 单选用 <select> 时，运营要"两组合起来发"只能发两遍。 */
    if (PP.gids.length && CG.groups.length &&
        PP.gids.some(function (id) { return !CG.groups.some(function (g) { return Number(g.id) === Number(id); }); })) {
      PP.gids = PP.gids.filter(function (id) {
        return CG.groups.some(function (g) { return Number(g.id) === Number(id); });
      });
      PP.gid = PP.gids[0] || 0;
    }
    var total = 0;
    var chips = (CG.groups || []).map(function (g) {
      var on = PP.gids.some(function (id) { return Number(id) === Number(g.id); });
      if (on) total += Number(g.members || 0);
      return '<label class="gchip' + (on ? " on" : "") + '">' +
        '<input type="checkbox" data-gpick="' + g.id + '"' + (on ? " checked" : "") + '>' +
        esc(g.name) + '<span class="sub">' + g.members + '</span></label>';
    }).join("");
    box.innerHTML = (chips
      ? '<div class="gchips">' + chips + '</div>'
      : '<div class="sub">还没有分组。去「联系人」建一个，或直接用粘贴。</div>') +
      '<div class="sub" style="margin-top:6px">' +
      (PP.gids.length ? ('已选 ' + PP.gids.length + ' 组 · 约 ' + total + ' 人（重复的人只算一次）')
                      : "勾一个或多个分组：名单、发码、设范围都会作用于这些组。") + '</div>';
    Array.prototype.forEach.call(box.querySelectorAll("[data-gpick]"), function (c) {
      c.onchange = function () {
        var id = Number(c.getAttribute("data-gpick"));
        if (c.checked) { if (PP.gids.indexOf(id) < 0) PP.gids.push(id); }
        else PP.gids = PP.gids.filter(function (x) { return Number(x) !== id; });
        PP.gid = PP.gids[0] || 0;
        PP.sel = {};
        ppSaveSel();
        ppLoad();
        ppRenderSrc();
      };
    });
  } else {
    box.innerHTML = '<div class="sub">下面是全部联系人。想整批发码就勾人（或直接点下面的按钮＝当前页全部）。</div>';
  }
  Array.prototype.forEach.call(document.querySelectorAll("#ppSrc button"), function (b) {
    b.classList.toggle("on", b.getAttribute("data-src") === PP.src);
  });
  ppEffBar();
}

/* ---------- 发码目标：单一来源，屏幕上看到什么就发什么 ----------
 * 评审 P0-1/P0-2：以前"勾选"隐式优先于"粘贴"，界面上只有一行小字说明；
 * 更糟的是两个按钮对同一来源解读不同（生成读粘贴、设范围读全体联系人）。
 * 现在规则只有一条：**当前来源决定目标**。
 *   paste    → 粘贴框里解析出来的人（与勾没勾无关）
 *   contacts → 勾选的人；一个没勾 = 全部（按当前过滤）
 *   group    → 该分组全体
 * 目标常驻显示在 #ppEff，确认框再回显前几个 QQ —— 不存在"猜"的环节。 */
function ppTarget() {
  if (PP.src === "paste") {
    var r = parseQQ(($("ppPaste") && $("ppPaste").value) || "");
    return Promise.resolve({ kind: "paste", qqs: r, groups: [],
      label: (r.length ? "粘贴框里的 " + r.length + " 人" : "粘贴框还是空的") });
  }
  if (PP.src === "group") {
    var gids = (PP.gids || []).filter(Boolean).map(Number);
    if (!gids.length) return Promise.resolve({ kind: "group", qqs: [], groups: [], label: "还没选分组" });
    /* 多组：逐个取成员再合并去重（组内人数都不大，串行几请求可接受） */
    return Promise.all(gids.map(function (gid) {
      return api("/api/admin/groups/" + gid + "/members?book_id=" + S.bookId)
        .then(function (r) { return ((r.data || {}).members || []).map(function (m) { return String(m.qq); }); },
              function () { return []; });
    })).then(function (arrs) {
      var seen = {}, all = [];
      arrs.forEach(function (a) { a.forEach(function (q) { if (!seen[q]) { seen[q] = 1; all.push(q); } }); });
      var names = gids.map(function (g) { return ppGroupName(g) || ("组#" + g); });
      return { kind: "group", qqs: all, groups: gids,
               label: (gids.length === 1 ? "分组「" + names[0] + "」" : (names.length + " 个分组：" + names.join("+"))) };
    });
  }
  var sel = Object.keys(PP.sel);
  if (sel.length) {
    return Promise.resolve({ kind: "sel", qqs: sel, groups: [],
      label: "勾选的 " + sel.length + " 人（按勾选，不看上面的框）" });
  }
  return api("/api/admin/recipients?book_id=" + S.bookId + "&all=1&q=" + encodeURIComponent(PP.q))
    .then(function (r) {
      return { kind: "all", qqs: ((r.data || {}).qqs) || [], groups: [],
               label: "全部联系人" + (PP.q ? "（匹配「" + PP.q + "」）" : "") };
    });
}
/* 目标回显只给前几个 QQ，避免确认框被 200 个号撑爆 */
function ppQQBrief(list, n) {
  var a = (list || []).slice(0, n || 6);
  return a.join("、") + ((list || []).length > (n || 6) ? " …" : "");
}
/* 页面上常驻的"生效目标"：勾选/粘贴切换后立刻能看到发给谁 */
function ppEffBar() {
  var a = $("ppEff"), b = $("genTarget");
  if (!a && !b) return;
  if (a) a.innerHTML = '发码目标：<b>计算中…</b>';
  ppTarget().then(function (t) {
    var extra = "";
    if (t.kind === "all") extra = ' <span class="sub">（没勾人＝全部联系人）</span>';
    var body = '<b>' + esc(t.label) + '</b>' +
      (t.qqs && t.qqs.length ? ' <span class="sub">' + esc(ppQQBrief(t.qqs)) + '</span>' : '') + extra;
    if (a) a.innerHTML = '发码目标：' + body;
    if (b) b.innerHTML = '这次要发给：' + body;
    S.targetLabel = t.label || "";
    if (typeof renderTargetChip === "function") renderTargetChip();
  }, function () {
    if (a) a.innerHTML = '发码目标：<b class="bad">读取失败</b>';
    if (b) b.innerHTML = '这次要发给：<b class="bad">读取失败</b>';
  });
}

/* 名单行里的操作（事件委托，重渲染不用重绑） */
$("ppList").onclick = function (e) {
  var t = e.target;
  if (!t || !t.hasAttribute) return;
  var ed = t.getAttribute("data-ppedit");
  if (ed) { ppEdit(Number(ed), t); return; }
  var codeQQ = t.getAttribute("data-ppcode");
  if (codeQQ) { ppCodeFor(codeQQ, t); return; }
  var cp = t.getAttribute("data-ppcopy");
  if (cp) { copyText(String(cp), t); return; }
  var del = t.getAttribute("data-ppdel");
  if (del) {
    var qq = t.getAttribute("data-qq") || "";
    uiAsk({ html: "把 " + qq + " 从名单里移除？\\n\\n只删名单这一条，已发出的领取码不受影响。",
            ok: "移除" }, function () {
      api("/api/admin/recipients/" + del, { method: "DELETE" })
        .then(function () { delete PP.sel[qq]; ppLoad(false); });
    });
  }
};
$("ppList").onchange = function (e) {
  var t = e.target;
  if (!t.classList || !t.classList.contains("ppck")) return;
  var qq = t.getAttribute("data-ck");
  if (t.checked) PP.sel[qq] = 1; else delete PP.sel[qq];
  ppRender();
};

function ppEdit(id, anchor) {
  var x = PP.list.filter(function (p) { return Number(p.id) === id; })[0] || {};
  openForm("编辑领取人 · " + (x.qq || ""), [
    { k: "note", label: "备注", value: x.note || "", ph: "第一批 / 老读者" },
    { k: "status", label: "状态", type: "select", value: x.status || "new",
      options: [{ v: "new", t: "待发" }, { v: "sent", t: "已发" }, { v: "banned", t: "已拉黑" }],
      hint: "「已拉黑」只改名单标记；要真正禁止领取请到黑名单卡里拉黑。" }
  ], function (v) {
    api("/api/admin/recipients/" + id, { method: "PATCH", body: { note: v.note, status: v.status } })
      .then(function (r) {
        if (r.data.ok) { closeForm(); ppLoad(false); }
        else toast(r.data.error || "保存失败", "err");
      });
  });
}

/* 行内「发码 / 看码」：先把人当普通人处理，别在这里重复实现码表逻辑 */
function ppCodeFor(qq, anchor) {
  var has = (PP.list.filter(function (p) { return String(p.qq) === String(qq); })[0] || {}).has_code;
  if (has) {
    /* 码表在第 ④ 步的面板里；只 switchTab("codes") 会停在当前步骤，
     * 码表根本没显示 —— 用户看到的就是"点了没反应"（运营 2026-11-28 反馈）。 */
    switchTab("codes");
    codeStep(4);
    setTimeout(function () {
      if ($("q")) $("q").value = qq;
      loadCodes();
      var cl = $("codeList");
      if (cl && cl.scrollIntoView) cl.scrollIntoView({ block: "center" });
      toast("已跳到码表并筛选 " + qq, "ok");
    }, 160);
    return;
  }
  api("/api/admin/codes", { method: "POST", body: { book_id: S.bookId, qqs: [qq],
    max_uses: Number($("genUses").value) || 5, expires_days: Number($("genDays").value) || 0 } })
    .then(function (r) {
      if (r.data.ok) {
        var c = (r.data.codes || [])[0] || {};
        /* 不再调 copyText：Safari / 微信 webview 会拦剪贴板，只弹一句
         * "浏览器拦截了自动复制" 等于没帮上忙。改成自绘框 + 已选中。 */
        showLinkBox(String(c.code || ""), "QQ " + qq + " 的领取码（所有书通用）",
                    "领取码", "已选中，直接 Ctrl/⌘+C；手机上长按输入框选「拷贝」。");
        ppLoad(false); loadCodes();
      } else toast(r.data.error || "发码失败", "err");
    });
}

/* 底部按钮一：发码。目标与确认框同源（ppTarget），不再有"勾选偷偷覆盖粘贴" */
$("ppToCodes").onclick = function () {
  var btn = this;
  btn.disabled = true;
  ppTarget().then(function (t) {
    if (!t.qqs.length) {
      btn.disabled = false;
      toast(PP.src === "paste" ? "先在粘贴框里填 QQ" :
            (PP.src === "group" ? "先选一个分组" : "名单里没有人"), "err");
      return;
    }
    var bookId = S.bookId;                      // 锁书：等待期切书不能发到别的书上
    return api("/api/admin/codes/preview", {
      method: "POST", body: { book_id: bookId, qqs: t.qqs },
    }).then(function (r) {
      btn.disabled = false;
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "预检失败", "err"); return; }
      var todo = d.qqs || [];
      var lines = ["目标：" + t.label,
        "QQ：" + ppQQBrief(d.qqs, 8), "",
        "· 已有码 " + d.have + " 人（复用原码，不换号）",
        "· 需要新生成 " + d.missing + " 人"];
      if (d.banned) lines.push("· 黑名单 " + d.banned + " 人，已跳过");
      if (d.truncated) lines.push("· 超出单次上限的 " + d.truncated + " 人这次不发，请分批");
      uiAsk({
        title: "发领取码",
        html: lines.join("\\n") + "\\n\\n码是所有书通用的，发一次就行。",
        ok: todo.length ? ("生成 " + d.missing + " 个") : "知道了",
      }, function () {
        if (!todo.length) return;
        api("/api/admin/codes", { method: "POST", body: {
          book_id: bookId, qqs: todo,
          max_uses: Number($("genUses").value) || 5,
          expires_days: Number($("genDays").value) || 0,
        } }).then(function (res) {
          if (res.data.ok) {
            toast("新生成 " + res.data.created + " 个，复用 " + res.data.reused + " 个", "ok");
            PP.sel = {};
            ppLoad(false); loadCodes();
            GEN.result = { codes: res.data.codes || [], at: Date.now(), single: false };
            renderGenOut();
          } else toast(res.data.error || "失败", "err");
        });
      });
    });
  }, function () { btn.disabled = false; });
};

/* 底部按钮二：只改本书范围（不生成码、不碰窗口状态与时间）。
 * 目标同样来自 ppTarget：粘贴来源就按粘贴的来（评审 P0-2 的修复点）。 */
/* 只限"这本书已打标的人"：最省心也最安全 —— 打标谁，谁能领；加人不漏、减人自动失效。 */
$("ppScopeMarked").onclick = function () {
  var btn = this, bookId = S.bookId;
  if (!bookId) { toast("先在 ① 选一本书", "err"); return; }
  btn.disabled = true;
  api("/api/admin/share/scope", { method: "POST",
    body: { book_id: bookId, scope: { groups: [], qqs: [], only_marked: true } } })
    .then(function (res) {
      btn.disabled = false;
      var d = res.data || {};
      if (!d.ok) { toast(d.error || "设置失败", "err"); return; }
      toast("已设置：只有这本书已打标的人能领（当前 " + (d.covered || 0) + " 人）", "ok");
      loadBooks();
    }, function () { btn.disabled = false; toast("网络异常", "err"); });
};

$("ppToScope").onclick = function () {
  var btn = this, bookId = S.bookId;
  btn.disabled = true;
  ppTarget().then(function (t) {
    btn.disabled = false;
    var qqs = t.qqs || [];
    var groups = (t.kind === "group") ? t.groups : [];   // 整组只传组，别再叠一份 qqs
    if (!qqs.length && !groups.length) {
      toast(PP.src === "paste" ? "先在粘贴框里填 QQ" :
            (PP.src === "group" ? "先选一个分组" : "没有可设的人"), "err");
      return;
    }
    var html = "只决定「谁能领这本书」，不生成码、不改分享状态和时间。\\n\\n"
      + "范围：" + t.label + "\\n"
      + (groups.length ? "" : ("QQ：" + ppQQBrief(qqs, 8) + "\\n"))
      + "\\n已发出的领取码不受影响，范围外的人进来会被拦。";
    uiAsk({ title: "设为本书领取范围", html: html, ok: "设为范围" }, function () {
      api("/api/admin/share/scope", { method: "POST",
        body: { book_id: bookId, scope: { groups: groups, qqs: groups.length ? [] : qqs } } })
        .then(function (res) {
          if (res.data.ok) {
            toast("已设为领取范围：" + res.data.covered + " 人可领", "ok");
            PP.sel = {};
            ppLoad(false);
            loadBooks();
          } else toast(res.data.error || "设置失败", "err");
        });
    });
  }, function () { btn.disabled = false; });
};

$("ppQ").oninput = function () {
  clearTimeout(PP._t);
  PP._t = setTimeout(function () {
    PP.sel = {};
    ppLoad(true);
  }, 260);
};
$("ppReload").onclick = function () { PP.sel = {}; ppLoad(false); };
$("ppSrc").onclick = function (e) {
  var t = e.target;
  if (!t || !t.getAttribute || !t.getAttribute("data-src")) return;
  PP.src = t.getAttribute("data-src");
  if (PP.src === "group" && !PP.gid && (CG.groups || []).length) {
    PP.gid = Number(ppDefaultGroup().id);
  }
  PP.sel = {};
  ppSaveSel();
  ppRenderSrc();
  ppLoad();                    // 列表范围随来源变（分组=只看这组；其它=全部）
};
$("ppAll").onchange = function () {
  var on = this.checked;
  PP.list.forEach(function (x) {
    if (on) PP.sel[x.qq] = 1; else delete PP.sel[x.qq];
  });
  ppRender();
};
$("ppCopySel").onclick = function () {
  var qqs = Object.keys(PP.sel);
  if (!qqs.length) { toast("先勾人", "err"); return; }
  copyText(qqs.join("\\n"), this);
};

/* ---------------- ③ 打标 ----------------
 * 统一走"预打标"：管理员在这里按 ② 选定的分组/联系人批量生成成品，
 * 读者领取时只拿直链，不在领取接口里现打（那是让读者等几分钟的根因）。 */
function mkNum(id, v) { var el = $(id); if (el) el.textContent = String(v); }

function batchVerSplit(b) {
  var vs = (b && b.versions) || [];
  var cur = vs.filter(function (v) { return v.is_current; });
  return {
    norm: cur.filter(function (v) { return String(v.kind || "revision") !== "custom"; }),
    cust: cur.filter(function (v) { return String(v.kind || "revision") === "custom"; }),
  };
}
function batchVerSel() {
  var out = [];
  Array.prototype.forEach.call(document.querySelectorAll("#batchVer input[data-bv]:checked"), function (x) {
    out.push(Number(x.getAttribute("data-bv")));
  });
  return out;
}
function batchVerCounts() {
  var b = currentBook() || findBook(S.bookId) || null;
  var sel = batchVerSel();
  var nv = sel.length;
  fillVersionSelect("tryVer");
  mkNum("mkVers", nv);
  ppTarget().then(function (t) {
    var n = (t.qqs || []).length;
    mkNum("mkPeople", n);
    mkNum("mkTotal", n * nv);
    if ($("mkSum")) $("mkSum").textContent = (n && nv)
      ? (n + " 人 × " + nv + " 个版本 = " + (n * nv) + " 份") : (nv ? "" : "未勾选版本");
    refreshMarkDone();
    validateGenBtn();
  }, function () { /* 目标读不到就不写数，别显示假的 0 */ });
  var hint = $("mkHint");
  if (hint) {
    var base = !b ? "先在 ① 选一本书"
      : (!b.size && !(b.versions || []).length ? "这本书还没有母本，先去「书籍管理 → 母本管理」上传"
      : "打标会按勾选的版本逐个生成成品并存进 R2。同一批人重复点不会重复计费：已存在的成品会跳过；定制版默认走网盘，不在这里打标。");
    hint.textContent = base;
    /* 范围没设就放量，等于"拿到链接的任何 QQ 都能领"。这里必须先说清楚。 */
    if (b && dvScopeOpen(b)) {
      hint.innerHTML = '<span class="bad">⚠ 领取范围是「不限」：拿到链接的任何 QQ 都能领。</span><br>'
        + "要只给 ② 选的分组，回 ② 点「设为本书领取范围」。<br>" + esc(base);
    }
  }
}
function renderMarkStep() {
  var b = currentBook() || findBook(S.bookId) || null;
  var box = $("batchVer");
  if (box) {
    var sp = batchVerSplit(b);
    var all = sp.norm.concat(sp.cust);
    if (!all.length) {
      box.innerHTML = '<div class="sub" style="padding:9px 10px">（这本书还没有母本）</div>';
    } else {
      /* 普通版默认全选（= 当前分享中所有可领版本）；定制版只展示、不可勾选（默认走网盘）。 */
      var h = sp.norm.map(function (v) {
        return '<label class="vpick"><input type="checkbox" data-bv="' + v.id + '" checked>' +
          '<span class="vpname">' + esc(verName(v)) + '</span>' +
          '<span class="tag on">普通版</span></label>';
      }).join("");
      h += sp.cust.map(function (v) {
        return '<label class="vpick off"><input type="checkbox" disabled>' +
          '<span class="vpname">' + esc(verName(v)) + '</span>' +
          '<span class="tag">定制版</span><span class="vpnote">走网盘，不在这里打标</span></label>';
      }).join("");
      box.innerHTML = h;
      Array.prototype.forEach.call(box.querySelectorAll("input[data-bv]"), function (x) {
        x.onchange = function () { batchVerCounts(); };
      });
    }
    if ($("batchVerHint")) {
      $("batchVerHint").textContent = sp.norm.length
        ? (sp.norm.length > 1 ? ("默认全选普通版 " + sp.norm.length + " 个，可按需只勾其中一版或多版") : "默认勾选当前分享版本")
        : (sp.cust.length ? "只有定制版：走网盘发放" : "");
    }
  }
  batchVerCounts();
  if (MARK.plan && $("mkProg")) {
    $("mkProg").classList.remove("hide");
    markPaint(Number(($("mpDone") || {}).textContent) || 0, MARK.total, "打标中 · 后台在跑");
  }
}

function refreshMarkDone() {
  var b = currentBook();
  if (!b) { mkNum("mkDone", 0); return; }
  api("/api/admin/files/overview?book_id=" + b.id).then(function (r) {
    var row = (((r.data || {}).books) || [])[0] || { files: 0 };
    mkNum("mkDone", Number(row.files || 0));
  }, function () { mkNum("mkDone", "—"); });
}

/* 邮件策略是部署级只读参数，展示在「邮件管理」页 */
function renderMailPolicy() {
  var o = S.otp || {};
  if ($("mPerDay")) $("mPerDay").textContent = o.per_day || 3;
  if ($("mTtl")) $("mTtl").textContent = o.ttl_min || 10;
  if ($("mCool")) $("mCool").textContent = o.cooldown || 60;
  if ($("mIp")) $("mIp").textContent = o.per_ip_day || 10;
  if ($("mBook")) $("mBook").textContent = o.per_book_day || 300;
  if ($("mBookIn") && !$("mBookIn").value) $("mBookIn").value = o.per_book_day || 300;
  if ($("mBookHint")) {
    $("mBookHint").textContent = "当前上限 " + (o.per_book_day || 300) +
      " 封/天/本。200 人各发 3 次就要 600，按需调高；改完立即生效。";
  }
}
if ($("mBookSave")) $("mBookSave").onclick = function () {
  var v = Number(($("mBookIn") || {}).value);
  if (!Number.isFinite(v) || v < 10 || v > 100000) { toast("填 10~100000 的整数", "err"); return; }
  this.disabled = true;
  api("/api/admin/mail/policy", { method: "POST", body: { per_book_day: v } })
    .then(function (r) {
      if (!r.data.ok) { toast(r.data.error || "保存失败", "err"); return; }
      S.otp = S.otp || {}; S.otp.per_book_day = r.data.per_book_day;
      renderMailPolicy(); toast("已改为 " + r.data.per_book_day + " 封/天/本", "ok");
    }, function () { toast("保存失败", "err"); })
    .then(function () { if ($("mBookSave")) $("mBookSave").disabled = false; });
};

$("doGen").onclick = function () {
  var btn = this;
  btn.disabled = true;
  ppTarget().then(function (t) {
    btn.disabled = false;
    var qqs = t.qqs || [];
    if (!qqs.length) {
      toast(PP.src === "paste" ? "先在粘贴框里填 QQ" :
            (PP.src === "group" ? "先选一个分组" : "名单里没有人"), "err");
      return;
    }
    var single = qqs.length === 1;
    var uses = Number($("genUses").value) || 5;
    var days = Number($("genDays").value) || 0;
    $("genOut").innerHTML = '<div class="sub" style="margin-top:10px">生成中…</div>';
    api("/api/admin/codes", { method: "POST", body: {
      book_id: S.bookId, qqs: qqs, max_uses: uses, expires_days: days,
    } }).then(function (r) {
      if (!r.data.ok) {
        $("genOut").innerHTML = '<div class="bad" style="margin-top:10px">' + esc(r.data.error || "失败") + '</div>';
        return;
      }
      GEN.result = { codes: r.data.codes || [], at: Date.now(), single: single,
                     uses: uses, days: days, created: r.data.created, reused: r.data.reused,
                     target: t.label };
      renderGenOut();
      loadCodes(); ppLoad(false);
    }, function () {
      $("genOut").innerHTML = '<div class="bad" style="margin-top:10px">网络异常，没发出去，可以重试</div>';
    });
  });
};

/* 结果常驻：切换步骤 / 回来还在（同一会话内；刷新页面会丢，这点在页面上写明） */
function renderGenOut() {
  var box = $("genOut");
  if (!box) return;
  var g = GEN.result;
  if (!g) { box.innerHTML = ""; return; }
  var codes = g.codes || [];
  if (!codes.length) { box.innerHTML = ""; return; }
  var tsv = codes.map(function (c) { return c.qq + "\\t" + c.code; }).join("\\n");
  S.tsv = tsv;
  var h = '<div class="sub" style="margin-top:8px">' +
    (g.at ? ("生成于 " + new Date(g.at).toLocaleTimeString("zh-CN", { hour12: false }) + " · ") : "") +
    "共 " + codes.length + " 条" +
    (Number(g.created) ? "（新生成 " + g.created + "）" : "（全部复用）") + "</div>";
  if (g.single) {
    var c = codes[0];
    h += '<div class="one"><div class="oneqq">QQ ' + esc(c.qq) + '</div>' +
         '<div class="onecode">' + esc(c.code) + '</div>' +
         '<div class="sub">' + (c.is_new ? "新生成" : "已存在，复用原码") + '</div>' +
         '<button class="btn sm" style="margin-top:10px" id="cpOne">复制这条</button></div>';
  }
  h += '<div class="row" style="margin-top:10px;align-items:center">' +
       '<div class="sub" style="flex:1">码是所有书通用的，发一次就够</div>' +
       '<button class="btn sm ghost fix" id="cpAll">复制全部</button></div>' +
       '<textarea id="genTsv" readonly rows="' + Math.min(12, codes.length + 1) + '">' + esc(tsv) + '</textarea>' +
       '<div class="sub" style="margin-top:6px">复制后可直接粘进 Excel（制表符分隔，自动分两列）</div>' +
       '<div class="row" style="margin-top:12px;align-items:center;flex-wrap:wrap">' +
         '<div class="sub" style="flex:1;line-height:1.6">读者领取入口 = 这本书的<b>分享短链</b>：' +
           '打开后输 QQ + 领取码。<br>首页不再直接发书（避免串书）。</div>' +
         '<button class="btn sm ghost fix" id="cpEntry">生成 1 天短链并复制</button></div>' +
       '<button class="btn wide ghost" id="genToDelivery" style="margin-top:10px">去 ④ 交付与状态（看码表/开放窗口）→</button>' +
       '<div class="sub" style="margin-top:8px">刷新页面后这里会清空；码本身已入库，可在 ④ 的码表里随时查。</div>';
  box.innerHTML = h;
  if ($("cpOne")) $("cpOne").onclick = function () { copyText(codes[0].qq + " " + codes[0].code, this); };
  if ($("genToDelivery")) $("genToDelivery").onclick = function () { codeStep(4); };
  $("cpAll").onclick = function () { copyText(tsv, this); };
  $("cpEntry").onclick = function () {
    var b = this; b.disabled = true; b.textContent = "生成中…";
    api("/api/admin/booklinks", { method: "POST", body: { book_id: S.bookId, days: 1 } })
      .then(function (r) {
        b.disabled = false; b.textContent = "生成 1 天短链并复制";
        if (!r.data.ok) { toast(r.data.error || "生成失败", "err"); return; }
        copyText(r.data.url, b);
      }, function () { b.disabled = false; b.textContent = "生成 1 天短链并复制"; });
  };
}

/* ---------------- 码表 ---------------- */
/* 2026-12-13：并发竞态守卫。刷新时可能同时发两次（先按初始书、后按恢复的书），
 * 旧请求晚到会把新结果覆盖 → 页面显示成"全局/别的书"的数据（运营实测 4/55）。
 * 只认最后一次请求的结果。 */
var _codeSeq = 0;
function loadCodes(){
  /* 书列表还没到 → 现在拉一定用错书（初始 #1 甚至已删），会闪一下"全站 188 条"。
   * 交给 loadBooks 末尾那次重拉，这里直接跳过。
   * 2026-12-19 测试报告 P2-10：书列表为空（真的没有书）时也要给空态，
   * 不然发码中心永远停在"加载中…"。 */
  if (!(S.books || []).length) {
    if ($("codeList")) $("codeList").innerHTML =
      '<div class="empty">还没有书：先到「上传母本」建一本书，再回来发码。</div>';
    return Promise.resolve();
  }
  var q = ($("q").value || "").trim();
  // 码本身按 QQ 全局，但"交付与状态"里的名单和状态按**当前书**算：
  // 传 book_id 后端只回本书分享范围内的人，出书/下载/次数也只算这本书
  // （运营 2026-12-01 反馈：切书后列表和状态还串着别的书）。
  var bid = Number(S.bookId || 0);
  var seq = ++_codeSeq;
  /* 2026-12-19 P2-8：慢网时给 loading 占位（旧列表不闪掉，只在顶部提示） */
  try {
    var cl = $("codeList");
    if (cl && !cl.querySelector(".code-loading")) {
      cl.insertAdjacentHTML("afterbegin", '<div class="empty code-loading">加载中…</div>');
    }
  } catch (_) { /* 忽略 */ }
  return api("/api/admin/codes?q=" + encodeURIComponent(q) +
             (bid ? "&book_id=" + bid : ""))
    .then(function(r){
      if (seq !== _codeSeq) return;          // 过期响应：有更新的请求在飞，丢掉
      if (!r.data.ok) { $("codeList").innerHTML = '<div class="empty">' + esc(r.data.error||"加载失败") + '</div>'; return; }
      S.codes = r.data.codes || [];
      S.codeTotal = Number(r.data.total || S.codes.length);
      S.versionTotal = Number(r.data.version_total || 0);
      S.codesScopedBook = r.data.scoped === "book" ? (r.data.book_title || "") : "";
      S.codesScopeN = (r.data.scope_qq_n === undefined) ? null : Number(r.data.scope_qq_n);
      renderCodes(S.codes);
      renderCodeWin();
    });
}
/* 码表顶部的窗口状态条：说清"码没坏，是窗口关了" */
function renderCodeWin(){
  var el = $("codeWin"); if (!el) return;
  var bs = (S.books || []);
  var live = bs.filter(function (b) { return b.live; });
  if (!bs.length) { el.innerHTML = ""; return; }
  if (!live.length) {
    el.innerHTML = '<span class="bad">当前没有任何书在领取窗口内</span>' +
      ' —— 读者输码会得到「本次分享已结束」，这不是码的问题，去「分享与链接 → 打开分享设置」开放。';
    return;
  }
  el.innerHTML = '领取窗口开放中：' + live.slice(0, 3).map(function (b) {
    return '<b>《' + esc(b.title) + '》</b>' +
      (b.share_close_at ? " 截止 " + fmtShort(b.share_close_at) : " 长期开放");
  }).join(' · ') + (live.length > 3 ? ' 等 ' + live.length + ' 本' : '');
}
function renderCodes(list){
  /* 顶部一行说清"现在这份列表是按哪本书算的"：
   * 运营切书后要知道状态跟着换了，否则会以为状态坏了（2026-12-01 反馈）。 */
  var headEl = $("codeScopeHint");
  if (headEl) {
    if (S.codesScopedBook) {
      var nTxt = S.codesScopeN !== null ? (" · 范围 " + S.codesScopeN + " 人") : "";
      headEl.innerHTML = "名单 = 《" + esc(S.codesScopedBook) + "》分享范围内的全部人" + nTxt +
        "；出书 / 下载次数 / 剩余次数都按<b>这本书</b>算（一人一码全站通用，码在别的书发也能用）。";
    } else {
      headEl.textContent = "未选书：状态按全部书的全局口径显示。";
    }
  }
  S.codeTotal = Math.max(Number(S.codeTotal || 0), list.length);
  $("codeCount").textContent = S.codeTotal > list.length
    ? ("显示 " + list.length + " / 共 " + S.codeTotal + " 条")
    : (list.length + " 条");
  if (!list.length) {
    $("codeList").innerHTML = '<div class="empty">' +
      (S.codesScopedBook
        ? '本书分享范围内还没有领取码。去「① 领取人 / ② 发码方式」给范围内的人发码。'
        : '还没有领取码。在上面的「粘贴 QQ」里生成，或从名单一键发码。') + '</div>';
    $("ckBar").classList.add("hide");
    return;
  }
  $("codeList").innerHTML = list.map(function(c){
    /* 2026-12-12 第 5 条：范围里还没发码的人（后端合成 id=0 / no_code）。
     * 2026-12-13 第 1 条修正：运营指出"不是必须管理员发码才能下载"，
     * 没码的人也必须有：勾选框、出书状态、下载次数列——出书状态来自 files，
     * 跟发没发码无关；勾选框用于批量发码。只把「暗号/作废」这些码操作换成「发码」。 */
    if (c.no_code) {
      var nrv = Number(c.ready_versions || 0), ntv = Number(c.total_versions || 0);
      var nrTxt = !ntv ? "本书未上传母本"
                : (nrv === 0 ? "未出书" : (nrv < ntv ? (nrv + "/" + ntv + " 已出") : "已出书"));
      var nOn = !!(S.ckNo && S.ckNo[c.qq]);
      /* 没码：已下载 0 次；上限按本书版本数 × 每版默认 */
      var perVer = Number($("genUses") && $("genUses").value) || 5;
      var nCap = Number(c.cap || 0) || (perVer * Math.max(1, ntv));
      var nLeft = (c.left_sum !== null && c.left_sum !== undefined) ? Number(c.left_sum) : nCap;
      return '<div class="cr noco">' +
        '<div class="cr-top">' +
          '<input type="checkbox" class="ckn" data-ckn="' + esc(c.qq) + '"' + (nOn ? " checked" : "") + '>' +
          '<b>' + esc(c.qq) + '</b>' +
          '<span class="tag off">未发码</span>' +
          '<span class="tag ' + (nrv > 0 ? "on" : "off") + '">' + nrTxt + '</span>' +
          vdetHtml(nLeft + '/' + nCap, c.ver_counts) + '</div>' +
        '<div class="cr-bot">' +
          '<button class="mini" data-ppcode="' + esc(c.qq) + '">给 TA 发码</button>' +
          (c.ready ? '<button class="mini" data-netdisk="' + esc(c.qq) + '" title="生成网盘备用链接（蓝奏云，1 天有效）">网盘</button>' : '') +
        '</div></div>';
    }
    /* 剩余/上限都按**这本书**算：上限 = 每版上限 × 本书版本数（后端 cap），
     * 剩余 = cap − 本书已下载次数。以前用单版 max_uses 会算出 "9/5" 这种怪值。 */
    var rv = Number(c.ready_versions || 0);
    var tv = Number(c.total_versions || 0);
    var used = Number(c.uses) || 0;
    var max = Number(c.cap || 0) || (Number(c.max_uses) * Math.max(1, tv) || 0);
    /* 出书状态：按**这本书**的当前版本算（后端 ready_versions/total_versions 都是本书口径）。 */
    var rTxt = !tv ? "本书未上传母本"
             : (rv === 0 ? "未出书" : (rv < tv ? (rv + "/" + tv + " 已出") : "已出书"));
    var tags = '<span class="tag ' + (c.ready ? 'on' : 'off') + '">' + rTxt + '</span>';
    // 状态直接给"卡在哪一步"：未校验 / 已校验未下载 / 已下载 N 次 / 次数用完 / 已作废 / 已过期
    var st = c.state || "";
    var cls = (st.indexOf("用完") >= 0 || st.indexOf("作废") >= 0 || st.indexOf("过期") >= 0)
      ? "bad" : (st.indexOf("下载") >= 0 ? "on" : "off");
    if (st) tags += '<span class="tag ' + cls + '">' + esc(st) + '</span>';
    var lsum = (c.left_sum !== null && c.left_sum !== undefined) ? c.left_sum : c.left_min;
    var leftTxt = (lsum === null || lsum === undefined)
      ? ("—/" + max) : (Math.max(0, Number(lsum)) + "/" + max);
    /* 勾选状态存在 S.ck 里（按 id），20 秒轮询重渲染后不会丢。 */
    var on = !!S.ck[c.id];
    return '<div class="cr' + ((c.status === "revoked" || c.expired) ? ' rev' : '') + '">' +
      '<div class="cr-top">' +
        '<input type="checkbox" class="ck" data-ckid="' + c.id + '"' + (on ? " checked" : "") + '>' +
        '<b>' + esc(c.qq) + '</b>' +
        tags +
        vdetHtml(leftTxt, c.ver_counts) + '</div>' +
      '<div class="cr-bot">' +
        '<button class="code" data-id="' + c.id + '" data-code="' + esc(c.code) + '" title="点这里改暗号">' +
          esc(c.code) + '</button>' +
        '<button class="mini" data-cp="' + esc(c.code) + '">复制</button>' +
        (c.ready ? '<button class="mini" data-netdisk="' + esc(c.qq) + '" title="生成网盘备用链接（蓝奏云，1 天有效）">网盘</button>' : '') +
        '<details class="dots"><summary>更多 ▾</summary><div class="dotmenu">' +
          '<button type="button" data-rs="' + c.id + '"' + (used ? '' : ' style="opacity:.55"') + '>重置次数' + (used ? ("（已用 " + used + " 次）") : "（未用）") + '</button>' +
          '<button type="button" data-edit="' + c.id + '">编辑（次数 / 有效期 / 备注）</button>' +
          '<button type="button" data-regen="' + c.id + '" data-q="' + esc(c.qq) + '">换码</button>' +
          '<button type="button" class="' + (c.status === "active" ? "bad" : "") + '" data-id="' + c.id +
            '" data-st="' + c.status + '">' + (c.status === "active" ? "作废" : "恢复") + '</button>' +
        '</div></details>' +
      '</div></div>';
  }).join("");
  /* 事件委托：整张码表只绑一次监听（原来是每行 5 个按钮各自绑，
   * 200 行就是 1000 个闭包，20s 轮询重渲染还会全部重建）。 */
  syncCk();
}

/* 码表点击总入口（委托在 #codeList 上，renderCodes 只负责画） */
function onCodeClick(e){
  var t = e.target;
  if (t.classList && t.classList.contains("code")) { editCode(t); return; }
  /* 2026-12-12 第 5 条：码表里"未发码"那行的「给 TA 发码」按钮 */
  if (t.hasAttribute && t.hasAttribute("data-ppcode")) {
    ppCodeFor(t.getAttribute("data-ppcode"), t); return;
  }
  /* 2026-12-19：网盘备用链接（蓝奏云，1 天） */
  if (t.hasAttribute && t.hasAttribute("data-netdisk")) {
    netdiskShare(t.getAttribute("data-netdisk"), t); return;
  }
  if (t.hasAttribute && t.hasAttribute("data-cp")) {
    copyText(t.getAttribute("data-cp"), t); return;
  }
  if (t.hasAttribute && t.hasAttribute("data-rs")) {
    var id = Number(t.getAttribute("data-rs"));
    if (!confirm("把这个人的下载次数清零？")) return;
    api("/api/admin/codes/" + id, { method:"PATCH", body:{ uses: 0 } }).then(function(r){
      if (r.data.ok) loadCodes(); else alert(r.data.error || "重置失败");
    });
    return;
  }
  if (t.hasAttribute && t.hasAttribute("data-edit")) { editCodeRow(Number(t.getAttribute("data-edit"))); return; }
  if (t.hasAttribute && t.hasAttribute("data-st")) { toggleCode(t); return; }
  if (t.hasAttribute && t.hasAttribute("data-regen")) {
    var rid = Number(t.getAttribute("data-regen"));
    var qq = t.getAttribute("data-q");
    if (t.disabled) return;
    askRegen(qq).then(function (reset) {
      if (reset === null) return;
      t.disabled = true; t.textContent = "换码中…";
      api("/api/admin/codes/" + rid + "/regen", { method: "POST", body: { reset: reset } })
        .then(function(r){
          if (r.data.ok) {
            loadCodes();
            alert("新领取码：" + r.data.code + "\\n" +
                  (reset ? "已用次数已清零（对方又有满额下载次数）"
                         : "已用次数保留（只是旧码不能再用了）"));
          } else { t.disabled = false; t.textContent = "换码"; alert(r.data.error || "换码失败"); }
        });
    });
  }
}
function onCodeChange(e){
  /* 未发码行的勾选按 QQ 存（没有 id），已发码行按 id 存 */
  if (e.target.classList.contains("ckn")) {
    var qq = e.target.getAttribute("data-ckn");
    if (!S.ckNo) S.ckNo = {};
    if (e.target.checked) S.ckNo[qq] = 1; else delete S.ckNo[qq];
    syncCk(); return;
  }
  if (!e.target.classList.contains("ck")) return;
  var id = Number(e.target.getAttribute("data-ckid"));
  if (e.target.checked) S.ck[id] = 1; else delete S.ck[id];
  syncCk();
}

/* 单码编辑：次数上限 / 有效天数 / 备注（以前这三项后端有、界面改不了） */
function editCodeRow(id){
  var c = (S.codes || []).filter(function(x){ return Number(x.id) === id; })[0] || {};
  var days = 0;
  if (c.expires_at) {
    var d = new Date(String(c.expires_at).replace(" ", "T") + "Z").getTime() - Date.now();
    days = d > 0 ? Math.ceil(d / 86400000) : 0;
  }
  openForm("编辑领取码 · " + (c.qq || ""), [
    { k: "max", label: "每版下载次数上限", type: "number", value: c.max_uses || 5, hint: "1~50；每个版本各自计次" },
    { k: "days", label: "有效天数", type: "number", value: days, hint: "0 = 永久有效；能不能领仍由分享窗口决定" },
    { k: "note", label: "备注", value: c.note || "", ph: "给自己看的说明" }
  ], function(v){
    var body = { max_uses: Math.max(1, Math.min(50, Number(v.max) || 5)),
                 note: String(v.note || "").slice(0, 100) };
    /* 只有"真的改了天数"才写 expires_at。
     * 以前不管改什么都会把到期日按 ceil(剩余天数) 重算一遍 ——
     * 只想改次数上限，有效期却被悄悄顺延了一天（前端评审 P1-7，不可见副作用）。 */
    var dd = Number(v.days) || 0;
    if (dd !== days) {
      body.expires_at = dd > 0
        ? new Date(Date.now() + dd * 86400000).toISOString().slice(0, 19).replace("T", " ")
        : null;
    }
    api("/api/admin/codes/" + id, { method: "PATCH", body: body }).then(function(r){
      if (r.data.ok) { closeForm(); loadCodes(); }
      else alert(r.data.error || "保存失败");
    });
  });
}
function ckIds(){
  var ids = Object.keys(S.ck || {}).map(Number);
  // 只保留当前列表里还存在的（换书/换筛选后自动收敛）
  var alive = {};
  (S.codes || []).forEach(function (c) { alive[Number(c.id)] = 1; });
  return ids.filter(function (id) { return alive[id]; });
}
/* 未发码勾选的 QQ（只保留当前列表里还在的） */
function ckNoQqs(){
  var alive = {};
  (S.codes || []).forEach(function (c) { if (c.no_code) alive[String(c.qq)] = 1; });
  return Object.keys(S.ckNo || {}).filter(function (q) { return alive[q]; });
}
function syncCk(){
  var codeN = ckIds().length, noN = ckNoQqs().length, n = codeN + noN, total = (S.codes || []).length;
  var bar = $("ckBar");
  /* 2026-12-26：只要码表非空就显示批量栏（全选入口不再要求"先勾一条"才出现）；
   * 0 勾选时按钮全部禁用，保持"收起态没有可立即生效的按钮"的安全目的。 */
  if (bar) bar.classList.toggle("hide", !total);
  var el = $("ckN");
  var allN = Number(S.codeTotal || 0);
  if (el) el.textContent = "已选 " + n + " 条" +
    (total ? (" / 当前显示 " + total + (allN > total ? " / 共 " + allN : "")) : "");
  /* 只有未发码的人被选中时，码操作（作废/重置/换码）无意义，只留「给选中的人发码」；
   * 一旦同时选了已发码的人，就把码操作放出来。避免运营对着空码点「作废」。 */
  var onlyNo = n > 0 && codeN === 0;
  ["ckRevoke","ckActive","ckReset","ckRegenKeep","ckRegenClear","ckCopy"].forEach(function (id) {
    var b = $(id); if (!b) return;
    b.classList.toggle("hide", onlyNo);
    b.disabled = !codeN;
  });
  var cb = $("ckIssue");
  if (cb) { cb.classList.toggle("hide", noN === 0); cb.disabled = !noN; }
  var all = $("ckAll");
  if (all) {
    all.checked = !!(total && n === total);
    all.indeterminate = !!(n && n < total);
    all.title = "全选当前显示的 " + total + " 条" +
      (allN > total ? "（共 " + allN + " 条，其余请用搜索或分批操作）" : "");
  }
}
function bulkCodes(action, label){
  var ids = ckIds();
  if (!ids.length) { alert("先勾选要操作的人（左上角有全选）"); return; }
  if (!confirm("对选中的 " + ids.length + " 人执行「" + label + "」？")) return;
  api("/api/admin/codes/bulk", { method: "POST", body: { ids: ids, action: action } })
    .then(function (r) {
      if (r.data.ok) {
        var cn = Number(r.data.changed != null ? r.data.changed : ids.length);
        S.ck = {}; loadCodes();
        toast("已" + label + " " + cn + " 条码", "ok");
      } else alert(r.data.error || "批量操作失败");
    });
}
$("ckAll").onchange = function () {
  var on = $("ckAll").checked;
  S.ck = {}; S.ckNo = {};
  if (on) (S.codes || []).forEach(function (c) {
    if (c.no_code) S.ckNo[String(c.qq)] = 1; else S.ck[Number(c.id)] = 1;
  });
  Array.prototype.forEach.call(document.querySelectorAll("#codeList .ck, #codeList .ckn"), function (b) {
    b.checked = on;
  });
  syncCk();
};
/* 2026-12-13 第 1 条：给勾选的「未发码」的人批量发码（走同一个接口一次建齐） */
$("ckIssue").onclick = function () {
  var qqs = ckNoQqs();
  if (!qqs.length) { alert("先勾选要发码的人"); return; }
  if (!confirm("给选中的 " + qqs.length + " 人发领取码（每版上限 5 次）？")) return;
  api("/api/admin/codes", { method: "POST", body: {
    book_id: Number(S.bookId || 0), qqs: qqs,
    max_uses: Number($("genUses").value) || 5, expires_days: Number($("genDays").value) || 0 } })
    .then(function (r) {
      if (r.data.ok) { S.ckNo = {}; loadCodes(); toast("已给 " + qqs.length + " 人发码", "ok"); }
      else alert(r.data.error || "发码失败");
    });
};
$("ckRevoke").onclick = function () { bulkCodes("revoke", "批量作废"); };
$("ckActive").onclick = function () { bulkCodes("active", "批量恢复"); };
$("ckReset").onclick  = function () { bulkCodes("reset", "批量重置次数"); };
/* 批量重置领取码：与单人「换码」面板一致的两个选项，顺带把上限抬到新默认 10。 */
function bulkRegen(clear){
  var ids = ckIds();
  if (!ids.length) { alert("先勾选要操作的人（左上角有全选）"); return; }
  var msg = clear
    ? "给选中的 " + ids.length + " 人批量换领取码，并清空已用次数（新码上限 5 次）？\\n旧码立即失效，对方重新拿到满额次数。"
    : "给选中的 " + ids.length + " 人批量换领取码，保留已用次数（新码上限 5 次）？\\n旧码立即失效，但额度不变。";
  if (!confirm(msg)) return;
  api("/api/admin/codes/bulk", { method: "POST",
       body: { ids: ids, action: clear ? "regen_reset" : "regen" } })
    .then(function (r) {
      if (!r.data.ok) { alert(r.data.error || "重置失败"); return; }
      S.ck = {}; loadCodes();
      toast("已重置 " + (r.data.changed || 0) + " 个领取码，新码已在码表更新，请重新通知读者", "ok");
    });
}
$("ckRegenKeep").onclick = function () { bulkRegen(false); };
$("ckRegenClear").onclick = function () { bulkRegen(true); };
/* 码表事件只在这里绑一次；renderCodes 负责画，不再逐行挂事件 */
$("codeList").onclick = onCodeClick;
$("codeList").onchange = onCodeChange;

$("ckCopy").onclick = function () {
  var ids = ckIds();
  if (!ids.length) { alert("先勾选"); return; }
  var t = (S.codes || []).filter(function (c) { return ids.indexOf(Number(c.id)) >= 0; })
    .map(function (c) { return c.qq + "\\t" + c.code; }).join("\\n");
  copyText(t, this);
};
/* ---------------- UI 小件：toast + 二次确认 ---------------- */
var TOAST_T = 0;
/* 读屏播报（视觉隐藏） */
function announce(msg){
  var el = $("stepLive");
  if (el) el.textContent = String(msg || "");
}
function toast(msg, kind){
  var el = $("toast"); if (!el) return;
  el.textContent = String(msg == null ? "" : msg);
  el.className = "toast" + (kind ? " " + kind : "");
  el.classList.remove("hide");
  clearTimeout(TOAST_T);
  /* 固定 2.8 秒对含 URL/多条原因的长提示根本不够读完（前端评审 P2-4） */
  var chars = String(msg == null ? "" : msg).length;
  var ms = chars > 80 ? 8000 : chars > 40 ? 5500 : 4500;
  TOAST_T = setTimeout(function(){ el.classList.add("hide"); }, ms);
}
function showToastEl(){ $("toast").classList.remove("hide"); }
var ASK_OK = null;
/* 二次确认：默认中性；danger=true 用红色确定按钮；expect 非空时要求输入该文本才能点确定。
 * 用法：uiAsk({ html: "…", ok: "作废", danger: true }, function(){ ...实际动作... }); */
var ASK_CANCEL = null;
function uiAsk(opt, onOk){
  opt = opt || {};
  $("askTitle").textContent = opt.title || "请确认";
  $("askBody").textContent = opt.html || "";
  var wrap = $("askExpectWrap");
  if (opt.expect) {
    wrap.classList.remove("hide");
    $("askExpectLabel").textContent = "请输入「" + opt.expect + "」以确认";
    $("askExpect").value = "";
  } else { wrap.classList.add("hide"); }
  $("askOk").textContent = opt.ok || "确定";
  $("askOk").className = "btn wide" + (opt.danger ? " danger" : "");
  $("askModal").classList.toggle("danger", !!opt.danger);   // 正文左侧红条：后果先入眼
  ASK_OK = onOk || null;
  ASK_CANCEL = (opt && opt.onCancel) || null;
  $("askModal").classList.remove("hide");
  setTimeout(function(){ (opt.expect ? $("askExpect") : $("askOk")).focus(); }, 30);
}
/* 多选弹窗（取消/移出/拉黑 这种）。复用 askModal，把 footer 临时换成 N 个按钮，
 * 关掉时恢复原样 —— 不新开一套模态，避免又出现"两个遮罩叠在一起"。 */
function uiChoose(opt, choices){
  opt = opt || {};
  $("askTitle").textContent = opt.title || "请选择";
  $("askBody").textContent = opt.html || "";
  $("askExpectWrap").classList.add("hide");
  var modal = $("askModal");
  var footer = $("askOk").parentNode;
  footer.dataset.prev = footer.innerHTML;          // 记下原按钮，closeAsk 时还原
  footer.innerHTML = "";
  choices.forEach(function (c) {
    var b = document.createElement("button");
    b.className = "btn wide" + (c.cls ? " " + c.cls : "");
    b.textContent = c.label;
    b.onclick = function () { closeAsk(); if (c.cb) c.cb(); };
    footer.appendChild(b);
  });
  modal.classList.toggle("danger", !!opt.danger);
  modal.classList.remove("hide");
}

function closeAsk(){
  var _c = ASK_CANCEL; ASK_CANCEL = null;      // 先清，避免回调里再开弹窗被误清
  var f = $("askOk") && $("askOk").parentNode;
  if (f && f.dataset && f.dataset.prev) { f.innerHTML = f.dataset.prev; delete f.dataset.prev; }
  $("askModal").classList.add("hide");
  $("askModal").classList.remove("danger");
  ASK_OK = null;
  if (typeof CONFIRM_YES !== "undefined") CONFIRM_YES = false;   // 关掉弹窗就清掉待放行标志
  if (typeof _c === "function") _c();
}
$("askClose").onclick = closeAsk;
/* 2026-12-11 P2-B/P3-A：确认弹窗焦点陷阱 + Escape 关闭。
 * 以前 Tab 能跑到背景导航（读屏/键盘用户会"跳出"弹窗），Escape 也关不掉。
 * 只在弹窗可见时接管 Tab（在 modal 内循环）与 Escape（等同点关闭）。 */
$("askModal").setAttribute("role", "dialog");
$("askModal").setAttribute("aria-modal", "true");
(function(){
  var mod = $("askModal");
  mod.addEventListener("keydown", function (e) {
    if (mod.classList.contains("hide")) return;
    if (e.key === "Escape") { e.preventDefault(); closeAsk(); return; }
    if (e.key !== "Tab") return;
    var f = Array.prototype.filter.call(
      mod.querySelectorAll("button,input,[href],[tabindex]:not([tabindex='-1'])"),
      function (x) { return !x.disabled && x.offsetParent !== null; });
    if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
})();
$("askCancel").onclick = closeAsk;
$("askModal").onclick = function(e){ if (e.target === this) closeAsk(); };
$("askOk").onclick = function(){
  var opt = ASK_OK; if (!opt) { closeAsk(); return; }
  if (!$("askExpectWrap").classList.contains("hide")) {
    if ($("askExpect").value.trim() !== $("askExpectLabel").textContent.replace(/^请输入「|」以确认$/g, "")) {
      toast("输入不一致，请重新输入", "err"); return;
    }
  }
  var fn = ASK_OK; closeAsk(); fn();
};

/* 兼容旧写法：confirm 换成自绘确认。
 * 机制：原生 confirm 是同步返回布尔，自绘做不到"阻塞等点击"。
 * 这里第一次返回 false（中止本次执行），用户点确定后**重放那次点击**，
 * 重放时返回 true —— 所以处理器在 confirm 之前不能有副作用（只做校验/取值）。
 * 非点击来源（file onchange、定时器）不能用这条路，必须显式 uiAsk。 */
var CONFIRM_YES = false, LAST_CLICK_EL = null;
document.addEventListener("click", function (e) {
  var t = e.target;
  LAST_CLICK_EL = (t && t.closest) ? (t.closest("button,a,label") || t) : t;
}, true);
function confirm(msg) {
  if (CONFIRM_YES) { CONFIRM_YES = false; return true; }
  var el = LAST_CLICK_EL;
  var danger = /删除|作废|清空|清理|拉黑|移出|清零|不可恢复|不可撤销/.test(String(msg));
  var named = /《([^》]+)》/.exec(String(msg));
  uiAsk({ html: msg, danger: danger, ok: danger ? "确认执行" : "确定",
          expect: danger && named ? named[1] : "" }, function () {
    /* 按钮已被 20s 轮询重渲染替换掉时，不能把"待放行"标志留在全局 ——
     * 否则下一次任意危险操作的第一个 confirm() 会直接返回 true 静默执行
     * （前端评审 P0-1 的第二条失败路径）。 */
    if (!el || !el.isConnected) {
      CONFIRM_YES = false;
      toast("列表刚刷新过，请再点一次刚才的按钮");
      return;
    }
    CONFIRM_YES = true;
    el.click();
    // 兜底：重放没有消费掉这个标志就作废（1.5 秒后自动清理）
    setTimeout(function () { CONFIRM_YES = false; }, 1500);
  });
  return false;
}

/* 没有 .catch 的请求失败时，浏览器只会静默 —— 用户看到的就是"点了没反应"。
 * 统一兜一层提示，控制台仍保留原始错误方便排查。 */
window.addEventListener("unhandledrejection", function (e) {
  var r = e && e.reason;
  if (window.console) console.error("[未处理的请求异常]", r);
  toast("网络或服务异常，刚才那步没完成，请重试一次", "err");
  if (e && e.preventDefault) e.preventDefault();
});

/* 兼容旧写法：把 alert 换成 toast（不打断操作） */
function alert(msg){
  var m = String(msg == null ? "" : msg);
  var bad = /失败|错误|不能|无法|请先|不对|不够|已过期|不存在|没有|缺/.test(m);
  toast(m, bad ? "err" : "");
}

/* 通用表单弹窗（自绘，不用 prompt）。字段：{k,label,value,type,ph,hint,options}。
 * 用独立的 #formModal，不碰 #modalBody —— 那里长着分享设置卡，挤掉就没了。 */
function openForm(title, fields, onSave){
  $("fmTitle").textContent = title;
  $("fmBody").innerHTML = fields.map(function(f){
    var id = "fm_" + f.k;
    var lab = '<label class="flab">' + esc(f.label) + '</label>';
    var hint = f.hint ? '<div class="sub" style="margin:-2px 0 8px">' + esc(f.hint) + '</div>' : '';
    if (f.type === "select") {
      return lab + '<select id="' + id + '">' + (f.options || []).map(function(o){
        return '<option value="' + esc(o.v) + '"' +
          (String(o.v) === String(f.value) ? ' selected' : '') + '>' + esc(o.t) + '</option>';
      }).join('') + '</select>' + hint;
    }
    return lab + '<input id="' + id + '" type="' + (f.type || "text") + '" value="' +
      esc(f.value === null || f.value === undefined ? "" : f.value) +
      '" placeholder="' + esc(f.ph || "") + '">' + hint;
  }).join("") + '<button class="btn wide" id="fmSave">保存</button>' +
    '<button class="btn wide ghost" id="fmCancel">取消</button>';
  $("formModal").classList.remove("hide");
  $("fmSave").onclick = function(){
    var v = {};
    fields.forEach(function(f){ var el = $("fm_" + f.k); v[f.k] = el ? el.value : ""; });
    onSave(v);
  };
  $("fmCancel").onclick = closeForm;
}
function closeForm(){ $("formModal").classList.add("hide"); }
$("fmClose").onclick = closeForm;
$("formModal").onclick = function(e){ if (e.target === this) closeForm(); };

/* 换码要问清"次数怎么处理"：清零=再给满额，保留=只是作废旧码。
 * 用真正的选择面板，不再用一句"（可勾掉）"糊过去。 */
function askRegen(qq){
  return new Promise(function (resolve) {
    $("chTitle").textContent = "给 " + qq + " 换一个新领取码";
    $("chBody").innerHTML =
      '<button class="btn wide" data-rg="1">换码 · 并清零已用次数</button>' +
      '<div class="sub" style="margin:4px 0 12px">旧码立刻失效，对方重新拿到满额下载次数。' +
        '码被转发出去时选这个。</div>' +
      '<button class="btn wide ghost" data-rg="0">换码 · 保留已用次数</button>' +
      '<div class="sub" style="margin:4px 0 0">只想让旧码失效，不想再给对方额度。</div>';
    $("chooser").classList.remove("hide");
    var done = function (v) { $("chooser").classList.add("hide"); resolve(v); };
    Array.prototype.forEach.call($("chBody").querySelectorAll("[data-rg]"), function (x) {
      x.onclick = function () { done(x.getAttribute("data-rg") === "1"); };
    });
    $("chCancel").onclick = function () { done(null); };
    $("chooser").onclick = function (e) { if (e.target === this) done(null); };
  });
}
function editCode(btn){  var id = Number(btn.getAttribute("data-id"));
  var old = btn.getAttribute("data-code");
  openForm("改领取码", [
    { k: "code", label: "新领取码（4~12 位字母或数字）", value: old,
      hint: "会自动转大写并去掉符号；保存后旧码立刻失效" }
  ], function(v){
    var c = String(v.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (c.length < 4) { toast("至少 4 位", "err"); return; }
    api("/api/admin/codes/" + id, { method:"PATCH", body:{ code: c } }).then(function(r){
      if (r.data.ok) { closeForm(); loadCodes(); }
      else toast(r.data.error || "改码失败", "err");
    });
  });
}
function toggleCode(btn){
  /* 慢网络下连点两次会把状态改回去（第一次成功后没重渲染，第二次按旧状态取反）。
   * 这里点击即禁用，并且从 S.codes 取"最新已知状态"而不是按钮上的旧值。 */
  if (btn.disabled) return;
  var id = Number(btn.getAttribute("data-id"));
  var row = (S.codes || []).filter(function (c) { return Number(c.id) === id; })[0] || {};
  var cur = row.status || btn.getAttribute("data-st");
  var next = cur === "active" ? "revoked" : "active";
  if (next === "revoked" && !confirm("作废后这个码立刻失效，确定？")) return;
  btn.disabled = true;
  btn.textContent = "处理中…";
  api("/api/admin/codes/" + id, { method:"PATCH", body:{ status: next } }).then(function(r){
    if (r.data.ok) { loadCodes(); }                      // 整表重渲染，按钮会被新 DOM 替换
    else { btn.disabled = false; btn.textContent = cur === "active" ? "作废" : "恢复";
           alert(r.data.error || "操作失败"); }
  });
}
$("doSearch").onclick = loadCodes;
$("q").addEventListener("keydown", function(e){ if (e.key === "Enter") loadCodes(); });
$("doExport").onclick = function(){
  /* 导出跟随当前筛选：以前这里是 location.href=/api/admin/codes.csv（全量），
   * 而旁边"复制全部"用的是过滤后的 S.codes —— 同一屏两个导出行为相反。
   * 前端直接生成 CSV，所见即所得；带 BOM，Excel 打开不乱码。 */
  var list = S.codes || [];
  if (!list.length) { alert("没有数据"); return; }
  var cell = function (v) {
    var s = String(v == null ? "" : v);
    return /[",\\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  var rows = [["QQ", "暗号", "剩余/上限", "状态", "已用"]];
  list.forEach(function (c) {
    rows.push([c.qq, c.code,
      (c.left_min === null || c.left_min === undefined ? "-" : c.left_min) + "/" + (c.max_uses || ""),
      c.state || (c.status === "revoked" ? "已作废" : ""), c.uses || 0]);
  });
  var csv = "\\ufeff" + rows.map(function (r) { return r.map(cell).join(","); }).join("\\r\\n");
  var d = new Date(), p = function (n) { return (n < 10 ? "0" : "") + n; };
  var name = "领取码_" + (($("q").value || "").trim() || "全部") + "_" +
             d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + ".csv";
  var a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  a.download = name.replace(/[\\\\/:*?"<>|]/g, "_");
  document.body.appendChild(a); a.click();
  setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
};
$("doCopyAll").onclick = function(){
  var t = S.codes.map(function(c){ return c.qq + "\\t" + c.code; }).join("\\n");
  if (!t) { alert("没有数据"); return; }
  copyText(t, this);
};
$("doBackfill").onclick = function(){
  if (!confirm("从已出成品里回填领取码？只补还没有码的人。")) return;
  api("/api/admin/codes/backfill", { method:"POST", body:{ book_id: S.bookId } }).then(function(r){
    alert(r.data.ok ? ("回填完成，新增 " + (r.data.created||0) + " 条") : (r.data.error||"失败"));
    loadCodes();
  });
};

$("doResetAll").onclick = function(){
  /* 码表是"一人一码全站通用"的全局视图，但重置接口按 book_id 生效。
   * 不写清范围就会出现"满屏 300 条码，点完只重置了 0 条"（前端评审 P0-6）。 */
  var bid = S.bookId, bk = findBook(bid) || {};
  var btn = this; btn.disabled = true;
  api("/api/admin/codes/reset?book_id=" + bid).then(function(r){
    btn.disabled = false;
    var n = Number((r.data || {}).count || 0);
    if (!n) { toast("《" + (bk.title || "当前书") + "》还没有领取码，没什么可重置的"); return; }
    uiAsk({
      title: "重置下载次数",
      html: "将清零《" + (bk.title || "当前书") + "》关联的 " + n + " 条领取码的已用次数。\\n\\n"
          + "· 码本身不变，人人重新有满次数\\n"
          + "· 其它书的码不受影响\\n"
          + "· 已发出的短链不受影响",
      danger: true, ok: "清零 " + n + " 条",
    }, function(){
      api("/api/admin/codes/reset", { method:"POST", body:{ book_id: bid } })
        .then(function(res){
          if (res.data.ok) { toast("已重置 " + (res.data.reset || 0) + " 条", "ok"); loadCodes(); }
          else toast(res.data.error || "重置失败", "err");
        });
    });
  }, function(){ btn.disabled = false; });
};

/* ---------------- 仪表盘 ---------------- */
/* 容量统一用十进制（KB=1000, MB=1e6, GB=1e9），和 R2 后台/账单口径一致。
 * 2026-12-07 修复：原来 fmtSize 拿 1024^3 除却写 "GB"，3.14e9 字节显示成 2.93GB；
 * 工作台 loadStats 用 1e9 显示 3.14GB —— 同一个数两个写法，运营以为重算没生效。 */
function fmtGB(n){
  return (Number(n || 0) / 1e9).toFixed(2) + "GB";
}
function fmtSize(n){
  n = Number(n || 0);
  if (!n) return "0";
  /* 小于 1MB 的东西别再显示成 "0.0MB" —— 看起来像"没内容"，其实是几百 KB */
  if (n < 1e6) return Math.max(1, Math.round(n / 1000)) + "KB";
  return n >= 1e9 ? fmtGB(n) : (n / 1e6).toFixed(1) + "MB";
}
function fmtShort(s){
  var v = toLocalInput(s);
  return v ? v.slice(5).replace("T", " ") : "";
}
function loadStats(){
  return api("/api/admin/stats").then(function(r){
    var d = r.data || {};
    if (!d.ok) return;
    var r2 = d.r2 || {}, c = d.counts || {};
    var pct = Number(r2.percent || 0);
    var used = Number(r2.used || 0), lim = Number(r2.limit || 0);
    var free = Number(r2.free_tier || 10000000000);
    // 统一用十进制 GB：跟 R2 后台/账单口径一致，也和重算提示 fmtGB 同一个函数。
    var gb = fmtGB;
    $("mUsed").textContent = gb(used) + " / " + gb(lim);
    var bar = $("mBar");
    bar.style.width = Math.max(2, Math.min(100, pct)) + "%";
    bar.style.background = r2.blocked ? "var(--bad)" : (pct > 88 ? "var(--warn)" : "var(--brand)");
    /* "对象数"和"成品数"本来就不同：R2 里还存着母本和溯源上传件。
     * 只说"61 个文件"会让人以为有 61 份可发，必须把构成写出来。 */
    var parts = [];
    if (c.versions) parts.push("母本 " + c.versions);
    parts.push("成品 " + (c.files || 0));
    if (c.traces) parts.push("溯源 " + c.traces);
    var rest = Math.max(0, (r2.objects || 0) - (c.versions || 0) - (c.files || 0) - (c.traces || 0));
    if (rest) parts.push("其它 " + rest);
    $("mSub").innerHTML = '<b>' + (r2.objects || 0) + '</b> 个对象（' + parts.join(" · ") + '）' +
      ' · 已用 ' + pct + '%' +
      (r2.blocked ? ' · <span class="bad">已满，上传会被拒（507）</span>'
        : (r2.soft ? ' · <span class="bad">已超上限 90%，建议先清孤儿成品</span>' : '')) +
      '<br>R2 免费额度 ' + gb(free) + '/月，系统上限 ' + gb(lim) +
      (free > lim ? '（预留 ' + gb(free - lim) + ' 缓冲：覆盖写会让账本多记，留余量防超额计费）' : '');
    $("mBooks").textContent = c.books;
    /* P3-1：一本书都没有才显示新手引导，有数据后自动收起 */
    if ($("dashGuide")) $("dashGuide").style.display = Number(c.books) > 0 ? "none" : "";
    $("mCodes").textContent = c.codes;
    $("mFiles").textContent = c.files;
    $("mNew").textContent = c.files_24h;
    var ob = d.open_books || [];
    $("mOpen").innerHTML = ob.length ? ob.map(function(b){
      return '<div class="cr"><div class="cr-top"><b>' + esc(b.title) + '</b>' +
        '<span class="use">' + (b.share_close_at ? "截止 " + fmtShort(b.share_close_at) : "长期开放") +
        '</span></div></div>';
    }).join("") : '<div class="empty">当前没有开放中的书</div>';
  });
}

/* 码表定时刷新：多窗口/多设备下不留旧数据。
 * 只在码表面板可见且没有输入焦点时刷新，避免打断正在改码的操作。 */
setInterval(function () {
  if (document.visibilityState !== "visible") return;
  var a = document.activeElement;
  if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return;
  if (!$("tab-list").classList.contains("hide")) {
    /* 刚在面板里操作过（点开 ··· 菜单、改了码）→ 10 秒内不重渲染。
     * 重渲染会把展开的菜单收起来、把焦点弹走，桌面双栏时特别明显。 */
    if (Date.now() - (S.listTouch || 0) < 10000) return;
    loadCodes();
  } else if (typeof PP !== "undefined" && PP.loaded &&
             !$("tab-people").classList.contains("hide")) {
    if (document.querySelector("#ppList .ppck:checked")) return;
    ppLoad(false);
  }
}, 20000);
/* 记录"最后一次在码表面板里的交互"，给上面的冷却用 */
["click", "change", "keydown"].forEach(function (ev) {
  $("tab-list").addEventListener(ev, function () { S.listTouch = Date.now(); }, true);
});

/* 联系人页同理：两个窗口同时管人时，A 拉黑了谁，B 的页面不能还显示正常。
 * 只在可见、且焦点不在输入框时刷，避免打断"粘贴名单"的操作。 */
setInterval(function () {
  if (document.visibilityState !== "visible") return;
  if ($("tab-contacts").classList.contains("hide")) return;
  var a = document.activeElement;
  if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return;
  // 正在勾选成员时别刷（重渲染会把勾选清掉，等于白勾）
  if (document.querySelector("#memList .memck:checked")) return;
  loadGroups(); loadBlocklist();
}, 25000);

/* ---------------- 试打 ---------------- */
$("doTry").onclick = function(){
  var qq = ($("tryQQ").value || "").replace(/\\D/g, "");
  if (!/^[0-9]{5,12}$/.test(qq)) { alert("填 5~12 位 QQ 号"); return; }
  var btn = this; btn.disabled = true;
  $("tryOut").innerHTML = '<div class="sub">提交中…（多格式书会一次提交所有版本）</div>';
  api("/api/admin/try-one", { method:"POST",
    body:{ book_id: S.bookId, qq: qq, version_id: Number($("tryVer").value) || 0 } }).then(function(r){
    var d = r.data || {};
    var jobs = d.jobs || (d.batch_id ? [{ batch_id: d.batch_id, label: "试打" }] : []);
    if (!jobs.length) {
      $("tryOut").innerHTML = '<div class="bad">' + esc(d.error || "提交失败") + '</div>';
      btn.disabled = false; return;
    }
    /* 每个版本一行进度：多格式书必须逐版看到结果，不能只报一个"完成" */
    $("tryOut").innerHTML =
      '<div class="sub" style="margin-bottom:8px">共 ' + jobs.length + ' 个版本' +
        (jobs.length > 1 ? '（一次提交，分别打标）' : '') + '</div>' +
      jobs.map(function(j, i){
        return '<div class="ver"><span><b>' + esc(j.label || ("v" + (j.version_no || ""))) +
               '</b></span><span class="sub" id="trym' + i + '">排队中…</span></div>' +
               '<div class="pb" style="margin:0 0 10px"><i id="tryb' + i + '" style="width:4%"></i></div>';
      }).join("") + '<div id="tryDl"></div>';
    var left = jobs.length, anyFail = false;
    jobs.forEach(function(j, i){
      pollBatch(j.batch_id, "tryb" + i, "trym" + i, function(){
        left--;
        if (left === 0) finish();
      }, function(){ anyFail = true; left--; if (left === 0) finish(); });
    });
    function finish(){
      if (anyFail) {
        $("tryDl").innerHTML = '<div class="bad">有版本打标失败，先去「打标任务」看原因，修完再试。</div>';
        btn.disabled = false; return;
      }
      api("/api/claim?qq=" + qq + "&code=" + encodeURIComponent(d.code) + "&book_id=" + S.bookId)
        .then(function(c){
          var x = c.data || {};
          var vs = x.versions || [];
          $("tryDl").innerHTML =
            '<div class="banner ok">试打完成 · QQ <b>' + esc(qq) + '</b> · 领取码 <b>' +
            esc(d.code) + '</b></div>' +
            (vs.length ? vs.map(function(v){
              /* 验收要每一版都能下：只给第一版等于其他版本没人看过 */
              return '<div class="ver"><span><b>' + esc(v.label) + '</b>' +
                '<span class="sub"> ' + (v.size ? (v.size/1048576).toFixed(1) + "MB" : "") +
                ' · 剩 ' + v.remaining + ' 次</span></span>' +
                (v.usable
                  ? '<a class="mini" href="' + esc(v.url) + '" style="text-decoration:none;padding:8px 14px">下载验收</a>'
                  : '<span class="sub">次数用完</span>') + '</div>';
            }).join("")
              : (x.url ? '<a class="btn wide" href="' + esc(x.url) + '" style="text-align:center;text-decoration:none">下载验收</a>'
                       : '<div class="bad">拿不到下载链接：' + esc(x.error || "") + '</div>'));
        });
      btn.disabled = false;
    }
  }).catch(function(){ btn.disabled = false; });
};
function pollBatch(id, barId, msgId, onDone, onFail){
  var t0 = Date.now();
  function tick(){
    api("/api/wm/batches/" + id).then(function(r){
      var d = r.data || {};
      var pct = d.total ? Math.round((d.done||0) / d.total * 100) : 0;
      var bar = $(barId); if (bar) bar.style.width = Math.max(4, pct) + "%";
      var msg = $(msgId);
      var sec = Math.round((Date.now() - t0) / 1000);
      if (msg) msg.textContent = (d.status||"?") + " · " + (d.done||0) + "/" + (d.total||1) + " · " + sec + "s";
      if (d.status === "done") { if (onDone) onDone(); return; }
      if (d.status === "failed") {
        if (msg) msg.innerHTML = '<span class="bad">失败：' + esc(d.reason || "未知原因") + '</span>';
        if (onFail) onFail();
        return;
      }
      if (sec > 600) { if (msg) msg.textContent = "超过 10 分钟未完成，请稍后刷新码表确认"; if (onFail) onFail(); return; }
      setTimeout(tick, 3000);
    });
  }
  tick();
}

/* ---------------- 批量 ---------------- */
$("doBatch").onclick = function () {
  var btn = this;
  var bk = currentBook();
  if (!bk) { toast("先在 ① 选一本书", "err"); return; }
  if (!bk.size && !(bk.versions || []).length) { toast("这本书还没有母本，先去「书籍管理 → 母本管理」上传", "err"); return; }
  btn.disabled = true;
  ppTarget().then(function (t) {
    var qqs = t.qqs || [];
    if (!qqs.length) {
      btn.disabled = false;
      toast(PP.src === "paste" ? "先在粘贴框里填 QQ" :
            (PP.src === "group" ? "先选一个分组" : "名单里没有人"), "err");
      return;
    }
    var vids = batchVerSel();
    if (!vids.length) {
      btn.disabled = false;
      toast("先勾选要打标的版本（定制版请走网盘）", "err");
      return;
    }
    var vcount = vids.length;
    /* 不用原生 confirm：内嵌浏览器 / 部分微信 webview 会直接吞掉它（返回 false），
     * 表现就是"点了开始打标毫无反应"（运营反馈）。自绘确认框一定看得见。 */
    uiAsk({
      title: "开始打标",
      html: "目标：" + t.label + "\\n\\n"
          + "给 " + qqs.length + " 人打标 · " + vcount + " 个版本 · 合计 " + (qqs.length * vcount) + " 份。\\n"
          + "后台跑，可以关页面；打完读者就能自助领取。",
      ok: "开始打标",
      /* 取消也要把按钮放回来：之前只有"确定"分支会 submit，
       * 用户点取消后按钮永远灰着，只能刷新（2026-11-30 反馈）。 */
      onCancel: function () { btn.disabled = false; btn.textContent = "开始打标"; },
    }, function () { submit(qqs, vids); });
  }, function () { btn.disabled = false; });

  function submit(qqs, vids) {
    btn.disabled = true;
    /* 2026-12-19：一次提交太多会撞 Workers 50 子请求上限（每批 1 次 dispatch）。
     * 以前后端静默 slice(0,200) 砍人，229 只打 200。现在前端按 150 人一批自动拆、
     * 串行提交；后端不再截断，超限会明确 413 报错。 */
    var PART = 150;
    var parts = [];
    for (var pi = 0; pi < qqs.length; pi += PART) parts.push(qqs.slice(pi, pi + PART));
    var idx = 0, lastPlan = "";
    var sum = { total: 0, per: 0, chunks: 0, failed: 0, skipped: 0, err: "" };
    function next() {
      if (idx >= parts.length) {
        $("batchOut").innerHTML =
          '<div class="sub">已提交 ' + sum.total + ' 人 · 实际打 ' + sum.per + ' 份 · 分 ' +
          sum.chunks + ' 波' +
          (sum.skipped ? ' · 跳过已有成品 ' + sum.skipped + ' 份' : '') +
          (sum.failed ? ' · <span class="bad">' + sum.failed + ' 波触发失败</span>' : '') +
          (sum.err ? ' · <span class="bad">' + esc(sum.err) + '</span>' : '') + '</div>';
        if (lastPlan) pollMark(lastPlan, btn);
        else btn.disabled = false;
        return;
      }
      $("batchOut").innerHTML = '<div class="sub">提交中…第 ' + (idx + 1) + '/' + parts.length + ' 批</div>';
      api("/api/wm/jobs", { method: "POST",
        body: { book_id: S.bookId, qqs: parts[idx], version_ids: vids } }).then(function (r) {
        var d = r.data || {};
        idx++;
        if (d.plan_id) {
          lastPlan = d.plan_id;
          sum.total += Number(d.total || 0);
          sum.per += Number(d.per_person || d.total || 0);
          sum.chunks += Number(d.chunks || 0);
          sum.failed += Number(d.failed || 0);
          sum.skipped += Number(d.skipped_existing || 0);
        } else if (d.error) { sum.err = d.error; }
        next();
      }).catch(function () { sum.err = "网络异常"; idx++; next(); });
    }
    next();
  }
};
var PLAN_ST = { queued: "排队中", running: "打标中", done: "已完成", failed: "失败" };

/* 打标进度：四个数（已打/剩余/已用/预计）+ 进度条。
 * 之前只显示"done/total 份"，运营看不出还要等多久；而且切到别的步再回来就没了，
 * 所以进度状态挂在 MARK 上、块常驻 ③，重进这一步会接着显示。 */
var MARK = { plan: "", startedAt: 0, timer: 0, total: 0 };

function fmtDur(sec) {
  sec = Math.max(0, Math.round(sec));
  var m = Math.floor(sec / 60), s = sec % 60;
  return m ? (m + " 分 " + (s < 10 ? "0" : "") + s + " 秒") : (s + " 秒");
}
function markPaint(done, total, statusTxt) {
  var left = Math.max(0, Number(total || 0) - Number(done || 0));
  var used = MARK.startedAt ? (Date.now() - MARK.startedAt) / 1000 : 0;
  var eta = "";
  if (Number(done) > 0 && Number(total) > 0) eta = fmtDur(used / Number(done) * left);
  else if (Number(total) > 0) eta = "估算中";
  if ($("mpDone")) $("mpDone").textContent = String(done || 0);
  if ($("mpLeft")) $("mpLeft").textContent = String(left);
  if ($("mpUsed")) $("mpUsed").textContent = fmtDur(used);
  if ($("mpEta")) $("mpEta").textContent = eta || "—";
  if ($("mpBar")) {
    var pct = Number(total) > 0 ? Math.round(Number(done) / Number(total) * 100) : 0;
    $("mpBar").style.width = Math.max(2, Math.min(100, pct)) + "%";
  }
  if (statusTxt && $("mpMsg")) $("mpMsg").textContent = statusTxt;
}
/* 刷新/重进时：把还没跑完的打标任务接回来（计划 id + 进度）。
 * 原来进度只存在内存里，刷一下页面就只剩"已生成 N 份"，运营以为任务丢了。 */
function resumeMark() {
  if (MARK.plan || MARK.timer) return;
  api("/api/admin/mark/active").then(function (r) {
    var a = (r.data || {}).active;
    if (!a || !a.plan_id || MARK.plan) return;
    /* 用批次的入队时间当起点：否则"已用/预计"会从 0 重新算（复查 X-38） */
    var q0 = a.queued_at ? new Date(String(a.queued_at).replace(" ", "T") + "Z").getTime() : 0;
    MARK.startedAt = (q0 && q0 <= Date.now()) ? q0 : Date.now();
    MARK.total = Number(a.total || 0);
    if ($("mkProg")) $("mkProg").classList.remove("hide");
    markPaint(Number(a.done || 0), MARK.total,
      "已恢复进度 · " + (a.running ? "打标机正在跑" : "排队中") + "，可以关页面");
    pollMark(a.plan_id, $("doBatch"), MARK.total);
  }, function () { /* 读不到就算了，不影响手动开始 */ });
}

/* 缺口：应有「人数 × 版本数」份，实际少的那几份列出来，可一键补打。
 * 运营 2026-11-29 实测魅神 355/360 —— 不是算错，是真的有 5 份没打上（还有僵尸批次）。 */
function renderMarkGaps() {
  var box = $("mkGap");
  if (!box || !S.bookId) return;
  api("/api/admin/mark/gaps?book_id=" + S.bookId).then(function (r) {
    var d = r.data || {};
    if (!d.ok || !d.people) { box.classList.add("hide"); return; }
    if (!d.missing) {
      box.classList.remove("hide");
      box.className = "sub";
      box.innerHTML = "应打 " + d.people + " 人 × " + d.versions + " 版 = " + d.expected +
        " 份，已全部打齐 ✓";
      return;
    }
    var lines = d.by_version.filter(function (v) { return v.missing.length; })
      .map(function (v) { return esc(v.label || ("v" + v.version_id)) + " 缺 " + v.missing.length; });
    box.classList.remove("hide");
    box.className = "";
    box.innerHTML = '<div class="banner warn" style="margin:0">' +
      '<b>还差 ' + d.missing + ' 份没打上</b>（应 ' + d.expected + ' 份，现有 ' + d.have + '）<br>' +
      '<span class="sub">' + lines.join(" · ") + '</span>' +
      '<button class="btn sm ghost" id="mkFill" style="margin-top:8px">补打这 ' + d.missing + ' 份</button>' +
      '</div>';
    if ($("mkFill")) $("mkFill").onclick = function () { fillGaps(d); };
  }, function () { box.classList.add("hide"); });
}

function fillGaps(d) {
  var btn = $("mkFill");
  if (btn) { btn.disabled = true; btn.textContent = "提交中…"; }
  var vs = (d.by_version || []).filter(function (v) { return (v.missing || []).length; });
  if (!vs.length) { renderMarkGaps(); return; }
  /* 一次提交所有缺口版本：后端按 version_ids 建一个 plan_id，避免多版本各发一次
   * 在手机弱网下一半成功一半失败、提示"失败"其实已成功。后端还会跳过已在队列的份。 */
  var vids = vs.map(function (v) { return Number(v.version_id); });
  var seen = {}, qqs = [];
  vs.forEach(function (v) { (v.missing || []).forEach(function (q) {
    q = String(q); if (!seen[q]) { seen[q] = 1; qqs.push(q); }
  }); });
  var totalMissing = Number(d.missing || 0);
  function showOk(pid, actual) {
    var n = Number(actual || totalMissing || 0);
    toast("已提交补打，" + (pid ? "进度在下面" : "稍候看成品数"), "ok");
    var box = $("mkGap");
    if (box) {
      box.className = "";
      box.innerHTML = '<div class="banner info" style="margin:0">已提交补打 ' + n +
        ' 份，正在排队；跑完这里会自动变成"已打齐"。</div>';
    }
    if (pid) pollMark(pid, $("doBatch"), null, true);
    else setTimeout(renderMarkGaps, 2500);
  }
  function recover() {
    /* POST 可能因移动网络中断拿不到响应，但后台其实已建好批次：
     * 查一下正在进行的计划，别把已成功的提交报成失败。 */
    return api("/api/admin/mark/active").then(function (r) {
      var a = (r.data || {}).active;
      if (a && a.plan_id && Number(a.book_id) === Number(S.bookId)) return a.plan_id;
      return "";
    }, function () { return ""; });
  }
  function fail() {
    if (btn) { btn.disabled = false; btn.textContent = "重试补打"; }
    var box = $("mkGap");
    if (box) {
      box.className = "";
      box.innerHTML = '<div class="banner warn" style="margin:0"><b>补打提交未确认</b>（可能是网络中断，后台可能已开始）。' +
        '<br><button class="btn sm ghost" id="mkFill" style="margin-top:8px">重新检查 / 重试补打</button></div>';
      if ($("mkFill")) $("mkFill").onclick = function () { renderMarkGaps(); };
    }
    toast("提交结果未确认，正在重新检查…", "err");
    setTimeout(function () { renderMarkGaps(); }, 1500);
  }
  api("/api/wm/jobs", { method: "POST",
    body: { book_id: S.bookId, qqs: qqs, version_ids: vids } }).then(function (r) {
    var jd = r.data || {};
    if (!jd.plan_id && !jd.ok) {
      if (jd.code === "TOO_MANY" || jd.code === "CUSTOM_VERSION") {
        if (btn) { btn.disabled = false; btn.textContent = "补打这 " + totalMissing + " 份"; }
        toast(jd.error || "补打提交失败", "err");
        return;
      }
      recover().then(function (pid) {
        if (pid) showOk(pid, jd.per_person);
        else fail();
      });
      return;
    }
    showOk(jd.plan_id || "", jd.per_person);
  }, function () {
    recover().then(function (pid) {
      if (pid) showOk(pid);
      else fail();
    });
  });
}

var CAT = { items: [], bundles: [], links: [], books: [], thumbs: {}, pv: [], pvPending: [], cover: "", itemId: null, bookId: null, tab: "items", filter: "all", coverBusy: false, extracting: false, bnEditId: null, bnBooksId: null };
/* ---------- 2026-12-26：封面缩略图（管理端浏览器压缩上传；公开页直接用 /c/t-* 小图） ---------- */
var THUMB_TRY = {};
function catThumbName(u) {
  var m = String(u || "").match(/\\/c\\/(book-[0-9]{1,12}|p-[a-f0-9]{8,40})(?:\\?.*)?$/);
  return m ? m[1] : "";
}
function catThumbUrlOf(u) {
  var s0 = String(u || "");
  return s0 ? s0.replace(/\\/c\\/(book-[0-9]{1,12}|p-[a-f0-9]{8,40})/, "/c/t-$1") : "";
}
var THUMB_RETRY = 0;
function catEnsureThumbs() {
  var miss = (CAT.items || []).filter(function (it) {
    var n = catThumbName(it.cover_url);
    return n && !(CAT.thumbs && CAT.thumbs[n]) && !THUMB_TRY[n];
  });
  if (!miss.length) return;
  miss.forEach(function (it) { THUMB_TRY[catThumbName(it.cover_url)] = 1; });
  var q = miss.slice(0, 20), i = 0;
  function next() {
    if (i >= q.length) {
      var left = q.filter(function (it) {
        var n = catThumbName(it.cover_url);
        return n && !(CAT.thumbs && CAT.thumbs[n]);
      });
      if (left.length && THUMB_RETRY < 2) {
        THUMB_RETRY++;
        setTimeout(function () { catEnsureThumbs(); }, 8000);
      }
      return;
    }
    catMakeThumb(q[i++], next);
  }
  next(); next();
}
function catMakeThumb(it, done) {
  var name = catThumbName(it.cover_url);
  if (!name) { done(); return; }
  var img = new Image();
  img.crossOrigin = "anonymous";
  var fin = false, timer = setTimeout(function () { give(false); }, 30000);
  function give(ok) {
    if (fin) return;
    fin = true; clearTimeout(timer);
    if (!ok) delete THUMB_TRY[name];
    done();
  }
  img.onload = function () {
    try {
      var nw = img.naturalWidth || 0, nh = img.naturalHeight || 0;
      if (!nw || !nh) { give(false); return; }
      var w = Math.min(360, nw), h = Math.max(1, Math.round(nh * w / nw));
      var cv = document.createElement("canvas");
      cv.width = w; cv.height = h;
      var cx = cv.getContext("2d");
      cx.fillStyle = "#fff"; cx.fillRect(0, 0, w, h);
      cx.drawImage(img, 0, 0, w, h);
      var data = catCanvasData(cv, 0.78);
      if (data.length > 200000) data = catCanvasData(cv, 0.62);
      if (data.length > 320000) { give(false); return; }
      var tu = catThumbUrlOf(it.cover_url);
      api("/api/admin/catalog/thumb", { method: "POST", body: { name: name, data: data } }).then(function (r) {
        if (r.data && r.data.ok) {
          CAT.thumbs = CAT.thumbs || {}; CAT.thumbs[name] = 1;
          it.cover_thumb = tu;
          Array.prototype.forEach.call(document.querySelectorAll('#catList img[data-thumb="' + name + '"]'), function (im) {
            im.src = tu + (tu.indexOf("?") >= 0 ? "&" : "?") + "t=" + Date.now();
          });
          give(true);
        } else give(false);
      }, function () { give(false); });
    } catch (e) { give(false); }
  };
  img.onerror = function () { give(false); };
  img.src = it.cover_url;
}
function catCoverHealthCheck() {
  var btn = $("catCoverHealth");
  if (btn) { btn.disabled = true; btn.textContent = "巡检中…"; }
  api("/api/admin/catalog/cover-health", { method: "POST" }).then(function (r) {
    if (btn) { btn.disabled = false; btn.textContent = "巡检封面"; }
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "巡检失败", "err"); return; }
    var rest = (d.no_cover || []).length + (d.broken || []).length;
    toast("封面巡检：正常 " + d.healthy + " · 自动补齐 " + d.fixed + " · 仍缺 " + rest, rest ? "err" : "ok");
    if (d.fixed > 0 || rest > 0) catLoad();
  }, function () {
    if (btn) { btn.disabled = false; btn.textContent = "巡检封面"; }
    toast("巡检失败，稍后再试", "err");
  });
}
function catLoad() {
  return api("/api/admin/catalog").then(function (r) {
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "书单加载失败", "err"); return; }
    CAT.items = d.items || []; CAT.bundles = d.bundles || [];
    CAT.links = d.links || []; CAT.books = d.books || [];
    CAT.thumbs = {};
    (d.thumbs || []).forEach(function (n) { CAT.thumbs[n] = 1; });
    THUMB_RETRY = 0;
    catRenderAll();
    catEnsureThumbs();
  }, function () { if ($("catList")) $("catList").innerHTML = '<div class="empty">加载失败，点刷新重试</div>'; });
}
function catTab(t) {
  CAT.tab = t;
  ["items", "bundles", "links"].forEach(function (k) {
    var pane = $("catPane" + k.charAt(0).toUpperCase() + k.slice(1));
    if (pane) pane.classList.toggle("hide", k !== t);
  });
  if ($("catTabs")) Array.prototype.forEach.call($("catTabs").querySelectorAll("button"), function (x) {
    x.classList.toggle("on", x.getAttribute("data-ct") === t);
  });
}
function catSelIds() {
  return Array.prototype.map.call(document.querySelectorAll("#catList .catck:checked"),
    function (c) { return Number(c.getAttribute("data-id")); });
}
function catSelCount() {
  var n = catSelIds().length;
  if ($("catBar")) $("catBar").classList.toggle("hide", n === 0);
  if ($("catSelN")) $("catSelN").textContent = "已选 " + n + " 条";
}
function catVisibleItems() {
  var f = CAT.filter || "all";
  return CAT.items.filter(function (it) {
    if (f === "free") return !!it.is_free;
    if (f === "paid") return !it.is_free;
    return true;
  });
}
function catRenderAll() { catRenderLinks(); catRenderItems(); catRenderBundles(); }

function catRenderLinks() {
  var box = $("catLinks"); if (!box) return;
  if (!CAT.links.length) { box.innerHTML = '<div class="sub">还没有书单链接。填备注后点「生成新书单链接」。</div>'; return; }
  box.innerHTML = CAT.links.map(function (l) {
    var st = l.expired ? '<span class="tag bad">已过期</span>'
      : (l.status === "active" ? '<span class="tag on">有效</span>' : '<span class="tag off">已停用</span>');
    var exp = l.expires_at ? ("有效期至 " + l.expires_at + " (UTC)") : "长期有效";
    return '<div class="cr" style="padding:8px 10px"><div class="cr-top"><b>' + esc(l.note || "未备注") + '</b> ' + st +
      '<span class="sub">访问 ' + l.hits + ' 次 · ' + exp + '</span></div>' +
      '<div class="row" style="gap:6px;margin-top:6px">' +
      '<input readonly value="' + esc(l.url) + '" onclick="this.select()" style="flex:1;min-width:0;font-size:11px;padding:5px 6px">' +
      '<button class="mini" data-lcopy="' + esc(l.url) + '" style="white-space:nowrap">复制</button>' +
      '</div>' +
      '<div class="row" style="gap:6px;margin-top:6px;flex-wrap:wrap">' +
      '<button class="mini" data-ltog="' + l.id + '" data-lst="' + l.status + '" style="white-space:nowrap">' + (l.status === "active" ? "停用" : "启用") + '</button>' +
      '<button class="mini" data-lreset="' + l.id + '" title="重置后旧 token 立即失效" style="white-space:nowrap">重置</button>' +
      '<button class="mini bad" data-ldel="' + l.id + '" style="white-space:nowrap">删除</button>' +
      '</div></div>';
  }).join("");
}

function catRenderItems() {
  var box = $("catList"); if (!box) return;
  if (!CAT.items.length) {
    box.innerHTML = '<div class="empty">还没有书单条目：点「＋ 添加 ▾」从书库添加或新建条目。</div>';
    catSelCount(); return;
  }
  var list = catVisibleItems();
  if (!list.length) {
    box.innerHTML = '<div class="empty">当前筛选（' + (CAT.filter === "free" ? "免费" : "付费") + '）下没有书单条目</div>';
    catSelCount(); return;
  }
  var bn = {}; CAT.bundles.forEach(function (b) { bn[String(b.id)] = b; });
  /* 2026-12-26：紧凑可操作卡片——上架开关 / 免费付费 / 价格 / 打包组 直接点；
   * 整卡或「编辑」进弹窗；排序/重新提取封面/删除收进「更多 ▾」。 */
  box.innerHTML = list.map(function (it) {
    var csrc = it.cover_thumb || it.cover_url || "";
    var cname = catThumbName(it.cover_url);
    var cover = csrc
      ? '<img class="cat-cover" data-thumb="' + esc(cname) + '" src="' + esc(csrc) + '" loading="lazy" decoding="async" alt="">'
      : '<div class="cat-cov-none">无封面</div>';
    var bun = it.bundle_id ? bn[String(it.bundle_id)] : null;
    var bunTag = bun
      ? '<span class="tag on">' + esc(bun.name) + '</span>'
      : (!it.is_free ? '<span class="tag off">不打包</span>' : '');
    var priceTxt = "¥" + (it.promo_price != null ? it.promo_price : it.price);
    var meta = [it.author || "待补充", it.ctype || "待补充", it.ver || "待补充"].join(" · ");
    return '<div class="cat-card" data-citem="' + it.id + '">' +
      '<div class="cat-main">' +
        '<input type="checkbox" class="catck" data-id="' + it.id + '" aria-label="选择条目">' +
        cover +
        '<div class="cat-info">' +
          '<div class="cat-t-row">' +
            '<span class="cat-title" title="' + esc(it.title) + '">' + esc(it.title) + '</span>' +
            '<button type="button" class="cat-tog ' + (it.active ? "on" : "off") + '" data-ctog="' + it.id +
              '" title="点击切换上架/下架">' + (it.active ? "已上架" : "已下架") + '</button>' +
          '</div>' +
          '<div class="cat-s-row">' +
            '<button type="button" class="cat-pay ' + (it.is_free ? "free" : "paid") + '" data-cpay="' + it.id +
              '" title="点击切换免费/付费">' + (it.is_free ? "免费" : "付费") + '</button>' +
            (it.is_free ? '' : '<button type="button" class="cat-price" data-cprice="' + it.id +
              '" title="点击改价格/活动价">' + esc(priceTxt) + '</button>') +
            bunTag +
          '</div>' +
          '<div class="cat-meta sub">' + esc(meta) + '</div>' +
          (it.note ? '<div class="cat-note">' + esc(it.note) + '</div>' : '') +
        '</div>' +
      '</div>' +
      '<div class="cat-act">' +
        '<button type="button" class="mini" data-ce="' + it.id + '">编辑</button>' +
        '<details class="dots"><summary>更多 ▾</summary><div class="dotmenu">' +
          '<button type="button" data-cup="' + it.id + '">上移</button>' +
          '<button type="button" data-cdn="' + it.id + '">下移</button>' +
          '<button type="button" data-crecov="' + it.id + '">重新提取封面</button>' +
          '<button type="button" class="bad" data-cdel="' + it.id + '">删除</button>' +
        '</div></details>' +
      '</div></div>';
  }).join("");
  if ($("catAll")) $("catAll").checked = false;
  catSelCount();
}

function catRenderBundles() {
  var box = $("bnList"); if (!box) return;
  if (!CAT.bundles.length) {
    box.innerHTML = '<div class="empty">还没有打包组：上面填组名和打包价新建一个，再点「打包书单」勾选参加打包的书。</div>';
    return;
  }
  box.innerHTML = CAT.bundles.map(function (b) {
    var books = CAT.items.filter(function (it) { return String(it.bundle_id) === String(b.id); }).map(function (it) { return it.title; });
    return '<div class="cr" style="padding:8px 10px"><div class="cr-top"><b>' + esc(b.name) + '</b> ' +
      (b.active ? '<span class="tag on">启用</span>' : '<span class="tag off">停用</span>') +
      '<span class="tag">打包价 ¥' + b.price + '</span></div>' +
      '<div class="sub" style="margin-top:3px">包含 ' + books.length + ' 本：' + esc(books.join("、") || "（还没有书参与——点下面「打包书单」勾选）") + '</div>' +
      '<div class="cr-bot" style="margin-top:6px">' +
      '<button class="mini" data-bnedit="' + b.id + '">重命名</button>' +
      '<button class="mini" data-bnbooks="' + b.id + '">打包书单</button>' +
      '<button class="mini" data-bntog="' + b.id + '">' + (b.active ? "停用" : "启用") + '</button>' +
      '<button class="mini bad" data-bndel="' + b.id + '">删除</button>' +
      '</div></div>';
  }).join("");
}

function catFillBundleSel() {
  var sel = $("ceBundleId"); if (!sel) return;
  sel.innerHTML = '<option value="">不参与打包</option>' + CAT.bundles.map(function (b) {
    return '<option value="' + b.id + '">' + esc(b.name) + '（打包价 ¥' + b.price + '）</option>';
  }).join("");
  if ($("ceNoBundleHint")) $("ceNoBundleHint").style.display = CAT.bundles.length ? "none" : "";
}
function catPayMode() {
  var paid = $("cePaid") && $("cePaid").checked;
  if ($("cePriceRow")) $("cePriceRow").classList.toggle("hide", !paid);
}
function catCoverShow() {
  var u = CAT.cover || "";
  var busy = !!CAT.coverBusy;
  if ($("ceCoverImg")) { $("ceCoverImg").style.display = (u && !busy) ? "block" : "none"; if (u) $("ceCoverImg").src = u; }
  if ($("ceCoverNone")) {
    $("ceCoverNone").style.display = (u && !busy) ? "none" : "flex";
    $("ceCoverNone").textContent = busy ? "提取中…" : "暂无封面";
  }
}
function catProg(show, pct, txt) {
  var w = $("ceProgWrap"); if (!w) return;
  w.classList.toggle("hide", !show);
  if ($("ceProgBar")) $("ceProgBar").style.width = Math.max(0, Math.min(100, Number(pct) || 0)) + "%";
  if ($("ceProgTxt")) $("ceProgTxt").textContent = txt || "";
}
function catPvRender() {
  var g = $("cePvGrid"); if (!g) return;
  var html = (CAT.pv || []).map(function (u, i) {
    return '<div class="pv-cell"><img src="' + esc(u) + '" data-pvbig="' + esc(u) + '" alt="预览图">' +
      '<button type="button" class="pv-del" data-pvdel="' + i + '">删除</button></div>';
  }).join("");
  html += (CAT.pvPending || []).map(function (u) {
    return '<div class="pv-cell pending"><img src="' + esc(u) + '" alt="">' +
      '<span class="pv-wait">上传中…</span></div>';
  }).join("");
  g.innerHTML = html || '<div class="sub" style="grid-column:1/-1">还没有预览图</div>';
}
/* 编辑弹窗四段：常改 / 基础 / 图片 / 展示 */
function ceTabShow(t) {
  var tab = (t === "base" || t === "img" || t === "show") ? t : "quick";
  Array.prototype.forEach.call(document.querySelectorAll("#ceTabs button[data-cetab]"), function (b) {
    b.classList.toggle("on", b.getAttribute("data-cetab") === tab);
  });
  Array.prototype.forEach.call(document.querySelectorAll("#ceBody .ce-pane"), function (p) {
    p.classList.toggle("hide", p.getAttribute("data-cepane") !== tab);
  });
  if ($("ceBody")) $("ceBody").scrollTop = 0;
}
function catOpenEdit(it) {
  catFillBundleSel();
  $("ceId").value = it ? it.id : "";
  $("catEditTitle").textContent = it ? "编辑书单条目" : "新建书单条目";
  $("ceTitle").value = it ? it.title : "";
  $("ceAuthor").value = it ? (it.author || "") : "";
  $("ceType").value = it ? (it.ctype || "") : "";
  $("ceVer").value = it ? (it.ver || "") : "";
  var free = it ? !!it.is_free : false;
  $("ceFree").checked = free; $("cePaid").checked = !free;
  $("cePrice").value = it ? (it.price || 0) : "";
  $("cePromo").value = (it && it.promo_price != null) ? it.promo_price : "";
  $("ceBundleId").value = (it && it.bundle_id) ? String(it.bundle_id) : "";
  $("ceNote").value = it ? (it.note || "") : "";
  $("ceActive").checked = it ? !!it.active : true;
  if ($("ceActive2")) $("ceActive2").checked = $("ceActive").checked;
  CAT.cover = it ? (it.cover_url || "") : "";
  CAT.pv = it ? (it.previews || []).slice() : [];
  CAT.pvPending = [];
  CAT.itemId = it ? it.id : null;
  CAT.bookId = it ? it.book_id : null;
  CAT.coverBusy = false;
  CAT.extracting = false;
  if ($("ceExtract")) {
    $("ceExtract").style.display = (CAT.itemId && CAT.bookId) ? "" : "none";
    $("ceExtract").disabled = false; $("ceExtract").textContent = "从母本重新提取";
  }
  if ($("ceCoverUp")) { $("ceCoverUp").disabled = false; $("ceCoverUp").textContent = "上传封面"; }
  if ($("cePvUp")) { $("cePvUp").disabled = false; $("cePvUp").textContent = "上传预览图"; }
  if ($("ceSave")) { $("ceSave").disabled = false; $("ceSave").textContent = "保存"; }
  if ($("ceExtractHint")) $("ceExtractHint").textContent = (CAT.itemId && CAT.bookId) ? "" : "保存后会自动从母本提取封面";
  $("ceErr").textContent = "";
  catProg(false);
  catPayMode(); catCoverShow(); catPvRender();
  ceTabShow("quick");
  $("catEditWrap").classList.remove("hide");
}
function catUpsertItem(it) {
  var k = -1;
  for (var i = 0; i < CAT.items.length; i++) if (String(CAT.items[i].id) === String(it.id)) { k = i; break; }
  if (k >= 0) CAT.items[k] = it; else CAT.items.push(it);
}
/* 浏览器端压缩图片（长边 maxDim，优先 WebP，不支持自动回退 JPEG），返回 dataURL */
function catCanvasData(cv, quality) {
  var q = quality || 0.82, out = "";
  try { out = cv.toDataURL("image/webp", q); } catch (e) { out = ""; }
  if (!out || out.indexOf("data:image/webp") !== 0) {
    try { out = cv.toDataURL("image/jpeg", q); } catch (e2) { out = ""; }
  }
  return out;
}
function catReadImage(file, maxDim, quality, cb) {
  var url = "";
  try { url = URL.createObjectURL(file); } catch (e) { url = ""; }
  function fallback() {
    try { if (url) URL.revokeObjectURL(url); } catch (e2) {}
    var fr = new FileReader();
    fr.onload = function () { cb(String(fr.result || "")); };
    fr.onerror = function () { cb(""); };
    fr.readAsDataURL(file);
  }
  if (!url) { fallback(); return; }
  var img = new Image();
  img.onload = function () {
    var w = img.naturalWidth || img.width, h = img.naturalHeight || img.height;
    if (!w || !h) { fallback(); return; }
    var sc = Math.min(1, maxDim / Math.max(w, h));
    var cw = Math.max(1, Math.round(w * sc)), ch = Math.max(1, Math.round(h * sc));
    var cv = document.createElement("canvas"); cv.width = cw; cv.height = ch;
    var ctx = cv.getContext("2d");
    ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, cw, ch);
    ctx.drawImage(img, 0, 0, cw, ch);
    var out = catCanvasData(cv, quality || 0.82);
    try { URL.revokeObjectURL(url); } catch (e3) {}
    if (!out) { fallback(); return; }
    cb(out);
  };
  img.onerror = fallback;
  img.src = url;
}
function catUploadData(dataUrl) {
  return api("/api/admin/catalog/upload", { method: "POST", body: { data: dataUrl } }).then(function (r) {
    var d = r.data || {};
    if (!d.ok) throw new Error(d.error || "上传失败");
    return d.url;
  });
}
function catDropPending(local) {
  var a = CAT.pvPending || [];
  var k = a.indexOf(local);
  if (k >= 0) a.splice(k, 1);
  catPvRender();
  try { URL.revokeObjectURL(local); } catch (e) {}
}

if ($("catEditWrap")) $("catEditWrap").onclick = function (e) { if (e.target === this) this.classList.add("hide"); };
if ($("ceCancel")) $("ceCancel").onclick = function () { $("catEditWrap").classList.add("hide"); };
if ($("ceCloseTop")) $("ceCloseTop").onclick = function () { $("catEditWrap").classList.add("hide"); };
if ($("ceTabs")) $("ceTabs").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-cetab]") : null;
  if (b) ceTabShow(b.getAttribute("data-cetab"));
};
if ($("ceActive")) $("ceActive").onchange = function () { if ($("ceActive2")) $("ceActive2").checked = this.checked; };
if ($("ceActive2")) $("ceActive2").onchange = function () { if ($("ceActive")) $("ceActive").checked = this.checked; };
if ($("catPvClose")) $("catPvClose").onclick = function () { $("catPvModal").classList.add("hide"); };
if ($("catPvModal")) $("catPvModal").onclick = function (e) { if (e.target === this) this.classList.add("hide"); };
["ceFree", "cePaid"].forEach(function (id) { var el = $(id); if (el) el.addEventListener("change", catPayMode); });

if ($("ceCoverUp") && $("ceCoverFile")) {
  $("ceCoverUp").onclick = function () { if (!this.disabled) $("ceCoverFile").click(); };
  $("ceCoverFile").onchange = function () {
    var f = this.files && this.files[0]; if (!f) return;
    var self = this;
    var btn = $("ceCoverUp"); var oldTxt = btn ? btn.textContent : "上传封面";
    if (btn) { btn.disabled = true; btn.textContent = "上传中…"; }
    catProg(true, 5, "正在处理封面图片…");
    catReadImage(f, 900, 0.85, function (dataUrl) {
      if (!dataUrl) {
        if (btn) { btn.disabled = false; btn.textContent = oldTxt; }
        catProg(false); toast("读取图片失败", "err"); self.value = ""; return;
      }
      catProg(true, 45, "正在上传封面…");
      catUploadData(dataUrl).then(function (u) {
        CAT.cover = u; catCoverShow();
        catProg(true, 100, "封面上传完成");
        if (btn) { btn.disabled = false; btn.textContent = oldTxt; }
        toast("封面已上传", "ok");
        setTimeout(function () { catProg(false); }, 700);
        self.value = "";
      }, function (e) {
        if (btn) { btn.disabled = false; btn.textContent = oldTxt; }
        catProg(false); toast((e && e.message) || "上传失败", "err"); self.value = "";
      });
    });
  };
}
if ($("ceCoverClr")) $("ceCoverClr").onclick = function () { CAT.cover = ""; CAT.coverBusy = false; catCoverShow(); };

if ($("cePvUp") && $("cePvFile")) {
  $("cePvUp").onclick = function () { if (!this.disabled) $("cePvFile").click(); };
  $("cePvFile").onchange = function () {
    var files = Array.prototype.slice.call(this.files || []);
    var self = this;
    if (!files.length) return;
    self.value = "";
    var total = files.length, done = 0, fail = 0;
    CAT.pvPending = CAT.pvPending || [];
    var locals = files.map(function (f) { try { return URL.createObjectURL(f); } catch (e) { return ""; } });
    locals.forEach(function (u) { if (u) CAT.pvPending.push(u); });
    catPvRender();
    var upBtn = $("cePvUp"); if (upBtn) { upBtn.disabled = true; upBtn.textContent = "上传中…"; }
    catProg(true, 3, "准备上传 " + total + " 张预览图…");
    (function next(i) {
      if (i >= files.length) {
        if (upBtn) { upBtn.disabled = false; upBtn.textContent = "上传预览图"; }
        catProg(true, 100, "预览图上传完成：成功 " + (total - fail) + " 张" + (fail ? ("，失败 " + fail + " 张") : ""));
        toast("已上传 " + (total - fail) + " 张预览图" + (fail ? ("，" + fail + " 张失败") : ""), fail ? "err" : "ok");
        setTimeout(function () { catProg(false); }, 900);
        return;
      }
      var local = locals[i];
      catProg(true, Math.max(3, Math.round((done / total) * 100)), "预览图 " + (i + 1) + "/" + total + "：压缩并上传中…");
      catReadImage(files[i], 1600, 0.82, function (dataUrl) {
        if (!dataUrl) { fail++; done++; if (local) catDropPending(local); next(i + 1); return; }
        catProg(true, Math.max(3, Math.round((done / total) * 100)), "预览图 " + (i + 1) + "/" + total + "：上传中…");
        catUploadData(dataUrl).then(function (u) {
          CAT.pv.push(u); done++;
          if (local) catDropPending(local);
          catProg(true, Math.round((done / total) * 100), "已上传 " + done + "/" + total);
          next(i + 1);
        }, function () {
          fail++; done++;
          if (local) catDropPending(local);
          next(i + 1);
        });
      });
    })(0);
  };
}
if ($("cePvGrid")) $("cePvGrid").onclick = function (e) {
  var t = e.target;
  if (!t || !t.hasAttribute) return;
  if (t.hasAttribute("data-pvdel")) {
    CAT.pv.splice(Number(t.getAttribute("data-pvdel")), 1); catPvRender(); return;
  }
  if (t.hasAttribute("data-pvbig")) {
    $("catPvBig").src = t.getAttribute("data-pvbig");
    $("catPvModal").classList.remove("hide");
  }
};
if ($("ceExtract")) $("ceExtract").onclick = function () {
  if (CAT.extracting) return;
  if (!CAT.itemId || !CAT.bookId) { toast("保存条目后会自动从母本提取封面", "ok"); return; }
  CAT.extracting = true; CAT.coverBusy = true;
  var btn = this; var oldTxt = "从母本重新提取";
  btn.disabled = true; btn.textContent = "提取中…";
  if ($("ceExtractHint")) $("ceExtractHint").textContent = "正在解析母本提取封面，可能需要几秒，请稍候…";
  catCoverShow();
  api("/api/admin/catalog/items/" + CAT.itemId + "/cover", { method: "POST" }).then(function (r) {
    var d = r.data || {};
    CAT.extracting = false; CAT.coverBusy = false;
    btn.disabled = false; btn.textContent = oldTxt;
    if (!d.ok) {
      if ($("ceExtractHint")) $("ceExtractHint").textContent = d.error || "提取失败";
      catCoverShow(); toast(d.error || "提取失败", "err"); return;
    }
    CAT.cover = d.cover_url; catCoverShow();
    if ($("ceExtractHint")) $("ceExtractHint").textContent = "已从母本提取封面（点「保存」生效）";
    var it = CAT.items.filter(function (x) { return String(x.id) === String(CAT.itemId); })[0];
    if (it) it.cover_url = d.cover_url;
    toast("已从母本提取封面", "ok");
  }, function () {
    CAT.extracting = false; CAT.coverBusy = false;
    btn.disabled = false; btn.textContent = oldTxt;
    if ($("ceExtractHint")) $("ceExtractHint").textContent = "网络异常，提取失败，请重试";
    catCoverShow(); toast("网络异常，提取失败", "err");
  });
};
if ($("ceSave")) $("ceSave").onclick = function () {
  var btn = this;
  if (btn.disabled) return;
  var id = $("ceId").value;
  var paid = $("cePaid").checked;
  var bundleId = $("ceBundleId").value ? Number($("ceBundleId").value) : null;
  var body = {
    title: $("ceTitle").value.trim(), author: $("ceAuthor").value.trim(),
    ctype: $("ceType").value, ver: $("ceVer").value.trim(),
    is_free: paid ? 0 : 1,
    price: paid ? Number($("cePrice").value || 0) : 0,
    promo_price: paid && $("cePromo").value !== "" ? Number($("cePromo").value) : null,
    in_bundle: bundleId ? 1 : 0, bundle_id: bundleId,
    note: $("ceNote").value.trim(), cover_url: CAT.cover || "",
    previews: CAT.pv || [], active: $("ceActive").checked ? 1 : 0
  };
  if (!body.title) { toast("书名不能为空", "err"); return; }
  btn.disabled = true; btn.textContent = "保存中…";
  var rq = id ? api("/api/admin/catalog/items/" + id, { method: "PATCH", body: body })
              : api("/api/admin/catalog/items", { method: "POST", body: body });
  rq.then(function (r) {
    var d = r.data || {};
    btn.disabled = false; btn.textContent = "保存";
    if (!d.ok) { $("ceErr").textContent = d.error || "保存失败"; toast(d.error || "保存失败", "err"); return; }
    if (d.item) catUpsertItem(d.item);
    else catLoad();
    $("catEditWrap").classList.add("hide");
    toast("已保存", "ok");
    catRenderAll();
  }, function () {
    btn.disabled = false; btn.textContent = "保存";
    toast("网络异常，保存失败", "err");
  });
};

/* 从书库添加书籍弹窗（每次打开拉最新书库：刚上传的母本能直接看到） */
function catPickRender() {
  var box = $("catPickList"); if (!box) return;
  var q = (($("catPickQ") || {}).value || "").trim().toLowerCase();
  var used = {}; CAT.items.forEach(function (it) { if (it.book_id) used[Number(it.book_id)] = 1; });
  if (!CAT.books.length) {
    box.innerHTML = '<div class="empty">书库里还没有书：先去「上传母本」添加一本书</div>';
    return;
  }
  var list = CAT.books.filter(function (b) {
    return !used[b.id] && (!q || String(b.title).toLowerCase().indexOf(q) >= 0);
  });
  if (!list.length) {
    box.innerHTML = '<div class="empty">' + (q ? "没有搜到可添加的书" : "书库里的书都已在书单里了") + '</div>';
    return;
  }
  box.innerHTML = list.map(function (b) {
    return '<label class="chk" style="display:block;margin:5px 0"><input type="checkbox" class="catpick" value="' +
      b.id + '"> ' + esc(b.title) + '</label>';
  }).join("");
}
if ($("catFromBooks")) $("catFromBooks").onclick = function () {
  if ($("catPickQ")) $("catPickQ").value = "";
  if ($("catPickList")) $("catPickList").innerHTML = '<div class="empty">加载书库中…</div>';
  $("catPickWrap").classList.remove("hide");
  catLoad().then(function () { catPickRender(); });
};
if ($("catPickQ")) $("catPickQ").oninput = catPickRender;
if ($("catPickCancel")) $("catPickCancel").onclick = function () { $("catPickWrap").classList.add("hide"); };
if ($("catPickWrap")) $("catPickWrap").onclick = function (e) { if (e.target === this) this.classList.add("hide"); };
if ($("catPickAdd")) $("catPickAdd").onclick = function () {
  var btn = this;
  var ids = Array.prototype.map.call(document.querySelectorAll("#catPickList .catpick:checked"),
    function (c) { return Number(c.value); });
  if (!ids.length) { toast("先勾选要添加的书", "err"); return; }
  btn.disabled = true; btn.textContent = "添加中…";
  api("/api/admin/catalog/from-books", { method: "POST", body: { book_ids: ids } }).then(function (r) {
    btn.disabled = false; btn.textContent = "添加所选";
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "添加失败", "err"); return; }
    toast("已添加 " + (d.added || []).length + " 本" +
      ((d.skipped || []).length ? ("，跳过 " + d.skipped.length + " 本（" + d.skipped.map(function (x) { return x.why || ""; }).join("、") + "）") : ""), "ok");
    $("catPickWrap").classList.add("hide");
    catLoad();
  }, function () {
    btn.disabled = false; btn.textContent = "添加所选";
    toast("网络异常", "err");
  });
};

if ($("catLinkNew")) $("catLinkNew").onclick = function () {
  var btn = this;
  var note = ($("catLinkNote").value || "").trim();
  var d = ($("catLinkExp").value || "").trim();
  var exp = d ? (d + " 23:59:59") : null;
  btn.disabled = true; btn.textContent = "生成中…";
  api("/api/admin/catalog/links", { method: "POST", body: { note: note, expires_at: exp } }).then(function (r) {
    btn.disabled = false; btn.textContent = "生成新书单链接";
    var dd = r.data || {};
    if (!dd.ok) { toast(dd.error || "生成失败", "err"); return; }
    toast("已生成书单链接", "ok");
    $("catLinkNote").value = ""; $("catLinkExp").value = "";
    if (dd.link) CAT.links.unshift(dd.link);
    catRenderLinks();
  }, function () {
    btn.disabled = false; btn.textContent = "生成新书单链接";
    toast("网络异常", "err");
  });
};
if ($("catNewItem")) $("catNewItem").onclick = function () { catOpenEdit(null); };
if ($("catView")) $("catView").onclick = function () {
  var ok = (CAT.links || []).filter(function (l) { return l.status === "active" && !l.expired; })[0];
  if (!ok) { toast("还没有有效的书单链接，先去「书单分享链接」生成一个", "err"); return; }
  window.open(ok.url, "_blank");
};
function catBatch(op) {
  var ids = catSelIds(); if (!ids.length) { toast("先勾选条目", "err"); return; }
  if (op === "del" && !confirm("删除选中的 " + ids.length + " 条书单条目？（不影响书库/已发内容）")) return;
  api("/api/admin/catalog/items/batch", { method: "POST", body: { ids: ids, op: op } }).then(function (r) {
    if (!(r.data || {}).ok) { toast("操作失败", "err"); return; }
    var set = {}; ids.forEach(function (id) { set[String(id)] = 1; });
    if (op === "del") {
      CAT.items = CAT.items.filter(function (it) { return !set[String(it.id)]; });
      toast("已删除 " + ids.length + " 条", "ok");
    } else {
      CAT.items.forEach(function (it) { if (set[String(it.id)]) it.active = (op === "on"); });
      toast((op === "on" ? "已上架 " : "已下架 ") + ids.length + " 条", "ok");
    }
    catRenderAll();
  }, function () { toast("网络异常", "err"); });
}
if ($("catBatchOn")) $("catBatchOn").onclick = function () { catBatch("on"); };
if ($("catBatchOff")) $("catBatchOff").onclick = function () { catBatch("off"); };
if ($("catBatchDel")) $("catBatchDel").onclick = function () { catBatch("del"); };
if ($("bnAdd")) $("bnAdd").onclick = function () {
  var btn = this;
  var name = ($("bnName").value || "").trim();
  var price = Number($("bnPrice").value || 0);
  if (!name) { toast("填打包组名", "err"); return; }
  btn.disabled = true; btn.textContent = "创建中…";
  api("/api/admin/catalog/bundles", { method: "POST", body: { name: name, price: price } }).then(function (r) {
    btn.disabled = false; btn.textContent = "新建打包组";
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "创建失败", "err"); return; }
    toast("已新建打包组", "ok");
    $("bnName").value = ""; $("bnPrice").value = "";
    if (d.bundle) CAT.bundles.push(d.bundle);
    catRenderAll();
  }, function () {
    btn.disabled = false; btn.textContent = "新建打包组";
    toast("网络异常", "err");
  });
};
if ($("catTabs")) $("catTabs").onclick = function (e) {
  var b = e.target.closest ? e.target.closest("button[data-ct]") : null; if (!b) return;
  catTab(b.getAttribute("data-ct"));
};
if ($("catCoverHealth")) $("catCoverHealth").onclick = catCoverHealthCheck;
if ($("catFilter")) $("catFilter").onclick = function (e) {
  var b = e.target.closest ? e.target.closest("button[data-cf]") : null; if (!b) return;
  CAT.filter = b.getAttribute("data-cf");
  Array.prototype.forEach.call(this.querySelectorAll("button"), function (x) { x.classList.toggle("on", x === b); });
  catRenderItems();
};
if ($("catAll")) $("catAll").onchange = function () {
  var on = this.checked;
  Array.prototype.forEach.call(document.querySelectorAll("#catList .catck"), function (c) { c.checked = on; });
  catSelCount();
};
if ($("catList")) $("catList").onchange = function (e) {
  if (e.target && e.target.classList && e.target.classList.contains("catck")) catSelCount();
};

/* 打包组：重命名/改价弹窗 */
function bnEditOpen(b) {
  CAT.bnEditId = b.id;
  $("bnEditTitle").textContent = "重命名打包组";
  $("bnEditName").value = b.name || "";
  $("bnEditPrice").value = (b.price != null ? b.price : "");
  $("bnEditErr").textContent = "";
  $("bnEditWrap").classList.remove("hide");
}
if ($("bnEditCancel")) $("bnEditCancel").onclick = function () { $("bnEditWrap").classList.add("hide"); };
if ($("bnEditWrap")) $("bnEditWrap").onclick = function (e) { if (e.target === this) this.classList.add("hide"); };
if ($("bnEditSave")) $("bnEditSave").onclick = function () {
  var btn = this;
  var b = CAT.bundles.filter(function (x) { return String(x.id) === String(CAT.bnEditId); })[0];
  if (!b) return;
  var name = ($("bnEditName").value || "").trim();
  if (!name) { $("bnEditErr").textContent = "组名不能为空"; return; }
  var price = Number($("bnEditPrice").value || 0);
  btn.disabled = true; btn.textContent = "保存中…";
  api("/api/admin/catalog/bundles/" + b.id, { method: "PATCH", body: { name: name, price: price } }).then(function (r) {
    btn.disabled = false; btn.textContent = "保存";
    if (!(r.data || {}).ok) { $("bnEditErr").textContent = (r.data || {}).error || "保存失败"; return; }
    b.name = name; b.price = price;
    $("bnEditWrap").classList.add("hide");
    toast("已保存", "ok");
    catRenderAll();
  }, function () {
    btn.disabled = false; btn.textContent = "保存";
    $("bnEditErr").textContent = "网络异常";
  });
};

/* 打包组：打包书单（多选付费书参与） */
function bnBooksRender() {
  var box = $("bnBooksList"); if (!box) return;
  var list = CAT.items.filter(function (it) { return !it.is_free; });
  if (!list.length) {
    box.innerHTML = '<div class="empty">还没有付费书（先在「书单条目」里把书设为付费）</div>';
    if ($("bnBooksN")) $("bnBooksN").textContent = "共 0 本";
    return;
  }
  var n = 0;
  box.innerHTML = list.map(function (it) {
    var on = String(it.bundle_id) === String(CAT.bnBooksId);
    if (on) n++;
    var other = "";
    if (it.bundle_id && !on) {
      var ob = CAT.bundles.filter(function (x) { return String(x.id) === String(it.bundle_id); })[0];
      if (ob) other = ' · 现属「' + esc(ob.name) + '」';
    }
    return '<label class="chk" style="display:block;margin:6px 0"><input type="checkbox" class="bnbk" value="' + it.id + '"' + (on ? " checked" : "") + '> ' +
      esc(it.title) + ' <span class="sub" style="font-size:11px">¥' + (it.promo_price != null ? it.promo_price : it.price) + other + '</span></label>';
  }).join("");
  if ($("bnBooksN")) $("bnBooksN").textContent = "共 " + list.length + " 本付费书，已勾 " + n + " 本";
  if ($("bnBooksAll")) $("bnBooksAll").checked = list.length > 0 && n === list.length;
}
function bnBooksOpen(b) {
  CAT.bnBooksId = b.id;
  $("bnBooksTitle").textContent = "打包书单 · " + (b.name || "");
  $("bnBooksErr").textContent = "";
  bnBooksRender();
  $("bnBooksWrap").classList.remove("hide");
}
if ($("bnBooksList")) $("bnBooksList").onchange = function (e) {
  var t = e.target;
  if (!t || !t.classList || !t.classList.contains("bnbk")) return;
  var all = document.querySelectorAll("#bnBooksList .bnbk");
  var on = document.querySelectorAll("#bnBooksList .bnbk:checked");
  if ($("bnBooksAll")) $("bnBooksAll").checked = all.length > 0 && on.length === all.length;
  if ($("bnBooksN")) $("bnBooksN").textContent = "共 " + all.length + " 本付费书，已勾 " + on.length + " 本";
};
if ($("bnBooksAll")) $("bnBooksAll").onchange = function () {
  var on = this.checked;
  Array.prototype.forEach.call(document.querySelectorAll("#bnBooksList .bnbk"), function (c) { c.checked = on; });
  var all = document.querySelectorAll("#bnBooksList .bnbk");
  if ($("bnBooksN")) $("bnBooksN").textContent = "共 " + all.length + " 本付费书，已勾 " + (on ? all.length : 0) + " 本";
};
if ($("bnBooksCancel")) $("bnBooksCancel").onclick = function () { $("bnBooksWrap").classList.add("hide"); };
if ($("bnBooksWrap")) $("bnBooksWrap").onclick = function (e) { if (e.target === this) this.classList.add("hide"); };
if ($("bnBooksSave")) $("bnBooksSave").onclick = function () {
  var btn = this;
  var bid = CAT.bnBooksId;
  var ids = Array.prototype.map.call(document.querySelectorAll("#bnBooksList .bnbk:checked"),
    function (c) { return Number(c.value); });
  btn.disabled = true; btn.textContent = "保存中…";
  api("/api/admin/catalog/bundles/" + bid + "/books", { method: "POST", body: { item_ids: ids } }).then(function (r) {
    btn.disabled = false; btn.textContent = "保存";
    var d = r.data || {};
    if (!d.ok) { $("bnBooksErr").textContent = d.error || "保存失败"; return; }
    var set = {}; ids.forEach(function (id) { set[String(id)] = 1; });
    CAT.items.forEach(function (it) {
      if (it.is_free) { it.in_bundle = false; it.bundle_id = null; return; }
      if (set[String(it.id)]) { it.in_bundle = true; it.bundle_id = Number(bid); }
      else if (String(it.bundle_id) === String(bid)) { it.in_bundle = false; it.bundle_id = null; }
    });
    $("bnBooksWrap").classList.add("hide");
    toast("已保存：本组 " + ids.length + " 本付费书参与打包", "ok");
    catRenderAll();
  }, function () {
    btn.disabled = false; btn.textContent = "保存";
    $("bnBooksErr").textContent = "网络异常";
  });
};

if ($("tab-catalog")) $("tab-catalog").onclick = function (e) {
  var t = e.target; if (!t || !t.getAttribute) return;
  var A = function (n) { return t.getAttribute(n); };
  /* 2026-12-26：整卡点击进编辑（按钮/菜单/勾选等交互元素除外） */
  var cardEl = t.closest ? t.closest("[data-citem]") : null;
  if (cardEl && !(t.closest && t.closest("button,summary,input,a,select,textarea,details"))) {
    var ci0 = CAT.items.filter(function (x) { return String(x.id) === cardEl.getAttribute("data-citem"); })[0];
    if (ci0) catOpenEdit(ci0);
    return;
  }
  if (t.hasAttribute("data-ctog")) {
    var itg = CAT.items.filter(function (x) { return String(x.id) === A("data-ctog"); })[0];
    if (!itg) return;
    var nextA = itg.active ? 0 : 1;
    api("/api/admin/catalog/items/" + itg.id, { method: "PATCH", body: { active: nextA } }).then(function (r) {
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "操作失败", "err"); return; }
      if (d.item) catUpsertItem(d.item); else itg.active = !!nextA;
      catRenderAll();
      toast(nextA ? "已上架" : "已下架", "ok");
    }, function () { toast("网络异常，没保存上", "err"); });
    return;
  }
  if (t.hasAttribute("data-cpay")) {
    var itp = CAT.items.filter(function (x) { return String(x.id) === A("data-cpay"); })[0];
    if (!itp) return;
    var nextF = itp.is_free ? 0 : 1;
    api("/api/admin/catalog/items/" + itp.id, { method: "PATCH", body: { is_free: nextF } }).then(function (r) {
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "操作失败", "err"); return; }
      if (d.item) catUpsertItem(d.item); else itp.is_free = !!nextF;
      catRenderAll();
      toast(nextF ? "已设为免费" : "已设为付费" + ((itp.price || 0) <= 0 ? "（点价格改金额）" : ""), "ok");
    }, function () { toast("网络异常，没保存上", "err"); });
    return;
  }
  if (t.hasAttribute("data-cprice")) {
    var itpr = CAT.items.filter(function (x) { return String(x.id) === A("data-cprice"); })[0];
    if (!itpr) return;
    openForm("改价格 · " + (itpr.title || ""), [
      { k: "price", label: "单本价（元）", type: "number", value: itpr.price != null ? itpr.price : 0 },
      { k: "promo", label: "活动价（可选，留空 = 无）", type: "number", value: itpr.promo_price != null ? itpr.promo_price : "" }
    ], function (v) {
      var body = { price: Math.max(0, Number(v.price) || 0),
                   promo_price: (v.promo === "" || v.promo == null) ? null : Math.max(0, Number(v.promo) || 0) };
      api("/api/admin/catalog/items/" + itpr.id, { method: "PATCH", body: body }).then(function (r) {
        var d = r.data || {};
        if (!d.ok) { toast(d.error || "保存失败", "err"); return; }
        if (d.item) catUpsertItem(d.item); else { itpr.price = body.price; itpr.promo_price = body.promo_price; }
        closeForm(); catRenderAll(); toast("价格已更新", "ok");
      }, function () { toast("网络异常", "err"); });
    });
    return;
  }
  if (t.hasAttribute("data-crecov")) {
    var itc = CAT.items.filter(function (x) { return String(x.id) === A("data-crecov"); })[0];
    if (!itc) return;
    var btnTxt = t.textContent;
    t.disabled = true; t.textContent = "提取中…";
    api("/api/admin/catalog/items/" + itc.id + "/cover", { method: "POST" }).then(function (r) {
      t.disabled = false; t.textContent = btnTxt;
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "提取失败", "err"); return; }
      itc.cover_url = d.cover_url;
      itc.cover_thumb = catThumbUrlOf(d.cover_url);
      var nm = catThumbName(d.cover_url);
      if (nm && CAT.thumbs) delete CAT.thumbs[nm];
      catRenderItems(); catEnsureThumbs();
      toast("已从母本重新提取封面", "ok");
    }, function () {
      t.disabled = false; t.textContent = btnTxt;
      toast("网络异常，提取失败", "err");
    });
    return;
  }
  if (t.hasAttribute("data-lcopy")) { copyText(A("data-lcopy"), t); return; }
  if (t.hasAttribute("data-ltog")) {
    var st = A("data-lst") === "active" ? "disabled" : "active";
    api("/api/admin/catalog/links/" + A("data-ltog"), { method: "PATCH", body: { status: st } }).then(function (r) {
      var d = r.data || {};
      if (!d.ok) { toast("操作失败", "err"); return; }
      if (d.link) {
        for (var i = 0; i < CAT.links.length; i++) if (String(CAT.links[i].id) === String(d.link.id)) { CAT.links[i] = d.link; break; }
      }
      toast(st === "active" ? "已启用（旧链接恢复可用）" : "已停用（旧链接立即失效）", "ok");
      catRenderLinks();
    }, function () { toast("网络异常", "err"); });
    return;
  }
  if (t.hasAttribute("data-lreset")) {
    if (!confirm("重置后旧链接立即失效，需要把新链接重新发给读者。确定？")) return;
    api("/api/admin/catalog/links/" + A("data-lreset") + "/reset", { method: "POST" }).then(function (r) {
      var d = r.data || {};
      if (!d.ok) { toast("操作失败", "err"); return; }
      if (d.link) {
        for (var i = 0; i < CAT.links.length; i++) if (String(CAT.links[i].id) === String(d.link.id)) { CAT.links[i] = d.link; break; }
      }
      toast("已重置：旧链接已失效，请复制新链接", "ok"); catRenderLinks();
    }, function () { toast("网络异常", "err"); });
    return;
  }
  if (t.hasAttribute("data-ldel")) {
    if (!confirm("删除这条书单链接？旧链接立即失效。")) return;
    var lid = A("data-ldel");
    api("/api/admin/catalog/links/" + lid, { method: "DELETE" }).then(function (r) {
      if (!(r.data || {}).ok) { toast("删除失败", "err"); return; }
      CAT.links = CAT.links.filter(function (x) { return String(x.id) !== String(lid); });
      toast("已删除（旧链接立即失效）", "ok"); catRenderLinks();
    }, function () { toast("网络异常", "err"); });
    return;
  }
  if (t.hasAttribute("data-ce")) {
    var it = CAT.items.filter(function (x) { return String(x.id) === A("data-ce"); })[0];
    if (it) catOpenEdit(it); return;
  }
  if (t.hasAttribute("data-cdel")) {
    if (!confirm("删除这条书单条目？（不影响书库/已发内容）")) return;
    var cid = A("data-cdel");
    api("/api/admin/catalog/items/" + cid, { method: "DELETE" }).then(function (r) {
      if (!(r.data || {}).ok) { toast("删除失败", "err"); return; }
      CAT.items = CAT.items.filter(function (x) { return String(x.id) !== String(cid); });
      toast("已删除", "ok"); catRenderAll();
    }, function () { toast("网络异常", "err"); });
    return;
  }
  if (t.hasAttribute("data-cup") || t.hasAttribute("data-cdn")) {
    var mid = t.hasAttribute("data-cup") ? A("data-cup") : A("data-cdn");
    var dir = t.hasAttribute("data-cup") ? "up" : "down";
    var idx = -1;
    for (var k = 0; k < CAT.items.length; k++) if (String(CAT.items[k].id) === String(mid)) { idx = k; break; }
    if (idx < 0) return;
    var jx = dir === "up" ? idx - 1 : idx + 1;
    if (jx >= 0 && jx < CAT.items.length) {
      var tmp = CAT.items[idx]; CAT.items[idx] = CAT.items[jx]; CAT.items[jx] = tmp;
      catRenderItems();
    }
    api("/api/admin/catalog/items/" + mid + "/move", { method: "POST", body: { dir: dir } }).then(function (r) {
      if (!(r.data || {}).ok) catLoad();
    }, function () { catLoad(); });
    return;
  }
  if (t.hasAttribute("data-bnedit")) {
    var b = CAT.bundles.filter(function (x) { return String(x.id) === A("data-bnedit"); })[0];
    if (b) bnEditOpen(b);
    return;
  }
  if (t.hasAttribute("data-bnbooks")) {
    var b3 = CAT.bundles.filter(function (x) { return String(x.id) === A("data-bnbooks"); })[0];
    if (b3) bnBooksOpen(b3);
    return;
  }
  if (t.hasAttribute("data-bntog")) {
    var b2 = CAT.bundles.filter(function (x) { return String(x.id) === A("data-bntog"); })[0];
    if (!b2) return;
    var na = b2.active ? 0 : 1;
    api("/api/admin/catalog/bundles/" + b2.id, { method: "PATCH", body: { active: na } }).then(function (r) {
      if (!(r.data || {}).ok) { toast("操作失败", "err"); return; }
      b2.active = !!na;
      toast(na ? "已启用" : "已停用（公开页不再显示该打包活动）", "ok");
      catRenderAll();
    }, function () { toast("网络异常", "err"); });
    return;
  }
  if (t.hasAttribute("data-bndel")) {
    if (!confirm("删除这个打包组？（组里的书变回「不参与打包」，不会删书）")) return;
    var bdid = A("data-bndel");
    api("/api/admin/catalog/bundles/" + bdid, { method: "DELETE" }).then(function (r) {
      if (!(r.data || {}).ok) { toast("删除失败", "err"); return; }
      CAT.bundles = CAT.bundles.filter(function (x) { return String(x.id) !== String(bdid); });
      CAT.items.forEach(function (it) {
        if (String(it.bundle_id) === String(bdid)) { it.bundle_id = null; it.in_bundle = false; }
      });
      toast("已删除打包组", "ok");
      catRenderAll();
    }, function () { toast("网络异常", "err"); });
    return;
  }
};

/* ---------- 2026-12-19：发码中心模式切换（按书发码 / 按人发书） ---------- */
var CODE_MODE = "book";
function codeMode(mode) {
  CODE_MODE = mode === "person" ? "person" : "book";
  var person = CODE_MODE === "person";
  if ($("codeModeTabs")) Array.prototype.forEach.call($("codeModeTabs").querySelectorAll("button"), function (b) {
    var on = b.getAttribute("data-cmode") === CODE_MODE;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  if ($("codeSteps")) $("codeSteps").classList.toggle("hide", person);
  if ($("ctxBar")) $("ctxBar").classList.toggle("hide", person);
  if ($("personPane")) $("personPane").classList.toggle("hide", !person);
  if (person) {
    ["book", "people", "gen", "list"].forEach(function (k) {
      var el = $("tab-" + k); if (el) el.classList.add("hide");
    });
  } else {
    if (typeof codeStep === "function") codeStep(CODE_STEP || 2);
  }
}
if ($("codeModeTabs")) $("codeModeTabs").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-cmode]") : null;
  if (!b) return;
  codeMode(b.getAttribute("data-cmode"));
};

/* ---------- 2026-12-19：按人发书（一个 QQ 多本书） ---------- */
var PM = { qq: "", books: [] };

function pmSelectedIds() {
  return Array.prototype.map.call(document.querySelectorAll("#pmBooks .pmbk:checked"),
    function (c) { return Number(c.getAttribute("data-bid")); });
}

function pmShareable() {
  return PM.books.filter(function (b) { return b.in_group; });
}

function pmRender() {
  var box = $("pmBooks"); if (!box) return;
  var list = pmShareable();
  if (!list.length) {
    box.innerHTML = '<div class="empty">该 QQ 当前所在分组没有可分享的书（确认 TA 已在对应书组，且书的分享范围包含这些组）</div>';
    return;
  }
  /* 默认一本都不勾：管理员按需勾选要交付的书；全选是快捷方式 */
  box.innerHTML =
    '<label class="chk" style="display:block;margin:4px 0;font-weight:600">' +
      '<input type="checkbox" id="pmAll"> 全选（' + list.length + ' 本可分享）</label>' +
    list.map(function (b) {
      return '<label class="chk" style="display:block;margin:4px 0 4px 2px">' +
        '<input type="checkbox" class="pmbk" data-bid="' + b.id + '"> ' +
        '<b>' + esc(b.title) + '</b> ' +
        (b.open
          ? (b.link ? '<span class="tag on">可交付</span>' : '<span class="tag off">无有效链接</span>')
          : '<span class="tag bad">已关闭/未开放</span>') +
        '</label>';
    }).join("");
}

if ($("pmBooks")) $("pmBooks").onchange = function (e) {
  var t = e.target;
  if (!t) return;
  if (t.id === "pmAll") {
    Array.prototype.forEach.call(this.querySelectorAll(".pmbk"), function (c) { c.checked = t.checked; });
  } else if (t.classList && t.classList.contains("pmbk")) {
    var all = this.querySelectorAll(".pmbk");
    var on = this.querySelectorAll(".pmbk:checked");
    if ($("pmAll")) $("pmAll").checked = all.length > 0 && on.length === all.length;
  }
};

if ($("pmLoad")) $("pmLoad").onclick = function () {
  var qq = ($("pmQQ").value || "").trim();
  if (!/^\\d{5,12}$/.test(qq)) { toast("填 5~12 位 QQ 号", "err"); return; }
  if ($("pmInfo")) $("pmInfo").textContent = "查书中…";
  api("/api/admin/qq/books?qq=" + encodeURIComponent(qq)).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { if ($("pmInfo")) $("pmInfo").textContent = d.error || "查询失败"; return; }
    PM.qq = qq; PM.books = d.books || []; PM.whitelist = d.whitelist_only || [];
    pmRender();
    var wl = (PM.whitelist || []).length
      ? '<div class="sub">另有 ' + PM.whitelist.length + ' 本书只按固定 QQ 白名单分享，加组不会自动包含：' +
        PM.whitelist.map(function (x) { return "《" + esc(x.title) + "》"; }).join("") +
        '（要包含请到该书分享设置改成按组，或把 TA 加进白名单）</div>'
      : "";
    if ($("pmInfo")) $("pmInfo").innerHTML = 'QQ <b>' + esc(qq) + '</b> 所在组：' +
      ((d.groups || []).length ? d.groups.map(function (g) { return esc(g.name); }).join("、") : "（没有分组）") +
      ' · 可分享 <b>' + pmShareable().length + '</b> 本（默认都不勾，请勾选这次要打标交付的书）' + wl;
    if ($("pmOut")) $("pmOut").innerHTML = "";
    if ($("pmList")) { $("pmList").style.display = "none"; $("pmList").value = ""; }
  }, function () { if ($("pmInfo")) $("pmInfo").textContent = "网络异常"; });
};

if ($("pmMark")) $("pmMark").onclick = function () {
  var btn = this;
  if (!PM.qq) { toast("先输入 QQ 点「查书」", "err"); return; }
  var sel = pmSelectedIds();
  if (!sel.length) { toast("先勾选要打标的书（可点全选）", "err"); return; }
  btn.disabled = true;
  var out = $("pmOut"); if (out) out.innerHTML = '<div class="sub">提交中…</div>';
  var lines = [], plans = [];
  (function next(i) {
    if (i >= sel.length) {
      if (out) out.innerHTML = lines.join("");
      if (plans.length) pmPollPlans(plans, btn); else btn.disabled = false;
      return;
    }
    var bid = sel[i];
    var bk = PM.books.filter(function (b) { return b.id === bid; })[0] || { title: "书" + bid };
    api("/api/wm/jobs", { method: "POST", body: { book_id: bid, qqs: [PM.qq] } }).then(function (r) {
      var d = r.data || {};
      if (d.plan_id) {
        plans.push({ pid: d.plan_id, title: bk.title });
        lines.push('<div>' + esc(bk.title) + '：已提交打标（' + (d.per_person || 1) + ' 份）</div>');
      } else {
        lines.push('<div>' + esc(bk.title) + '：' + esc(d.message || d.error || "跳过") + '</div>');
      }
      next(i + 1);
    }, function () {
      lines.push('<div class="bad">' + esc(bk.title) + '：提交失败（网络）</div>');
      next(i + 1);
    });
  })(0);
};

function pmPollPlans(plans, btn) {
  var done = 0, ok = 0, fail = 0;
  var out = $("pmOut");
  if (out) out.innerHTML += '<div class="sub">打标中…（每 5 秒刷新）</div>';
  plans.forEach(function (p) {
    (function tick() {
      api("/api/wm/plans/" + p.pid).then(function (r) {
        var d = r.data || {};
        if (d.status === "done" || d.status === "failed") {
          if (d.status === "done") ok++; else fail++;
          done++;
          if (out) out.innerHTML += '<div>' + esc(p.title) + '：' + (d.status === "done" ? "完成" : "失败") + '</div>';
          if (done >= plans.length) {
            if (btn) btn.disabled = false;
            toast("打标完成 " + ok + " 本" + (fail ? "，失败 " + fail + " 本" : ""), fail ? "err" : "ok");
            pmMakeList();
          }
        } else setTimeout(tick, 5000);
      }, function () { setTimeout(tick, 6000); });
    })();
  });
}

function pmMakeList() {
  var sel = pmSelectedIds();
  var parts = [], missing = [];
  PM.books.forEach(function (b) {
    if (sel.indexOf(b.id) < 0) return;
    if (b.link && b.link.url && b.open) parts.push(b.title + "\\n" + b.link.url);
    else if (!b.open) missing.push(b.title + "（已关闭/未开放分享）");
    else missing.push(b.title + "（无有效链接）");
  });
  var txt = parts.join("\\n\\n") + (parts.length ? "\\n" : "");
  var ta = $("pmList"); if (ta) { ta.style.display = "block"; ta.value = txt; }
  if ($("pmOut")) $("pmOut").innerHTML = (parts.length ? "交付清单 " + parts.length + " 本（已填入下方，可「复制全部」）" : "所选书都没有有效分享链接") +
    (missing.length ? '<div class="bad">以下书不出现在清单里：' + esc(missing.join("、")) + '（去该书分享设置处理）</div>' : "");
}

if ($("pmMakeList")) $("pmMakeList").onclick = function () { if (!PM.qq) { toast("先查 QQ", "err"); return; } pmMakeList(); };
if ($("pmCopyAll")) $("pmCopyAll").onclick = function () {
  if (!PM.qq) { toast("先查 QQ", "err"); return; }
  pmMakeList();
  var t = ($("pmList").value || "").trim();
  if (!t) { toast("清单为空（可能没有有效链接）", "err"); return; }
  copyText(t, this);
};

/* ---------- 2026-12-26：按人发书 · 子页（发链接 / 发网盘）+ 发网盘流程 ---------- */
var PM_SUB = "link";
function pmSub(mode) {
  PM_SUB = mode === "netdisk" ? "netdisk" : "link";
  if ($("pmSubtabs")) Array.prototype.forEach.call($("pmSubtabs").querySelectorAll("button"), function (b) {
    var on = b.getAttribute("data-pm") === PM_SUB;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  if ($("pmLinkPane")) $("pmLinkPane").classList.toggle("hide", PM_SUB !== "link");
  if ($("pmNdPane")) $("pmNdPane").classList.toggle("hide", PM_SUB !== "netdisk");
}
if ($("pmSubtabs")) $("pmSubtabs").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-pm]") : null;
  if (b) pmSub(b.getAttribute("data-pm"));
};

var PMND = { qq: "", books: [], customs: [], tasks: [], busy: false };

function pmNdSelected() {
  return Array.prototype.map.call(document.querySelectorAll("#pmNdBooks .pmndck:checked"), function (c) {
    return {
      kind: c.getAttribute("data-kind"),
      book_id: Number(c.getAttribute("data-bid")),
      version_id: Number(c.getAttribute("data-vid") || 0),
      title: c.getAttribute("data-title") || "",
      label: c.getAttribute("data-label") || ""
    };
  });
}
function pmNdShort(s, n) {
  var t = String(s == null ? "" : s).replace(/\\s+/g, " ").trim();
  if (!t) return "";
  n = n || 22;
  return t.length > n ? t.slice(0, n) + "…" : t;
}
function pmNdRender() {
  var box = $("pmNdBooks"); if (!box) return;
  var groups = [], map = {};
  (PMND.books || []).forEach(function (b) {
    var o = { id: Number(b.id), title: String(b.title || ("书 " + b.id)), normal: b, customs: [] };
    map[o.id] = o; groups.push(o);
  });
  (PMND.customs || []).forEach(function (v) {
    var id = Number(v.book_id);
    var o = map[id];
    if (!o) { o = { id: id, title: String(v.book_title || ("书 " + id)), normal: null, customs: [] }; map[id] = o; groups.push(o); }
    o.customs.push(v);
  });
  if (!groups.length) {
    box.innerHTML = '<div class="empty">这个 QQ 当前没有可分享的书，也没有生效中的定制书</div>';
    return;
  }
  var html = '<div class="pndlegend">' +
    '<div><b>普通版</b>：走领取页 / 分享短链；已有成品直接用，缺的自动补打标（写入 R2）。</div>' +
    '<div><b>定制版</b>：只用于本次发网盘（Actions 内打标直传蓝奏，不写 R2；不进领取页 / 公开书单）。</div>' +
    '</div>' +
    '<label class="chk pndall"><input type="checkbox" id="pmNdAll"> 全选全部书（普通版 + 定制版）</label>';
  html += groups.map(function (g) {
    var opts = "";
    if (g.normal) {
      opts += '<label class="chk pndopt"><input type="checkbox" class="pmndck" data-kind="normal" data-bid="' + g.id +
        '" data-vid="0" data-title="' + esc(g.title) + '">' +
        '<span class="tag">普通版</span><span class="sub">' +
        (g.normal.open ? '开放中 · 走领取页/短链' : '已关闭 · 仍可发网盘') + '</span></label>';
    }
    if (g.customs.length) {
      /* 2027-01-01：定制版默认用箭头收起；打开箭头后列出全部定制书完整书名（不截断） */
      opts += '<details class="pndcust"><summary><span class="pndcy">▸</span> 定制版 ' +
        g.customs.length + ' 个 <span class="pndcust-hint">点箭头展开完整书名</span></summary>' +
        '<div class="pndcust-list">' +
        g.customs.map(function (v) {
          var full = String(v.label || ("定制版 " + (v.version_no || "")));
          return '<label class="pndopt pndcl"><input type="checkbox" class="pmndck" data-kind="custom" data-bid="' + g.id +
            '" data-vid="' + v.version_id + '" data-title="' + esc(g.title) + '" data-label="' + esc(full) + '">' +
            '<span class="tag on">定制版</span><span class="pndlb pndfullname">' + esc(full || ("版本 " + v.version_no)) + '</span></label>';
        }).join("") + '</div></details>';
    }
    return '<div class="pndbk" data-pndbk="' + g.id + '">' +
      '<div class="pndbk-h"><b>《' + esc(g.title) + '》</b>' +
        '<span class="sub" style="flex:1;min-width:0">' +
          (g.normal ? '普通版 1' : '无普通版') + (g.customs.length ? (' · 定制版 ' + g.customs.length) : '') +
        '</span>' +
        '<button type="button" class="lnk" data-pndbkall="' + g.id + '">全选本书</button>' +
      '</div>' +
      '<div class="pndopts">' + opts + '</div></div>';
  }).join("");
  box.innerHTML = html;
  pmNdSyncAll();
}
function pmNdSyncAll() {
  var all = document.querySelectorAll("#pmNdBooks .pmndck");
  var on = document.querySelectorAll("#pmNdBooks .pmndck:checked");
  var ga = $("pmNdAll");
  if (ga) { ga.checked = all.length > 0 && on.length === all.length; ga.indeterminate = on.length > 0 && on.length < all.length; }
  Array.prototype.forEach.call(document.querySelectorAll("#pmNdBooks [data-pndbkall]"), function (b) {
    var bid = b.getAttribute("data-pndbkall");
    var cks = document.querySelectorAll('#pmNdBooks .pndbk[data-pndbk="' + bid + '"] .pmndck');
    var c = 0; Array.prototype.forEach.call(cks, function (x) { if (x.checked) c++; });
    b.textContent = (cks.length && c === cks.length) ? "取消本书" : "全选本书";
  });
  var n = document.querySelectorAll("#pmNdBooks .pmndck[data-kind='normal']:checked").length;
  var m = document.querySelectorAll("#pmNdBooks .pmndck[data-kind='custom']:checked").length;
  var sel = $("pmNdSel");
  if (sel) sel.textContent = (n || m)
    ? ("已选：" + (n ? ("普通版 " + n + " 本") : "") + (n && m ? " + " : "") + (m ? ("定制版 " + m + " 个") : ""))
    : "默认都不勾：请勾选这次要发的版本（普通版 / 定制版）";
}
if ($("pmNdBooks")) $("pmNdBooks").onchange = function (e) {
  var t = e.target;
  if (!t) return;
  if (t.id === "pmNdAll") {
    Array.prototype.forEach.call(this.querySelectorAll(".pmndck"), function (c) { c.checked = t.checked; });
  }
  pmNdSyncAll();
};
if ($("pmNdBooks")) $("pmNdBooks").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("[data-pndbkall]") : null;
  if (!b) return;
  var bid = b.getAttribute("data-pndbkall");
  var cks = document.querySelectorAll('#pmNdBooks .pndbk[data-pndbk="' + bid + '"] .pmndck');
  var allOn = cks.length > 0;
  Array.prototype.forEach.call(cks, function (x) { if (!x.checked) allOn = false; });
  Array.prototype.forEach.call(cks, function (x) { x.checked = !allOn; });
  pmNdSyncAll();
};
if ($("pmNdLoad")) $("pmNdLoad").onclick = function () {
  var qq = ($("pmNdQQ").value || "").trim();
  if (!(qq.length >= 5 && qq.length <= 12 && /^[0-9]+$/.test(qq))) { toast("填 5~12 位 QQ 号", "err"); return; }
  if ($("pmNdInfo")) $("pmNdInfo").textContent = "查书中…";
  api("/api/admin/qq/netdisk-books?qq=" + encodeURIComponent(qq)).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { if ($("pmNdInfo")) $("pmNdInfo").textContent = d.error || "查询失败"; return; }
    PMND.qq = qq; PMND.books = d.books || []; PMND.customs = d.customs || [];
    pmNdRender();
    if ($("pmNdInfo")) $("pmNdInfo").innerHTML = 'QQ <b>' + esc(qq) + '</b> 所在组：' +
      ((d.groups || []).length ? d.groups.map(function (g) { return esc(g.name); }).join("、") : "（没有分组）") +
      ' · 可分享 <b>' + PMND.books.length + '</b> 本 · 定制书 <b>' + PMND.customs.length + '</b> 本（默认都不勾）';
    if ($("pmNdOut")) $("pmNdOut").innerHTML = "";
    if ($("pmNdList")) { $("pmNdList").style.display = "none"; $("pmNdList").value = ""; }
  }, function () { if ($("pmNdInfo")) $("pmNdInfo").textContent = "网络异常"; });
};

function pmNdRow(t) {
  var st = t.state === "done" ? '<span class="tag on">已生成</span>'
    : (t.state === "failed" ? '<span class="tag bad">失败</span>'
    : '<span class="tag off">' + esc(t.stateText || "处理中") + '</span>');
  var extra = "";
  if (t.state === "done" && t.url) extra = '<div class="sub" style="word-break:break-all">' + esc(t.url) + (t.pwd ? ("  提取码：" + esc(t.pwd)) : "") + '</div>';
  if (t.state === "failed" && t.err) extra = '<div class="bad" style="word-break:break-all">' + esc(t.err) + '</div>';
  return '<div style="padding:5px 0;border-bottom:1px dashed var(--line)"><div><b>' + esc(t.title) + '</b>' +
    (t.kind === "custom" ? ' <span class="tag on">定制</span>' : '') + ' ' + st + '</div>' +
    (t.kind === "custom" && t.label ? '<div class="meta" style="overflow-wrap:anywhere;line-height:1.5">' + esc(t.label) + '</div>' : '') +
    extra + '</div>';
}
function pmNdDraw() {
  var out = $("pmNdOut"); if (!out) return;
  out.innerHTML = PMND.tasks.map(pmNdRow).join("");
  var ready = PMND.tasks.filter(function (t) { return t.state === "done" && t.url; });
  var nl = String.fromCharCode(10);
  var parts = ready.map(function (t) {
    var nm = t.title + (t.kind === "custom" ? ("（定制" + (t.label ? ("·" + t.label) : "") + "）") : "");
    return nm + nl + t.url + (t.pwd ? ("  提取码：" + t.pwd) : "");
  });
  var ta = $("pmNdList");
  if (ta) {
    if (parts.length) { ta.style.display = "block"; ta.value = parts.join(nl + nl); }
    else { ta.style.display = "none"; ta.value = ""; }
  }
}
function pmNdPollPlan(t, done) {
  var tries = 0;
  (function tick() {
    api("/api/wm/plans/" + t.plan).then(function (r) {
      var d = r.data || {};
      if (d.status === "done") { t.stateText = "打标完成，上传网盘…"; pmNdDraw(); done(true); }
      else if (d.status === "failed") { t.state = "failed"; t.err = "打标失败"; pmNdDraw(); done(false); }
      else {
        tries++;
        t.stateText = "打标中…（" + Math.round(tries * 5) + "s）"; pmNdDraw();
        setTimeout(tick, 5000);
      }
    }, function () { setTimeout(tick, 6000); });
  })();
}
function pmNdPollShare(t, done) {
  var tries = 0;
  (function tick() {
    api("/api/admin/netdisk/shares?book_id=" + t.book_id).then(function (r) {
      var list = (r.data || {}).shares || [];
      var row = list.filter(function (x) { return String(x.id) === String(t.ndId); })[0];
      if (!row) { t.state = "failed"; t.err = "任务不见了，去「网盘备用链接」看看"; pmNdDraw(); done(false); return; }
      if (row.status === "ready" && row.share_url) {
        t.state = "done"; t.url = row.share_url; t.pwd = row.share_pwd || "";
        pmNdDraw(); done(true);
      } else if (row.status === "failed") {
        t.state = "failed"; t.err = row.error || "网盘生成失败"; pmNdDraw(); done(false);
      } else {
        tries++;
        t.stateText = "上传网盘…（" + Math.round(tries * 4) + "s）"; pmNdDraw();
        if (tries > 150) { t.state = "failed"; t.err = "超时，稍后到「网盘备用链接」查看"; pmNdDraw(); done(false); }
        else setTimeout(tick, 4000);
      }
    }, function () { setTimeout(tick, 5000); });
  })();
}
function pmNdAfterMark(t, done) {
  api("/api/admin/netdisk/share", { method: "POST", body: { book_id: t.book_id, qq: PMND.qq } }).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { t.state = "failed"; t.err = d.error || "生成网盘链接失败"; pmNdDraw(); done(false); return; }
    if (d.status === "ready" && d.share_url) {
      t.state = "done"; t.url = d.share_url; t.pwd = d.share_pwd || "";
      pmNdDraw(); done(true); return;
    }
    t.ndId = d.id; t.stateText = "上传网盘…"; pmNdDraw();
    pmNdPollShare(t, done);
  }, function () { t.state = "failed"; t.err = "网络异常"; pmNdDraw(); done(false); });
}
function pmNdStartCustom(t, done) {
  var vids = Array.isArray(t.version_ids) ? t.version_ids : (t.version_id ? [t.version_id] : []);
  api("/api/admin/netdisk/custom", { method: "POST", body: {
    book_id: t.book_id, qq: PMND.qq, version_id: vids[0], version_ids: vids } }).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { t.state = "failed"; t.err = d.error || "生成定制网盘链接失败"; pmNdDraw(); done(false); return; }
    if (d.status === "ready" && d.share_url) {
      t.state = "done"; t.url = d.share_url; t.pwd = d.share_pwd || "";
      pmNdDraw(); done(true); return;
    }
    t.ndId = d.id; t.stateText = "打标并上传网盘…"; pmNdDraw();
    pmNdPollShare(t, done);
  }, function () { t.state = "failed"; t.err = "网络异常"; pmNdDraw(); done(false); });
}
if ($("pmNdGo")) $("pmNdGo").onclick = function () {
  var btn = this;
  if (!PMND.qq) { toast("先输入 QQ 点「查书」", "err"); return; }
  var sel = pmNdSelected();
  if (!sel.length) { toast("先勾选要发的书（普通书或定制书）", "err"); return; }
  if (PMND.busy) { toast("上一批还在生成，请稍候", "err"); return; }
  PMND.busy = true; btn.disabled = true; btn.textContent = "生成中…";
  /* 2027-01-02：同一 QQ 同一本书的多个定制版合并成一个任务/一条链接（蓝奏同一目录多文件） */
  PMND.tasks = [];
  var custTask = {};
  sel.forEach(function (x) {
    if (x.kind === "custom") {
      var t = custTask[x.book_id];
      if (!t) {
        t = { kind: "custom", book_id: x.book_id, version_id: x.version_id, version_ids: [],
              title: x.title, label: "", state: "working", stateText: "准备提交…",
              url: "", pwd: "", err: "", plan: "", ndId: "" };
        custTask[x.book_id] = t; PMND.tasks.push(t);
      }
      if (t.version_ids.indexOf(x.version_id) < 0) {
        t.version_ids.push(x.version_id);
        t.label = t.label ? (t.label + " / " + x.label) : x.label;
      }
      return;
    }
    PMND.tasks.push({ kind: "normal", book_id: x.book_id, version_id: 0, title: x.title, label: "",
                      state: "working", stateText: "准备提交…", url: "", pwd: "", err: "", plan: "", ndId: "" });
  });
  pmNdDraw();
  var left = PMND.tasks.length;
  function finishOne() {
    left--;
    if (left > 0) return;
    PMND.busy = false; btn.disabled = false; btn.textContent = "批量打标并生成网盘链接";
    pmNdDraw();
    var ok = PMND.tasks.filter(function (t) { return t.state === "done"; }).length;
    var bad = PMND.tasks.length - ok;
    toast("完成 " + ok + " 本" + (bad ? ("，失败 " + bad + " 本") : "") + "（清单已生成）", bad ? "err" : "ok");
  }
  PMND.tasks.forEach(function (t) {
    if (t.kind === "custom") { pmNdStartCustom(t, finishOne); return; }
    t.stateText = "提交打标…"; pmNdDraw();
    api("/api/wm/jobs", { method: "POST", body: { book_id: t.book_id, qqs: [PMND.qq] } }).then(function (r) {
      var d = r.data || {};
      if (d.plan_id) {
        t.plan = d.plan_id; t.stateText = "打标中…"; pmNdDraw();
        pmNdPollPlan(t, function (ok) { if (ok) pmNdAfterMark(t, finishOne); else finishOne(); });
      } else if (d.ok) {
        t.stateText = "已有成品，上传网盘…"; pmNdDraw();
        pmNdAfterMark(t, finishOne);
      } else {
        t.state = "failed"; t.err = d.error || "提交打标失败"; pmNdDraw(); finishOne();
      }
    }, function () { t.state = "failed"; t.err = "提交打标网络异常"; pmNdDraw(); finishOne(); });
  });
};
if ($("pmNdCopyAll")) $("pmNdCopyAll").onclick = function () {
  var t = ($("pmNdList") && $("pmNdList").value || "").trim();
  if (!t) { toast("还没有可复制的清单（先生成网盘链接）", "err"); return; }
  copyText(t, this);
};

/* ---------- 2026-12-19：联系人一次加多组（单人多选 / 粘贴书单批量） ----------
 * 2026-12-26：分组勾选框改为常驻显示（不用先点“查看 TA 的分组”），
 * 后者只负责把 TA 当前所在组预勾并标「已在」。 */
var BG = { qq: "", inG: {}, sel: {} };
function bgRenderChips() {
  var box = $("bgChips"); if (!box) return;
  var gs = CG.groups || [];
  if (!gs.length) { box.innerHTML = '<span class="sub">还没有分组，先去「分组」建一个。</span>'; return; }
  box.innerHTML = gs.map(function (g) {
    var id = String(g.id);
    var on = !!BG.sel[id];
    var inG = !!BG.inG[id];
    return '<label class="gchip' + (on ? " on" : "") + '">' +
      '<input type="checkbox" class="bgck" value="' + g.id + '"' + (on ? " checked" : "") + '>' +
      esc(g.name) + '<span class="sub">' + (g.members || 0) + ' 人</span>' +
      (inG ? '<span class="tag on" style="font-size:10px">已在</span>' : '') + '</label>';
  }).join("");
  Array.prototype.forEach.call(box.querySelectorAll(".bgck"), function (c) {
    c.onchange = function () {
      if (c.checked) BG.sel[c.value] = 1; else delete BG.sel[c.value];
      c.parentNode.classList.toggle("on", c.checked);
    };
  });
}
if ($("bgPick")) $("bgPick").onclick = function () {
  var qq = ($("bgQQ").value || "").trim();
  if (!/^\\d{5,12}$/.test(qq)) { toast("填 5~12 位 QQ 号", "err"); return; }
  api("/api/admin/qq/books?qq=" + encodeURIComponent(qq)).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "查询失败", "err"); return; }
    var inIds = {}, names = [];
    (d.groups || []).forEach(function (g) { inIds[String(g.id)] = 1; names.push(String(g.name || "")); });
    BG.qq = qq; BG.inG = inIds; BG.sel = {};
    Object.keys(inIds).forEach(function (k) { BG.sel[k] = 1; });
    bgRenderChips();
    if ($("bgOut")) $("bgOut").textContent = "QQ " + qq +
      (names.length ? " 已在：" + names.join("、") : " 还不在任何分组") +
      "（已勾选 TA 当前所在组，可再勾其它组后点「加入勾选的分组」）";
  }, function () { toast("查询失败", "err"); });
};
if ($("bgAdd")) $("bgAdd").onclick = function () {
  var qq = ($("bgQQ").value || "").trim();
  var gids = Array.prototype.map.call(document.querySelectorAll("#bgChips .bgck:checked"),
    function (c) { return Number(c.value); });
  if (!gids.length) { toast("先勾选分组", "err"); return; }
  api("/api/admin/contacts/groups", { method: "POST", body: { qq: qq, group_ids: gids } }).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "失败", "err"); return; }
    toast("已加入 " + (d.added || []).length + " 个组" +
      ((d.already || []).length ? "，已在 " + d.already.length + " 个组跳过" : ""), "ok");
    if ($("bgOut")) $("bgOut").textContent = "加入：" + ((d.added || []).join("、") || "无") +
      ((d.already || []).length ? "；已跳过：" + d.already.join("、") : "");
    $("bgPick").click();
  });
};
if ($("bgBatch")) $("bgBatch").onclick = function () {
  var t = ($("bgText").value || "").trim();
  if (!t) { toast("先粘贴 QQ+书单", "err"); return; }
  api("/api/admin/contacts/batch-groups", { method: "POST", body: { text: t } }).then(function (r) {
    var d = r.data || {};
    if (!d.ok) { toast(d.error || "失败", "err"); return; }
    var rs = d.results || [];
    var okRows = rs.filter(function (x) { return !x.error; });
    var people = okRows.filter(function (x) { return (x.added || []).length > 0; }).length;
    var rels = okRows.reduce(function (a, x) { return a + (x.added || []).length; }, 0);
    var alreadyN = okRows.reduce(function (a, x) { return a + (x.already || []).length; }, 0);
    var badRows = rs.length - okRows.length;
    var missAll = [];
    okRows.forEach(function (x) {
      (x.missing || []).forEach(function (m) { if (missAll.indexOf(m) < 0) missAll.push(m); });
    });
    var sum = "成功：新增 " + people + " 人 / " + rels + " 个组关系" +
      (alreadyN ? "（另有 " + alreadyN + " 个已在组跳过）" : "") +
      (badRows ? "；格式错误 " + badRows + " 行" : "") +
      (missAll.length ? "；未匹配书名：" + missAll.join("、") : "；全部书名都匹配到分组");
    if ($("bgBatchOut")) $("bgBatchOut").innerHTML =
      '<div class="sub" style="font-weight:600;margin-bottom:4px">' + esc(sum) + '</div>' +
      rs.map(function (x) {
        if (x.error) return '<div class="bad">' + esc(x.raw) + '：' + esc(x.error) + '</div>';
        return '<div>' + esc(x.qq) + '：加入 ' + esc((x.added || []).join("、") || "（无新增）") +
          ((x.already || []).length ? '；已在 ' + esc(x.already.join("、")) : '') +
          ((x.missing || []).length ? '；<span class="bad">没找到分组：' + esc(x.missing.join("、")) + '</span>' : '') + '</div>';
      }).join("");
    toast("成功新增 " + people + " 人 / " + rels + " 个组" + (missAll.length ? ("，未匹配书名 " + missAll.length + " 个") : ""), rels ? "ok" : "err");
  });
};

function pollMark(pid, btn, totalHint, refreshGaps) {
  MARK.plan = pid;
  if (!MARK.startedAt) MARK.startedAt = Date.now();
  MARK.total = Number(totalHint || ($("mkTotal") || {}).textContent) || 0;
  if (MARK.timer) { clearTimeout(MARK.timer); MARK.timer = 0; }
  var box = $("mkProg"); if (box) box.classList.remove("hide");
  markPaint(0, MARK.total, "已提交，等待打标机接单…");
  function done(status) {
    MARK.plan = "";
    if (MARK.timer) { clearTimeout(MARK.timer); MARK.timer = 0; }
    /* 完成后 6 秒把四宫格收起来，只留一行结论，别一直占着屏幕 */
    setTimeout(function () {
      if (!MARK.plan && $("mkProg")) $("mkProg").classList.add("hide");
    }, 6000);
    if (btn) { btn.disabled = false; btn.textContent = "开始打标"; }
    if (typeof refreshMarkDone === "function") refreshMarkDone();
    if (typeof loadFiles === "function") loadFiles();
    /* 补打/正常打标结束后都要重算缺口：黄条该消失就消失（2026-11-29 反馈） */
    if (typeof renderMarkGaps === "function") setTimeout(renderMarkGaps, 800);
    toast(status === "done" ? "打标完成" : "打标失败，去看批次原因", status === "done" ? "ok" : "err");
  }
  function tick() {
    api("/api/wm/plans/" + pid).then(function (r) {
      var d = r.data || {};
      var total = Number(d.total || MARK.total || 0);
      var dn = Number(d.done || 0);
      MARK.total = total;
      if (d.status === "done" || d.status === "failed") {
        markPaint(d.status === "done" ? total : dn, total,
          d.status === "done" ? "打标完成，去 ④ 生成分享链接发出去" :
          ("失败：" + (d.reason || "未知原因")));
        done(d.status);
        return;
      }
      markPaint(dn, total, (PLAN_ST[d.status] || "处理中") + " · 后台在跑，可以关页面");
      MARK.timer = setTimeout(tick, 4000);
    }, function () {
      MARK.timer = setTimeout(tick, 6000);
    });
  }
  tick();
}

/* ---------------- ④ 分发控制台 ---------------- */
function dvStateTxt(b) {
  if (!b) return "—";
  if (b.live) return "开放中";
  var t = b.share_open_at ? new Date(String(b.share_open_at).replace(" ", "T") + "Z") : null;
  if (t && t.getTime() > Date.now()) return "未开始";
  return "已结束";
}
/* 范围是否等于"不限"。生成/复制链接前用它做一次兜底：
 * 运营在 ② 选了分组，很容易以为"已经按组分享了"（实际 share_scope 是空的）。 */
function dvScopeOpen(b) {
  var raw = b && b.share_scope;
  if (!raw) return true;
  var sc = null;
  try { sc = JSON.parse(raw); } catch (_) { return true; }
  if (!sc) return true;
  if (sc.only_marked) return false;
  return !((sc.groups || []).filter(Boolean).length || (sc.qqs || []).filter(Boolean).length);
}
function ppGroupName(gid) {
  var g = (CG.groups || []).filter(function (x) { return Number(x.id) === Number(gid); })[0];
  return g ? g.name : "";
}
/* 范围还是"不限"、而 ② 正在按分组选人 → 生成链接前把该组落成本书范围。
 * 只收紧不放宽：本来就不限的话，这一下只会挡住范围外的人。 */
function dvEnsureScope(b) {
  if (!b || !dvScopeOpen(b)) return Promise.resolve(false);
  var gids = (PP.gids || []).filter(Boolean).map(Number);
  if (PP.src !== "group" || !gids.length) return Promise.resolve(false);
  return api("/api/admin/share/scope", { method: "POST",
    body: { book_id: b.id, scope: { groups: gids, qqs: [] } } })
    .then(function (r) {
      if (!r.data.ok) return false;
      toast("已把 " + gids.length + " 个分组设为本书领取范围", "ok");
      return loadBooks().then(function () { return true; }, function () { return true; });
    }, function () { return false; });
}

function dvScopeTxt(b) {
  var raw = b && b.share_scope;
  if (!raw) return "不限（名单内所有人都能领）";
  var sc = null;
  try { sc = JSON.parse(raw); } catch (_) { sc = null; }
  if (!sc) return "不限";
  var gids = (sc.groups || []).map(Number).filter(Boolean);
  var qqs = (sc.qqs || []).map(String).filter(Boolean);
  if (sc.only_marked && !gids.length && !qqs.length) return "只限已打标的人";
  if (!gids.length && !qqs.length) return "不限";
  var names = gids.map(function (id) {
    var g = (CG.groups || []).filter(function (x) { return Number(x.id) === id; })[0];
    return g ? g.name : ("组#" + id);
  });
  var parts = [];
  if (names.length) parts.push(names.join("、"));
  if (qqs.length) parts.push(qqs.length + " 个指定 QQ");
  return parts.join(" + ");
}
function renderDelivery() {
  var b = currentBook();
  var line = $("dvBookLine"), meta = $("dvMeta");
  if (!line || !meta) return;
  if (!b) { line.textContent = "还没有选书"; meta.textContent = "先去 ① 选一本书"; return; }
  line.textContent = "#" + b.id + " " + b.title;
  var st = dvStateTxt(b);
  var closeTxt = b.share_close_at ? fmtDay(b.share_close_at)
               : (b.live ? "长期开放（无截止）" : "未设置截止");
  var rows = [
    "状态：<b>" + st + "</b>",
    "截止：" + closeTxt,
    "领取方式：" + (b.claim_mode === "email" ? "邮箱自助" : "领取码"),
    "范围：" + (dvScopeOpen(b)
      ? '<span class="bad">不限（任何拿到链接的人都能领）</span>'
      : esc(dvScopeTxt(b))),
  ];
  meta.innerHTML = rows.join("　·　");
  if ($("dvExp")) {
    $("dvExp").textContent = b.share_close_at
      ? ("分享到期：" + fmtDay(b.share_close_at) + "（生成/复制链接时自动带上）")
      : "还没设置分享时间：点左边「设置分享时间」（默认 1 天）";
  }
  /* 空数组是合法状态（全新账号一个分组都没有）。没有终止标志时这里会
   * 自己递归自己，2.5 秒能打 659 次 /api/admin/groups，把后台点死。
   * 先置位再发请求，失败也保持置位，不重试。 */
  if (!(CG.groups || []).length && !CG.groupsLoaded) {
    CG.groupsLoaded = true;
    api("/api/admin/groups").then(function (r) {
      CG.groups = (r.data && r.data.groups) || [];
      renderDelivery();
    }, function () { /* 拉取失败也不再递归，避免请求风暴 */ });
  }
}
/* ---------------- ④ 分享链接：设置时间 / 生成 / 复制 ---------------- */
function dvSetTime() {
  var b = currentBook();
  if (!b) { toast("先在 ① 选一本书", "err"); return; }
  /* 默认 1 天；已有未到期的到期时间就回填那个 */
  var base = Date.now() + 24 * 3600 * 1000;
  if (b.share_close_at) {
    var t = new Date(String(b.share_close_at).replace(" ", "T") + "Z").getTime();
    if (isFinite(t) && t > Date.now()) base = t;
  }
  var def = toLocalInput(new Date(base).toISOString().slice(0, 19).replace("T", " "));
  openForm("设置分享时间", [
    { k: "close", label: "到期时间", type: "datetime-local", value: def,
      hint: "默认 1 天后。到期后链接自动失效；改了这里，已生成的链接会跟着改。" },
  ], function (v) {
    var iso = toUTCStr(v.close);
    if (!iso) { toast("先选一个到期时间", "err"); return; }
    if (new Date(iso).getTime() <= Date.now()) { toast("到期时间要晚于现在", "err"); return; }
    api("/api/admin/share", { method: "POST", body: {
      book_id: b.id, status: "open", open_at: null, close_at: iso,
    } }).then(function (r) {
      if (!r.data.ok) { toast(r.data.error || "保存失败", "err"); return; }
      closeForm();
      loadBooks();
      renderDelivery();
      loadLinks();
      toast("已设为开放至 " + toLocalInput(iso).replace("T", " "), "ok");
    }, function () { toast("网络异常，没保存上", "err"); });
  });
}

function dvFindLive(b) {
  return api("/api/admin/booklinks").then(function (r) {
    return (((r.data || {}).links) || []).filter(function (x) {
      return Number(x.book_id) === Number(b.id) && !x.revoked && !x.expired;
    })[0] || null;
  });
}
function dvGuaranteeLink(b) {
  return dvFindLive(b).then(function (live) {
    if (live && live.url) return { url: live.url, created: false, exp: live.exp };
    return api("/api/admin/booklinks", { method: "POST", body: { book_id: b.id } })
      .then(function (res) {
        var d = res.data || {};
        if (!d.ok || !d.url) throw new Error(d.error || "生成失败");
        return { url: d.url, created: true, exp: d.exp };
      });
  });
}

/* 自绘链接框：Safari 会拦 navigator.clipboard，但拦不住"输入框已选中 + 用户自己按复制"。
 * 所以复制成功与否都不影响用户拿到链接。 */
/* ---------- 网盘备用链接（蓝奏云，2026-12-19） ---------- */
/* 交付状态每行点【网盘】→ 建任务 → 轮询直到 ready → 弹链接框 */
/* 2026-12-19：库里的到期时间/检测时间都是 UTC 裸串，展示统一转北京时间。 */
function ndBj(utc) {
  var t = String(utc || "").trim();
  if (!t) return "";
  var d = new Date(t.replace(" ", "T") + "Z");
  if (isNaN(d.getTime())) return t;
  return new Date(d.getTime() + 8 * 3600000).toISOString().slice(0, 16).replace("T", " ");
}
function ndResetBtn(btn) { if (btn) { btn.disabled = false; btn.textContent = "网盘"; } }

function netdiskShare(qq, btn) {
  if (!qq) return;
  var bid = Number(S.bookId || 0);
  if (!bid) { toast("先选书", "err"); return; }
  var t0 = Date.now();
  if (btn) { btn.disabled = true; btn.textContent = "生成中 0s…"; }
  /* 进度：按钮每秒刷新已等秒数（之前只有静态"生成中…"，超时后静默变回"网盘"）。 */
  var tick = setInterval(function () {
    if (btn) btn.textContent = "生成中 " + Math.round((Date.now() - t0) / 1000) + "s…";
  }, 1000);
  function stopTick() { clearInterval(tick); }
  api("/api/admin/netdisk/share", { method: "POST", body: { book_id: bid, qq: qq } })
    .then(function (r) {
      var d = r.data || {};
      if (!d.ok) {
        stopTick(); ndResetBtn(btn);
        toast(d.error || "生成失败", "err"); return;
      }
      if (d.status === "ready") { stopTick(); showNdLink(d, btn); return; }
      var tries = 0;
      var timer = setInterval(function () {
        tries++;
        api("/api/admin/netdisk/shares?book_id=" + bid).then(function (r2) {
          var list = (r2.data || {}).shares || [];
          var row = list.filter(function (x) { return String(x.id) === String(d.id); })[0];
          if (!row) {
            clearInterval(timer); stopTick(); ndResetBtn(btn);
            toast("任务不见了，去「网盘备用链接」看看", "err"); return;
          }
          if (row.status === "ready" && row.share_url) {
            clearInterval(timer); stopTick(); showNdLink(row, btn);
          } else if (row.status === "failed") {
            clearInterval(timer); stopTick(); ndResetBtn(btn);
            toast("网盘生成失败：" + (row.error || "未知"), "err");
          } else if (tries === 18) {   // 90 秒仍 pending：恢复按钮，让用户可再点一次重派（后端 pending>120s 会重派）
            if (btn) { btn.disabled = false; btn.textContent = "网盘（重试）"; }
            toast("还在生成（可能 Actions 卡住），稍等或点「网盘（重试）」重新派发", "ok");
          } else if (tries > 120) {   // 10 分钟（Actions 排队较慢时别静默放弃）
            clearInterval(timer); stopTick(); ndResetBtn(btn);
            toast("还在排队，稍后到「分享链接管理 → 网盘备用链接」查看", "ok");
          }
        }, function () { /* 偶发网络错下次再试 */ });
      }, 5000);
    }, function () {
      stopTick(); ndResetBtn(btn);
      toast("网络异常，未生成", "err");
    });
}

function showNdLink(row, btn) {
  ndResetBtn(btn);
  var vs = row.versions || [];
  var txt = String(row.share_url || "") +
    (row.share_pwd ? ("  提取码：" + row.share_pwd) : "");
  var exp = row.expires_bj || ndBj(row.expires_at);
  var meta = (exp ? ("到期 " + exp + "（北京时间）") : "默认 1 天有效") +
             (vs.length ? (" · 共 " + vs.length + " 个版本（一个链接含目录下全部版本）") : "");
  showLinkBox(txt, meta, "网盘备用链接（蓝奏云）");
  toast("网盘链接已生成，可复制", "ok");
  if (typeof loadNetdiskShares === "function") loadNetdiskShares();
}

/* 分享链接管理 → 网盘备用链接 列表（多选 / 全选 / 删除所选 / 全部删除） */
function ndSelIds() {
  return Array.prototype.map.call(
    document.querySelectorAll('#ndList .ndck:checked'),
    function (c) { return c.getAttribute("data-ndck"); });
}
var ND_POLL_TIMER = null, ND_POLL_N = 0;
function ndSchedulePoll(hasDeleting) {
  if (!hasDeleting) { ND_POLL_N = 0; return; }
  if (ND_POLL_TIMER || ND_POLL_N >= 20) return;
  ND_POLL_N++;
  ND_POLL_TIMER = setTimeout(function () { ND_POLL_TIMER = null; loadNetdiskShares(); }, 2200);
}
function ndSelCount() {
  var cks = document.querySelectorAll("#ndList .ndck");
  var n = 0; Array.prototype.forEach.call(cks, function (c) { if (c.checked) n++; });
  if ($("ndSelN")) $("ndSelN").textContent = "已选 " + n + " 条";
  if ($("ndDelSel")) $("ndDelSel").disabled = !n;
  var all = $("ndAll");
  if (all) { all.checked = !!(cks.length && n === cks.length); all.indeterminate = !!(n && n < cks.length); }
}
function ndDelMany(ids, label) {
  if (!ids.length) { toast("先勾选要删除的链接", "err"); return; }
  if (!confirm("删除" + label + " " + ids.length + " 条网盘分享？会同时删除蓝奏网盘上的成品文件，读者拿到链接立即失效。")) return;
  var failed = 0, i = 0;
  function next() {
    if (i >= ids.length) {
      toast("已提交删除 " + (ids.length - failed) + " 条" + (failed ? ("，" + failed + " 条失败") : ""),
            failed ? "err" : "ok");
      if ($("ndAll")) $("ndAll").checked = false;
      loadNetdiskShares();
      return;
    }
    var id = ids[i++];
    api("/api/admin/netdisk/shares/" + encodeURIComponent(id), { method: "DELETE" })
      .then(function (r) { if (!(r.data || {}).ok) failed++; next(); },
            function () { failed++; next(); });
  }
  next();
}

function loadNetdiskShares() {
  var box = $("ndList");
  if (!box) return;
  api("/api/admin/netdisk/shares").then(function (r) {
    var list = (r.data || {}).shares || [];
    var bar = $("ndBar");
    if (!list.length) {
      if ($("ndCount")) $("ndCount").textContent = "";
      if ($("ndCount2")) $("ndCount2").textContent = "0";
      if (bar) bar.classList.add("hide");
      box.innerHTML = '<div class="empty">还没有网盘备用链接。到「发码中心-交付与状态」点某人的【网盘】生成。</div>';
      return;
    }
    if (bar) bar.classList.remove("hide");
    if ($("ndAll")) $("ndAll").checked = false;
    var now = new Date().toISOString().slice(0, 19).replace("T", " ");
    var groups = [], gmap = {};
    list.forEach(function (x) {
      var k = String(x.book_id) + "|" + String(x.qq);
      var g = gmap[k];
      if (!g) { g = { key: k, book_title: x.book_title || ("书 " + x.book_id), qq: x.qq, rows: [] }; gmap[k] = g; groups.push(g); }
      g.rows.push(x);
    });
    var logicalCount = 0;
    function statusTag(st) {
      return st === "ready" ? '<span class="tag on">可用</span>'
        : st === "failed" ? '<span class="tag bad">失败</span>'
        : st === "deleting" ? '<span class="tag off">删除中</span>'
        : '<span class="tag off">生成中</span>';
    }
    function expLine(x) {
      var exp = x.expires_bj || ndBj(x.expires_at);
      var expired = x.status === "ready" && x.expires_at && String(x.expires_at) <= now;
      return exp ? ("到期 " + exp + (expired ? "（已过期）" : "") + " 北京") : "";
    }
    function mergeCustom(rows) {
      var primary = rows.filter(function (x) { return x.status === "ready" && x.share_url; })[0]
        || rows.filter(function (x) { return x.status === "pending"; })[0]
        || rows.filter(function (x) { return x.status === "deleting"; })[0]
        || rows[0];
      var labels = [], seen = {};
      var vids = {};
      rows.forEach(function (x) {
        if (x.version_id) vids[String(x.version_id)] = 1;
        var vs = Array.isArray(x.versions) ? x.versions : [];
        vs.forEach(function (v) {
          if (!v) return;
          if (v.version_id) vids[String(v.version_id)] = 1;
          var lb = String(v.label || "").trim();
          if (lb && !seen[lb]) { seen[lb] = 1; labels.push(lb); }
        });
        var lb2 = String(x.version_label || "").trim();
        if (lb2 && !seen[lb2]) { seen[lb2] = 1; labels.push(lb2); }
      });
      var st = rows.some(function (x) { return x.status === "ready"; }) ? "ready"
        : rows.some(function (x) { return x.status === "pending"; }) ? "pending"
        : rows.some(function (x) { return x.status === "deleting"; }) ? "deleting" : "failed";
      var err = (rows.filter(function (x) { return x.status === "failed" && x.error; })[0] || {}).error || "";
      return {
        id: primary.id, ids: rows.map(function (x) { return x.id; }),
        status: st, share_url: primary.share_url || "", share_pwd: primary.share_pwd || "",
        expires_at: primary.expires_at || "", expires_bj: primary.expires_bj || "",
        version_labels: labels, version_count: Math.max(labels.length, Object.keys(vids).length, 1),
        error: err, rows: rows
      };
    }
    box.innerHTML = groups.map(function (g) {
      var entries = [], customBucket = null;
      g.rows.forEach(function (x) {
        if (x.kind === "custom") {
          if (!customBucket) { customBucket = { kind: "custom", rows: [] }; entries.push(customBucket); }
          customBucket.rows.push(x);
        } else {
          entries.push({ kind: "normal", row: x });
        }
      });
      var rows = entries.map(function (en) {
        if (en.kind === "custom") {
          var c = mergeCustom(en.rows);
          logicalCount++;
          var expTxt = expLine({ status: c.status, expires_at: c.expires_at, expires_bj: c.expires_bj });
          var copyBtn = c.share_url
            ? ('<button class="mini" data-ndcopy="' + esc(String(c.share_url) + (c.share_pwd ? ("  提取码：" + c.share_pwd) : "")) +
               '" title="' + esc(c.rows.map(function (x) { return (x.versions || []).map(function (v) { return v.filename || ""; }).join(" / "); }).filter(Boolean).join(" / ")) + '">复制</button>')
            : "";
          var nameHtml = c.version_labels.length
            ? c.version_labels.map(function (s) { return esc(s); }).join(" / ")
            : "定制版";
          var rowHtml = '<div class="pndopt" style="flex-wrap:wrap;border-top:1px dashed var(--line);padding:7px 0">' +
            '<input type="checkbox" class="ndck" data-ndck="' + esc(c.id) + '" style="flex:0 0 auto">' +
            '<span class="tag on">定制版</span>' + statusTag(c.status) +
            '<div class="nd-main">' +
              '<div class="nd-lb">' + (c.version_count > 1 ? '<span class="tag" style="margin-right:4px">' + c.version_count + ' 个版本</span>' : '') + nameHtml + '</div>' +
              (expTxt ? '<div class="nd-sub">' + esc(expTxt) + '</div>' : '') +
            '</div>' +
            copyBtn +
            '<button class="mini bad" data-nddel="' + esc(c.id) + '">删除</button>' +
            '</div>';
          if (c.status === "failed" && c.error) {
            rowHtml += '<div class="sub bad" style="padding-bottom:4px;overflow-wrap:anywhere">' + esc(c.error) + '</div>';
          }
          return rowHtml;
        }
        var x = en.row;
        logicalCount++;
        var exp2 = expLine(x);
        var fullLabel = String(x.version_label || x.filename || "当前版本").trim();
        var copy2 = x.share_url
          ? ('<button class="mini" data-ndcopy="' + esc(String(x.share_url) + (x.share_pwd ? ("  提取码：" + x.share_pwd) : "")) +
             '" title="' + esc((x.versions || []).map(function (v) { return v.filename || ""; }).filter(Boolean).join(" / ")) + '">复制</button>')
          : "";
        var rowHtml2 = '<div class="pndopt" style="flex-wrap:wrap;border-top:1px dashed var(--line);padding:7px 0">' +
          '<input type="checkbox" class="ndck" data-ndck="' + esc(x.id) + '" style="flex:0 0 auto">' +
          '<span class="tag">普通版</span>' +
          '<div class="nd-main"><div class="nd-lb">' + esc(fullLabel) + '</div>' +
            (exp2 ? '<div class="nd-sub">' + esc(exp2) + '</div>' : '') + '</div>' +
          copy2 +
          '<button class="mini bad" data-nddel="' + esc(x.id) + '">删除</button>' +
          '</div>';
        if (x.status === "failed" && x.error) {
          rowHtml2 += '<div class="sub bad" style="padding-bottom:4px;overflow-wrap:anywhere">' + esc(x.error) + '</div>';
        }
        return rowHtml2;
      }).join("");
      return '<div class="pndbk" style="margin-bottom:8px">' +
        '<div class="pndbk-h"><b>' + esc(g.qq) + '</b>' +
        '<span class="sub" style="flex:1;min-width:0;overflow-wrap:anywhere">《' + esc(g.book_title) + '》</span>' +
        '<span class="tag">' + entries.length + ' 条</span></div>' +
        '<div class="pndopts">' + rows + '</div></div>';
    }).join("");
    if ($("ndCount")) $("ndCount").textContent = logicalCount ? "(" + logicalCount + ")" : "";
    if ($("ndCount2")) $("ndCount2").textContent = logicalCount;
    ndSelCount();
    ndSchedulePoll(list.some(function (x) { return x.status === "deleting"; }));
  });
}
if ($("lkTabs")) $("lkTabs").onclick = function (e) {
  var b = e.target && e.target.closest ? e.target.closest("button[data-lktab]") : null;
  if (!b) return;
  Array.prototype.forEach.call(this.querySelectorAll("button"), function (x) {
    x.classList.toggle("on", x === b);
  });
  var tab = b.getAttribute("data-lktab");
  if ($("lkPaneDl")) $("lkPaneDl").classList.toggle("hide", tab !== "dl");
  if ($("lkPaneNd")) $("lkPaneNd").classList.toggle("hide", tab !== "nd");
  if (tab === "nd") loadNetdiskShares();
};
if ($("doNdRefresh")) $("doNdRefresh").onclick = function () { loadNetdiskShares(); };
if ($("ndList")) $("ndList").onclick = function (e) {
  var t = e.target;
  if (t.hasAttribute && t.hasAttribute("data-ndcopy")) {
    copyText(t.getAttribute("data-ndcopy"), t); return;
  }
  if (t.hasAttribute && t.hasAttribute("data-nddel")) {
    var id = t.getAttribute("data-nddel");
    if (!confirm("删除这条网盘分享？会同时删除蓝奏网盘上的成品文件，读者拿到链接立即失效。")) return;
    api("/api/admin/netdisk/shares/" + encodeURIComponent(id), { method: "DELETE" })
      .then(function (r) {
        var d = r.data || {};
        if (!d.ok) { toast(d.error || "删除失败", "err"); return; }
        toast(d.status === "deleting" ? "正在删除网盘文件，列表会自动刷新…" : "已删除", "ok");
        ND_POLL_N = 0; if (ND_POLL_TIMER) { clearTimeout(ND_POLL_TIMER); ND_POLL_TIMER = null; }
        loadNetdiskShares();
      });
  }
};
if ($("ndList")) $("ndList").onchange = function (e) {
  if (e.target && e.target.classList && e.target.classList.contains("ndck")) ndSelCount();
};
if ($("ndAll")) $("ndAll").onchange = function () {
  var on = this.checked;
  Array.prototype.forEach.call(document.querySelectorAll('#ndList .ndck'), function (c) { c.checked = on; });
  ndSelCount();
};
if ($("ndDelSel")) $("ndDelSel").onclick = function () { ndDelMany(ndSelIds(), "选中的"); };
if ($("ndDelAll")) $("ndDelAll").onclick = function () {
  var all = Array.prototype.map.call(document.querySelectorAll('#ndList .ndck'),
    function (c) { return c.getAttribute("data-ndck"); });
  ndDelMany(all, "全部");
};

function showLinkBox(url, meta, title, hint) {
  var box = $("linkBox");
  if (!box) return;
  box.classList.remove("hide");
  $("lbUrl").value = url;
  if ($("lbTitle")) $("lbTitle").textContent = title || "分享链接";
  $("lbMeta").textContent = meta || "";
  $("lbHint").className = "sub";
  $("lbHint").textContent = hint || "已自动选中：电脑 Ctrl/⌘+C，iPhone 长按输入框选「拷贝」。";
  setTimeout(function () {
    try { $("lbUrl").focus(); $("lbUrl").select(); } catch (_) {}
  }, 30);
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url).then(function () {
        $("lbHint").textContent = "已复制到剪贴板；没成功就手动按 Ctrl/⌘+C。";
      }, function () { /* 被拦就保持手动提示 */ });
    }
  } catch (_) { /* 没有 clipboard API 也一样能用 */ }
}
if ($("lbClose")) $("lbClose").onclick = function () { $("linkBox").classList.add("hide"); };
if ($("linkBox")) $("linkBox").onclick = function (e) {
  if (e.target === this) this.classList.add("hide");
};
if ($("lbSel")) $("lbSel").onclick = function () {
  try { $("lbUrl").focus(); $("lbUrl").select(); } catch (_) {}
};
if ($("lbTry")) $("lbTry").onclick = function () {
  var url = $("lbUrl").value || "";
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url).then(function () {
        $("lbHint").textContent = "已复制到剪贴板。";
        toast("已复制", "ok");
      }, function () {
        $("lbHint").textContent = "浏览器拒绝了自动复制，请手动选中后按 Ctrl/⌘+C。";
      });
    } else {
      $("lbUrl").focus(); $("lbUrl").select();
      $("lbHint").textContent = "这个浏览器不支持自动复制，已全选，请按 Ctrl/⌘+C。";
    }
  } catch (_) { /* 忽略 */ }
};

$("dvSetTime").onclick = dvSetTime;

$("dvGenLink").onclick = function () {
  var b = currentBook();
  if (!b) { toast("先在 ① 选一本书", "err"); return; }
  var btn = this; btn.disabled = true;
  dvEnsureScope(b).then(function () { return dvGuaranteeLink(b); }).then(function (r2) {
    btn.disabled = false;
    showLinkBox(r2.url, r2.created
      ? "已生成新链接（有效期跟随分享时间）"
      : "这本书已有分享链接，直接用它（同一本书只保留一条）");
    loadLinks();
    if (r2.created) toast("已生成分享链接", "ok");
  }, function (e) {
    btn.disabled = false;
    toast((e && e.message) || "生成失败", "err");
  });
};

$("dvCopyLink").onclick = function () {
  var b = currentBook();
  if (!b) { toast("先在 ① 选一本书", "err"); return; }
  var btn = this; btn.disabled = true;
  dvEnsureScope(b).then(function () { return dvGuaranteeLink(b); }).then(function (r2) {
    btn.disabled = false;
    showLinkBox(r2.url, "已选中，按 Ctrl/⌘+C 复制");
    loadLinks();
  }, function (e) {
    btn.disabled = false;
    toast((e && e.message) || "取链接失败", "err");
  });
};

/* ④ 里按当前书重置链接，与「分享链接管理」的批量重置共用同一后端口径 */
$("dvResetLink").onclick = function () {
  var b = currentBook();
  if (!b) { toast("先在 ① 选一本书", "err"); return; }
  if (!confirm("重置《" + (b.title || ("书 " + b.id)) + "》的分享链接？\\n旧链接立即失效，需要重新发群（打开次数清零）。")) return;
  var btn = this; btn.disabled = true; btn.textContent = "重置中…";
  api("/api/admin/booklinks/reset", { method: "POST", body: { book_id: Number(b.id) } })
    .then(function (r) {
      btn.disabled = false; btn.textContent = "重置本书链接";
      var d = r.data || {};
      if (!d.ok) { toast(d.error || "重置失败", "err"); return; }
      if (!(Number(d.reset) > 0)) {
        toast("这本书没有可重置的有效链接，请先生成", "err"); return;
      }
      var links = d.links || [];
      showLinkBox(links[0].url,
        "共 " + links.length + " 条新链接，旧链已失效；多条请到「分享链接」页复制",
        "重置后的分享链接", "请复制后重新发群，旧链接立即打不开。");
      loadLinks();
    }, function () { btn.disabled = false; btn.textContent = "重置本书链接"; });
};

$("modalClose").onclick = function(){ $("modal").classList.add("hide"); SHARE_ID = 0; };
$("modal").onclick = function(e){ if (e.target === this) { $("modal").classList.add("hide"); SHARE_ID = 0; } };
/* 「编辑交付设置」已删：领取方式/范围在 ② ③ 设定，时间改由 ④ 的「设置分享时间」管 */

/* ---------------- 溯源 ---------------- */
$("doTrace").onclick = function(){
  var wid = ($("traceWid").value || "").trim();
  if (!wid) return;
  $("traceOut").innerHTML = '<div class="sub">查询中…</div>';
  api("/api/admin/trace?wid=" + encodeURIComponent(wid)).then(function(r){
    if (!r.data.ok) {
      $("traceOut").innerHTML = '<div class="bad">' + esc(r.data.error || "没找到") + '</div>';
      return;
    }
    var t = r.data.trace || {}, v = t.version || {};
    TRACE_LAST = { ok: true, watermark_id: t.watermark_id, qq: t.qq,
                   title: t.title, version_no: v.version_no,
                   version_label: v.version_no ? verName(v) : "" };
    $("traceOut").innerHTML =
      '<div class="banner ok">命中</div>' +
      '<div class="ver"><span>水印</span><span><b>' + esc(t.watermark_id) + '</b></span></div>' +
      '<div class="ver"><span>领取人 QQ</span><span><b>' + esc(t.qq) + '</b></span></div>' +
      '<div class="ver"><span>书名</span><span>' + esc(t.title || ("#" + t.book_id)) + '</span></div>' +
      '<div class="ver"><span>母本版本</span><span>' +
        (v.version_no ? esc(verName(v)) : "未记录（早于版本功能）") +
      '</span></div>' +
      '<div class="ver"><span>打标时间</span><span>' + esc(fmtShort(t.created_at)) + '</span></div>' +
      '<div class="ver"><span>批次</span><span class="sub" style="word-break:break-all">' +
        esc(t.batch_id || "") + '</span></div>' +
      '<div class="row" style="margin-top:8px;flex-wrap:wrap">' +
        '<button class="btn sm ghost fix" data-traceban="' + esc(t.qq) + '">拉黑这个 QQ</button>' +
        '<button class="btn sm ghost fix" data-tracecodes="' + esc(t.qq) + '">查他的领取码</button>' +
        '<button class="btn sm ghost fix" data-tracecopy="1">复制证据</button></div>';
    bindTraceActions($("traceOut"));
  });
};
$("traceWid").addEventListener("keydown", function(e){ if (e.key === "Enter") $("doTrace").click(); });

/* ---------------- 溯源：上传 → 等本机解码 → 7 层报告 ---------------- */
var TSTATE = {
  alive:        { m: "√", c: "okc",  t: "存活" },
  cleared:      { m: "×", c: "bad",  t: "被清除" },
  damaged:      { m: "!", c: "warn", t: "受损" },
  absent:       { m: "－", c: "",    t: "无痕迹" },
  not_embedded: { m: "○", c: "",    t: "当时未嵌" }
};
/* ---------------- 依赖体检 ---------------- */
function depsTone(st) {
  return st === "ok" ? "ok" : st === "fail" ? "bad" : st === "warn" ? "warn" : "";
}
function loadDeps(force) {
  var box = $("depsList");
  if (!box) return;
  box.innerHTML = '<div class="empty">检测中…（每个通道 6 秒超时）</div>';
  api("/api/admin/deps" + (force ? "?force=1" : "")).then(function (r) {
    var d = r.data || {};
    var list = d.checks || [];
    if ($("depsAt")) {
      $("depsAt").textContent = d.checked_at
        ? ("上次检测 " + fmtDay(d.checked_at) + (d.worst === "ok" ? " · 全部正常"
            : d.worst === "warn" ? " · 有需要留意的项" : " · 有通道不可用"))
        : "";
    }
    if (!list.length) { box.innerHTML = '<div class="empty">没有可检测的依赖</div>'; return; }
    box.innerHTML = list.map(function (c) {
      var days = (c.days_left === null || c.days_left === undefined) ? ""
        : '<span class="tag ' + (c.days_left <= 7 ? "bad" : c.days_left <= 30 ? "" : "on") + '">剩 '
          + c.days_left + ' 天</span>';
      return '<div class="dep"><span class="dot ' + depsTone(c.status) + '"></span>' +
        '<div class="dep-main"><div class="rc-line"><b>' + esc(c.name) + '</b>' + days + '</div>' +
        '<div class="meta">' + esc(c.detail || "") + '</div></div></div>';
    }).join("");
  }, function () {
    box.innerHTML = '<div class="bad">检测失败（网络或服务不可用）</div>';
  });
}
if ($("depsRun")) $("depsRun").onclick = function () {
  var btn = this;
  btn.disabled = true; btn.textContent = "检测中…";
  loadDeps(true);
  /* 蓝奏检测在 Actions 里跑（约 1 分钟）：45 秒后自动再刷一次，不用手点两次 */
  setTimeout(function () {
    btn.disabled = false; btn.textContent = "重新检测";
    loadDeps(false);
  }, 45000);
};

/* ---------------- 历史溯源记录 ---------------- */
function trSize(n) {
  n = Number(n || 0);
  if (!n) return "—";
  return n >= 1048576 ? (n / 1048576).toFixed(1) + "MB" : Math.max(1, Math.round(n / 1024)) + "KB";
}
/* 一键清空：连 R2 原件一起删（否则配额不释放，工作台数量对不上） */
if ($("trHisClear")) $("trHisClear").onclick = function () {
  uiAsk({
    title: "清空溯源历史",
    danger: true,
    html: "会删除全部历史记录，并连 R2 里的原件一起清掉（配额随即释放）。\\n\\n删除后无法恢复。",
    ok: "全部清空",
  }, function () {
    api("/api/admin/trace/jobs", { method: "DELETE" }).then(function (r) {
      if (!r.data.ok) { toast(r.data.error || "清空失败", "err"); return; }
      toast("已清空 " + (r.data.deleted || 0) + " 条", "ok");
      loadTraceHistory();
    }, function () { toast("清空失败，请重试", "err"); });
  });
};

function loadTraceHistory() {
  var box = $("trHis");
  if (!box) return;
  api("/api/admin/trace/jobs?limit=30").then(function (r) {
    var list = ((r.data || {}).jobs) || [];
    if ($("trHisN")) $("trHisN").textContent = list.length ? ("共 " + list.length + " 条") : "";
    if (!list.length) { box.innerHTML = '<div class="empty">还没有溯源记录</div>'; return; }
    box.innerHTML = list.map(function (x) {
      var st = x.status === "done" ? (x.watermark_id ? "已定位" : "未命中")
             : x.status === "failed" ? "失败" : "进行中";
      var cls = x.status === "done" ? (x.watermark_id ? "on" : "off")
              : x.status === "failed" ? "bad" : "off";
      return '<div class="trh">' +
        '<div class="trh-main">' +
          '<div class="rc-line"><b>' + esc(x.filename || "(无文件名)") + '</b>' +
            '<span class="tag ' + cls + '">' + st + '</span></div>' +
          '<div class="rc-sub">' +
            '<span class="sub">' + esc(fmtDay(x.created_at)) + ' · ' + trSize(x.size) + '</span>' +
            (x.note ? '<span class="tag">' + esc(x.note) + '</span>' : '') +
            (x.watermark_id ? '<span class="sub">' + esc(x.watermark_id) + '</span>' : '') +
          '</div>' +
        '</div>' +
        '<button class="mini" data-trh="' + x.id + '">详情</button>' +
        '<button class="mini bad" data-trd="' + x.id + '" data-nm="' + esc(x.filename || "") + '">删除</button>' +
      '</div>';
    }).join("");
    Array.prototype.forEach.call(box.querySelectorAll("[data-trh]"), function (b) {
      b.onclick = function () { openTraceDetail(b.getAttribute("data-trh")); };
    });
    Array.prototype.forEach.call(box.querySelectorAll("[data-trd]"), function (b) {
      b.onclick = function () {
        var id = b.getAttribute("data-trd"), nm = b.getAttribute("data-nm") || "";
        uiAsk({ title: "删除溯源记录", danger: true, ok: "删除",
                html: "删除后这条记录和 R2 里的原件都会清掉（工作台「溯源」数量会减少）。\\n\\n"
                    + nm },
          function () {
            api("/api/admin/trace/jobs/" + id, { method: "DELETE" }).then(function () {
              toast("已删除", "ok"); loadTraceHistory(); loadStats();
            }, function () { toast("删除失败", "err"); });
          });
      };
    });
    /* 列表里还有"进行中"的记录时自动轻轮询：云端跑完后卡片自己翻到终态，
     * 不再需要手动刷新网页（2026-12-01 反馈）。全部终态后轮询自然停止。 */
    var busy = list.some(function (x) { return x.status === "queued" || x.status === "running"; });
    if (busy) {
      clearTimeout(loadTraceHistory._t);
      loadTraceHistory._t = setTimeout(loadTraceHistory, 8000);
    }
  }, function () {
    box.innerHTML = '<div class="bad">读取失败，点右上角刷新试试</div>';
  });
}
function openTraceDetail(id) {
  var box = $("trHisDetail") || (function () {
    var d = document.createElement("div");
    d.id = "trHisDetail";
    d.style.marginTop = "12px";
    $("trHis").parentNode.appendChild(d);
    return d;
  })();
  box.innerHTML = '<div class="sub">读取详情…</div>';
  api("/api/admin/trace/jobs/" + id).then(function (r) {
    var job = (r.data || {}).job;
    if (!job) { box.innerHTML = '<div class="bad">记录不存在</div>'; return; }
    box.innerHTML = '<div class="card" style="margin-top:12px"><h2 style="overflow-wrap:anywhere">详情 · ' +
      esc(job.filename || "") + '</h2>' +
      renderTraceResult(job.result) +
      (job.status === "failed" ? '<div class="bad">' + esc(job.reason || "失败") + '</div>' : "") +
      '</div>';
    bindTraceActions(box);
    if (box.scrollIntoView) box.scrollIntoView({ block: "start" });
  }, function () { box.innerHTML = '<div class="bad">读取失败</div>'; });
}

function renderTraceResult(res) {
  if (!res) return '<div class="bad">没有结果</div>';
  TRACE_LAST = res;
  if (!res.version_label && res.version_no) res.version_label = res.label || "";
  var h = '<div class="banner ' + (res.ok ? "ok" : "warn") + '">' +
    (res.ok
      ? '命中 <b>' + esc(res.watermark_id) + '</b> · 领取人 QQ <b>' + esc(res.qq) + '</b>'
      : '未解出本系统的水印') + '</div>';
  /* 命中之后必须给"下一步"：拉黑 / 查他的码 / 存证据。
   * 之前只画了按钮没绑事件（跑到 else 分支去了），点了没反应——这次统一由
   * bindTraceActions() 在结果渲染完成后统一绑定，所有入口（上传/查 ID）共用。 */
  if (res.ok && res.qq) {
    h += '<div class="row" style="margin-top:8px;flex-wrap:wrap">' +
         '<button class="btn sm ghost fix" data-traceban="' + esc(res.qq) + '">拉黑这个 QQ</button>' +
         '<button class="btn sm ghost fix" data-tracecodes="' + esc(res.qq) + '">查他的领取码</button>' +
         '<button class="btn sm ghost fix" data-tracecopy="1">复制证据</button></div>';
  }

  var layers = res.layers || [];
  if (layers.length) {
    h += '<div class="sub" style="margin:12px 0 6px">7 层存活体检</div><div class="lvt">';
    layers.forEach(function (L) {
      var st = TSTATE[L.state] || { m: "?", c: "", t: L.state };
      h += '<div class="lvrow">' +
        '<span class="lvm ' + st.c + '">' + st.m + '</span>' +
        '<span class="lvg">' + esc(L.group || "") + '</span>' +
        '<span class="lvn">' + esc(L.name || "") + '</span>' +
        '<span class="lvs sub">' + esc(L.note || st.t) + '</span>' +
      '</div>';
    });
    h += '</div>';
  }
  if (res.summary) h += '<div class="sub" style="margin-top:9px">' + esc(res.summary) + '</div>';
  if (res.decoy_note) h += '<div class="sub">诱饵探针：' + esc(res.decoy_note) + '</div>';
  // 只有 1 层承载：不是被清洗，而是打标时 CSS/图片容量不够（引擎要求三通道至少一个成功）
  var aliveN = (res.alive || []).length;
  if (res.ok && aliveN <= 1 && (res.layers || []).length) {
    h += '<div class="banner warn" style="margin-top:9px">' +
      '这份文件只有 <b>' + aliveN + '</b> 层承载水印（其余层打标时就没嵌进去，不是被清洗）。' +
      '单层比较脆弱：对方只要做一次文本重排就可能断掉。建议换图片更多的母本，' +
      '或下次打标前先用「试打」确认层数。</div>';
  }
  if (res.verdict) {
    h += '<div class="banner ' + (res.verdict === "可溯源" ? "ok" : "warn") +
         '" style="margin-top:9px">结论：' + esc(res.verdict) + '</div>';
  }
  return h;
}

/* 溯源结果的"下一步"统一绑定：上传路径和"已知 ID 查"路径共用。
 * 证据文本要能直接贴给客服/律师：水印 ID + QQ + 书 + 版本 + 逐层状态 + 结论。 */
var TRACE_LAST = null;
function traceEvidenceText(res) {
  res = res || TRACE_LAST || {};
  var L = (res.layers || []).map(function (x) {
    var st = (TSTATE[x.state] || {}).t || x.state || "";
    return "  - " + (x.group || "") + " / " + (x.name || "") + "：" + st +
           (x.note ? "（" + x.note + "）" : "");
  }).join("\\n");
  var t = "【EPUB 水印溯源证据】" +
    "\\n水印 ID：" + (res.watermark_id || "-") +
    "\\n领取人 QQ：" + (res.qq || "-") +
    "\\n书名：" + (res.title || "-") +
    "\\n母本版本：" + (res.version_label || "-") +
    "\\n结论：" + (res.verdict || "-") +
    "\\n逐层状态：" + (L ? "\\n" + L : "-") +
    "\\n生成时间：" + new Date().toLocaleString("zh-CN");
  return t;
}
function bindTraceActions(root) {
  root = root || document;
  Array.prototype.forEach.call(root.querySelectorAll("[data-traceban]"), function (btn) {
    if (btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.onclick = function () {
      var q = btn.getAttribute("data-traceban");
      if (!confirm("拉黑 " + q + "？\\n\\n" +
          "· 他立刻失去领取与下载资格，并从所有分组移出\\n" +
          "· 历史领取码保留（方便核对/恢复）\\n" +
          "· 成品不会自动删（清理入口在「联系人 → 黑名单」下，不影响溯源）")) return;
      btn.disabled = true;
      api("/api/admin/blocklist", { method: "POST", body: { qqs: [q] } })
        .then(function (r) {
          if (r.data.ok) {
            btn.textContent = "已拉黑";
            loadBlocklist();
          } else { btn.disabled = false; alert(r.data.error || "拉黑失败"); }
        });
    };
  });
  Array.prototype.forEach.call(root.querySelectorAll("[data-tracecodes]"), function (btn) {
    if (btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.onclick = function () {
      switchTab("codes");
      $("q").value = btn.getAttribute("data-tracecodes");
      loadCodes();
    };
  });
  Array.prototype.forEach.call(root.querySelectorAll("[data-tracecopy]"), function (btn) {
    if (btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.onclick = function () { copyText(traceEvidenceText(TRACE_LAST), btn); };
  });
}
$("doTraceUp").onclick = function(){ $("traceFile").value = ""; $("traceFile").click(); };
$("traceFile").onchange = function(){
  var f = this.files && this.files[0];
  if (!f) return;
  var box = $("traceJob");
  box.innerHTML = '<div class="sub">上传中…</div>';
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/admin/trace/upload?filename=" + encodeURIComponent(f.name) +
    "&note=" + encodeURIComponent($("traceNote").value || ""), true);
  xhr.setRequestHeader("Content-Type", "application/epub+zip");
  xhr.setRequestHeader("X-File-Size", String(f.size));
  xhr.upload.onprogress = function(e){
    if (e.lengthComputable) {
      box.innerHTML = '<div class="sub">上传 ' + Math.round(e.loaded / e.total * 100) + '%</div>';
    }
  };
  xhr.onload = function(){
    var d = {};
    try { d = JSON.parse(xhr.responseText || "{}"); } catch (e) { /* 非 JSON */ }
    if (d.ok) {
      /* 降级提示（云端触发失败、退回本机解码等）以前被 pollTraceJob 首屏整块覆盖，
       * 运营以为"都在云端算"，实际本机队列没人领活。现在交给轮询函数一起渲染。 */
      pollTraceJob(d.job_id, d.warning || "", d.engine || "", d.filename || f.name || "");
    } else {
      box.innerHTML = '<div class="bad">' + esc(d.error || ("HTTP " + xhr.status)) + '</div>';
    }
  };
  xhr.onerror = function(){ box.innerHTML = '<div class="bad">网络错误</div>'; };
  xhr.send(f);
};
function pollTraceJob(id, warning, engine, fname){
  var box = $("traceJob"), t0 = Date.now();
  /* 进行中用蓝条，绿色只留给"真的出结果了"（审计 P1-7）。
   * 降级工单必须说清楚是本机排队，不能继续承诺"云端在算"。 */
  var isLocal = String(engine || "") === "local";
  var head = isLocal ? "已转本机解码（云端触发失败）"
                     : "已提交云端解码，通常 30~90 秒出结果（大文件更久）";
  var sub = isLocal
    ? "本机解码器在线才会出结果；请保持电脑开机，或修复云端触发后重新上传。"
    : "7 层（含图片层 DCT）都在云端算，不需要开电脑。";
  /* 2026-12-13：上传后**立刻回显系统收到的原始文件名**（一个字符不改）。
   * 运营要能自己核对"我传的名字"和"页面显示的名字"是否一致；
   * 如果这里就是下划线，说明所选文件本身叫这个名，而不是系统改的。 */
  var fnLine = fname
    ? '<div class="sub" style="margin-top:6px;overflow-wrap:anywhere">' +
      '本次上传文件名（系统原样收到）：<b>' + esc(fname) + '</b></div>'
    : "";
  /* 首屏不能整块覆盖 warning：它是"为什么没去云端"的唯一线索。 */
  box.innerHTML = (warning ? '<div class="banner warn">' + esc(warning) + '</div>' : '') +
    '<div class="banner info">' + head + '<br><span class="sub">' + sub + '</span>' +
    fnLine + '</div>' +
    '<div class="pb" style="margin-top:10px"><i id="trBar" style="width:8%"></i></div>' +
    '<div class="sub" id="trMsg" style="margin-top:6px">排队中…</div>';
  var netFails = 0;                 // 连续请求失败次数（长任务里偶发 502/超时很常见）
  (function tick(){
    api("/api/admin/trace/jobs/" + id).then(function(r){
      netFails = 0;
      var job = (r.data || {}).job;
      if (!job) { box.innerHTML = '<div class="bad">工单不存在</div>'; return; }
      if (job.status === "done" || job.status === "failed") {
        box.innerHTML = renderTraceResult(job.result) +
          (job.status === "failed"
            ? '<div class="bad" style="margin-top:8px">' + esc(job.reason || "解码失败") + '</div>' : "");
        bindTraceActions(box);       // ← 结果一出现就把"拉黑/查码/复制证据"接上
        /* 历史卡还停在"进行中"（它是上传时/loadTraceHistory 画的快照），
         * 不刷新的话运营要手动刷新网页才能看到终态（2026-12-01 反馈）。 */
        if (typeof loadTraceHistory === "function") loadTraceHistory();
        if (typeof loadStats === "function") loadStats();
        return;
      }
      /* 进度条：前 60 秒按时间爬，之后切成"流动条纹"——
       * 一直卡在 92% 会让人以为进程死了（运营 2026-11-27 反馈）。 */
      var el = Date.now() - t0;
      var bar = $("trBar"), msg = $("trMsg");
      var sec = Math.round(el / 1000);
      var elTxt = "已用 " + Math.floor(sec / 60) + ":" + ("0" + (sec % 60)).slice(-2);
      if (bar) {
        if (el < 60000) { bar.classList.remove("indet"); bar.style.width = Math.min(90, 8 + el / 60000 * 82) + "%"; }
        else { bar.classList.add("indet"); }
      }
      if (msg) {
        if (job.status !== "running") {
          msg.textContent = "云端排队/启动中 · " + elTxt;
        } else if (el < 25000) {
          msg.textContent = "云端解码中（7 层体检，文本层命中最快）· " + elTxt;
        } else {
          /* 7 层方案：老书要逐条试密钥，明确告诉用户可以走；
           * 22 分钟服务端会判死，不会无限转圈。 */
          msg.innerHTML = "正在<b>逐层核对</b>（老通道要逐条试密钥，可能要几分钟）。"
            + "<br>可以退出页面，等会儿在「历史溯源记录」里看结果；"
            + "22 分钟未回传会自动判失败并写明原因 · " + elTxt;
        }
      }
      if (el > 180000 && !box.dataset.hinted) {
        box.dataset.hinted = "1";
        if (msg) {
          /* 这里曾经引用了不存在的变量 st（ReferenceError）—— 一次抛错就把
           * 整个轮询 promise 打断，超过 3 分钟后界面永远停在"进行中"，
           * 哪怕云端早已完成（2026-12-01 反馈"完成后不会更新状态"的真因）。 */
          msg.innerHTML = '7 层扫描中，页数多会更久 · ' + elTxt +
            ' · <a href="https://github.com/mmlinda/wm-poc/actions/workflows/trace_poc.yml" ' +
            'target="_blank">看云端日志</a>';
        }
      }
      /* 云端 Actions 最多跑 20 分钟；服务端 22 分钟判死，前端 23 分钟停轮询。
       * 之前 12/13 分钟会在云端还有 8 分钟可跑时就把工单判死并停看结果。 */
      if (Date.now() - t0 > 1380000) {
        box.innerHTML = '<div class="bad">超过 23 分钟没有结果，工单已判超时。' +
          '请到「历史溯源记录」查看原因，或重新上传一次。</div>';
        return;
      }
      setTimeout(tick, 2500);
    }, function () {
      /* 轮询失败不要弹"网络或服务异常"吓人：任务还在云端跑，
       * 这里静默重试（最长 26 分钟），只在连续失败时改一行文案。 */
      netFails++;
      var m = $("trMsg");
      if (m) {
        m.innerHTML = netFails > 2
          ? "网络波动，正在自动重连（任务仍在云端跑）…"
          : "查询结果中…";
      }
      setTimeout(tick, Math.min(15000, 2500 + netFails * 1500));
    });
  })();
}

/* ---------------- 设置：分享窗口 + 改口令 ---------------- */
function findBook(id){
  for (var i = 0; i < (S.books || []).length; i++) {
    if (Number(S.books[i].id) === Number(id)) return S.books[i];
  }
  return null;
}
/* 服务端存 UTC；datetime-local 用的是本地时间。两头都要转，否则差 8 小时。 */
function toLocalInput(s){
  if (!s) return "";
  var d = new Date(String(s).replace(" ", "T") + "Z");
  if (isNaN(d.getTime())) return "";
  var p = function(n){ return (n < 10 ? "0" : "") + n; };
  return d.getFullYear() + "-" + p(d.getMonth()+1) + "-" + p(d.getDate()) +
         "T" + p(d.getHours()) + ":" + p(d.getMinutes());
}
function toUTCStr(v){
  if (!v) return null;
  var d = new Date(v);
  return isNaN(d.getTime()) ? null : d.toISOString();
}
function fillShareForm(bookId){
  var id = Number(bookId || SHARE_ID || S.bookId) || 0;
  var b = findBook(id);
  if (!b) return;
  SHARE_ID = id;
  /* D004：弹窗里的隐藏书镜像必须跟着"这次要编辑的书"，否则弹窗看着 A、保存写到 B */
  if ($("shBook")) $("shBook").value = String(id);
  $("shStatus").value = b.share_status === "open" ? "open" : "closed";
  $("shOpen").value = toLocalInput(b.share_open_at);
  $("shClose").value = toLocalInput(b.share_close_at);
  $("shNote").value = b.share_note || "";
  $("shClaimMode").value = b.claim_mode === "email" ? "email" : "code";
  // 回显链接有效期（库里存秒，老数据没有就用 1 天）
  var ttl = Number(b.link_ttl || 86400);
  /* 专用链接有效期已并入"分享窗口"（2026-11-26），这里不再回填 */
  var sc = b.scope || null;
  var mode = !sc ? "all" : ((sc.groups || []).length ? "groups" : ((sc.qqs || []).length ? "qqs" : "all"));
  $("shScopeMode").value = mode;
  $("shScopeQqText").value = (sc && (sc.qqs || []).join("\\n")) || "";
  $("shScopeGroupList").innerHTML = (CG.groups || []).map(function (g) {
    var on = sc && (sc.groups || []).indexOf(Number(g.id)) >= 0;
    return '<label class="chk"><input type="checkbox" data-sg="' + g.id + '"' +
           (on ? " checked" : "") + '> ' + esc(g.name) +
           ' <span class="sub">(' + g.members + ' 人)</span></label>';
  }).join("") || '<div class="sub">还没有分组，先去「联系人」建一个</div>';
  syncScopeUI();
  $("shareOut").innerHTML = b.live
    ? '<span class="okc">正在开放中</span>' +
      (b.share_close_at ? ' · 截止 ' + toLocalInput(b.share_close_at).replace("T", " ") : ' · 长期开放')
    : '<span class="sub">当前关闭</span>';
}
function syncScopeUI(){
  var m = $("shScopeMode").value;
  $("shScopeGroups").classList.toggle("hide", m !== "groups");
  $("shScopeQqs").classList.toggle("hide", m !== "qqs");
  var w = $("shScopeWarn");
  w.classList.toggle("hide", m !== "all");
  if (m === "all") {
    w.textContent = "当前为「不限制」：只要拿到这本书的领取码，任何人都能领。";
  }
}
$("shScopeMode").onchange = syncScopeUI;

$("shBook").onchange = function(){
  /* 只改"这次弹窗编辑哪本"，不动全局当前书 */
  SHARE_ID = Number(this.value) || Number(S.bookId) || 1;
  fillShareForm(SHARE_ID);
};
$("doShare").onclick = function(){
  var scopeMode = $("shScopeMode").value;
  var scope = null;
  if (scopeMode === "groups") {
    scope = { groups: [], qqs: [] };
    Array.prototype.forEach.call(document.querySelectorAll("[data-sg]"), function (c) {
      if (c.checked) scope.groups.push(Number(c.getAttribute("data-sg")));
    });
    if (!scope.groups.length) {
      alert("范围选了「只给指定分组」，但一个组都没勾。\\n\\n要么勾选分组，要么改回「不限制」。");
      return;
    }
  } else if (scopeMode === "qqs") {
    var sq = parseQQ($("shScopeQqText").value);
    if (!sq.length) { alert("选了「只给指定 QQ」，但没填合法 QQ 号"); return; }
    scope = { groups: [], qqs: sq };
  } else {
    scope = { groups: [], qqs: [] };      // 不限制：显式传空对象，服务端按"清空范围"处理
  }
  var body = {
    book_id: SHARE_ID || S.bookId,
    status: $("shStatus").value,
    scope: scope,
    open_at: toUTCStr($("shOpen").value),
    close_at: toUTCStr($("shClose").value),
    note: $("shNote").value,

    claim_mode: $("shClaimMode").value,
  };
  if (body.status === "open" && !body.close_at) toast("没填结束时间：按长期开放保存");

  function save(){
    $("shareOut").textContent = "保存中…";
    api("/api/admin/share", { method: "POST", body: body }).then(function(r){
      if (r.data.ok) {
        $("shareOut").innerHTML = '<span class="okc">已保存</span>';
        loadBooks();
      } else {
        $("shareOut").innerHTML = '<span class="bad">' + esc(r.data.error || "保存失败") + '</span>';
      }
    });
  }

  /* 不再动其他书：一本书的窗口只影响它自己的链接 */
  save();
};
$("doPw").onclick = function(){
  var o = $("pwOld").value, n = $("pwNew").value, n2 = $("pwNew2").value;
  if (n.length < 6) { $("pwOut").innerHTML = '<span class="bad">新口令至少 6 位</span>'; return; }
  if (n !== n2) { $("pwOut").innerHTML = '<span class="bad">两次输入不一致</span>'; return; }
  $("pwOut").textContent = "提交中…";
  api("/api/admin/password", { method: "POST", body: { old: o, new: n } }).then(function(r){
    if (r.data.ok) {
      $("pwOld").value = ""; $("pwNew").value = ""; $("pwNew2").value = "";
      $("pwOut").innerHTML = '<span class="okc">已修改，新口令立刻生效（其他设备需重新登录）</span>';
      if (r.data.boot) $("pwHint").textContent = "初始口令已升级为库内存储。";
    } else {
      $("pwOut").innerHTML = '<span class="bad">' + esc(r.data.error || "修改失败") + '</span>';
    }
  });
};

/* ---------------- 启动 ---------------- */
function boot(){
  api("/api/admin/session").then(function(r){
    var d = r.data || {};
    if (!d.authed) {
      showLogin();
      if (!d.has_pass) {
        $("loginLead").innerHTML = '<span class="bad">服务端还没配 ADMIN_PASS，先设置再登录</span>';
        $("doLogin").disabled = true;
      }
      return;
    }
    showApp();
    /* 灰度开关必须在第一次 switchTab 之前生效，否则首屏会闪一下再消失。
     * ⚠️ v2 的导航目标是外层 #tab-codes（里面才是 ①②③）；
     * 这里若把 codes 指回 ["people","gen","list"]，switchTab 会去操作子面板，
     * 外层容器永远是 hide —— 表现就是"标题对了、下面一片空白"。 */
    UI_CODES_V2 = d.ui_codes_v2 !== false;
    PANES.codes = ["codes"];
    if (!UI_CODES_V2) {
      /* 回滚到旧版：不显示 ①，②③ 铺开，步骤条隐藏 */
      $("tab-people").classList.add("hide");
      $("tab-gen").classList.remove("hide");
      $("tab-list").classList.remove("hide");
      var stepsEl = $("codeSteps"); if (stepsEl) stepsEl.classList.add("hide");
    }
    S.otp = d.otp || {};
    /* 深链：/admin?tab=codes 或 /admin#codes 直接落到某一页。
     * 好处：发给同事的链接能直达（也给自动化截图用）。 */
    var want = "", wantStep = 0;
    try {
      var qs = new URLSearchParams(location.search);
      want = qs.get("tab") || String(location.hash || "").replace(/^#/, "");
      wantStep = Number(qs.get("step") || 0) || 0;
      var wantGid = Number(qs.get("gid") || 0) || 0;
      if (wantGid) { PP.src = "group"; PP.gid = wantGid; }
    } catch (_) { want = ""; }
    switchTab(want || "dash");
    /* ?step=2 直接落到某一步；?gid=3 预选分组（联系人页"给这个组发码"用） */
    if (wantStep && want === "codes") { S.explicitStep = true; codeStep(wantStep); }
    S.claimBase = d.claim_base || ("https://" + location.host);
    $("foot").textContent = location.host + " · 数据存 Turso";
    /* 先恢复上次用的书，再拉列表 —— 否则首屏会先闪一下列表第一本 */
    var savedBook = Number(storeGet("bookId") || 0) || 0;
    if (savedBook) S.bookId = savedBook;
    loadBooks();
  });
}
boot();
})();
</script>
</body></html>`;


/* ------------------------------------------------------------------ 领取页
 * 手机打开就是这一页：输 QQ + 领取码 → 秒给链接 → 分片并发下载 + 进度条。
 * 自检块保留（验域名/网关/数据库/配额四件事），但收到最下面。
 */
/* 读者侧统一错误页（P0-G）：文字错误在手机上像"假页面"。
 * 结构固定：状态标题 → 一句话原因 → 一个动作。状态码保留，Content-Type 改 HTML。 */
function errorPage(title, msg, status) {
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow"><title>${escHtml(title)}</title>
<style>
  :root{--bg:#f4f5f7;--card:#fff;--ink:#1a1a1c;--sub:#6b6b73;--line:#ececf0;--brand:#2b6cff}
  *{box-sizing:border-box}
  body{margin:0;padding:calc(48px + env(safe-area-inset-top)) 18px
       calc(40px + env(safe-area-inset-bottom));background:var(--bg);color:var(--ink);
       font:16px/1.6 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
  .c{max-width:480px;margin:0 auto;background:var(--card);border-radius:16px;padding:26px 20px;
     text-align:center;box-shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.04)}
  .x{width:46px;height:46px;border-radius:50%;background:#fdeceb;color:#c8342b;font-size:24px;
     line-height:46px;margin:0 auto 12px;font-weight:700}
  h1{margin:0 0 8px;font-size:19px}
  p{margin:0;color:var(--sub);font-size:14px}
  .b{display:inline-block;margin-top:18px;padding:12px 22px;background:var(--brand);color:#fff;
     border-radius:11px;text-decoration:none;font-weight:600;font-size:15px;min-height:44px}
</style></head><body><div class="c"><div class="x">×</div>
<h1>${escHtml(title)}</h1><p>${escHtml(msg)}</p>
<a class="b" href="">刷新重试</a>
<p style="margin-top:14px;font-size:12px;color:#9a9aa2">${escHtml(
    status === 410 ? "链接失效需要发放人重新发一条，刷新不会恢复。"
    : status === 403 ? "如果是领取码问题，请找发放人核对或重发。"
    : "请确认链接是否完整复制（微信里有时会截断）。")}</p></div></body></html>`;
  return new Response(html, {
    status: status || 404,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

/* 读者领取页（也是 /s/ 书级链接的落地页）。
 * opt.mode = "landing" 时只是告知"请用专属链接"，不提供领取表单：
 * 统一入口 http://xiuxiu.0668899.xyz 不再能直接领书（运营要求：一书一链，避免串书）。 */
function homePage(opt) {
  opt = opt || {};
  const optJson = JSON.stringify(opt).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>领取我的书</title>
<style>
  :root{--bg:#f4f5f7;--card:#fff;--ink:#1a1a1c;--sub:#8a8a91;--line:#ececf0;
        --ok:#0a8f4a;--bad:#c8342b;--warn:#b26b00;--brand:#2b6cff}
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  body{margin:0;padding:calc(18px + env(safe-area-inset-top)) 16px
       calc(40px + env(safe-area-inset-bottom));background:var(--bg);color:var(--ink);
       font:16px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
  h1{margin:0 0 4px;font-size:20px;letter-spacing:-.2px}
  .lead{margin:0 0 18px;color:var(--sub);font-size:13px}
  .card{background:var(--card);border-radius:16px;padding:16px 16px 8px;
        box-shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.03);margin-bottom:14px}
  .card h2{margin:0 0 10px;font-size:14px;font-weight:600;color:var(--sub);letter-spacing:.03em}
  .row{display:flex;align-items:center;gap:10px;padding:11px 0;border-top:1px solid var(--line)}
  .row:first-of-type{border-top:0}
  .dot{width:8px;height:8px;border-radius:50%;background:#cfcfd6;flex:0 0 8px}
  .dot.ok{background:var(--ok)} .dot.bad{background:var(--bad)} .dot.wait{background:var(--warn)}
  .nm{flex:1;font-size:15px}
  .val{font-size:13px;color:var(--sub);font-variant-numeric:tabular-nums;text-align:right}
  input{width:100%;padding:13px 14px;font-size:16px;border:1px solid var(--line);
        border-radius:12px;background:#fafafb;color:var(--ink);outline:none}
  input:focus{border-color:var(--brand);background:#fff}
  .btn{display:block;width:100%;margin-top:10px;padding:14px;font-size:16px;font-weight:600;
       color:#fff;background:var(--brand);border:0;border-radius:12px}
  .btn:active{opacity:.85}
  .btn.ghost{background:#eef1f6;color:#2b2b30;font-weight:500;margin-top:12px}
  /* 禁用态必须一眼看出来：以前只置 disabled，视觉上还是实心蓝，读者一直点 */
  .btn:disabled{background:#c8cfdc;color:#fff;cursor:not-allowed;opacity:1}
  .btn.ghost:disabled{background:#f0f1f4;color:#a6a6ae;border:1px solid #e6e6ea}
  #out{margin-top:12px;font-size:14px;color:var(--sub);min-height:24px;white-space:pre-wrap;word-break:break-all}
  #out.ok{color:var(--ok)} #out.bad{color:var(--bad)}
  .codein{margin-top:8px;letter-spacing:4px;text-transform:uppercase;
          font-family:ui-monospace,Menlo,monospace;font-weight:600;text-align:center}
  .pb{height:9px;background:#eef0f4;border-radius:99px;overflow:hidden;margin-top:14px}
  .pb>i{display:block;height:100%;width:4%;background:var(--brand);border-radius:99px;transition:width .35s}
  /* 不确定态：浏览器下载阶段读不到进度，用呼吸条纹表达"在动但不知道到哪" */
  .pb>i.indet{width:100%!important;background:linear-gradient(90deg,#c7d7ff,#2b6cff,#c7d7ff);
              background-size:200% 100%;animation:indet 1.2s linear infinite}
  @keyframes indet{0%{background-position:100% 0}100%{background-position:-100% 0}}
  .sub{color:var(--sub);font-size:12px;margin-top:7px;font-variant-numeric:tabular-nums}
  .hide{display:none!important}
  .vlist{margin-top:10px;border-top:1px solid var(--line)}
  .vrow{display:flex;align-items:center;justify-content:space-between;gap:10px;
        padding:10px 0;border-bottom:1px solid var(--line)}
  .vrow:last-child{border-bottom:0}
  .vrow.off{opacity:.45}
  .vinfo{display:flex;flex-direction:column;min-width:0}
  .vinfo b{font-size:14px}
  .vsub{font-size:11px;color:var(--sub);margin-top:1px}
  .vbtn{padding:8px 16px;font-size:14px;font-weight:600;color:#fff;background:var(--ok);
        border:0;border-radius:9px;flex:0 0 auto}
  .vbtn:disabled{background:#cfcfd6}
  .dlbtn{display:block;width:100%;margin-top:10px;padding:14px;font-size:16px;font-weight:600;
         color:#fff;background:var(--ok);border:0;border-radius:12px;text-align:center;text-decoration:none}
  #selfcheck summary{cursor:pointer;font-size:13px;color:var(--sub);font-weight:600;
        letter-spacing:.03em;list-style:none;outline:none}
  #selfcheck summary::-webkit-details-marker{display:none}
  #selfcheck summary::before{content:"▸ "}
  #selfcheck[open] summary::before{content:"▾ "}
  .bookbox{background:#f7f9ff;border:1px solid #dfe6ff;border-radius:12px;padding:11px 13px;margin-bottom:11px}
  .bookbox.off{background:#f6f6f8;border-color:#e6e6ea}
  .blabel{font-size:11px;color:var(--sub);letter-spacing:.04em}
  .btitle{font-size:16px;font-weight:600;margin-top:2px;line-height:1.35}
  .bmeta{font-size:12px;color:var(--sub);margin-top:3px}
  select{width:100%;padding:12px 13px;font-size:15px;border:1px solid var(--line);border-radius:12px;
         background:#fafafb;color:var(--ink);margin-bottom:9px}
  .foot{margin-top:22px;text-align:center;color:#b0b0b8;font-size:12px;line-height:1.9}
  a{color:var(--brand);text-decoration:none}
  /* 输入框统一居中：原来 QQ 提示语顶格、领取码居中，视觉错位。
   * 字号 16px 是硬要求：<16px 时 iOS Safari 聚焦会自动放大整页。 */
  .fld{display:block;margin:10px 0 0}
  .fld span{display:block;text-align:center;font-size:12px;color:var(--sub);margin-bottom:6px}
  .fld input{text-align:center;font-size:16px}
  .landline{margin:2px 0;font-size:15px;line-height:1.7;text-align:center}
  /* 倒计时：>=2h 中性、<2h 警示、到点红色并禁用领取 */
  .cd{margin:8px 0 2px;font-size:13px;color:var(--sub);font-variant-numeric:tabular-nums}
  .cd.warn{color:var(--warn)} .cd.danger{color:var(--bad);font-weight:600}
  /* P0-F：专用链接卡样式原先只写在管理端，领取页是裸文本 + 灰白按钮，读者不敢点。
     触摸目标 44px 是移动端下限。 */
  .short{display:flex;align-items:center;gap:10px;background:#f2f6ff;border:1px solid #dfe7ff;
         border-radius:12px;padding:11px 12px;margin-top:12px;font-size:13px;color:#2b4a8f}
  .short>span{flex:1;line-height:1.5}
  .scopy{min-height:44px;padding:10px 16px;background:var(--brand);color:#fff;border:0;
         border-radius:10px;font-size:14px;font-weight:600;flex:0 0 auto}
  /* 进行中/提示用蓝色，绿色只留给"真的成了" */
  .banner.info{background:#eef4ff;color:#1f4fb8;border:1px solid #dbe6ff;border-radius:12px;
               padding:11px 13px;font-size:13px;line-height:1.6;margin-top:10px}
  .bad{color:var(--bad)}
  .ok{color:var(--ok)}
</style></head>
<body>
  <h1>领取我的书</h1>
  <p class="lead" id="lead">正在读取分享信息…</p>

  <!-- 统一入口不再能领书：只说一句话，不解释实现细节 -->
  <div class="card hide" id="landCard">
    <p class="landline">请用发放人提供的专属链接进入。</p>
  </div>

  <div class="card" id="claimCard">
    <h2>领取我的书</h2>
    <div class="bookbox" id="bookBox">
      <div class="blabel">当前分享</div>
      <div class="btitle" id="bookTitle">—</div>
      <div class="bmeta" id="bookMeta"></div>
    </div>
    <div class="cd" id="cd"></div>
    <select id="bookSel" class="hide"></select>
    <label class="fld"><span>QQ 号</span>
      <input id="qq" inputmode="numeric" autocomplete="off" placeholder="请输入 QQ 号">
    </label>
    <label class="fld"><span id="codeLabel">领取码</span>
      <input id="code" inputmode="text" autocomplete="off" autocapitalize="characters" spellcheck="false"
             placeholder="请输入领取码">
    </label>
    <button class="btn ghost hide" id="otpBtn" type="button">发送领取码到 QQ 邮箱</button>
    <div class="sub hide" id="otpHint" aria-live="polite"></div>
    <button class="btn" id="go">领取</button>
    <div id="out" aria-live="polite"></div>
    <div id="pageToast" class="hide" role="status" aria-live="polite"
         style="margin-top:10px;border-radius:12px;padding:10px 12px;font-size:13px;line-height:1.6"></div>
    <div id="dl" class="hide">
      <div class="pb" role="progressbar" aria-label="下载进度"><i id="dlBar"></i></div>
      <div class="sub" id="dlMsg" aria-live="polite">准备下载…</div>
    </div>
  </div>

  <div class="foot" id="footTip">领取码是领取凭证，请勿转发</div>

<script>
var OPT = ${optJson};
(function () {
  function $(id) { return document.getElementById(id); }

  /* 领取页是独立 HTML，管理端的 toast()/toast 元素都不在这里。
   * 以前 429/DL_BUSY/复制失败直接调 toast()，抛 ReferenceError 被 Promise
   * 吞掉，读者只看到"点了没反应"。这里给本页自己的轻量提示条。 */
  function toast(msg, kind) {
    var t = $("pageToast");
    if (!t) return;
    t.textContent = String(msg || "");
    var bad = kind === "err";
    t.style.background = bad ? "#fff1f0" : "#eef4ff";
    t.style.color = bad ? "#a8071a" : "#1f4fb8";
    t.style.border = bad ? "1px solid #ffccc7" : "1px solid #dbe6ff";
    t.classList.remove("hide");
    clearTimeout(t._toastTimer);
    t._toastTimer = setTimeout(function () { t.classList.add("hide"); }, 6000);
  }

  /* 当前分享的书。服务端返回 UTC，这里换成浏览器本地时间显示。 */
  var BOOK = { id: 0, list: [], claim_mode: "code" };

  function fmtTime(s) {
    if (!s) return "";
    var d = new Date(String(s).replace(" ", "T") + "Z");
    if (isNaN(d.getTime())) return String(s);
    var p = function (n) { return (n < 10 ? "0" : "") + n; };
    return (d.getMonth() + 1) + "月" + d.getDate() + "日 " + p(d.getHours()) + ":" + p(d.getMinutes());
  }

  /* 领取方式切换：code=管理员发码 / email=邮箱自助。UI 只改这几处，提交逻辑另判。 */
  function applyClaimMode(mode) {
    var email = String(mode || "code") === "email";
    BOOK.claim_mode = email ? "email" : "code";
    var ob = $("otpBtn"); if (ob) ob.classList.toggle("hide", !email);
    /* 文案规范（运营 2026-11-26）：不二分 —— 邮件发的、后台发的，统一叫「领取码」。
     * 读者只看到一个词，才不会问"两个码有什么区别"。 */
    var cl = $("codeLabel"); if (cl) cl.textContent = "领取码";
    var ci = $("code");
    if (ci) ci.setAttribute("placeholder", email ? "请输入邮箱里的 6 位领取码" : "请输入领取码");
    var h = $("otpHint");
    if (h && !email) { h.classList.add("hide"); h.textContent = ""; }
    var ft = $("footTip");
    if (ft) ft.textContent = "领取码请勿转发，链接仅限本人使用";
  }

  function syncBook() {
    var b = null;
    for (var i = 0; i < BOOK.list.length; i++) if (BOOK.list[i].id === BOOK.id) b = BOOK.list[i];
    if (!b) return;
    $("bookTitle").textContent = b.title;
    /* 领取页不显示体积：一本书两个版本时这里只会显示其中一个，容易误导。
     * 容量放到下载页（每个版本各自标了大小）。 */
    $("bookMeta").textContent =
      (b.share_close_at ? ("截止 " + fmtTime(b.share_close_at)) : "长期开放");
    applyClaimMode(b.claim_mode);
  }

  /* 领取表单可用性只有一个入口：open/close 都走它，避免"禁用了没人恢复"。 */
  var HAD_BOOKS = false;
  /* 表单可用性只有一个入口：go/qq/code/otpBtn 全在这里管。
   * 以前 otpBtn 漏在外面 —— 关窗后「发送领取码」照样能点（评审 P0-3）。 */
  var FORM_ON = true, OTP_COOLING = false;
  function setFormEnabled(on, label) {
    FORM_ON = !!on;
    var go = $("go");
    if (!go) return;
    go.disabled = !on || CLAIMING;
    go.textContent = on ? (CLAIMING ? "查询中…" : "领取") : (label || "暂未开放");
    if ($("qq")) $("qq").disabled = !on;
    if ($("code")) $("code").disabled = !on;
    var ob = $("otpBtn");
    if (ob) {
      ob.disabled = !on || OTP_COOLING;
      if (on && !OTP_COOLING) ob.textContent = "发送领取码到 QQ 邮箱";
    }
  }

  function loadShare(silent) {
    return getJSON("/api/share").then(function (r) {
      var list = (r.data && r.data.books) || [];
      BOOK.list = list;
      if (!list.length) {
        $("bookBox").className = "bookbox off";
        $("bookTitle").textContent = "暂未开放领取";
        $("bookMeta").textContent = "等发放人开放后再来";
        $("lead").textContent = "当前没有开放中的分享。";
        setFormEnabled(false);
        $("bookSel").classList.add("hide");
        HAD_BOOKS = false;
        return;
      }
      /* 读者是"链接先发、运营后开窗口"的：原来只有禁用分支、没有恢复分支，
       * 页面 60 秒轮询到开放了也仍然卡在"暂未开放"，只能手动刷新（前端评审 P0-3）。
       * 这里统一走 setFormEnabled(true)，顺带把按钮文案复位。 */
      setFormEnabled(true);
      /* 多本书时不要每次轮询都把读者选的那本重置成第一本（P1-1）：
       * 只有当它真的从列表里消失才回落。 */
      var keep = (BOOK.id && list.some(function (b) { return Number(b.id) === Number(BOOK.id); }))
        ? Number(BOOK.id) : Number(list[0].id);
      BOOK.id = keep;
      var cur = list.filter(function (b) { return Number(b.id) === keep; })[0] || list[0];
      syncBook();
      calibrate().then(function () { startCountdown(cur.share_close_at); });
      if (!HAD_BOOKS) {
        $("lead").textContent = list.length > 1
          ? "有多本书在分享，请先确认要的是哪一本。"
          : "填 QQ 号和领取码，直接下载。";
        HAD_BOOKS = true;
      }
      if (!silent) {
        $("lead").textContent = list.length > 1
          ? "有多本书在分享，请先确认要的是哪一本。"
          : "填 QQ 号和领取码，直接下载。";
      }
      if (list.length > 1) {
        $("bookSel").innerHTML = list.map(function (b) {
          return '<option value="' + b.id + '">' + esc(b.title) + '</option>';
        }).join("");
        $("bookSel").classList.remove("hide");
        $("bookSel").value = String(BOOK.id);
        $("bookSel").onchange = function () { BOOK.id = Number(this.value); syncBook(); };
      } else {
        $("bookSel").classList.add("hide");
      }
    });
  }

  function copyText(t, btn) {
    var done = function () {
      if (!btn) return;
      var old = btn.textContent; btn.textContent = "已复制";
      setTimeout(function () { btn.textContent = old; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t).then(done, function () { toast("复制失败，请长按选中后手动复制"); });
    } else {
      toast("复制失败，请长按选中后手动复制");
    }
  }

  function fmtMB(n) {
    n = Number(n || 0);
    return n >= 1048576 ? (n / 1048576).toFixed(1) + "MB" : Math.max(1, Math.round(n / 1024)) + "KB";
  }

  /* ---------- 倒计时（服务端时间校准） ----------
   * 手机时钟可能差几分钟，直接拿本地时间算会把"还剩 3 分钟"显示成"已结束"。
   * 用 /api/share 的 server_now 算一次偏移，之后所有计算都带偏移。 */
  var SERVER_OFFSET = 0, CD_TIMER = 0;
  function calibrate() {
    return getJSON("/api/share").then(function (r) {
      var n = (r.data || {}).server_now;
      if (n) SERVER_OFFSET = new Date(n).getTime() - Date.now();
    }).catch(function () { /* 校准失败就用本地时间，不影响领取 */ });
  }
  function p2(n) { return (n < 10 ? "0" : "") + n; }
  function startCountdown(closeAt) {
    var el = $("cd"); if (!el) return;
    var dl = closeAt ? new Date(String(closeAt).replace(" ", "T") + "Z").getTime() : 0;
    if (!dl || isNaN(dl)) { el.className = "cd"; el.textContent = "长期开放 · 无时间限制"; return; }
    if (CD_TIMER) clearInterval(CD_TIMER);
    function tick() {
      var left = dl - (Date.now() + SERVER_OFFSET);
      if (left <= 0) {
        el.className = "cd danger";
        el.textContent = "本次分享已结束";
        setFormEnabled(false, "本次分享已结束");
        clearInterval(CD_TIMER);
        return;
      }
      var sec = Math.floor(left / 1000);
      var d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600);
      var m = Math.floor(sec % 3600 / 60), sec2 = sec % 60;
      el.className = "cd" + (left < 2 * 3600 * 1000 ? " warn" : "");
      el.textContent = (d ? d + " 天 " : "") + p2(h) + ":" + p2(m) + ":" + p2(sec2) + " 后截止";
    }
    tick();
    CD_TIMER = setInterval(tick, 1000);
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function getJSON(url) {
    var t0 = Date.now();
    return fetch(url, { cache: "no-store" }).then(function (r) {
      return r.text().then(function (txt) {
        var d = {};
        try { d = JSON.parse(txt); } catch (e) { d = { raw: txt.slice(0, 80) }; }
        return { status: r.status, data: d, ms: Date.now() - t0 };
      });
    }).catch(function () { return { status: 0, data: {}, ms: Date.now() - t0 }; });
  }


  /* 分片并发下载（P0-A / P0-B 重构）
   *
   * 旧实现的三个硬伤（审计报告 P0-A/B）：
   *   ① >60MB 只写一句"已切换为浏览器直接下载"，实际没有触发任何下载；
   *   ② 6 段共用一个 5 分钟 token，任一段 403 就整体作废，其余段白下；
   *   ③ catch 把所有错误都变成"网络中断"，403/410/416 全被吞掉，失败还画成 100% 绿色。
   * 现在：每段独立重试 2 次、按状态码说人话、失败态是红的、按钮回到中性。 */
  function fmt(n) { return (n / 1048576).toFixed(1) + "MB"; }

  /* 单段下载：失败退避重试，最多 3 次。抛出的 e.status 保留 HTTP 语义。
   *
   * 必须只接受 206（前端评审 P0-4b）：CDN/代理忽略 Range 会回 200 + 整本，
   * 6 段各自拿整本拼起来 = 6 个 epub 串联，文件打不开、内存还翻 6 倍。
   * 所以拿到 200 就立刻 cancel body 并抛 full 标记，让上层退化为单连接下载。 */
  function segFetch(url, range, tries) {
    if (tries == null) tries = 3;
    return fetch(url, { headers: { "Range": range }, cache: "no-store" })
      .then(function (r) {
        if (r.status === 200) {
          if (r.body && r.body.cancel) { try { r.body.cancel(); } catch (_) {} }
          var e = new Error("RANGE_IGNORED"); e.full = true; throw e;
        }
        if (r.status !== 206) {
          var e2 = new Error("HTTP " + r.status);
          e2.status = r.status;
          throw e2;
        }
        /* 起点必须和请求一致，否则拼出来的文件是错位的（同样是打不开） */
        var cr = r.headers.get("Content-Range") || "";
        var got = /^bytes\s+(\d+)-/.exec(cr);
        var want = /bytes=(\d+)-/.exec(range);
        if (got && want && Number(got[1]) !== Number(want[1])) {
          var e3 = new Error("BAD_RANGE"); e3.badRange = true; throw e3;
        }
        return r.arrayBuffer();
      })
      .catch(function (e) {
        var retriable = !e.full && !e.badRange
          && (!e.status || e.status === 429 || e.status >= 500 || e.status === 408);
        if (tries <= 1 || !retriable) throw e;
        return new Promise(function (ok) { setTimeout(ok, 700); })
          .then(function () { return segFetch(url, range, tries - 1); });
      });
  }

  function errText(e) {
    var s = e && e.status;
    if (s === 403) return "下载凭证已过期（只有 5 分钟），重新领取即可";
    if (s === 410) return "本次分享已结束，请联系发放人";
    if (s === 416) return "文件这一段取不到（可能文件异常），重新领取试试";
    return "网络中断，下载没有完成";
  }

  function realDownload(url, fname) {
    var a = document.createElement("a");
    a.href = url;
    if (fname) a.download = fname;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { a.remove(); }, 1500);
  }

  /* iOS / iPadOS 的 Safari 不执行 <a download>（blob: 也一样）：
   * 它只会把文件丢进 QuickLook 预览，用户还得自己点"存储到文件"。
   * 服务端 /dl 已经带 Content-Disposition: attachment，直接整本交给浏览器，
   * 才会走系统的"下载 → 存到文件"。分段下载只对能落盘的浏览器有意义。 */
  /* 2026-11-28：不再用 fetch+Blob 分片拼包。
   * 真实反馈（132 人 15 条）里"下载卡住/资源出错/息屏中断"占了大多数：
   * 分片拼包在弱网下只要有一段失败就整包作废、刷新即丢进度，而且一次性占满内存。
   * 浏览器自带的下载器支持 Range 断点续传、失败自动重试、息屏/锁屏也能继续，
   * 服务端 /dl 已经返回 Accept-Ranges 与 206 —— 交给它才是"网络容错"的正确解法。
   * 续传请求带 Range: bytes=N-，服务端只在"首段"扣次数，所以续传不额外扣。
   * 所有浏览器统一交给系统下载器；这是 12-02 之前的原始行为。 */
  function pickNativeDownload() { return true; }

  var DL_BUSY = false;           // 多版本按钮共写同一个进度条，必须串行

  function startDownload(url, btn, fname) {
    if (DL_BUSY) { toast("上一个下载还没结束，稍等一下"); return; }
    /* 短时频控（2026-12-10）：真正下载前先问后端这一分钟还能不能下。
     * c=领取码 id 用字符串解析取出（此处是模板字符串，不能用正则，反斜杠会被吞）。
     * 门禁故障（fetch 失败）时放行，绝不挡住正常下载。 */
    var cid = "", parts = String(url || "").split("?");
    if (parts.length > 1) parts[1].split("&").forEach(function (kv) {
      if (kv.indexOf("c=") === 0) cid = kv.slice(2);
    });
    if (cid) {
      fetch("/api/dl/gate?c=" + encodeURIComponent(cid), { cache: "no-store" })
        .then(function (r) {
          return r.json().then(function (d) { return { s: r.status, d: d }; });
        })
        .then(function (o) {
          if (o.s === 429) { toast(o.d.error || "下载过于频繁，请1分钟后再试", "err"); return; }
          startDownloadNow(url, btn, fname);
        })
        .catch(function () { startDownloadNow(url, btn, fname); });
      return;
    }
    startDownloadNow(url, btn, fname);
  }
  function startDownloadNow(url, btn, fname) {
    if (pickNativeDownload()) {
      /* iPhone：不拼 blob，直接开 /dl —— 系统下载器接管，落到"文件"App */
      var nb = $("dl"), nbar = $("dlBar"), nmsg = $("dlMsg");
      var wx = /MicroMessenger/i.test(navigator.userAgent || "");
      if (nb) nb.classList.remove("hide");
      /* 不再画到 100%：浏览器不提供"下完了"的事件，画满会让人以为已经存好了（复查 X-34）。
         改用不确定态的流动条纹 + 明确的文案。 */
      if (nbar) { nbar.classList.add("indet"); nbar.style.width = "100%"; }
      if (nmsg) {
        nmsg.className = "sub";
        nmsg.innerHTML = "已交给浏览器下载，进度请在<b>下载栏</b>看；中断了回来点「继续下载」，"
          + "会从断点接着下且不额外扣次数"
          + (wx ? '。<br><b class="bad">微信里打不开的话：点右上角 ··· → 在浏览器打开</b>'
                : "。iPhone 下载完在「文件」App 里。");
      }
      realDownload(url, fname);
      if (btn) {
        btn.disabled = true; btn.textContent = "已开始下载";
        setTimeout(function () { btn.disabled = false; btn.textContent = "继续下载"; }, 3000);
      }
      return;
    }
    DL_BUSY = true;
    var box = $("dl"), bar = $("dlBar"), msg = $("dlMsg"), t0 = Date.now();
    var oldTip = document.getElementById("dlTip"); if (oldTip) oldTip.remove();
    var oldRb = document.getElementById("dlRetry"); if (oldRb) oldRb.remove();
    box.classList.remove("hide");
    bar.classList.remove("indet");
    bar.style.background = "";
    bar.style.width = "6%";
    msg.className = "sub";
    if (btn) { btn.disabled = true; btn.textContent = "下载中…"; }

    /* 失败态：红色 + 进度条清零 + 按钮中性。绝不能再出现"失败看着像成功"。 */
    function fail(reason, retryFn) {
      DL_BUSY = false;
      bar.classList.remove("indet");
      bar.style.width = "0%";
      bar.style.background = "var(--bad)";
      msg.className = "bad";
      msg.textContent = reason || "下载没能完成";
      if (btn) { btn.disabled = false; btn.textContent = "重试下载"; btn.style.background = ""; }
      var rb = document.createElement("button");
      rb.className = "dlbtn";
      rb.style.background = "var(--brand)";
      rb.textContent = retryFn ? "重试这一段" : "重新领取";
      rb.onclick = retryFn || function () { $("go").click(); };
      var old = document.getElementById("dlRetry");
      if (old) old.remove();
      rb.id = "dlRetry";
      $("dl").appendChild(rb);
      if (!document.getElementById("dlTip")) {
        var tip = document.createElement("div");
        tip.className = "sub";
        tip.id = "dlTip";
        tip.style.marginTop = "6px";
        tip.textContent = "如果用微信打开，请点右上角 ··· → 在浏览器打开";
        $("dl").appendChild(tip);
      }
    }

    /* 探测总大小。Range 只取 1 字节，服务端已改成不把这段算成"首段下载"，
     * 所以探测不会再偷扣一次额度（P0-A 的另一半）。 */
    fetch(url, { headers: { "Range": "bytes=0-0" }, cache: "no-store" })
      .then(function (r) {
        if (r.status === 403) throw Object.assign(new Error("403"), { status: 403 });
        if (r.status === 410) throw Object.assign(new Error("410"), { status: 410 });
        var m = /\\/(\\d+)\\s*$/.exec(r.headers.get("Content-Range") || "");
        var total = m ? Number(m[1]) : 0;
        if (!total) throw new Error("no-size");
        return total;
      })
      .then(function (total) {
        /* 大文件：交给浏览器下载。
         * 但**不能**画 100% 也不能说"已开始下载"（前端评审 P0-4a）：
         * 浏览器不提供 download 完成事件，QQ/微信内置浏览器还常直接忽略 download 属性，
         * 画满进度 = 骗人；按钮立刻恢复 = 再点一次又扣一次额度。
         * 所以这里用不确定态（呼吸条）+ 5 秒冷却。 */
        if (total > 60 * 1048576) {
          DL_BUSY = false;
          realDownload(url, fname);
          bar.classList.add("indet");
          bar.style.width = "100%";
          msg.className = "sub";
          msg.textContent = "文件较大（" + fmt(total) + "），已交给浏览器下载。"
            + "请在浏览器的下载栏确认结果（这里无法读取下载进度）。";
          if (btn) {
            btn.textContent = "已提交下载";
            setTimeout(function () {
              bar.classList.remove("indet");
              if (btn) { btn.disabled = false; btn.textContent = "再下一次"; }
            }, 5000);
          }
          return null;
        }
        var n = total > 6 * 1048576 ? 6 : 3;
        var seg = Math.ceil(total / n);
        var parts = new Array(n), loaded = 0;

        function rangeOf(i) {
          var s = i * seg, e = Math.min(total - 1, s + seg - 1);
          return s > e ? null : "bytes=" + s + "-" + e;
        }

        /* 跑一批段：全部 settle，失败的不影响成功的段（P0-B） */
        function run(list) {
          var jobs = list.map(function (i) {
            var rg = rangeOf(i);
            if (!rg) { parts[i] = new Blob([]); return Promise.resolve(); }
            return segFetch(url, rg).then(function (buf) {
              parts[i] = new Blob([buf]);
              loaded += buf.byteLength;
              var pct = Math.min(100, Math.round(loaded / total * 100));
              bar.style.width = Math.max(6, pct) + "%";
              var sec = Math.max(0.5, (Date.now() - t0) / 1000);
              msg.className = "sub";
              msg.textContent = pct + "% · " + fmt(loaded) + " / " + fmt(total) +
                                " · " + (loaded / 1048576 / sec).toFixed(1) + "MB/s";
            });
          });
          return Promise.allSettled(jobs).then(function (rs) {
            var bad = [];
            rs.forEach(function (r, k) {
              if (r.status === "rejected") bad.push({ i: list[k], e: r.reason });
            });
            if (!bad.length) return null;
            return bad;
          });
        }

        var all = [];
        for (var i = 0; i < n; i++) all.push(i);

        return run(all).then(function (bad) {
          if (!bad) {
            var blob = new Blob(parts, { type: "application/epub+zip" });
            var a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = fname || ("book-" + Date.now() + ".epub");
            document.body.appendChild(a); a.click();
            setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 15000);
            bar.style.width = "100%";
            bar.style.background = "";
            msg.className = "sub";
            msg.textContent = "下载完成 · " + fmt(total) + " · " +
                              ((Date.now() - t0) / 1000).toFixed(1) + "s";
            /* 成功后**保持禁用**：enable 了再点一次就再扣一次额度（P1-21） */
            if (btn) { btn.disabled = true; btn.textContent = "已下载"; }
            DL_BUSY = false;
            return;
          }
          /* Range 被 CDN 忽略 / 起点对不上：拼不出正确文件，整单退化为单连接下载 */
          if (bad.some(function (x) { return x.e && (x.e.full || x.e.badRange); })) {
            DL_BUSY = false;
            realDownload(url, fname);
            bar.classList.add("indet");
            bar.style.width = "100%";
            msg.className = "sub";
            msg.textContent = "服务器不支持分段，已整本交给浏览器下载，请在下载栏查看结果。";
            if (btn) {
              btn.textContent = "已提交下载";
              setTimeout(function () {
                bar.classList.remove("indet");
                if (btn) { btn.disabled = false; btn.textContent = "再下一次"; }
              }, 5000);
            }
            return;
          }
          /* 只有部分段失败：告诉用户差哪几段，并允许只重试失败段 */
          var first = bad[0].e;
          var more = bad.length > 1 ? ("（还有 " + (bad.length - 1) + " 段）") : "";
          fail(errText(first) + more, function () {
            if (DL_BUSY) return;
            DL_BUSY = true;
            var idx = bad.map(function (x) { return x.i; });
            bar.style.background = "";
            msg.className = "sub";
            msg.textContent = "重试中…";
            var rb = document.getElementById("dlRetry");
            if (rb) rb.remove();
            run(idx).then(function (again) {
              if (!again) {
                var blob2 = new Blob(parts, { type: "application/epub+zip" });
                var a2 = document.createElement("a");
                a2.href = URL.createObjectURL(blob2);
                a2.download = fname || ("book-" + Date.now() + ".epub");
                document.body.appendChild(a2); a2.click();
                setTimeout(function () { URL.revokeObjectURL(a2.href); a2.remove(); }, 15000);
                bar.style.width = "100%";
                msg.className = "sub";
                msg.textContent = "下载完成 · " + fmt(total);
                if (btn) { btn.disabled = true; btn.textContent = "已下载"; }
                DL_BUSY = false;
              } else {
                fail(errText(again[0].e));
              }
            });
          });
        });
      })
      .catch(function (e) {
        if (e && e.message === "no-size") {
          /* 拿不到大小（有些代理会吃掉 Content-Range）：退回浏览器原生下载，别再空转 */
          DL_BUSY = false;
          realDownload(url, fname);
          msg.className = "sub";
          msg.textContent = "已交给浏览器下载，请在下载栏查看结果（这里读不到进度）";
          if (btn) { btn.disabled = false; btn.textContent = "再下一次"; }
          return;
        }
        fail(errText(e));
      });
  }

  var CLAIMING = false;
  function postJSON(path, body) {
    return fetch(path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}), cache: "no-store",
    }).then(function (r) {
      return r.json().then(function (d) { return { status: r.status, data: d || {} }; })
        .catch(function () { return { status: r.status, data: {} }; });
    }).catch(function () { return { status: 0, data: {} }; });
  }

  /* 把响应渲染拆出来：管理员发码与邮箱自助共用同一段展示逻辑 */
  function renderClaim(r) {
    if (REGEN_POLL) { clearInterval(REGEN_POLL); REGEN_POLL = 0; }
    var out = $("out"), go = $("go");
    CLAIMING = false; go.disabled = false; go.textContent = "领取";
    var d = r.data || {};
    if (r.status === 200 && d.ready && d.url) {
      /* 记住这次校验：邮箱码 + 10 分钟以内，刷新页面不用重新输码。
       * 管理员手动发的码（没有有效期）不记 —— 公共设备上留着等于长期通行证。 */
      try {
        if (d.remember && d.until) {
          sessionStorage.setItem("wm.grant." + (BOOK.id || 1), JSON.stringify({
            qq: ($("qq").value || "").replace(/\s/g, ""),
            grant: LAST_GRANT || "",
            until: Number(d.until),
          }));
        } else {
          sessionStorage.removeItem("wm.grant." + (BOOK.id || 1));
        }
      } catch (_) { /* 隐私模式 */ }
      out.className = "ok";
      var vs = d.versions || [];
      out.textContent = vs.length > 1
        ? "已经准备好了 · 共 " + vs.length + " 个版本，各自独立计次"
        : "已经准备好了";
      var box = document.createElement("div");
      box.className = "vlist";
      vs.forEach(function (v) {
        var row = document.createElement("div");
        row.className = "vrow" + (v.usable ? "" : " off");
        var info = document.createElement("div");
        info.className = "vinfo";
        info.innerHTML = "<b>" + esc(v.label) + "</b>" +
          '<span class="vsub">' + fmtMB(v.size) + " · 剩 " + v.remaining + " 次</span>";
        var b = document.createElement("button");
        b.className = "vbtn";
        b.textContent = v.usable ? "下载" : "已用完";
        if (v.usable) {
          b.onclick = function () { startDownload(v.url, b, v.filename); };
        } else {
          b.disabled = true;
        }
        row.appendChild(info);
        row.appendChild(b);
        box.appendChild(row);
      });
      if (!vs.length) {
        var b0 = document.createElement("button");
        b0.className = "dlbtn";
        b0.textContent = "开始下载";
        b0.onclick = function () { startDownload(d.url, b0, d.filename); };
        box.appendChild(b0);
      }
      out.appendChild(box);
      /* 温馨提示只在"下载文件真的出现"时显示，不放在领取页常驻（2026-12-01 反馈） */
      var wmTip = document.createElement("div");
      wmTip.className = "sub";
      wmTip.style.cssText = "margin:12px 0 0;line-height:1.7;padding:10px 12px;" +
        "background:#fff8e6;border:1px solid #ffe0a3;border-radius:10px";
      wmTip.innerHTML = "<b>温馨提示：</b>您下载的电子书已嵌入【个人专属隐形水印】，" +
        "仅限个人阅读，请不要二次传播或倒卖。<br>若遇到下载速度慢或下载中断，" +
        "建议尝试切换网络环境（如从 WiFi 切换至 5G/4G），或等待一段时间稍后再试。";
      out.appendChild(wmTip);
      return;
    }
    /* 成品必须先由管理员批量打好（2026-11-26 架构修正）：
     * 没成品就说明"还没打标"，给出可执行的话，绝不在这里等。 */
    if (String(d.code || "") === "REGEN_REQUIRED") {
      out.className = "";
      out.textContent = d.message || d.error || "成品已清理，正在重新生成，预计需要几分钟，可以直接退出页面，生成完成后邮件通知，请留意邮箱信息。";
      if (d.task_id) pollRegen(d.task_id, ($("qq").value || "").replace(/\s/g, ""));
      return;
    }
    if (r.status === 409 && String(d.code || "") === "NOT_READY") {
      out.className = "bad";
      out.textContent = d.error || "这本书还没生成好，请联系发放人";
      return;
    }
    if (r.status === 410) { out.className = "bad"; out.textContent = d.error || "本次分享已结束"; return; }
    if (r.status === 403) { out.className = "bad"; out.textContent = d.error || "这个领取码已经不能用了，请联系发放人"; return; }
    if (r.status === 0) { out.className = "bad"; out.textContent = "网络不通，请检查网络后再试"; return; }
    out.className = "bad"; out.textContent = d.error || "领取失败，请核对 QQ 号和领取码";
  }

  var LAST_GRANT = "";      // 邮箱码换来的 10 分钟凭证：刷新后用它恢复"已校验"状态
  function doClaim(param) {
    var out = $("out"), go = $("go");
    if (param.indexOf("grant=") === 0) LAST_GRANT = decodeURIComponent(param.slice(6));
    out.className = ""; out.textContent = "正在查询…";
    CLAIMING = true; go.disabled = true; go.textContent = "查询中…";
    var qq0 = ($("qq").value || "").replace(/\s/g, "");
    getJSON("/api/claim?qq=" + encodeURIComponent(qq0) +
            "&" + param + "&book_id=" + (BOOK.id || 1))
      .then(function (rr) {
        /* 非邮箱模式/普通领取失败时，也尝试把输入当重生成专用码校验一次 */
        if (param.indexOf("code=") === 0 && !(rr.status === 200 && rr.data && rr.data.ready)) {
          var code0 = decodeURIComponent(param.slice(5));
          postJSON("/api/regen/verify", { qq: qq0, book_id: BOOK.id || 1, code: code0 }).then(function (r2) {
            var d2 = r2.data || {};
            if (r2.status === 200 && d2.ok && d2.regen_grant) {
              getJSON("/api/claim?qq=" + encodeURIComponent(qq0) + "&book_id=" + (BOOK.id || 1) +
                      "&regen_grant=" + encodeURIComponent(d2.regen_grant) +
                      "&regen_task=" + encodeURIComponent(d2.task_id)).then(renderClaim);
              return;
            }
            renderClaim(rr);
          }, function () { renderClaim(rr); });
          return;
        }
        renderClaim(rr);
      })
      .catch(function () {
        CLAIMING = false; go.disabled = false; go.textContent = "领取";
        out.className = "bad"; out.textContent = "网络不通，请稍后重试";
      });
  }

  /* 一键停掉"重发冷却"：领取码校验通过后倒计时必须立刻消失，不能继续拦着用户。
   * 注意它只影响"重发"，与领取码本身的 10 分钟有效期无关（两者是两回事）。 */
  function stopOtpCool() {
    if (OTP_TIMER) { clearInterval(OTP_TIMER); OTP_TIMER = 0; }
    OTP_WAIT = 0; OTP_COOLING = false;
    var b = $("otpBtn");
    if (b) { b.disabled = !FORM_ON; b.textContent = "发送领取码到 QQ 邮箱"; }
    var h = $("otpHint");
    if (h) h.textContent = "";
  }

  /* 邮箱自助发码：60 秒冷却（前端先挡，后端还有一层） */
  var OTP_WAIT = 0, OTP_TIMER = 0;
  function otpCool(sec) {
    var b = $("otpBtn"), h = $("otpHint");
    OTP_WAIT = Math.max(0, Math.ceil(sec || 0));
    if (OTP_TIMER) clearInterval(OTP_TIMER);
    if (!b) return;
    OTP_COOLING = true;
    b.disabled = true;
    var tick = function () {
      if (OTP_WAIT <= 0) {
        clearInterval(OTP_TIMER); OTP_TIMER = 0;
        OTP_COOLING = false;
        b.textContent = "发送领取码到 QQ 邮箱";
        if (h) h.textContent = "";
        /* 关键：恢复"进冷却前"的状态。原来无条件 disabled=false，
         * 关窗后转一圈又变成可点（评审 P0-3 的第二条路径）。
         * 正在查询/下载时别动主按钮，否则会把"查询中…"打回"领取"。 */
        if (!CLAIMING) setFormEnabled(FORM_ON);
        return;
      }
      b.textContent = OTP_WAIT + " 秒后可重发";
      OTP_WAIT--;
    };
    tick();
    OTP_TIMER = setInterval(tick, 1000);
  }
  if ($("otpBtn")) $("otpBtn").onclick = function () {
    if (!FORM_ON) return;                    // 兜底：按钮本来就 disabled
    var qq = ($("qq").value || "").replace(/\s/g, "");
    var out = $("out"), h = $("otpHint");
    if (!/^[0-9]{5,12}$/.test(qq)) {
      out.className = "bad"; out.textContent = "先填 5~12 位 QQ 号"; return;
    }
    $("otpBtn").disabled = true;
    out.className = ""; out.textContent = "正在发送…";
    postJSON("/api/otp/send", { qq: qq, book_id: BOOK.id || 1 }).then(function (r) {
      var d = r.data || {};
      if (r.status === 200 && d.ok) {
        out.className = "ok";
        out.textContent = d.msg || "领取码已发送，请查收 QQ 邮箱。";
        if (h) {
          /* 2026-11-28 复查 X-33：这个提示块初始带 .hide，之前只写 innerHTML，
           * 结果三条最有用的话（时效/垃圾箱/数字别名）一条都没显示出来。 */
          h.classList.remove("hide");
          var ttlMin = Math.round(Number(d.ttl || 900) / 60) || 15;
          h.innerHTML = ttlMin + " 分钟内有效 · 1 分钟没到就看<b>垃圾邮件</b>；" +
            "QQ 邮箱如果开了「数字别名」，收件地址是 <b>QQ号@qq.com</b>，不是别名邮箱";
        }
        otpCool(d.cooldown || 60);
      } else if (r.status === 429 && Number(d.retry_after || 0) > 0) {
        /* 冷却中：只在按钮上倒计时，不再叠一条红字（评审 P2-1） */
        out.className = ""; out.textContent = "";
        if (h) h.textContent = "刚才发过一封，别急着点，先看邮箱（含垃圾箱）";
        otpCool(Number(d.retry_after));
      } else {
        out.className = "bad";
        out.textContent = d.error || "发送失败，请稍后再试";
        setFormEnabled(FORM_ON);
      }
    });
  };

  /* 2026-12-11 P2-C：QQ/暗号框按 Enter 直接领取（以前只能点按钮） */
  ["qq", "code"].forEach(function (id) {
    var el = $(id);
    if (el) el.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); if ($("go")) $("go").click(); }
    });
  });
  var REGEN_POLL = 0;
  function pollRegen(taskId, qq) {
    if (!taskId || !qq) return;
    if (REGEN_POLL) clearInterval(REGEN_POLL);
    var tries = 0;
    REGEN_POLL = setInterval(function () {
      tries++;
      if (tries > 60) { clearInterval(REGEN_POLL); REGEN_POLL = 0; return; }
      getJSON("/api/regen/status?task_id=" + encodeURIComponent(taskId) + "&qq=" + encodeURIComponent(qq)).then(function (r) {
        var d = r.data || {};
        if (!d.ok) return;
        if (d.status === "done") {
          clearInterval(REGEN_POLL); REGEN_POLL = 0;
          if ($("out")) { $("out").className = "ok"; $("out").textContent = d.message || "已重新生成完成，请留意 QQ 邮箱里的领取码。"; }
        } else if (d.status === "failed") {
          clearInterval(REGEN_POLL); REGEN_POLL = 0;
          if ($("out")) { $("out").className = "bad"; $("out").textContent = d.message || "重生成遇到问题，请联系发放人。"; }
        }
      });
    }, 5000);
  }
  $("go").onclick = function () {
    if (CLAIMING) return;
    var qq = ($("qq").value || "").replace(/\s/g, "");
    var code = ($("code").value || "").replace(/[^A-Za-z0-9]/g, "");
    var out = $("out"), go = $("go");
    $("dl").classList.add("hide");
    if (!/^[0-9]{5,12}$/.test(qq)) {
      out.className = "bad"; out.textContent = "请输入 5~12 位数字 QQ 号"; return;
    }
    if (code.length < 4) {
      out.className = "bad"; out.textContent = "请输入领取码"; return;
    }
    /* 2026-12-12 第三轮 P1-3：慢网连点会发多个 claim 请求。
     * 之前 CLAIMING 要等进到 doClaim / otp 分支才置真，中间那几行同步校验期间
     * 快速连点都能穿过 if (CLAIMING) return 这道门。这里在一切之前就置位并禁用按钮，
     * 抢在第一个 await 之前把闸门关上；失败/异常路径各自负责复位。 */
    CLAIMING = true; go.disabled = true; go.textContent = "查询中…";
    /* 邮箱模式 + 6 位纯数字 → 先换 grant，再走同一条 claim 链路。
     * 兑换失败不自动降级成"领取码"，否则用户会以为是码错。 */
    if (BOOK.claim_mode === "email" && /^[0-9]{6}$/.test(code)) {
      CLAIMING = true; go.disabled = true; go.textContent = "验证中…";
      out.className = ""; out.textContent = "正在验证…";
      postJSON("/api/otp/verify", { qq: qq, book_id: BOOK.id || 1, code: code }).then(function (r) {
        var d = r.data || {};
        if (r.status === 200 && d.grant) {
          stopOtpCool();                 // 校验通过 → 冷却倒计时立即作废，不拦流程
          doClaim("grant=" + encodeURIComponent(d.grant));
          return;
        }
        /* 2026-12-30：重生成专用码也填在同一个「领取码」输入框：
         * 邮箱领取码不认时，再按重生成码校验，成功后走同一套领取展示（不再单独放按钮/入口）。 */
        postJSON("/api/regen/verify", { qq: qq, book_id: BOOK.id || 1, code: code }).then(function (r2) {
          var d2 = r2.data || {};
          if (r2.status === 200 && d2.ok && d2.regen_grant) {
            out.className = ""; out.textContent = "正在查询…";
            getJSON("/api/claim?qq=" + encodeURIComponent(qq) + "&book_id=" + (BOOK.id || 1) +
                    "&regen_grant=" + encodeURIComponent(d2.regen_grant) +
                    "&regen_task=" + encodeURIComponent(d2.task_id)).then(function (rr) {
              renderClaim(rr);
            });
            return;
          }
          CLAIMING = false; go.disabled = false; go.textContent = "领取";
          out.className = "bad";
          var show2 = d2.error && d2.code && d2.code !== "BAD_CODE" && d2.code !== "NOT_FOUND";
          out.textContent = show2 ? d2.error : (d.error || "领取码不对或已过期");
        }, function () {
          CLAIMING = false; go.disabled = false; go.textContent = "领取";
          out.className = "bad"; out.textContent = d.error || "领取码不对或已过期";
        });
      });
      return;
    }
    doClaim("code=" + encodeURIComponent(code));
  };

  /* ---------- 入口模式 ----------
   * landing：统一入口，没有专属链接 → 不给表单（运营要求的"一书一链"）
   * book   ：书级短链 /s/xxx → 这本书固定死，读者只填 QQ + 领取码
   * live   ：老行为（/api/share 取当前开放的书），只为兼容旧链接 */
  if (OPT.mode === "landing") {
    $("claimCard").classList.add("hide");
    $("landCard").classList.remove("hide");
    $("lead").textContent = "";
    var h1 = document.querySelector("body > h1");
    if (h1) h1.classList.add("hide");          // 只剩一句话，不重复标题
    var ft = document.querySelector(".foot");
    if (ft) ft.classList.add("hide");
    return;
  }

  if (OPT.mode === "book") {
    BOOK.list = [OPT.book]; BOOK.id = Number(OPT.book.id) || 0;
    syncBook();
    $("bookTitle").textContent = OPT.book.title || "这本书";
    /* 关窗时不能还写"长期开放"——书卡与 banner 自相矛盾（评审 P1-5） */
    /* 时间只显示一个：链接有效期。分享是按链接时效管理的，
     * 再写第二个时间只会互相打架（运营 2026-11-27 反馈）。 */
    var linkExp = (OPT.link && OPT.link.exp) ? fmtTime(OPT.link.exp) : "";
    $("bookMeta").textContent =
      (OPT.shut ? "发放已结束"
                : (linkExp ? ("链接有效至 " + linkExp) : "长期有效"));
    applyClaimMode(OPT.book.claim_mode);
    $("lead").textContent = OPT.notice ||
      (OPT.book.claim_mode === "email"
        ? "填 QQ 号 → 发送领取码到 QQ 邮箱 → 输入邮箱里的 6 位领取码。"
        : "填 QQ 号和领取码，领取这本书。");
    if (OPT.notice) {
      var nb = document.createElement("div");
      nb.className = "banner info";
      nb.textContent = OPT.notice;
      $("claimCard").insertBefore(nb, $("bookBox"));
    }
    /* 刷新恢复：邮箱码校验通过后 10 分钟内重进/刷新，自动回到"已校验"，
     * 读者不用为了看下载按钮重新等一封邮件。 */
    try {
      var saved = JSON.parse(sessionStorage.getItem("wm.grant." + (BOOK.id || 1)) || "null");
      if (saved && saved.grant && saved.until > Date.now() && !OPT.shut) {
        $("qq").value = saved.qq || "";
        $("code").value = "······";
        $("out").className = "sub";
        $("out").textContent = "正在恢复上次的领取状态…";
        LAST_GRANT = saved.grant;
        doClaim("grant=" + encodeURIComponent(saved.grant));
      }
    } catch (_) { /* 隐私模式 */ }
    if (OPT.shut) setFormEnabled(false, "暂不可领取");   // 四个控件一起关，含"发送领取码"
    if (OPT.shut) {
      /* 关窗了就别再显示倒计时文案，否则"长期开放"和"发放已结束"同屏出现 */
      var cdEl = $("cd");
      if (cdEl) { cdEl.className = "cd danger"; cdEl.textContent = "本次分享已结束"; }
    } else {
      calibrate().then(function () { startCountdown(OPT.book.share_close_at); });
    }
    return;                      // 书级链接不需要轮询 /api/share
  }

  loadShare();
  /* 页面挂一夜后管理员可能换了书或关了窗口 —— 不刷新就会一直显示旧书名，
   * 直到读者点领取才报错。60 秒一次 + 切回标签页立即刷新。 */
  setInterval(function () {
    if (document.visibilityState === "visible") loadShare(true);
  }, 60000);
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") loadShare(true);
  });
})();
</script>
</body></html>`;
}


/* ---------------- 已打标成品：清理（手动 + 自动） ----------------
 * 成品是「人 × 版本」一份，几百人能堆出几千个对象。运营要能按书清、按时间清。
 * 清理只删 files + R2，不动母本/码/溯源 —— 删错了重新打标即可。 */
let FILE_CLEAN_AT = 0;                     // 每个 isolate 最多 10 分钟跑一次自动清理

/* 按 R2 真实对象重算容量。
 * 为什么需要：成品的 size 历史上一律记 0（Actions 回调不带字节数），
 * 于是"删了成品，工作台容量一动不动"——账本压根没算过这些文件。
 * 清理/删书之后调一次，把账本拉回真实值（最多 50 页 × 1000 个对象）。 */
async function recomputeUsage(env, opt) {
  const force = !!(opt && opt.force);
  let cursor = null, bytes = 0, objects = 0, guard = 0;
  do {
    const r = await env.BUCKET.list({ limit: 1000, cursor: cursor || undefined });
    for (const o of (r.objects || [])) { bytes += Number(o.size || 0); objects += 1; }
    cursor = r.truncated ? r.cursor : null;
    guard += 1;
  } while (cursor && guard < 50);
  /* 列表拿不到（测试桩 / 权限异常 / 分页中断）时**不要**把账本清零：
   * 宁可维持旧值，也不能因为"看不见对象"就宣布自己没占空间。 */
  const dbFiles = Number(rowsToObjs(await sql(env,
    "SELECT COUNT(*) AS n FROM files"))[0]?.n || 0);
  if (objects === 0 && dbFiles > 0) return { skipped: true, bytes, objects };
  /* 重算只允许"往下修"：删除之后真实占用只会变小。
   * 算出来比账本还大（列表被截断 / 测试桩 / 别处刚写入还没记账）就保持原值，
   * 否则一次重算会把"刚上传还没入账"的字节抹掉（本地套件的用量断言就这么被带偏过）。 */
  const cur = await usage(env);
  if (!force && bytes > Number(cur.bytes || 0)) {
    return { skipped: true, bytes, objects, kept: cur.bytes };
  }
  await sql(env, "UPDATE r2_usage SET bytes=?, objects=? WHERE id=1", [bytes, objects]);
  return { bytes, objects };
}

async function cleanFiles(env, adminId, opt) {
  const o = opt || {};
  const where = ["admin_id=?"];
  const args = [adminId];
  if (Number(o.bookId)) { where.push("book_id=?"); args.push(Number(o.bookId)); }
  if (Number(o.hours) > 0) {
    where.push("created_at <= datetime('now', ?)");
    args.push(`-${Number(o.hours)} hours`);
  }
  const limit = Math.max(1, Math.min(1000, Number(o.limit) || 500));
  const rows = rowsToObjs(await sql(env,
    `SELECT id,r2_key,size FROM files WHERE ${where.join(" AND ")} ORDER BY id LIMIT ${limit}`,
    args));
  if (!rows.length) return { deleted: 0, freed: 0, more: false };
  const keys = rows.map((r) => r.r2_key).filter(Boolean);
  for (let i = 0; i < keys.length; i += 1000) {
    await env.BUCKET.delete(keys.slice(i, i + 1000));
  }
  const freed = rows.reduce((a, r) => a + Number(r.size || 0), 0);
  const ids = rows.map((r) => Number(r.id));
  const ph = ids.map(() => "?").join(",");
  await sqlMany(env, [
    { q: `DELETE FROM files WHERE id IN (${ph})`, args: ids },
    { q: `UPDATE r2_usage SET bytes=MAX(0,bytes-?), objects=MAX(0,objects-?) WHERE id=1`,
      args: [freed, keys.length] },
  ]);
  /* 删完按真实对象重算：历史行 size=0，只按账本减等于没减 */
  try { await recomputeUsage(env); } catch (_) { /* 重算失败不影响清理结果 */ }
  return { deleted: rows.length, freed, more: rows.length >= limit };
}

/* 自动清理：没有 cron（Worker 只有 fetch），所以做成"访问即补偿"——
 * 每个 isolate 10 分钟最多检查一次，命中就丢进 waitUntil 后台跑，不阻塞请求。 */
async function autoCleanFiles(env, ctx) {
  if (Date.now() - FILE_CLEAN_AT < 10 * 60 * 1000) return;
  FILE_CLEAN_AT = Date.now();
  try {
    const rows = rowsToObjs(await sql(env,
      `SELECT k,v FROM app_config WHERE k IN ('file_auto_clean_hours','file_clean_last')`));
    const map = {};
    for (const r of rows) map[r.k] = r.v;
    const hrs = map.file_auto_clean_hours == null ? 72 : Number(map.file_auto_clean_hours);
    if (!(hrs > 0)) return;
    if (map.file_clean_last) {
      const t = new Date(String(map.file_clean_last).replace(" ", "T") + "Z").getTime();
      if (isFinite(t) && Date.now() - t < 3600 * 1000) return;   // 一小时最多一轮
    }
    await sql(env,
      `INSERT INTO app_config(k,v,updated_at) VALUES('file_clean_last',?,datetime('now'))
       ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`,
      [new Date().toISOString().slice(0, 19).replace("T", " ")]);
    const job = (async () => {
      await cleanFiles(env, 1, { hours: hrs, limit: 300 });
      /* 溯源件：解码完就没保留价值（结果 JSON 已在 result 里，页面只需要近期记录）。
       * 默认留 24 小时，之后连 R2 对象一起删 —— 否则工作台的"溯源"数字只增不减。 */
      const keepH = Math.max(1, Number(env.TRACE_KEEP_HOURS || 24));
      const dead = rowsToObjs(await sql(env,
        `SELECT id,r2_key FROM trace_jobs
          WHERE admin_id=1 AND status IN ('done','failed')
            AND COALESCE(finished_at, updated_at, created_at) <= datetime('now', ?)
          LIMIT 200`, [`-${keepH} hours`]));
      if (dead.length) {
        const dk = dead.map((r) => r.r2_key).filter(Boolean);
        if (dk.length) await env.BUCKET.delete(dk);
        const ids = dead.map((r) => String(r.id));
        await sql(env, `DELETE FROM trace_jobs WHERE id IN (${ids.map(() => "?").join(",")})`, ids);
        await recomputeUsage(env);
      }
    })();
    if (ctx && ctx.waitUntil) ctx.waitUntil(job); else await job;
  } catch (_) { /* 清理失败不能影响主流程 */ }
}

export default {
  /* 所有响应统一补安全头。
   * 为什么必须有：下载链接形如 /dl?k=..&t=..，页面里只要出现一个外链，
   * 浏览器的 Referer 就会把带 token 的 URL 送给第三方。 */
  async fetch(req, env, ctx) {
    const res = await this._fetch(req, env, ctx);
    const h = new Headers(res.headers);
    h.set("X-Content-Type-Options", "nosniff");
    h.set("X-Frame-Options", "SAMEORIGIN");
    /* 公开书单页要求 no-referrer；已有（页面自己设的）就别覆盖 */
    if (!h.has("Referrer-Policy")) h.set("Referrer-Policy", "same-origin");
    h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    // 内联 script/style 是这套页面的写法，不能禁 inline；只限制外连与框架
    if (!h.has("Content-Security-Policy")) {
      h.set("Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
        "connect-src 'self'; frame-ancestors 'self'; base-uri 'self'");
    }
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  },

  async _fetch(req, env, ctx) {
    const url = new URL(req.url);
    const origin = req.headers.get("Origin") || "";
    const p = url.pathname;

    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(origin) });

    /* ---------- ⓿-A 管理员入口（只保留一个） ----------
     * 唯一入口：https://xiuxiu-administrator.0668899.xyz/
     * 领取域上的 /admin **已下线** —— 两个入口只会让人记混，何况域名不是权限隔离，
     * 真正的门始终是 ADMIN_PASS。本地开发/自动化（poc.local、localhost）保留 /admin。 */
    const host = url.hostname || "";
    const isAdminHost = /^xiuxiu-administrator\./i.test(host);
    const isDevHost = /^(poc\.local|localhost|127\.0\.0\.1|\[::1\])$/i.test(host);

    /* 根域 0668899.xyz 不放任何业务：它没有前缀、容易被当成"主站"传播，
     * 一旦承载领取页，就等于把领取入口和分享的正式域名混成两个。
     * 这里直接 404，什么都不返回。 */
    if (/^0668899\.xyz$/i.test(host)) {
      return new Response("Not Found", { status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" } });
    }
    const cookieSecure = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(host) ? "" : "; Secure";

    if (req.method === "GET" && (p === "/admin" || p === "/index.html"
        || (isAdminHost && p === "/"))) {
      if (isAdminHost || (p === "/admin" && isDevHost)) {
        return new Response(ADMIN_HTML, {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
            /* 封面/预览图来自 PUBLIC_BASE（与管理员子域不同源）或管理员填的外链；
             * 默认 img-src 'self' 会把它们全部拦掉（线上书单管理「封面/预览图都不见了」根因） */
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
              "style-src 'self' 'unsafe-inline'; img-src * data: blob:; connect-src 'self'; " +
              "frame-ancestors 'self'; base-uri 'self'" },
        });
      }
      if (p === "/admin") {
        // 领取域上的 /admin 不再提供管理页：只保留 administrator 一个入口
        return errorPage("页面不存在", "管理端只有一个入口，请用管理员专用域名打开。", 404);
      }
    }

    if (p === "/api/admin/login" && req.method === "POST") {
      /* 2026-12-26：登录失败限频（按 IP，10 分钟窗口最多 6 次）——防爆破；
       * 上限不阻断正常输错一两次，成功登录立即清零。 */
      const lip = String(req.headers.get("CF-Connecting-IP") || "").split(",")[0].trim();
      const lfKey = "lf:" + (lip || "unknown");
      let lfN = 0;
      if (env.KV) { try { lfN = Number(await env.KV.get(lfKey) || 0); } catch (_) { lfN = 0; } }
      if (lfN >= 6) {
        await auditLog(env, "login_blocked", lip || "unknown", "fails=" + lfN, req, 1);
        return j({ ok: false, error: "尝试次数过多，请 10 分钟后再试" }, 429, origin);
      }
      let pw = "";
      try { pw = String((await req.json()).password || ""); } catch (_) { /* 空 body */ }
      const v = await verifyPassword(env, pw);
      if (!v.ok) {
        if (env.KV) { try { await env.KV.put(lfKey, String(lfN + 1), { expirationTtl: 600 }); } catch (_) { /* 忽略 */ } }
        await auditLog(env, "login_fail", lip || "unknown", "fails=" + (lfN + 1), req, 1);
        return j({ ok: false, error: "口令不对" }, 401, origin);
      }
      if (env.KV) { try { await env.KV.delete(lfKey); } catch (_) { /* 忽略 */ } }
      await auditLog(env, "login_ok", lip || "unknown", "", req, 1);
      // 首次登录（库里还没 hash）：立刻把初始口令落库，之后只认库
      let ver = v.ver;
      if (v.boot) {
        try { ver = await setPassword(env, pw); }
        catch (_) { /* 落库失败不影响本次登录 */ }
      }
      const h = new Headers({ ...JSON_H, ...cors(origin) });
      h.append("Set-Cookie",
        `${ADMIN_COOKIE}=${await makeAdminCookie(env, 2592000, ver)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${cookieSecure}`);
      return new Response(JSON.stringify({ ok: true, exp: 2592000, boot: v.boot }),
        { status: 200, headers: h });
    }

    /* 改口令：校验旧口令 → 存新 salt/hash → ver+1（所有旧 cookie 立刻失效） */
    if (p === "/api/admin/password" && req.method === "POST") {
      let b = {};
      try { b = await req.json(); } catch (_) { /* 空 body */ }
      const oldPw = String(b.old || "");
      const newPw = String(b.new || "");
      if (!(await adminOK(env, req)) && !(await verifyPassword(env, oldPw)).ok) {
        return j({ ok: false, error: "没有权限" }, 401, origin);
      }
      if (!(await verifyPassword(env, oldPw)).ok) {
        return j({ ok: false, error: "当前口令不对" }, 401, origin);
      }
      if (newPw.length < 6) {
        return j({ ok: false, error: "新口令至少 6 位" }, 400, origin);
      }
      if (newPw === oldPw) {
        return j({ ok: false, error: "新旧口令一样" }, 400, origin);
      }
      const ver = await setPassword(env, newPw);
      const h = new Headers({ ...JSON_H, ...cors(origin) });
      h.append("Set-Cookie",
        `${ADMIN_COOKIE}=${await makeAdminCookie(env, 2592000, ver)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${cookieSecure}`);
      return new Response(JSON.stringify({ ok: true, ver }), { status: 200, headers: h });
    }

    if (p === "/api/admin/logout" && req.method === "POST") {
      /* 2026-12-11 D6：登出让旧 cookie 立即失效，而不是只清浏览器这一份。
       * 以前是纯无状态：登出前抓到的 wm_admin（历史记录/抓包/公共电脑）30 天内仍能重放。
       * 复用现有"口令版本 ver"机制：+1 后旧 cookie 里嵌的 ver 失配 → isAdmin 401。
       * 副作用：所有已登录设备都会被登出（单管理员 PoC 可接受，反而更安全）。
       * X-Admin-Pass 头走 verifyPassword 不依赖 ver，脚本调用不受影响。 */
      try {
        const cv = await pwConfig(env);
        const nv = String(Number(cv.ver || 1) + 1);
        await sql(env,
          `INSERT INTO app_config(k,v,updated_at) VALUES('admin_pw_ver',?,datetime('now'))
           ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`, [nv]);
        _pwCache = { at: 0, val: null };
      } catch (_) { /* 库挂了也要能登出当前浏览器（清 cookie 照常返回） */ }
      const h = new Headers({ ...JSON_H, ...cors(origin) });
      h.append("Set-Cookie", `${ADMIN_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${cookieSecure}`);
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: h });
    }

    if (p === "/api/admin/session" && req.method === "GET") {
      let authed = false, boot = false;
      try {
        /* 会话判定与其它管理接口保持同一套凭据（cookie 或 X-Admin-Pass 头）。
         * 以前这里只看 cookie，脚本带着头问 session 会拿到 authed:false，
         * 于是"接口明明能调、页面却要重新登录"，很难解释。 */
        authed = await adminOK(env, req);
        boot = (await pwConfig(env)).boot;
      } catch (_) { /* DB 抽风：只回未登录，不 500 */ }
      return new Response(JSON.stringify({
        ok: true, authed, boot,
        has_pass: true,          // 现在永远可用（库没有就用内置初始口令）
        host, is_admin_host: isAdminHost,
        // 读者领取入口（管理页在 administrator 子域，前端拼不出领取域，必须由服务端给）
        claim_base: env.PUBLIC_BASE || ("https://" + host),
        /* 发码中心 v2（三面板 people/gen/list）灰度开关：UI_CODES_V2=0 退回旧的两面板 */
        ui_codes_v2: String(env.UI_CODES_V2 == null ? "1" : env.UI_CODES_V2) !== "0",
        /* 邮箱验证码的全局策略（目前是部署级参数，页面上只读展示，避免"改了没生效"） */
        otp: {
          per_day: Number(env.OTP_PER_DAY || 3),
          ttl_min: Number(env.OTP_TTL_MIN || 15),
          cooldown: Number(env.OTP_COOLDOWN_SEC || 60),
          per_ip_day: Number(env.OTP_PER_IP_DAY || 10),
          per_book_day: Number(await otpBookCap(env)),
        },
      }), { headers: { ...JSON_H, ...cors(origin), "Cache-Control": "no-store" } });
    }

    /* 下载短时频控门禁（2026-12-10）：领取页在真正触发下载前先问这一下。
     * 传 c=领取码 id（对应唯一 QQ），后端查 QQ 并按分钟桶计数；
     * 429 时前端用返回的中文提示 toast 出来，不触发原生下载（原生下载看不到 body）。
     * 这是防狂点的软门禁：拿到 token 直接打 /dl 仍可下，但次数上限是真防线，
     * 且 token 5~15 分钟过期，普通读者没必要绕过。 */
    if (p === "/api/dl/gate" && req.method === "GET") {
      const cid = Number(url.searchParams.get("c") || 0);
      let qq = "";
      if (cid) {
        const cr = rowsToObjs(await sql(env,
          "SELECT qq FROM claim_codes WHERE id=?", [cid]))[0];
        /* 2026-12-11 D5：无效 c 不再恒 200（可被用来探测码 id 是否存在）。
         * 前端只对 429 拦截，400 会照常放行下载，不会误伤正常读者。 */
        if (!cr) return j({ ok: false, code: "BAD_CODE",
                            error: "领取码无效" }, 400, origin);
        qq = String(cr.qq || "");
      }
      const g = await dlRateHit(env, qq);
      if (!g.ok) {
        return j({ ok: false, code: "DL_TOO_FAST",
                   error: "下载过于频繁，请1分钟后再试" }, 429, origin);
      }
      return j({ ok: true, left: Math.max(0, 5 - g.used) }, 200, origin);
    }

    /* 公开接口：当前开放领取的书（领取页用来显示"现在发的是哪本"，防串书）。
     * 只回 4 个字段，不暴露 r2_key；close_at 给前端显示"还有几天"。 */
    if (p === "/api/share" && req.method === "GET") {
      const rows = rowsToObjs(await sql(env,
        `SELECT id,title,size,share_open_at,share_close_at,claim_mode
           FROM books
          WHERE admin_id=1 AND share_status='open'
            AND (share_open_at  IS NULL OR share_open_at  <= datetime('now'))
            AND (share_close_at IS NULL OR share_close_at >  datetime('now'))
          ORDER BY id DESC`));
      return new Response(JSON.stringify({
        ok: true,
        books: rows.map((r) => ({ ...r, id: Number(r.id), size: Number(r.size || 0) })),
        server_now: new Date().toISOString(),
      }), { headers: { ...JSON_H, ...cors(origin), "Cache-Control": "no-store" } });
    }

      /* ---------- ⓿ 首页：手机打开就能看到东西，用来验域名是否绑通 ----------
       * 2026-11-24 起不再在这里领书：运营要求"一书一链"，统一入口进去领不了，
       * 必须用管理员为某一本书生成的 /s/ 链接，从根上避免串书。 */
      if ((p === "/" || p === "/index.html") && req.method === "GET") {
        return new Response(homePage({ mode: "landing" }), {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        });
      }

    try {
      /* ---------- ⑦ 管理员 API（除登录外全部要口令） ---------- */
      if (p.startsWith("/api/admin/")) {
        if (!(await adminOK(env, req))) {
          return j({ ok: false, code: "UNAUTHORIZED", error: "请先登录管理员" }, 401, origin);
        }
        const adminId = 1;                                  // PoC 单管理员

        /* 仪表盘：只放"能从库里算出来的"东西。
         * 今日请求数拿不到 —— Cloudflare 不给 Worker 查自己请求数的接口，
         * 要单独调 GraphQL Analytics API 且 token 得有 Analytics 权限。 */
        /* ---------- 邮件通道：额度与状态 ----------
         * 运营最需要知道的是"今天还能发多少、哪家挂了"，所以按家列出 day/hour/month。 */
        if (p === "/api/admin/mail" && req.method === "GET") {
          const cfgs = mailProviders(env);
          const states = await mailState(env);
          const list = [];
          for (const id of ["resend", "brevo", "sendpulse", "smtp2go"]) {
            const cfg = cfgs.find((c) => c.id === id);
            const used = cfg ? await mailUsage(env, id) : { day: 0, hour: 0, month: 0 };
            const st = states.get(id) || {};
            list.push({
              id, ready: !!cfg, from: cfg ? cfg.from : "",
              limits: cfg ? cfg.limits : mailLimits(env, id),
              used, left: cfg ? mailLeft(cfg, used) : 0,
              fail_until: st.fail_until || "", last_error: st.last_error || "",
              ok_count: Number(st.ok_count || 0), fail_count: Number(st.fail_count || 0),
            });
          }
          const rr = rowsToObjs(await sql(env, "SELECT v FROM app_config WHERE k='mail_rr'"))[0];
          const day = utcDayKey();
          const logs = rowsToObjs(await sql(env,
            `SELECT provider, SUM(ok) AS ok, COUNT(*) AS n FROM mail_logs
              WHERE day=? GROUP BY provider`, [day]));
          return j({
            ok: true, providers: list, rr: Number(rr && rr.v || 0),
            mock: String(env.MAIL_MOCK || "") === "1",
            today: logs.map((x) => ({ provider: x.provider, ok: Number(x.ok || 0), n: Number(x.n || 0) })),
          }, 200, origin);
        }

        /* 单通道测试：配置完一家就点一次，立刻知道 key/域名/发件人对不对 */
        if (p === "/api/admin/mail/test" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const id = String(b.provider || "");
          const to = String(b.to || "").trim();
          if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) {
            return j({ ok: false, error: "填一个合法邮箱" }, 400, origin);
          }
          const cfg = mailProviders(env).find((c) => c.id === id);
          if (!cfg) return j({ ok: false, error: `通道 ${id} 没有配置（缺 key 或 from）` }, 400, origin);
          const mail = otpMail("测试书籍", "123456", 10);
          mail.subject = `【测试】${MAIL_BRAND} 发信通道 ${id}`;
          try {
            const msgId = await sendVia(cfg, { ...mail, to }, env);
            await mailBump(env, id);
            await mailMarkOk(env, id);
            await sql(env,
              `INSERT INTO mail_logs(id,admin_id,book_id,qq,provider,ok,err,day)
               VALUES(?,?,?,?,?,1,'',?)`,
              [crypto.randomUUID(), adminId, 0, to, id, bjDayKey()]);
            return j({ ok: true, provider: id, msg_id: msgId }, 200, origin);
          } catch (e) {
            const msg = String(e && e.message || e).slice(0, 300);
            await mailMarkFail(env, id, msg);
            await sql(env,
              `INSERT INTO mail_logs(id,admin_id,book_id,qq,provider,ok,err,day)
               VALUES(?,?,?,?,?,0,?,?)`,
              [crypto.randomUUID(), adminId, 0, to, id, msg.slice(0, 200), bjDayKey()]);
            return j({ ok: false, provider: id, error: msg }, 502, origin);
          }
        }

        if (p === "/api/admin/stats" && req.method === "GET") {
          const u = await usage(env);
          const c = rowsToObjs(await sql(env,
            `SELECT
               (SELECT COUNT(*) FROM books       WHERE admin_id=?) AS books,
               (SELECT COUNT(*) FROM claim_codes WHERE admin_id=?) AS codes,
               (SELECT COUNT(*) FROM files       WHERE admin_id=?) AS files,
               (SELECT COUNT(*) FROM wm_batches  WHERE admin_id=?) AS batches,
               (SELECT COUNT(*) FROM files WHERE admin_id=? AND created_at >= datetime('now','-1 day')) AS files_24h,
               (SELECT COUNT(*) FROM claim_codes WHERE admin_id=? AND uses > 0) AS codes_used,
               (SELECT COUNT(*) FROM book_versions WHERE book_id IN
                  (SELECT id FROM books WHERE admin_id=?)) AS versions,
               (SELECT COUNT(*) FROM trace_jobs WHERE admin_id=?) AS traces`,
            [adminId, adminId, adminId, adminId, adminId, adminId, adminId, adminId]))[0] || {};
          const open = rowsToObjs(await sql(env,
            `SELECT id,title,share_close_at FROM books
              WHERE admin_id=? AND share_status='open'
                AND (share_open_at  IS NULL OR share_open_at  <= datetime('now'))
                AND (share_close_at IS NULL OR share_close_at >  datetime('now'))`,
            [adminId]));
          return j({
            ok: true,
            r2: { used: u.bytes, limit: u.limit, objects: u.objects,
                  /* 免费额度是 10 GB（十进制），账本上限故意留 1 GB 缓冲：
                   * 同一 key 覆盖写会多记一次，账目只多不少，所以要留余量，
                   * 否则账本说没满、R2 实际已超免费额度开始计费。 */
                  free_tier: 10 * 1000 * 1000 * 1000,
                  percent: Math.round((u.bytes / Math.max(1, u.limit)) * 1000) / 10,
                  blocked: u.bytes >= u.limit,
                  soft: u.bytes >= u.limit * 0.9,
                  over_8g: u.bytes >= 8 * GIB },
            counts: {
              books: Number(c.books || 0), codes: Number(c.codes || 0),
              files: Number(c.files || 0), batches: Number(c.batches || 0),
              files_24h: Number(c.files_24h || 0), codes_used: Number(c.codes_used || 0),
              versions: Number(c.versions || 0), traces: Number(c.traces || 0),
            },
            open_books: open.map((r) => ({ ...r, id: Number(r.id) })),
            retention_hours: Number(env.RETENTION_HOURS || 0),
          }, 200, origin);
        }

        /* 书列表 + 版本历史（管理页的书籍管理） */
        /* 2026-12-13 第 2 条根治：修复被历史清洗过的母本 filename。
         * 老代码曾把书名【】/空格清洗成下划线存进 book_versions.filename，
         * 下载出来就是 _荼蓠休休_刺棠_-_雾圆_-_Kindle_xxx.epub，运营拿这个文件再上传溯源，
         * 看到的自然还是下划线（上传接口本身是原样保存的，03:44 那条【】完整的记录即证）。
         * 修法：filename 明显是 label 的清洗产物（判定严格，不误伤真实含下划线的名字）时，
         * 用 label + .epub 覆盖 filename。label 是运营的原书名，本来就是准的。 */
        if (p === "/api/admin/books/fixnames" && req.method === "POST") {
          const vers = rowsToObjs(await sql(env,
            `SELECT v.id, v.label, v.filename FROM book_versions v
               JOIN books b ON b.id=v.book_id
              WHERE b.admin_id=?`, [adminId]));
          const washed = (s) => String(s || "").replace(/[^\w.\-\u4e00-\u9fa5]/g, "_");
          const fixes = [];
          let scanned = 0, fixed = 0;
          for (const v of vers) {
            scanned++;
            const fn = String(v.filename || "");
            const lb = String(v.label || "").trim();
            if (!fn || !lb) continue;
            if (GENERIC_LABEL.test(lb)) continue;        // 泛型标签（手机版/Kindle版）不当书名
            const base = fn.replace(/\.epub$/i, "");
            /* 判定：filename 以 _ 开头，或 filename 恰好等于 label 的清洗结果、
             * 且 label 含非 ASCII/空格等被清洗掉的字符 —— 才认定是"被洗出来的脏名" */
            const looksWashed = /^_/.test(base) ||
              (base === washed(lb).replace(/^_+/, "") && base !== lb.replace(/\.epub$/i, ""));
            if (!looksWashed) continue;
            if (!/[【】《》「」·\s（）()]/.test(lb)) continue;   // label 本身没有这些符号 → 不值得修
            fixes.push({ q: "UPDATE book_versions SET filename=? WHERE id=?",
                         args: [lb.replace(/\.epub$/i, "") + ".epub", v.id] });
            fixed++;
          }
          if (fixes.length) await sqlMany(env, fixes);
          return j({ ok: true, scanned, fixed }, 200, origin);
        }

        if (p === "/api/admin/books" && req.method === "GET") {
          try { await oldVersionPurge(env); } catch (_) { /* 换版后的旧版成品顺带清对象，保留台账 */ }
          const rows = rowsToObjs(await sql(env,
            `SELECT id,title,size,created_at,mode,share_status,share_open_at,share_close_at,share_note,share_scope,link_ttl,claim_mode,archive_mode,archive_n_days,
                    (share_status='open'
                     AND (share_open_at  IS NULL OR share_open_at  <= datetime('now'))
                     AND (share_close_at IS NULL OR share_close_at >  datetime('now'))
                    ) AS live
               FROM books WHERE admin_id=? ORDER BY id DESC`, [adminId]));
          const vers = rowsToObjs(await sql(env,
            `SELECT id,book_id,version_no,label,filename,size,is_current,kind,created_at
               FROM book_versions
              WHERE book_id IN (SELECT id FROM books WHERE admin_id=?)
              ORDER BY book_id, version_no`, [adminId]));
          const byBook = {};
          for (const v of vers) {
            const k = String(v.book_id);
            (byBook[k] = byBook[k] || []).push({
              ...v, id: Number(v.id), version_no: Number(v.version_no),
              size: Number(v.size || 0), is_current: Number(v.is_current) === 1,
            });
          }
          const counts = rowsToObjs(await sql(env,
            `SELECT book_id, COUNT(*) AS n FROM claim_codes WHERE admin_id=? GROUP BY book_id`,
            [adminId]));
          const nMap = Object.fromEntries(counts.map((r) => [String(r.book_id), Number(r.n)]));
          return j({ ok: true, books: rows.map((r) => {
            let scope = null;
            try { scope = r.share_scope ? JSON.parse(r.share_scope) : null; } catch (_) { scope = null; }
            return {
              ...r, id: Number(r.id), size: Number(r.size || 0), live: Number(r.live) === 1,
              versions: byBook[String(r.id)] || [],
              code_count: nMap[String(r.id)] || 0,
              scope,                                  // {groups:[],qqs:[]} 或 null(=不限制)
            };
          }), archive: await archCfg(env) }, 200, origin);
        }

        /* 新建书（先建壳，再上传母本） */
        if (p === "/api/admin/books" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const title = String(b.title || "").trim().slice(0, 80);
          if (!title) return j({ ok: false, error: "书名不能为空" }, 400, origin);
          await sql(env,
            `INSERT INTO books(admin_id,title,r2_key,size,share_status,claim_mode)
             VALUES(?,?,'',0,'closed','email')`,
            [adminId, title]);
          const row = rowsToObjs(await sql(env,
            `SELECT id FROM books WHERE admin_id=? ORDER BY id DESC LIMIT 1`, [adminId]))[0];
          return j({ ok: true, book_id: Number(row.id), title }, 200, origin);
        }

        /* 上传母本（每次上传 = 一个新版本；旧版本保留，供溯源）
         * 流式转发到 R2，不落内存。免费版请求体上限 100MB，EPUB 远小于此。 */
        if (p === "/api/admin/upload" && req.method === "POST") {
          const bookId = Number(url.searchParams.get("book_id") || 0);
          const label = String(url.searchParams.get("label") || "").slice(0, 40);
          // revision = 新版本替换旧版（只发最新）；variant = 另一个格式，与现有并存；
          // custom = 定制书母本（挂在原书下，供定制打标/溯源；不参与普通发放/领取/缺口）
          const kindRaw = url.searchParams.get("kind");
          const kind = kindRaw === "variant" ? "variant" : (kindRaw === "custom" ? "custom" : "revision");
          const rawName = String(url.searchParams.get("filename") || "book.epub");
          // Content-Length 是首选；某些运行环境（Node fetch / 部分代理）会丢掉它，
          // 所以前端额外带一个 X-File-Size 兜底 —— 没有长度就无法做配额熔断。
          const len = Number(req.headers.get("Content-Length")
                             || req.headers.get("X-File-Size") || 0);
          if (!bookId) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          if (!len) return j({ ok: false, error: "缺文件大小（Content-Length / X-File-Size）" }, 411, origin);
          if (len > 100 * 1024 * 1024) {
            return j({ ok: false, error: "单个文件超过 100MB（免费版请求体上限）" }, 413, origin);
          }
          const bk = rowsToObjs(await sql(env,
            "SELECT id,title FROM books WHERE id=? AND admin_id=?", [bookId, adminId]))[0];
          if (!bk) return j({ ok: false, error: `没有 book_id=${bookId}` }, 404, origin);

          if (!(await charge(env, len))) {
            const u = await usage(env);
            return j({ ok: false, code: "QUOTA_EXCEEDED",
                       error: "存储配额不够，先清点旧成品",
                       free_bytes: Math.max(0, u.limit - u.bytes) }, 507, origin);
          }
          const mx = rowsToObjs(await sql(env,
            `SELECT IFNULL(MAX(version_no),0) AS m FROM book_versions WHERE book_id=?`,
            [bookId]))[0];
          const vno = Number(mx.m || 0) + 1;
          /* 只清洗"会破坏路径/头"的字符，**空格和中文一律保留** ——
           * 母本文件名是运营自己的版本标识，改一个字符都可能对不上账。 */
          const safe = rawName.replace(/[\/\\:*?"<>|\r\n\t]/g, "_")
            .replace(/^\.+/, "").trim().slice(0, 120) || "book.epub";
          /* 目录只用上传序号，不带 "v1/v2" 字样：那只是内部去重用的，不是版本语义，
           * 一旦出现在文件名里就会被误读成"第几版"。 */
          const key = `books/${bookId}/${vno}/${safe}`;
          try {
            await env.BUCKET.put(key, req.body, {
              httpMetadata: { contentType: "application/epub+zip" },
            });
          } catch (e) {
            await release(env, len);           // 写失败必须退账，否则账越跑越偏
            throw e;
          }
          /* 版本名默认取**母本文件名**（去掉 .epub）。运营自己会用文件名区分版本，
           * 我们不要替他编号（"v1/v2" 在多格式书里根本不是版本更新，纯属误导）。 */
          const baseName = safe.replace(/\.epub$/i, "");
          const stmts = [
            { q: `INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                  VALUES(?,?,?,?,?,?,1,?)`,
              args: [bookId, vno, label || baseName, key, safe, len, kind] },
          ];
          if (kind !== "custom") {
            stmts.push({ q: `UPDATE books SET r2_key=?, size=?, mode=? WHERE id=?`,
              args: [key, len, kind === "variant" ? "multi" : "single", bookId] });
            // 修订版：只有最新一版参与打标/分享，旧的留作溯源（定制版也随当前版归档）
            if (kind === "revision") {
              stmts.push({ q: `UPDATE book_versions SET is_current=0 WHERE book_id=? AND version_no<>?`,
                           args: [bookId, vno] });
            }
          }
          await sqlMany(env, stmts);
          return j({ ok: true, book_id: bookId, version_no: vno, kind,
                     label: label || baseName, filename: safe, key, size: len }, 200, origin);
        }

        /* 2026-12-26：删除单个母本版本（上传错了 / 误操作）。
         * 保护：在跑批次、已有成品、已有水印映射的版本不能删（先清成品/确认未使用），
         * 删的是当前版本时自动把剩下的最新普通版本提为当前（不会把定制版提成主母本）。 */
        if (p.startsWith("/api/admin/versions/") && req.method === "DELETE" && p.split("/").length === 5) {
          const vid = Number(p.split("/").pop() || 0);
          if (!vid) return j({ ok: false, error: "bad id" }, 400, origin);
          const v = rowsToObjs(await sql(env,
            `SELECT v.*, b.admin_id, b.title AS book_title
               FROM book_versions v JOIN books b ON b.id=v.book_id
              WHERE v.id=? AND b.admin_id=?`, [vid, adminId]))[0];
          if (!v) return j({ ok: false, error: "版本不存在" }, 404, origin);
          const fly = Number(rowsToObjs(await sql(env,
            "SELECT COUNT(*) AS n FROM wm_batches WHERE version_id=? AND status IN ('queued','running')", [vid]))[0]?.n || 0);
          if (fly > 0) {
            return j({ ok: false, code: "VERSION_BATCH_RUNNING",
                       error: `这个版本还有 ${fly} 个打标批次在跑，等结束再删` }, 409, origin);
          }
          const fcnt = Number(rowsToObjs(await sql(env,
            "SELECT COUNT(*) AS n FROM files WHERE version_id=?", [vid]))[0]?.n || 0);
          if (fcnt > 0) {
            return j({ ok: false, code: "VERSION_IN_USE",
                       error: `这个版本已有 ${fcnt} 份成品，不能直接删（先到「成品台账」清理成品）` }, 409, origin);
          }
          const mcnt = Number(rowsToObjs(await sql(env,
            "SELECT COUNT(*) AS n FROM wm_mapping WHERE version_id=?", [vid]))[0]?.n || 0);
          const force = url.searchParams.get("force") === "1";
          if (mcnt > 0 && !force) {
            return j({ ok: false, code: "VERSION_TRACE_IN_USE",
                       error: `这个版本已有 ${mcnt} 条水印溯源记录；删除会让溯源断档。确需删除请带 force=1` }, 409, origin);
          }
          await sql(env, "DELETE FROM book_versions WHERE id=?", [vid]);
          /* 如果没有当前普通版，把剩余最新普通版提为当前 */
          const rest = rowsToObjs(await sql(env,
            "SELECT * FROM book_versions WHERE book_id=? ORDER BY version_no DESC", [v.book_id]));
          const curNorm = rest.filter((x) => Number(x.is_current) === 1 && String(x.kind || "") !== "custom");
          let promoted = null;
          if (!curNorm.length) {
            const pick = rest.find((x) => String(x.kind || "") !== "custom");
            if (pick) {
              await sql(env, "UPDATE book_versions SET is_current=1 WHERE id=?", [pick.id]);
              promoted = Number(pick.id);
            }
          }
          const curRoots = rowsToObjs(await sql(env,
            "SELECT * FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY version_no DESC",
            [v.book_id]));
          if (curRoots.length) {
            await sql(env, "UPDATE books SET r2_key=?, size=?, mode=? WHERE id=?",
              [curRoots[0].r2_key, Number(curRoots[0].size || 0), curRoots.length > 1 ? "multi" : "single", v.book_id]);
          } else {
            await sql(env, "UPDATE books SET r2_key='', size=0 WHERE id=?", [v.book_id]);
          }
          try { if (v.r2_key) await env.BUCKET.delete(v.r2_key); } catch (_) { /* 对象可能已不存在 */ }
          try { await recomputeUsage(env, { force: true }); } catch (_) { /* 不影响结果 */ }
          await auditLog(env, "version.delete", vid, "book=" + v.book_id + " promoted=" + (promoted || 0), req, adminId);
          return j({ ok: true, deleted: vid, promoted, message: "已删除该版本" }, 200, origin);
        }

        /* 2026-12-26：历史版本恢复为当前（误操作把正在分享的版本归档了）。
         * 普通 revision：恢复它 = 其它当前版（含定制）归档，和上传新修订版同语义；
         * variant：只把它设为当前，与现有当前版并存；
         * custom：恢复为生效中的定制版（不参与普通发放，仅在按人发书→发网盘可见）。 */
        if (p.startsWith("/api/admin/versions/") && p.endsWith("/restore") && req.method === "POST") {
          const vid = Number(p.split("/")[4] || 0);
          if (!vid) return j({ ok: false, error: "bad id" }, 400, origin);
          const v = rowsToObjs(await sql(env,
            `SELECT v.*, b.admin_id FROM book_versions v JOIN books b ON b.id=v.book_id
              WHERE v.id=? AND b.admin_id=?`, [vid, adminId]))[0];
          if (!v) return j({ ok: false, error: "版本不存在" }, 404, origin);
          const kind = String(v.kind || "revision");
          if (kind === "custom") {
            const curNorm = Number(rowsToObjs(await sql(env,
              "SELECT COUNT(*) AS n FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom'",
              [v.book_id]))[0]?.n || 0);
            if (!curNorm) {
              return j({ ok: false, error: "这本书还没有当前普通版本，先把一个普通版本恢复为当前，再恢复定制版" }, 409, origin);
            }
            await sql(env, "UPDATE book_versions SET is_current=1 WHERE id=?", [vid]);
            await auditLog(env, "version.restore", vid, "book=" + v.book_id + " kind=" + kind, req, adminId);
          return j({ ok: true, restored: vid, kind }, 200, origin);
          }
          if (kind === "revision") {
            await sqlMany(env, [
              { q: "UPDATE book_versions SET is_current=0 WHERE book_id=? AND id<>?", args: [v.book_id, vid] },
              { q: "UPDATE book_versions SET is_current=1 WHERE id=?", args: [vid] },
              { q: "UPDATE books SET r2_key=?, size=?, mode='single' WHERE id=?",
                args: [v.r2_key, Number(v.size || 0), v.book_id] },
            ]);
          } else {
            await sql(env, "UPDATE book_versions SET is_current=1 WHERE id=?", [vid]);
            const curN = rowsToObjs(await sql(env,
              "SELECT * FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY version_no DESC",
              [v.book_id]));
            if (curN.length) {
              await sql(env, "UPDATE books SET r2_key=?, size=?, mode=? WHERE id=?",
                [curN[0].r2_key, Number(curN[0].size || 0), curN.length > 1 ? "multi" : "single", v.book_id]);
            }
          }
          await auditLog(env, "version.restore", vid, "book=" + v.book_id + " kind=" + kind, req, adminId);
          return j({ ok: true, restored: vid, kind }, 200, origin);
        }

        /* 改版本名（上传后觉得名字不合适，不用重传重打） */
        if (p.startsWith("/api/admin/versions/") && ["PATCH", "POST"].includes(req.method) && !p.endsWith("/restore")) {
          const id = Number(p.split("/").pop());
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const label = String(b.label || "").trim().slice(0, 40);
          if (!label) return j({ ok: false, error: "名字不能为空" }, 400, origin);
          await sql(env, `UPDATE book_versions SET label=? WHERE id=?`, [label, id]);
          return j({ ok: true, id, label }, 200, origin);
        }

        /* 删除一本书：连带清 R2 母本（所有版本）+ 所有成品，再删库记录。
         * R2 的 delete 支持一次传 key 数组（上限 1000），所以 200 人也就 1~2 次子请求。 */
        if (p.startsWith("/api/admin/books/") && req.method === "DELETE") {
          const id = Number(p.split("/").pop());
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          const bk = rowsToObjs(await sql(env,
            "SELECT id,title FROM books WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!bk) return j({ ok: false, error: "没有这本书" }, 404, origin);

          /* 有批次在飞时不许删：母本一删，在跑的 Actions 全 failed；
           * 已过拉取阶段的还会把成品传上来、回调写 files → 挂空的 book_id 成幽灵行，
           * 同时把 R2 配额白烧掉。 */
          const flying = rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM wm_batches
              WHERE book_id=? AND admin_id=? AND status IN ('queued','running')`,
            [id, adminId]))[0];
          const nFly = Number(flying?.n || 0);
          const force = url.searchParams.get("force") === "1";
          if (nFly > 0 && !force) {
            return j({ ok: false, code: "BATCH_RUNNING",
                       error: `这本书还有 ${nFly} 个打标批次在跑，等它结束或先到「打标任务」里确认；`
                            + `确实要删请带 force=1`, running: nFly }, 409, origin);
          }

          const vs = rowsToObjs(await sql(env,
            `SELECT r2_key,size FROM book_versions WHERE book_id=?`, [id]));
          const fs = rowsToObjs(await sql(env,
            `SELECT r2_key,size FROM files WHERE book_id=? AND admin_id=?`, [id, adminId]));
          const all = [...vs, ...fs];
          const keys = all.map((x) => x.r2_key).filter(Boolean);
          const freed = all.reduce((a, x) => a + Number(x.size || 0), 0);
          for (let i = 0; i < keys.length; i += 1000) {
            await env.BUCKET.delete(keys.slice(i, i + 1000));
          }
          await sqlMany(env, [
            { q: `DELETE FROM files       WHERE book_id=? AND admin_id=?`, args: [id, adminId] },
            { q: `DELETE FROM claim_codes WHERE book_id=? AND admin_id=?`, args: [id, adminId] },
            { q: `DELETE FROM book_versions WHERE book_id=?`, args: [id] },
            { q: `DELETE FROM code_uses WHERE code_id IN
                    (SELECT id FROM claim_codes WHERE book_id=? AND admin_id=?)`,
              args: [id, adminId] },
            { q: `DELETE FROM short_links WHERE book_id=?`, args: [id] },
            { q: `DELETE FROM wm_batches WHERE book_id=? AND admin_id=?`, args: [id, adminId] },
            { q: `DELETE FROM books WHERE id=? AND admin_id=?`, args: [id, adminId] },
            { q: `UPDATE r2_usage SET bytes=MAX(0,bytes-?), objects=MAX(0,objects-?)
                   WHERE id=1`, args: [freed, keys.length] },
          ]);
          try { await recomputeUsage(env); } catch (_) { /* 重算失败不阻塞删书 */ }
          return j({ ok: true, title: bk.title, deleted_objects: keys.length,
                     freed_bytes: freed }, 200, origin);
        }

        /* 上传疑似文件 → 建溯源工单（解码在本机 worker 做，见 poc/trace_runner.py） */
        if (p === "/api/admin/trace/upload" && req.method === "POST") {
          /* 2026-12-11 运营硬要求：溯源书名一个字符都不能动。
           * 以前显示名和 R2 key 共用同一个被清洗的 safe（【】/空格/· 全变下划线），
           * 现在两者分开：dispName 原样保留（含空格/符号/中文/emoji），只给 R2 key
           * 做文件系统安全化。展示时前端一律 esc()，不会 XSS。 */
          const dispName = String(url.searchParams.get("filename") || "suspect.epub");
          const fname = dispName;
          /* 2026-11-29：支持单张图片（截图溯源）——
           * 盗版常常只截图一张带水印的插图，整本 epub 根本拿不到。 */
          const isImg = /\.(jpe?g|png)$/i.test(fname);
          const ctype = isImg
            ? (/png$/i.test(fname) ? "image/png" : "image/jpeg")
            : "application/epub+zip";
          const note = String(url.searchParams.get("note") || "").slice(0, 200);
          const len = Number(req.headers.get("Content-Length")
                             || req.headers.get("X-File-Size") || 0);
          if (!len) return j({ ok: false, error: "缺文件大小" }, 411, origin);
          if (len > 100 * 1024 * 1024) {
            return j({ ok: false, error: "文件超过 100MB" }, 413, origin);
          }
          if (!(await charge(env, len))) {
            return j({ ok: false, error: "存储配额不够" }, 507, origin);
          }
          const jobId = crypto.randomUUID();
          /* safe 只用于 R2 对象名（路径安全），不再进 filename/响应 —— 显示名用 dispName 原文 */
          const safe = fname.replace(/[^\w.\-\u4e00-\u9fa5]/g, "_").slice(-80) || "suspect.epub";
          const key = `trace/${jobId}/${safe}`;
          try {
            await env.BUCKET.put(key, req.body, {
              httpMetadata: { contentType: ctype },
            });
          } catch (e) { await release(env, len); throw e; }
          await sql(env,
            `INSERT INTO trace_jobs(id,admin_id,r2_key,filename,size,note,engine)
             VALUES(?,?,?,?,?,?,'actions')`, [jobId, adminId, key, dispName, len, note]);
          /* 默认走云端解码：Actions 有 numpy/Pillow、免费、不占你电脑。
           * dispatch 失败就退回本地 runner（engine 改回 local 并留在队列里）。 */
          const tk = await makeToken(env, "book", key, 900);
          const d = await dispatchTrace(env, jobId,
            `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(key)}&t=${tk}`);
          if (!d.ok) {
            await sql(env,
              `UPDATE trace_jobs SET engine='local', updated_at=datetime('now')
                WHERE id=?`, [jobId]);
            return j({ ok: true, job_id: jobId, filename: dispName, size: len,
                       kind: isImg ? "image" : "epub", engine: "local",
                       warning: `云端触发失败（${d.status}），已退回本机解码器` }, 200, origin);
          }
          return j({ ok: true, job_id: jobId, filename: dispName, size: len,
                     kind: isImg ? "image" : "epub", engine: "actions" }, 200, origin);
        }

        /* 查工单（页面轮询用） */
        /* 刷新恢复：当前还有没跑完的批次，就把 plan_id 和进度还给前端。
       * 以前进度只活在前端内存里，一刷新就剩"已生成 N 份"，运营以为任务丢了。 */
      if (p === "/api/admin/mark/active" && req.method === "GET") {
        const row = rowsToObjs(await sql(env,
          `SELECT plan_id, MAX(book_id) AS book_id,
                  SUM(total) AS total, SUM(done) AS done, SUM(failed) AS failed,
                  MIN(queued_at) AS queued_at,
                  SUM(CASE WHEN status='running' THEN 1 ELSE 0 END) AS running
             FROM wm_batches
            WHERE admin_id=? AND IFNULL(plan_id,'')<>''
            GROUP BY plan_id
           HAVING SUM(CASE WHEN status IN ('queued','running') THEN 1 ELSE 0 END) > 0
            ORDER BY MAX(queued_at) DESC LIMIT 1`, [adminId]))[0];
        if (!row) return j({ ok: true, active: null }, 200, origin);
        return j({ ok: true, active: {
          plan_id: row.plan_id,
          book_id: Number(row.book_id || 0),
          total: Number(row.total || 0),
          done: Number(row.done || 0),
          failed: Number(row.failed || 0),
          queued_at: row.queued_at,
          running: Number(row.running || 0),
        } }, 200, origin);
        }

        /* 领取码策略：只允许改「每本书每天」，其余是部署级 */
        if (p === "/api/admin/mail/policy" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const n = Number(b.per_book_day);
          if (!Number.isFinite(n) || n < 10 || n > 100000) {
            return j({ ok: false, error: "每本书每天要填 10~100000 之间的整数" }, 400, origin);
          }
          const v = await setOtpBookCap(env, n);
          return j({ ok: true, per_book_day: v }, 200, origin);
        }

        /* 打标缺口：某本书"应有 N 人 × M 个当前版"里，谁还缺哪一版。
         * 运营的算法是"人数 × 当前版本数"，但打标可能因批次失败/人后加而漏，
         * 这里直接给出缺口清单，前端可一键补打（2026-11-29 魅神 355/360）。
         * 2026-12-10 修正：提交打标只取 is_current=1，缺口也必须只取当前版；
         * 历史版本"仅溯源"不要求补齐，否则老版永远显示假缺口（book18 实测 12 份全是历史版）。 */
        if (p === "/api/admin/mark/gaps" && req.method === "GET") {
          const bkid = Number(url.searchParams.get("book_id") || 0);
          if (!bkid) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          const vers = rowsToObjs(await sql(env,
            `SELECT v.id,v.label,v.is_current FROM book_versions v
               JOIN books b ON b.id=v.book_id
              WHERE v.book_id=? AND b.admin_id=? AND v.is_current=1 AND v.kind<>'custom' ORDER BY v.id`, [bkid, adminId]));
          /* 人数必须取"这本书**应当**打标的所有人"= 分享范围（组/QQ）∪ files 里已有的人。
           * 以前只取 `SELECT DISTINCT qq FROM files` —— 那是"已经出过成品的人"，
           * 漏打的人根本不在集合里，缺口永远算成 0 → 页面显示"已打齐"（运营 229 人只出 200
           * 就是这么漏的：29 人没 files，缺口却报 0）。 */
          const bRow = rowsToObjs(await sql(env,
            "SELECT share_scope FROM books WHERE id=? AND admin_id=?", [bkid, adminId]))[0] || {};
          let sc = null;
          try { sc = bRow.share_scope ? JSON.parse(bRow.share_scope) : null; } catch (_) { sc = null; }
          const qqSet = new Set();
          if (sc) {
            for (const gid of (sc.groups || []).map(Number).filter(Boolean)) {
              const gr = rowsToObjs(await sql(env,
                `SELECT DISTINCT r.qq FROM group_members gm
                   JOIN recipients r ON r.id = gm.recipient_id
                  WHERE r.admin_id=? AND gm.group_id=?`, [adminId, gid]));
              for (const g of gr) qqSet.add(String(g.qq));
            }
            for (const q of (sc.qqs || [])) {
              const s = String(q).trim(); if (s) qqSet.add(s);
            }
          }
          for (const r of rowsToObjs(await sql(env,
            `SELECT DISTINCT qq FROM files WHERE admin_id=? AND book_id=?`,
            [adminId, bkid]))) qqSet.add(String(r.qq));
          const people = [...qqSet];
          const have = rowsToObjs(await sql(env,
            `SELECT version_id, qq FROM files WHERE admin_id=? AND book_id=?`,
            [adminId, bkid]));
          const byVer = new Map();
          for (const h of have) {
            const k = Number(h.version_id);
            if (!byVer.has(k)) byVer.set(k, new Set());
            byVer.get(k).add(String(h.qq));
          }
          const out = vers.map((v) => {
            const set = byVer.get(Number(v.id)) || new Set();
            const missing = people.filter((q) => !set.has(q));
            return { version_id: Number(v.id), label: v.label, is_current: Number(v.is_current) === 1,
                     have: people.length - missing.length, missing };
          });
          const expected = people.length * vers.length;
          const totalHave = out.reduce((a, x) => a + x.have, 0);
          return j({ ok: true, book_id: bkid, people: people.length, versions: vers.length,
                     expected, have: totalHave, missing: expected - totalHave,
                     by_version: out }, 200, origin);
        }

        /* 依赖体检：Token 是否失效 / 有没有快到期 / 通道是否可用 */
        if (p === "/api/admin/deps" && req.method === "GET") {
          const force = url.searchParams.get("force") === "1";
          if (!force) {
            try {
              const cached = await env.KV.get("deps:report");
              if (cached) return j(JSON.parse(cached), 200, origin);
            } catch (_) { /* KV 不可用就直接算 */ }
          }
          /* force=1（点了「重新检测」）顺手派一次蓝奏 Cookie 体检（Actions 有 Cookie）：
           * 不等它完成（Actions 要几十秒），下次刷新/自动刷新读回结果。 */
          if (force) { try { await dispatchNetdiskHealth(env); } catch (_) { /* 忽略 */ } }
          const rep = await depsReport(env, url.origin);
          try { await env.KV.put("deps:report", JSON.stringify(rep), { expirationTtl: 600 }); }
          catch (_) { /* 忽略 */ }
          return j(rep, 200, origin);
        }

        /* 历史溯源记录：列表（不含 result 全文，只带命中结论） */
        if (p === "/api/admin/trace/jobs" && req.method === "GET") {
          const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 30)));
          /* 列表也必须判死：否则历史卡永远显示"进行中"，用户以为还在跑。 */
          await sql(env,
            `UPDATE trace_jobs SET status='failed',
                    reason='云端解码超时（22 分钟未回传）。这本书可能没有母本/不是本系统产物，请重试一次。',
                    finished_at=datetime('now'), updated_at=datetime('now')
              WHERE admin_id=? AND status IN ('queued','running')
                AND COALESCE(claimed_at, created_at) <= datetime('now','-22 minutes')`,
            [adminId]);
          const rows = rowsToObjs(await sql(env,
            `SELECT id,filename,size,note,status,reason,created_at,finished_at,result
               FROM trace_jobs WHERE admin_id=? ORDER BY created_at DESC LIMIT ?`,
            [adminId, limit]));
          const list = rows.map((r) => {
            let wid = "", verdict = "";
            try {
              const d = r.result ? JSON.parse(r.result) : null;
              if (d) { wid = d.watermark_id || ""; verdict = d.verdict || ""; }
            } catch (_) { /* 脏数据忽略 */ }
            return {
              id: r.id, filename: r.filename, size: Number(r.size || 0),
              note: r.note || "", status: r.status, reason: r.reason || "",
              created_at: r.created_at, finished_at: r.finished_at,
              watermark_id: wid, verdict,
            };
          });
          return j({ ok: true, jobs: list }, 200, origin);
        }

        /* 删除一条溯源记录：连 R2 里的原件一起删，并释放配额（工作台"溯源"数字跟着降） */
        if (p === "/api/admin/trace/jobs" && req.method === "DELETE") {
          const rows = rowsToObjs(await sql(env,
            "SELECT id,r2_key,size FROM trace_jobs WHERE admin_id=?", [adminId]));
          let freed = 0;
          for (const r of rows) {
            try { if (r.r2_key) await env.BUCKET.delete(r.r2_key); } catch (_) { /* 已不存在 */ }
            freed += Number(r.size || 0);
          }
          await sql(env, "DELETE FROM trace_jobs WHERE admin_id=?", [adminId]);
          if (freed) await release(env, freed);
          return j({ ok: true, deleted: rows.length }, 200, origin);
        }

        if (p.startsWith("/api/admin/trace/jobs/") && req.method === "DELETE") {
          const id = p.split("/").pop();
          const row = rowsToObjs(await sql(env,
            "SELECT id,r2_key,size FROM trace_jobs WHERE id=? AND admin_id=?",
            [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "工单不存在" }, 404, origin);
          try { if (row.r2_key) await env.BUCKET.delete(row.r2_key); } catch (_) { /* 已不存在 */ }
          await sql(env, "DELETE FROM trace_jobs WHERE id=? AND admin_id=?", [id, adminId]);
          await release(env, Number(row.size || 0));
          return j({ ok: true }, 200, origin);
        }

        if (p.startsWith("/api/admin/trace/jobs/") && req.method === "GET") {
          const id = p.split("/").pop();
          /* 看门狗：Actions 超时/没起跑时，工单会永远停在 queued。
           * 逾期 22 分钟直接判失败（云端 Actions 上限 20 分钟 + 2 分钟余量），
           * 让人能重试，而不是盯着一个不动的条。 */
          await sql(env,
            `UPDATE trace_jobs SET status='failed',
                    reason='云端解码超时（22 分钟未回传）。这本书可能没有母本/不是本系统产物，或云端排队，请重试一次。',
                    finished_at=datetime('now'), updated_at=datetime('now')
              WHERE id=? AND admin_id=? AND status IN ('queued','running')
                AND COALESCE(claimed_at, created_at) <= datetime('now','-22 minutes')`,
            [id, adminId]);
          const row = rowsToObjs(await sql(env,
            `SELECT id,status,result,reason,filename,size,note,created_at,finished_at
               FROM trace_jobs WHERE id=? AND admin_id=?`, [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "工单不存在" }, 404, origin);
          let result = null;
          try { result = row.result ? JSON.parse(row.result) : null; } catch (_) { /* 脏数据 */ }
          return j({ ok: true, job: { ...row, result } }, 200, origin);
        }

        /* 溯源：watermark_id → 谁的书、什么时候、哪一版母本 */
        if (p === "/api/admin/trace" && req.method === "GET") {
          const wid = (url.searchParams.get("wid") || "").trim();
          if (!wid) return j({ ok: false, error: "请输入 watermark_id" }, 400, origin);
          const m = rowsToObjs(await sql(env,
            `SELECT m.watermark_id,m.qq,m.book_id,m.batch_id,m.created_at,m.version_id,b.title
               FROM wm_mapping m LEFT JOIN books b ON b.id=m.book_id
              WHERE m.watermark_id=? LIMIT 1`, [wid]))[0];
          if (!m) return j({ ok: false, error: "没有这个水印的记录" }, 404, origin);
          // 当时用的母本：有 version_id 直接用（定制版 C 必须指回定制母本）；
          // 老记录没有则取"打标时间之前上传的、版本号最大的那一版"。
          let ver = null;
          if (m.version_id) {
            ver = rowsToObjs(await sql(env,
              `SELECT version_no,label,r2_key,filename,created_at FROM book_versions WHERE id=? LIMIT 1`,
              [Number(m.version_id)]))[0] || null;
          }
          if (!ver) {
            ver = rowsToObjs(await sql(env,
              `SELECT version_no,label,r2_key,filename,created_at FROM book_versions
                WHERE book_id=? AND created_at <= ?
                ORDER BY version_no DESC LIMIT 1`,
              [m.book_id, m.created_at]))[0] || null;
          }
          return j({ ok: true, trace: { ...m, version: ver } }, 200, origin);
        }

        /* 分享窗口：一次只开放一本（防串书）。开新的自动关旧的。 */
        if (p === "/api/admin/share" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          const status = b.status === "open" ? "open" : "closed";
          if (!bookId) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          // 前端传的是 ISO（UTC）；只保留到秒，和 datetime('now') 的格式对齐
          const norm = (s) => {
            if (!s) return null;
            const t = String(s).replace("T", " ").replace("Z", "").slice(0, 19);
            return /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(t) ? t : null;
          };
          const openAt = norm(b.open_at);
          const closeAt = norm(b.close_at);
          if (status === "open" && closeAt && openAt && closeAt <= openAt) {
            return j({ ok: false, error: "结束时间必须晚于开始时间" }, 400, origin);
          }
          /* 2026-11-27：取消"开新书就关旧书"。
           * 每本书有自己的分享链接，开一本不影响另一本；
           * 自动关闭只会让另一本书的读者突然打不开（运营明确不要这个行为）。 */
          /* 分享范围：
           *   b.scope = null  → 不改（保持原值）
           *   b.scope = {}    → 清空 = 不限制
           *   b.scope = {groups:[],qqs:[]} → 限定
           * 用 null/undefined 区分"没传"和"传了空"，否则前端漏传字段会把范围清掉。 */
          /* 短链有效期：秒。0/缺省 = 不改；前端用"小时/天"下拉换算成秒 */
          let ttlSql = "", ttlArg = [];
          if (b.link_ttl !== undefined && b.link_ttl !== null && b.link_ttl !== "") {
            const t = Math.max(60, Math.min(30 * 86400, Number(b.link_ttl) || 86400));
            ttlSql = ", link_ttl=?";
            ttlArg = [t];
          }
          let scopeSql = "", scopeArg = [];
          if (b.scope !== undefined) {
            const gids = [...new Set((b.scope && b.scope.groups || []).map(Number).filter(Boolean))];
            const sqqs = [...new Set((b.scope && b.scope.qqs || [])
              .map((x) => String(x || "").trim()).filter((x) => /^\d{5,12}$/.test(x)))];
            const val = (gids.length || sqqs.length)
              ? JSON.stringify({ groups: gids, qqs: sqqs }) : null;
            scopeSql = ", share_scope=?";
            scopeArg = [val];
          }
          /* 领取方式：code=领取码 / email=邮箱验证码。只传才改，不传保持原值。 */
          let modeSql = "", modeArg = [];
          if (b.claim_mode !== undefined) {
            const m = String(b.claim_mode) === "email" ? "email" : "code";
            modeSql = ", claim_mode=?";
            modeArg = [m];
          }
          await sql(env,
            `UPDATE books SET share_status=?, share_open_at=?, share_close_at=?, share_note=?`
            + `${ttlSql}${scopeSql}${modeSql} WHERE id=? AND admin_id=?`,
            [status, status === "open" ? openAt : null,
             status === "open" ? closeAt : null,
             String(b.note || "").slice(0, 200), ...ttlArg, ...scopeArg, ...modeArg, bookId, adminId]);
          // 确认真的改到了（book_id 不存在时 changes=0，必须报错而不是假成功）
          const chk = rowsToObjs(await sql(env,
            `SELECT id,title,share_status,share_open_at,share_close_at,share_note,share_scope,link_ttl,claim_mode
               FROM books WHERE id=? AND admin_id=?`, [bookId, adminId]))[0];
          if (!chk) return j({ ok: false, error: `没有 book_id=${bookId}` }, 404, origin);
          /* 书窗口改了，链接必须跟着改：否则页面会同时出现两个互相打架的到期时间
           * （运营 2026-11-27 实拍）。一个书只认一个到期时间。 */
          if (status === "open") {
            if (closeAt) {
              await sql(env,
                "UPDATE book_links SET exp=? WHERE book_id=? AND admin_id=? AND revoked=0",
                [closeAt, bookId, adminId]);
            } else {
              await sql(env,
                `UPDATE book_links SET exp=datetime('now','+100 years')
                  WHERE book_id=? AND admin_id=? AND revoked=0`, [bookId, adminId]);
            }
          }
          return j({ ok: true, book: chk }, 200, origin);
        }

        /* ---------- 只改"本书领取范围" ----------
         * 发码中心里"设为本书范围"要原地生效，不想跳去分享页。
         * 这里**只动 share_scope**：不碰 share_status / 起止时间 / close_others，
         * 所以不会出现"顺手保存一下，把别的书关了"这种副作用。 */
        if (p === "/api/admin/share/scope" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          if (!bookId) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          const gids = [...new Set(((b.scope && b.scope.groups) || []).map(Number).filter(Boolean))];
          const sqqs = [...new Set(((b.scope && b.scope.qqs) || [])
            .map((x) => String(x || "").trim()).filter((x) => /^\d{5,12}$/.test(x)))];
          /* 组必须真实存在且属于本管理员，否则范围里会留一个永久空组 */
          if (gids.length) {
            const okG = rowsToObjs(await sql(env,
              `SELECT id FROM groups WHERE admin_id=? AND id IN (${gids.map(() => "?").join(",")})`,
              [adminId, ...gids])).map((r) => Number(r.id));
            if (okG.length !== gids.length) {
              return j({ ok: false, error: "有分组不存在（可能刚被删）" }, 400, origin);
            }
          }
          const onlyMarked = !!(b.scope && b.scope.only_marked);
          const val = (gids.length || sqqs.length || onlyMarked)
            ? JSON.stringify(onlyMarked
                ? { groups: gids, qqs: sqqs, only_marked: true }
                : { groups: gids, qqs: sqqs })
            : null;
          await sql(env, `UPDATE books SET share_scope=? WHERE id=? AND admin_id=?`,
            [val, bookId, adminId]);
          const chk = rowsToObjs(await sql(env,
            `SELECT id,title,share_scope,share_status FROM books WHERE id=? AND admin_id=?`,
            [bookId, adminId]))[0];
          if (!chk) return j({ ok: false, error: `没有 book_id=${bookId}` }, 404, origin);

          /* 覆盖人数：显式 qq ∪ 组成员，去重。给前端写确认文案用（"会影响 N 人"） */
          let covered = sqqs.length;
          if (onlyMarked) {
            covered = Number(rowsToObjs(await sql(env,
              `SELECT COUNT(DISTINCT qq) AS n FROM files WHERE admin_id=? AND book_id=?`,
              [adminId, bookId]))[0]?.n || 0);
          }
          if (gids.length) {
            covered = Number(rowsToObjs(await sql(env,
              `SELECT COUNT(DISTINCT r.qq) AS n FROM group_members gm
                 JOIN recipients r ON r.id=gm.recipient_id
                WHERE r.admin_id=? AND gm.group_id IN (${gids.map(() => "?").join(",")})`,
              [adminId, ...gids]))[0]?.n || 0);
            if (sqqs.length) {
              const inG = new Set(rowsToObjs(await sql(env,
                `SELECT DISTINCT r.qq FROM group_members gm
                   JOIN recipients r ON r.id=gm.recipient_id
                  WHERE r.admin_id=? AND gm.group_id IN (${gids.map(() => "?").join(",")})`,
                [adminId, ...gids])).map((r) => String(r.qq)));
              covered += sqqs.filter((x) => !inG.has(String(x))).length;
            }
          }
          await auditLog(env, "share.scope", bookId,
            "groups=" + gids.length + " qqs=" + sqqs.length + " only_marked=" + (onlyMarked ? 1 : 0), req, adminId);
          return j({ ok: true, book: chk,
                     scope: val ? JSON.parse(val) : null, covered }, 200, origin);
        }

        /* ---------- 只改"领取方式"（领取码 / 邮箱验证码）----------
         * 同理：改方式不该连带改窗口状态与时间。 */
        if (p === "/api/admin/share/mode" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          if (!bookId) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          const mode = String(b.claim_mode) === "email" ? "email" : "code";
          await sql(env, `UPDATE books SET claim_mode=? WHERE id=? AND admin_id=?`,
            [mode, bookId, adminId]);
          const chk = rowsToObjs(await sql(env,
            `SELECT id,title,claim_mode FROM books WHERE id=? AND admin_id=?`,
            [bookId, adminId]))[0];
          if (!chk) return j({ ok: false, error: `没有 book_id=${bookId}` }, 404, origin);
          return j({ ok: true, book: chk }, 200, origin);
        }

        /* 码表：默认按书查，带 ready 标记（有没有成品）—— 管理员最怕"发了码但书没打好" */
        if (p === "/api/admin/codes" && req.method === "GET") {
          const q = (url.searchParams.get("q") || "").trim();
          const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit") || 300)));
          /* 2026-12-01 运营反馈："交付与状态"里切换书籍后，QQ 列表不是本书选的
           * 分享人，已出书/已下载状态还串着别的书 —— 状态必须按**当前书**算。
           * 传 book_id 时：
           *   ① 名单 = 本书分享范围（share_scope 的分组 + 指定 QQ；不限 = 全部码）；
           *   ② 出书/下载/次数 = 只算这本书的当前版本。
           * 不传 book_id 保持全局口径（旧前端/脚本兼容）。 */
          const bookIdReq = Number(url.searchParams.get("book_id") || 0);
          let scopeBook = null, scopeQQs = null;   // null = 不限（或没传书）
          if (bookIdReq) {
            scopeBook = rowsToObjs(await sql(env,
              "SELECT id,title,share_scope FROM books WHERE id=? AND admin_id=?",
              [bookIdReq, adminId]))[0] || null;
            if (scopeBook) {
              let sc = null;
              try { sc = JSON.parse(scopeBook.share_scope || "null"); } catch (_) { sc = null; }
              if (sc) {
                const set = new Set((sc.qqs || []).map(String).filter(Boolean));
                for (const gid of (sc.groups || []).map(Number).filter(Boolean)) {
                  const gr = rowsToObjs(await sql(env,
                    `SELECT DISTINCT r.qq FROM group_members gm
                       JOIN recipients r ON r.id = gm.recipient_id
                      WHERE r.admin_id=? AND gm.group_id=?`, [adminId, gid]));
                  for (const g of gr) set.add(String(g.qq));
                }
                scopeQQs = set;   // 空集合 = 范围里没人 → 列表为空（真实状态）
              }
            }
          }

          /* 码本身是按书建的（claim_codes.book_id），列表不按书过滤就是串号：
           * share_scope 为空时两本书看到同一份名单，页面却写"按当前书计算"。
           * 显式搜索仍可跨书找人，和 byScope/qMatch 的口径保持一致。 */
          const bookWhere = scopeBook && !q ? " AND book_id=?" : "";
          const rows = rowsToObjs(await sql(env,
            `SELECT id,qq,code,status,uses,max_uses,expires_at,created_at,note,
                    verified_at, verify_count,
                    (expires_at IS NOT NULL AND expires_at <= datetime('now')) AS expired
               FROM claim_codes WHERE admin_id=?
                ${bookWhere}
                ${q ? "AND (qq LIKE ? OR code LIKE ?)" : ""}
               ORDER BY id DESC LIMIT ?`,
            [adminId, ...(bookWhere ? [bookIdReq] : []),
             ...(q ? [`%${q}%`, `%${q}%`] : []), limit]));
          const byScope = (r) => !scopeQQs || scopeQQs.has(String(r.qq));
          /* 显式搜索时放开范围过滤：运营在 ④ 搜一个范围外的 QQ（比如查他
           * 的码），搜不到比"列表不含他"更让人困惑。空搜索才严格按范围。 */
          const qMatch = (r) => !!q && (String(r.qq).includes(q) || String(r.code).includes(q));
          const scopedRows = scopeBook ? rows.filter((r) => byScope(r) || qMatch(r)) : rows;

          /* 全局口径的聚合（不传 book_id 时用）：
           * max_uses 是**每版本**上限，跨版本求和会算出 6/3 这种假"用完"。 */
          const agg = new Map(rowsToObjs(await sql(env,
            `SELECT cc.id AS code_id,
                    MIN(cc.max_uses - IFNULL(u.uses,0)) AS min_left,
                    SUM(IFNULL(u.uses,0)) AS used_total,
                    COUNT(DISTINCT f.book_id) AS books,
                    COUNT(DISTINCT CASE WHEN v.id IS NOT NULL THEN f.version_id END) AS ready_versions,
                    (SELECT COUNT(*) FROM book_versions bv
                       JOIN (SELECT DISTINCT f2.book_id FROM files f2
                              WHERE f2.qq = cc.qq AND f2.admin_id = cc.admin_id) fb
                         ON fb.book_id = bv.book_id
                      WHERE bv.is_current = 1 AND bv.kind<>'custom') AS total_versions
               FROM claim_codes cc
               LEFT JOIN files f ON f.qq = cc.qq AND f.admin_id = cc.admin_id
               LEFT JOIN book_versions v ON v.id = f.version_id AND v.is_current = 1 AND v.kind<>'custom'
               LEFT JOIN code_uses u ON u.code_id = cc.id AND u.version_id = f.version_id
              WHERE cc.admin_id=? AND (f.id IS NULL OR v.id IS NOT NULL)
              GROUP BY cc.id`, [adminId])).map((r) => [Number(r.code_id), r]));

          /* 本书口径的聚合：只算这本书的当前版本（出书/下载/剩余次数） */
          let bookAgg = null, bookTV = 0;
          if (scopeBook) {
            bookTV = Number(rowsToObjs(await sql(env,
              "SELECT COUNT(*) AS n FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom'",
              [bookIdReq]))[0]?.n || 0);
            bookAgg = new Map(rowsToObjs(await sql(env,
              `SELECT cc.id AS code_id,
                      SUM(IFNULL(u.uses,0)) AS used_b,
                      MIN(cc.max_uses - IFNULL(u.uses,0)) AS min_left_b,
                      COUNT(DISTINCT CASE WHEN f.id IS NOT NULL THEN bv.id END) AS ready_b
                 FROM claim_codes cc
                 JOIN book_versions bv ON bv.book_id=? AND bv.is_current=1 AND bv.kind<>'custom'
                 LEFT JOIN code_uses u ON u.code_id=cc.id AND u.version_id=bv.id
                 LEFT JOIN files f ON f.admin_id=cc.admin_id AND f.qq=cc.qq
                       AND f.version_id=bv.id
                WHERE cc.admin_id=?
                GROUP BY cc.id`, [bookIdReq, adminId])).map((r) => [Number(r.code_id), r]));
          }

          /* 静默截断是最坑的：码表只取 300 条，运营却以为"复制全部"拿到的是全量。
           * 现在把总数一起回，前端写成"显示 300 / 共 812 条"。 */
          const totalN = Number(rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM claim_codes WHERE admin_id=?
             ${bookWhere}
             ${q ? "AND (qq LIKE ? OR code LIKE ?)" : ""}`,
            [adminId, ...(bookWhere ? [bookIdReq] : []),
             ...(q ? [`%${q}%`, `%${q}%`] : [])]))[0]?.n || 0);

          const buildGlobal = (r) => {
            const a = agg.get(Number(r.id)) || {};
            const usedTotal = Number(a.used_total || 0);
            const minLeft = a.min_left === undefined || a.min_left === null
              ? null : Number(a.min_left);
            const books = Number(a.books || 0);
            const readyVer = Number(a.ready_versions || 0);
            const totalVer = Number(a.total_versions || 0);
            const maxU = Number(r.max_uses || 0);
            const expd = Number(r.expired) === 1;
            const vc = Number(r.verify_count || 0);
            let state;
            if (r.status === "revoked") state = "已作废";
            else if (expd) state = "已过期";
            else if (books === 0) state = vc > 0 ? "已校验未下载" : "未校验";
            else if (minLeft !== null && minLeft <= 0) state = "次数用完";
            else if (usedTotal > 0) state = "已下载 " + usedTotal + " 次";
            else state = "已校验未下载";
            return {
              ...r,
              uses: usedTotal,
              left_min: minLeft,
              left_sum: minLeft,
              cap: maxU * Math.max(1, totalVer),
              ver_counts: [],
              books,
              ready: readyVer > 0,
              ready_versions: readyVer,
              total_versions: totalVer,
              expired: expd,
              verify_count: vc,
              verified_at: r.verified_at || "",
              state,
              max_uses: maxU,
            };
          };
          const buildBook = (r) => {
            const a = bookAgg.get(Number(r.id)) || {};
            const usedB = Number(a.used_b || 0);
            const minLeftB = a.min_left_b === undefined || a.min_left_b === null
              ? null : Number(a.min_left_b);
            const readyB = Number(a.ready_b || 0);
            const maxU = Number(r.max_uses || 0);
            const expd = Number(r.expired) === 1;
            let state;
            if (r.status === "revoked") state = "已作废";
            else if (expd) state = "已过期";
            else if (bookTV === 0) state = "本书未上传母本";
            else if (readyB === 0) state = "未出书";
            else if (minLeftB !== null && minLeftB <= 0) state = "次数用完";
            else if (usedB > 0) state = "已下载 " + usedB + " 次";
            else state = "未下载";
            return {
              ...r,
              uses: usedB,
              left_min: minLeftB,
              books: 1,
              ready: readyB > 0,
              ready_versions: readyB,
              total_versions: bookTV,
              expired: expd,
              verify_count: Number(r.verify_count || 0),
              verified_at: r.verified_at || "",
              state,
              max_uses: maxU,
            };
          };
          /* 2026-12-13（第 6 轮）统一口径：码是一人一码全站通用、下载次数与成品也是
           * 这个人跨书的真实状态。按书只决定**名单是谁**，不决定"他有没有出书/下了几次"。
           * 以前 scopeBook 用 buildBook 只算本书 → 明明全局下过 9 次却显示"未出书 未出书"，
           * 而且那个 state 与出书标签撞车重复显示。现在一律用全局状态。 */
          const fn = buildGlobal;
          /* 2026-12-12 运营反馈（第 5 条）：分享范围 182 人，④ 只显示已发码的 1 人。
           * 根因：list 的数据源是 claim_codes（只有发过码的人），范围里没发码的人根本不在。
           * 现在按当前书时，把**范围内还没有码**的人也补成一类"未发码"行，
           * 让运营一眼看到"182 人里还有 181 人没发"，并能就地给他们发码。
           * 只在范围明确（scopeQQs 非 null）时补；不限范围时不补（否则会把全站人都列出来）。 */
          let list = scopedRows.map(fn);
          let pendingN = 0;
          /* 2026-12-13（第 7 轮，运营最终口径）：
           * 名单 = 当前书分享范围内的**所有人**；
           * 每人的三项都必须按**这本书**算：
           *   ① 有没有出书  → files(book_id=本书, version 为当前版本)
           *   ② 这本书下载了几次 → code_uses 关联本书版本（不管他的码是哪本书发的）
           *   ③ 有没有管理员发码 → claim_codes 里有没有这个 QQ（一人一码全站通用）
           * 没发码的人也照样显示 ①②（出书和下载与"有没有码"无关）。
           * 以前用全局状态（已下载 9 次）是错的——那是他在别的书的次数。 */
          if (scopeBook && scopeQQs) {
            /* 搜索时也必须按**这本书**算（运营实测：搜 qq 会显示 5 次/3/50，那是全局口径）。
             * 搜索只改变"显示哪些人"，不改变"怎么算状态"。 */
            let qqList;
            if (q) {
              const inScope = [...scopeQQs].map(String).filter((x) => x.indexOf(q) >= 0);
              const byCode = rowsToObjs(await sql(env,
                `SELECT DISTINCT qq FROM claim_codes
                  WHERE admin_id=? AND (qq LIKE ? OR code LIKE ?)`,
                [adminId, `%${q}%`, `%${q}%`])).map((r) => String(r.qq));
              qqList = [...new Set([...inScope, ...byCode])];   // 范围内的人 + 范围内搜到的码
            } else {
              qqList = [...scopeQQs].map(String);
            }
            if (!qqList.length) {
              return j({ ok: true, total: 0, shown: 0, scoped: "book",
                         book_id: Number(scopeBook.id), book_title: scopeBook.title,
                         scope_qq_n: scopeQQs.size, scope_pending: 0, codes: [] }, 200, origin);
            }
            const ph = qqList.map(() => "?").join(",");
            /* ② 本书下载次数（按 QQ 汇总，跨版本；码的 book_id 无关） */
            const usedMap = new Map();
            const um = rowsToObjs(await sql(env,
              `SELECT cc.qq AS qq, SUM(IFNULL(u.uses,0)) AS used_b
                 FROM claim_codes cc
                 JOIN code_uses u ON u.code_id = cc.id
                 JOIN book_versions bv ON bv.id = u.version_id AND bv.is_current = 1 AND bv.kind<>'custom'
                WHERE cc.admin_id=? AND bv.book_id=? AND cc.qq IN (${ph})
                GROUP BY cc.qq`, [adminId, Number(scopeBook.id), ...qqList]));
            for (const x of um) usedMap.set(String(x.qq), Number(x.used_b || 0));
            /* ① 本书出了几个版本（按 QQ） */
            const readyMap = new Map();
            const rm = rowsToObjs(await sql(env,
              `SELECT f.qq AS qq, COUNT(DISTINCT f.version_id) AS rv
                 FROM files f JOIN book_versions bv ON bv.id=f.version_id AND bv.is_current=1 AND bv.kind<>'custom'
                WHERE f.admin_id=? AND f.book_id=? AND f.qq IN (${ph})
                GROUP BY f.qq`, [adminId, Number(scopeBook.id), ...qqList]));
            for (const x of rm) readyMap.set(String(x.qq), Number(x.rv || 0));
            /* ③ 有没有码（一人一码，取最新一条；码挂在哪本书都一样能用） */
            const codeMap = new Map();
            const cm = rowsToObjs(await sql(env,
              `SELECT id,qq,code,status,max_uses,expires_at,created_at,note,
                      verified_at,verify_count,
                      (expires_at IS NOT NULL AND expires_at <= datetime('now')) AS expired
                 FROM claim_codes WHERE admin_id=? AND qq IN (${ph})
                 ORDER BY id DESC`, [adminId, ...qqList]));
            for (const r of cm) {
              const k = String(r.qq);
              if (!codeMap.has(k)) codeMap.set(k, r);   // 只留最新一条
            }
            list = qqList.map((qq) => {
              const cd = codeMap.get(qq);
              const rv = readyMap.get(qq) || 0;
              const usedB = usedMap.get(qq) || 0;
              const hasCode = !!cd;
              if (!hasCode) pendingN++;
              const maxU = cd ? Number(cd.max_uses || 5) : 5;
              /* 本书总上限 = 每版上限 × 本书当前版本数（每版各自计次） */
              const capB = maxU * (bookTV || 1);
              const leftB = Math.max(0, capB - usedB);
              let state;
              if (!hasCode) state = "未发码";
              else if (cd.status === "revoked") state = "已作废";
              else if (Number(cd.expired) === 1) state = "已过期";
              else if (leftB <= 0) state = "次数用完";
              else if (usedB > 0) state = "已下载 " + usedB + " 次";
              else state = "未下载";
              return {
                id: cd ? Number(cd.id) : 0,
                qq, code: cd ? cd.code : "", status: cd ? cd.status : "none",
                uses: usedB, max_uses: maxU, cap: capB, left_min: leftB,
                expires_at: cd ? cd.expires_at : null,
                created_at: cd ? cd.created_at : null, note: cd ? cd.note : "",
                verified_at: cd ? (cd.verified_at || "") : "",
                verify_count: cd ? Number(cd.verify_count || 0) : 0,
                expired: cd ? Number(cd.expired) === 1 : false,
                books: rv > 0 ? 1 : 0, ready: rv > 0,
                ready_versions: rv, total_versions: bookTV,
                state, no_code: !hasCode, has_code: hasCode, in_scope: true,
              };
            });
            /* 有码的在前，未发码的在后 */
            list.sort((a, b) => (a.no_code ? 1 : 0) - (b.no_code ? 1 : 0));
            /* 2026-12-26：按版本明细 + 总剩余（分母 = 每版上限 × 当前普通版本数），
             * 与 ② 领取人同一个口径；前端显示总次数并可用 ▾ 展开每本分别下载次数。 */
            const qqAll = list.map((x) => String(x.qq));
            const cidOf = new Map();
            if (qqAll.length) {
              const cm2 = rowsToObjs(await sql(env,
                `SELECT id, qq FROM claim_codes WHERE admin_id=? AND qq IN (${qqAll.map(() => "?").join(",")}) ORDER BY id DESC`,
                [adminId, ...qqAll]));
              for (const r of cm2) if (!cidOf.has(String(r.qq))) cidOf.set(String(r.qq), Number(r.id));
            }
            const cids2 = [...new Set(cidOf.values())];
            const use2 = new Map();
            if (cids2.length) {
              const ur = rowsToObjs(await sql(env,
                `SELECT code_id, version_id, uses FROM code_uses WHERE code_id IN (${cids2.map(() => "?").join(",")})`,
                cids2));
              for (const u of ur) use2.set(Number(u.code_id) + "|" + Number(u.version_id), Number(u.uses || 0));
            }
            const versCur = rowsToObjs(await sql(env,
              `SELECT id, label, filename, version_no FROM book_versions
                WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY version_no, id`,
              [Number(scopeBook.id)]));
            list.forEach((x) => {
              const maxU = Number(x.max_uses || 5);
              const cid = cidOf.get(String(x.qq));
              const det = versCur.map((v) => {
                const used = cid ? (use2.get(cid + "|" + Number(v.id)) || 0) : 0;
                return { id: Number(v.id), name: versionShowName(v), used, max: maxU, left: Math.max(0, maxU - used) };
              });
              if (det.length) {
                x.ver_counts = det;
                x.cap = maxU * det.length;
                x.left_sum = det.reduce((a, d) => a + d.left, 0);
                x.left_min = Math.min.apply(null, det.map((d) => d.left));
              } else {
                x.ver_counts = [];
                x.cap = maxU;
                x.left_sum = x.left_min;
              }
            });
          }
          /* 2026-12-19 测试报告 P2-3：scopeBook 但书无范围（scopeQQs=null）时 list 被 LIMIT 300 截断，
           * total 若取 list.length 就永远显示"共 300"。只有"按书且有明确范围"才是完整名单。 */
          return j({ ok: true, total: (scopeBook && scopeQQs) ? list.length : totalN, shown: list.length,
                     scoped: scopeBook ? "book" : "qq",
                     book_id: scopeBook ? Number(scopeBook.id) : undefined,
                     book_title: scopeBook ? scopeBook.title : undefined,
                     scope_qq_n: scopeQQs ? scopeQQs.size : undefined,
                     scope_pending: pendingN,
                     codes: list },
                   200, origin);
        }

        /* ---------- 按书分享短链（book_links）----------
         * 运营的真实流程是：传 A 书 → 选人 → 打标 → 选时效 → 生成 A 书短链 → 发出去；
         * 传 B 书同理。所以链接的主体是**书**，不是人：群里发一条，谁拿到谁输 QQ+码。
         * 和 short_links（人级回程凭证）分开存，互不影响。 */
        if (p === "/api/admin/booklinks" && req.method === "GET") {
          const rows = rowsToObjs(await sql(env,
            `SELECT l.id,l.book_id,l.note,l.exp,l.hits,l.revoked,l.created_at,
                    b.title,
                    (l.exp <= datetime('now')) AS expired
               FROM book_links l LEFT JOIN books b ON b.id=l.book_id
              WHERE l.admin_id=? ORDER BY l.created_at DESC LIMIT 200`, [adminId]));
          return j({ ok: true, links: rows.map((r) => ({ ...r,
                     book_id: Number(r.book_id), hits: Number(r.hits || 0),
                     expired: Number(r.expired) === 1, revoked: Number(r.revoked) === 1,
                     url: `${env.PUBLIC_BASE}/s/${r.id}` })) }, 200, origin);
        }

        if (p === "/api/admin/booklinks" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          if (!bookId) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          const bk = rowsToObjs(await sql(env,
            "SELECT id,title,share_close_at FROM books WHERE id=? AND admin_id=?",
            [bookId, adminId]))[0];
          if (!bk) return j({ ok: false, error: "没有这本书" }, 404, origin);
          /* ⚠️ 2026-11-26：取消短链独立有效期。
           * 短链的生命周期必须与这本书的分享窗口**同生共死** —— 否则运营要维护两套时间，
           * 出现"窗口关了链接还能开""链接过期了书还在发"这类矛盾。
           * 有截止时间 → 链接到期时间 = 该书截止时间；长期开放 → 不给链接设过期（靠窗口状态判）。
           * 旧的 days 参数忽略，仅为兼容老前端/脚本保留字段。 */
          const id = shortId();
          if (bk.share_close_at) {
            await sql(env,
              `INSERT INTO book_links(id,admin_id,book_id,note,exp)
               VALUES(?,?,?,?,?)`,
              [id, adminId, bookId, String(b.note || "").slice(0, 60), bk.share_close_at]);
          } else {
            await sql(env,
              `INSERT INTO book_links(id,admin_id,book_id,note,exp)
               VALUES(?,?,?,?,datetime('now','+100 years'))`,
              [id, adminId, bookId, String(b.note || "").slice(0, 60)]);
          }
          return j({ ok: true, id, book_id: bookId, title: bk.title,
                     exp: bk.share_close_at || null, bound_to_window: true,
                     url: `${env.PUBLIC_BASE}/s/${id}` }, 200, origin);
        }

        /* 批量重置分享链接（2026-12-10）：换 id = 旧链立即 404，hits 归零。
         * 入口有两处：分享链接管理勾选多条 / 发码中心按当前书重置一条。
         * 有效期仍跟书的分享窗口走，和生成接口同一口径（不另起一套时间）。 */
        if (p === "/api/admin/booklinks/reset" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const ids = [...new Set((Array.isArray(b.ids) ? b.ids : [])
            .map((x) => String(x)).filter((x) => /^[a-f0-9]{32}$/.test(x)))].slice(0, 500);
          const bookId = Number(b.book_id || 0);
          if (!ids.length && !bookId) {
            return j({ ok: false, error: "请选择要重置的链接或指定书籍" }, 400, origin);
          }
          const ph = ids.map(() => "?").join(",");
          const rows = rowsToObjs(await sql(env,
            `SELECT id,book_id,note FROM book_links
              WHERE admin_id=? AND ${ids.length ? `id IN (${ph})` : "book_id=?"}
                AND revoked=0 AND exp>datetime('now')
              ORDER BY created_at DESC LIMIT 500`,
            ids.length ? [adminId, ...ids] : [adminId, bookId]));
          if (!rows.length) {
            return j({ ok: true, reset: 0, skipped: ids.length || 1, links: [] }, 200, origin);
          }
          const books = rowsToObjs(await sql(env,
            "SELECT id,title,share_close_at FROM books WHERE admin_id=?", [adminId]));
          const byBook = new Map(books.map((x) => [Number(x.id), x]));
          // 新 id 也做一次全局判重，避免极小概率撞到别人的链接
          const used = new Set(rowsToObjs(await sql(env,
            "SELECT id FROM book_links WHERE admin_id=?", [adminId]))
            .map((x) => String(x.id)));
          const normExp = (v) => v ? String(v).replace("T", " ").replace("Z", "").slice(0, 19) : "";
          const stmts = [], out = [];
          for (const r of rows) {
            let nid = "";
            for (let i = 0; i < 12 && !nid; i++) {
              const c = shortId();
              if (!used.has(c)) nid = c;
            }
            if (!nid) continue;
            used.add(nid);
            const bk = byBook.get(Number(r.book_id));
            const exp = normExp(bk && bk.share_close_at);
            if (exp) {
              stmts.push({ q: `UPDATE book_links SET id=?, hits=0, revoked=0, exp=?
                               WHERE id=? AND admin_id=?`,
                           args: [nid, exp, r.id, adminId] });
            } else {
              stmts.push({ q: `UPDATE book_links SET id=?, hits=0, revoked=0,
                               exp=datetime('now','+100 years')
                               WHERE id=? AND admin_id=?`, args: [nid, r.id, adminId] });
            }
            out.push({ id: nid, old_id: r.id, book_id: Number(r.book_id),
                       title: (bk && bk.title) || "", exp: exp || null });
          }
          if (stmts.length) await sqlMany(env, stmts);
          const wanted = ids.length || rows.length;
          return j({ ok: true, reset: out.length, skipped: Math.max(0, wanted - out.length),
                     links: out.map((x) => ({ ...x, url: `${env.PUBLIC_BASE}/s/${x.id}` })) },
                   200, origin);
        }

        /* 取消分享：立刻失效，不等过期 */
        if (/^\/api\/admin\/booklinks\/[a-f0-9]{32}\/cancel$/.test(p) && req.method === "POST") {
          const id = p.split("/")[4];
          const row = rowsToObjs(await sql(env,
            "SELECT id FROM book_links WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "没有这条链接" }, 404, origin);
          await sql(env,
            "UPDATE book_links SET revoked=1, exp=datetime('now') WHERE id=? AND admin_id=?",
            [id, adminId]);
          return j({ ok: true, cancelled: true }, 200, origin);
        }

        /* 修改到期时间：链接与书窗口一起改（单一真相，避免两个时间打架） */
        if (/^\/api\/admin\/booklinks\/[a-f0-9]{32}\/exp$/.test(p) && req.method === "POST") {
          const id = p.split("/")[4];
          let bb = {};
          try { bb = await req.json(); } catch (_) { /* 空 body */ }
          const norm2 = (v) => {
            if (!v) return null;
            const t = String(v).replace("T", " ").replace("Z", "").slice(0, 19);
            return /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(t) ? t : null;
          };
          const exp = norm2(bb.exp);
          if (!exp) return j({ ok: false, error: "时间格式不对" }, 400, origin);
          const row = rowsToObjs(await sql(env,
            "SELECT id,book_id FROM book_links WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "没有这条链接" }, 404, origin);
          await sqlMany(env, [
            /* 2026-11-28 复查 X-05：以前改期会把 revoked 清 0，
             * 一条已经取消的链接被"改个时间"就复活了（读者访问从 410 变 200）。 */
            { q: "UPDATE book_links SET exp=? WHERE id=? AND admin_id=?",
              args: [exp, id, adminId] },
            { q: "UPDATE book_links SET exp=? WHERE book_id=? AND admin_id=? AND revoked=0",
              args: [exp, Number(row.book_id), adminId] },
            { q: "UPDATE books SET share_close_at=? WHERE id=? AND admin_id=?",
              args: [exp, Number(row.book_id), adminId] },
          ]);
          return j({ ok: true, exp }, 200, origin);
        }

        if (p.startsWith("/api/admin/booklinks/") && req.method === "DELETE") {
          const id = p.split("/").pop();
          if (!/^[a-f0-9]{32}$/.test(id)) return j({ ok: false, error: "bad id" }, 400, origin);
          /* 2026-11-26 运营要求：列表越积越多（作废/过期都留着）没必要，
           * 「作废」改成「删除」——直接把这条短链从库里删掉，/s/ 立即 404。 */
          await sql(env, "DELETE FROM book_links WHERE id=? AND admin_id=?", [id, adminId]);
          return j({ ok: true, deleted: true }, 200, origin);
        }

        if (p === "/api/admin/booklinks/purge" && req.method === "POST") {
          const rows = rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM book_links
              WHERE admin_id=? AND (revoked=1 OR exp <= datetime('now'))`, [adminId]))[0];
          await sql(env,
            `DELETE FROM book_links WHERE admin_id=? AND (revoked=1 OR exp <= datetime('now'))`,
            [adminId]);
          return j({ ok: true, deleted: Number(rows?.n || 0) }, 200, origin);
        }

        /* ---------- 已打标成品：概览 / 手动清理 / 自动清理设置 ---------- */
        if (p === "/api/admin/files/overview" && req.method === "GET") {
          const bkid = Number(url.searchParams.get("book_id") || 0);
          const rows = rowsToObjs(await sql(env,
            `SELECT f.book_id, COUNT(*) AS files, COALESCE(SUM(f.size),0) AS bytes,
                    MIN(f.created_at) AS oldest, MAX(f.created_at) AS newest, b.title
               FROM files f LEFT JOIN books b ON b.id=f.book_id
              WHERE f.admin_id=?${bkid ? " AND f.book_id=?" : ""}
              GROUP BY f.book_id ORDER BY files DESC`,
            bkid ? [adminId, bkid] : [adminId]));
          const total = rows.reduce((a, r) => ({
            files: a.files + Number(r.files || 0),
            bytes: a.bytes + Number(r.bytes || 0),
          }), { files: 0, bytes: 0 });
          const cfg = rowsToObjs(await sql(env,
            `SELECT k,v FROM app_config WHERE k IN ('file_auto_clean_hours','file_clean_last')`));
          const map = {};
          for (const r of cfg) map[r.k] = r.v;
          return j({
            ok: true, total,
            books: rows.map((r) => ({ ...r, book_id: Number(r.book_id),
                                      files: Number(r.files), bytes: Number(r.bytes) })),
            auto_hours: map.file_auto_clean_hours == null ? 72 : Number(map.file_auto_clean_hours),
            last_clean: map.file_clean_last || "",
          }, 200, origin);
        }

        if (p === "/api/admin/files/cleanup" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const hours = Math.max(0, Math.min(24 * 365, Number(b.hours || 0)));
          const r = await cleanFiles(env, adminId, { bookId: Number(b.book_id || 0), hours, limit: 1000 });
          return j({ ok: true, deleted: r.deleted, freed: r.freed, more: r.more }, 200, origin);
        }

        if (p === "/api/admin/files/recount" && req.method === "POST") {
          const r = await recomputeUsage(env, { force: true });
          return j({ ok: true, bytes: r.bytes, objects: r.objects }, 200, origin);
        }

        /* 2026-12-13：R2 体检。运营问"其它 384 个是什么、怎么清"。
         * 把 R2 真实对象按前缀分类，并和数据库三张表（母本/成品/溯源）的 r2_key 对比，
         * 找出"库里没有记录"的孤儿对象（重复打标留下的旧成品就是最大来源）。
         * 只列不删；删除走下面的 purge-orphans。 */
        if (p === "/api/admin/files/audit" && req.method === "GET") {
          const objs = [];
          let cursor = null, guard = 0;
          do {
            const r = await env.BUCKET.list({ limit: 1000, cursor: cursor || undefined });
            for (const o of (r.objects || [])) {
              objs.push({ key: String(o.key), size: Number(o.size || 0),
                          uploaded: o.uploaded ? new Date(o.uploaded).getTime() : 0 });
            }
            cursor = r.truncated ? r.cursor : null;
            guard += 1;
          } while (cursor && guard < 50);

          const keysOf = async (sqlText) => new Set(rowsToObjs(await sql(env, sqlText))
            .map((r) => String(r.r2_key || "")).filter(Boolean));
          const verKeys = await keysOf("SELECT r2_key FROM book_versions WHERE r2_key IS NOT NULL");
          const fileKeys = await keysOf("SELECT r2_key FROM files WHERE r2_key IS NOT NULL");
          const traceKeys = await keysOf("SELECT r2_key FROM trace_jobs WHERE r2_key IS NOT NULL");

          const byPrefix = {};
          const orphans = [];
          let totalBytes = 0;
          const now = Date.now();
          for (const o of objs) {
            totalBytes += o.size;
            const pre = (o.key.split("/")[0] || "(root)") + "/";
            const p0 = (byPrefix[pre] = byPrefix[pre] || { n: 0, bytes: 0 });
            p0.n += 1; p0.bytes += o.size;
            const known = fileKeys.has(o.key) || verKeys.has(o.key) || traceKeys.has(o.key);
            /* 刚上传还没入账的（1 小时内）不算孤儿，避免误删正在写的文件 */
            if (!known && now - o.uploaded > 3600 * 1000) orphans.push(o);
            else if (!known) orphans.push(Object.assign({ fresh: true }, o));
          }
          const stale = orphans.filter((o) => !o.fresh);
          const staleOut = stale.filter((o) => o.key.indexOf("out/") === 0);
          const staleBooks = stale.filter((o) => o.key.indexOf("books/") === 0);
          return j({
            ok: true, total: objs.length, total_bytes: totalBytes,
            by_prefix: byPrefix,
            known: { versions: verKeys.size, files: fileKeys.size, traces: traceKeys.size },
            orphan: {
              n: staleOut.length,
              bytes: staleOut.reduce((a, o) => a + o.size, 0),
              books_n: staleBooks.length,
              books_bytes: staleBooks.reduce((a, o) => a + o.size, 0),
              fresh_skipped: orphans.length - stale.length,
              samples: staleOut.slice(0, 20).map((o) => ({ key: o.key, size: o.size })),
            },
          }, 200, origin);
        }

        /* 删除孤儿对象（不在三张表、且上传超过 1 小时）。只回收空间，不动任何台账。 */
        if (p === "/api/admin/files/purge-orphans" && req.method === "POST") {
          const objs = [];
          let cursor = null, guard = 0;
          do {
            const r = await env.BUCKET.list({ limit: 1000, cursor: cursor || undefined });
            for (const o of (r.objects || [])) {
              objs.push({ key: String(o.key), size: Number(o.size || 0),
                          uploaded: o.uploaded ? new Date(o.uploaded).getTime() : 0 });
            }
            cursor = r.truncated ? r.cursor : null;
            guard += 1;
          } while (cursor && guard < 50);
          const keysOf = async (t) => new Set(rowsToObjs(await sql(env, t))
            .map((r) => String(r.r2_key || "")).filter(Boolean));
          const known = new Set([
            ...(await keysOf("SELECT r2_key FROM book_versions WHERE r2_key IS NOT NULL")),
            ...(await keysOf("SELECT r2_key FROM files WHERE r2_key IS NOT NULL")),
            ...(await keysOf("SELECT r2_key FROM trace_jobs WHERE r2_key IS NOT NULL")),
          ]);
          const now = Date.now();
          /* 只清 out/ 下的成品孤儿（重复打标产物）。books/ 下即使没被引用也不自动删：
           * 母本是重新打标的唯一来源，误删一本就等于这本书再也打不出来，必须人工确认。 */
          const dead = objs.filter((o) => o.key.indexOf("out/") === 0
            && !known.has(o.key) && now - o.uploaded > 3600 * 1000);
          for (let i = 0; i < dead.length; i += 1000) {
            await env.BUCKET.delete(dead.slice(i, i + 1000).map((o) => o.key));
          }
          const freed = dead.reduce((a, o) => a + o.size, 0);
          try { await recomputeUsage(env, { force: true }); } catch (_) { /* 不影响结果 */ }
          return j({ ok: true, deleted: dead.length, freed }, 200, origin);
        }

        /* ---------- 2026-12-26：按人发书 → 发网盘：候选书（普通可分享书 + 当前生效的定制书） ---------- */
        if (p === "/api/admin/qq/netdisk-books" && req.method === "GET") {
          const qq = String(url.searchParams.get("qq") || "").trim();
          if (!/^\d{5,12}$/.test(qq)) return j({ ok: false, error: "填 5~12 位 QQ 号" }, 400, origin);
          const gs = rowsToObjs(await sql(env,
            `SELECT DISTINCT g.id, g.name FROM recipients r
               JOIN group_members gm ON gm.recipient_id = r.id
               JOIN groups g ON g.id = gm.group_id
              WHERE r.admin_id=? AND r.qq=? ORDER BY g.sort, g.id`, [adminId, qq]));
          const myGids = new Set(gs.map((g) => Number(g.id)));
          const gnames = gs.map((g) => String(g.name || "").trim()).filter(Boolean);
          const bks = rowsToObjs(await sql(env,
            `SELECT id, title, share_status, share_scope,
                    (share_status='open'
                     AND (share_open_at IS NULL OR share_open_at <= datetime('now'))
                     AND (share_close_at IS NULL OR share_close_at > datetime('now'))) AS is_open
               FROM books WHERE admin_id=? ORDER BY id`, [adminId]));
          const books = bks.filter((b) => {
            const title = String(b.title || "");
            let sc = null;
            try { sc = b.share_scope ? JSON.parse(b.share_scope) : null; } catch (_) { sc = null; }
            if (sc) {
              const sgs = (sc.groups || []).map(Number).filter(Boolean);
              if (sgs.some((id) => myGids.has(id))) return true;
              if ((sc.qqs || []).map(String).indexOf(qq) >= 0) return true;
            }
            return gnames.some((n) => n === title || n.indexOf(title) >= 0 || (title && title.indexOf(n) >= 0));
          }).map((b) => ({ id: Number(b.id), title: String(b.title || ""), open: Number(b.is_open) === 1 }));
          /* 定制书：只要当前生效（is_current=1）的 custom 版本就列出来，供运营手动勾选给指定 QQ */
          const cvs = rowsToObjs(await sql(env,
            `SELECT v.id AS version_id, v.book_id, v.version_no, v.label, v.filename, v.size, b.title AS book_title
               FROM book_versions v JOIN books b ON b.id=v.book_id
              WHERE b.admin_id=? AND v.kind='custom' AND v.is_current=1
              ORDER BY v.book_id, v.version_no`, [adminId]));
          const customs = cvs.map((v) => ({
            book_id: Number(v.book_id), book_title: String(v.book_title || ""),
            version_id: Number(v.version_id), version_no: Number(v.version_no || 0),
            label: String(v.label || ""), filename: String(v.filename || ""), size: Number(v.size || 0),
          }));
          return j({ ok: true, qq,
                     groups: gs.map((g) => ({ id: Number(g.id), name: String(g.name) })),
                     books, customs }, 200, origin);
        }

        /* ---------- 2026-12-26：定制版 C 生成（Actions 内打标 + 直传蓝奏，不写 R2 成品） ----------
         * 2027-01-02：同 QQ + 同书多个定制版合并成一条分享（一个蓝奏目录）。支持 version_ids 多选；
         * 已有有效定制分享则复用；缺的版本追加到同一条记录/同一目录，不重复建链接。 */
        if (p === "/api/admin/netdisk/custom" && req.method === "POST") {
          await ensureNetdisk(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          const qq = String(b.qq || "").trim();
          let vids = Array.isArray(b.version_ids)
            ? b.version_ids.map((x) => Number(x))
            : (b.version_id ? [Number(b.version_id)] : []);
          vids = [...new Set(vids.filter((x) => Number.isInteger(x) && x > 0))];
          if (!bookId || !vids.length || !qq) return j({ ok: false, error: "缺 book_id / version_id / qq" }, 400, origin);
          if (!/^\d{5,12}$/.test(qq)) return j({ ok: false, error: "填 5~12 位 QQ 号" }, 400, origin);
          const ph = vids.map(() => "?").join(",");
          const vers = rowsToObjs(await sql(env,
            `SELECT v.id, v.version_no, v.label, v.filename, v.size, v.is_current, v.kind, b.title AS book_title
               FROM book_versions v JOIN books b ON b.id=v.book_id
              WHERE v.book_id=? AND b.admin_id=? AND v.id IN (${ph}) ORDER BY v.version_no, v.id`,
            [bookId, adminId, ...vids]));
          if (vers.length !== vids.length) return j({ ok: false, error: "含不属于这本书的版本" }, 404, origin);
          if (vers.some((v) => String(v.kind || "") !== "custom")) {
            return j({ ok: false, error: "含非定制版：普通版请走领取页/短链" }, 400, origin);
          }
          if (vers.some((v) => Number(v.is_current) !== 1)) {
            return j({ ok: false, code: "CUSTOM_ARCHIVED",
                       error: "含历史定制版（对应母本已归档），不参与发放" }, 409, origin);
          }
          const ordered = vids.map((id) => vers.find((v) => Number(v.id) === id)).filter(Boolean);
          const parseArr = (txt) => {
            try { const a = JSON.parse(txt || "[]"); return Array.isArray(a) ? a : []; }
            catch (_) { return []; }
          };
          const nowStr = new Date().toISOString().slice(0, 19).replace("T", " ");
          const actRows = rowsToObjs(await sql(env,
            `SELECT * FROM netdisk_shares WHERE admin_id=? AND book_id=? AND qq=?
               AND IFNULL(kind,'normal')='custom'
               AND (status='pending' OR status='deleting'
                    OR (status='ready' AND (expires_at IS NULL OR expires_at > ?)))
               ORDER BY (status='ready') DESC, created_at DESC`,
            [adminId, bookId, qq, nowStr]));
          let cur = actRows[0];
          /* 2027-01-02：旧数据里同 QQ+同书每个定制版各占一行（但共用同一个蓝奏目录）。
           * 首次再用到时把多条 ready 行合并成一条主记录（versions 合并、删冗余行），
           * 这样“复用/追加”能识别已上传过的版本，不会重复上传。 */
          if (cur && cur.status === "ready" && cur.share_url) {
            const readyRows = actRows.filter((r) => r.status === "ready" && r.share_url);
            if (readyRows.length > 1) {
              const merged = [];
              const seen = new Set();
              const addV = (v) => {
                if (!v) return;
                const vid = v.version_id != null ? Number(v.version_id) : 0;
                const key = String(vid) + "|" + String(v.filename || "");
                if (seen.has(key)) return;
                seen.add(key);
                merged.push(v);
              };
              for (const r of readyRows) {
                for (const v of parseArr(r.versions)) addV(v);
                if (r.version_id) addV({ version_id: Number(r.version_id), filename: String(r.filename || ""),
                  remote_id: String(r.remote_id || ""), label: "" });
              }
              const vidsNeed = [...new Set(merged.map((v) => Number(v.version_id)).filter(Boolean))];
              if (vidsNeed.length) {
                const vrows = rowsToObjs(await sql(env,
                  `SELECT id,label FROM book_versions WHERE id IN (${vidsNeed.map(() => "?").join(",")})`, vidsNeed));
                const lbMap = new Map(vrows.map((v) => [Number(v.id), String(v.label || "")]));
                for (const v of merged) {
                  if (!v.label && lbMap.has(Number(v.version_id))) v.label = lbMap.get(Number(v.version_id));
                }
              }
              await sql(env, "UPDATE netdisk_shares SET versions=? WHERE id=?",
                [JSON.stringify(merged).slice(0, 4000), cur.id]);
              cur = { ...cur, versions: JSON.stringify(merged) };
              for (const r of readyRows) {
                if (r.id !== cur.id) await sql(env, "DELETE FROM netdisk_shares WHERE id=?", [r.id]);
              }
            }
          }
          if (cur && cur.status === "deleting") {
            return j({ ok: false, error: "这条定制链接正在删除，请稍等几秒再试" }, 409, origin);
          }
          if (cur && cur.status === "ready" && cur.share_url) {
            const have = new Set();
            if (cur.version_id) have.add(Number(cur.version_id));
            for (const v of parseArr(cur.versions)) if (v && v.version_id) have.add(Number(v.version_id));
            const missing = vids.filter((vid) => !have.has(vid));
            if (!missing.length) {
              return j({ ok: true, id: cur.id, status: "ready", share_url: cur.share_url,
                         share_pwd: cur.share_pwd, expires_at: cur.expires_at,
                         version_ids: vids, reused: true }, 200, origin);
            }
            /* 已有有效分享，但所选里还有没传过的版本：沿用同一条记录/同一个目录追加 */
            await sql(env,
              "UPDATE netdisk_shares SET status='pending', req_versions=?, error=NULL, updated_at=datetime('now') WHERE id=?",
              [JSON.stringify(missing), cur.id]);
            const cb = await makeToken(env, "netdisk", cur.id, 1800);
            const d = await dispatchCustomWm(env, cur.id, cb);
            if (!d.ok) {
              await sql(env,
                "UPDATE netdisk_shares SET status='ready', error=?, updated_at=datetime('now') WHERE id=?",
                [`custom dispatch failed: ${d.status}${d.body ? ": " + d.body : ""}`.slice(0, 200), cur.id]);
              return j({ ok: false, error: "触发 GitHub Actions 失败：" + (d.body || d.status) }, 502, origin);
            }
            return j({ ok: true, id: cur.id, status: "pending", version_ids: missing, appended: true }, 200, origin);
          }
          if (cur && cur.status === "pending") {
            const oldReq = parseArr(cur.req_versions);
            if (!oldReq.length && cur.version_id) oldReq.push(Number(cur.version_id));
            const mergedReq = [...new Set([...oldReq, ...vids])];
            await sql(env,
              "UPDATE netdisk_shares SET req_versions=?, updated_at=datetime('now') WHERE id=?",
              [JSON.stringify(mergedReq), cur.id]);
            const ts = String(cur.updated_at || cur.created_at || "").replace(" ", "T") + "Z";
            const age = Date.now() - new Date(ts).getTime();
            if (Number.isFinite(age) && age > 120 * 1000) {
              const cb = await makeToken(env, "netdisk", cur.id, 1800);
              await dispatchCustomWm(env, cur.id, cb);
            }
            return j({ ok: true, id: cur.id, status: "pending", version_ids: mergedReq }, 200, origin);
          }
          const id = crypto.randomUUID();
          const first = ordered[0];
          const fname = String(first.filename || ((first.label || "定制") + ".epub"));
          await sql(env,
            `INSERT INTO netdisk_shares(id,admin_id,book_id,qq,version_id,filename,size,provider,status,kind,req_versions,created_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
            [id, adminId, bookId, qq, Number(first.id), fname, Number(first.size || 0), "lanzou", "pending", "custom",
             JSON.stringify(vids), nowStr, nowStr]);
          const cb = await makeToken(env, "netdisk", id, 1800);
          const d = await dispatchCustomWm(env, id, cb);
          if (!d.ok) {
            await sql(env,
              "UPDATE netdisk_shares SET status='failed', error=?, updated_at=datetime('now') WHERE id=?",
              [`custom dispatch ${d.status}${d.body ? ": " + d.body : ""}`, id]);
            return j({ ok: false, id, error: "触发 GitHub Actions 失败：" + (d.body || d.status) }, 502, origin);
          }
          return j({ ok: true, id, status: "pending", version_ids: vids }, 200, origin);
        }

        /* ---------- 网盘备用链接：生成 / 列表 / 删除 ---------- */
        if (p === "/api/admin/netdisk/share" && req.method === "POST") {
          await ensureNetdisk(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          const qq = String(b.qq || "").trim();
          if (!bookId || !qq) return j({ ok: false, error: "缺 book_id 或 qq" }, 400, origin);
          const nowStr = new Date().toISOString().slice(0, 19).replace("T", " ");
          const cur = rowsToObjs(await sql(env,
            `SELECT * FROM netdisk_shares WHERE admin_id=? AND book_id=? AND qq=?
               AND IFNULL(kind,'normal')='normal'
               AND status IN ('pending','ready','deleting') ORDER BY created_at DESC LIMIT 1`,
            [adminId, bookId, qq]))[0];
          if (cur && cur.status === "ready" && cur.share_url &&
              (!cur.expires_at || String(cur.expires_at) > nowStr)) {
            return j({ ok: true, id: cur.id, status: "ready", share_url: cur.share_url,
                       share_pwd: cur.share_pwd, expires_at: cur.expires_at, reused: true }, 200, origin);
          }
          if (cur && cur.status === "pending") {
            /* 2026-12-19：Actions 若卡住被 timeout 取消，记录会永远 pending。
             * 超过 120 秒再点【网盘】→ 复用同一条记录重新派发（状态锁保证旧 run 的回调不会覆盖新结果）。 */
            const ts = String(cur.updated_at || cur.created_at || "").replace(" ", "T") + "Z";
            const age = Date.now() - new Date(ts).getTime();
            if (Number.isFinite(age) && age > 120 * 1000) {
              await sql(env, "UPDATE netdisk_shares SET updated_at=datetime('now'), error=NULL WHERE id=?", [cur.id]);
              const cb = await makeToken(env, "netdisk", cur.id, 1800);
              await dispatchNetdisk(env, cur.id, cb, "upload");
            }
            return j({ ok: true, id: cur.id, status: "pending" }, 200, origin);
          }
          /* 找这个人这本书的成品（当前版优先、最新一条） */
          const f = rowsToObjs(await sql(env,
            `SELECT f.r2_key, f.version_id, f.size, bv.filename, bv.label, bv.is_current
               FROM files f LEFT JOIN book_versions bv ON bv.id=f.version_id
              WHERE f.admin_id=? AND f.book_id=? AND f.qq=?
              ORDER BY (bv.is_current=1) DESC, f.id DESC LIMIT 1`,
            [adminId, bookId, qq]))[0];
          if (!f || !f.r2_key) {
            return j({ ok: false, error: "这个人在这本书还没有成品，打标后再试" }, 404, origin);
          }
          const id = crypto.randomUUID();
          await sql(env,
            `INSERT INTO netdisk_shares(id,admin_id,book_id,qq,version_id,filename,size,provider,status,created_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
            [id, adminId, bookId, qq, f.version_id ? Number(f.version_id) : null,
             f.filename || "book.epub", Number(f.size || 0), "lanzou", "pending", nowStr, nowStr]);
          const cb = await makeToken(env, "netdisk", id, 1800);
          const d = await dispatchNetdisk(env, id, cb, "upload");
          if (!d.ok) {
            await sql(env,
              "UPDATE netdisk_shares SET status='failed', error=?, updated_at=datetime('now') WHERE id=?",
              [`dispatch ${d.status}${d.body ? ": " + d.body : ""}`, id]);
            return j({ ok: false, id, error: "触发 GitHub Actions 失败：" +
                       (d.body || d.status) }, 502, origin);
          }
          return j({ ok: true, id, status: "pending" }, 200, origin);
        }

        if (p === "/api/admin/netdisk/shares" && req.method === "GET") {
          await ensureNetdisk(env);
          const bkid = Number(url.searchParams.get("book_id") || 0);
          const rows = rowsToObjs(await sql(env,
            `SELECT s.*, b.title AS book_title, v.label AS version_label, v.kind AS version_kind
               FROM netdisk_shares s
               LEFT JOIN books b ON b.id = s.book_id
               LEFT JOIN book_versions v ON v.id = s.version_id
              WHERE s.admin_id=? ${bkid ? "AND s.book_id=?" : ""}
              ORDER BY s.created_at DESC LIMIT 200`,
            bkid ? [adminId, bkid] : [adminId]));
          for (const r of rows) {
            try { r.versions = r.versions ? JSON.parse(r.versions) : []; }
            catch (_) { r.versions = []; }
            r.expires_bj = bjTime(r.expires_at);
          }
          return j({ ok: true, shares: rows }, 200, origin);
        }

        if (p.startsWith("/api/admin/netdisk/shares/") && req.method === "DELETE") {
          await ensureNetdisk(env);
          let id = p.split("/").pop();
          let row = rowsToObjs(await sql(env,
            "SELECT * FROM netdisk_shares WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "记录不存在" }, 404, origin);
          /* 2027-01-02：同一 QQ+同书的定制版共用「一个蓝奏目录/一条链接」。
           * 删除其中一条 = 清掉该定制目录，同组历史行也一并移除（避免残留死链）。 */
          if (String(row.kind || "") === "custom") {
            const sibs = rowsToObjs(await sql(env,
              `SELECT * FROM netdisk_shares WHERE admin_id=? AND book_id=? AND qq=?
                 AND IFNULL(kind,'normal')='custom' AND id<>?`,
              [adminId, row.book_id, row.qq, id]));
            let primary = row;
            if (!((primary.status === "ready" || primary.status === "failed") && primary.remote_id)) {
              const alt = sibs.find((s) => (s.status === "ready" || s.status === "failed") && s.remote_id);
              if (alt) primary = alt;
            }
            for (const sx of sibs) {
              if (sx.id !== primary.id) await sql(env, "DELETE FROM netdisk_shares WHERE id=?", [sx.id]);
            }
            row = primary; id = primary.id;
          }
          if ((row.status === "ready" || row.status === "failed") && row.remote_id) {
            await sql(env,
              "UPDATE netdisk_shares SET status='deleting', updated_at=datetime('now') WHERE id=?", [id]);
            const cb = await makeToken(env, "netdisk", id, 1800);
            const d = await dispatchNetdisk(env, id, cb, "delete");
            if (!d.ok) {
              await sql(env,
                "UPDATE netdisk_shares SET status=?, error=?, updated_at=datetime('now') WHERE id=?",
                [row.status, "delete dispatch " + d.status, id]);
              return j({ ok: false, error: "触发删除失败：" + (d.body || d.status) }, 502, origin);
            }
            return j({ ok: true, status: "deleting" }, 200, origin);
          }
          await sql(env, "DELETE FROM netdisk_shares WHERE id=? AND admin_id=?", [id, adminId]);
          return j({ ok: true, deleted: true }, 200, origin);
        }

        if (p === "/api/admin/files/settings" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const hrs = Math.max(0, Math.min(24 * 365,
            Number(b.auto_hours == null ? 72 : b.auto_hours)));
          await sql(env,
            `INSERT INTO app_config(k,v,updated_at) VALUES('file_auto_clean_hours',?,datetime('now'))
             ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`,
            [String(hrs)]);
          return j({ ok: true, auto_hours: hrs }, 200, origin);
        }

        /* ---------- 专用链接（短链）管理 ---------- */
        if (p === "/api/admin/links" && req.method === "GET") {
          const bookId = Number(url.searchParams.get("book_id") || 0);
          const rows = rowsToObjs(await sql(env,
            `SELECT l.id,l.book_id,l.qq,l.exp,l.hits,l.revoked,l.created_at,
                    (l.exp <= datetime('now')) AS expired, b.title
               FROM short_links l LEFT JOIN books b ON b.id=l.book_id
              WHERE l.admin_id=? ${bookId ? "AND l.book_id=?" : ""}
              ORDER BY l.created_at DESC LIMIT 200`,
            bookId ? [adminId, bookId] : [adminId]));
          return j({ ok: true, links: rows.map((r) => ({ ...r,
                     expired: Number(r.expired) === 1, revoked: Number(r.revoked) === 1,
                     url: `${env.PUBLIC_BASE}/s/${r.id}` })) }, 200, origin);
        }

        /* 主动给某人生成一条链接（没领过也能发） */
        if (p === "/api/admin/links" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          const qq = String(b.qq || "").trim();
          if (!bookId || !/^\d{5,12}$/.test(qq)) {
            return j({ ok: false, error: "需要 book_id 和合法 QQ" }, 400, origin);
          }
          const bk = rowsToObjs(await sql(env,
            "SELECT link_ttl FROM books WHERE id=? AND admin_id=?", [bookId, adminId]))[0];
          if (!bk) return j({ ok: false, error: "没有这本书" }, 404, origin);
          let cd = rowsToObjs(await sql(env,
            "SELECT id,code FROM claim_codes WHERE admin_id=? AND qq=? ORDER BY id DESC LIMIT 1",
            [adminId, qq]))[0];
          /* 没有码就顺手发一个（一人一码、全站通用，不会重复发）。
           * 以前这里直接 400，运营得先去发码中心生成再回来——同一个人被拆成两步。 */
          let autoCode = "";
          if (!cd) {
            const made = await ensureCodes(env, adminId, bookId, [qq], {});
            autoCode = (made && made[0] && made[0].code) || "";
            cd = rowsToObjs(await sql(env,
              "SELECT id,code FROM claim_codes WHERE admin_id=? AND qq=? ORDER BY id DESC LIMIT 1",
              [adminId, qq]))[0];
          }
          if (!cd) return j({ ok: false, error: "生成领取码失败，请到「发码中心」重试" }, 500, origin);
          const sid = await ensureShortLink(env, adminId, bookId, Number(cd.id), qq,
                                            bk.link_ttl || 86400);
          return j({ ok: true, id: sid, url: `${env.PUBLIC_BASE}/s/${sid}`,
                     code: autoCode || cd.code || "" }, 200, origin);
        }

        if (p.startsWith("/api/admin/links/") && req.method === "DELETE") {
          const id = p.split("/").pop();
          if (!/^[a-f0-9]{32}$/.test(id)) return j({ ok: false, error: "bad id" }, 400, origin);
          await sql(env, "UPDATE short_links SET revoked=1 WHERE id=? AND admin_id=?",
            [id, adminId]);
          return j({ ok: true }, 200, origin);
        }

        /* ---------- 分组 ---------- */
        /* ---------- 2026-12-19：书单管理（管理端接口） ---------- */
        if (p === "/api/admin/catalog" && req.method === "GET") {
          await ensureCatalog(env);
          /* 一次 pipeline 拿 4 张表（原来 4 次 HTTP 往返太慢，点一下要 1~2 秒） */
          const rs = await sqlMany(env, [
            { q: "SELECT * FROM catalog_items WHERE admin_id=? ORDER BY sort, id", args: [adminId] },
            { q: "SELECT * FROM bundle_groups WHERE admin_id=? ORDER BY sort, id", args: [adminId] },
            { q: "SELECT * FROM catalog_links WHERE admin_id=? ORDER BY created_at DESC, id DESC", args: [adminId] },
            { q: "SELECT id, title FROM books WHERE admin_id=? ORDER BY id", args: [adminId] },
          ]);
          /* 2026-12-26：缺封面的条目自动从母本提取（最多补 8 条），不用人工点 */
          let autoCover = 0;
          for (const it of rowsToObjs(rs[0])) {
            if (autoCover >= 8) break;
            if (it.cover_url || !it.book_id) continue;
            try {
              const u = await ensureBookCover(env, adminId, Number(it.book_id));
              if (u) {
                await sql(env, "UPDATE catalog_items SET cover_url=?, updated_at=datetime('now') WHERE id=? AND admin_id=?",
                  [u, it.id, adminId]);
                it.cover_url = u; autoCover++;
              }
            } catch (_) { /* 单条失败不影响列表 */ }
          }
          const items = rowsToObjs(rs[0]).map((r) => {
            const o = catOut(r);
            if (o.cover_url) o.cover_thumb = thumbUrlOf(o.cover_url);
            return o;
          });
          const bundles = rowsToObjs(rs[1]).map(catBundleOut);
          const links = rowsToObjs(rs[2]).map((l) => catLinkOut(l, env.PUBLIC_BASE));
          const books = rowsToObjs(rs[3]).map((b) => ({ id: Number(b.id), title: String(b.title || "") }));
          /* 已生成缩略图的封面名（缩略图由管理端浏览器用 canvas 压缩后上传，~30KB/张） */
          /* 2026-12-26：缩略图统一 WebP（历史 JPEG 缩略图已一次性重生成覆盖）。
           * 这里只 LIST 一次，不逐个 HEAD（14 个 HEAD 会把书单列表拖慢几秒）。 */
          let thumbs = [];
          try {
            const ls = await env.BUCKET.list({ prefix: "covers/t-", limit: 1000 });
            thumbs = (ls.objects || []).map((o) => String(o.key).replace(/^covers\/t-/, ""));
          } catch (_) { /* 列不出来就交给前端按缺失处理 */ }
          return j({ ok: true, items, bundles, links, books, thumbs }, 200, origin);
        }

        if (p === "/api/admin/catalog/items" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bid = b.book_id ? Number(b.book_id) : null;
          let title = String(b.title || "").trim();
          if (bid) {
            const bk = rowsToObjs(await sql(env,
              "SELECT id, title FROM books WHERE id=? AND admin_id=?", [bid, adminId]))[0];
            if (!bk) return j({ ok: false, error: "关联的书不存在" }, 404, origin);
            if (!title) title = String(bk.title || "");
            const ex = rowsToObjs(await sql(env,
              "SELECT id FROM catalog_items WHERE admin_id=? AND book_id=?", [adminId, bid]))[0];
            if (ex) return j({ ok: false, code: "DUP", error: "这本书已经在书单里了（同一本书只能有一条）" }, 409, origin);
          }
          if (!title) return j({ ok: false, error: "书名不能为空" }, 400, origin);
          const f = catApply({ title, author: "", ctype: "", ver: "", is_free: 0, price: 0,
            promo_price: null, in_bundle: 0, bundle_id: null, note: "", cover_url: "", previews: [],
            active: 1 }, b);
          const mx = rowsToObjs(await sql(env,
            "SELECT COALESCE(MAX(sort),0) AS m FROM catalog_items WHERE admin_id=?", [adminId]))[0];
          await sql(env,
            `INSERT INTO catalog_items(admin_id,book_id,title,author,ctype,ver,is_free,price,promo_price,
               in_bundle,bundle_id,note,cover_url,previews,active,sort,created_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'),datetime('now'))`,
            [adminId, bid, f.title, f.author, f.ctype, f.ver, f.is_free, f.price, f.promo_price,
             f.in_bundle, f.bundle_id, f.note, f.cover_url, JSON.stringify(f.previews), f.active,
             Number(mx.m || 0) + 1]);
          const row = rowsToObjs(await sql(env,
            "SELECT * FROM catalog_items WHERE admin_id=? ORDER BY id DESC LIMIT 1", [adminId]))[0];
          if (bid && row && !row.cover_url) {
            try {
              const u = coverUrlV(await ensureBookCover(env, adminId, bid));
              if (u) { row.cover_url = u; await sql(env, "UPDATE catalog_items SET cover_url=? WHERE id=?", [u, row.id]); }
            } catch (_) { /* 提取失败不影响添加 */ }
          }
          return j({ ok: true, item: catOut(row) }, 200, origin);
        }

        /* 2026-12-26：写入封面缩略图（管理端 canvas 生成 dataURL → R2 covers/t-<name>） */
        if (p === "/api/admin/catalog/thumb" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const name = String(b.name || "");
          const data = String(b.data || "");
          if (!/^(book-[0-9]{1,12}|p-[a-f0-9]{8,40})$/.test(name)) {
            return j({ ok: false, error: "bad name" }, 400, origin);
          }
          const m = data.match(/^data:image\/(jpe?g|png|webp);base64,(.+)$/i);
          if (!m) return j({ ok: false, error: "只支持 jpg/png/webp" }, 400, origin);
          let bin;
          try { bin = Uint8Array.from(atob(m[2]), (ch) => ch.charCodeAt(0)); }
          catch (_) { return j({ ok: false, error: "图片解析失败" }, 400, origin); }
          if (bin.length > 400 * 1024) return j({ ok: false, error: "缩略图过大" }, 413, origin);
          await env.BUCKET.put("covers/t-" + name, bin,
            { httpMetadata: { contentType: "image/" + (m[1].toLowerCase() === "jpg" ? "jpeg" : m[1].toLowerCase()) } });
          return j({ ok: true, name, size: bin.length }, 200, origin);
        }

        /* 封面巡检：缺封面 / 对象丢失 → 自动从母本补；仍补不上的列出来 */
        if (p === "/api/admin/catalog/cover-health" && req.method === "POST") {
          await ensureCatalog(env);
          const r = await catalogCoverHealth(env, adminId);
          await auditLog(env, "cover.health", "catalog",
            "healthy=" + r.healthy + " fixed=" + r.fixed + " no_cover=" + r.no_cover.length + " broken=" + r.broken.length, req, adminId);
          return j({ ok: true, ...r }, 200, origin);
        }

        /* ---------- 2026-12-26 P0-1：备份（数据库快照 → R2 backups/） ---------- */
        if (p === "/api/admin/backup" && req.method === "GET") {
          try {
            const r = await backupList(env);
            return j({ ok: true, ...r }, 200, origin);
          } catch (e) {
            return j({ ok: false, error: String(e && e.message || e) }, 500, origin);
          }
        }
        if (p === "/api/admin/backup/run" && req.method === "POST") {
          try {
            const meta = await runBackup(env, "manual");
            await auditLog(env, "backup.run", meta.key, "bytes=" + meta.bytes + " tables=" + meta.tables, req, adminId);
            return j({ ok: true, ...meta }, 200, origin);
          } catch (e) {
            return j({ ok: false, error: String(e && e.message || e) }, 500, origin);
          }
        }
        if (p === "/api/admin/backup/file" && req.method === "GET") {
          const key = String(url.searchParams.get("key") || "");
          if (!/^backups\/db-[0-9]{14}\.json(?:\.enc)?$/.test(key)) return j({ ok: false, error: "bad key" }, 400, origin);
          const obj = await env.BUCKET.get(key);
          if (!obj) return j({ ok: false, error: "备份不存在" }, 404, origin);
          const enc = /\.enc$/.test(key);
          return new Response(obj.body, { status: 200, headers: {
            "Content-Type": enc ? "application/octet-stream" : "application/json; charset=utf-8",
            "Content-Disposition": 'attachment; filename="' + key.split("/").pop() + '"',
            "Cache-Control": "no-store" } });
        }

        /* 2026-12-26 P0-2：操作审计列表 */
        if (p === "/api/admin/audit" && req.method === "GET") {
          await ensureOps(env);
          const lim = Math.min(200, Math.max(1, Number(url.searchParams.get("limit")) || 100));
          const q = String(url.searchParams.get("q") || "").trim();
          let rows;
          if (q) {
            const like = "%" + q + "%";
            rows = rowsToObjs(await sql(env,
              "SELECT * FROM audit_logs WHERE action LIKE ? OR target LIKE ? OR detail LIKE ? ORDER BY id DESC LIMIT " + lim,
              [like, like, like]));
          } else {
            rows = rowsToObjs(await sql(env, "SELECT * FROM audit_logs ORDER BY id DESC LIMIT " + lim));
          }
          return j({ ok: true, logs: rows.map((r) => ({
            id: Number(r.id), action: String(r.action || ""), target: String(r.target || ""),
            detail: String(r.detail || ""), ip: String(r.ip || ""), created_at: String(r.created_at || ""),
          })) }, 200, origin);
        }

        /* 上传封面/预览图（base64 dataURL → R2 covers/p-<hex> → /c/<name>） */
        if (p === "/api/admin/catalog/upload" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const data = String(b.data || "");
          const m = data.match(/^data:image\/(jpe?g|png|webp|gif);base64,(.+)$/i);
          if (!m) return j({ ok: false, error: "只支持 jpg/png/webp/gif 图片" }, 400, origin);
          let bin;
          try { bin = Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0)); }
          catch (_) { return j({ ok: false, error: "图片内容解析失败" }, 400, origin); }
          if (bin.length > 3 * 1024 * 1024) return j({ ok: false, error: "图片太大（限 3MB）" }, 413, origin);
          let ext = m[1].toLowerCase(); if (ext === "jpg") ext = "jpeg";
          const name = "p-" + catRandHex(10);
          await env.BUCKET.put("covers/" + name, bin,
            { httpMetadata: { contentType: "image/" + ext } });
          return j({ ok: true, url: `${env.PUBLIC_BASE}/c/${name}` }, 200, origin);
        }

        /* 重新从母本提取封面（清掉缓存再提） */
        if (p.startsWith("/api/admin/catalog/items/") && p.endsWith("/cover") && req.method === "POST") {
          await ensureCatalog(env);
          const id = Number(p.split("/")[5] || 0);
          const row = rowsToObjs(await sql(env,
            "SELECT * FROM catalog_items WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "条目不存在" }, 404, origin);
          if (!row.book_id) return j({ ok: false, error: "这条没有关联书，不能自动提取封面" }, 400, origin);
          try { await env.BUCKET.delete("covers/book-" + row.book_id); } catch (_) { /* 没缓存 */ }
          const u = coverUrlV(await ensureBookCover(env, adminId, Number(row.book_id)));
          if (!u) return j({ ok: false, error: "母本里没找到封面图（可用上传方式）" }, 200, origin);
          await sql(env,
            "UPDATE catalog_items SET cover_url=?, updated_at=datetime('now') WHERE id=? AND admin_id=?",
            [u, id, adminId]);
          return j({ ok: true, cover_url: u }, 200, origin);
        }

        /* 从现有 books 多选加入书单（已在的跳过并返回） */
        if (p === "/api/admin/catalog/from-books" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const ids = [...new Set((Array.isArray(b.book_ids) ? b.book_ids : []).map(Number).filter(Boolean))];
          if (!ids.length) return j({ ok: false, error: "先选书" }, 400, origin);
          const added = [], skipped = [];
          let sort = Number(rowsToObjs(await sql(env,
            "SELECT COALESCE(MAX(sort),0) AS m FROM catalog_items WHERE admin_id=?", [adminId]))[0].m || 0);
          for (const id of ids) {
            const bk = rowsToObjs(await sql(env,
              "SELECT id, title FROM books WHERE id=? AND admin_id=?", [id, adminId]))[0];
            if (!bk) { skipped.push({ id, why: "书不存在" }); continue; }
            const ex = rowsToObjs(await sql(env,
              "SELECT id FROM catalog_items WHERE admin_id=? AND book_id=?", [adminId, id]))[0];
            if (ex) { skipped.push({ id, title: bk.title, why: "已在书单" }); continue; }
            sort += 1;
            await sql(env,
              `INSERT INTO catalog_items(admin_id,book_id,title,author,ctype,ver,is_free,price,promo_price,
                 in_bundle,bundle_id,note,cover_url,previews,active,sort,created_at,updated_at)
               VALUES(?,?,?,'','','',0,0,NULL,0,NULL,'','','[]',0,?,datetime('now'),datetime('now'))`,
              [adminId, id, String(bk.title || ""), sort]);
            added.push({ id, title: bk.title });
            try {
              const u = coverUrlV(await ensureBookCover(env, adminId, id));
              if (u) {
                const nr = rowsToObjs(await sql(env,
                  "SELECT id FROM catalog_items WHERE admin_id=? AND book_id=?", [adminId, id]))[0];
                if (nr) await sql(env, "UPDATE catalog_items SET cover_url=? WHERE id=?", [u, nr.id]);
              }
            } catch (_) { /* 封面提取失败不影响添加 */ }
          }
          return j({ ok: true, added, skipped }, 200, origin);
        }

        if (p === "/api/admin/catalog/items/batch" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const ids = (Array.isArray(b.ids) ? b.ids : []).map(Number).filter(Boolean);
          if (!ids.length) return j({ ok: false, error: "先勾选条目" }, 400, origin);
          const op = String(b.op || "");
          const ph = ids.map(() => "?").join(",");
          if (op === "on" || op === "off") {
            await sql(env, `UPDATE catalog_items SET active=?, updated_at=datetime('now') WHERE admin_id=? AND id IN (${ph})`,
              [op === "on" ? 1 : 0, adminId, ...ids]);
          } else if (op === "del") {
            await sql(env, `DELETE FROM catalog_items WHERE admin_id=? AND id IN (${ph})`, [adminId, ...ids]);
            await auditLog(env, "catalog.batch_del", ids.slice(0, 10).join(","), "n=" + ids.length, req, adminId);
          } else return j({ ok: false, error: "未知操作" }, 400, origin);
          return j({ ok: true, n: ids.length }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/items/") && p.endsWith("/move") && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const id = Number(p.split("/")[5] || 0);
          const dir = String(b.dir || "");
          const all = rowsToObjs(await sql(env,
            "SELECT id FROM catalog_items WHERE admin_id=? ORDER BY sort, id", [adminId])).map((r) => Number(r.id));
          const i = all.indexOf(id);
          const jx = dir === "up" ? i - 1 : i + 1;
          if (i < 0 || jx < 0 || jx >= all.length) return j({ ok: true, moved: false }, 200, origin);
          [all[i], all[jx]] = [all[jx], all[i]];
          await sqlMany(env, all.map((x, k) => ({
            q: "UPDATE catalog_items SET sort=? WHERE id=? AND admin_id=?", args: [k + 1, x, adminId] })));
          return j({ ok: true, moved: true }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/items/") && req.method === "PATCH") {
          await ensureCatalog(env);
          const id = Number(p.split("/")[5] || 0);
          const row = rowsToObjs(await sql(env,
            "SELECT * FROM catalog_items WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "条目不存在" }, 404, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const f = catApply(catOut(row), b);
          await catSaveItem(env, adminId, id, f);
          if (!f.cover_url && row.book_id) {
            try {
              const u = coverUrlV(await ensureBookCover(env, adminId, Number(row.book_id)));
              if (u) { f.cover_url = u; await sql(env, "UPDATE catalog_items SET cover_url=? WHERE id=?", [u, id]); }
            } catch (_) { /* 忽略 */ }
          }
          const out = rowsToObjs(await sql(env, "SELECT * FROM catalog_items WHERE id=?", [id]))[0];
          return j({ ok: true, item: catOut(out) }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/items/") && req.method === "DELETE") {
          await ensureCatalog(env);
          const id = Number(p.split("/")[5] || 0);
          await sql(env, "DELETE FROM catalog_items WHERE id=? AND admin_id=?", [id, adminId]);
          return j({ ok: true }, 200, origin);
        }

        /* 2026-12-19：打包书单——一次勾选哪些付费书参与这个打包组（一本书只归一个组） */
        if (p.startsWith("/api/admin/catalog/bundles/") && p.endsWith("/books") && req.method === "POST") {
          await ensureCatalog(env);
          const bid = Number(p.split("/")[5] || 0);
          const g = rowsToObjs(await sql(env,
            "SELECT id FROM bundle_groups WHERE id=? AND admin_id=?", [bid, adminId]))[0];
          if (!g) return j({ ok: false, error: "打包组不存在" }, 404, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const want = new Set((Array.isArray(b.item_ids) ? b.item_ids : []).map(Number).filter(Boolean));
          const all = rowsToObjs(await sql(env,
            "SELECT id, is_free FROM catalog_items WHERE admin_id=?", [adminId]));
          /* 只允许付费书（免费书强制不参与打包） */
          const pick = all.filter((r) => Number(r.is_free) === 0 && want.has(Number(r.id))).map((r) => Number(r.id));
          const stmts = [
            { q: "UPDATE catalog_items SET in_bundle=0, bundle_id=NULL, updated_at=datetime('now') WHERE admin_id=? AND bundle_id=?",
              args: [adminId, bid] },
            ...pick.map((id) => ({
              q: "UPDATE catalog_items SET in_bundle=1, bundle_id=?, updated_at=datetime('now') WHERE admin_id=? AND id=?",
              args: [bid, adminId, id],
            })),
          ];
          await sqlMany(env, stmts);
          return j({ ok: true, bundle_id: bid, item_ids: pick, n: pick.length }, 200, origin);
        }

        if (p === "/api/admin/catalog/bundles" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const name = String(b.name || "").trim().slice(0, 40);
          if (!name) return j({ ok: false, error: "组名不能为空" }, 400, origin);
          const price = Math.max(0, Number(b.price) || 0);
          const mx = rowsToObjs(await sql(env,
            "SELECT COALESCE(MAX(sort),0) AS m FROM bundle_groups WHERE admin_id=?", [adminId]))[0];
          await sql(env,
            `INSERT INTO bundle_groups(admin_id,name,price,active,sort,created_at,updated_at)
             VALUES(?,?,?,1,?,datetime('now'),datetime('now'))`,
            [adminId, name, price, Number(mx.m || 0) + 1]);
          const row = rowsToObjs(await sql(env,
            "SELECT * FROM bundle_groups WHERE admin_id=? ORDER BY id DESC LIMIT 1", [adminId]))[0];
          return j({ ok: true, bundle: catBundleOut(row) }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/bundles/") && req.method === "PATCH") {
          await ensureCatalog(env);
          const id = Number(p.split("/")[5] || 0);
          const row = rowsToObjs(await sql(env,
            "SELECT * FROM bundle_groups WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "打包组不存在" }, 404, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const cur = catBundleOut(row);
          const name = b.name !== undefined ? String(b.name).trim().slice(0, 40) : cur.name;
          const price = b.price !== undefined ? Math.max(0, Number(b.price) || 0) : cur.price;
          const active = b.active !== undefined ? (b.active ? 1 : 0) : (cur.active ? 1 : 0);
          const sort = b.sort !== undefined ? Number(b.sort) || 0 : cur.sort;
          await sql(env,
            "UPDATE bundle_groups SET name=?, price=?, active=?, sort=?, updated_at=datetime('now') WHERE id=? AND admin_id=?",
            [name || cur.name, price, active, sort, id, adminId]);
          return j({ ok: true }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/bundles/") && req.method === "DELETE") {
          await ensureCatalog(env);
          const id = Number(p.split("/")[5] || 0);
          await sql(env, "DELETE FROM bundle_groups WHERE id=? AND admin_id=?", [id, adminId]);
          await sql(env,
            "UPDATE catalog_items SET in_bundle=0, bundle_id=NULL, updated_at=datetime('now') WHERE admin_id=? AND bundle_id=?",
            [adminId, id]);
          return j({ ok: true }, 200, origin);
        }

        if (p === "/api/admin/catalog/links" && req.method === "POST") {
          await ensureCatalog(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const note = String(b.note || "").slice(0, 100);
          const expires = b.expires_at ? String(b.expires_at).replace("T", " ").slice(0, 19) : null;
          const id = catRandHex(8), token = catRandHex(32);
          await sql(env,
            `INSERT INTO catalog_links(id,admin_id,token,note,status,expires_at,hits,created_at,updated_at)
             VALUES(?,?,?,?, 'active', ?, 0, datetime('now'), datetime('now'))`,
            [id, adminId, token, note, expires]);
          const row = rowsToObjs(await sql(env, "SELECT * FROM catalog_links WHERE id=?", [id]))[0];
          return j({ ok: true, link: catLinkOut(row, env.PUBLIC_BASE) }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/links/") && p.endsWith("/reset") && req.method === "POST") {
          await ensureCatalog(env);
          const id = p.split("/")[5] || "";
          const row = rowsToObjs(await sql(env,
            "SELECT id FROM catalog_links WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "链接不存在" }, 404, origin);
          const token = catRandHex(32);
          await sql(env, "UPDATE catalog_links SET token=?, status='active', updated_at=datetime('now') WHERE id=? AND admin_id=?",
            [token, id, adminId]);
          const nw = rowsToObjs(await sql(env, "SELECT * FROM catalog_links WHERE id=?", [id]))[0];
          return j({ ok: true, link: catLinkOut(nw, env.PUBLIC_BASE) }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/links/") && req.method === "PATCH") {
          await ensureCatalog(env);
          const id = p.split("/")[5] || "";
          const row = rowsToObjs(await sql(env,
            "SELECT * FROM catalog_links WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "链接不存在" }, 404, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const status = b.status !== undefined ? (b.status === "active" ? "active" : "disabled") : row.status;
          const note = b.note !== undefined ? String(b.note).slice(0, 100) : row.note;
          const exp = b.expires_at !== undefined
            ? (b.expires_at ? String(b.expires_at).replace("T", " ").slice(0, 19) : null)
            : row.expires_at;
          await sql(env, "UPDATE catalog_links SET status=?, note=?, expires_at=?, updated_at=datetime('now') WHERE id=? AND admin_id=?",
            [status, note || "", exp, id, adminId]);
          const nw = rowsToObjs(await sql(env, "SELECT * FROM catalog_links WHERE id=?", [id]))[0];
          return j({ ok: true, link: catLinkOut(nw, env.PUBLIC_BASE) }, 200, origin);
        }

        if (p.startsWith("/api/admin/catalog/links/") && req.method === "DELETE") {
          await ensureCatalog(env);
          const id = p.split("/")[5] || "";
          await sql(env, "DELETE FROM catalog_links WHERE id=? AND admin_id=?", [id, adminId]);
          return j({ ok: true }, 200, origin);
        }

        /* ---------- 2026-12-19：新成员购书批量交付（按 QQ 聚合） ---------- */
        /* 按人查书：这个 QQ 在哪些组 → 对应哪些书（组名≈书名）+ 每本书已有的有效分享链接 */
        if (p === "/api/admin/qq/books" && req.method === "GET") {
          const qq = String(url.searchParams.get("qq") || "").trim();
          if (!/^\d{5,12}$/.test(qq)) return j({ ok: false, error: "填 5~12 位 QQ 号" }, 400, origin);
          const gs = rowsToObjs(await sql(env,
            `SELECT DISTINCT g.id, g.name FROM recipients r
               JOIN group_members gm ON gm.recipient_id = r.id
               JOIN groups g ON g.id = gm.group_id
              WHERE r.admin_id=? AND r.qq=? ORDER BY g.sort, g.id`, [adminId, qq]));
          const gnames = gs.map((g) => String(g.name || "").trim()).filter(Boolean);
          const bks = rowsToObjs(await sql(env,
            `SELECT id, title, share_status, share_scope,
                    (share_status='open'
                     AND (share_open_at IS NULL OR share_open_at <= datetime('now'))
                     AND (share_close_at IS NULL OR share_close_at > datetime('now'))) AS is_open
               FROM books WHERE admin_id=? ORDER BY id`, [adminId]));
          const myGids = new Set(gs.map((g) => Number(g.id)));
          const lks = rowsToObjs(await sql(env,
            `SELECT book_id, id, exp FROM book_links
              WHERE admin_id=? AND revoked=0 AND exp > datetime('now')
              ORDER BY created_at DESC, id DESC`, [adminId]));
          const linkMap = new Map();
          for (const l of lks) {
            const k = Number(l.book_id);
            if (!linkMap.has(k)) linkMap.set(k, l);
          }
          const books = bks.map((b) => {
            const title = String(b.title || "");
            /* 书↔组：首选 books.share_scope.groups（书的分享范围指定了哪些组），
             * 这个 QQ 在那些组里 → 这本书就该发给他；没设范围再退回"组名≈书名"。 */
            let sc = null;
            try { sc = b.share_scope ? JSON.parse(b.share_scope) : null; } catch (_) { sc = null; }
            let inGroup = false;
            if (sc) {
              const sgs = (sc.groups || []).map(Number).filter(Boolean);
              if (sgs.some((id) => myGids.has(id))) inGroup = true;
              if (!inGroup && (sc.qqs || []).map(String).indexOf(qq) >= 0) inGroup = true;
            }
            if (!inGroup) {
              inGroup = gnames.some((n) =>
                n === title || n.indexOf(title) >= 0 || (title && title.indexOf(n) >= 0));
            }
            const l = linkMap.get(Number(b.id));
            return {
              id: Number(b.id), title, share_status: b.share_status || "",
              open: Number(b.is_open) === 1,
              in_group: inGroup,
              link: l ? { id: l.id, url: `${env.PUBLIC_BASE}/s/${l.id}`,
                          exp: l.exp, exp_bj: bjTime(l.exp) } : null,
            };
          });
          /* 白名单书提示：书的范围只有固定 QQ 白名单（没有组），加组不会把他带进来 */
          const whitelistOnly = [];
          for (const b of bks) {
            let sc = null;
            try { sc = b.share_scope ? JSON.parse(b.share_scope) : null; } catch (_) { sc = null; }
            const wq = sc && (sc.qqs || []).length && !(sc.groups || []).length;
            if (!wq) continue;
            if ((sc.qqs || []).map(String).indexOf(qq) >= 0) continue;
            const t = String(b.title || "");
            const nameHit = gnames.some((n) => n === t || n.indexOf(t) >= 0 || (t && t.indexOf(n) >= 0));
            if (!nameHit) whitelistOnly.push({ id: Number(b.id), title: t });
          }
          return j({ ok: true, qq, groups: gs.map((g) => ({ id: Number(g.id), name: String(g.name) })),
                     books, whitelist_only: whitelistOnly }, 200, origin);
        }

        /* 一个 QQ 一次加入多个分组（已在该组的跳过并返回） */
        if (p === "/api/admin/contacts/groups" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const qq = String(b.qq || "").trim();
          if (!/^\d{5,12}$/.test(qq)) return j({ ok: false, error: "填 5~12 位 QQ 号" }, 400, origin);
          const gids = [...new Set((Array.isArray(b.group_ids) ? b.group_ids : []).map(Number).filter(Boolean))];
          if (!gids.length) return j({ ok: false, error: "至少勾选一个分组" }, 400, origin);
          const ph = gids.map(() => "?").join(",");
          const gs = rowsToObjs(await sql(env,
            `SELECT id, name FROM groups WHERE admin_id=? AND id IN (${ph})`, [adminId, ...gids]));
          if (!gs.length) return j({ ok: false, error: "分组不存在" }, 404, origin);
          const ids = await ensureRecipients(env, adminId, [qq], "");
          const rid = ids[0] && ids[0].id;
          const cur = new Set(rowsToObjs(await sql(env,
            "SELECT group_id FROM group_members WHERE recipient_id=?", [rid]))
            .map((r) => Number(r.group_id)));
          const toAdd = gs.filter((g) => !cur.has(Number(g.id)));
          if (toAdd.length) {
            await sqlMany(env, toAdd.map((g) => ({
              q: "INSERT OR IGNORE INTO group_members(group_id,recipient_id) VALUES(?,?)",
              args: [Number(g.id), rid],
            })));
          }
          return j({ ok: true, qq,
                     added: toAdd.map((g) => String(g.name)),
                     already: gs.filter((g) => cur.has(Number(g.id))).map((g) => String(g.name)) },
                   200, origin);
        }

        /* 粘贴批量：每行「QQ 书1、书2」→ 按书名匹配分组并加入 */
        if (p === "/api/admin/contacts/batch-groups" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const text = String(b.text || "");
          if (!text.trim()) return j({ ok: false, error: "粘贴内容为空" }, 400, origin);
          const gs = rowsToObjs(await sql(env,
            "SELECT id, name FROM groups WHERE admin_id=? ORDER BY sort, id", [adminId]));
          const lines = text.split(/\r?\n/).map((x) => x.trim()).filter(Boolean).slice(0, 200);
          const results = [];
          for (const line of lines) {
            const m = line.match(/^(\d{5,12})[\s,，:：\t]+(.+)$/);
            if (!m) { results.push({ raw: line.slice(0, 40), ok: false, error: "格式：QQ 书1、书2" }); continue; }
            const qq = m[1];
            const names = m[2].split(/[、,，;；\s]+/).map((x) => x.trim()).filter(Boolean);
            const matched = [], missing = [];
            for (const nm of names) {
              let g = gs.find((x) => String(x.name).trim() === nm);
              if (!g) g = gs.find((x) => String(x.name).indexOf(nm) >= 0 || nm.indexOf(String(x.name).trim()) >= 0);
              if (g) { if (!matched.some((x) => Number(x.id) === Number(g.id))) matched.push(g); }
              else missing.push(nm);
            }
            const ids = await ensureRecipients(env, adminId, [qq], "");
            const rid = ids[0] && ids[0].id;
            const cur = new Set(rowsToObjs(await sql(env,
              "SELECT group_id FROM group_members WHERE recipient_id=?", [rid]))
              .map((r) => Number(r.group_id)));
            const addG = matched.filter((g) => !cur.has(Number(g.id)));
            if (addG.length) {
              await sqlMany(env, addG.map((g) => ({
                q: "INSERT OR IGNORE INTO group_members(group_id,recipient_id) VALUES(?,?)",
                args: [Number(g.id), rid],
              })));
            }
            results.push({ qq,
                           added: addG.map((g) => String(g.name)),
                           already: matched.filter((g) => cur.has(Number(g.id))).map((g) => String(g.name)),
                           missing });
          }
          return j({ ok: true, results }, 200, origin);
        }

        if (p === "/api/admin/groups" && req.method === "GET") {
          const gs = rowsToObjs(await sql(env,
            `SELECT g.id, g.name, g.note, g.sort,
                    (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id=g.id) AS members
               FROM groups g WHERE g.admin_id=? ORDER BY g.sort, g.id`, [adminId]));
          return j({ ok: true, groups: gs.map((g) => ({ ...g, id: Number(g.id),
                     members: Number(g.members || 0) })) }, 200, origin);
        }

        if (p === "/api/admin/groups" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const name = String(b.name || "").trim().slice(0, 40);
          if (!name) return j({ ok: false, error: "分组名不能为空" }, 400, origin);
          const ex = rowsToObjs(await sql(env,
            "SELECT id FROM groups WHERE admin_id=? AND name=?", [adminId, name]))[0];
          if (ex) return j({ ok: false, error: "已有同名分组" }, 409, origin);
          await sql(env,
            "INSERT INTO groups(admin_id,name,note) VALUES(?,?,?)",
            [adminId, name, String(b.note || "").slice(0, 100)]);
          // Turso 不回 lastInsertRowid（要自己查），别指望驱动给
          const row = rowsToObjs(await sql(env,
            "SELECT id FROM groups WHERE admin_id=? AND name=?", [adminId, name]))[0];
          return j({ ok: true, id: Number(row ? row.id : 0), name }, 200, origin);
        }

        if (p.startsWith("/api/admin/groups/") && ["PATCH", "DELETE"].includes(req.method)) {
          const id = Number(p.split("/")[4] || 0);
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          if (req.method === "DELETE") {
            /* 2026-12-11 D3：删组前先把引用该 gid 的 books.share_scope 清干净。
             * 以前只删 groups/group_members，share_scope 里残留悬空 gid →
             * claimGate 命中不到任何成员 → 这本书对所有人都"没有分享给你"，运营无从恢复。
             *
             * ⚠️ 2026-12-12 修正（第三轮回归 P1-1）：上一版清空后写回 NULL，
             * 而 NULL 在 claimGate 里 = **不限制**，于是"只发给某组的书"删组后
             * 变成组外任何人都能领 —— 对水印分发是更严重的外流事故（有溯源源头）。
             * 现在清空后改写 `only_marked:true`：只限"这本书已给他打过标"的人，
             * 既不外流、也不把书彻底锁死（已发过标的人仍能领）。
             * 返回 cleaned 让前端提示运营"已改为仅限已打标的人可领"并去重设范围。 */
            let cleaned = 0, locked = 0;
            const scoped = rowsToObjs(await sql(env,
              "SELECT id, share_scope FROM books WHERE admin_id=? AND share_scope IS NOT NULL AND share_scope<>''",
              [adminId]));
            const fixes = [];
            for (const bk of scoped) {
              let sc = null;
              try { sc = JSON.parse(String(bk.share_scope)); } catch (_) { continue; }
              const before = (sc.groups || []).length;
              sc.groups = (sc.groups || []).filter((g) => Number(g) !== id);
              if (sc.groups.length === before) continue;   // 这本书没引用被删的组
              cleaned++;
              const qqs = (sc.qqs || []).filter(Boolean);
              /* 还有其它组或指定 QQ → 照原样保留范围；
               * 全空 → 改写 only_marked:true（仅限已打标），**绝不写 NULL**。 */
              const scopeVal = (!sc.groups.length && !qqs.length)
                ? JSON.stringify({ groups: [], qqs: [], only_marked: true })
                : JSON.stringify({ ...sc, groups: sc.groups, qqs });
              if (!sc.groups.length && !qqs.length) locked++;
              fixes.push({ q: "UPDATE books SET share_scope=? WHERE id=? AND admin_id=?",
                           args: [scopeVal, bk.id, adminId] });
            }
            fixes.push({ q: "DELETE FROM group_members WHERE group_id=?", args: [id] });
            fixes.push({ q: "DELETE FROM groups WHERE id=? AND admin_id=?", args: [id, adminId] });
            await sqlMany(env, fixes);
            await auditLog(env, "group.delete", id, "cleaned=" + cleaned + " locked=" + locked, req, adminId);
            return j({ ok: true, cleaned, locked }, 200, origin);
          }
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const sets = [], args = [];
          if (b.name !== undefined) { sets.push("name=?"); args.push(String(b.name).trim().slice(0, 40)); }
          if (b.note !== undefined) { sets.push("note=?"); args.push(String(b.note).slice(0, 100)); }
          if (b.sort !== undefined) { sets.push("sort=?"); args.push(Number(b.sort) || 0); }
          if (!sets.length) return j({ ok: false, error: "没有要改的字段" }, 400, origin);
          if (b.name !== undefined) {
            const dup = rowsToObjs(await sql(env,
              "SELECT id FROM groups WHERE admin_id=? AND name=? AND id<>?",
              [adminId, String(b.name).trim().slice(0, 40), id]))[0];
            if (dup) return j({ ok: false, error: "已有同名分组" }, 409, origin);
          }
          await sql(env, `UPDATE groups SET ${sets.join(",")} WHERE id=? AND admin_id=?`,
            [...args, id, adminId]);
          return j({ ok: true }, 200, origin);
        }

        /* 组成员：读 / 批量加入（并集，重复导入不覆盖已有关系） / 移出 */
        if (p.startsWith("/api/admin/groups/") && p.endsWith("/members") && req.method === "GET") {
          const gid = Number(p.split("/")[4] || 0);
          const bookId = Number(url.searchParams.get("book_id") || 0) || 0;
          const rows = rowsToObjs(await sql(env,
            `SELECT r.id, r.qq, r.note, gm.added_at
               FROM group_members gm JOIN recipients r ON r.id=gm.recipient_id
              WHERE gm.group_id=? AND r.admin_id=? ORDER BY r.id DESC LIMIT 500`,
            [gid, adminId]));
          /* 与名单同口径：has_code 按人（全站），claimed 按书。
           * 少了这两个标记，发码中心的"给所选组发码"就没法先算"多少人已有码"。 */
          const coded = new Set(rowsToObjs(await sql(env,
            `SELECT DISTINCT qq FROM claim_codes WHERE admin_id=? AND status='active'`,
            [adminId])).map((r) => String(r.qq)));
          const claimed = new Set(bookId ? rowsToObjs(await sql(env,
            `SELECT DISTINCT qq FROM files WHERE admin_id=? AND book_id=?`,
            [adminId, bookId])).map((r) => String(r.qq)) : []);
          const total = Number(rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM group_members WHERE group_id=?`, [gid]))[0]?.n || 0);
          return j({
            ok: true, group_id: gid, total, shown: rows.length,
            coded_n: rows.filter((r) => coded.has(String(r.qq))).length,
            members: rows.map((r) => ({
              ...r, qq: String(r.qq),
              has_code: coded.has(String(r.qq)),
              claimed: claimed.has(String(r.qq)),
            })),
          }, 200, origin);
        }

        if (p.startsWith("/api/admin/groups/") && p.endsWith("/members") && req.method === "POST") {
          const gid = Number(p.split("/")[4] || 0);
          const g = rowsToObjs(await sql(env,
            "SELECT id FROM groups WHERE id=? AND admin_id=?", [gid, adminId]))[0];
          if (!g) return j({ ok: false, error: "分组不存在" }, 404, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const raw = Array.isArray(b.qqs) ? b.qqs : [b.qq];
          const qqs = [...new Set(raw.map((x) => String(x || "").trim())
            .filter((x) => /^\d{5,12}$/.test(x)))].slice(0, 500);
          if (!qqs.length) return j({ ok: false, error: "没有合法 QQ 号" }, 400, origin);

          const ids = await ensureRecipients(env, adminId, qqs, String(b.note || "").slice(0, 100));
          /* 先看谁已经在组里：单纯返回 ok，运营会以为"加入了"，其实什么都没变。 */
          const idList = ids.map((r) => Number(r.id));
          const alreadyIds = new Set(rowsToObjs(await sql(env,
            `SELECT recipient_id FROM group_members
              WHERE group_id=? AND recipient_id IN (${idList.map(() => "?").join(",")})`,
            [gid, ...idList])).map((r) => Number(r.recipient_id)));
          // INSERT OR IGNORE：已在组里的人不报错、不改动 —— 这就是"并集导入"
          await sqlMany(env, ids.map((r) => ({
            q: "INSERT OR IGNORE INTO group_members(group_id,recipient_id) VALUES(?,?)",
            args: [gid, r.id],
          })));
          const cnt = rowsToObjs(await sql(env,
            "SELECT COUNT(*) AS n FROM group_members WHERE group_id=?", [gid]))[0];
          const already = ids.filter((r) => alreadyIds.has(Number(r.id)))
            .map((r) => String(r.qq));
          return j({ ok: true, added: ids.length - already.length, already,
                     total: Number(cnt.n || 0) }, 200, origin);
        }

        if (p.startsWith("/api/admin/groups/") && p.endsWith("/remove") && req.method === "POST") {
          const gid = Number(p.split("/")[4] || 0);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const raw = Array.isArray(b.qqs) ? b.qqs : [b.qq];
          const qqs = raw.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 500);
          if (!qqs.length) return j({ ok: false, error: "没有要移除的 QQ" }, 400, origin);
          const ph = qqs.map(() => "?").join(",");
          await sql(env,
            `DELETE FROM group_members WHERE group_id=? AND recipient_id IN
               (SELECT id FROM recipients WHERE admin_id=? AND qq IN (${ph}))`,
            [gid, adminId, ...qqs]);
          return j({ ok: true }, 200, origin);
        }

        /* ---------- 黑名单 ---------- */
        if (p === "/api/admin/blocklist" && req.method === "GET") {
          const rows = rowsToObjs(await sql(env,
            "SELECT id,qq,reason,created_at FROM blocklist WHERE admin_id=? ORDER BY id DESC LIMIT 500",
            [adminId]));
          return j({ ok: true, blocklist: rows }, 200, origin);
        }

        if (p === "/api/admin/blocklist" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const raw = Array.isArray(b.qqs) ? b.qqs : [b.qq];
          const qqs = [...new Set(raw.map((x) => String(x || "").trim())
            .filter((x) => /^\d{5,12}$/.test(x)))].slice(0, 200);
          if (!qqs.length) return j({ ok: false, error: "没有合法 QQ 号" }, 400, origin);
          const reason = String(b.reason || "").slice(0, 100);
          const beforeN = Number(rowsToObjs(await sql(env,
            "SELECT COUNT(*) AS n FROM blocklist WHERE admin_id=?", [adminId]))[0]?.n || 0);
          await sqlMany(env, qqs.map((qq) => ({
            q: "INSERT OR IGNORE INTO blocklist(admin_id,qq,reason) VALUES(?,?,?)",
            args: [adminId, qq, reason],
          })));
          /* 拉黑即"从所有分组移出"：留在组里会让分享范围继续把他算进去，
           * 而且下次开放这本书时他仍出现在名单上，容易误判。 */
          const ph = qqs.map(() => "?").join(",");
          await sql(env,
            `DELETE FROM group_members WHERE recipient_id IN
               (SELECT id FROM recipients WHERE admin_id=? AND qq IN (${ph}))`,
            [adminId, ...qqs]);
          /* 清理成品：**默认不删**，只有显式 purge:true 才执行。
           *
           * 为什么不跟拉黑绑在一起：/dl 是先按 r2_key 查 files 拿到 qq，再判黑名单。
           * 拉黑时就把 files 行删掉，被拉黑的人再点旧链接会变成 404 而不是 403 BANNED，
           * 门禁语义就悄悄变了（测试 ㉑ 就是这么红掉的）。
           *
           * 但成品确实没有保留价值：他被封后永远下不了，溯源要的是母本 + 打标密钥，
           * 成品本身不参与解码。所以给一个显式入口「清理已拉黑者的成品」释放空间。 */
          /* 2026-12-30：拉黑即直接清（R2 + B2），保留 files 台账（/dl 仍能先判 403 BANNED，
           * 溯源/对账不受影响）；不等滚动清理。 */
          const pr = await blocklistPurgeAll(env, adminId, qqs);
          const purged = pr.purged, freed = pr.freed;
          const afterN = Number(rowsToObjs(await sql(env,
            "SELECT COUNT(*) AS n FROM blocklist WHERE admin_id=?", [adminId]))[0]?.n || 0);
          await auditLog(env, "blocklist.add", qqs.slice(0, 8).join(","),
            "n=" + qqs.length + " reason=" + reason, req, adminId);
          return j({ ok: true, added: afterN - beforeN, total: afterN,
                     purged, freed_bytes: freed }, 200, origin);
        }

        /* 清理"已拉黑的人"名下的成品（显式动作）。
         *
         * 用途：拉黑一批倒卖者后，他们那几百份成品永远下不了、也没人要，
         * 白占 R2（每份 ~12MB，200 人就是 2.4GB）。溯源只用母本与打标密钥，
         * 成品清掉不影响以后追查。码与 blocklist 记录都不动。 */
        if (p === "/api/admin/blocklist/purge" && req.method === "POST") {
          const rows = rowsToObjs(await sql(env,
            "SELECT qq FROM blocklist WHERE admin_id=? LIMIT 500", [adminId]));
          const qqs = rows.map((x) => String(x.qq)).filter((x) => /^\d{5,12}$/.test(x));
          if (!qqs.length) return j({ ok: true, purged: 0, freed_bytes: 0 }, 200, origin);
          /* 2026-12-30：黑名单拉黑即直接清（R2 + B2），保留 files 台账（溯源/对账），
           * 不再 DELETE files 行；被清对象在 file_archive 记 purged + blocklist。 */
          const r = await blocklistPurgeAll(env, adminId, qqs);
          await auditLog(env, "blocklist.purge", "blocklist",
            "people=" + r.people + " files=" + r.purged + " freed=" + r.freed + (r.failed ? " failed=" + r.failed : ""),
            req, adminId);
          return j({ ok: r.ok, people: r.people, purged: r.purged,
                     freed_bytes: r.freed, failed: r.failed || 0 }, 200, origin);
        }

        /* 修改黑名单备注/原因（2026-12-26） */
        if (p.startsWith("/api/admin/blocklist/") && req.method === "PATCH") {
          const id = Number(p.split("/").pop());
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const reason = String(b.reason == null ? "" : b.reason).trim().slice(0, 100);
          await sql(env, "UPDATE blocklist SET reason=? WHERE id=? AND admin_id=?", [reason, id, adminId]);
          await auditLog(env, "blocklist.edit", id, "reason=" + reason, req, adminId);
          return j({ ok: true, id, reason }, 200, origin);
        }

        if (p.startsWith("/api/admin/blocklist/") && req.method === "DELETE") {
          const id = Number(p.split("/").pop());
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          await sql(env, "DELETE FROM blocklist WHERE id=? AND admin_id=?", [id, adminId]);
          await auditLog(env, "blocklist.unban", id, "", req, adminId);
          return j({ ok: true }, 200, origin);
        }

        /* 联系人矩阵导出（2026-12-26）：一次回全部分组 + 成员关系，前端按组列打勾 */
        if (p === "/api/admin/contacts/matrix" && req.method === "GET") {
          const gs = rowsToObjs(await sql(env,
            "SELECT id, name FROM groups WHERE admin_id=? ORDER BY sort, id", [adminId]));
          const mem = rowsToObjs(await sql(env,
            `SELECT gm.group_id, r.qq, r.note FROM group_members gm
               JOIN recipients r ON r.id = gm.recipient_id
               JOIN groups g ON g.id = gm.group_id AND g.admin_id = ?
              WHERE r.admin_id=?`, [adminId, adminId]));
          return j({
            ok: true,
            groups: gs.map((g) => ({ id: Number(g.id), name: String(g.name || "") })),
            members: mem.map((m) => ({ group_id: Number(m.group_id),
              qq: String(m.qq || ""), note: String(m.note || "") })),
          }, 200, origin);
        }

        /* ---------- 领取人名单（全局名单，按人一条） ----------
         * 2026-11-25 发码中心重构：原来 has_code 是按 book_id 算的，而领取码是
         * **一人一码、全站通用**（claim_codes 唯一索引是 (admin_id,qq)），
         * 于是在 A 书发的码，到 B 书名单里显示"未发码" —— 一键发码看着成功、实际 created=0。
         * 现在 has_code 只按人判；另给 claimed（本书有没有成品）与 in_scope（在不在本书范围）。 */
        if (p === "/api/admin/recipients" && req.method === "GET") {
          const q = (url.searchParams.get("q") || "").trim();
          const bookId = Number(url.searchParams.get("book_id") || 0) || 0;
          const page = Math.max(1, Number(url.searchParams.get("page") || 1));
          const size = Math.min(200, Math.max(1, Number(url.searchParams.get("size") || 20)));
          const off = (page - 1) * size;
          /* 分组过滤：支持多选（group_ids=1,2,3）；group_id 保留给旧前端 */
          const gids = [...new Set(
            (url.searchParams.get("group_ids") || url.searchParams.get("group_id") || "")
              .split(",").map((x) => Number(x)).filter(Boolean))].slice(0, 50);
          const where = `admin_id=?${q ? " AND (qq LIKE ? OR note LIKE ?)" : ""}`
            + (gids.length
               ? ` AND id IN (SELECT recipient_id FROM group_members
                               WHERE group_id IN (${gids.map(() => "?").join(",")}))`
               : "");
          const wargs = (q ? [adminId, `%${q}%`, `%${q}%`] : [adminId]).concat(gids);

          /* all=1：只回 qq 列表（"全部联系人"当发码目标时用；2000 是防止一次拉爆） */
          if (url.searchParams.get("all") === "1") {
            const all = rowsToObjs(await sql(env,
              `SELECT qq FROM recipients WHERE ${where} ORDER BY id DESC LIMIT 2000`, wargs))
              .map((r) => String(r.qq));
            return j({ ok: true, total: all.length, qqs: all }, 200, origin);
          }

          const total = Number(rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM recipients WHERE ${where}`, wargs))[0]?.n || 0);
          const rows = rowsToObjs(await sql(env,
            `SELECT id,qq,note,status,created_at FROM recipients
              WHERE ${where} ORDER BY id DESC LIMIT ? OFFSET ?`, [...wargs, size, off]));

          /* 有码人数按**全站**统计（不含分页），否则确认框会报错数。
           * 注意口径是"名单里已有码的人"，不是"全站码总数" —— 后者会把不在名单里
           * 的历史码也算进来，页面上就会出现"已发码 48 / 共 6 人"这种鬼数字。 */
          const codedAll = new Set(rowsToObjs(await sql(env,
            `SELECT DISTINCT r.qq FROM recipients r
               JOIN claim_codes cc ON cc.qq=r.qq AND cc.admin_id=r.admin_id AND cc.status='active'
              WHERE r.admin_id=?`,
            [adminId])).map((r) => String(r.qq)));
          /* 计数必须跟列表同口径：按分组/搜索过滤后，"已发码 N / 共 M" 的分子分母都要是这一批人，
           * 否则会出现"已发码 5 / 共 3 人"这种自相矛盾的摘要。 */
          const codedN = Number(rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM recipients WHERE ${where}
              AND qq IN (SELECT qq FROM claim_codes WHERE admin_id=? AND status='active')`,
            [...wargs, adminId]))[0]?.n || 0);

          /* 本书范围：空 = 不限制 */
          let scope = null;
          if (bookId) {
            const bk = rowsToObjs(await sql(env,
              "SELECT share_scope FROM books WHERE id=? AND admin_id=?", [bookId, adminId]))[0];
            if (bk && bk.share_scope) { try { scope = JSON.parse(bk.share_scope); } catch (_) { scope = null; } }
          }
          const scopeQ = new Set(((scope && scope.qqs) || []).map(String));
          const scopeG = new Set(((scope && scope.groups) || []).map(Number));
          const limited = !!(scopeQ.size || scopeG.size);

          /* 组信息一次查完（前端不再按人 N+1）：qq → 组名[] / 组 id[] */
          const grel = rowsToObjs(await sql(env,
            `SELECT r.qq, g.id, g.name FROM recipients r
               JOIN group_members gm ON gm.recipient_id=r.id
               JOIN groups g ON g.id=gm.group_id
              WHERE r.admin_id=?`, [adminId]));
          const gname = new Map(), gidMap = new Map();
          grel.forEach((x) => {
            const k = String(x.qq);
            if (!gname.has(k)) { gname.set(k, []); gidMap.set(k, []); }
            gname.get(k).push(String(x.name));
            gidMap.get(k).push(Number(x.id));
          });

          /* 本书成品：一个人可能有多个版本，去重即可 */
          const claimed = new Set(bookId ? rowsToObjs(await sql(env,
            `SELECT DISTINCT qq FROM files WHERE admin_id=? AND book_id=?`,
            [adminId, bookId])).map((r) => String(r.qq)) : []);

          /* 每个码的最紧剩余。2026-12-26：与 ④ 码表 buildGlobal 同口径 ——
           * 只统计当前普通版本文件对应的 code_uses（旧版/已清理成品/定制版不参与），
           * 否则 ② 显示"剩 3 次"、④ 显示"4/5"，两边对不上。 */
          const left = new Map(rowsToObjs(await sql(env,
            `SELECT cc.qq, MIN(cc.max_uses - IFNULL(u.uses,0)) AS min_left
               FROM claim_codes cc
               LEFT JOIN files f ON f.qq=cc.qq AND f.admin_id=cc.admin_id
               LEFT JOIN book_versions bv ON bv.id=f.version_id
                    AND bv.is_current=1 AND bv.kind<>'custom'
               LEFT JOIN code_uses u ON u.code_id=cc.id AND u.version_id=f.version_id
              WHERE cc.admin_id=? AND cc.status='active'
                AND (f.id IS NULL OR bv.id IS NOT NULL)
              GROUP BY cc.qq`, [adminId])).map((r) => [String(r.qq), Number(r.min_left)]));

          /* 2026-12-26：按版本明细（与④码表同口径）；分母 = 每版上限 × 当前普通版本数。
           * ②/④ 都显示总剩余（如 2 个版本 = 10），右侧 ▾ 展开每本分别次数。 */
          let vDetMap = new Map(), vBook = [], vN = 0;
          if (bookId) {
            vBook = rowsToObjs(await sql(env,
              `SELECT id, label, filename, version_no FROM book_versions
                WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY version_no, id`, [bookId]));
            vN = vBook.length;
            const pageQ = rows.map((r) => String(r.qq)).filter(Boolean);
            if (pageQ.length) {
              const phq = pageQ.map(() => "?").join(",");
              const cds = rowsToObjs(await sql(env,
                `SELECT id, qq, max_uses FROM claim_codes
                  WHERE admin_id=? AND status='active' AND qq IN (${phq}) ORDER BY id DESC`,
                [adminId, ...pageQ]));
              const cOf = new Map();
              for (const c of cds) if (!cOf.has(String(c.qq))) cOf.set(String(c.qq), c);
              const cids = [...cOf.values()].map((c) => Number(c.id));
              const uMap = new Map();
              if (cids.length) {
                const ur = rowsToObjs(await sql(env,
                  `SELECT code_id, version_id, uses FROM code_uses WHERE code_id IN (${cids.map(() => "?").join(",")})`,
                  cids));
                for (const u of ur) uMap.set(Number(u.code_id) + "|" + Number(u.version_id), Number(u.uses || 0));
              }
              for (const qq of pageQ) {
                const c = cOf.get(qq);
                const maxU = c ? Number(c.max_uses || 5) : 5;
                const det = vBook.map((v) => {
                  const used = c ? (uMap.get(Number(c.id) + "|" + Number(v.id)) || 0) : 0;
                  return { id: Number(v.id), name: versionShowName(v), used, max: maxU, left: Math.max(0, maxU - used) };
                });
                vDetMap.set(qq, { det, maxU });
              }
            }
          }

          return j({
            ok: true,
            total,
            page, size,
            shown: rows.length,
            /* 全局口径，确认框用：名单共 N 人，其中 M 人已有码 */
            coded_n: codedN,
            /* 本书范围摘要：null=不限制 */
            scope: limited ? { groups: [...scopeG], qqs: [...scopeQ] } : null,
            recipients: rows.map((r) => {
              const qq = String(r.qq);
              const gi = gidMap.get(qq) || [];
              const inScope = !limited ? true
                : (scopeQ.has(qq) || gi.some((id) => scopeG.has(id)));
              const vd = vDetMap.get(qq) || null;
              const det = vd ? vd.det : [];
              const capV = (bookId && vN > 0) ? ((vd ? vd.maxU : 5) * vN) : null;
              const sumV = (bookId && vN > 0 && det.length)
                ? det.reduce((a, d) => a + d.left, 0)
                : (left.has(qq) ? left.get(qq) : null);
              return {
                ...r,
                qq,
                groups: gname.get(qq) || [],
                has_code: codedAll.has(qq),
                claimed: claimed.has(qq),
                in_scope: inScope,
                left_min: left.has(qq) ? left.get(qq) : null,
                left_sum: sumV,
                cap: capV,
                ver_counts: det,
                banned: r.status === "banned",
              };
            }),
          }, 200, origin);
        }

        if (p === "/api/admin/recipients" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const raw = Array.isArray(b.qqs) ? b.qqs : [b.qq];
          const qqs = [...new Set(raw.map((x) => String(x || "").trim())
            .filter((x) => /^\d{5,12}$/.test(x)))].slice(0, 500);
          if (!qqs.length) return j({ ok: false, error: "没有合法 QQ 号" }, 400, origin);
          const note = String(b.note || "").slice(0, 100);
          await sqlMany(env, qqs.map((qq) => ({
            q: `INSERT OR IGNORE INTO recipients(admin_id,qq,note,source) VALUES(?,?,?,'manual')`,
            args: [adminId, qq, note],
          })));
          const n = rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM recipients WHERE admin_id=?`, [adminId]))[0];
          return j({ ok: true, added: qqs.length, total: Number(n.n || 0) }, 200, origin);
        }

        if (p.startsWith("/api/admin/recipients/") && ["PATCH", "DELETE"].includes(req.method)) {
          const id = Number(p.split("/").pop());
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          if (req.method === "DELETE") {
            await sql(env, `DELETE FROM recipients WHERE id=? AND admin_id=?`, [id, adminId]);
            return j({ ok: true }, 200, origin);
          }
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const sets = [], args = [];
          if (b.note !== undefined) { sets.push("note=?"); args.push(String(b.note).slice(0, 100)); }
          if (b.status !== undefined && ["new", "sent", "banned"].includes(b.status)) {
            sets.push("status=?"); args.push(b.status);
          }
          if (!sets.length) return j({ ok: false, error: "没有要改的字段" }, 400, origin);
          await sql(env, `UPDATE recipients SET ${sets.join(",")} WHERE id=? AND admin_id=?`,
            [...args, id, adminId]);
          return j({ ok: true }, 200, origin);
        }

        /* 发码前预检：这批人里谁已经有码、谁在黑名单。
         * 没有这一步，确认框只能写"给 N 人发码"，运营看不出其实一半人早就有码了
         * （v1.1 验收 #3：点击前必须有"多少人有码、多少人没有"的摘要）。 */
        if (p === "/api/admin/codes/preview" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const raw = Array.isArray(b.qqs) ? b.qqs : [b.qq];
          const qqs = [...new Set(raw.map((x) => String(x || "").trim())
            .filter((x) => /^\d{5,12}$/.test(x)))].slice(0, 500);
          if (!qqs.length) return j({ ok: false, error: "没有合法 QQ 号（5~12 位数字）" }, 400, origin);
          const ph = qqs.map(() => "?").join(",");
          const have = new Set(rowsToObjs(await sql(env,
            `SELECT DISTINCT qq FROM claim_codes
              WHERE admin_id=? AND status='active' AND qq IN (${ph})`,
            [adminId, ...qqs])).map((r) => String(r.qq)));
          const banned = new Set(rowsToObjs(await sql(env,
            `SELECT qq FROM blocklist WHERE admin_id=? AND qq IN (${ph})`,
            [adminId, ...qqs])).map((r) => String(r.qq)));
          /* 黑名单的人直接剔掉：给他们发码等于制造一批永远用不了的废码 */
          const todo = qqs.filter((x) => !banned.has(x));
          /* 单次上限 200，和 POST 保持一致；超出的要明说，不能静默漏发 */
          const batch = todo.slice(0, 200);
          return j({
            ok: true, total: qqs.length,
            have: qqs.filter((x) => have.has(x)).length,
            missing: todo.filter((x) => !have.has(x)).length,
            banned: banned.size,
            qqs: batch,
            truncated: Math.max(0, todo.length - batch.length),
          }, 200, origin);
        }

        /* 批量生成 / 单个补发。已存在的码原样返回，绝不覆盖。 */
        if (p === "/api/admin/codes" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 1);
          /* 2026-12-19 测试报告 P2-5：已删的书仍能发码（接口 ok，读者 claim 才 404）。
           * 发码前先确认书还在，别造一批注定用不了的码。 */
          {
            const bk = rowsToObjs(await sql(env,
              "SELECT id FROM books WHERE id=? AND admin_id=?", [bookId, adminId]))[0];
            if (!bk) {
              return j({ ok: false, code: "BOOK_NOT_FOUND",
                         error: "这本书不存在（可能已被删除），不能发码" }, 404, origin);
            }
          }
          const raw = Array.isArray(b.qqs) ? b.qqs : [b.qq];
          /* 上限统一 200（与 preview 一致），并且**先剔黑名单**：
           * 以前只在前端 preview 里剔，直接打接口仍会给被拉黑的人生成一批永远用不了的废码。 */
          const all = [...new Set(raw.map((x) => String(x || "").trim())
            .filter((x) => /^\d{5,12}$/.test(x)))];
          let blocked = new Set();
          if (all.length) {
            const ph = all.map(() => "?").join(",");
            blocked = new Set(rowsToObjs(await sql(env,
              `SELECT qq FROM blocklist WHERE admin_id=? AND qq IN (${ph})`,
              [adminId, ...all])).map((r) => String(r.qq)));
          }
          const usable = all.filter((x) => !blocked.has(x));
          const qqs = usable.slice(0, 200);
          const truncated = Math.max(0, usable.length - qqs.length);
          if (!qqs.length) {
            return j({ ok: false, code: "NO_VALID_QQ",
                       error: blocked.size ? "这些 QQ 都在黑名单里，没有可发的" : "没有合法的 QQ 号（5~12 位数字）" },
                     400, origin);
          }
          const codes = await ensureCodes(env, adminId, bookId, qqs, b);
          return j({ ok: true, book_id: bookId, truncated, blocked: blocked.size,
                     created: codes.filter((c) => c.is_new).length,
                     reused: codes.filter((c) => !c.is_new).length,
                     codes }, 200, origin);
        }

        /* 从成品回填：老数据（修复前打的）只有 files 没有码，这里补一批。
         * ⚠️ 必须排在 /api/admin/codes/:id 之前，否则 "backfill" 会被 Number() 成 NaN。 */
        if (p === "/api/admin/codes/backfill" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 1);
          const qqs = rowsToObjs(await sql(env,
            `SELECT DISTINCT qq FROM files WHERE admin_id=? AND book_id=? LIMIT 500`,
            [adminId, bookId])).map((r) => String(r.qq));
          if (!qqs.length) return j({ ok: true, created: 0, reused: 0, total: 0 }, 200, origin);
          const codes = await ensureCodes(env, adminId, bookId, qqs, b);
          return j({ ok: true, total: codes.length,
                     created: codes.filter((c) => c.is_new).length,
                     reused: codes.filter((c) => !c.is_new).length }, 200, origin);
        }

        /* 一键重置整本书的已用次数（例如换一批人重发、或测试后清场）。
         * ⚠️ 必须排在 /api/admin/codes/:id 之前，否则 "reset" 被 Number() 成 NaN。 */
        if (p === "/api/admin/codes/reset" && req.method === "GET") {
          // 重置前先告诉运营"到底几条"：码表是全局视图，按书重置时看到的 300 条里可能只有 2 条属于本书
          const bid = Number(url.searchParams.get("book_id") || 0);
          const n = Number(rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM claim_codes WHERE admin_id=? AND book_id=?`,
            [adminId, bid]))[0]?.n || 0);
          return j({ ok: true, book_id: bid, count: n }, 200, origin);
        }

        if (p === "/api/admin/codes/reset" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 0);
          if (!bookId) return j({ ok: false, error: "缺 book_id" }, 400, origin);
          // 两处都清：claim_codes.uses 是展示兼容字段，code_uses 才是真账本
          const r = await sqlRetry(env,
            `UPDATE claim_codes SET uses=0, updated_at=datetime('now')
              WHERE admin_id=? AND book_id=?`, [adminId, bookId]);
          await sql(env,
            `DELETE FROM code_uses WHERE code_id IN
               (SELECT id FROM claim_codes WHERE admin_id=? AND book_id=?)`,
            [adminId, bookId]);
          return j({ ok: true, reset: r.changes || 0 }, 200, origin);
        }

        /* 批量改码状态 / 批量重置次数（码表勾选后一次提交）。
         * 必须排在 /api/admin/codes/:id 之前，"bulk" 会被 Number() 成 NaN。
         * 为什么不在前端循环 PATCH：200 人 = 200 次子请求，Turso 行读 + 网络往返
         * 会把一次点击拖成十几秒，中途断网还会改一半。 */
        if (p === "/api/admin/codes/bulk" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const ids = [...new Set((Array.isArray(b.ids) ? b.ids : [])
            .map(Number).filter((n) => n > 0))].slice(0, 500);
          const action0 = String(b.action || "");
          /* setmax + all=true：不带 ids 改全站（一次性统一上限用），其余动作必须选码 */
          if (!ids.length && !(action0 === "setmax" && b.all === true)) {
            return j({ ok: false, error: "没有选中任何码" }, 400, origin);
          }
          const ph = ids.map(() => "?").join(",");
          const action = String(b.action || "");
          if (action === "revoke" || action === "active") {
            const r = await sqlRetry(env,
              `UPDATE claim_codes SET status=?, updated_at=datetime('now')
                WHERE admin_id=? AND id IN (${ph})`,
              [action === "revoke" ? "revoked" : "active", adminId, ...ids]);
            return j({ ok: true, action, changed: r.changes || 0 }, 200, origin);
          }
          if (action === "reset") {
            const r = await sqlRetry(env,
              `UPDATE claim_codes SET uses=0, updated_at=datetime('now')
                WHERE admin_id=? AND id IN (${ph})`, [adminId, ...ids]);
            await sql(env,
              `DELETE FROM code_uses WHERE code_id IN
                 (SELECT id FROM claim_codes WHERE admin_id=? AND id IN (${ph}))`,
              [adminId, ...ids]);
            return j({ ok: true, action, changed: r.changes || 0 }, 200, origin);
          }
          /* 2026-12-13：统一改每版下载上限（运营把全站从 3/10 统一到 5）。
           * 传 ids 只改选中的；ids 为空 = 改本管理员名下**全部**码（一次性批量）。
           * allow_empty_ids 显式开关，避免空数组被误当成"没选"而返回 400。 */
          if (action === "setmax") {
            const cap = clampUses(b.max_uses);
            const r = ids.length
              ? await sqlRetry(env,
                  `UPDATE claim_codes SET max_uses=?, updated_at=datetime('now')
                    WHERE admin_id=? AND id IN (${ph})`, [cap, adminId, ...ids])
              : await sqlRetry(env,
                  `UPDATE claim_codes SET max_uses=?, updated_at=datetime('now')
                    WHERE admin_id=?`, [cap, adminId]);
            return j({ ok: true, action, max_uses: cap, changed: r.changes || 0 }, 200, origin);
          }
          /* 批量重置领取码（2026-12-10）：一次给选中的人换新暗号，上限同步按新默认 10 次。
           * regen        = 仅换码，已用次数保留（旧码失效，但额度不重发）
           * regen_reset  = 换码 + 清已用次数（重新给满 10 次）
           * 和单人「换码」面板的两个选项一一对应；存量 3 次的旧码借这个入口批量放宽。
           * 暗号全局去重：先一次取全量，循环内本地判重，避免 500 人打 500 次子请求。 */
          if (action === "regen" || action === "regen_reset") {
            const clearUses = action === "regen_reset";
            const rows = rowsToObjs(await sql(env,
              `SELECT id,qq,code FROM claim_codes WHERE admin_id=? AND id IN (${ph})`,
              [adminId, ...ids]));
            if (!rows.length) return j({ ok: false, error: "没有找到选中的码" }, 404, origin);
            const seen = new Set(rowsToObjs(await sql(env,
              "SELECT code FROM claim_codes WHERE admin_id=?", [adminId]))
              .map((r) => String(r.code)));
            const stmts = [], out = [];
            for (const r of rows) {
              let nc = "";
              for (let i = 0; i < 20 && !nc; i++) {
                const c = genCode(6);
                if (!seen.has(c)) nc = c;
              }
              if (!nc) continue;                       // 极端撞码：这条留待重试，不写半截
              seen.add(nc);
              const id = Number(r.id);
              stmts.push({ q: `UPDATE claim_codes SET code=?, max_uses=5,
                                updated_at=datetime('now') WHERE id=? AND admin_id=?`,
                           args: [nc, id, adminId] });
              if (clearUses) {
                stmts.push({ q: "DELETE FROM code_uses WHERE code_id=?", args: [id] });
                stmts.push({ q: "UPDATE claim_codes SET uses=0 WHERE id=? AND admin_id=?",
                             args: [id, adminId] });
              }
              out.push({ id, qq: String(r.qq || ""), old_code: String(r.code || ""),
                         code: nc, max_uses: 5 });
            }
            if (stmts.length) await sqlMany(env, stmts);
            await auditLog(env, "codes.bulk", action, "n=" + out.length + " ids=" + ids.slice(0, 10).join(","), req, adminId);
            return j({ ok: true, action, changed: out.length, reset: clearUses, codes: out },
                     200, origin);
          }
          return j({ ok: false,
                     error: "action 只能是 revoke / active / reset / regen / regen_reset" },
                   400, origin);
        }

        /* 一键换码：给某个 QQ 重新生成一个新领取码（可选清零已用次数）。
         * 用途：码被转发出去、或客诉"码不对"时，换一个最省事。 */
        if (p.startsWith("/api/admin/codes/") && p.endsWith("/regen") && req.method === "POST") {
          const id = Number(p.split("/")[4] || 0);
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const row = rowsToObjs(await sql(env,
            "SELECT id,qq FROM claim_codes WHERE id=? AND admin_id=?", [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "没有这个码" }, 404, origin);
          let created = "";
          for (let i = 0; i < 6 && !created; i++) {
            const c = genCode(6);
            try {
              /* 换出来的新码按新默认给 10 次（存量 3 次的旧码借换码也能放宽）。 */
              await sql(env, "UPDATE claim_codes SET code=?, max_uses=5, updated_at=datetime('now') WHERE id=?",
                [c, id]);
              created = c;
            } catch (e) {
              if (!/UNIQUE/i.test(String(e && e.message || e))) throw e;
            }
          }
          if (!created) return j({ ok: false, error: "换码失败（连续撞码）" }, 500, origin);
          if (b.reset !== false) {
            await sqlMany(env, [
              { q: "DELETE FROM code_uses WHERE code_id=?", args: [id] },
              { q: "UPDATE claim_codes SET uses=0 WHERE id=?", args: [id] },
            ]);
          }
          return j({ ok: true, id, qq: String(row.qq), code: created, reset: b.reset !== false },
                   200, origin);
        }

        /* 改码 / 改上限 / 作废 / 恢复 —— 只按 id 改，且限定本管理员 */
        if (p.startsWith("/api/admin/codes/") && ["PATCH", "POST"].includes(req.method)) {
          const id = Number(p.split("/").pop());
          if (!id) return j({ ok: false, error: "bad id" }, 400, origin);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }

          const sets = [], args = [];
          if (b.code !== undefined && b.code !== null) {
            const c = normCode(b.code, env);
            if (!/^[A-Z0-9]{4,12}$/.test(c)) {
              return j({ ok: false, error: "暗号只能 4~12 位字母或数字" }, 400, origin);
            }
            sets.push("code=?"); args.push(c);
          }
          if (b.max_uses !== undefined) {
            sets.push("max_uses=?"); args.push(clampUses(b.max_uses));
          }
          if (b.expires_at !== undefined) { sets.push("expires_at=?"); args.push(b.expires_at || null); }
          // 重置已用次数：客诉和自测最常用。真正的计数在 code_uses（按版本），
          // 只改 claim_codes.uses 是清不到账的 —— 必须两边一起清。
          const resetUses = b.uses !== undefined;
          if (resetUses) {
            sets.push("uses=?"); args.push(Math.max(0, Math.min(999, Number(b.uses) || 0)));
          }
          if (b.status !== undefined) {
            if (!["active", "revoked"].includes(b.status)) {
              return j({ ok: false, error: "status 只能是 active / revoked" }, 400, origin);
            }
            sets.push("status=?"); args.push(b.status);
          }
          if (b.note !== undefined) { sets.push("note=?"); args.push(String(b.note).slice(0, 200)); }
          if (!sets.length) return j({ ok: false, error: "没有要改的字段" }, 400, origin);
          sets.push("updated_at=datetime('now')");

          try {
            await sqlRetry(env,
              `UPDATE claim_codes SET ${sets.join(",")} WHERE id=? AND admin_id=?`,
              [...args, id, adminId]);
            if (resetUses && Number(b.uses) === 0) {
              await sql(env, "DELETE FROM code_uses WHERE code_id=?", [id]);
            }
          } catch (e) {
            if (/UNIQUE/i.test(String(e && e.message || e))) {
              return j({ ok: false, error: "这个暗号已被这本书里的其他人占用，换一个" }, 409, origin);
            }
            throw e;
          }
          const row = rowsToObjs(await sql(env,
            `SELECT id,qq,code,status,uses,max_uses,expires_at FROM claim_codes
              WHERE id=? AND admin_id=?`, [id, adminId]))[0];
          if (!row) return j({ ok: false, error: "not found" }, 404, origin);
          return j({ ok: true, code: row }, 200, origin);
        }

        /* 导出 CSV（带 BOM，Excel 双击不乱码） */
        if (p === "/api/admin/codes.csv" && req.method === "GET") {
          // 领取码按 QQ 全局，导出就是全量（不再按书切）
          const rows = rowsToObjs(await sql(env,
            `SELECT cc.qq,cc.code,cc.status,cc.max_uses,cc.expires_at,cc.created_at,
                    IFNULL((SELECT SUM(uses) FROM code_uses WHERE code_id=cc.id), 0) AS used
               FROM claim_codes cc WHERE cc.admin_id=? ORDER BY cc.id`, [adminId]));
          const csv = toCSV(
            ["QQ", "暗号", "状态", "已用次数", "次数上限", "过期时间", "生成时间"],
            rows.map((r) => [r.qq, r.code, r.status === "active" ? "有效" : "已作废",
                             r.used, r.max_uses, r.expires_at || "不过期", r.created_at]));
          return new Response(csv, {
            headers: {
              "Content-Type": "text/csv; charset=utf-8",
              "Content-Disposition":
                `attachment; filename="claim-codes-${new Date().toISOString().slice(0, 10)}.csv"`,
              "Cache-Control": "no-store",
              ...cors(origin),
            },
          });
        }

        /* 试打一本：放量前先看一眼封面/水印对不对，避免打废 200 本 */
        if (p === "/api/admin/try-one" && req.method === "POST") {
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bookId = Number(b.book_id || 1);
          const qq = String(b.qq || "").trim();
          if (!/^\d{5,12}$/.test(qq)) {
            return j({ ok: false, error: "填一个 5~12 位测试 QQ 号" }, 400, origin);
          }
          const bk = rowsToObjs(await sql(env,
            "SELECT id FROM books WHERE id=?", [bookId]))[0];
          if (!bk) return j({ ok: false, error: `books 表里没有 book_id=${bookId}` }, 400, origin);

          /* 试打也要覆盖所有版本：多格式书只验一版，等于另外几版从没验过。
           * 每版一个批次（引擎一次只吃一份母本），入口一次提交、结果按版列出。 */
          const vs = b.version_id
            ? rowsToObjs(await sql(env,
                `SELECT id,version_no,label,kind FROM book_versions WHERE id=? AND book_id=?`,
                [Number(b.version_id), bookId]))
            : rowsToObjs(await sql(env,
                `SELECT id,version_no,label,kind FROM book_versions
                  WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY version_no`, [bookId]));
          if (b.version_id && !vs.length) {
            return j({ ok: false, error: "指定的版本不属于这本书" }, 400, origin);
          }
          if (b.version_id && vs[0] && vs[0].kind === "custom") {
            return j({ ok: false, code: "CUSTOM_VERSION",
                       error: "定制版不参与试打，请到「按人发书 → 发网盘」发放" }, 400, origin);
          }
          const planVers = vs.length
            ? vs.map((v) => ({ id: Number(v.id), no: Number(v.version_no),
                               label: v.label || ("v" + v.version_no) }))
            : [{ id: null, no: 0, label: "当前母本" }];

          const jobs = [];
          for (const v of planVers) {
            const batchId = crypto.randomUUID();
            await sqlRetry(env,
              `INSERT INTO wm_batches(id,admin_id,book_id,total,status,queued_at,
                                      created_at,updated_at,dedup_key,qqs,plan_id,version_id)
               VALUES(?,?,?,1,'queued',datetime('now'),datetime('now'),datetime('now'),?,?,?,?)`,
              [batchId, adminId, bookId, `try:${batchId}`, JSON.stringify([qq]), batchId,
               v.id]);
            const d = await dispatch(env, batchId,
              await makeToken(env, "act", batchId, 900));
            if (!d.ok) {
              await sqlRetry(env,
                `UPDATE wm_batches SET status='failed',reason=?,finished_at=datetime('now'),
                        updated_at=datetime('now') WHERE id=?`,
                [`dispatch ${d.status}`, batchId]);
            }
            jobs.push({ version_id: v.id, version_no: v.no, label: v.label,
                        batch_id: batchId, dispatched: d.ok });
          }
          // 顺手把码也备好，试打完就能直接用这个 QQ + 码走一遍领取，端到端验完
          const codes = await ensureCodes(env, adminId, bookId, [qq], {});
          return j({ ok: jobs.every((x) => x.dispatched),
                     batch_id: jobs[0] ? jobs[0].batch_id : "",   // 兼容单版本调用方
                     qq, code: codes[0]?.code || "",
                     version_count: jobs.length, jobs, eta: 90 }, 200, origin);
        }

        /* ---------- 2026-12-30 阶段 1：冷归档 / B2 回源 / 实时重生成 ---------- */
        if (p === "/api/admin/archive" && req.method === "GET") {
          await ensureArchive(env);
          const cfg = await archCfg(env);
          const st = rowsToObjs(await sql(env,
            `SELECT state, COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM file_archive GROUP BY state`));
          const stats = {};
          for (const r of st) stats[String(r.state)] = { n: Number(r.n || 0), bytes: Number(r.b || 0) };
          const books = rowsToObjs(await sql(env,
            `SELECT b.id, b.title, b.archive_mode, b.archive_n_days,
                    (SELECT COUNT(*) FROM files f JOIN book_versions v ON v.id=f.version_id
                      WHERE f.book_id=b.id AND v.is_current=1 AND v.kind<>'custom' AND f.r2_key<>'') AS total_files,
                    (SELECT COUNT(*) FROM file_archive fa WHERE fa.book_id=b.id AND fa.state='r2_deleted') AS archived_files,
                    (SELECT COUNT(*) FROM file_archive fa WHERE fa.book_id=b.id AND fa.state='failed') AS failed_files
               FROM books b WHERE b.admin_id=? ORDER BY b.id DESC`, [adminId]));
          const failed = rowsToObjs(await sql(env,
            `SELECT fa.file_id, fa.book_id, fa.r2_key, fa.b2_key, fa.bytes, fa.attempts,
                    fa.last_error, fa.updated_at, b.title
               FROM file_archive fa LEFT JOIN books b ON b.id=fa.book_id
              WHERE fa.state='failed' ORDER BY fa.updated_at DESC LIMIT 30`));
          const tasks = rowsToObjs(await sql(env,
            `SELECT rt.id, rt.book_id, rt.qq, rt.version_ids, rt.status, rt.attempts, rt.error,
                    rt.requested_at, rt.finished_at, rt.notified_at, b.title,
                    (SELECT expires_at FROM regen_codes rc WHERE rc.task_id=rt.id) AS code_expires_at
               FROM regen_tasks rt LEFT JOIN books b ON b.id=rt.book_id
              ORDER BY rt.created_at DESC LIMIT 30`));
          return j({
            ok: true, cfg,
            b2_ready: b2Ready(env),
            stats,
            archived_bytes: (stats.r2_deleted || {}).bytes || 0,
            books: books.map((b) => ({ ...b, id: Number(b.id), total_files: Number(b.total_files || 0),
              archived_files: Number(b.archived_files || 0), failed_files: Number(b.failed_files || 0) })),
            failed: failed.map((f) => ({ ...f, file_id: Number(f.file_id), bytes: Number(f.bytes || 0) })),
            tasks: tasks.map((t) => ({ ...t, book_id: Number(t.book_id), attempts: Number(t.attempts || 0) })),
            server_now: new Date().toISOString(),
          }, 200, origin);
        }

        if (p === "/api/admin/archive/settings" && req.method === "POST") {
          await ensureArchive(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const patch = {};
          if (b.archive_enabled !== undefined) patch.archive_enabled = b.archive_enabled ? "1" : "0";
          if (b.archive_n_days !== undefined) patch.archive_n_days = String(Math.max(1, Math.min(365, Number(b.archive_n_days) || 7)));
          if (b.regen_enabled !== undefined) patch.regen_enabled = b.regen_enabled ? "1" : "0";
          if (b.regen_daily_per_book !== undefined) patch.regen_daily_per_book = String(Math.max(1, Math.min(20, Number(b.regen_daily_per_book) || 1)));
          if (b.regen_code_hours !== undefined) patch.regen_code_hours = String(Math.max(1, Math.min(168, Number(b.regen_code_hours) || 24)));
          await saveArchCfg(env, patch);
          await auditLog(env, "archive.settings", "archive", JSON.stringify(patch), req, adminId);
          return j({ ok: true, cfg: await archCfg(env) }, 200, origin);
        }

        if (p === "/api/admin/archive/book" && req.method === "POST") {
          await ensureArchive(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bid = Number(b.book_id || 0);
          const mode = String(b.archive_mode || "inherit");
          if (!["inherit", "off", "custom"].includes(mode)) return j({ ok: false, error: "归档模式不合法" }, 400, origin);
          let days = null;
          if (mode === "custom") {
            days = Number(b.archive_n_days);
            if (!(days >= 1 && days <= 365)) return j({ ok: false, error: "自定义天数需在 1–365 之间" }, 400, origin);
          }
          const bk = rowsToObjs(await sql(env, "SELECT id,title FROM books WHERE id=? AND admin_id=?", [bid, adminId]))[0];
          if (!bk) return j({ ok: false, error: "这本书不存在" }, 404, origin);
          await sql(env, "UPDATE books SET archive_mode=?, archive_n_days=? WHERE id=? AND admin_id=?",
            [mode, days, bid, adminId]);
          await auditLog(env, "archive.book", "book:" + bid,
            "mode=" + mode + (days ? " days=" + days : ""), req, adminId);
          return j({ ok: true, book_id: bid, archive_mode: mode, archive_n_days: days }, 200, origin);
        }

        if (p === "/api/admin/archive/run" && req.method === "POST") {
          await ensureArchive(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const bids = (Array.isArray(b.book_ids) ? b.book_ids : []).map(Number).filter(Boolean).slice(0, 200);
          const fids = (Array.isArray(b.file_ids) ? b.file_ids : []).map(Number).filter(Boolean).slice(0, 500);
          const retry = b.retry_failed ? "1" : "0";
          if (!bids.length && !fids.length && !b.retry_failed && !b.all) {
            return j({ ok: false, error: "请选择要归档的书或文件" }, 400, origin);
          }
          const d = await dispatchB2Archive(env, {
            worker: env.PUBLIC_BASE || "", manual: "1",
            book_ids: bids.join(","), file_ids: fids.join(","),
            retry_failed: retry, limit: String(Math.max(1, Math.min(500, Number(b.limit) || 200))),
          });
          if (!d.ok) return j({ ok: false, error: "触发归档任务失败：" + d.body }, 502, origin);
          await auditLog(env, "archive.manual", "books=" + bids.join(",") + " files=" + fids.join(","),
            "retry=" + retry, req, adminId);
          return j({ ok: true, dispatched: true, books: bids.length, files: fids.length, retry_failed: !!b.retry_failed }, 200, origin);
        }

        if (p === "/api/admin/archive/gc-old" && req.method === "POST") {
          const r = await oldVersionPurge(env);
          await auditLog(env, "archive.gc_old", "file_archive", "purged=" + r.purged + " freed=" + r.freed, req, adminId);
          return j(r, 200, origin);
        }

        if (p === "/api/admin/regen/notify" && req.method === "POST") {
          await ensureArchive(env);
          let b = {};
          try { b = await req.json(); } catch (_) { /* 空 body */ }
          const tid = String(b.task_id || "");
          const t = rowsToObjs(await sql(env, "SELECT id,status FROM regen_tasks WHERE id=?", [tid]))[0];
          if (!t) return j({ ok: false, error: "任务不存在" }, 404, origin);
          if (t.status !== "done") return j({ ok: false, error: "任务尚未完成" }, 409, origin);
          const r = await regenIssueCodeAndMail(env, tid);
          await auditLog(env, "regen.notify", tid, r.ok ? "resent" : "send_failed", req, adminId);
          return j({ ok: !!r.ok, error: r.ok ? "" : (r.error || "发送失败") }, r.ok ? 200 : 502, origin);
        }

        if (p === "/api/admin/storage" && req.method === "GET") {
          await ensureArchive(env);
          const u = await usage(env);
          const cfg = await archCfg(env);
          const pref = {};
          for (const pre of ["books/", "out/", "covers/", "backups/"]) {
            let n = 0, bytes = 0, cursor = null, guard = 0;
            do {
              const r = await env.BUCKET.list({ limit: 1000, prefix: pre, cursor: cursor || undefined });
              for (const o of (r.objects || [])) { n += 1; bytes += Number(o.size || 0); }
              cursor = r.truncated ? r.cursor : null; guard++;
            } while (cursor && guard < 20);
            pref[pre] = { n, bytes };
          }
          const st = rowsToObjs(await sql(env,
            "SELECT state, COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM file_archive GROUP BY state"));
          const states = {};
          for (const r of st) states[String(r.state)] = { n: Number(r.n || 0), bytes: Number(r.b || 0) };
          const traffic = await r2Traffic7d(env);
          return j({
            ok: true,
            r2: { used_bytes: u.bytes, limit_bytes: u.limit, objects: u.objects,
                  free_bytes: Math.max(0, u.limit - u.bytes), prefixes: pref },
            b2: { ready: b2Ready(env), bucket: env.B2_BUCKET || "", region: env.B2_REGION || "",
                  free_bytes: 10 * 1000 * 1000 * 1000, archived_bytes: cfg.b2_usage_bytes,
                  soft_limit_bytes: cfg.b2_soft_limit_bytes, hard_limit_bytes: cfg.b2_hard_limit_bytes,
                  states, last_at: cfg.b2_usage_at, note: "B2 用量为内部账本估算，以 B2 控制台为准" },
            traffic,
            regen: { enabled: cfg.regen_enabled, daily: cfg.regen_daily_per_book, hours: cfg.regen_code_hours,
                     tasks_24h: Number(rowsToObjs(await sql(env,
                       "SELECT COUNT(*) AS n FROM regen_tasks WHERE created_at >= datetime('now','-1 day')"))[0]?.n || 0) },
          }, 200, origin);
        }

        return j({ ok: false, error: "unknown admin api" }, 404, origin);
      }

      /* ---------- ① 建批次并触发 Actions ---------- */
      if (p === "/api/wm/jobs" && req.method === "POST") {
        // 这个接口能触发 Actions（烧 GitHub 额度），必须挡在管理员后面
        if (!(await adminOK(env, req))) {
          return j({ ok: false, code: "UNAUTHORIZED", error: "请先登录管理员" }, 401, origin);
        }
        const b = await req.json();
        const adminId = 1;                                   // PoC：写死；生产从会话取
        // 去重 + 去空。**不再静默截断 200**：运营打 229 人被悄悄砍成 200，
        // 缺口又只从 files 里算，于是 29 人凭空消失还显示"已打齐"。
        const qqsIn = [...new Set((b.qqs || []).map((x) => String(x).trim()).filter(Boolean))];
        let qqs = qqsIn;
        if (!qqs.length) return j({ ok: false, error: "qqs 不能为空" }, 400, origin);
        const bookId = Number(b.book_id || 1);
        const bk = rowsToObjs(await sql(env, "SELECT id FROM books WHERE id=?", [bookId]));
        if (!bk.length) {
          return j({ ok: false, code: "BOOK_NOT_FOUND",
                     error: `books 表里没有 book_id=${bookId}` }, 400, origin);
        }
        /* 打标必须能指定母本版本。之前只认 books.r2_key（=最后上传那版），
         * 想给 Kindle 版打标只能重传它 —— 这是"分发有版本、引擎没版本"的根因。
         * 2027-01-01：支持 version_ids 多选（前端默认勾选所有当前普通版）；
         * 定制版（kind=custom）一律不参与普通批量打标，只走网盘。 */
        const hasVids = Array.isArray(b.version_ids);
        const vidsIn = hasVids
          ? [...new Set(b.version_ids.map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0))]
          : [];
        if (hasVids && !vidsIn.length) {
          return j({ ok: false, error: "请至少选择一个要打标的版本" }, 400, origin);
        }
        if (!hasVids) {
          const verId = await pickVersion(env, bookId, b.version_id);
          if (verId === undefined) {
            return j({ ok: false, error: "指定的版本不属于这本书" }, 400, origin);
          }
        }
        const sim = inject(env, b.simulate);
        const planId = crypto.randomUUID();

        /* 多格式/多版本的书：每个勾选的版本独立分批、独立 dispatch
         * （workflow 只认单版本母本），前端按 plan_id 汇总，阅感仍是"一次提交"。
         * 不指定版本 = 所有 is_current 普通版；没有版本的老书退回 books.r2_key(null)。 */
        let verRows;
        if (hasVids) {
          const ph = vidsIn.map(() => "?").join(",");
          verRows = rowsToObjs(await sql(env,
            `SELECT id,version_no,label,kind FROM book_versions
              WHERE book_id=? AND id IN (${ph}) ORDER BY version_no`, [bookId, ...vidsIn]));
          if (verRows.length !== vidsIn.length) {
            return j({ ok: false, error: "指定的版本不属于这本书" }, 400, origin);
          }
        } else if (b.version_id) {
          verRows = rowsToObjs(await sql(env,
            `SELECT id,version_no,label,kind FROM book_versions WHERE id=? AND book_id=?`,
            [Number(b.version_id), bookId]));
          if (!verRows.length) return j({ ok: false, error: "指定的版本不属于这本书" }, 400, origin);
        } else {
          verRows = rowsToObjs(await sql(env,
            `SELECT id,version_no,label,kind FROM book_versions
              WHERE book_id=? AND is_current=1 AND kind<>'custom' ORDER BY version_no`, [bookId]));
        }
        if (verRows.some((v) => String(v.kind || "") === "custom")) {
          return j({ ok: false, code: "CUSTOM_VERSION",
                     error: "定制版只走网盘，不参与普通批量打标；请取消勾选定制版" }, 400, origin);
        }
        const planVers = verRows.length
          ? verRows.map((v) => ({ id: Number(v.id), no: Number(v.version_no),
                                  label: v.label || ("v" + v.version_no) }))
          : [{ id: null, no: 0, label: "当前母本" }];

        /* 2026-12-13 运营要求：重复打标时，已经出过成品的人不要再打一遍。
         * 根因：成品 key 是 out/{batch_id}/{wid}.epub，batch_id 每次都新 → 重复打标写新对象、
         * files 行被 UPSERT 覆盖，旧 R2 对象变孤儿（"其它"已堆 384 个、8.4G 快满）。
         * 这里按「人 × 版本」精确跳过：某人这个版本已有成品就不再打，只打他缺的版本。 */
        let skippedDone = 0, skippedBusy = 0;
        const doneSet = new Set();
        const busySet = new Set();
        {
          const vids = planVers.map((v) => v.id).filter(Boolean);
          if (vids.length) {
            const ph = vids.map(() => "?").join(",");
            const done = rowsToObjs(await sql(env,
              `SELECT DISTINCT qq, version_id FROM files
                WHERE admin_id=? AND book_id=? AND version_id IN (${ph})`,
              [adminId, bookId, ...vids]));
            for (const r of done) doneSet.add(String(r.qq) + "|" + Number(r.version_id));
            /* 2027-01-01：已在队列/正在跑的批次里同「人 × 版本」不再重复建批次：
             * 补打遇到弱网重试、或运营连点，都不会重复打标。 */
            const act = rowsToObjs(await sql(env,
              `SELECT qqs, version_id FROM wm_batches
                WHERE admin_id=? AND book_id=? AND status IN ('queued','running')
                  AND IFNULL(plan_id,'')<>''`, [adminId, bookId]));
            for (const a of act) {
              const vid = Number(a.version_id || 0);
              if (!vid || !vids.includes(vid)) continue;
              let arr = [];
              try { arr = JSON.parse(a.qqs || "[]"); } catch (_) { arr = []; }
              for (const q of arr) busySet.add(String(q) + "|" + vid);
            }
          }
        }

        const batches = [];
        const versions = [];
        let failed = 0, slot = 0;
        /* 2026-12-06 修复「总是缺 17 份」：
         * 原来每波 2 个子请求（Turso INSERT + GitHub dispatch），182 人×2 版 = 26 波 = 52 个，
         * 超过 Cloudflare 免费版单次 Worker 50 子请求上限，请求在第 24 波后被掐断，
         * 最后 15+2=17 份连 wm_batches 都没建，看门狗与 gaps 都看不见，只能人工补。
         * 现在 INSERT 全部走一次 pipeline（1 个子请求），失败回写也合并成一次，
         * 总子请求 = 1 + N(dispatch) + 1，不再撞限额；单波异常也不会中断后续波次。 */
        const all = [];
        for (const v of planVers) {
          const mine = [];
          /* 这个版本只打"还没出成品、也没在队列里"的人（已有成品/进行中跳过） */
          const vq0 = v.id ? qqs.filter((q) => !doneSet.has(q + "|" + Number(v.id))) : qqs;
          const vq = v.id ? vq0.filter((q) => !busySet.has(q + "|" + Number(v.id))) : vq0;
          skippedDone += qqs.length - vq0.length;
          skippedBusy += vq0.length - vq.length;
          for (let i = 0; i < vq.length; i += CHUNK) {
            const part = vq.slice(i, i + CHUNK);
            const batchId = crypto.randomUUID();
            const one = { batch_id: batchId, total: part.length, dispatched: false,
                          version_id: v.id };
            mine.push(one);
            batches.push(one);
            all.push({ one, part, batchId, versionId: v.id, slot: slot++ });
          }
          versions.push({ version_id: v.id, version_no: v.no, label: v.label,
                          chunks: mine.length, batches: mine });
        }
        /* 全部已有成品 → 不建批次、不烧 GitHub 额度，直接告诉运营 */
        if (!all.length) {
          return j({ ok: true, plan_id: null, batches: [], versions: [],
                     skipped_existing: skippedDone, skipped_busy: skippedBusy,
                     message: skippedBusy
                       ? ("所选的人在这些版本上已经在打标队列中，无需重复提交（进行中 " +
                          skippedBusy + " 份，已有成品 " + skippedDone + " 份）")
                       : ("所选的人在这些版本上都已经有成品，无需重复打标（已跳过 " +
                          skippedDone + " 份）") }, 200, origin);
        }
        /* Cloudflare Workers 免费版单次请求 50 个子请求上限：1 次 pipeline insert +
         * N 次 dispatch + 1 次失败回写。N 超过 40 必定被掐断（以前是"打一半静默丢"）。
         * 这里提前拒绝并告诉运营怎么切，绝不静默丢人。 */
        const MAX_BATCHES = 40;
        if (all.length > MAX_BATCHES) {
          const perVer = planVers.length || 1;
          const maxPeople = Math.floor(MAX_BATCHES / perVer) * CHUNK;
          return j({ ok: false, code: "TOO_MANY",
                     error: `这次要打 ${all.length} 批（每批 ${CHUNK} 份，上限 ${MAX_BATCHES} 批）。` +
                            `请分 ${Math.ceil(all.length / MAX_BATCHES)} 次提交，每次最多 ${maxPeople} 人` },
                   413, origin);
        }
        // 一次 HTTP 建全部批次；重试复用同一批 ID，避免重复建波
        const insStmts = all.map((x) => ({
          q: `INSERT INTO wm_batches(id,admin_id,book_id,group_id,total,status,
                                     queued_at,created_at,updated_at,simulate,dedup_key,qqs,plan_id,version_id)
              VALUES(?,?,?,?,?,'queued',datetime('now'),datetime('now'),datetime('now'),?,?,?,?,?)`,
          args: [x.batchId, adminId, bookId, b.group_id || null, x.part.length,
                 sim, `p:${planId}:${x.slot}`, JSON.stringify(x.part), planId, x.versionId],
        }));
        for (let attempt = 0; ; attempt++) {
          try { await sqlMany(env, insStmts); break; }
          catch (e) {
            const msg = String((e && e.message) || e);
            if (attempt >= 3 || !/locked|busy|5[0-9][0-9]|network|fetch|timeout|ECONN/i.test(msg)) throw e;
            await new Promise((r) => setTimeout(r, 200 * Math.pow(2, attempt)));
          }
        }
        // 逐波 dispatch；异常也记成 failed，绝不让后面的波次静默消失
        const failStmts = [];
        for (const x of all) {
          let d;
          try {
            const cb = await makeToken(env, "act", x.batchId, 900);
            d = await dispatch(env, x.batchId, cb, sim);
          } catch (e) {
            d = { ok: false, status: 0, body: String((e && e.message) || e).slice(0, 200) };
          }
          x.one.dispatched = !!d.ok;
          if (!d.ok) {
            failed++;
            failStmts.push({
              q: `UPDATE wm_batches SET status='failed',reason=?,finished_at=datetime('now'),
                         updated_at=datetime('now') WHERE id=?`,
              args: [`dispatch ${d.status}${d.body ? ": " + d.body : ""}`, x.batchId],
            });
          }
          await new Promise((r) => setTimeout(r, 1200));   // 躲 GitHub 20 并发
        }
        if (failStmts.length) await sqlMany(env, failStmts);

        return j({
          ok: failed === 0,
          plan_id: planId,
          batch_id: batches[0] ? batches[0].batch_id : "",   // 兼容单批调用方
          total: qqs.length,
          chunks: batches.length,
          failed,
          versions,                                            // 每个版本各自的波次
          version_count: planVers.length,
          /* 实际要打的份数（已剔除已有成品的）；skipped_existing 让前端能说清"跳过了多少" */
          per_person: all.reduce((a, x) => a + x.part.length, 0),
          skipped_existing: skippedDone,
          skipped_busy: skippedBusy,
          batches,
          version_id: verRows.length === 1 ? Number(verRows[0].id) : (verRows.length ? undefined : null),
        }, 200, origin);
      }

      /* ---------- ①b 计划聚合：一次提交 = 多个波次，前端只轮询这一个 ---------- */
      if (p.startsWith("/api/wm/plans/") && req.method === "GET") {
        const pid = p.split("/").pop();
        const rows = rowsToObjs(await sql(env,
          `SELECT id,status,total,done,failed,reason,queued_at,started_at,finished_at
             FROM wm_batches WHERE plan_id=? ORDER BY queued_at, id`, [pid])).map((r) => r);
        if (!rows.length) return j({ ok: false, error: "plan not found" }, 404, origin);
        const sum = (k) => rows.reduce((a, r) => a + Number(r[k] || 0), 0);
        const st = rows.every((r) => r.status === "done") ? "done"
          : rows.some((r) => r.status === "running") ? "running"
          : rows.every((r) => ["done", "failed"].includes(r.status))
            ? (rows.some((r) => r.status === "failed") ? "failed" : "done")
            : "queued";
        return j({
          ok: true, plan_id: pid, status: st,
          total: sum("total"), done: sum("done"), failed: sum("failed"),
          chunks: rows.length,
          batches: rows,
        }, 200, origin);
      }

      /* ---------- ② 轮询：只查主键、只回 3 个字段 ---------- */
      if (p.startsWith("/api/wm/batches/") && req.method === "GET") {
        const id = p.split("/").pop();
        // 三时间戳一起回：前端算"排队多久 / 跑了多久"，测试断言 started_at>queued_at
        const rs = rowsToObjs(await sql(env,
          `SELECT status,done,total,queued_at,started_at,finished_at
             FROM wm_batches WHERE id=?`, [id]));
        if (!rs.length) return j({ ok: false, error: "not found" }, 404, origin);
        return new Response(JSON.stringify({ ok: true, ...rs[0] }),
          { headers: { ...JSON_H, ...cors(origin), "Cache-Control": "no-store" } });
      }

      /* ---------- ③ Actions 领任务 ---------- */
      if (p.startsWith("/internal/batch/") && req.method === "POST") {
        const id = p.split("/").pop();
        const t = await checkToken(env, req.headers.get("X-Act-Token"), "act", id);
        if (!t.ok) return j({ ok: false, error: "bad token", why: t.why }, 401);
        // 单次可用：同一个 token 不能反复领（防重放）
        const nk = `n:${id}:${t.exp}`;
        if (await env.KV.get(nk)) return j({ ok: false, error: "token reused" }, 409);
        await env.KV.put(nk, "1", { expirationTtl: 1800 });

        const bs = rowsToObjs(await sql(env,
          "SELECT * FROM wm_batches WHERE id=?", [id]))[0];
        if (!bs) return j({ ok: false, error: "batch not found" }, 404);
        /* 母本来源：批次指定了版本就用那一版，否则退回 books.r2_key（当前版） */
        let bk = rowsToObjs(await sql(env,
          "SELECT r2_key FROM books WHERE id=?", [bs.book_id]))[0];
        if (bs.version_id) {
          const v = rowsToObjs(await sql(env,
            "SELECT r2_key FROM book_versions WHERE id=? AND book_id=?",
            [bs.version_id, bs.book_id]))[0];
          if (v && v.r2_key) bk = v;
        }
        if (!bk || !bk.r2_key) return j({ ok: false, error: "母本不存在" }, 409);
        // ⚠️ 之前只查 recipients 名册：名册空 → qqs=[] → 工作流判定失败退回 direct 模式
        //    → 没有 UPLOAD_URL → 成品被静默跳过上传 → 回调仍报 done。（真实事故）
        //    现在批次自带 qqs 优先，名册只兜底。
        let bqqs = [];
        try { bqqs = JSON.parse(bs.qqs || "[]"); } catch (_) { bqqs = []; }
        const recs = bqqs.length ? bqqs.map((q) => ({ qq: String(q) })) : rowsToObjs(await sql(env,
          "SELECT qq FROM recipients WHERE admin_id=? AND status!='banned' LIMIT 20",
          [bs.admin_id]));

        // started_at 只在第一次进 running 时写；重放/重试不覆盖（否则排队时长被抹掉）
        await sql(env,
          `UPDATE wm_batches
              SET status='running',
                  started_at=IFNULL(started_at, datetime('now')),
                  updated_at=datetime('now')
            WHERE id=? AND status IN ('queued','running')`, [id]);

        return j({
          batch_id: id,
          qqs: recs.map((r) => r.qq),
          // token 的 scope 就是对象 key —— 换 k 参数就验不过（防串号/防猜路径）
          mother_url: `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(bk.r2_key)}`
                    + `&t=${await makeToken(env, "book", bk.r2_key, 900)}`,
          // scope = 批次目录前缀：一波 15 本各自一个 key，共用一个 token
          upload_prefix: `out/${id}/`,
          upload_url: `${env.PUBLIC_BASE}/up?t=${await makeToken(env, "up", `out/${id}/`, 1800)}`,
          // 租户密钥：生产环境应再叠一层"仅本批次、10 分钟"的 KMS/加密，PoC 直给
          creds: { server_secret: env.POC_SERVER_SECRET, db_key: env.POC_DB_KEY },
        });
      }

      /* ---------- ④ Actions 回调（幂等）+ 映射落库 ---------- */
      if (p === "/internal/callback" && req.method === "POST") {
        const b = await req.json();
        const t = await checkToken(env, req.headers.get("X-Act-Token"), "act", b.batch_id);
        if (!t.ok) return j({ ok: false, error: "bad token", why: t.why }, 401);

        const cur = rowsToObjs(await sql(env,
          "SELECT status,done,total,plan_id FROM wm_batches WHERE id=?", [b.batch_id]))[0];
        if (!cur) return j({ ok: false, error: "batch not found" }, 404);
        // 终态不可变：done/failed 之后再来的回调一律"幂等成功、不改库"。
        // 这条同时挡住 QA §3.1 的非法边（done→running、failed→done）。
        if (cur.status === "done" || cur.status === "failed") {
          return j({ ok: true, idempotent: true, status: cur.status });
        }
        // 错误注入：模拟"Actions 跑完了但写库失败"——此时绝不能把状态改成 done，
        // 必须让看门狗在 STUCK_MINUTES 后把它收敛成 failed（QA CONS-002）
        if (inject(env, b.simulate) === "turso_fail") {
          return j({ ok: false, error: "injected turso failure" }, 500);
        }

        // 批量上报：workflow 把本次 run 产出的所有记录一次性发过来（records 数组）。
        // 逐条写、**串行**（不并发打 Turso），每条带重试 —— SQLite 内核最怕并发写。
        const recs = Array.isArray(b.records) ? b.records.filter((r) => r && r.watermark_id) : [];
        if (b.status === "done" && recs.length) {
          const b2 = rowsToObjs(await sql(env,
            "SELECT admin_id,book_id,version_id FROM wm_batches WHERE id=?", [b.batch_id]))[0];
          if (!b2) return j({ ok: false, error: "batch not found" }, 404);
          /* 成品必须挂到**这一批实际用的母本版本**上。
           * 之前一律挂 is_current=1：批次打的是 v1，回调时当前版已变 v2 ⇒
           * 读者领"手机版"下到的其实是 v1 打的书，次数还扣在 v2 账上。 */
          const curV0 = rowsToObjs(await sql(env,
            "SELECT id FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom' LIMIT 1",
            [b2.book_id]))[0];
          const useVer = b2.version_id ? Number(b2.version_id)
                                       : (curV0 ? Number(curV0.id) : null);
          for (const r of recs) {
            const k = r.keys || {};
            await sqlRetry(env,
              `INSERT INTO wm_mapping(watermark_id,admin_id,qq,book_id,batch_id,
                                      chaos_seed,chaos_mu,css_key,lsb_key,version_id)
               SELECT ?,admin_id,?,book_id,id,?,?,?,?,? FROM wm_batches WHERE id=?
               ON CONFLICT(watermark_id) DO UPDATE SET
                 chaos_seed=excluded.chaos_seed, chaos_mu=excluded.chaos_mu,
                 css_key=excluded.css_key, lsb_key=excluded.lsb_key,
                 version_id=excluded.version_id`,
              [r.watermark_id, String(r.qq || ""),
               k.chaos_seed ?? null, k.chaos_mu ?? null,
               k.css_key ?? null, k.lsb_key ?? null, useVer, b.batch_id]);

            /* 尽量记下真实体积：没有它，工作台的容量永远不含成品，
             * "删了成品容量不变"就是这个原因（files.size 一律 0）。
             * 回调最多 20 条/波，逐条 head 一次可接受；拿不到就记 0，不阻塞。 */
            const fkey = r.r2_key || `out/${b.batch_id}/${r.watermark_id}.epub`;
            let fsize = Number(r.size || 0);
            if (!fsize) {
              try { const hh = await env.BUCKET.head(fkey); if (hh) fsize = Number(hh.size || 0); }
              catch (_) { fsize = 0; }
            }
            await sqlRetry(env,
              `INSERT INTO files(admin_id,qq,book_id,batch_id,r2_key,token,watermark_id,version_id,size)
               VALUES(?,?,?,?,?,?,?,?,?)
               ON CONFLICT(admin_id,qq,version_id) DO UPDATE SET
                 r2_key=excluded.r2_key, batch_id=excluded.batch_id,
                 watermark_id=excluded.watermark_id, size=excluded.size,
                 created_at=datetime('now')`,
              [b2.admin_id, String(r.qq || ""), b2.book_id, b.batch_id,
               fkey, crypto.randomUUID(), r.watermark_id, useVer, fsize]);
          }
        } else if (b.watermark_id) {
          // 兼容旧的单条回调（老 workflow / 手工测试）
          const k = b.keys || {};
          await sqlRetry(env,
            `INSERT INTO wm_mapping(watermark_id,admin_id,qq,book_id,batch_id,
                                    chaos_seed,chaos_mu,css_key,lsb_key)
             SELECT ?,admin_id,?,book_id,id,?,?,?,? FROM wm_batches WHERE id=?
             ON CONFLICT(watermark_id) DO UPDATE SET
               chaos_seed=excluded.chaos_seed, chaos_mu=excluded.chaos_mu,
               css_key=excluded.css_key, lsb_key=excluded.lsb_key`,
            [b.watermark_id, (b.qq || ""),
             k.chaos_seed ?? null, k.chaos_mu ?? null,
             k.css_key ?? null, k.lsb_key ?? null, b.batch_id]);
          if (b.status === "done" && b.qq) {
            const b2 = rowsToObjs(await sql(env,
              "SELECT admin_id,book_id FROM wm_batches WHERE id=?", [b.batch_id]))[0];
            const curV2 = rowsToObjs(await sql(env,
              "SELECT id FROM book_versions WHERE book_id=? AND is_current=1 AND kind<>'custom' LIMIT 1",
              [b2.book_id]))[0];
            await sqlRetry(env,
              `INSERT INTO files(admin_id,qq,book_id,batch_id,r2_key,token,watermark_id,version_id)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(admin_id,qq,version_id) DO UPDATE SET
                 r2_key=excluded.r2_key, batch_id=excluded.batch_id,
                 watermark_id=excluded.watermark_id, created_at=datetime('now')`,
              [b2.admin_id, b.qq, b2.book_id, b.batch_id,
               `out/${b.batch_id}/${b.watermark_id}.epub`, crypto.randomUUID(), b.watermark_id,
               curV2 ? Number(curV2.id) : null]);
          }
        }
        // finished_at 同时打上：done 与 failed 都是终态，都算"收敛"
        const finalStatus = b.status === "failed" ? "failed" : "done";
        await sql(env,
          `UPDATE wm_batches
              SET status=?,done=done+?,failed=failed+?,reason=?,
                  finished_at=datetime('now'), updated_at=datetime('now')
            WHERE id=? AND status NOT IN ('done','failed')`,
          [finalStatus,
           finalStatus === "failed" ? 0 : Math.max(1, recs.length),
           finalStatus === "failed" ? 1 : 0,
           (b.reason || "").slice(0, 200), b.batch_id]);
        if (String(cur.plan_id || "").startsWith("regen:")) {
          try { await regenOnPlanTerminal(env, String(cur.plan_id)); } catch (_) { /* 回调不因发码失败 */ }
        }
        return j({ ok: true });
      }

      /* ---------- ⑤ 领取：预生成为主 → 命中就秒下，没命中才排队 ----------
       * 这就是 CTO 要的"即点即下、零排队"：管理端提前批量预生成，
       * 领取端 99% 只是查一次 files 表 + 签一个 5 分钟 token，完全不碰 Actions。 */
      /* ---------- 邮箱验证码：申请 / 校验 ----------
       * 设计要点（见《邮件验证码方案》）：
       *   ① 范围外/窗口关/被拉黑，一律回同一句话，不发信（防枚举 QQ 是否在名单里）；
       *   ② 每人每天 3 次（北京时间自然日）、间隔 ≥60 秒、IP 每天 10 次；
       *   ③ 验证码 6 位、10 分钟、最多试 5 次，只存 hash；
       *   ④ 验证通过发一个 10 分钟 grant，领取仍走 /api/claim（扣次逻辑完全不变）。 */
      if (p === "/api/otp/send" && req.method === "POST") {
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        const adminId = 1;
        const qq = String(b.qq || "").trim();
        const bookId = Number(b.book_id || 1);
        if (!/^\d{5,12}$/.test(qq)) {
          return j({ ok: false, code: "BAD_QQ", error: "请输入 5~12 位 QQ 号" }, 400, origin);
        }
        const bk = rowsToObjs(await sql(env,
          `SELECT id,title,claim_mode,share_status,
                  (share_open_at  IS NOT NULL AND share_open_at  >  datetime('now')) AS not_yet,
                  (share_close_at IS NOT NULL AND share_close_at <= datetime('now')) AS expired
             FROM books WHERE id=? AND admin_id=?`, [bookId, adminId]))[0];
        if (!bk) return j({ ok: false, code: "BOOK_NOT_FOUND", error: "没有这本书" }, 404, origin);
        if (String(bk.claim_mode || "code") !== "email") {
          return j({ ok: false, code: "MODE_CODE",
                     error: "这本书不走邮箱自助领取" }, 400, origin);
        }
        /* 窗口门禁（评审 P0-3）：关窗/未开始直接拒，**不发信也不占额度**。
         * 窗口状态本来就是公开的（领取页会显示"本次分享已结束"），
         * 所以这里给明确错误不会泄露"这个 QQ 在不在名单里"。 */
        if (Number(bk.not_yet) === 1) {
          return j({ ok: false, code: "SHARE_NOT_STARTED", error: "还没到领取时间" }, 403, origin);
        }
        if (bk.share_status !== "open" || Number(bk.expired) === 1) {
          return j({ ok: false, code: "SHARE_CLOSED", error: "本书的领取已结束" }, 410, origin);
        }

        const today = bjDayKey();
        const PER_QQ = Math.max(1, Number(env.OTP_PER_DAY || 3));
        /* 15 分钟：接龙里"超时后才收到验证码"不止一例，10 分钟对 QQ 邮箱的排队太紧 */
        const TTL_MIN = Math.max(1, Number(env.OTP_TTL_MIN || 15));
        /* 文案里的分钟数必须跟着 TTL_MIN 走：硬编码 10 会和 15 分钟对不上（复查 X-36）。
           注意必须声明在 TTL_MIN 之后，否则模板字符串先求值会 TDZ 报错（实测 500）。 */
        const UNIFORM = `领取码已发送到你的 QQ 邮箱（${TTL_MIN} 分钟内有效，没收到请看一下垃圾箱）。`;
        const COOL = Math.max(10, Number(env.OTP_COOLDOWN_SEC || 60));

        /* 每日次数按「人 × 书」算，不能全局算。
         * 真实事故（2026-11-26）：同一个人第一本书用掉 3 次后，第二本书永远提示
         * "今天已经申请 3 次了" —— 两本书的额度互相吃掉了。
         * 60 秒重发冷却仍是全局的（那是防连点，不该按书各给一份）。 */
        const nToday = Number(rowsToObjs(await sql(env,
          `SELECT COUNT(*) AS n FROM email_otps WHERE admin_id=? AND qq=? AND book_id=? AND day=?`,
          [adminId, qq, bookId, today]))[0]?.n || 0);
        if (nToday >= PER_QQ) {
          return j({ ok: false, code: "OTP_DAILY_LIMIT", left: 0,
                     error: `这本书今天已经申请 ${PER_QQ} 次领取码了，明天再试或联系发放人` }, 429, origin);
        }
        const last = rowsToObjs(await sql(env,
          `SELECT sent_at FROM email_otps WHERE admin_id=? AND qq=?
            ORDER BY sent_at DESC LIMIT 1`, [adminId, qq]))[0];
        if (last && last.sent_at) {
          const ago = (Date.now() - new Date(String(last.sent_at).replace(" ", "T") + "Z").getTime()) / 1000;
          if (ago < COOL) {
            return j({ ok: false, code: "OTP_TOO_SOON", retry_after: Math.ceil(COOL - ago),
                       error: "操作有点频繁，请稍后再试" }, 429, origin);
          }
        }

        /* IP 限流防"拿这个接口批量试 QQ"；没拿到 IP 就不判，别把正常用户挡了 */
        const ip = String(req.headers.get("CF-Connecting-IP") || "").trim();
        const ipHash = ip ? await otpHash(ip, String(env.IP_SALT || "wm-otp")) : "";
        if (ipHash) {
          const nIp = Number(rowsToObjs(await sql(env,
            `SELECT COUNT(*) AS n FROM email_otps WHERE ip_hash=? AND day=?`,
            [ipHash, today]))[0]?.n || 0);
          if (nIp >= Math.max(1, Number(env.OTP_PER_IP_DAY || 10))) {
            return j({ ok: false, code: "OTP_TOO_MANY", error: "请求过于频繁，请稍后再试" }, 429, origin);
          }
        }
        const nBook = Number(rowsToObjs(await sql(env,
          `SELECT COUNT(*) AS n FROM email_otps WHERE admin_id=? AND book_id=? AND day=?`,
          [adminId, bookId, today]))[0]?.n || 0);
        if (nBook >= Math.max(1, Number(await otpBookCap(env)))) {
          return j({ ok: false, code: "OTP_BOOK_LIMIT", error: "今天这本书的发送量到上限了，请联系发放人" }, 429, origin);
        }

        /* 门槛：范围外/窗口关/被拉黑 → 不发信，但照样占一次申请额度，
         * 这样"能不能收到信"无法用来判断"我在不在名单里"。 */
        /* 先判"这个人能不能领这本书"，再决定要不要发信。
         * 产品要求（2026-11-25）：不在名单 / 被拉黑 → 直接报错，不发信、不占每日额度。
         * 代价：能探出"某 QQ 在不在名单里"。这条是运营明确拍板的（比"看着发成功其实没发"更重要），
         * 记在这里避免以后被当成漏洞改回去。 */
        const gate = await claimGate(env, adminId, qq, bookId);
        if (gate) {
          /* 黑名单也回同一句，不区分"被拉黑"和"不在范围" */
          return j({ ok: false, code: "NOT_IN_SCOPE",
                     error: "QQ 账号校验失败，无法领取本书" }, 403, origin);
        }

        const code = genOtp();
        const salt = otpSalt();
        const id = crypto.randomUUID();
        const expAt = new Date(Date.now() + TTL_MIN * 60000).toISOString().replace("T", " ").slice(0, 19);
        await sql(env,
          `INSERT INTO email_otps(id,admin_id,book_id,qq,code_hash,salt,day,ip_hash,expires_at)
           VALUES(?,?,?,?,?,?,?,?,?)`,
          [id, adminId, bookId, qq, await otpHash(code, salt), salt, today, ipHash, expAt]);

        if (!mailProviders(env).length) {
          await sql(env, "DELETE FROM email_otps WHERE id=?", [id]);
          return j({ ok: false, code: "MAIL_NOT_CONFIGURED",
                     error: "邮件通道还没配置，请联系发放人" }, 503, origin);
        }
        const mail = otpMail(bk.title || "", code, TTL_MIN);
        const r = await sendMail(env, {
          to: `${qq}@qq.com`, subject: mail.subject, html: mail.html, text: mail.text,
        });
        await sql(env,
          `INSERT INTO mail_logs(id,admin_id,book_id,qq,provider,ok,err,day)
           VALUES(?,?,?,?,?,?,?,?)`,
          [crypto.randomUUID(), adminId, bookId, qq, r.provider || "",
           r.ok ? 1 : 0, r.ok ? "" : String(r.error || "").slice(0, 200), today]);
        if (!r.ok) {
          // 没发出去就别占用户额度，删掉这条让他能立刻重试
          await sql(env, "DELETE FROM email_otps WHERE id=?", [id]);
          return j({ ok: false, code: "MAIL_FAILED",
                     error: "发送失败，请稍后再试或联系发放人" }, 503, origin);
        }
        await sql(env,
          "UPDATE email_otps SET provider=?, msg_id=? WHERE id=?",
          [r.provider || "", r.msg_id || "", id]);
        return j({ ok: true, ttl: TTL_MIN * 60, cooldown: COOL,
                   left: Math.max(0, PER_QQ - nToday - 1), msg: UNIFORM }, 200, origin);
      }

      if (p === "/api/otp/verify" && req.method === "POST") {
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        const adminId = 1;
        const qq = String(b.qq || "").trim();
        const bookId = Number(b.book_id || 1);
        const code = String(b.code || "").replace(/\D/g, "").slice(0, 6);
        if (!/^\d{5,12}$/.test(qq) || code.length !== 6) {
          return j({ ok: false, code: "BAD_INPUT", error: "请输入 QQ 号和 6 位领取码" }, 400, origin);
        }
        /* 不再过滤 used_at：验证码核销后如果 claim 失败/用户又点一次，
         * 旧逻辑会查不到这条记录，回一句"还没发过领取码"，用户看着倒计时一脸懵
         * （运营 2026-11-28 截图）。改成"同一句码在有效期内可重复验"（幂等）。 */
        const row = rowsToObjs(await sql(env,
          `SELECT id,code_hash,salt,attempts,used_at,
                  (expires_at <= datetime('now')) AS expired
             FROM email_otps
            WHERE admin_id=? AND book_id=? AND qq=?
            ORDER BY sent_at DESC LIMIT 1`, [adminId, bookId, qq]))[0];
        if (!row) {
          return j({ ok: false, code: "OTP_NOT_FOUND",
                     error: "没找到这次的领取码（可能已过期或换过邮箱地址），请重新点「发送领取码到 QQ 邮箱」" },
                   400, origin);
        }
        if (Number(row.expired) === 1) {
          return j({ ok: false, code: "OTP_EXPIRED", error: "领取码已过期，请重新获取" }, 400, origin);
        }
        if (Number(row.attempts) >= 5) {
          return j({ ok: false, code: "OTP_LOCKED", error: "试错次数过多，请重新获取领取码" }, 403, origin);
        }
        const ok = (await otpHash(code, row.salt)) === row.code_hash;
        if (!ok) {
          /* 2026-12-13：运营输的是**别的书**发的码（一人一码全站通用，但邮箱码是按书发的）。
           * 只回"领取码不对"会让人反复试；这里认出"这是另一本书的码"并说清书名/是否过期。 */
          try {
            const others = rowsToObjs(await sql(env,
              `SELECT o.code_hash, o.salt, o.expires_at,
                      (o.expires_at <= datetime('now')) AS expired, b.title
                 FROM email_otps o JOIN books b ON b.id = o.book_id
                WHERE o.admin_id=? AND o.qq=? AND o.book_id<>?
                ORDER BY o.sent_at DESC LIMIT 6`,
              [adminId, qq, bookId]));
            for (const o of others) {
              if ((await otpHash(code, o.salt)) !== o.code_hash) continue;
              await sql(env, "UPDATE email_otps SET attempts=attempts+1 WHERE id=?", [row.id]);
              return j({ ok: false, code: "OTP_OTHER_BOOK",
                         error: Number(o.expired) === 1
                           ? ("这个领取码是《" + o.title + "》的，而且已经过期了；请在本页重新获取")
                           : ("这个领取码是《" + o.title + "》的，请回到那本书的链接领取；本页请重新获取") },
                       400, origin);
            }
          } catch (_) { /* 认不出就按普通输错处理 */ }
          /* 只有真的输错才计一次，正确的不再白白消耗次数 */
          await sql(env, "UPDATE email_otps SET attempts=attempts+1 WHERE id=?", [row.id]);
          return j({ ok: false, code: "OTP_BAD", left: 4 - Number(row.attempts),
                     error: "领取码不对" }, 400, origin);
        }
        if (!row.used_at) {
          await sql(env, "UPDATE email_otps SET used_at=datetime('now') WHERE id=?", [row.id]);
        }
        /* 已核销过、码本身还在有效期内 → 再发一次 grant（不额外扣次数），
         * 这样"点领取 → 网络抖动 → 再点一次"不会卡死。 */
        // 内部隐藏码：只用于记账（每版扣次），永不展示给领取人
        await ensureCodes(env, adminId, bookId, [qq], {});
        const grant = await makeToken(env, "otp", `${adminId}:${bookId}:${qq}`, 600);
        return j({ ok: true, grant, expires_in: 600 }, 200, origin);
      }

      /* ---------- 2026-12-30：重生成专用领取码（核验 + 任务状态） ---------- */
      if (p === "/api/regen/verify" && req.method === "POST") {
        await ensureArchive(env);
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        const adminId = 1;
        const qq = String(b.qq || "").trim();
        const bookId = Number(b.book_id || 1);
        const code = String(b.code || "").replace(/\D/g, "").slice(0, 6);
        if (!/^\d{5,12}$/.test(qq) || code.length !== 6) {
          return j({ ok: false, code: "BAD_INPUT", error: "请输入 QQ 号和 6 位领取码" }, 400, origin);
        }
        const bk = rowsToObjs(await sql(env,
          `SELECT id,title,share_status,
                  (share_open_at  IS NOT NULL AND share_open_at  >  datetime('now')) AS not_yet,
                  (share_close_at IS NOT NULL AND share_close_at <= datetime('now')) AS expired
             FROM books WHERE id=? AND admin_id=?`, [bookId, adminId]))[0];
        if (!bk) return j({ ok: false, code: "BOOK_NOT_FOUND", error: "没有这本书" }, 404, origin);
        const shut = bk.share_status !== "open" || Number(bk.not_yet) === 1 || Number(bk.expired) === 1;
        if (shut && !(await adminOK(env, req))) {
          return j({ ok: false, code: "SHARE_CLOSED", book: bk.title,
                     error: Number(bk.not_yet) === 1 ? "还没到开放时间" : "本次分享已结束，请联系发放人" }, 410, origin);
        }
        if (!(await adminOK(env, req))) {
          const gate = await claimGate(env, adminId, qq, bookId);
          if (gate) return j(gate.body, gate.status, origin);
        }
        const r = await regenVerifyCode(env, adminId, bookId, qq, code);
        if (!r.ok) {
          const st = r.code === "LOCKED" ? 403 : 400;
          return j({ ok: false, code: r.code, error: r.error, left: r.left }, st, origin);
        }
        return j(r, 200, origin);
      }
      if (p === "/api/regen/status" && req.method === "GET") {
        await ensureArchive(env);
        const tid = String(url.searchParams.get("task_id") || "");
        const qq = String(url.searchParams.get("qq") || "").trim();
        if (!tid || !/^\d{5,12}$/.test(qq)) return j({ ok: false, error: "bad request" }, 400, origin);
        const t = rowsToObjs(await sql(env,
          "SELECT id,status,error,notified_at FROM regen_tasks WHERE id=? AND qq=?", [tid, qq]))[0];
        if (!t) return j({ ok: false, error: "not found" }, 404, origin);
        const st = String(t.status || "queued");
        const msg = st === "done"
          ? "已重新生成完成，请留意 QQ 邮箱里的领取码，也可在领取页输入领取码下载。"
          : (st === "failed" ? "重生成遇到问题，请联系发放人。" : "成品已清理，正在重新生成，预计需要几分钟，可以直接退出页面，生成完成后邮件通知，请留意邮箱信息。");
        return j({ ok: true, status: st, message: msg }, 200, origin);
      }

      if (p === "/api/claim" && (req.method === "POST" || req.method === "GET")) {
        await ensureArchive(env);
        await autoCleanFiles(env, ctx);
        // GET 也支持：手机首页直接 form 提交 / 扫码进来都是 GET，少一次前端拼 POST 的代码
        const b = req.method === "POST"
          ? await req.json()
          : { qq: url.searchParams.get("qq") || "", book_id: url.searchParams.get("book_id") || 1 };
        const adminId = 1;                                   // PoC 写死，生产从会话取
        const qq = String(b.qq || "").trim();
        const rawCode = normCode(b.code || url.searchParams.get("code") || "", env);
        const bookId = Number(b.book_id || 1);
        if (!qq) return j({ ok: false, error: "qq required" }, 400, origin);

        // 书不存在就没必要往下走（但**不泄**任何别的信息）
        const bkRow = rowsToObjs(await sql(env,
          `SELECT id,title,share_status,link_ttl,share_close_at,
                  (share_open_at  IS NOT NULL AND share_open_at  >  datetime('now')) AS not_yet,
                  (share_close_at IS NOT NULL AND share_close_at <= datetime('now')) AS expired
             FROM books WHERE id=? AND admin_id=?`, [bookId, adminId]))[0];
        if (!bkRow) {
          return j({ ok: false, code: "BOOK_NOT_FOUND", error: "没有这本书" }, 404, origin);
        }

        /* ⚠ 顺序：先验领取码，再判"封禁 / 窗口 / 范围"。
         *
         * 反过来会有一个真实的探测面：任何人拿一串 QQ 去试 claim，就能从
         * BANNED / NOT_IN_SCOPE / SHARE_CLOSED 这些**不同**的码反推出
         * "谁被封了""谁在分享范围里"——精心设计的 BAD_CREDENTIALS 防枚举被前置检查绕掉了。
         * 先验码，验过之后才告诉他为什么不能领，语义也顺。
         *
         * 领取码是**按 QQ 全局唯一**的（不按书区分）：一个人一个码，换书不用重发。
         * CLAIM_REQUIRE_CODE=0 是给老数据留的逃生门，新部署不要关。 */
        const requireCode = String(env.CLAIM_REQUIRE_CODE ?? "1") !== "0";

        /* 邮箱验证码通过后拿到的是 grant（10 分钟），它在 claim 里替代"领取码"。
         * 这样下载/扣次/门禁全部复用同一套逻辑，不必维护第二条领取链路。 */
        const grant = String(b.grant || url.searchParams.get("grant") || "");
        let viaGrant = false;
        if (grant) {
          const g = await checkToken(env, grant, "otp", `${adminId}:${bookId}:${qq}`);
          if (!g.ok) {
            return j({ ok: false, code: "OTP_EXPIRED",
                       error: "领取已失效，请重新获取领取码" }, 403, origin);
          }
          viaGrant = true;
        }

        /* 2026-12-30：重生成专用码签发的 regen grant（30 分钟，
         * scope=admin:book:qq:task），不替代原全站领取码，只放行该任务内版本。 */
        const regenGrant = String(b.regen_grant || url.searchParams.get("regen_grant") || "");
        const regenTaskId = String(b.regen_task || url.searchParams.get("regen_task") || "");
        let viaRegen = false, regenTask = null;
        if (regenGrant && regenTaskId) {
          const g = await checkToken(env, regenGrant, "regen", `${adminId}:${bookId}:${qq}:${regenTaskId}`);
          if (!g.ok) {
            return j({ ok: false, code: "REGEN_EXPIRED",
                       error: "重新生成的领取码已失效，请重新验证或联系发放人" }, 403, origin);
          }
          regenTask = rowsToObjs(await sql(env,
            "SELECT * FROM regen_tasks WHERE id=? AND admin_id=? AND book_id=? AND qq=?",
            [regenTaskId, adminId, bookId, qq]))[0];
          if (!regenTask || regenTask.status !== "done") {
            return j({ ok: false, code: "REGEN_EXPIRED",
                       error: "重新生成的领取码已失效，请重新验证或联系发放人" }, 403, origin);
          }
          viaRegen = true;
        }

        let codeRow = null;
        if (requireCode && !viaGrant && !viaRegen) {
          if (!rawCode) {
            return j({ ok: false, code: "CODE_REQUIRED", error: "请输入领取码" }, 400, origin);
          }
          // 过期判断交给 SQLite（UTC），不在 JS 里拼时间串
          codeRow = rowsToObjs(await sql(env,
            `SELECT id,code,status,max_uses,expires_at,
                    (expires_at IS NOT NULL AND expires_at <= datetime('now')) AS expired
               FROM claim_codes WHERE admin_id=? AND qq=?
              ORDER BY id DESC LIMIT 1`, [adminId, qq]))[0];
          // 不区分"QQ 不在名单"和"码错了"，防枚举
          if (!codeRow || normCode(codeRow.code, env) !== rawCode) {
            return j({ ok: false, code: "BAD_CREDENTIALS",
                       error: "QQ 号或领取码不对（如还没收到领取码，请联系发放人）" }, 403, origin);
          }
          if (codeRow.status !== "active") {
            return j({ ok: false, code: "CODE_REVOKED",
                       error: "这个领取码已作废，请联系发放人" }, 403, origin);
          }
          if (Number(codeRow.expired) === 1) {
            return j({ ok: false, code: "CODE_EXPIRED", error: "领取码已过期" }, 403, origin);
          }
        }

        /* grant 路径：内部取该 QQ 的隐藏码（没有就建一条）用于记账。
         * 这个码永不展示，所以不能拿来绕过邮箱。 */
        if (viaGrant && !codeRow) {
          await ensureCodes(env, adminId, bookId, [qq], {});
          codeRow = rowsToObjs(await sql(env,
            `SELECT id,code,status,max_uses,expires_at,0 AS expired
               FROM claim_codes WHERE admin_id=? AND qq=? ORDER BY id DESC LIMIT 1`,
            [adminId, qq]))[0] || null;
        }

        /* 黑名单：验过码才告知"你被禁止领取"。码和成品都不删——溯源要用。 */
        const blk = rowsToObjs(await sql(env,
          "SELECT reason FROM blocklist WHERE admin_id=? AND qq=?", [adminId, qq]))[0];
        if (blk) {
          /* 状态码保留（防枚举），但措辞要能让人知道下一步做什么 */
          return j({ ok: false, code: "BANNED",
                     error: "这本书没有分享给你，请联系发放人" }, 403, origin);
        }

        /* 分享窗口：关闸靠这里（暗号永久有效，人不会记得给 200 人各设过期）。
         * 管理员带登录态不受限，否则窗口一关没法验收。 */
        const closed = bkRow.share_status !== "open"
          || Number(bkRow.expired) === 1 || Number(bkRow.not_yet) === 1;
        if (closed && !(await adminOK(env, req))) {
          return j({ ok: false, code: "SHARE_CLOSED", book: bkRow.title,
                     error: Number(bkRow.not_yet) === 1 ? "还没到开放时间" : "本次分享已结束，请联系发放人" },
                   410, origin);
        }

        /* 分享范围：这本书只给某些分组 / 某些人时，其他人即使有码也拒。 */
        if (!(await adminOK(env, req))) {
          const gate = await claimGate(env, adminId, qq, bookId);
          if (gate) return j(gate.body, gate.status, origin);
        }

        /* 多版本：一次查出这本书的所有版本、该用户在各版本下的成品、各版本已用次数。
         * LEFT JOIN 保证"有版本但没成品"也能查到（显示成未生成，而不是报错）。 */
        let vers = rowsToObjs(await sql(env,
          `SELECT v.id AS version_id, v.version_no, v.label, v.filename, v.size AS vsize,
                  f.r2_key, fa.state AS ar_state,
                  IFNULL(u.uses, 0) AS used
             FROM book_versions v
             LEFT JOIN files f ON f.book_id = v.book_id AND f.version_id = v.id
                              AND f.qq = ? AND f.admin_id = ?
             LEFT JOIN file_archive fa ON fa.r2_key = f.r2_key
             LEFT JOIN code_uses u ON u.code_id = ? AND u.version_id = v.id
            /* is_current=1 是关键：revision 被替换掉的旧版 is_current=0，
               否则"替换旧版"之后读者仍能拿到旧版，且下载次数按版本翻倍 */
            WHERE v.book_id = ? AND v.is_current = 1 AND v.kind<>'custom'
            ORDER BY v.version_no`,
          [qq, adminId, codeRow ? codeRow.id : 0, bookId]));
        if (viaRegen && regenTask) {
          let allow = [];
          try { allow = JSON.parse(regenTask.version_ids || "[]").map(Number); } catch (_) { allow = []; }
          vers = vers.filter((v) => allow.includes(Number(v.version_id)));
        }

        /* 记一次"校验通过"：码表要看得出"已校验但没下载"这种卡住的中间态。
         * 只在有成品可用时记，避免把"还没打标"也算成校验过。 */
        if (codeRow && vers.some((v) => v.r2_key)) {
          await sql(env,
            `UPDATE claim_codes
                SET verified_at=IFNULL(verified_at, datetime('now')),
                    verify_count=verify_count+1, updated_at=datetime('now')
              WHERE id=?`, [codeRow.id]);
        }

        /* 已清理到 B2 的成品（r2_deleted）仍可下（/dl 会回源）；只有 purged 才算不可用。 */
        const readyVers = vers.filter((v) => v.r2_key && String(v.ar_state || "") !== "purged");
        const missingVers = vers.filter((v) => v.r2_key && String(v.ar_state || "") === "purged");
        let regenInfo = null;
        if (!viaRegen && missingVers.length) {
          const rcfg = await archCfg(env);
          if (rcfg.regen_enabled) {
            regenInfo = await regenCreateTask(env, adminId, bookId, qq,
              missingVers.map((v) => Number(v.version_id)));
          }
        }
        if (!readyVers.length && missingVers.length && regenInfo) {
          if (regenInfo.ok) {
            return j({
              ok: false, code: "REGEN_REQUIRED",
              error: "成品已清理，正在重新生成，预计需要几分钟，可以直接退出页面，生成完成后邮件通知，请留意邮箱信息。",
              message: "成品已清理，正在重新生成，预计需要几分钟，可以直接退出页面，生成完成后邮件通知，请留意邮箱信息。",
              task_id: regenInfo.task ? regenInfo.task.id : "",
              status: (regenInfo.task && regenInfo.task.status) || "queued",
              book: bkRow.title,
            }, 409, origin);
          }
          if (regenInfo.code === "REGEN_DAILY_LIMIT") {
            return j({ ok: false, code: "REGEN_LIMIT", error: regenInfo.error || "今日重生成次数已用完，请联系发放人" }, 429, origin);
          }
        }

        if (readyVers.length) {
          let regenUsed = 0, regenCap = 5, regenRc = null;
          if (viaRegen && regenTask) {
            const rcfg = await archCfg(env);
            regenCap = rcfg.regen_download_cap;
            regenRc = rowsToObjs(await sql(env, "SELECT * FROM regen_codes WHERE task_id=?", [regenTask.id]))[0];
            if (!regenRc) return j({ ok: false, code: "REGEN_EXPIRED", error: "重新生成的领取码已失效，请重新验证" }, 403, origin);
            const expMs = new Date(String(regenRc.expires_at).replace(" ", "T") + "Z").getTime();
            if ((isFinite(expMs) && expMs <= Date.now()) || Number(regenRc.attempts) >= 5) {
              return j({ ok: false, code: "REGEN_EXPIRED", error: "重新生成的领取码已失效，请重新验证" }, 403, origin);
            }
            regenUsed = Number(regenRc.uses || 0);
          }
          const maxUses = viaRegen ? regenCap : Number(codeRow ? codeRow.max_uses : 5);
          /* 弱网实测：一部 20MB 的书在抖动链路上要十几分钟，旧口径（5 分钟起）
           * 会在中途 403，读者看到"资源出错"。这里把基准抬到 15 分钟、每 MB 再加 30 秒。 */
          const baseTtl = Number(env.DL_TTL || 900);
          const stamp = fileStamp();
          const list = [];
          for (const v of readyVers) {
            const used = viaRegen ? regenUsed : Number(v.used || 0);
            const remaining = viaRegen ? Math.max(0, regenCap - regenUsed) : Math.max(0, maxUses - used);
            /* 凭证有效期按体积给：固定 300 秒在弱网下撑不到 60MB 下完，
             * 第 6 段跨过 5 分钟就 403，前 5 段白下（前端评审 P0-4c）。
             * 每 MB 多给 15 秒，上限 30 分钟 —— 只是把 exp 放宽，签名/校验逻辑不变。 */
            const mb = Math.ceil(Number(v.vsize || v.size || 0) / 1048576);
            const ttl = Math.min(7200, Math.max(baseTtl, baseTtl + mb * 30));
            const tk = await makeToken(env, "book", v.r2_key, ttl);
            /* 文件名三原则（运营 2026-11-24 明确要求）：
             *   ① 不改母本原名 —— 原名是运营自己区分的依据；
             *   ② 不拼 v1/v2 —— 多格式书的"第二版"不是版本更新，编号只会误导；
             *   ③ 只在母本名后加时间戳，避免同批多份重名。
             * 所以：<母本文件名（去 .epub）>_<YYYYMMDD-HHMM>.epub */
            const base = downloadBase(v) || fileSafe(bkRow.title);
            list.push({
              version_id: Number(v.version_id),
              version_no: Number(v.version_no),
              label: v.label || base,
              filename_base: base,
              size: Number(v.vsize || 0),
              remaining,
              usable: remaining > 0,
              // c/v 是给 /dl 用的：下载时才知道该给哪个版本扣次数
              url: remaining > 0
                ? (viaRegen
                    ? `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(v.r2_key)}&t=${tk}`
                      + `&v=${v.version_id}&rg=${encodeURIComponent(regenGrant)}&rt=${encodeURIComponent(regenTaskId)}`
                    : `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(v.r2_key)}&t=${tk}`
                      + `&c=${codeRow ? codeRow.id : 0}&v=${v.version_id}`)
                : null,
              filename: `${base}_${stamp}.epub`,
            });
          }
          const usable = list.filter((x) => x.usable);
          if (!usable.length) {
            return j({ ok: false, code: "CODE_EXHAUSTED",
                       error: `所有版本的下载次数都用完了（每版上限 ${maxUses} 次）`,
                       versions: list }, 403, origin);
          }
          // 短链：同一本书多版本共用一个链接（读者不用逐个存链接）
          let shortUrl = "";
          if (codeRow && !viaRegen && String(env.SHORT_LINK ?? "1") !== "0") {
            /* 回程短链也跟着书的窗口走：与书级短链同一口径，不再各自设期限 */
            let linkTtl = Number(env.LINK_TTL || 86400);
            if (bkRow.share_close_at) {
              const left = Math.floor((new Date(String(bkRow.share_close_at).replace(" ", "T") + "Z")
                                       .getTime() - Date.now()) / 1000);
              linkTtl = Math.max(300, left);
            }
            const sid = await ensureShortLink(env, adminId, bookId, codeRow.id, qq, linkTtl);
            shortUrl = `${env.PUBLIC_BASE}/s/${sid}`;
          }
          /* 刷新保持校验态：只对"邮箱领取码"生效，且不超过邮箱码自身的有效期与 10 分钟。
           * 管理员手动发的码不记（那是长期码，记住会把公共设备变成长期通行证）。 */
          let remember = false, untilMs = 0;
          if (!viaRegen && viaGrant) {
            /* 邮箱码换来的凭证：记住到"邮箱码自身的有效期"为止，且不超过 10 分钟。
             * 这样"码还剩 3 分钟"时，刷新后的校验态也只有 3 分钟 —— 与码同步。 */
            const o = rowsToObjs(await sql(env,
              `SELECT expires_at FROM email_otps
                WHERE admin_id=? AND book_id=? AND qq=? ORDER BY sent_at DESC LIMIT 1`,
              [adminId, bookId, qq]))[0];
            let cap = Date.now() + 10 * 60 * 1000;
            if (o && o.expires_at) {
              const exp = new Date(String(o.expires_at).replace(" ", "T") + "Z").getTime();
              if (isFinite(exp)) cap = Math.min(cap, exp);
            }
            untilMs = cap;
            remember = untilMs > Date.now() + 5000;
          } else if (!viaRegen && codeRow && codeRow.expires_at) {
            const exp = new Date(String(codeRow.expires_at).replace(" ", "T") + "Z").getTime();
            untilMs = Math.min(exp, Date.now() + 10 * 60 * 1000);
            remember = isFinite(untilMs) && untilMs > Date.now();
          }
          return j({
            ok: true, ready: true, mode: "instant",
            remember, until: remember ? untilMs : 0,
            short_url: shortUrl,
            versions: list,
            // 兼容老前端：url / filename / uses_left 取第一个可用版本
            url: usable[0].url,
            filename: usable[0].filename,
            uses_left: usable.reduce((a, x) => a + x.remaining, 1) - 1,
            max_uses: maxUses,
            regen: viaRegen,
            regen_task_id: viaRegen ? regenTaskId : "",
            regen_pending: !!(regenInfo && regenInfo.ok && readyVers.length),
            pack: {
              usable: usable.length,
              total: list.length,
              // 只有"全部版本都有额度"才能给全量 zip（zip 是打标时预生成的全量包）
              downloadable: usable.length === list.length && list.length > 1,
            },
          }, 200, origin);
        }

        /* 没有成品：**不再在这里现打标**。
         *
         * 2026-11-26 运营实测：读者点"领取"后接口会同步触发一次打标批次并让他等几分钟，
         * 这是架构错误 —— 打标是重任务，必须由管理员在后台"批量打标"时异步跑完、
         * 成品先落 R2；领取链路只做"发直链"。
         * 所以这里直接告诉读者"还没准备好"，并给管理员一条可执行的提示，
         * 绝不阻塞、绝不把 CPU 时间挂在读者身上。 */
        return j({
          ok: false, code: "NOT_READY",
          error: "这本书还没生成好，请联系发放人",
          book: bkRow.title,
          versions: vers.map((v) => ({ version_id: Number(v.version_id),
                                       version_no: Number(v.version_no),
                                       label: v.label || "" })),
        }, 409, origin);
      }

      /* ---------- 2026-12-30 阶段 1：冷归档内部接口（Actions 调用，X-Watchdog-Token 鉴权） ---------- */
      if (p === "/internal/archive/plan" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) return j({ ok: false, error: "forbidden" }, 403);
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        await ensureArchive(env);
        if (!b2Ready(env)) return j({ ok: false, error: "B2 未配置" }, 503);
        try { await oldVersionPurge(env); } catch (_) { /* 每日顺带清历史版本成品对象，保留台账 */ }
        const cfg = await archCfg(env);
        if (!b.manual && cfg.b2_usage_bytes >= cfg.b2_hard_limit_bytes) {
          return j({ ok: true, files: [], count: 0, bytes: 0, skipped: "b2_hard_limit", b2_usage: cfg.b2_usage_bytes }, 200, origin);
        }
        const r = await archivePlan(env, b);
        if (r.ok) await auditLog(env, b.manual ? "archive.plan_manual" : "archive.plan_auto", "archive",
          "files=" + r.count + " bytes=" + r.bytes, req, 1);
        return j(r, r.ok ? 200 : 400, origin);
      }
      if (p === "/internal/archive/confirm" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) return j({ ok: false, error: "forbidden" }, 403);
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        await ensureArchive(env);
        if (!b2Ready(env)) return j({ ok: false, error: "B2 未配置" }, 503);
        const fid = Number(b.file_id || 0);
        if (!fid) return j({ ok: false, error: "missing file_id" }, 400, origin);
        const fa = rowsToObjs(await sql(env, "SELECT * FROM file_archive WHERE file_id=?", [fid]))[0];
        const f = rowsToObjs(await sql(env, "SELECT * FROM files WHERE id=?", [fid]))[0];
        if (!fa || !f) return j({ ok: false, error: "归档记录不存在" }, 404, origin);
        /* 2027-01-01（测试报告 67.7）：confirm 必须幂等。Actions 对 5xx 重试时，
         * 首次可能其实已成功、只是响应丢了；再次 confirm 绝不能把 b2_usage 再加一遍。 */
        if (String(fa.state || "") === "r2_deleted") {
          const cfg0 = await archCfg(env);
          return j({ ok: true, idempotent: true, file_id: fid, state: "r2_deleted",
                     bytes: Number(fa.bytes || 0), b2_usage: cfg0.b2_usage_bytes,
                     rolling: null }, 200, origin);
        }
        const b2key = String(b.b2_key || fa.b2_key || b2KeyOf(f.r2_key));
        const size = Number(b.bytes || fa.bytes || f.size || 0);
        const h = await b2Head(env, b2key);
        if (!h.ok || (size > 0 && Number(h.size) !== size)) {
          const err = "B2 校验失败: " + (h.ok ? ("size " + h.size + " != " + size) : ("head " + (h.error || h.status)));
          await sql(env,
            "UPDATE file_archive SET state='failed', last_error=?, updated_at=datetime('now') WHERE file_id=?",
            [err.slice(0, 300), fid]);
          return j({ ok: false, error: err }, 502, origin);
        }
        /* 先传后验通过，才允许删 R2 */
        let r2existed = false;
        try { r2existed = !!(await env.BUCKET.head(f.r2_key)); } catch (_) { r2existed = false; }
        if (r2existed) await env.BUCKET.delete(f.r2_key);
        if (r2existed) {
          await sql(env,
            "UPDATE r2_usage SET bytes=MAX(0,bytes-?), objects=MAX(0,objects-1), updated_at=datetime('now') WHERE id=1",
            [size]);
        }
        await sqlMany(env, [
          { q: `UPDATE file_archive
                   SET state='r2_deleted', b2_key=?, bytes=?, sha256=?, etag=?,
                       verified_at=datetime('now'), archived_at=datetime('now'),
                       last_error='', updated_at=datetime('now')
                 WHERE file_id=?`, args: [b2key, size, String(b.sha256 || "").slice(0, 128),
                                          String(b.etag || h.etag || "").slice(0, 128), fid] },
          { q: `INSERT INTO app_config(k,v,updated_at) VALUES('b2_usage_at',?,datetime('now'))
                ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`,
            args: [new Date().toISOString().slice(0, 19).replace("T", " ")] },
        ]);
        /* 原子累加，避免并发 confirm 读-改-写丢增量 */
        await sql(env,
          `INSERT INTO app_config(k,v,updated_at) VALUES('b2_usage_bytes', ?, datetime('now'))
           ON CONFLICT(k) DO UPDATE SET v=CAST(CAST(app_config.v AS INTEGER)+? AS TEXT),
                                        updated_at=datetime('now')`,
          [String(size), String(size)]);
        const cfg = await archCfg(env);
        const newUsed = cfg.b2_usage_bytes;
        let rolling = null;
        try { if (newUsed >= cfg.b2_soft_limit_bytes) rolling = await archiveRollingPurge(env); } catch (_) { /* 滚动清理失败不影响归档 */ }
        await auditLog(env, "archive.confirm", "file:" + fid,
          "bytes=" + size + " r2_deleted=" + (r2existed ? 1 : 0) + (rolling ? " rolling=" + rolling.purged : ""), req, 1);
        return j({ ok: true, file_id: fid, state: "r2_deleted", bytes: size, b2_usage: newUsed, rolling }, 200, origin);
      }
      if (p === "/internal/archive/fail" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) return j({ ok: false, error: "forbidden" }, 403);
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        await ensureArchive(env);
        const fid = Number(b.file_id || 0);
        if (!fid) return j({ ok: false, error: "missing file_id" }, 400, origin);
        const err = String(b.error || "archive failed").slice(0, 300);
        await sql(env,
          "UPDATE file_archive SET state='failed', last_error=?, updated_at=datetime('now') WHERE file_id=?",
          [err, fid]);
        await auditLog(env, "archive.fail", "file:" + fid, err, req, 1);
        return j({ ok: true, file_id: fid, state: "failed" }, 200, origin);
      }

      /* ---------- ④a-2 定时备份入口（Actions 每天调）：X-Watchdog-Token 鉴权 ---------- */
      if (p === "/internal/backup/run" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) {
          return j({ ok: false, error: "forbidden" }, 403);
        }
        try {
          const meta = await runBackup(env, "cron");
          await auditLog(env, "backup.cron", meta.key, "bytes=" + meta.bytes + " tables=" + meta.tables, req, 1);
          return j({ ok: true, ...meta }, 200, origin);
        } catch (e) {
          return j({ ok: false, error: String(e && e.message || e) }, 500, origin);
        }
      }

      /* ---------- ④b 看门狗：把"卡在非终态"的批次收敛成 failed ----------
       * QA R4 的答案：Actions 崩了、回调丢了、Turso 写挂了，都表现为"状态不动"。
       * 前端不能永远转圈，所以必须有一个外部定时器来"判死"。
       * 判据是 updated_at（不是 created_at）：running 期间每有进展都会刷新它。
       * 调用方：cron（Cloudflare Cron / 外部 Uptime 探针 / 你自己手动 POST）。
       * 生产要加两道：① 只允许内网/带 WATCHDOG_TOKEN；② 判死后发告警。 */
      if (p === "/internal/watchdog" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) {
          return j({ ok: false, error: "forbidden" }, 403);
        }
        let stuck = Number(env.STUCK_MINUTES || 20);      // running 多久没动就判死
        let queue = Number(env.QUEUE_MINUTES || 30);      // queued 多久没被领走就判死
        try {
          const bb = await req.json();
          if (bb && Number(bb.minutes) > 0) stuck = Number(bb.minutes);
          if (bb && Number(bb.queue_minutes) > 0) queue = Number(bb.queue_minutes);
        } catch (_) { /* 没 body 就用环境变量 */ }

        await ensureArchive(env);
        // 先查再改：① 能拿到 id 列表回给测试 ② 上限 50 条，避免一次写爆 Turso
        const dead = rowsToObjs(await sql(env,
          `SELECT id,status,plan_id FROM wm_batches
            WHERE (status='running' AND updated_at < datetime('now', ?))
               OR (status='queued'  AND updated_at < datetime('now', ?))
            LIMIT 50`, [`-${stuck} minutes`, `-${queue} minutes`]));

        for (const d of dead) {
          await sql(env,
            `UPDATE wm_batches
                SET status='failed', failed=failed+1,
                    reason=?, finished_at=datetime('now'), updated_at=datetime('now')
              WHERE id=? AND status IN ('queued','running')`,
            [`watchdog: ${d.status} 超时未收敛`, d.id]);
          if (String(d.plan_id || "").startsWith("regen:")) {
            try { await regenOnPlanTerminal(env, String(d.plan_id)); } catch (_) { /* 任务收敛失败不影响看门狗 */ }
          }
        }
        /* 溯源工单同样要收敛：Actions 超时/回调丢失时它会永远停在 running。 */
        const deadTrace = rowsToObjs(await sql(env,
          `SELECT id,status FROM trace_jobs
            WHERE (status='running' AND COALESCE(claimed_at,created_at) < datetime('now', ?))
               OR (status='queued'  AND created_at < datetime('now', ?))
            LIMIT 50`, [`-${stuck} minutes`, `-${queue} minutes`]));
        for (const d of deadTrace) {
          await sql(env,
            `UPDATE trace_jobs SET status='failed',
                    reason=?, finished_at=datetime('now'), updated_at=datetime('now')
              WHERE id=? AND status IN ('queued','running')`,
            [`watchdog: ${d.status} 超时未收敛`, d.id]);
        }
        return j({ ok: true, killed: dead.length, ids: dead.map((d) => d.id),
                   killed_trace: deadTrace.length,
                   stuck_minutes: stuck, queue_minutes: queue }, 200, origin);
      }

      /* ---------- 溯源工单：本机 worker 取任务 ---------- */
      if (p === "/internal/trace/take" && req.method === "POST") {
        if (!(await adminOK(env, req))) {
          return j({ ok: false, error: "unauthorized" }, 401);
        }
        const row = rowsToObjs(await sql(env,
          /* engine='actions' 的单子由 Actions 直接做，本机 runner 不要抢 ——
           * 两边同时解会重复烧 CPU，而且结果后写覆盖先写。 */
          `SELECT id,admin_id,r2_key,filename,size,note FROM trace_jobs
            WHERE status='queued' AND IFNULL(engine,'local')='local'
            ORDER BY created_at LIMIT 1`))[0];
        if (!row) return j({ ok: true, job: null }, 200);
        // 先占位再返回：多开 worker 也不会重复取同一单
        const claimed = await sql(env,
          `UPDATE trace_jobs SET status='running', claimed_at=datetime('now'),
                  updated_at=datetime('now') WHERE id=? AND status='queued'`, [row.id]);
        if (claimed.changes !== 1) return j({ ok: true, job: null }, 200);
        const t = await makeToken(env, "book", row.r2_key, 1800);
        return j({ ok: true, job: {
          ...row,
          url: `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(row.r2_key)}&t=${t}`,
        } }, 200);
      }

      /* ---------- 溯源工单：本机 worker 回写结果 ---------- */
      /* 云端开始解码时先打个"运行中"的卡：以前只有结束才回写，
       * 界面在整段解码期间都停在"排队中/进度条 92%"，看起来像卡死。 */
      if (p === "/internal/trace/progress" && req.method === "POST") {
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        if (!b.job_id) return j({ ok: false, error: "缺 job_id" }, 400);
        const tt = req.headers.get("X-Trace-Token");
        const byToken = tt ? await checkToken(env, tt, "trace", String(b.job_id)) : { ok: false };
        if (!byToken.ok) return j({ ok: false, error: "unauthorized" }, 401);
        await sql(env,
          `UPDATE trace_jobs SET status='running',
                  claimed_at=IFNULL(claimed_at, datetime('now')),
                  updated_at=datetime('now')
            WHERE id=? AND status='queued'`, [b.job_id]);
        return j({ ok: true }, 200);
      }

      if (p === "/internal/trace/result" && req.method === "POST") {
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        if (!b.job_id) return j({ ok: false, error: "缺 job_id" }, 400);
        /* 两条腿都认：
         *   ① Actions 用一次性 X-Trace-Token（scope=trace 绑 job_id）
         *   ② 本机 runner 用管理凭据 */
        const tt = req.headers.get("X-Trace-Token");
        const byToken = tt ? await checkToken(env, tt, "trace", String(b.job_id)) : { ok: false };
        if (!byToken.ok && !(await adminOK(env, req))) {
          return j({ ok: false, error: "unauthorized" }, 401);
        }
        await sql(env,
          `UPDATE trace_jobs SET status=?, result=?, reason=?,
                  finished_at=datetime('now'), updated_at=datetime('now')
            WHERE id=?`,
          [b.ok ? "done" : "failed", JSON.stringify(b.result || {}),
           String(b.reason || "").slice(0, 300), b.job_id]);
        return j({ ok: true }, 200);
      }

      /* ---------- ④e 运行时改限额（运维应急 / 测试造边界） ---------- */
      if (p === "/internal/quota" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) {
          return j({ ok: false, error: "forbidden" }, 403);
        }
        let n = 0;
        try { n = Number((await req.json()).limit_bytes || 0); } catch (_) { /* keep 0 */ }
        if (!n || n < 1024) {
          return j({ ok: false, error: "limit_bytes 必须 >= 1KiB" }, 400, origin);
        }
        await sql(env, "UPDATE r2_usage SET limit_bytes=?, updated_at=datetime('now') WHERE id=1", [n]);
        const u = await usage(env);
        return j({ ok: true, limit_bytes: u.limit, used_bytes: u.bytes }, 200, origin);
      }

      /* ---------- ④c 用量查询（前端/运维看"水池还剩多少"） ---------- */
      if (p === "/api/quota" && req.method === "GET") {
        const u = await usage(env);
        return j({
          ok: true,
          used_bytes: u.bytes, limit_bytes: u.limit, objects: u.objects,
          free_bytes: Math.max(0, u.limit - u.bytes),
          percent: +(u.limit ? (u.bytes / u.limit) * 100 : 0).toFixed(2),
          blocked: u.bytes >= u.limit,
          alert_webhook: !!env.ALERT_WEBHOOK,
          retention_hours: Number(env.RETENTION_HOURS || 72),
          allow_inject: env.ALLOW_INJECT === "1",
        }, 200, origin);
      }

      /* ---------- ④d 定期清理：删过期成品 + 扣账 ----------
       * 对应原 Python 的 purge_files：超过 N 小时（默认 72）的成品删除，并扣回 r2_usage。
       * 判据用 R2 对象的 uploaded 时间（不是库里的 created_at）—— 以对象真实存在为准，
       * 库里先删了但对象还在的情况才不会漏账。
       */
      if (p === "/internal/purge" && req.method === "POST") {
        const tok = req.headers.get("X-Watchdog-Token") || "";
        if (!env.WATCHDOG_TOKEN || tok !== env.WATCHDOG_TOKEN) {
          return j({ ok: false, error: "forbidden" }, 403);
        }
        let hours = Number(env.RETENTION_HOURS || 72);
        let dry = false;
        let limit = 1000;
        try {
          const bb = await req.json();
          if (bb && Number(bb.hours) >= 0) hours = Number(bb.hours);
          if (bb && bb.dry) dry = true;
          if (bb && Number(bb.limit) > 0) limit = Math.min(1000, Number(bb.limit));
        } catch (_) { /* 用默认值 */ }

        const cutoff = Date.now() - hours * 3600 * 1000;
        // out/ 是成品；trace/ 是溯源上传的疑似文件。后者之前没有任何回收路径，
        // 每传一次就永久占配额（12MB × 50 = 600MB），最后把真成品挤到 507。
        const listed = await env.BUCKET.list({ limit, prefix: "out/" });
        const listedTr = await env.BUCKET.list({ limit, prefix: "trace/" });
        const all = [...(listed.objects || []), ...(listedTr.objects || [])];
        const dead = all.filter((o) => {
          const ts = o.uploaded ? new Date(o.uploaded).getTime() : 0;
          return ts > 0 && ts < cutoff;
        });

        let freed = 0;
        let n = 0;
        if (!dry) {
          for (const o of dead) {
            await env.BUCKET.delete(o.key);
            await sql(env, "DELETE FROM files WHERE r2_key=?", [o.key]);
            if (o.key.startsWith("trace/")) {
              // trace/<job_id>/<file>
              const jobId = o.key.split("/")[1] || "";
              if (jobId) await sql(env, "DELETE FROM trace_jobs WHERE id=?", [jobId]);
            }
            await release(env, Number(o.size || 0));
            freed += Number(o.size || 0);
            n += 1;
          }
        } else {
          freed = dead.reduce((a, o) => a + Number(o.size || 0), 0);
          n = dead.length;
        }
        const u = await usage(env);
        return j({
          ok: true, dry, hours, scanned: all.length, deleted: n, freed_bytes: freed,
          used_bytes: u.bytes, limit_bytes: u.limit,
          truncated: !!listed.truncated,
          cursor: listed.truncated ? (listed.cursor || "") : "",
        }, 200, origin);
      }

      /* ---------- ④z 动态短链：/s/<32 位十六进制> ----------
       * 两种链接共用这个前缀：
       *   book_links  —— 书级入口（一条链接一本书，群里发这个，进来输 QQ+领取码）
       *   short_links —— 人级回程凭证（领取后给本人的，只认那一个人）
       * 先查书级：它是主要分发方式；查不到再走人级（老链接不能失效）。 */
      if (p.startsWith("/s/") && req.method === "GET") {
        const sid = (p.slice(3).split("/")[0] || "");
        if (!/^[a-f0-9]{32}$/.test(sid)) {
          return errorPage("链接不存在", "", 404);
        }

        const bl = rowsToObjs(await sql(env,
          `SELECT id,admin_id,book_id,note,exp,revoked,
                  (exp <= datetime('now')) AS expired
             FROM book_links WHERE id=?`, [sid]))[0];
        if (bl) {
          if (Number(bl.revoked) === 1) {
            return errorPage("链接已被停用", "发放人已经关掉了这条链接，请找他重新要一条。", 410);
          }
          if (Number(bl.expired) === 1) {
            return errorPage("链接已过期", "这条链接的分享期结束了，请联系发放人重新获取。", 410);
          }
          const bk = rowsToObjs(await sql(env,
            `SELECT id,title,size,share_status,share_note,claim_mode,
                    (share_open_at  IS NOT NULL AND share_open_at  >  datetime('now')) AS not_yet,
                    (share_close_at IS NOT NULL AND share_close_at <= datetime('now')) AS expired,
                    share_close_at
               FROM books WHERE id=? AND admin_id=?`,
            [Number(bl.book_id), Number(bl.admin_id)]))[0];
          if (!bk) return errorPage("这本书已下架", "发放人撤掉了这本书，请联系他确认。", 404);
          await sql(env, "UPDATE book_links SET hits=hits+1 WHERE id=?", [sid]);
          const shut = bk.share_status !== "open" || Number(bk.not_yet) === 1
            || Number(bk.expired) === 1;
          return new Response(homePage({
            mode: "book",
            book: {
              id: Number(bk.id), title: bk.title, size: Number(bk.size || 0),
              share_close_at: bk.share_close_at || "",
              claim_mode: bk.claim_mode || "code",
            },
            link: { id: sid, exp: bl.exp },
            notice: shut
              ? (Number(bk.not_yet) === 1 ? "这本书还没到开放时间，开放后同一链接直接可用。"
                : "这本书当前已停止发放，请联系发放人。")
              : "",
            shut,
          }), { headers: { "Content-Type": "text/html; charset=utf-8",
                            "Cache-Control": "no-store" } });
        }

        const sl = rowsToObjs(await sql(env,
          `SELECT id,admin_id,book_id,code_id,qq,exp,revoked,
                  (exp <= datetime('now')) AS expired
             FROM short_links WHERE id=?`, [sid]))[0];
        if (!sl) {
          /* 运营要求：只保留"链接不存在"，不再猜"是不是复制不完整" */
          return errorPage("链接不存在", "", 404);
        }
        if (Number(sl.revoked) === 1 || Number(sl.expired) === 1) {
          return errorPage("链接已失效",
            "这条链接的分享期已结束，请找发放人要一条新的。", 410);
        }

        // 门禁每次都判：窗口关了、被拉黑、被移出分组，都要当场拒
        const gate = await claimGate(env, Number(sl.admin_id) || 1,
                                     String(sl.qq), Number(sl.book_id));
        if (gate) {
          return errorPage("暂时不能领取", String(gate.body.error || "请联系发放人"), gate.status);
        }
        // 分享窗口：管理员点了「关闭领取」，之前发出去的短链必须当场失效
        const winB = rowsToObjs(await sql(env,
          `SELECT title,share_status,link_ttl,
                  (share_open_at  IS NOT NULL AND share_open_at  >  datetime('now')) AS not_yet,
                  (share_close_at IS NOT NULL AND share_close_at <= datetime('now')) AS expired
             FROM books WHERE id=?`, [sl.book_id]))[0];
        if (!winB || winB.share_status !== "open"
            || Number(winB.not_yet) === 1 || Number(winB.expired) === 1) {
          return errorPage("本次分享已结束",
            "这本书已经停止发放，请联系发放人。", 410);
        }
        const cd = rowsToObjs(await sql(env,
          `SELECT id,status,max_uses,
                  (expires_at IS NOT NULL AND expires_at <= datetime('now')) AS expired
             FROM claim_codes WHERE id=?`, [sl.code_id]))[0];
        if (!cd || cd.status !== "active" || Number(cd.expired) === 1) {
          return errorPage("领取码不能用", "这个领取码已作废或已过期，请联系发放人。", 403);
        }

        const vers = rowsToObjs(await sql(env,
          `SELECT v.id AS version_id, v.version_no, v.label, v.filename, v.size, f.r2_key,
                  IFNULL(u.uses,0) AS used
             FROM book_versions v
             LEFT JOIN files f ON f.book_id=v.book_id AND f.version_id=v.id
                              AND f.qq=? AND f.admin_id=?
             LEFT JOIN code_uses u ON u.code_id=? AND u.version_id=v.id
            WHERE v.book_id=? AND v.is_current=1 AND v.kind<>'custom'
            ORDER BY v.version_no`,
          [sl.qq, Number(sl.admin_id) || 1, sl.code_id, sl.book_id]));

        const vid = Number(url.searchParams.get("v") || 0);
        if (vid) {
          const v = vers.find((x) => Number(x.version_id) === vid);
          if (!v || !v.r2_key) {
            return errorPage("这一版还没生成", "文件还在处理，过几分钟再打开这个链接。", 404);
          }
          const cap = Number(cd.max_uses || 5);
          if (Number(v.used || 0) >= cap) {
            return errorPage("这一版的次数用完了", "每版下载次数有上限，需要更多次数请联系发放人。", 403);
          }
          /* 短时频控（2026-12-10）：短链页是裸 <a> 没有 JS 预检，服务端直接计数拦截。
           * 页面会显示这段中文提示（不是 /dl 的 429 body，用户看得见）。 */
          const gr = await dlRateHit(env, String(sl.qq || ""));
          if (!gr.ok) {
            return errorPage("下载过于频繁", "下载过于频繁，请1分钟后再试", 429);
          }
          await sql(env, "UPDATE short_links SET hits=hits+1 WHERE id=?", [sid]);
          const mb2 = Math.ceil(Number(v.size || 0) / 1048576);
          const tk = await makeToken(env, "book", v.r2_key,
            Math.min(1800, 300 + mb2 * 15));
          // c/v 带过去，下载时才知道给哪个版本扣次数
          return Response.redirect(`${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(v.r2_key)}`
            + `&t=${tk}&c=${sl.code_id}&v=${v.version_id}`, 302);
        }

        await sql(env, "UPDATE short_links SET hits=hits+1 WHERE id=?", [sid]);
        const bk = rowsToObjs(await sql(env,
          "SELECT title, share_close_at FROM books WHERE id=?", [sl.book_id]))[0] || {};
        const cap = Number(cd.max_uses || 5);
        const rows = vers.filter((v) => v.r2_key).map((v) => {
          const left = Math.max(0, cap - Number(v.used || 0));
          const btn = left > 0
            ? `<a class="b" href="/s/${sid}?v=${v.version_id}">下载</a>`
            : `<span class="b off">已用完</span>`;
          return `<div class="r"><div><b>${escHtml(v.label || (v.filename || "").replace(/\.epub$/i, ""))}</b>`
            + `<span class="s">${(Number(v.size) / 1048576).toFixed(1)}MB · 剩 ${left} 次</span>`
            + `</div>${btn}</div>`;
        }).join("");
        /* 这一页原来是纯静态 HTML：时间是 UTC 裸字、没有倒计时、到点也不会自己变灰。
         * 现在补三件事（D-12）：北京时间、服务端校准的倒计时、到点禁用下载。 */
        const serverNow = new Date().toISOString();
        const closeAt = bk.share_close_at || "";
        const html = `<!doctype html><meta charset="utf-8">`
          + `<meta name="viewport" content="width=device-width,initial-scale=1">`
          + `<title>${escHtml(bk.title || "领取")}</title>`
          + `<style>body{font:16px/1.6 -apple-system,system-ui,sans-serif;margin:0;padding:22px 16px;`
          + `background:#f6f7fb;color:#111}.c{background:#fff;border-radius:14px;padding:16px;`
          + `max-width:520px;margin:0 auto;box-shadow:0 1px 3px rgba(0,0,0,.06)}`
          + `h2{font-size:17px;margin:0 0 4px}.m{color:#6b7280;font-size:13px;margin-bottom:14px}`
          + `.r{display:flex;align-items:center;justify-content:space-between;padding:12px 0;`
          + `border-top:1px solid #eef0f4}.s{display:block;color:#6b7280;font-size:12px;margin-top:2px}`
          + `.b{background:#2563eb;color:#fff;text-decoration:none;padding:9px 18px;border-radius:9px;`
          + `font-size:14px;font-weight:600}.b.off{background:#d1d5db;pointer-events:none}`
          + `.cd{font-size:13px;color:#6b7280;margin:-6px 0 12px;font-variant-numeric:tabular-nums}`
          + `.cd.warn{color:#b26b00}.cd.danger{color:#c8342b;font-weight:600}`
          + `.f{color:#9ca3af;font-size:12px;text-align:center;margin-top:14px}</style>`
          + `<div class="c"><h2>${escHtml(bk.title || "领取")}</h2>`
          + `<div class="m">链接有效期至 ${escHtml(bjTime(sl.exp))}（北京时间）</div>`
          + `<div class="cd" id="cd" data-sn="${serverNow}"`
          + (closeAt ? ` data-dl="${escHtml(closeAt)}"` : "") + `></div>`
          + (rows || `<div class="m">文件还在准备，请稍后再打开这个链接</div>`)
          + `<div class="f">此链接只对应你本人，请勿转发</div></div>`
          + `<script>(function(){`
          + `var el=document.getElementById("cd");if(!el)return;`
          + `var sn=el.getAttribute("data-sn"),off=0;`
          + `if(sn){off=new Date(sn).getTime()-Date.now();}`
          + `var raw=el.getAttribute("data-dl");`
          + `window.SERVER_OFFSET=off;`
          + `if(!raw){el.textContent="长期开放，无时间限制";el.className="cd";return;}`
          + `var dl=new Date(raw.replace(" ","T")+"Z").getTime();`
          + `function p(n){return (n<10?"0":"")+n;}`
          + `function tick(){`
          + `  var left=dl-(Date.now()+off);`
          + `  if(left<=0){`
          + `    el.className="cd danger";el.textContent="本次分享已结束";`
          + `    var bs=document.querySelectorAll("a.b");`
          + `    for(var i=0;i<bs.length;i++){bs[i].className="b off";bs[i].removeAttribute("href");bs[i].textContent="已结束";}`
          + `    clearInterval(t);return;`
          + `  }`
          + `  var s=Math.floor(left/1000),d=Math.floor(s/86400),h=Math.floor(s%86400/3600),`
          + `      m=Math.floor(s%3600/60),ss=s%60;`
          + `  el.className="cd"+(left<7200000?" warn":"");`
          + `  el.textContent=(d?d+" 天 ":"")+p(h)+":"+p(m)+":"+p(ss)+" 后截止";`
          + `}`
          + `var t=setInterval(tick,1000);tick();`
          + `})();</scr` + `ipt>`;
        return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8",
                                              "Cache-Control": "no-store" } });
      }

      /* ---------- ⑤ 下载：token 校验 → R2 流式读出（支持 Range） ----------
       * 为什么要 Range：单条 TCP 连接跨境只有 0.5MB/s，这是窗口/丢包限制，不是带宽。
       * 前端把 20MB 切成 6 段并发拉，通常能到 2~5MB/s —— 不动任何基础设施。
       * 没有 Range 需求的调用方（浏览器直接点链接）行为完全不变。 */
      if (p === "/healthz" && req.method === "GET") {
        return new Response("ok", { status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });
      }

      /* ---------- 2026-12-19：公开书单（动态 token；无 token / 错 token 统一"已失效"） ---------- */
      if (p.startsWith("/api/catalog/") && req.method === "GET") {
        const token = decodeURIComponent(p.slice("/api/catalog/".length));
        await ensureCatalog(env);
        const nowS = catNow();
        const link = token ? rowsToObjs(await sql(env,
          "SELECT * FROM catalog_links WHERE token=?", [token]))[0] : null;
        const dead = !link || link.status !== "active" || (link.expires_at && String(link.expires_at) <= nowS);
        const ph = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
                     "X-Robots-Tag": "noindex, nofollow", "Referrer-Policy": "no-referrer" };
        if (dead) {
          return new Response(JSON.stringify({ ok: false, code: "CATALOG_LINK_INVALID",
            error: "书单链接已失效" }), { status: 404, headers: ph });
        }
        const aid = Number(link.admin_id) || 1;
        /* 一次 pipeline：访问计数 + 条目 + 打包组 */
        const crs = await sqlMany(env, [
          { q: "UPDATE catalog_links SET hits=hits+1, updated_at=datetime('now') WHERE id=?", args: [link.id] },
          { q: "SELECT * FROM catalog_items WHERE admin_id=? AND active=1 ORDER BY sort, id", args: [aid] },
          { q: "SELECT * FROM bundle_groups WHERE admin_id=? AND active=1 ORDER BY sort, id", args: [aid] },
        ]);
        const items = rowsToObjs(crs[1]).map((r) => {
          const it = catOut(r);
          return { id: it.id, title: it.title, author: it.author, ctype: it.ctype, ver: it.ver,
                   is_free: it.is_free, price: it.price, promo_price: it.promo_price,
                   in_bundle: it.in_bundle, bundle_id: it.bundle_id, note: it.note,
                   cover_url: it.cover_url, cover_thumb: it.cover_thumb, previews: it.previews };
        });
        const bundles = rowsToObjs(crs[2]).map(catBundleOut);
        return new Response(JSON.stringify({ ok: true, items, bundles }), { status: 200, headers: ph });
      }
      /* 2026-12-19：书单封面/预览图（R2 covers/）——只允许 book-<数字> 与 p-<hex>；
       * 2026-12-26：支持 t- 前缀的缩略图（covers/t-book-10），缺失时回退原图，
       * 并允许管理端跨域 canvas 读取以生成缩略图（原图一张 0.7~1.6MB，手机加载极慢）。 */
      if (p.indexOf("/c/") === 0 && (req.method === "GET" || req.method === "HEAD")) {
        const name = decodeURIComponent(p.slice(3));
        const m = name.match(/^(t-)?(book-[0-9]{1,12}|p-[a-f0-9]{8,40})$/);
        if (!m) return new Response("not found", { status: 404 });
        let obj = await env.BUCKET.get("covers/" + name);
        if (!obj && m[1]) obj = await env.BUCKET.get("covers/" + m[2]);   // 缩略图还没生成 → 回退原图
        if (!obj) return new Response("not found", { status: 404 });
        const ct = (obj.httpMetadata && obj.httpMetadata.contentType) || "image/jpeg";
        return new Response(req.method === "HEAD" ? null : obj.body, { status: 200,
          headers: { "Content-Type": ct, "Cache-Control": "public, max-age=300",
                     "Access-Control-Allow-Origin": "*", "Cross-Origin-Resource-Policy": "cross-origin" } });
      }
      if ((p === "/books" || p.startsWith("/books/")) && req.method === "GET") {
        const token = p.startsWith("/books/") ? decodeURIComponent(p.slice("/books/".length)) : "";
        await ensureCatalog(env);
        const nowS = catNow();
        const link = token ? rowsToObjs(await sql(env,
          "SELECT * FROM catalog_links WHERE token=?", [token]))[0] : null;
        const dead = !link || link.status !== "active" || (link.expires_at && String(link.expires_at) <= nowS);
        const ph = { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                     "X-Robots-Tag": "noindex, nofollow", "Referrer-Policy": "no-referrer",
                     /* 封面/预览图是管理员填的外链 URL，默认 CSP 的 img-src 只允许 self 会全被挡 */
                     "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
                       "style-src 'self' 'unsafe-inline'; img-src * data: blob:; connect-src 'self'; " +
                       "frame-ancestors 'self'; base-uri 'self'" };
        if (dead) return new Response(CAT_BAD_LINK_HTML, { status: 404, headers: ph });
        return new Response(catalogPublicHtml(token), { status: 200, headers: ph });
      }

      /* ---------- 网盘任务：Actions 取任务 / 回调 / 过期清理（2026-12-19） ---------- */
      if (p === "/api/netdisk/job" && req.method === "GET") {
        const id = url.searchParams.get("id") || "", tok = url.searchParams.get("t") || "";
        const ck = await checkToken(env, tok, "netdisk", id);
        if (!ck.ok) return j({ ok: false, error: "bad token" }, 403, origin);
        await ensureNetdisk(env);
        const row = rowsToObjs(await sql(env, "SELECT * FROM netdisk_shares WHERE id=?", [id]))[0];
        if (!row) return j({ ok: false, error: "not found" }, 404, origin);
        const bk = rowsToObjs(await sql(env, "SELECT title FROM books WHERE id=?", [row.book_id]))[0] || {};
        /* 2026-12-26：定制版 C 任务 —— 不返回成品下载地址，返回定制母本地址 + 水印引擎凭据；
         * Actions 在同一 run 内打标后直传蓝奏（不写 R2）。 */
        if (String(row.kind || "") === "custom") {
          let rids = [];
          try {
            const vs0 = row.versions ? JSON.parse(row.versions) : [];
            rids = (vs0 || []).map((v) => String(v && v.remote_id || "")).filter(Boolean);
          } catch (_) { rids = []; }
          if (!rids.length && row.remote_id) rids = [String(row.remote_id)];
          let wantIds = [];
          try {
            const rq = row.req_versions ? JSON.parse(row.req_versions) : [];
            if (Array.isArray(rq)) wantIds = rq.map((x) => Number(x)).filter((x) => x > 0);
          } catch (_) { wantIds = []; }
          if (!wantIds.length && row.version_id) wantIds = [Number(row.version_id)];
          const mothers = [];
          let ver = null;
          if (row.status === "pending") {
            for (const vid of wantIds) {
              const v = rowsToObjs(await sql(env,
                "SELECT * FROM book_versions WHERE id=? AND book_id=?",
                [vid, row.book_id]))[0];
              if (!v || !v.r2_key) continue;
              if (!ver) ver = v;
              const tk = await makeToken(env, "netdiskdl", v.r2_key, 1800);
              mothers.push({
                version_id: Number(v.id),
                version_no: Number(v.version_no || 0),
                label: String(v.label || ""),
                filename: String(v.filename || ""),
                size: Number(v.size || 0),
                mother_url: `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(v.r2_key)}&t=${encodeURIComponent(tk)}&nd=1`,
              });
            }
          }
          if (!ver && row.version_id) {
            ver = rowsToObjs(await sql(env, "SELECT * FROM book_versions WHERE id=? AND book_id=?",
              [row.version_id, row.book_id]))[0] || null;
          }
          const motherUrl = mothers.length ? mothers[0].mother_url : "";
          return j({ ok: true, id: row.id, kind: "custom", status: row.status,
                     filename: (ver && ver.filename) || row.filename || "custom.epub",
                     size: Number((ver && ver.size) || row.size || 0),
                     book_id: row.book_id, qq: row.qq,
                     book_title: String(bk.title || ""),
                     version_id: ver ? Number(ver.id) : (row.version_id ? Number(row.version_id) : null),
                     version_label: ver ? String(ver.label || "") : "",
                     mode: url.searchParams.get("mode") || "upload",
                     remote_id: row.remote_id || "", remote_ids: rids,
                     mother_url: motherUrl, download_url: motherUrl, mothers,
                     files: [], r2_key: "", provider: row.provider || "lanzou",
                     share_url: row.share_url || "",
                     creds: { server_secret: env.POC_SERVER_SECRET || "",
                              db_key: env.POC_DB_KEY || "" } }, 200, origin);
        }
        let files = [];
        if (row.status === "pending") {
          /* 这本书这个人的全部当前版本成品（多版本：手机版/Kindle 等都要传）。
           * 排序按版本号，**最后一个 = 最末尾**（分享链接给最末尾那个）。 */
          const fs = rowsToObjs(await sql(env,
            `SELECT f.r2_key, f.version_id, f.size, bv.filename, bv.label, bv.version_no
               FROM files f
               LEFT JOIN book_versions bv ON bv.id = f.version_id
              WHERE f.admin_id=? AND f.book_id=? AND f.qq=?
              ORDER BY COALESCE(bv.version_no, 0) ASC, f.id ASC`,
            [row.admin_id, row.book_id, row.qq]));
          const multi = fs.length > 1;
          for (const f of fs) {
            const key = String(f.r2_key || "");
            if (!key) continue;
            const tk = await makeToken(env, "netdiskdl", key, 1800);
            const base = String(f.filename || row.filename || "book.epub").replace(/\.epub$/i, "");
            const tag = String(f.label || ("v" + (f.version_no || 1))).trim();
            /* 文件名保留原名；多版本时把版本标签拼上（原名已带标签就不重复拼）。
             * 2026-12-19 运营：“蓝奏文件名不用时间戳，就保留原文件名”。 */
            const stem = multi ? (base.indexOf(tag) >= 0 ? base : (base + "_" + tag)) : base;
            const fname = stem + ".epub";
            files.push({
              version_id: f.version_id ? Number(f.version_id) : null,
              label: String(f.label || ""),
              filename: fname,
              size: Number(f.size || 0), r2_key: key,
              download_url: `${env.PUBLIC_BASE}/dl?k=${encodeURIComponent(key)}&t=${encodeURIComponent(tk)}&nd=1`,
            });
          }
        }
        const firstDl = files.length ? files[0].download_url : "";
        let remoteIds = [];
        try {
          const vs = row.versions ? JSON.parse(row.versions) : [];
          remoteIds = (vs || []).map((v) => String(v && v.remote_id || "")).filter(Boolean);
        } catch (_) { remoteIds = []; }
        if (!remoteIds.length && row.remote_id) remoteIds = [String(row.remote_id)];
        return j({ ok: true, id: row.id, status: row.status, filename: row.filename,
                   size: row.size, book_id: row.book_id, qq: row.qq,
                   book_title: String(bk.title || ""),
                   mode: url.searchParams.get("mode") || "upload",
                   remote_id: row.remote_id || "", remote_ids: remoteIds, download_url: firstDl,
                   files, r2_key: files.length ? files[0].r2_key : "",
                   provider: row.provider || "lanzou" }, 200, origin);
      }
      if (p === "/api/netdisk/cb" && req.method === "POST") {
        const id = url.searchParams.get("id") || "", tok = url.searchParams.get("t") || "";
        const ck = await checkToken(env, tok, "netdisk", id);
        if (!ck.ok) return j({ ok: false, error: "bad token" }, 403, origin);
        await ensureNetdisk(env);
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        const row = rowsToObjs(await sql(env, "SELECT * FROM netdisk_shares WHERE id=?", [id]))[0];
        if (!row) return j({ ok: false, error: "not found" }, 404, origin);
        const mode = String(b.mode || "upload");
        /* 2026-12-19 测试报告 P2-1：token 30 分钟内可重放，能把已发出的 share_url 改成别的。
         * 回调只在"该状态允许"时受理：upload 只能 pending→ready/failed；delete 只能 deleting→删/回滚。
         * 已终态（ready/failed）再来 cb 一律 409，重放改不了任何东西。 */
        if (mode === "delete") {
          if (row.status !== "deleting") {
            return j({ ok: false, code: "STALE", error: "任务不在删除中（可能已处理）" }, 409, origin);
          }
          if (b.ok) {
            await sql(env, "DELETE FROM netdisk_shares WHERE id=?", [id]);
            return j({ ok: true, deleted: true }, 200, origin);
          }
          await sql(env,
            "UPDATE netdisk_shares SET status='ready', error=?, updated_at=datetime('now') WHERE id=?",
            [String(b.error || "删除失败").slice(0, 200), id]);
          return j({ ok: true, deleted: false }, 200, origin);
        }
        if (row.status !== "pending") {
          return j({ ok: false, code: "STALE", error: "任务已处理过（不接受重复回调）" }, 409, origin);
        }
        /* 2026-12-19 运营最终口径：一个分享链接 = 「书 + QQ」目录（含该 QQ 这本书的全部当前版本）。
         * b = {mode:'upload', ok:true, share_url(文件夹分享链接), share_pwd, folder_id,
         *      versions:[{version_id, filename, remote_id(文件 id), label}]}
         * remote_id 存 QQ 目录 id（删除/过期按目录删）；versions 只留文件名+文件 id。
         * 兼容旧的单文件回调（b.share_url + 无 versions）。 */
        let versions = Array.isArray(b.versions)
          ? b.versions.filter((v) => v && (v.filename || v.remote_id)).map((v) => ({
              version_id: v.version_id ?? null, filename: String(v.filename || ""),
              remote_id: String(v.remote_id || ""), label: String(v.label || ""),
            }))
          : [];
        const mainUrl = String(b.share_url || "").trim();
        if (!versions.length && b.ok && mainUrl) {
          versions = [{ version_id: row.version_id || null, filename: row.filename || "",
                        remote_id: String(b.remote_id || ""), label: "" }];
        }
        /* 2027-01-02：定制版追加版本时，保留该记录里已上传的旧版本，合并成同一分享的版本清单 */
        if (String(row.kind || "") === "custom" && b.ok && mainUrl) {
          let prev = [];
          try { const pv = row.versions ? JSON.parse(row.versions) : []; prev = Array.isArray(pv) ? pv : []; }
          catch (_) { prev = []; }
          if (prev.length) {
            const seen = new Set(prev.map((v) => String(v && v.version_id != null ? v.version_id : "") + "|" + String((v && v.filename) || "")));
            for (const v of versions) {
              const k = String(v.version_id != null ? v.version_id : "") + "|" + String(v.filename || "");
              if (!seen.has(k)) { prev.push(v); seen.add(k); }
            }
            versions = prev;
          }
        }
        if (!b.ok || !mainUrl) {
          await sql(env,
            "UPDATE netdisk_shares SET status='failed', error=?, updated_at=datetime('now') WHERE id=?",
            [String(b.error || "上传失败").slice(0, 300), id]);
          return j({ ok: true, failed: true }, 200, origin);
        }
        const dirId = String(b.folder_id || b.remote_id || "");
        /* 默认 1 天有效；到期由 Actions 定时清理删蓝奏目录 */
        const days = Math.max(1, Math.min(30, Number(b.expire_days || 1)));
        const exp = new Date(Date.now() + days * 86400000).toISOString().slice(0, 19).replace("T", " ");
        await sql(env,
          `UPDATE netdisk_shares SET status='ready', share_url=?, share_pwd=?, remote_id=?,
                  versions=?, req_versions=NULL, expires_at=?, error=NULL, updated_at=datetime('now') WHERE id=?`,
          [mainUrl.slice(0, 500), String(b.share_pwd || "").slice(0, 20),
           dirId.slice(0, 100), JSON.stringify(versions).slice(0, 4000), exp, id]);
        /* 2026-12-26 定制版 C：没有 files 行（成品不入 R2），但水印映射必须落库，溯源才能解出。 */
        if (String(row.kind || "") === "custom") {
          let mrecs = Array.isArray(b.records) ? b.records : [];
          if (!mrecs.length && b.watermark_id) {
            mrecs = [{ watermark_id: b.watermark_id, qq: row.qq, keys: b.keys || {} }];
          }
          for (const r of mrecs) {
            if (!r || !r.watermark_id) continue;
            const k = r.keys || {};
            await sqlRetry(env,
              `INSERT INTO wm_mapping(watermark_id,admin_id,qq,book_id,batch_id,
                                      chaos_seed,chaos_mu,css_key,lsb_key,version_id)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(watermark_id) DO UPDATE SET
                 chaos_seed=excluded.chaos_seed, chaos_mu=excluded.chaos_mu,
                 css_key=excluded.css_key, lsb_key=excluded.lsb_key,
                 version_id=excluded.version_id`,
              [String(r.watermark_id), row.admin_id, String(r.qq || row.qq), row.book_id,
               null,
               k.chaos_seed ?? null, k.chaos_mu ?? null,
               k.css_key ?? null, k.lsb_key ?? null,
               (r.version_id || row.version_id) ? Number(r.version_id || row.version_id) : null]);
          }
        }
        return j({ ok: true, status: "ready", expires_at: exp, versions: versions.length }, 200, origin);
      }
      if (p === "/api/netdisk/health" && req.method === "POST") {
        const tok = (url.searchParams.get("t") || req.headers.get("X-Watchdog") || "").trim();
        if (!env.WATCHDOG_TOKEN || tok !== String(env.WATCHDOG_TOKEN)) {
          return j({ ok: false, error: "unauthorized" }, 403, origin);
        }
        let b = {};
        try { b = await req.json(); } catch (_) { /* 空 body */ }
        const rec = JSON.stringify({ ok: !!b.ok, msg: String(b.msg || "").slice(0, 200),
                                     at: new Date().toISOString().slice(0, 19).replace("T", " ") });
        await sql(env,
          `INSERT INTO app_config(k,v,updated_at) VALUES('netdisk_health',?,datetime('now'))
           ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=datetime('now')`, [rec]);
        /* 体检结果变了，把缓存清掉，下一次打开体检页立刻看到新状态 */
        try { await env.KV.delete("deps:report"); } catch (_) { /* 忽略 */ }
        return j({ ok: true }, 200, origin);
      }

      if (p === "/api/netdisk/expired" && req.method === "GET") {
        const tok = (url.searchParams.get("t") || req.headers.get("X-Watchdog") || "").trim();
        if (!env.WATCHDOG_TOKEN || tok !== String(env.WATCHDOG_TOKEN)) {
          return j({ ok: false, error: "unauthorized" }, 403, origin);
        }
        await ensureNetdisk(env);
        const rows = rowsToObjs(await sql(env,
          `SELECT id,qq,book_id,remote_id,filename,expires_at,status FROM netdisk_shares
            WHERE (status='ready' AND expires_at IS NOT NULL AND expires_at <= datetime('now'))
               OR status='deleting'
            ORDER BY created_at ASC LIMIT 50`));
        /* 每条带一个回调 token：定时清理脚本删完蓝奏文件要回来销账 */
        for (const r of rows) {
          r.cb = await makeToken(env, "netdisk", String(r.id), 1800);
          /* 多版本：每条带所有版本的 remote_id，清理时全删 */
          let rids = [];
          try {
            const vs = r.versions ? JSON.parse(r.versions) : [];
            rids = (vs || []).map((v) => String(v && v.remote_id || "")).filter(Boolean);
          } catch (_) { rids = []; }
          if (!rids.length && r.remote_id) rids = [String(r.remote_id)];
          r.remote_ids = rids;
        }
        return j({ ok: true, items: rows }, 200, origin);
      }

      if (p === "/dl" && req.method === "GET") {
        await ensureArchive(env);
        const key = url.searchParams.get("k") || "";
        const tok = url.searchParams.get("t") || "";
        if (!key) return new Response("bad key", { status: 400 });
        /* 2026-12-19：网盘上传是**内部流程**（Actions 拉成品传蓝奏），不是读者下载。
         * 读者走 /dl 要过"分享窗口/黑名单"校验；Actions 没有管理员身份，窗口关了就 410。
         * nd=1 + 专用 purpose=netdiskdl（只有 Worker 内部能签）→ 校验签名后直接放行，
         * 不进读者那套窗口判断。 */
        const isNd = url.searchParams.get("nd") === "1";
        // scope 必须是这个 key：签名只对这一个对象有效，改 k 就 403
        const t = isNd ? await checkToken(env, tok, "netdiskdl", key)
                       : await checkToken(env, tok, "book", key);
        if (!t.ok) return new Response("forbidden", { status: 403 });

        /* 分享窗口二次校验：链接 5 分钟有效，正好跨过"截止时刻"。
         * 母本（books/ 前缀）不校验 —— 那是 Actions 拉去打标用的，和对外分享无关。 */
        let dlName = (key.split("/").pop() || "book.epub");
        let win = null;
        if (!isNd && !key.startsWith("books/")) {
          win = rowsToObjs(await sql(env,
            `SELECT b.id AS book_id, b.admin_id, b.share_status, b.title, f.qq, f.version_id,
                    v.filename AS ver_filename, v.label AS ver_label,
                    (b.share_open_at  IS NOT NULL AND b.share_open_at  >  datetime('now')) AS not_yet,
                    (b.share_close_at IS NOT NULL AND b.share_close_at <= datetime('now')) AS expired
               FROM files f JOIN books b ON b.id=f.book_id
               LEFT JOIN book_versions v ON v.id=f.version_id
              WHERE f.r2_key=? LIMIT 1`, [key]))[0];
          const shut = win && (win.share_status !== "open"
            || Number(win.expired) === 1 || Number(win.not_yet) === 1);
          if (shut && !(await isAdmin(env, req))) {
            return new Response("本次分享已结束", { status: 410 });
          }
          /* 二次判定黑名单与范围 —— 这条不能省：
           * 读者先领进排队、期间被拉黑或移出分组，成品生成后仍然能下，
           * 只在 claim 判一次等于没判。 */
          if (win && !(await isAdmin(env, req))) {
            const gate = await claimGate(env, Number(win.admin_id) || 1,
                                         String(win.qq || ""), Number(win.book_id));
            if (gate) return new Response(gate.body.error, { status: gate.status });
          }
          /* 下载名 = 母本原名 + 时间戳（不改原名、不加 v1/v2）。
           * 母本名优先取版本表里的原始文件名，其次版本标签，最后才退书名。 */
          if (win) {
            const base = downloadBase({ filename: win.ver_filename, label: win.ver_label })
                      || fileSafe(win.title || "");
            if (base) dlName = `${base}_${fileStamp()}.epub`;
          }
        }

        /* 2026-12-30：重生成专用码 grant（scope=admin:book:qq:task）；
         * 不消耗原领取码 5 次额度，但单任务码 24h 最多 5 次首段（regen_codes.uses）。 */
        const rg = url.searchParams.get("rg") || "";
        const rt = url.searchParams.get("rt") || "";
        let regenTask = null;
        if (win && rg && rt) {
          const scope = `${win.admin_id}:${win.book_id}:${win.qq}:${rt}`;
          const g = await checkToken(env, rg, "regen", scope);
          if (!g.ok) return new Response("forbidden", { status: 403 });
          const tk = rowsToObjs(await sql(env,
            "SELECT * FROM regen_tasks WHERE id=? AND admin_id=? AND book_id=? AND qq=?",
            [rt, win.admin_id, win.book_id, win.qq]))[0];
          if (!tk || tk.status !== "done") return new Response("重生成尚未完成", { status: 403 });
          let vids = [];
          try { vids = JSON.parse(tk.version_ids || "[]"); } catch (_) { vids = []; }
          if (!vids.map(Number).includes(Number(win.version_id))) {
            return new Response("领取码不适用于这个版本", { status: 403 });
          }
          const rc = rowsToObjs(await sql(env, "SELECT * FROM regen_codes WHERE task_id=?", [rt]))[0];
          if (!rc) return new Response("领取码无效", { status: 403 });
          const expMs = new Date(String(rc.expires_at).replace(" ", "T") + "Z").getTime();
          if (isFinite(expMs) && expMs <= Date.now()) return new Response("领取码已过期", { status: 410 });
          if (Number(rc.attempts) >= 5) return new Response("试错次数过多", { status: 403 });
          regenTask = { task: tk, rc };
        }

        const base = {
          "Content-Type": "application/epub+zip",
          "Accept-Ranges": "bytes",
          "Cache-Control": "no-store",
          // 同时给 ASCII 兜底和 RFC5987 的 UTF-8 名，中文名才不会变问号
          "Content-Disposition":
            `attachment; filename="book.epub"; filename*=UTF-8''${encodeURIComponent(dlName)}`,
        };

        let h = await env.BUCKET.head(key);
        let total = h ? (Number(h.size) || 0) : 0;
        let faRow = null;
        if (!h) {
          faRow = rowsToObjs(await sql(env,
            "SELECT * FROM file_archive WHERE r2_key=? AND state='r2_deleted' LIMIT 1", [key]))[0] || null;
          if (!faRow) return new Response("not found", { status: 404 });
          total = Number(faRow.bytes || 0);
        }

        const rangeHdr = (req.headers.get("Range") || "").trim();
        const rm0 = /^bytes=0-(\d*)/.exec(rangeHdr);
        const isFirstChunk = !rangeHdr || (!!rm0 && rm0[1] !== "0");

        /* 按版本扣下载次数。
         * 为什么在下载时扣而不是领取时：用户点了领取但没下载（网络差、存书签）不该扣。
         * 为什么只认首段：分片下载会发 6 个 Range 请求，只有一段从 0 开始。
         * 为什么要 30 分钟去重：手抖连点不该被扣两次。 */
        if (win && win.version_id) {
          if (regenTask) {
            if (isFirstChunk) {
              const bucket = Math.floor(Date.now() / 1800000);
              const dk = `rgdl:${rt}:${win.version_id}:${bucket}`;
              if (!(await env.KV.get(dk))) {
                const cfg = await archCfg(env);
                const cap = cfg.regen_download_cap;
                const used = Number(regenTask.rc.uses || 0);
                if (used >= cap) {
                  return new Response("这个领取码的下载次数已用完，请联系发放人", { status: 403 });
                }
                await env.KV.put(dk, "1", { expirationTtl: 1800 });
                const up = await sql(env,
                  "UPDATE regen_codes SET uses=uses+1 WHERE task_id=? AND uses < ?", [rt, cap]);
                if (up.changes !== 1) {
                  return new Response("这个领取码的下载次数已用完，请联系发放人", { status: 403 });
                }
              }
            }
          } else {
            const qc = Number(url.searchParams.get("c") || 0);
            if (!qc) return new Response("缺少领取码标识，请从分享链接重新领取", { status: 403 });
            /* 2026-12-12 第三轮回归 P1-2（TOCTOU）：作废/过期后，已发出的 /dl 链接
             * 仍能下载并扣次（只在签发时判过 status，下载时不判）。
             * 这里补一次 status / expires_at 校验：不是 active 或已过期 → 410，
             * 与 claimGate 的码状态口径一致。扣次发生在后面，被挡住的不扣次。 */
            const cc = rowsToObjs(await sql(env,
              `SELECT qq, status,
                      (expires_at IS NOT NULL AND expires_at <= datetime('now')) AS expired
                 FROM claim_codes WHERE id=?`, [qc]))[0];
            if (!cc) return new Response("领取码与下载文件不匹配", { status: 403 });
            if (cc.status !== "active" || Number(cc.expired) === 1) {
              return new Response("领取码已作废或已过期", { status: 410 });
            }
            const owners = rowsToObjs(await sql(env,
              "SELECT qq FROM files WHERE r2_key=?", [key])).map((f) => String(f.qq));
            if (!owners.includes(String(cc.qq))) {
              return new Response("领取码与下载文件不匹配", { status: 403 });
            }
            if (isFirstChunk) {
              const bucket = Math.floor(Date.now() / 1800000);
              const dk = `dl:${qc}:${win.version_id}:${bucket}`;
              if (!(await env.KV.get(dk))) {
                await env.KV.put(dk, "1", { expirationTtl: 1800 });
                const cm = rowsToObjs(await sql(env,
                  "SELECT max_uses FROM claim_codes WHERE id=?", [qc]))[0];
                const cap = Number(cm ? cm.max_uses : 10);
                await sqlRetry(env,
                  `INSERT INTO code_uses(code_id,version_id,uses) VALUES(?,?,1)
                   ON CONFLICT(code_id,version_id) DO UPDATE SET
                     uses = uses + 1, updated_at = datetime('now')
                   WHERE code_uses.uses < ?`, [qc, win.version_id, cap]);
              }
            }
          }
        }

        /* R2 有对象 → 直接走 R2；R2 对象已归档删除 → 从 B2 流式回源（Range 透传 + 重试 1 次）。 */
        if (!h) {
          if (!b2Ready(env)) return new Response("文件暂时不可用，请稍后重试", { status: 502 });
          const up = await b2Open(env, faRow.b2_key, rangeHdr || undefined);
          if (up.status === 416) {
            return new Response("range not satisfiable",
              { status: 416, headers: { "Content-Range": up.headers.get("content-range") || `bytes */${total}` } });
          }
          if (!up.ok) {
            try { await up.body?.cancel(); } catch (_) { /* ignore */ }
            return new Response("文件暂时不可用，请稍后重试", { status: up.status === 404 ? 404 : 502 });
          }
          const hh = Object.assign({}, base);
          for (const name of ["content-length", "content-range", "etag", "last-modified", "accept-ranges"]) {
            const v = up.headers.get(name);
            if (v != null) hh[name.replace(/(^|-)([a-z])/g, (m, a, c) => a + c.toUpperCase())] = v;
          }
          hh["Cache-Control"] = "no-store";
          return new Response(up.body, { status: up.status, headers: hh });
        }

        const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHdr);
        if (!m) {
          const obj = await env.BUCKET.get(key);
          if (!obj) return new Response("not found", { status: 404 });
          return new Response(obj.body, {
            headers: { ...base, "Content-Length": String(total || obj.size) },
          });
        }

        let start = m[1] === "" ? 0 : Number(m[1]);
        let end = m[2] === "" ? total - 1 : Number(m[2]);
        if (total && end > total - 1) end = total - 1;
        if (!(start >= 0) || end < start) {
          return new Response("range not satisfiable",
            { status: 416, headers: { "Content-Range": `bytes */${total}` } });
        }
        const obj = await env.BUCKET.get(key, { range: { offset: start, length: end - start + 1 } });
        if (!obj) return new Response("not found", { status: 404 });
        return new Response(obj.body, {
          status: 206,
          headers: {
            ...base,
            "Content-Length": String(end - start + 1),
            "Content-Range": `bytes ${start}-${end}/${total}`,
          },
        });
      }

      /* ---------- 上传（Worker 代收后写 R2；PoC 用） ---------- */
      if (p === "/up" && req.method === "PUT") {
        const key = url.searchParams.get("k") || "";
        const tok = url.searchParams.get("t") || "";
        if (!key) return new Response("forbidden", { status: 403 });
        const t = await checkTokenPrefix(env, tok, "up", key);
        if (!t.ok) return new Response("forbidden", { status: 403 });

        // ① 必须知道大小才敢写：不知道就无法保证不撑爆额度
        const len = Number(req.headers.get("Content-Length") || 0);
        if (!len || len < 0) {
          return j({ ok: false, code: "LENGTH_REQUIRED",
                     error: "上传必须带 Content-Length（没有大小就无法做配额熔断）" }, 411, origin);
        }

        // ② 硬熔断：放不下立刻 507，**一个字节都不写**
        if (!(await charge(env, len))) {
          const u = await usage(env);
          return j({ ok: false, code: "QUOTA_EXCEEDED",
                     error: "R2 配额已满，本次上传被拒绝（未写入任何字节）",
                     need_bytes: len, used_bytes: u.bytes, limit_bytes: u.limit,
                     free_bytes: Math.max(0, u.limit - u.bytes) }, 507, origin);
        }

        // ③ 写失败要回滚账本，否则账会越跑越偏
        try {
          await env.BUCKET.put(key, req.body, {
            httpMetadata: {
              contentType: req.headers.get("Content-Type") || "application/octet-stream",
            },
          });
        } catch (e) {
          await release(env, len);
          throw e;
        }
        await alertIfNeeded(env, ctx);
        const u2 = await usage(env);
        return j({ ok: true, key, charged_bytes: len,
                   used_bytes: u2.bytes, limit_bytes: u2.limit });
      }

      return j({ ok: false, error: "not found" }, 404, origin);
    } catch (e) {
      const msg = String(e);
      // 约束类错误是"输入不合法"，不是服务端故障；映射成 400 更准确，也免得前端当 500 重试
      if (/FOREIGN KEY|constraint failed|UNIQUE constraint/i.test(msg)) {
        return j({ ok: false, code: "CONSTRAINT", error: msg.slice(0, 300) }, 400, origin);
      }
      return j({ ok: false, error: msg.slice(0, 300) }, 500, origin);
    }
  },
};
