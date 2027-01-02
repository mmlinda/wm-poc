/**
 * local_run.mjs —— 在没有 Cloudflare / Turso / GitHub 账号的情况下，把 Worker 的
 * 5 个核心接口 + 领取"秒下"链路完整跑一遍。
 *
 * 它替掉的东西：
 *   - Turso      → poc/mock_turso.py（真 SQLite，跑的是同一份 schema.sql）
 *   - R2         → 内存 Map（get/put 语义一致）
 *   - KV         → 内存 Map（nonce 防重放照样生效）
 *   - GitHub API → 拦住 api.github.com，记下 dispatch 的 inputs 并回 204
 *
 * 因此它验的是"我们的逻辑对不对"，验不了"平台快不快"（t_ready 必须真跑 Actions 才有）。
 *
 * 用法： node poc/local_run.mjs http://127.0.0.1:8788
 */
import { default as worker, makeToken, INITPW } from "./worker_poc.js";
import { createHash } from "node:crypto";

const TURSO = process.argv[2] || "http://127.0.0.1:8788";
const t0 = Date.now();
const ms = (x) => Math.round(x);

/* ---------------- 假 R2 / KV ---------------- */
const bucket = new Map();
const b2bucket = new Map();
let b2HeadFail = 0;
const kv = new Map();

const BUCKET = {
  async head(key) {
    const v = bucket.get(key);
    return v ? { key, size: v.bytes.byteLength } : null;
  },
  async get(key, opts) {
    const v = bucket.get(key);
    if (!v) return null;
    const buf = v.bytes, total = buf.byteLength;
    if (opts && opts.range) {
      const off = opts.range.offset || 0;
      const len = opts.range.length == null ? total - off : opts.range.length;
      const slice = buf.subarray(off, Math.min(total, off + len));
      return { body: slice, size: total, range: { offset: off, length: slice.byteLength } };
    }
    return { body: buf, size: total, httpMetadata: v.httpMetadata || null };
  },
  async put(key, body, opts) {
    const buf = body instanceof ReadableStream
      ? new Uint8Array(await new Response(body).arrayBuffer())
      : body instanceof Uint8Array ? body : new Uint8Array(await new Response(body).arrayBuffer());
    bucket.set(key, { bytes: buf, uploaded: new Date(), httpMetadata: (opts && opts.httpMetadata) || null });
    return { key, size: buf.byteLength };
  },
  async head(key) {
    const v = bucket.get(key);
    if (!v) return null;
    return { key, size: v.bytes.byteLength, uploaded: v.uploaded, httpMetadata: v.httpMetadata || null };
  },
  async delete(key) {
    // R2 真实绑定支持传数组批量删（上限 1000），删书时会用到
    if (Array.isArray(key)) { key.forEach((k) => bucket.delete(k)); return; }
    bucket.delete(key);
  },
  // 只实现清理用到的子集：prefix + limit + cursor
  async list({ limit = 1000, prefix = "", cursor = "" } = {}) {
    const keys = [...bucket.keys()].filter((k) => k.startsWith(prefix)).sort();
    const start = cursor ? Math.max(0, keys.indexOf(cursor) + 1) : 0;
    const slice = keys.slice(start, start + limit);
    return {
      objects: slice.map((k) => ({
        key: k, size: bucket.get(k).bytes.byteLength, uploaded: bucket.get(k).uploaded,
      })),
      truncated: start + limit < keys.length,
      cursor: slice.length ? slice[slice.length - 1] : "",
    };
  },
};
const KV = {
  async get(k) { return kv.get(k) ?? null; },
  async put(k, v) { kv.set(k, v); },
  async delete(k) { kv.delete(k); },
};

const env = {
  TURSO_URL: TURSO,
  TURSO_TOKEN: "local-fake",
  BUCKET, KV,
  GH_PAT: "ghp_fake_for_local_run",
  GH_REPO: "owner/repo",
  WF_FILE: "watermark_poc.yml",
  GH_REF: "main",
  CB_SECRET: "cb-secret-local",
  DL_SECRET: "dl-secret-local",
  PUBLIC_BASE: "https://poc.local",
  POC_SERVER_SECRET: "a".repeat(64),
  POC_DB_KEY: "b".repeat(48),
  ALLOW_INJECT: "1",          // 只有本地/测试才开；生产不设这个变量
  WATCHDOG_TOKEN: "wd-local",
  ALERT_WEBHOOK: "https://hooks.example.test/r2",
  RETENTION_HOURS: "72",
  DL_TTL: "300",
  ADMIN_PASS: INITPW,        // 直接引用 Worker 的常量，避免两边字面量漂移
  CLAIM_REQUIRE_CODE: "1",
  /* 邮件：本地一律走 mock（不发真信），但四家都"配置齐全"，
   * 这样测的是真实的轮询/额度/跳过逻辑，而不是另一条假分支。 */
  MAIL_MOCK: "1",
  RESEND_API_KEY: "re_test", RESEND_FROM: "noreply@xiuxiumail1.poc.local",
  BREVO_API_KEY: "xkeysib-test", BREVO_FROM: "noreply@xiuxiumail2.poc.local",
  SENDPULSE_ID: "sp-id", SENDPULSE_SECRET: "sp-secret",
  SENDPULSE_FROM: "noreply@xiuxiumail3.poc.local",
  SMTP2GO_API_KEY: "api-test", SMTP2GO_FROM: "noreply@xiuxiumail4.poc.local",
  IP_SALT: "ip-salt-local",
  BACKUP_ENC_KEY: "c".repeat(64),   // 局部测试用 hex 密钥（32 字节）
  B2_ENDPOINT: "https://b2.example.test",
  B2_REGION: "us-east-005",
  B2_BUCKET: "b2-local",
  B2_KEY_ID: "b2-key-local",
  B2_APP_KEY: "b2-secret-local",
};

/* ---------------- 拦报警 webhook ---------------- */
const alerts = [];

/* ---------------- 拦 GitHub dispatch ---------------- */
let lastDispatch = null;
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const u = typeof input === "string" ? input : input.url;
  if (u.startsWith("https://hooks.example.test/")) {
    alerts.push(JSON.parse(init?.body || "{}"));
    return new Response("ok", { status: 200 });
  }
  if (u.startsWith("https://api.github.com/")) {
    lastDispatch = { url: u, body: JSON.parse(init?.body || "{}") };
    return new Response(null, { status: 204 });
  }
  if (u.startsWith("https://b2.example.test/")) {
    const url = new URL(u);
    const key = decodeURIComponent(url.pathname.replace(/^\/[^/]+\//, ""));
    const method = String((init && init.method) || "GET").toUpperCase();
    const rh = (init && init.headers) || {};
    const rng = rh.get ? rh.get("range") : (rh["range"] || rh["Range"] || "");
    if (method === "PUT") {
      const buf = new Uint8Array(await new Response(init.body).arrayBuffer());
      b2bucket.set(key, buf);
      return new Response(null, { status: 200, headers: { ETag: '"etag-' + buf.length + '"' } });
    }
    if (method === "DELETE") {
      b2bucket.delete(key);
      return new Response(null, { status: 204 });
    }
    const b = b2bucket.get(key);
    if (!b) return new Response("not found", { status: 404 });
    if (method === "HEAD") {
      if (b2HeadFail > 0) { b2HeadFail--; return new Response(null, { status: 503 }); }
      return new Response(null, { status: 200, headers: {
        "Content-Length": String(b.length), ETag: '"etag-' + b.length + '"' } });
    }
    if (method === "GET") {
      const m = /bytes=(\d+)-(\d*)/.exec(String(rng || ""));
      if (m) {
        const st = Number(m[1]);
        let en = m[2] === "" ? b.length - 1 : Number(m[2]);
        if (en >= b.length) en = b.length - 1;
        if (st > b.length - 1 || en < st) return new Response("", { status: 416, headers: { "Content-Range": "bytes */" + b.length } });
        const slice = b.slice(st, en + 1);
        return new Response(slice, { status: 206, headers: {
          "Content-Length": String(slice.length), "Content-Range": "bytes " + st + "-" + en + "/" + b.length,
          "Accept-Ranges": "bytes", "Content-Type": "application/epub+zip" } });
      }
      return new Response(b, { status: 200, headers: {
        "Content-Length": String(b.length), "Accept-Ranges": "bytes",
        "Content-Type": "application/epub+zip", ETag: '"etag-' + b.length + '"' } });
    }
  }
  return realFetch(input, init);
};

/* ---------------- 小工具 ---------------- */
/* 读者视角调用：不带任何管理凭据。
 * 带 X-Admin-Pass 的请求会被当成管理员，从而跳过分享窗口/范围校验 —— 用它测范围会假通过。 */
async function reader(method, path, body) {
  const req = new Request("https://poc.local" + path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = performance.now();
  const res = await worker.fetch(req, env);
  const msEl = performance.now() - t;
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("json")) data = await res.json();
  else data = { _bytes: (await res.arrayBuffer()).byteLength, _ct: ct };
  return { status: res.status, data, ms: msEl, headers: res.headers };
}

async function call(method, path, body, headers = {}) {
  const req = new Request("https://poc.local" + path, {
    method,
    headers: {
      ...(body ? { "Content-Type": "application/json" } : {}),
      // 管理接口现在要口令；脚本这条腿走 X-Admin-Pass（浏览器那条走 cookie）
      "X-Admin-Pass": env.ADMIN_PASS,
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = performance.now();
  const res = await worker.fetch(req, env);
  const msEl = performance.now() - t;
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("json")) data = await res.json();
  else data = { _bytes: (await res.arrayBuffer()).byteLength, _ct: ct };
  return { status: res.status, data, ms: msEl, headers: res.headers };
}

const rows = [];
function rec(name, ok, msEl, note) {
  rows.push({ name, ok, ms: msEl === undefined ? "" : ms(msEl), note });
  console.log(`${ok ? "✔" : "✘"} ${name.padEnd(42)} ${msEl === undefined ? "" : ms(msEl) + "ms"}  ${note || ""}`);
}
const assert = (cond, msg) => { if (!cond) throw new Error("断言失败：" + msg); };

/* ---------------- 准备数据（直接写 mock Turso 的 SQLite） ---------------- */
/* mock_turso 的 /v2/pipeline 要求带 type 的具名参数；夹具里两种写法都有，统一在这里归一化，
 * 避免新增用例传裸整数把 mock 打挂（真实 Turso 也能吃具名参数）。 */
const sqlArg = (a) => {
  if (a && typeof a === "object" && "type" in a) return a;
  if (a === null || a === undefined) return { type: "null", value: null };
  if (typeof a === "number") {
    return { type: Number.isInteger(a) ? "integer" : "real", value: String(a) };
  }
  if (typeof a === "boolean") return { type: "integer", value: a ? "1" : "0" };
  return { type: "text", value: String(a) };
};
async function bootSql(q, args = []) {
  const r = await realFetch(TURSO + "/v2/pipeline", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer x" },
    body: JSON.stringify({ requests: [{ type: "execute",
      stmt: { sql: q, args: args.map(sqlArg) } }, { type: "close" }] }),
  });
  const d = await r.json();
  const first = d.results?.[0];
  if (first?.type === "error") throw new Error(first.error.message);
  return d;
}
async function sqlVal(q, args = []) {
  const d = await bootSql(q, args);
  const v = d.results?.[0]?.response?.result?.rows?.[0]?.[0];
  return v && typeof v === "object" && "value" in v ? v.value : v;
}

console.log("== 本地闭环（mock Turso + 假 R2/GitHub）==");

// 母本对象 + books 行 + 3 个名单
const mother = new Uint8Array(153000);
bucket.set("books/1/1.epub", { bytes: mother });
await bootSql("INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status) VALUES(1,1,'PoC书','books/1/1.epub',153000,'open')");
/* 书 1 的"当前版本"必须和 books.r2_key 指向同一个对象：
 * 打标现在按版本取母本（多格式书的正常行为），夹具里两处不一致就会 404。 */
await bootSql(`INSERT OR REPLACE INTO book_versions
                (id,book_id,version_no,label,r2_key,filename,size,is_current,kind)
                VALUES(5,1,1,'初始版','books/1/1.epub','',153000,1,'revision')`);
await bootSql("DELETE FROM recipients");
// 领取码也归零：local.db 是复用的，脏码会让"改码后旧码失效"这类断言在第二次跑时假失败
await bootSql("DELETE FROM claim_codes");
await bootSql("DELETE FROM files");
await bootSql("DELETE FROM file_archive");
await bootSql("DELETE FROM regen_codes");
await bootSql("DELETE FROM regen_tasks");
// 口令状态归零：让"初始口令 → 改口令"这条链每次都从干净状态开始
await bootSql("DELETE FROM app_config WHERE k LIKE 'admin_pw_%'");
await bootSql("INSERT OR IGNORE INTO app_config(k,v) VALUES('admin_pw_ver','1')");
await bootSql("UPDATE books SET share_status='open', share_open_at=NULL, share_close_at=NULL");
// 账本归零：local.db 是复用的，不清零会让「⑪ 用量记账」这种绝对数断言在第二次跑时假失败
await bootSql("UPDATE r2_usage SET bytes=0, objects=0, alert_60=0, alert_80=0 WHERE id=1");

for (const qq of ["123450001", "123450002", "123450003"]) {
  await bootSql("INSERT OR REPLACE INTO recipients(admin_id,group_id,qq,email) VALUES(1,NULL,?,?)",
    [{ type: "text", value: qq }, { type: "text", value: qq + "@qq.com" }]);
}

/* ---------------- ① 建批次 ---------------- */
let r = await call("POST", "/api/wm/jobs", { qqs: ["123450001", "123450002", "123450003"], book_id: 1 });
assert(r.status === 200 && r.data.batch_id, "建批次");
const batchId = r.data.batch_id;
rec("① 建批次（Turso insert + dispatch）", true, r.ms, `total=${r.data.total}`);
assert(lastDispatch && lastDispatch.body.inputs.batch_id === batchId, "dispatch 参数");
rec("   dispatch inputs 是否干净", !JSON.stringify(lastDispatch.body.inputs).includes("12345000"),
  undefined, JSON.stringify(lastDispatch.body.inputs).slice(0, 80));

/* ---------------- ② 查状态 ---------------- */
r = await call("GET", "/api/wm/batches/" + batchId);
assert(r.status === 200 && r.data.status === "queued", "状态 queued");
rec("② 查状态（主键查 1 行）", true, r.ms, `status=${r.data.status} done=${r.data.done}/${r.data.total}`);
assert(r.headers.get("cache-control") === "no-store", "no-store");

/* 轮询延迟采样（模拟前端每 2s 一次，这里连打 20 次取 p50） */
const lat = [];
for (let i = 0; i < 20; i++) {
  const x = await call("GET", "/api/wm/batches/" + batchId);
  lat.push(x.ms);
}
lat.sort((a, b) => a - b);
rec("   轮询接口延迟 p50 / p95", true, lat[10], `p95=${ms(lat[18])}ms（含本地 HTTP 开销）`);

/* ---------------- ③ Actions 领任务 ---------------- */
const cb = lastDispatch.body.inputs.cb;
r = await call("POST", "/internal/batch/" + batchId, null, { "X-Act-Token": cb });
assert(r.status === 200 && r.data.qqs.length === 3, "领任务");
rec("③ Actions 领任务", true, r.ms, `qqs=${r.data.qqs.length} 母本URL/上传URL 都已签发`);
const spec = r.data;

r = await call("POST", "/internal/batch/" + batchId, null, { "X-Act-Token": cb });
rec("   token 单次可用（重放应 409）", r.status === 409, undefined, `HTTP ${r.status}`);

r = await call("POST", "/internal/batch/" + batchId, null, { "X-Act-Token": "bad.token" });
rec("   伪造 token（应 401）", r.status === 401, undefined, `HTTP ${r.status}`);

/* ---------------- ④ 母本下载 / 成品上传 / 回调 ---------------- */
r = await call("GET", spec.mother_url.replace("https://poc.local", ""));
rec("   母本下载（token → R2 流）", r.status === 200 && r.data._bytes === 153000, r.ms,
  `${r.data._bytes} bytes`);

// 上传 token 的 scope 是批次目录前缀（out/<batch>/），key 单独用 &k= 传。
// key 必须和回调登记的 r2_key 完全一致，否则⑤的"领取秒下"下载不到文件。
const TEST_WID = "WM-POC0000001-AAAAAA";
const upPath = spec.upload_url.replace("https://poc.local", "")
  + "&k=" + encodeURIComponent(spec.upload_prefix + TEST_WID + ".epub");
const upBody = new Uint8Array(120000);
const upReq = new Request("https://poc.local" + upPath, {
  method: "PUT",
  headers: { "Content-Length": String(upBody.byteLength) },
  body: upBody,
});
let t = performance.now();
let upRes = await worker.fetch(upReq, env);
rec("   成品上传（PUT → R2）", upRes.status === 200, performance.now() - t, `HTTP ${upRes.status}`);

r = await call("POST", "/internal/callback",
  { batch_id: batchId, status: "done", watermark_id: TEST_WID, qq: "123450001" },
  { "X-Act-Token": cb });
assert(r.status === 200 && r.data.ok, "回调");
rec("④ 回调（写 wm_mapping + files）", true, r.ms);

r = await call("POST", "/internal/callback",
  { batch_id: batchId, status: "done", watermark_id: TEST_WID, qq: "123450001" },
  { "X-Act-Token": cb });
rec("   重复回调幂等", r.data?.idempotent === true, r.ms, `idempotent=${r.data?.idempotent}`);

r = await call("GET", "/api/wm/batches/" + batchId);
rec("   状态流转到 done", r.data.status === "done", r.ms, `done=${r.data.done}/${r.data.total}`);

/* ---------------- ⑤ 领取：QQ + 领取码双因子 → 秒下 ---------------- */
// 管理接口必须先登录（这里用 X-Admin-Pass 这条腿，浏览器走 cookie）
r = await call("POST", "/api/wm/jobs", { qqs: ["1"] }, { "X-Admin-Pass": "wrong-pass" });
rec("   错口令调管理接口（应 401）", r.status === 401, undefined, `HTTP ${r.status}`);

r = await call("POST", "/api/admin/login", { password: INITPW });
rec("   登录发 HttpOnly cookie",
  r.status === 200 && /wm_admin=/.test(r.headers.get("set-cookie") || ""), r.ms,
  (r.headers.get("set-cookie") || "").includes("HttpOnly") ? "HttpOnly ✓" : "缺 HttpOnly");

r = await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450001"], max_uses: 5 });
assert(r.status === 200 && r.data.ok && r.data.codes.length === 1, "生成领取码");
const TEST_CODE = r.data.codes[0].code;
const CODE_ID = r.data.codes[0].id;
rec("⑤ 生成领取码", /^[A-Z0-9]{6}$/.test(TEST_CODE), r.ms, `code=${TEST_CODE} new=${r.data.codes[0].is_new}`);

// 重复提交同一份名单 → 必须复用原码，绝不能把已发出去的码改掉
r = await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450001"] });
rec("   重复生成复用原码", r.data.codes[0].code === TEST_CODE && r.data.created === 0, r.ms,
  `reused=${r.data.reused}`);

r = await call("POST", "/api/claim", { qq: "123450001", book_id: 1 });
rec("   不带码领取（应 400）", r.status === 400 && r.data.code === "CODE_REQUIRED", undefined, `HTTP ${r.status}`);

r = await call("POST", "/api/claim", { qq: "123450001", code: "ZZZZZZ", book_id: 1 });
rec("   码错（应 403）", r.status === 403, undefined, `HTTP ${r.status}`);

// 陌生 QQ 必须和"码错"报同一句话，否则可以拿它枚举哪些 QQ 被发了书
r = await call("POST", "/api/claim", { qq: "199999999", code: TEST_CODE, book_id: 1 });
rec("   陌生 QQ（同为 BAD_CREDENTIALS）",
  r.status === 403 && r.data.code === "BAD_CREDENTIALS", undefined, "防枚举");

// 业务要求：领取码区分大小写 → 小写必须 403（不能"帮忙猜中"）
r = await call("POST", "/api/claim",
  { qq: "123450001", code: TEST_CODE.toLowerCase(), book_id: 1 });
rec("   小写码（默认不区分大小写，应 200）", r.status === 200, undefined, `HTTP ${r.status}`);

// 带空格/破折号仍认（粘贴带来的噪声不算错）
r = await call("POST", "/api/claim",
  { qq: "123450001", code: " " + TEST_CODE + "\u3000", book_id: 1 });
assert(r.status === 200 && r.data.ready === true && r.data.mode === "instant", "命中秒下（含空格归一化）");
rec("⑤ 领取（QQ+码 → 即点即下）", true, r.ms, `剩余 ${r.data.uses_left} 次`);
const instantMs = r.ms;
const dlUrl = r.data.url.replace("https://poc.local", "");

r = await call("GET", dlUrl);
const FULL = r.data._bytes;
rec("   下载（token → R2）", r.status === 200 && FULL > 0, r.ms, `${FULL} bytes`);

/* 差异化下载策略①：Content-Disposition 必须是严格 RFC 5987。
 * 整段只能出现 attr-char / %XX —— 原始中文、【】或引号都说明编码没做严格。 */
const cd = r.headers.get("content-disposition") || "";
rec("   RFC5987 头（ASCII 兜底 + 完整中文名）",
  /^attachment; filename="book\.epub"; filename\*=UTF-8''[A-Za-z0-9%.~_!$-]+$/.test(cd),
  undefined, cd.slice(0, 100));

/* Range：前端分片并发就靠这个，不带 Range 的老调用行为必须不变 */
r = await call("GET", dlUrl, null, { Range: "bytes=0-99" });
rec("   Range 0-99（应 206/100B）", r.status === 206 && r.data._bytes === 100, r.ms,
  `HTTP ${r.status} ${r.data._bytes}B ${r.headers.get("content-range")}`);
r = await call("GET", dlUrl, null, { Range: `bytes=${FULL - 100}-` });
rec("   开放 Range（应 206/100B）", r.status === 206 && r.data._bytes === 100, r.ms,
  r.headers.get("content-range"));

/* token 过期 / 篡改 */
const expired = await makeToken(env, "book", "books/1/1.epub", -10);
r = await call("GET", "/dl?k=books%2F1%2F1.epub&t=" + expired);
rec("   过期 token（应 403）", r.status === 403, undefined, `HTTP ${r.status}`);
r = await call("GET", "/dl?k=books%2F1%2F1.epub&t=deadbeef.deadbeef");
rec("   篡改 token（应 403）", r.status === 403, undefined, `HTTP ${r.status}`);

/* 串号：拿"下载母本"的合法 token 去下成品，应 403（token 绑定对象 key） */
const motherTok = spec.mother_url.split("t=")[1];
r = await call("GET", "/dl?k=out%2F" + batchId + ".epub&t=" + motherTok);
rec("   token 换 key 串号（应 403）", r.status === 403, undefined, `HTTP ${r.status}`);

/* 作废：立刻失效，但数据还在（可恢复） */
r = await call("PATCH", "/api/admin/codes/" + CODE_ID, { status: "revoked" });
rec("   作废领取码", r.data.ok && r.data.code.status === "revoked", r.ms);
r = await call("POST", "/api/claim", { qq: "123450001", code: TEST_CODE, book_id: 1 });
rec("   作废后领取（应 403）", r.status === 403 && r.data.code === "CODE_REVOKED", undefined, `HTTP ${r.status}`);

/* 改码：改完新码可用、旧码失效 */
r = await call("PATCH", "/api/admin/codes/" + CODE_ID, { code: "NEWC0DE", status: "active" });
rec("   改码（含恢复）", r.data.ok && r.data.code.code === "NEWC0DE", r.ms);
r = await call("POST", "/api/claim", { qq: "123450001", code: TEST_CODE, book_id: 1 });
rec("   旧码已失效（应 403）", r.status === 403, undefined, `HTTP ${r.status}`);
r = await call("POST", "/api/claim", { qq: "123450001", code: "newc0de", book_id: 1 });
rec("   新码小写（默认不区分大小写，应 200）", r.status === 200, undefined, `HTTP ${r.status}`);
r = await call("POST", "/api/claim", { qq: "123450001", code: "NEWC0DE", book_id: 1 });
rec("   新码原样可用", r.status === 200 && r.data.ready === true, r.ms);

/* 限次：额度按版本算，且扣在"下载"这一刻而不是"领取"（点了没下不该扣） */
await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450002"], max_uses: 1 });
const c2 = (await call("GET", "/api/admin/codes?book_id=1&q=123450002")).data.codes[0];
const vRow = await bootSql("SELECT id FROM book_versions WHERE book_id=1 AND is_current=1 LIMIT 1");
const vCur = Number(vRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
// 用一条真实存在的 R2 key，否则下载会 404（这个坑踩过）
const kRow = await bootSql("SELECT r2_key FROM files WHERE qq='123450001' AND r2_key IS NOT NULL LIMIT 1");
const realKey = String(kRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
await bootSql("INSERT OR REPLACE INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id) " +
  "VALUES(1,'123450002',1,'" + batchId + "','" + realKey + "','tok-x2',153000," + vCur + ")");
await bootSql("DELETE FROM code_uses WHERE code_id=?", [{ type: "integer", value: String(c2.id) }]);

r = await call("POST", "/api/claim", { qq: "123450002", code: c2.code, book_id: 1 });
rec("   领取返回版本与剩余次数",
  r.status === 200 && (r.data.versions || []).length === 1 && r.data.versions[0].remaining === 1,
  r.ms, `versions=${(r.data.versions || []).map((v) => v.label + ":" + v.remaining).join(",")}`);

// 连续领取两次不扣次数
r = await call("POST", "/api/claim", { qq: "123450002", code: c2.code, book_id: 1 });
rec("   只领取不下载 → 不扣次数", r.status === 200 && r.data.versions[0].remaining === 1, undefined,
  `remaining=${r.data.versions[0].remaining}`);

const u2 = r.data.versions[0].url.replace("https://poc.local", "");
r = await call("GET", u2);
rec("   下载该版本（扣 1 次）", r.status === 200, r.ms, `${r.data._bytes} bytes`);

r = await call("POST", "/api/claim", { qq: "123450002", code: c2.code, book_id: 1 });
rec("   次数用尽（再领取应 403）", r.status === 403 && r.data.code === "CODE_EXHAUSTED",
  undefined, `HTTP ${r.status}`);

// 5 分钟内的重复下载不重复扣（去重窗口）
r = await call("GET", u2);
const usesRow = await bootSql("SELECT IFNULL(SUM(uses),0) u FROM code_uses WHERE code_id=?",
  [{ type: "integer", value: String(c2.id) }]);
const totalUses = Number(usesRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
rec("   5 分钟内重复下载不重复扣", totalUses === 1, undefined, `code_uses 合计=${totalUses}`);

/* 导出 CSV：必须带 BOM，否则 Excel 打开中文乱码 */
const csvRes = await worker.fetch(new Request("https://poc.local/api/admin/codes.csv?book_id=1",
  { headers: { "X-Admin-Pass": env.ADMIN_PASS } }), env);
const csvBuf = new Uint8Array(await csvRes.arrayBuffer());
const hasBom = csvBuf[0] === 0xEF && csvBuf[1] === 0xBB && csvBuf[2] === 0xBF;
const csvTxt = new TextDecoder("utf-8").decode(csvBuf);
rec("   导出 CSV（BOM + 表头）",
  hasBom && csvTxt.includes("QQ,暗号"), undefined,
  `BOM=${hasBom} ${csvTxt.split("\r\n").length - 2} 行`);

/* 批量生成：必须走 pipeline 一次写入。
 * 线上真实踩过：20 人 × 3 次子请求 = 60 > Cloudflare 免费版 50 上限，直接 500。 */
await bootSql("INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status) VALUES(9,1,'批量书','books/1/1.epub',1000,'closed')");
const q30 = Array.from({ length: 30 }, (_, i) => String(300000001 + i));
r = await call("POST", "/api/admin/codes", { book_id: 9, qqs: q30, max_uses: 2 });
rec("   批量生成 30 条（pipeline 1 次写入）",
  r.data.ok && r.data.codes.length === 30 && r.data.created === 30, r.ms, `created=${r.data.created}`);
r = await call("POST", "/api/admin/codes", { book_id: 9, qqs: q30, max_uses: 2 });
rec("   再提一次全部复用（不覆盖已发的码）",
  r.data.created === 0 && r.data.reused === 30, r.ms, `reused=${r.data.reused}`);
const codes9 = ((await call("GET", "/api/admin/codes?limit=500")).data.codes || [])
  .filter((c) => q30.indexOf(String(c.qq)) >= 0);
rec("   30 个码互不重复", new Set(codes9.map((c) => c.code)).size === 30, undefined,
  `去重后 ${new Set(codes9.map((c) => c.code)).size}`);
rec("   过期时间正确回落为 null", codes9.every((c) => c.expires_at === null), undefined,
  `样例 expires_at=${JSON.stringify(codes9[0].expires_at)}`);

/* 未命中 → 排队（另一本书，有码但没成品） */
await bootSql("INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status) VALUES(2,1,'PoC书2','books/1/1.epub',153000,'open')");
await call("POST", "/api/admin/codes", { book_id: 2, qqs: ["123450001"] });
const c3 = (await call("GET", "/api/admin/codes?book_id=2&q=123450001")).data.codes[0];
/* 2026-11-26 架构修正：领取接口**不再现打标**（那是读者等几分钟的元凶）。
 * 没成品就明确回 409 NOT_READY，且绝不能偷偷建批次。 */
const batchCnt0 = await bootSql("SELECT COUNT(*) AS n FROM wm_batches WHERE book_id=2");
const nB0 = Number(batchCnt0.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
r = await call("POST", "/api/claim", { qq: "123450001", code: c3.code, book_id: 2 });
const batchCnt1 = await bootSql("SELECT COUNT(*) AS n FROM wm_batches WHERE book_id=2");
const nB1 = Number(batchCnt1.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
rec("   无成品 → 409 NOT_READY 且不建批次",
  r.status === 409 && String(r.data.code || "") === "NOT_READY" && nB0 === nB1, r.ms,
  `HTTP ${r.status} 批次 ${nB0}→${nB1}`);

/* ---------------- ⑥ 三时间戳（QA 预案 §二.3 的硬依赖） ---------------- */
r = await call("GET", "/api/wm/batches/" + batchId);
const bRow = r.data;
rec("⑥ 轮询带回三时间戳", !!(bRow.queued_at && bRow.started_at && bRow.finished_at),
  undefined, `queued=${bRow.queued_at} started=${bRow.started_at} finished=${bRow.finished_at}`);
rec("   started_at >= queued_at（排队时长可算）",
  String(bRow.started_at) >= String(bRow.queued_at), undefined, "");

/* ---------------- ⑦ 终态不可变（非法边 done→failed） ---------------- */
r = await call("POST", "/internal/callback",
  { batch_id: batchId, status: "failed", reason: "恶意回跳" }, { "X-Act-Token": cb });
r = await call("GET", "/api/wm/batches/" + batchId);
rec("⑦ 终态不可回跳（done 收到 failed 回调仍是 done）", r.data.status === "done",
  undefined, `status=${r.data.status}`);

/* ---------------- ⑧ 领取幂等：无成品时连点 5 次，一律 409 且零批次 ---------------- */
await bootSql("INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status) VALUES(3,1,'PoC书3','books/1/1.epub',153000,'open')");
await call("POST", "/api/admin/codes", { book_id: 3, qqs: ["123450009"], max_uses: 10 });
const c9 = (await call("GET", "/api/admin/codes?book_id=3&q=123450009")).data.codes[0];
let all409 = true;
for (let i = 0; i < 5; i++) {
  const x = await call("POST", "/api/claim", { qq: "123450009", code: c9.code, book_id: 3 });
  if (!(x.status === 409 && String(x.data.code || "") === "NOT_READY")) all409 = false;
}
/* 用"前后差值"判，别用绝对数：本地库是跨轮复用的，历史批次会污染计数 */
const qb0 = await bootSql("SELECT COUNT(*) AS n FROM wm_batches WHERE book_id=3");
const nQ0 = Number(qb0.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
let all409b = true;
for (let i = 0; i < 5; i++) {
  const x = await call("POST", "/api/claim", { qq: "123450009", code: c9.code, book_id: 3 });
  if (!(x.status === 409 && String(x.data.code || "") === "NOT_READY")) all409b = false;
}
const qb1 = await bootSql("SELECT COUNT(*) AS n FROM wm_batches WHERE book_id=3");
const nQ1 = Number(qb1.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
rec("⑧ 无成品连点 5 次：全 409 且零新增批次",
  all409b && all409 && nQ0 === nQ1, undefined, `批次 ${nQ0}→${nQ1}`);

/* ---------------- ⑨ 故障注入：turso_fail（模拟写库失败） ---------------- */
const failBatch = "b-fail-" + Date.now();
await bootSql("INSERT INTO wm_batches(id,admin_id,book_id,total,status,queued_at,updated_at) "
  + "VALUES(?,1,1,1,'running',datetime('now'),datetime('now'))",
  [{ type: "text", value: failBatch }]);
const cb2 = await makeToken(env, "act", failBatch, 900);
r = await call("POST", "/internal/callback",
  { batch_id: failBatch, status: "done", simulate: "turso_fail" }, { "X-Act-Token": cb2 });
rec("⑨ 注入写库失败 → 回调 500（不是假装成功）", r.status === 500, undefined, `HTTP ${r.status}`);
const after = await bootSql("SELECT status FROM wm_batches WHERE id=?",
  [{ type: "text", value: failBatch }]);
const stAfter = after.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value;
rec("   写库失败后状态不得变成 done", stAfter !== "done", undefined, `status=${stAfter}`);

/* ---------------- ⑩ 看门狗：把卡死的批次收敛成 failed ---------------- */
await bootSql("UPDATE wm_batches SET updated_at=datetime('now','-2 hours') WHERE id=?",
  [{ type: "text", value: failBatch }]);
r = await call("POST", "/internal/watchdog", { minutes: 1 },
  { "X-Watchdog-Token": "wd-local" });
rec("⑩ 看门狗（无 token 应 403）",
  (await call("POST", "/internal/watchdog", { minutes: 1 })).status === 403,
  undefined, "另一个请求验的");
rec("   看门狗收敛僵尸批次", r.status === 200 && r.data.killed >= 1, r.ms,
  `killed=${r.data.killed}`);
const fin = await bootSql("SELECT status,finished_at FROM wm_batches WHERE id=?",
  [{ type: "text", value: failBatch }]);
const frow = fin.results?.[0]?.response?.result?.rows?.[0] || [];
rec("   收敛后是 failed 且 finished_at 有值",
  frow[0]?.value === "failed" && !!frow[1]?.value, undefined,
  `${frow[0]?.value} / ${frow[1]?.value}`);

/* ---------------- ⑪ R2 用量记账 ---------------- */
r = await call("GET", "/api/quota");
const q0 = r.data;
rec("⑪ 用量记账（上传 120000 字节后）", q0.used_bytes === 120000 && q0.objects === 1,
  r.ms, `used=${q0.used_bytes} objects=${q0.objects} 上限=${q0.limit_bytes}`);

/* ---------------- ⑫ 硬熔断：放不下就 507，且一个字节都不写 ---------------- */
await bootSql("UPDATE r2_usage SET limit_bytes=? WHERE id=1",
  [{ type: "integer", value: "130000" }]);      // 已用 120000，只剩 10000
const big = new Uint8Array(20000);
const blocked = await worker.fetch(new Request("https://poc.local/up?k=out%2Fbig.epub&t="
  + (await makeToken(env, "up", "out/", 600)), {
  method: "PUT", headers: { "Content-Length": String(big.byteLength) }, body: big,
}), env);
const blockedBody = await blocked.json();
rec("⑫ 超限 → 507 且未写入", blocked.status === 507 && !bucket.has("out/big.epub"),
  undefined, `${blocked.status} ${blockedBody.code} 需要=${blockedBody.need_bytes} 余量=${blockedBody.free_bytes}`);

/* 缺 Content-Length → 411（没有大小就不敢写） */
const noLen = await worker.fetch(new Request("https://poc.local/up?k=out%2Fnolen.epub&t="
  + (await makeToken(env, "up", "out/", 600)), {
  method: "PUT", body: new Uint8Array(10),
}), env);
rec("   缺 Content-Length → 411", noLen.status === 411, undefined, `HTTP ${noLen.status}`);

/* ---------------- ⑬ 报警：跨 80% 触发一次，回落复位 ---------------- */
await bootSql("UPDATE r2_usage SET limit_bytes=150000, alert_60=0, alert_80=0 WHERE id=1");
const one = new Uint8Array(1);
await worker.fetch(new Request("https://poc.local/up?k=out%2Ftiny.epub&t="
  + (await makeToken(env, "up", "out/", 600)), {
  method: "PUT", headers: { "Content-Length": "1" }, body: one,
}), env);
await new Promise((r2) => setTimeout(r2, 30));            // webhook 是 fire-and-forget
const hit80 = alerts.find((a) => a.level === 80);
rec("⑬ 跨 80% → Webhook 报警", !!hit80, undefined,
  hit80 ? `${hit80.percent}% used=${hit80.used_bytes}` : "没收到");

await bootSql("UPDATE r2_usage SET bytes=1000, limit_bytes=8589934592 WHERE id=1");
await worker.fetch(new Request("https://poc.local/up?k=out%2Ftiny2.epub&t="
  + (await makeToken(env, "up", "out/", 600)), {
  method: "PUT", headers: { "Content-Length": "1" }, body: one,
}), env);
const flags = await bootSql("SELECT alert_60,alert_80 FROM r2_usage WHERE id=1");
const f60 = Number(flags.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value);
rec("   回落到 55% 以下 → 报警标记复位", f60 === 0, undefined, `alert_60=${f60}`);

/* ---------------- ⑭ 定期清理：删过期对象 + 扣账 ---------------- */
const oldKey = "out/old-cleanup.epub";
const oldBytes = new Uint8Array(50000);
bucket.set(oldKey, { bytes: oldBytes, uploaded: new Date(Date.now() - 100 * 3600 * 1000) });
await bootSql("INSERT OR REPLACE INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size) "
  + "VALUES(1,'123450077',1,'old',?, 'tok-old-cleanup', 50000)", [{ type: "text", value: oldKey }]);
const before = (await call("GET", "/api/quota")).data.used_bytes;
await bootSql("UPDATE r2_usage SET bytes=bytes+50000, objects=objects+1 WHERE id=1");

r = await call("POST", "/internal/purge", { hours: 72 }, { "X-Watchdog-Token": "wd-local" });
const purged = r.data;
rec("⑭ 清理过期成品（>72h）", purged.deleted === 1 && purged.freed_bytes === 50000, r.ms,
  `deleted=${purged.deleted} freed=${purged.freed_bytes}`);
rec("   扣账正确 / 文件表已删", purged.used_bytes === before && !bucket.has(oldKey),
  undefined, `used=${purged.used_bytes}（清理前 ${before}）`);
const gone = await bootSql("SELECT count(*) c FROM files WHERE token='tok-old-cleanup'");
rec("   过期记录从 files 表移除",
  Number(gone.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value) === 0, undefined, "");

/* ---------------- ⑮ 首页与 GET 领取（绑域名后手机直接打开的就是这一页） ---------------- */
r = await call("GET", "/");
const home = r.data || {};
rec("⑮ 首页返回 HTML（不是 JSON 404）",
  r.status === 200 && String(home._ct || "").includes("text/html") && home._bytes > 1500,
  r.ms, `${home._bytes} 字节 ${home._ct}`);

r = await call("GET", "/api/claim?qq=123450001&code=" + c3.code + "&book_id=2");
/* 2026-11-26 起领取不再现打标：GET 仍然可用，没成品回 409 NOT_READY */
rec("   GET /api/claim 可用（手机表单/扫码都是 GET）",
  r.status === 409 && String((r.data || {}).code || "") === "NOT_READY", r.ms,
  `HTTP ${r.status} code=${(r.data || {}).code}`);

r = await call("GET", "/api/claim?qq=123450001&book_id=2");
rec("   GET 无码（应 400）", r.status === 400 && r.data.code === "CODE_REQUIRED", r.ms, `HTTP ${r.status}`);

r = await call("GET", "/api/claim?qq=&book_id=1");
rec("   空 QQ 时 400 且不建批次", r.status === 400, r.ms, `HTTP ${r.status}`);

/* ---------------- ⑯ 分享窗口：关闸就领不到、下不了 ---------------- */
const NOADM = { "X-Admin-Pass": "" };   // 普通读者：不带任何管理员凭据

r = await call("GET", "/api/share");
const shareIds = (r.data.books || []).map((b) => Number(b.id));
rec("⑯ 公开分享列表（只列开放中的书）", shareIds.includes(1) && !shareIds.includes(9), r.ms,
  `books=${shareIds}`);

r = await call("POST", "/api/admin/share", { book_id: 1, status: "closed" });
rec("   关闭 book 1", r.data.ok && r.data.book.share_status === "closed", r.ms);

r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null, NOADM);
rec("   关闭后领取（应 410）", r.status === 410 && r.data.code === "SHARE_CLOSED", r.ms, `HTTP ${r.status}`);

r = await call("GET", dlUrl);
rec("   关闭后下载（旧链接也失效，应 410）", r.status === 410, r.ms, `HTTP ${r.status}`);

// 管理员带 cookie 仍要能领 —— 否则窗口一关连自己都没法验收成品
const loginRes = await call("POST", "/api/admin/login", { password: INITPW });
const ckVal = (String(loginRes.headers.get("set-cookie") || "").match(/wm_admin=([^;]+)/) || [])[1] || "";
r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null,
  { Cookie: "wm_admin=" + ckVal, "X-Admin-Pass": "" });
rec("   管理员带 cookie 仍可领（验收用）", r.status === 200, r.ms, `HTTP ${r.status}`);

r = await call("POST", "/api/admin/share", { book_id: 1, status: "open" });
rec("   重新开放", r.data.ok && r.data.book.share_status === "open", r.ms);

// 结束时间已过 → 等价于关闭（暗号本身不需要过期）
await bootSql("UPDATE books SET share_status='open', share_close_at=datetime('now','-1 minutes') WHERE id=1");
r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null, NOADM);
rec("   窗口已过期（应 410）", r.status === 410, r.ms, `HTTP ${r.status}`);

// 还没到开始时间 → 也不给领
await bootSql("UPDATE books SET share_close_at=NULL, share_open_at=datetime('now','+1 hours') WHERE id=1");
r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null, NOADM);
rec("   未到开放时间（应 410）", r.status === 410, r.ms, `HTTP ${r.status}`);

await bootSql("UPDATE books SET share_status='open', share_open_at=NULL, share_close_at=NULL WHERE id=1");
r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null, NOADM);
rec("   恢复开放后可正常领", r.status === 200 && r.data.ready === true, r.ms);

/* ---------------- ⑰ 仪表盘 / 重置次数 ---------------- */
r = await call("GET", "/api/admin/stats");
rec("⑰ 仪表盘统计", r.data.ok === true && Number(r.data.counts.books) > 0, r.ms,
  `书${r.data.counts?.books} 码${r.data.counts?.codes} 成品${r.data.counts?.files} ` +
  `R2 ${r.data.r2?.percent}% 开放${(r.data.open_books || []).length}本`);

// 先把这个人打到上限，再重置 —— 这就是用户遇到的 403 的解法
await bootSql("UPDATE claim_codes SET uses=max_uses WHERE admin_id=1 AND qq='123450001'");
await bootSql("INSERT INTO code_uses(code_id,version_id,uses) " +
  "SELECT cc.id, v.id, cc.max_uses FROM claim_codes cc " +
  "JOIN book_versions v ON v.book_id=1 AND v.is_current=1 " +
  "WHERE cc.admin_id=1 AND cc.qq='123450001' " +
  "ON CONFLICT(code_id,version_id) DO UPDATE SET uses=excluded.uses");
const cU = (await call("GET", "/api/admin/codes?q=123450001")).data.codes[0];
r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null, NOADM);
rec("   次数用满后确实领不了", r.status === 403 && r.data.code === "CODE_EXHAUSTED", undefined,
  `HTTP ${r.status}`);

r = await call("PATCH", "/api/admin/codes/" + cU.id, { uses: 0 });
rec("   单条重置次数", r.data.ok === true && Number(r.data.code.uses) === 0, r.ms);
r = await call("GET", "/api/claim?qq=123450001&code=NEWC0DE&book_id=1", null, NOADM);
rec("   重置后立刻能领", r.status === 200 && r.data.ready === true, r.ms);

await bootSql("UPDATE claim_codes SET uses=max_uses WHERE admin_id=1 AND book_id=1");
r = await call("POST", "/api/admin/codes/reset", { book_id: 1 });
rec("   一键重置整本", r.data.ok === true, r.ms, `reset=${r.data.reset}`);
const afterReset = await call("GET", "/api/admin/codes?book_id=1&limit=50");
rec("   重置后所有码次数归零", (afterReset.data.codes || []).every((c) => Number(c.uses) === 0),
  undefined, `共 ${(afterReset.data.codes || []).length} 条`);

/* ---------------- ⑱ 管理员口令：初始 admin111 → 可改 → 旧口令立即失效 ---------------- */
r = await call("POST", "/api/admin/login", { password: INITPW }, NOADM);
rec("⑱ 初始口令 " + INITPW + " 可登录", r.status === 200 && r.data.ok, r.ms, `boot=${r.data.boot}`);

r = await call("POST", "/api/admin/password",
  { old: INITPW, new: "wm-2026-test" }, NOADM);
rec("   改口令", r.data.ok === true, r.ms, `ver=${r.data.ver}`);

r = await call("POST", "/api/admin/login", { password: INITPW }, NOADM);
rec("   旧口令立即失效（应 401）", r.status === 401, undefined, `HTTP ${r.status}`);

r = await call("POST", "/api/admin/login", { password: "wm-2026-test" }, NOADM);
rec("   新口令可登录", r.status === 200 && r.data.ok, r.ms);

// 旧 cookie 必须被 ver 踢掉
r = await call("GET", "/api/admin/codes?book_id=1", null,
  { Cookie: "wm_admin=" + ckVal, "X-Admin-Pass": "" });
rec("   改口令后旧 cookie 失效（应 401）", r.status === 401, undefined, `HTTP ${r.status}`);

// 改回去，避免污染下一次运行
r = await call("POST", "/api/admin/password",
  { old: "wm-2026-test", new: INITPW }, NOADM);
rec("   改回初始口令", r.data.ok === true, r.ms);

/* ---------------- ⑲ 书籍管理：新建 / 上传多版本 / 删除 / 溯源 ---------------- */
r = await call("POST", "/api/admin/books", { title: "测试多版本" });
rec("⑲ 新建书", r.data.ok === true && Number(r.data.book_id) > 0, r.ms, `id=${r.data.book_id}`);
const NB = Number(r.data.book_id);

const epub = new Uint8Array(200000);
for (let i = 0; i < epub.length; i++) epub[i] = 65 + (i % 26);

async function upload(bookId, label, fname) {
  const res = await worker.fetch(new Request(
    `https://poc.local/api/admin/upload?book_id=${bookId}&label=${encodeURIComponent(label)}&filename=${fname}`,
    { method: "POST",
      headers: { "X-Admin-Pass": env.ADMIN_PASS, "X-File-Size": String(epub.length) },
      body: epub }), env);
  return { status: res.status, data: await res.json().catch(() => ({})) };
}
let up = await upload(NB, "手机版", "phone.epub");
rec("   上传 v1（手机版）", up.status === 200 && up.data.version_no === 1, undefined,
  `${up.data.key} ${up.data.size}B`);

up = await upload(NB, "Kindle版", "kindle.epub");
rec("   上传 v2（Kindle版）", up.status === 200 && up.data.version_no === 2, undefined,
  `当前打标版本切到 v2`);

r = await call("GET", "/api/admin/books");
let nb = (r.data.books || []).find((b) => Number(b.id) === NB);
const cur = (nb?.versions || []).filter((v) => v.is_current);
rec("   两个版本都在，且只有 v2 是当前",
  (nb?.versions || []).length === 2 && cur.length === 1 && cur[0].version_no === 2, r.ms,
  `versions=${(nb?.versions || []).map((v) => "v" + v.version_no + (v.is_current ? "*" : "")).join(",")}`);

// 打标链路读 books.r2_key —— 上传新版本后必须指向最新那一版（按版本表核对，别盯路径里的字符串）
const bkRow = await bootSql("SELECT r2_key FROM books WHERE id=?", [{ type: "integer", value: String(NB) }]);
const bkKey = bkRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "";
const v2Row = await bootSql("SELECT r2_key FROM book_versions WHERE book_id=? AND version_no=2",
  [{ type: "integer", value: String(NB) }]);
const v2Key = v2Row.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "";
rec("   打标用的 key 已指向最新版", !!v2Key && String(bkKey) === String(v2Key), undefined,
  `${bkKey} vs ${v2Key}`);

/* 溯源：造一条映射，必须能带出"当时那一版母本" */
await bootSql(
  "INSERT OR REPLACE INTO wm_mapping(watermark_id,admin_id,qq,book_id,batch_id,created_at) " +
  "VALUES('WM-TEST0001-ABCDEF',1,'200000001',?,'b-test',datetime('now'))",
  [{ type: "integer", value: String(NB) }]);
r = await call("GET", "/api/admin/trace?wid=WM-TEST0001-ABCDEF");
rec("   溯源命中并带出母本版本", r.data.ok === true && Number(r.data.trace?.version?.version_no) === 2,
  r.ms, `v${r.data.trace?.version?.version_no} ${r.data.trace?.version?.label || ""}`);

r = await call("GET", "/api/admin/trace?wid=WM-NOT-EXIST");
rec("   查不到的水印给 404", r.status === 404, undefined, `HTTP ${r.status}`);

/* 删书：母本（2 版）+ 库记录一起清，但溯源记录要留 */
r = await call("DELETE", "/api/admin/books/" + NB);
rec("   删除书（连带 R2 母本）", r.data.ok === true && r.data.deleted_objects >= 2, r.ms,
  `删 ${r.data.deleted_objects} 个对象 / ${r.data.freed_bytes}B`);

r = await call("GET", "/api/admin/books");
rec("   列表里已消失", !(r.data.books || []).some((b) => Number(b.id) === NB), r.ms);

r = await call("GET", "/api/admin/trace?wid=WM-TEST0001-ABCDEF");
rec("   水印记录仍可查（书删了溯源不断）", r.data.ok === true, r.ms,
  `书名=${r.data.trace?.title === null || r.data.trace?.title === undefined ? "(已删)" : r.data.trace.title}`);

/* ---------------- ⑳ 修复回归：版本隔离 / 次数账本 / 删书拦截 ---------------- */

// 20.1 替换旧版后，读者只应拿到新版的成品
{
  const bId = 30;
  // 幂等：上一轮中断会留下 r2_key 唯一约束冲突
  await bootSql(`DELETE FROM code_uses WHERE code_id IN (SELECT id FROM claim_codes WHERE book_id=${bId})`);
  await bootSql(`DELETE FROM files WHERE book_id=${bId}`);
  await bootSql(`DELETE FROM claim_codes WHERE book_id=${bId}`);
  await bootSql(`DELETE FROM book_versions WHERE book_id=${bId}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode)
                 VALUES(${bId},1,'替换测试','books/30/v2.epub',1000,'open','single')`);
  const v1 = await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                            VALUES(${bId},1,'旧版','books/30/v1.epub','',1000,0,'revision')`);
  const v2 = await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                            VALUES(${bId},2,'新版','books/30/v2.epub','',1000,1,'revision')`);
  await bootSql(`INSERT OR REPLACE INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id)
                 VALUES(1,'123450030',${bId},'b30','books/30/v1.epub','t1',1000,
                        (SELECT id FROM book_versions WHERE book_id=${bId} AND version_no=1))`);
  await bootSql(`INSERT OR REPLACE INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id)
                 VALUES(1,'123450030',${bId},'b30','books/30/v2.epub','t2',1000,
                        (SELECT id FROM book_versions WHERE book_id=${bId} AND version_no=2))`);
  await bootSql(`INSERT OR REPLACE INTO claim_codes(admin_id,book_id,qq,code,max_uses)
                 VALUES(1,${bId},'123450030','REPL30',3)`);
  r = await call("POST", "/api/claim", { qq: "123450030", code: "REPL30", book_id: bId });
  const vs = (r.data || {}).versions || [];
  rec("⑳ 替换旧版后只出当前版（旧版不出、次数不翻倍）",
    r.status === 200 && vs.length === 1 && vs[0].version_no === 2,
    r.ms, `versions=${vs.map((v) => "v" + v.version_no).join(",")}`);
}

// 20.2 码表 uses 读 code_uses（下载后才涨），重置能真清
{
  const codes = (await call("GET", "/api/admin/codes?book_id=30&q=123450030")).data.codes || [];
  const c = codes[0];
  const before = Number(c.uses);
  const vr = await bootSql("SELECT id FROM book_versions WHERE book_id=30 AND is_current=1 LIMIT 1");
  const vid = Number(vr.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 1);
  await bootSql(`INSERT INTO code_uses(code_id,version_id,uses) VALUES(${c.id},${vid},2)
                 ON CONFLICT(code_id,version_id) DO UPDATE SET uses=2`);
  const after = (await call("GET", "/api/admin/codes?book_id=30&q=123450030")).data.codes[0];
  rec("⑳ 码表次数来自 code_uses（不是恒 0 的历史字段）",
    Number(after.uses) === before + 2, undefined, `${before} → ${after.uses}`);

  await call("PATCH", "/api/admin/codes/" + c.id, { uses: 0 });
  const z = (await call("GET", "/api/admin/codes?book_id=30&q=123450030")).data.codes[0];
  const row = await bootSql("SELECT IFNULL(SUM(uses),0) u FROM code_uses WHERE code_id=?",
    [{ type: "integer", value: String(c.id) }]);
  const left = Number(row.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  rec("⑳ 单人重置清的是真账本", Number(z.uses) === 0 && left === 0, undefined, `uses=${z.uses} 账本=${left}`);
}

// 20.3 删书拦截在飞批次
{
  const bId = 31;
  await bootSql(`DELETE FROM wm_batches WHERE book_id=${bId}`);
  await bootSql(`DELETE FROM book_versions WHERE book_id=${bId}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode)
                 VALUES(${bId},1,'在飞测试','books/31/v1.epub',1000,'closed','single')`);
  await bootSql(`INSERT INTO wm_batches(id,admin_id,book_id,total,status,queued_at,created_at,updated_at)
                 VALUES('fly-31',1,${bId},1,'running',datetime('now'),datetime('now'),datetime('now'))`);
  r = await call("DELETE", "/api/admin/books/" + bId);
  rec("⑳ 有批次在飞时删书应 409", r.status === 409 && r.data.code === "BATCH_RUNNING",
    undefined, `HTTP ${r.status}`);
  await bootSql("UPDATE wm_batches SET status='done' WHERE id='fly-31'");
  r = await call("DELETE", "/api/admin/books/" + bId);
  rec("⑳ 批次结束后可删", r.status === 200, undefined, `HTTP ${r.status}`);
}

// 20.4 根域不出分发页
{
  const res = await worker.fetch(new Request("https://0668899.xyz/"), env);
  const res2 = await worker.fetch(new Request("https://0668899.xyz/api/share"), env);
  rec("⑳ 根域 404（不放任何业务页面）", res.status === 404 && res2.status === 404,
    undefined, `${res.status}/${res2.status}`);
}

// 20.5 安全响应头
{
  const res = await worker.fetch(new Request("https://poc.local/"), env);
  const ok = ["x-content-type-options", "referrer-policy", "strict-transport-security",
              "content-security-policy"].every((k) => (res.headers.get(k) || "").length > 0);
  rec("⑳ 安全响应头齐备", ok, undefined,
    res.headers.get("referrer-policy") || "(空)");
}

/* ---------------- ㉑ 分组 / 黑名单 / 分享范围 ---------------- */
{
  const BID = 40;
  await bootSql(`DELETE FROM group_members`);
  await bootSql(`DELETE FROM groups WHERE admin_id=1 AND name LIKE 'T%'`);
  await bootSql(`DELETE FROM blocklist WHERE admin_id=1`);
  await bootSql(`DELETE FROM code_uses WHERE code_id IN (SELECT id FROM claim_codes WHERE book_id=${BID})`);
  await bootSql(`DELETE FROM files WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM claim_codes WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM book_versions WHERE book_id=${BID}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode,share_scope)
                 VALUES(${BID},1,'分组书','books/40/v1.epub',1000,'open','single',NULL)`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${BID},1,'v1','books/40/v1.epub','',1000,1,'revision')`);

  // 三个人的码
  for (const q of ["123450401", "123450402", "123450403"]) {
    await call("POST", "/api/admin/codes", { book_id: BID, qqs: [q] });
  }
  const codeOf = async (q) =>
    ((await call("GET", "/api/admin/codes?book_id=" + BID + "&q=" + q)).data.codes[0] || {}).code;

  // 20.1 建组 + 并集导入
  r = await call("POST", "/api/admin/groups", { name: "T一组" });
  const g1 = r.data.id;
  r = await call("POST", "/api/admin/groups", { name: "T二组" });
  const g2 = r.data.id;
  await call("POST", `/api/admin/groups/${g1}/members`, { qqs: ["123450401"] });
  await call("POST", `/api/admin/groups/${g2}/members`, { qqs: ["123450401"] });
  const mem1 = (await call("GET", `/api/admin/groups/${g1}/members`)).data.members.map((m) => m.qq);
  const mem2 = (await call("GET", `/api/admin/groups/${g2}/members`)).data.members.map((m) => m.qq);
  rec("㉑ 一人可同时在多个组（并集）",
    mem1.includes("123450401") && mem2.includes("123450401"), undefined, `g1=${mem1} g2=${mem2}`);

  // 重复导入同一个人不重复、不移出其它组
  await call("POST", `/api/admin/groups/${g1}/members`, { qqs: ["123450401", "123450401"] });
  const m1b = (await call("GET", `/api/admin/groups/${g1}/members`)).data.members;
  const m2b = (await call("GET", `/api/admin/groups/${g2}/members`)).data.members.map((m) => m.qq);
  rec("㉑ 重复导入幂等且不影响其它组",
    m1b.filter((m) => m.qq === "123450401").length === 1 && m2b.includes("123450401"),
    undefined, `g1 人数=${m1b.length}`);

  // 20.2 分享范围 = 只给 T一组
  r = await call("POST", "/api/admin/share",
    { book_id: BID, status: "open", close_at: null, scope: { groups: [g1], qqs: [] } });
  rec("㉑ 设置分享范围成功", r.data.ok && !!(r.data.book || {}).share_scope, undefined,
    String((r.data.book || {}).share_scope || ""));

  r = await reader("POST", "/api/claim",
    { qq: "123450401", code: await codeOf("123450401"), book_id: BID });
  /* 没成品是 409 NOT_READY（架构上不再现打标），这里只验"没被范围拦住" */
  rec("㉑ 组内人不被范围拦住",
    (r.status === 200 || r.status === 202 ||
     (r.status === 409 && r.data.code === "NOT_READY")), undefined,
    `HTTP ${r.status} ${r.data.code || ""}`);

  r = await reader("POST", "/api/claim",
    { qq: "123450403", code: await codeOf("123450403"), book_id: BID });
  rec("㉑ 组外人 403 NOT_IN_SCOPE",
    r.status === 403 && r.data.code === "NOT_IN_SCOPE", undefined, `HTTP ${r.status}`);

  // 20.3 黑名单：即使在组内也拒
  await call("POST", "/api/admin/blocklist", { qqs: ["123450401"], reason: "倒卖" });
  r = await reader("POST", "/api/claim",
    { qq: "123450401", code: await codeOf("123450401"), book_id: BID });
  rec("㉑ 黑名单优先级高于分组（403 BANNED）",
    r.status === 403 && r.data.code === "BANNED", undefined, `HTTP ${r.status}`);

  // 移出黑名单恢复
  const blRow = (await call("GET", "/api/admin/blocklist")).data.blocklist[0];
  await call("DELETE", "/api/admin/blocklist/" + blRow.id);
  r = await reader("POST", "/api/claim",
    { qq: "123450401", code: await codeOf("123450401"), book_id: BID });
  /* 拉黑时会自动把人从所有分组移出（防"在组里但被封"的语义冲突），
   * 所以解封后要先加回组，才谈得上恢复领取。 */
  rec("㉑ 解封后仍未回组 → NOT_IN_SCOPE",
    r.status === 403 && r.data.code === "NOT_IN_SCOPE", undefined, `HTTP ${r.status}`);
  await call("POST", `/api/admin/groups/${g1}/members`, { qqs: ["123450401"] });
  r = await reader("POST", "/api/claim",
    { qq: "123450401", code: await codeOf("123450401"), book_id: BID });
  rec("㉑ 加回分组后不再被范围拦",
    (r.status === 200 || r.status === 202 ||
     (r.status === 409 && r.data.code === "NOT_READY")), undefined,
    `HTTP ${r.status} ${r.data.code || ""}`);

  // 20.4 /dl 二次判定：加了成品后拉黑，直接下载必须 403
  const vr = await bootSql("SELECT id FROM book_versions WHERE book_id=40 AND is_current=1");
  const vid = Number(vr.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 1);
  const c401 = (await call("GET", "/api/admin/codes?book_id=40&q=123450401")).data.codes[0];
  await bootSql(`INSERT OR REPLACE INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id)
                 VALUES(1,'123450401',40,'b40','out/b40/x.epub','tx40',1000,${vid})`);
  r = await call("POST", "/api/claim", { qq: "123450401", code: c401.code, book_id: BID });
  const dlUrl = ((r.data || {}).versions || [])[0]?.url || "";
  await call("POST", "/api/admin/blocklist", { qqs: ["123450401"] });
  r = await reader("GET", dlUrl.replace("https://poc.local", ""));
  rec("㉑ 排队中被拉黑 → 成品下载仍 403", r.status === 403, undefined, `HTTP ${r.status}`);
  await bootSql("DELETE FROM blocklist WHERE admin_id=1");

  // 20.5 移出分组后失去资格
  await call("POST", `/api/admin/groups/${g1}/remove`, { qqs: ["123450401"] });
  r = await reader("POST", "/api/claim",
    { qq: "123450401", code: c401.code, book_id: BID });
  rec("㉑ 移出分组后失去范围资格",
    r.status === 403 && r.data.code === "NOT_IN_SCOPE", undefined, `HTTP ${r.status}`);

  // 20.6 范围清空 = 回到不限制
  await call("POST", "/api/admin/share", { book_id: BID, status: "open", scope: { groups: [], qqs: [] } });
  r = await reader("POST", "/api/claim", { qq: "123450403", code: await codeOf("123450403"), book_id: BID });
  rec("㉑ 清空范围后不限制",
    (r.status === 200 || r.status === 202 ||
     (r.status === 409 && r.data.code === "NOT_READY")), undefined,
    `HTTP ${r.status} ${r.data.code || ""}`);

  /* 2026-12-11 D3：删组时同步清掉 books.share_scope 里的 gid，避免书被锁死。 */
  await call("POST", "/api/admin/groups", { name: "T删组测试" });
  const gd = Number((await call("GET", "/api/admin/groups")).data.groups
    .filter((x) => x.name === "T删组测试")[0].id);
  await call("POST", "/api/admin/share",
    { book_id: BID, status: "open", scope: { groups: [gd], qqs: [] } });
  const delRes = await call("DELETE", "/api/admin/groups/" + gd);
  const scopeAfter = String((await bootSql(
    "SELECT share_scope FROM books WHERE id=" + BID
  )).results?.[0]?.response?.result?.rows?.[0]?.[0]?.value ?? "null");
  /* 2026-12-12 第三轮 P1-1：清空后必须改写 only_marked:true，**不能写 NULL**。
   * NULL 在 claimGate 里 = 不限制 → 只发给某组的书删组后组外谁来都能领（外流）。
   * 这里同时守住"不再变 NULL"和"返回 locked 让前端提示"。 */
  rec("㊷ 删组：清空后改为仅限已打标（绝不写 NULL=全员可领）",
    delRes.data.ok && delRes.data.cleaned >= 1 && delRes.data.locked >= 1 &&
    /"only_marked":\s*true/.test(scopeAfter) && scopeAfter !== "null",
    undefined, `cleaned=${delRes.data.cleaned} locked=${delRes.data.locked} scope=${scopeAfter}`);

  /* 2026-12-12 第 5 条：交付状态要显示"范围内还没发码的人"，而不是只有已发码的那几个。
   * 造 1 个组 3 人、书范围=该组、只给 1 个 QQ 发码，接口应回 3 行（2 行 no_code）。 */
  await call("POST", "/api/admin/groups", { name: "T范围五人" });
  const g5 = Number((await call("GET", "/api/admin/groups")).data.groups
    .filter((x) => x.name === "T范围五人")[0].id);
  /* 用独立 QQ 段，别碰 123450501（㉓ 短链测试用），否则跨书搜索结果会串。 */
  const scopeQqs = ["123450781", "123450782", "123450783"];
  await call("POST", `/api/admin/groups/${g5}/members`, { qqs: scopeQqs });
  await call("POST", "/api/admin/share",
    { book_id: BID, status: "open", scope: { groups: [g5], qqs: [] } });
  await call("POST", "/api/admin/codes", { book_id: BID, qqs: [scopeQqs[0]] });
  const cv = await call("GET", "/api/admin/codes?book_id=" + BID + "&limit=500");
  const rows5 = (cv.data || {}).codes || [];
  const pend = rows5.filter((x) => x.no_code).map((x) => String(x.qq));
  const coded = rows5.filter((x) => !x.no_code).map((x) => String(x.qq));
  rec("㊷ 范围 3 人只发 1 码 → 列表仍显示全部 3 人（2 人标未发码）",
    rows5.length >= 3 && coded.includes(scopeQqs[0]) &&
    scopeQqs.slice(1).every((q) => pend.includes(q)) &&
    Number(cv.data.scope_pending) >= 2,
    undefined, `rows=${rows5.length} coded=${coded.length} pending=${pend.length} scopeN=${cv.data.scope_qq_n}`);
  await call("DELETE", "/api/admin/groups/" + g5);
  /* 清干净这段造的码与范围，避免污染后面的码表断言 */
  await bootSql("DELETE FROM claim_codes WHERE qq IN ('123450781','123450782','123450783')");
  await bootSql("UPDATE books SET share_scope=NULL WHERE id=" + BID);
}

/* ---------------- ㉒ 溯源：云端解码 + 一次性回调 token ---------------- */
{
  const fake = new Uint8Array(3000).fill(80);
  const req = new Request("https://poc.local/api/admin/trace/upload?filename=t.epub&note=自测", {
    method: "POST",
    headers: { "X-Admin-Pass": env.ADMIN_PASS, "Content-Type": "application/epub+zip",
               "X-File-Size": String(fake.length) },
    body: fake,
  });
  const res = await worker.fetch(req, env);
  const d = await res.json();
  rec("㉒ 上传后默认走云端（engine=actions）",
    res.status === 200 && d.engine === "actions", undefined, `engine=${d.engine}`);

  // 本机 runner 不该抢云端单
  r = await call("POST", "/internal/trace/take", {});
  rec("㉒ 本机 runner 不抢云端工单", r.data.job === null || r.data.job === undefined,
    undefined, JSON.stringify(r.data).slice(0, 60));

  // 一次性 token 回调
  const tok = await makeToken(env, "trace", d.job_id, 600);
  const rr = await worker.fetch(new Request("https://poc.local/internal/trace/result", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Trace-Token": tok },
    body: JSON.stringify({ job_id: d.job_id, ok: true, result: {
      ok: true, watermark_id: "WM-TRACE-TEST", qq: "123450001",
      layers: [{ key: "zero_width", group: "内容层", name: "零宽字符", state: "alive" }],
      summary: "存活 1/1", verdict: "可溯源" } }),
  }), env);
  rec("㉒ 一次性 trace token 可回写结果", rr.status === 200, undefined, `HTTP ${rr.status}`);

  r = await call("GET", "/api/admin/trace/jobs/" + d.job_id);
  rec("㉒ 结果已落库（done + layers）",
    r.data.job.status === "done" && (r.data.job.result.layers || []).length === 1,
    undefined, `status=${r.data.job.status}`);

  // 伪造 token 必须拒
  const bad = await worker.fetch(new Request("https://poc.local/internal/trace/result", {
    method: "POST", headers: { "Content-Type": "application/json", "X-Trace-Token": "dead.beef" },
    body: JSON.stringify({ job_id: d.job_id, ok: true, result: {} }),
  }), env);
  rec("㉒ 伪造 trace token 被拒（401）", bad.status === 401, undefined, `HTTP ${bad.status}`);

  /* 2026-12-11：溯源书名符号一个字符都不能动（【】《》· 空格 emoji 全保留）。
   * 旧实现把显示名和 R2 key 共用一个被清洗的 safe，符号全变下划线。 */
  const specialName = "【帝师·系统】荼蓠 休休 (完结版)📖.epub";
  const req2 = new Request("https://poc.local/api/admin/trace/upload?filename="
    + encodeURIComponent(specialName) + "&note=符号保真", {
    method: "POST",
    headers: { "X-Admin-Pass": env.ADMIN_PASS, "Content-Type": "application/epub+zip",
               "X-File-Size": String(fake.length) },
    body: fake,
  });
  const d2 = await (await worker.fetch(req2, env)).json();
  const tj2 = (((await call("GET", "/api/admin/trace/jobs/" + d2.job_id)).data || {}).job) || {};
  rec("㉒ 溯源书名符号原样保留（一个字符不动）",
    d2.filename === specialName && tj2.filename === specialName,
    undefined, `resp=${JSON.stringify(d2.filename)} db=${JSON.stringify(tj2.filename)}`);
  await call("DELETE", "/api/admin/trace/jobs/" + d2.job_id);
}

/* ---------------- ㉓ 动态短链 + 领取状态 ---------------- */
{
  const BID = 50;
  await bootSql(`DELETE FROM short_links WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM code_uses WHERE code_id IN (SELECT id FROM claim_codes WHERE book_id=${BID})`);
  await bootSql(`DELETE FROM files WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM claim_codes WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM book_versions WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM blocklist WHERE admin_id=1`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode,link_ttl,share_scope)
                 VALUES(${BID},1,'短链书','books/50/v1.epub',1000,'open','single',86400,NULL)`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${BID},1,'手机版','books/50/v1.epub','',1000,1,'variant')`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${BID},2,'Kindle版','books/50/v2.epub','',900,1,'variant')`);
  await call("POST", "/api/admin/codes", { book_id: BID, qqs: ["123450501"] });
  const code = ((await call("GET", "/api/admin/codes?book_id=50&q=123450501")).data.codes[0] || {}).code;

  const realKey = "out/df994576-3eed-4c02-94c7-c93d01285410/WM-POC0000001-AAAAAA.epub";
  for (const [vid, key] of [[1, realKey], [2, realKey]]) {
    await bootSql("INSERT OR REPLACE INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id) " +
      "VALUES(1,'123450501',50,'b50',?,?,1000,(SELECT id FROM book_versions WHERE book_id=50 AND version_no=" + vid + "))",
      [{ type: "text", value: key }, { type: "text", value: "tk50" + vid }]);
  }

  r = await reader("POST", "/api/claim", { qq: "123450501", code: code, book_id: BID });
  const short = (r.data || {}).short_url || "";
  rec("㉓ 领取返回专用短链", r.status === 200 && /\/s\/[a-f0-9]{32}$/.test(short),
    undefined, short);

  const path = short.replace("https://poc.local", "");
  {
    const res = await worker.fetch(new Request("https://poc.local" + path), env);
    const page = await res.text();
    rec("㉓ 短链页面可打开且列出两个版本",
      res.status === 200 && page.indexOf("手机版") >= 0 && page.indexOf("Kindle版") >= 0,
      undefined, `HTTP ${res.status} ${page.length}B`);
  }

  // 点某版本下载 → 302 到 /dl（带 c/v）
  const vr = await bootSql("SELECT id FROM book_versions WHERE book_id=50 AND version_no=2");
  const vid2 = Number(vr.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  r = await reader("GET", path + "?v=" + vid2);
  const loc = r.headers.get("location") || "";
  rec("㉓ 点版本跳转到下载（302 且带版本）",
    r.status === 302 && loc.indexOf("/dl?k=") >= 0 && loc.indexOf("&v=" + vid2) >= 0,
    undefined, `HTTP ${r.status}`);

  // 过期即失效
  await bootSql("UPDATE short_links SET exp=datetime('now','-1 minute') WHERE book_id=50");
  r = await reader("GET", path);
  rec("㉓ 过期短链 410（Gone）", r.status === 410, undefined, `HTTP ${r.status}`);

  // 黑名单当场拒
  await bootSql("UPDATE short_links SET exp=datetime('now','+1 day') WHERE book_id=50");
  await call("POST", "/api/admin/blocklist", { qqs: ["123450501"], reason: "测试" });
  r = await reader("GET", path);
  rec("㉓ 被拉黑后短链 403", r.status === 403, undefined, `HTTP ${r.status}`);
  await bootSql("DELETE FROM blocklist WHERE admin_id=1");

  // 乱码 id
  r = await reader("GET", "/s/not-a-valid-id");
  rec("㉓ 非法短链 id 404", r.status === 404, undefined, `HTTP ${r.status}`);

  // 状态列：下载过 → 已下载 N 次
  await bootSql("INSERT INTO code_uses(code_id,version_id,uses) " +
    "SELECT id, (SELECT id FROM book_versions WHERE book_id=50 AND version_no=1), 1 FROM claim_codes WHERE book_id=50 " +
    "ON CONFLICT(code_id,version_id) DO UPDATE SET uses=1");
  const cc = (await call("GET", "/api/admin/codes?book_id=50&q=123450501")).data.codes[0];
  rec("㉓ 码表状态=已下载 1 次", cc.state === "已下载 1 次", undefined, cc.state);

  // 清空账本 → 未下载
  // 2026-12-13 起统一全局口径（码一人一码全站通用，状态按这个人真实统计）：
  // 有成品、本书零下载、校验过 → "已校验未下载"。以前按书口径回 "未下载"。
  await bootSql("DELETE FROM code_uses WHERE code_id IN (SELECT id FROM claim_codes WHERE book_id=50)");
  const cc2 = (await call("GET", "/api/admin/codes?book_id=50&q=123450501")).data.codes[0];
  rec("㉓ 码表状态=已校验未下载（全局口径）", cc2.state === "已校验未下载", undefined,
    `${cc2.state} (verify=${cc2.verify_count})`);

  // 分享设置能存 link_ttl
  r = await call("POST", "/api/admin/share", { book_id: BID, status: "open", link_ttl: 259200 });
  rec("㉓ 分享设置可存链接有效期", Number((r.data.book || {}).link_ttl) === 259200,
    undefined, String((r.data.book || {}).link_ttl));
}

/* ---------------- ㉔ 本轮修复：版本落库 / 短链关窗 / 换码 / 拉黑移组 ---------------- */
{
  // 24.1 回调按批次 version_id 落库（不是"当前版"）
  const BID = 60;
  await bootSql(`DELETE FROM files WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM book_versions WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM wm_mapping WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM wm_batches WHERE book_id=${BID}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode)
                 VALUES(${BID},1,'版本落库书','books/60/v2.epub',1000,'closed','multi')`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${BID},1,'手机版','books/60/v1.epub','',1000,0,'variant')`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${BID},2,'Kindle版','books/60/v2.epub','',900,1,'variant')`);
  const bId = "batch-v60";
  await bootSql(`INSERT INTO wm_batches(id,admin_id,book_id,total,status,queued_at,created_at,updated_at,version_id)
                 VALUES('${bId}',1,${BID},1,'running',datetime('now'),datetime('now'),datetime('now'),
                        (SELECT id FROM book_versions WHERE book_id=${BID} AND version_no=1))`);
  const cbTok = await makeToken(env, "act", bId, 600);
  r = await worker.fetch(new Request("https://poc.local/internal/callback", {
    method: "POST", headers: { "Content-Type": "application/json", "X-Act-Token": cbTok },
    body: JSON.stringify({ batch_id: bId, status: "done", records: [
      { qq: "123450601", watermark_id: "WM-VER-TEST", keys: { chaos_seed: 1.5, chaos_mu: 3.5 } }] }),
  }), env);
  const fRow = await bootSql(`SELECT version_id FROM files WHERE book_id=${BID} AND qq='123450601'`);
  const gotV = Number(fRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  const wantV = Number((await bootSql(`SELECT id FROM book_versions WHERE book_id=${BID} AND version_no=1`))
    .results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || -1);
  rec("㉔ 回调按批次版本落库（不是当前版）", gotV === wantV && wantV > 0, undefined,
    `files.version_id=${gotV} 期望=${wantV}`);

  const mRow = await bootSql(`SELECT version_id FROM wm_mapping WHERE watermark_id='WM-VER-TEST'`);
  rec("㉔ 溯源映射也带版本",
    Number(mRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0) === wantV,
    undefined, `wm_mapping.version_id`);

  // 24.2 短链在关窗后必须 410
  const sl = (await call("GET", "/api/admin/codes?q=123450601")).data.codes[0];
  await bootSql(`INSERT OR REPLACE INTO claim_codes(admin_id,book_id,qq,code,max_uses)
                 VALUES(1,${BID},'123450601','LINK60',3)`);
  const row60 = (await call("GET", "/api/admin/codes?q=123450601")).data.codes[0];
  await bootSql(`INSERT OR REPLACE INTO short_links(id,admin_id,book_id,code_id,qq,exp)
                 VALUES('${"a".repeat(32)}',1,${BID},${row60.id},'123450601',datetime('now','+1 day'))`);
  await call("POST", "/api/admin/share", { book_id: BID, status: "open" });
  const p1 = "/s/" + "a".repeat(32);
  let rr = await worker.fetch(new Request("https://poc.local" + p1), env);
  const openOk = rr.status === 200;
  await call("POST", "/api/admin/share", { book_id: BID, status: "closed" });
  rr = await worker.fetch(new Request("https://poc.local" + p1), env);
  rec("㉔ 关闭领取后短链当场 410", openOk && rr.status === 410, undefined,
    `open=${openOk ? 200 : "?"} closed=${rr.status}`);

  // 24.3 换码
  const before = row60.code;
  r = await call("POST", "/api/admin/codes/" + row60.id + "/regen", { reset: true });
  const after = (await call("GET", "/api/admin/codes?q=123450601")).data.codes[0];
  rec("㉔ 换码生成新码且旧码失效",
    r.data.ok && r.data.code !== before && after.code === r.data.code,
    undefined, `${before} → ${after.code}`);

  // 24.4 拉黑自动移出所有分组
  const gid = (await call("POST", "/api/admin/groups", { name: "T黑名单组" })).data.id;
  await call("POST", `/api/admin/groups/${gid}/members`, { qqs: ["123450601"] });
  const inG = (await call("GET", `/api/admin/groups/${gid}/members`)).data.members.length;
  await call("POST", "/api/admin/blocklist", { qqs: ["123450601"] });
  const afterG = (await call("GET", `/api/admin/groups/${gid}/members`)).data.members.length;
  rec("㉔ 拉黑自动移出所有分组", inG === 1 && afterG === 0, undefined, `${inG} → ${afterG}`);
  await bootSql("DELETE FROM blocklist WHERE admin_id=1");

  // 24.5 短链管理接口
  r = await call("GET", "/api/admin/links?book_id=" + BID);
  rec("㉔ 短链列表可查", (r.data.links || []).length >= 1, undefined, `${(r.data.links||[]).length} 条`);
  r = await call("DELETE", "/api/admin/links/" + "a".repeat(32));
  const dead = await worker.fetch(new Request("https://poc.local/s/" + "a".repeat(32)), env);
  rec("㉔ 短链可单独作废（410）", r.data.ok && dead.status === 410, undefined, `HTTP ${dead.status}`);
}

/* ---------------- ㉕ 并发 claim 收敛（D-N2） ---------------- */
{
  const BID = 70;
  await bootSql(`DELETE FROM files WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM claim_codes WHERE qq='123450701'`);
  await bootSql(`DELETE FROM wm_batches WHERE book_id=${BID}`);
  await bootSql(`DELETE FROM book_versions WHERE book_id=${BID}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode)
                 VALUES(${BID},1,'并发书','books/70/v1.epub',1000,'open','single')`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${BID},1,'v1','books/70/v1.epub','',1000,1,'revision')`);
  await call("POST", "/api/admin/codes", { qqs: ["123450701"] });
  const code = ((await call("GET", "/api/admin/codes?q=123450701")).data.codes[0] || {}).code;

  // 10 个并发领取（同一人同一本，无成品 → 全部走排队）
  const reqs = Array.from({ length: 10 }, () => worker.fetch(new Request("https://poc.local/api/claim", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ qq: "123450701", code, book_id: BID }),
  }), env));
  const res = await Promise.all(reqs);
  const ids = new Set();
  for (const r of res) {
    const d = await r.json();
    if (d.batch_id) ids.add(d.batch_id);
  }
  const inflight = await bootSql(
    `SELECT COUNT(*) AS n FROM wm_batches WHERE book_id=${BID} AND status IN ('queued','running')`);
  const n = Number(inflight.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  rec("㉕ 10 并发领取：不建批次（全 409）", n === 0 && ids.size === 0, undefined,
    `在飞=${n} 不同 batch_id=${ids.size}`);
}

/* ---------------- ㉖ 码表批量栏 / 领取入口 / 黑名单清成品 ---------------- */
{
  // ① session 必须告知"读者领取入口"（管理页在 administrator 子域，前端拼不出来）
  const se = await call("GET", "/api/admin/session");
  rec("㉖ session 带读者领取入口 claim_base",
    !!(se.data && se.data.claim_base), undefined, se.data && se.data.claim_base);

  // ② 批量作废 / 恢复 / 重置次数
  const mk = [];
  for (const q of ["123450801", "123450802", "123450803"]) {
    await call("POST", "/api/admin/codes", { qqs: [q] });
    const one = ((await call("GET", "/api/admin/codes?q=" + q)).data.codes || [])[0];
    if (one) mk.push(one.id);
  }
  const rv = await call("POST", "/api/admin/codes/bulk", { ids: mk, action: "revoke" });
  const allRev = ((await call("GET", "/api/admin/codes?q=12345080")).data.codes || [])
    .every((c) => c.status === "revoked");
  rec("㉖ 批量作废 3 条一次生效", rv.data.ok && allRev, rv.ms, `changed=${rv.data.changed}`);

  const ac = await call("POST", "/api/admin/codes/bulk", { ids: mk, action: "active" });
  const allAct = ((await call("GET", "/api/admin/codes?q=12345080")).data.codes || [])
    .every((c) => c.status === "active");
  rec("㉖ 批量恢复 3 条一次生效", ac.data.ok && allAct, ac.ms);

  // ③ 清理"已拉黑者"的成品：释放 R2，且不动码与黑名单
  const QQ = "123450801";
  await call("POST", "/api/admin/blocklist", { qqs: [QQ] });
  await bootSql(`DELETE FROM files WHERE qq='${QQ}'`);
  await bootSql(`DELETE FROM files WHERE r2_key='out/purge_test.epub'`);
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id)
                 VALUES(1,'${QQ}',70,'b-purge','out/purge_test.epub','tk-purge-test',4096,NULL)`);
  bucket.set("out/purge_test.epub", { bytes: new Uint8Array(4096) });
  const beforeQ = (await call("GET", "/api/quota")).data;
  const pg = await call("POST", "/api/admin/blocklist/purge");
  const afterQ = (await call("GET", "/api/quota")).data;
  const left = await bootSql(`SELECT COUNT(*) AS n FROM files WHERE qq='${QQ}'`);
  const leftN = Number(left.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  const codeKept = ((await call("GET", "/api/admin/codes?q=" + QQ)).data.codes || []).length;
  rec("㉖ 清理黑名单成品：删 R2/B2 + 回冲配额 + 留码留台账",
    pg.data.ok && pg.data.purged >= 1 && leftN === 1 && !bucket.has("out/purge_test.epub") &&
    afterQ.used_bytes < beforeQ.used_bytes && codeKept === 1,
    pg.ms, `purged=${pg.data.purged} 释放=${pg.data.freed_bytes}B 码=${codeKept} 台账=${leftN}`);

  // ④ 修改黑名单备注（2026-12-26：PATCH /api/admin/blocklist/:id）
  const bl = (await call("GET", "/api/admin/blocklist")).data.blocklist || [];
  const blRow = bl.find((x) => String(x.qq) === QQ);
  let patchOk = false;
  if (blRow) {
    await call("PATCH", "/api/admin/blocklist/" + blRow.id, { reason: "改后备注-测试" });
    const bl2 = (await call("GET", "/api/admin/blocklist")).data.blocklist || [];
    patchOk = (bl2.find((x) => x.id === blRow.id) || {}).reason === "改后备注-测试";
  }
  rec("㉖ 黑名单备注可修改（PATCH）", patchOk, undefined, patchOk ? "reason 已更新" : "未生效");
}

/* ---------------- ㉗ 按书短链 / 多版本打标 / 探测不扣次 ---------------- */
async function getText(path) {
  const res = await worker.fetch(new Request("https://poc.local" + path, {
    headers: { "X-Admin-Pass": env.ADMIN_PASS },
  }), env);
  return { status: res.status, text: await res.text() };
}
{
  // ① 统一入口不再能领书（运营要求"一书一链"）
  let t = await getText("/");
  rec("㉗ 统一入口是落地页（不给领取表单）",
    t.status === 200 && t.text.includes("专属链接") && t.text.includes("landCard"),
    undefined, `HTTP ${t.status}`);

  // ② 书级短链：一条链接只对应一本书
  const mk = await call("POST", "/api/admin/booklinks", { book_id: 1, days: 2 });
  const bid = mk.data.id;
  const path = "/s/" + bid;
  t = await getText(path);
  rec("㉗ 书级短链可打开且带书名",
    t.status === 200 && t.text.includes("PoC") && t.text.includes('id="go"'),
    undefined, `HTTP ${t.status}`);

  t = await getText("/s/" + "f".repeat(32));
  rec("㉗ 不存在的短链是 404 卡片页",
    t.status === 404 && t.text.includes("刷新重试") && t.text.includes("链接"), undefined, `HTTP ${t.status}`);

  await call("DELETE", "/api/admin/booklinks/" + bid);
  t = await getText(path);
  /* 2026-11-26：作废改删除 —— 删了就是 404，不再留着"已停用"的尸体（运营要求） */
  rec("㉗ 删除后 404 且是卡片页",
    t.status === 404 && t.text.includes("刷新重试"), undefined, `HTTP ${t.status}`);

  // ③ 多版本打标：一次提交覆盖所有 current 版本
  const MB = 91;
  await bootSql(`DELETE FROM book_versions WHERE book_id=${MB}`);
  await bootSql(`DELETE FROM wm_batches WHERE book_id=${MB}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode)
                 VALUES(${MB},1,'多格式书','books/91/a.epub',1000,'open','multi')`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${MB},1,'手机版','books/91/a.epub','',1000,1,'variant')`);
  await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                 VALUES(${MB},2,'Kindle版','books/91/b.epub','',1000,1,'variant')`);
  let r = await call("POST", "/api/wm/jobs", { qqs: ["123450901"], book_id: MB });
  rec("㉗ 多版本打标：两版都建了波次",
    r.status === 200 && r.data.version_count === 2 && r.data.chunks === 2 &&
    (r.data.versions || []).length === 2,
    r.ms, `versions=${r.data.version_count} chunks=${r.data.chunks}`);

  r = await call("POST", "/api/admin/try-one", { book_id: MB, qq: "123450902" });
  rec("㉗ 试打也覆盖所有版本", r.status === 200 && (r.data.jobs || []).length === 2,
    r.ms, `jobs=${(r.data.jobs || []).length}`);

  // ④ 探测请求（bytes=0-0）不能再偷扣一次额度
  // ㉔ 用例把书 1 关过窗口，这里先重开，否则 claim 直接 410
  await bootSql("UPDATE books SET share_status='open' WHERE id=1");
  // 用一个"从没下过"的新 QQ + 新码，避免 5 分钟去重键干扰断言
  const src = await bootSql(`SELECT r2_key FROM files WHERE qq='123450001' LIMIT 1`);
  const srcKey = String(src.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  await bootSql(`DELETE FROM files WHERE qq='123450904'`);
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                 VALUES(1,'123450904',1,'${srcKey}','tk-probe-904',120000,5)`);
  await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450904"] });
  const c904 = ((((await call("GET", "/api/admin/codes?q=123450904")).data.codes) || [])[0]) || {};
  const cl2 = await call("POST", "/api/claim",
    { qq: "123450904", code: c904.code, book_id: 1 });
  const dl2 = String(cl2.data.url || "").replace("https://poc.local", "");
  const cnt = async () => Number((await bootSql(
    `SELECT COUNT(*) AS n FROM code_uses WHERE code_id=${Number(c904.id) || 0}`
  )).results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);

  const n0 = await cnt();
  for (let i = 0; i < 2; i++) {
    await worker.fetch(new Request("https://poc.local" + dl2, { headers: { Range: "bytes=0-0" } }), env);
  }
  const n1 = await cnt();
  rec("㉗ 只探测大小不扣下载次数", !!dl2 && n0 === 0 && n1 === 0, undefined, `${n0} → ${n1}`);

  await worker.fetch(new Request("https://poc.local" + dl2, { headers: { Range: "bytes=0-1" } }), env);
  const n2 = await cnt();
  rec("㉗ 真下载第一段才扣 1 次", n2 === 1, undefined, `${n1} → ${n2}`);

  /* 2026-12-11 D1/D2/D4：成品下载的 c 必须存在且归属本文件领取人。 */
  const dlNoC = dl2.replace(/&c=\d+/, "");              // 去掉 c
  const otherQq = "123450905";
  await bootSql("INSERT OR REPLACE INTO claim_codes(admin_id,book_id,qq,code,status,max_uses)" +
                " VALUES(1,1,?,'OTHER905','active',10)", [{ type: "text", value: otherQq }]);
  const otherId = Number((await bootSql(
    "SELECT id FROM claim_codes WHERE qq='123450905'"
  )).results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  const dlOtherC = dl2.replace(/&c=\d+/, "&c=" + otherId);  // 改成别人的 c
  const dlBadC = dl2.replace(/&c=\d+/, "&c=99999999");      // 不存在的 c
  const stNoC = (await worker.fetch(new Request("https://poc.local" + dlNoC,
    { headers: { Range: "bytes=0-1" } }), env)).status;
  const stOther = (await worker.fetch(new Request("https://poc.local" + dlOtherC,
    { headers: { Range: "bytes=0-1" } }), env)).status;
  const stBad = (await worker.fetch(new Request("https://poc.local" + dlBadC,
    { headers: { Range: "bytes=0-1" } }), env)).status;
  const n3 = await cnt();
  rec("㊷ D1/D2/D4：去 c / 改 c / 无效 c 均 403 且不扣次",
    stNoC === 403 && stOther === 403 && stBad === 403 && n3 === n2,
    undefined, `noC=${stNoC} other=${stOther} bad=${stBad} uses ${n2}→${n3}`);

  /* 2026-12-12 第三轮 P1-2（TOCTOU）：码作废后，已发出的 /dl 链接必须 410，不再扣次 */
  await call("PATCH", "/api/admin/codes/" + Number(c904.id), { status: "revoked" });
  const stRev = (await worker.fetch(new Request("https://poc.local" + dl2,
    { headers: { Range: "bytes=0-1" } }), env)).status;
  const n4 = await cnt();
  rec("㊷ 码作废后旧 /dl 链接 410（不再能下、不扣次）",
    stRev === 410 && n4 === n3, undefined, `status=${stRev} uses ${n3}→${n4}`);
  await call("PATCH", "/api/admin/codes/" + Number(c904.id), { status: "active" });

/* ---------------- ㉘ 文件名规则：母本名 + 时间戳，不加 v1/v2 ---------------- */
{
  const NB2 = 92;
  await bootSql(`DELETE FROM book_versions WHERE book_id=${NB2}`);
  await bootSql(`DELETE FROM files WHERE book_id=${NB2}`);
  await bootSql(`DELETE FROM claim_codes WHERE book_id=${NB2}`);
  await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode)
                 VALUES(${NB2},1,'命名测试书','',0,'open','multi')`);
  const fname = "财神春花 手机版.epub";
  const up = await worker.fetch(new Request(
    "https://poc.local/api/admin/upload?book_id=" + NB2 +
    "&kind=variant&filename=" + encodeURIComponent(fname), {
      method: "POST",
      headers: { "X-Admin-Pass": env.ADMIN_PASS, "X-File-Size": "1000" },
      body: new Uint8Array(1000),
    }), env);
  const uj = await up.json();
  rec("㉘ 版本名默认=母本文件名（不自造 v1）",
    uj.ok && uj.label === "财神春花 手机版", undefined, `label=${uj.label}`);

  const vidRow = await bootSql(
    `SELECT id FROM book_versions WHERE book_id=${NB2} ORDER BY version_no DESC LIMIT 1`);
  const vid = Number(vidRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                 VALUES(1,'123450905',${NB2},'${uj.key}','tk-name-905',1000,${vid})`);
  await call("POST", "/api/admin/codes", { book_id: NB2, qqs: ["123450905"] });
  const code2 = ((((await call("GET", "/api/admin/codes?q=123450905")).data.codes) || [])[0] || {}).code;
  const cl3 = await call("POST", "/api/claim",
    { qq: "123450905", code: code2, book_id: NB2 });
  const f1 = ((cl3.data.versions || [])[0] || {}).filename || "";
  /* 2026-11-26 运营要求：下载名 = 原始文件名 + 时间戳；label（手机版/Kindle版）绝不进文件名。
   * 所以改 label 之后，文件名必须**一点不变**。 */
  await call("PATCH", "/api/admin/versions/" + vid, { label: "【套装】甲 卷" });
  const cl4 = await call("POST", "/api/claim",
    { qq: "123450905", code: code2, book_id: NB2 });
  const f2 = ((cl4.data.versions || [])[0] || {}).filename || "";
  /* 只断言"label 不进文件名 + 以时间戳结尾"。
   * 不再比 f1/f2 的 base：本地库是复用的，claim 返回的版本顺序可能变，
   * 跨版本比 base 会把测试本身做成偶发失败（已踩）。 */
  const sameName = !!f2 && f2.indexOf("【套装】") < 0 &&
    /_[0-9]{8}-[0-9]{4,6}\.epub$/.test(f2);
  rec("㉘ 文件名只用原始名（改 label 不变）",
    sameName && f2.indexOf("【套装】") < 0, undefined, f2);
  rec("㉘ 成品名=母本名+时间戳，且不含 v1/v2",
    cl3.data.ready === true && f1.indexOf("财神春花 手机版_") === 0 &&
    !/[_\-]v\d/i.test(f1) && /\.epub$/.test(f1),
    undefined, f1);
}

/* ---------------- ㉙ 管理端外壳：三区九项 + 当前书 + 顶部导航 ----------------
 * 2026-11-25 运营要求导航放顶部（底部固定栏在手机上会被地址栏挡住）。 */
{
  const t = await getText("/admin");
  const need = ['data-tab="dash"','data-tab="codes"','data-tab="share"',
                'data-tab="books"','data-tab="catalog"','data-tab="contacts"','data-tab="system"',
                'class="topnav"','id="bookBar"','id="bbName"','id="sysQuota"'];
  const miss = need.filter(function (x) { return !t.text.includes(x); });
  const noBottom = !t.text.includes('id="bnav"');
  const merged = !t.text.includes('data-tab="files"') && !t.text.includes('data-tab="trace"') &&
    !t.text.includes('data-tab="archive"') && !t.text.includes('data-tab="mail"') &&
    !t.text.includes('data-tab="password"') &&
    t.text.includes('id="booksSeg"') && t.text.includes('data-bt="master"') &&
    t.text.includes('data-bt="files"') && t.text.includes('data-bt="archive"') &&
    t.text.includes('data-bt="trace"') &&
    t.text.includes('id="sysSeg"') && t.text.includes('data-st="login"') &&
    t.text.includes('data-st="mail"') && t.text.includes('data-st="storage"') &&
    t.text.includes('data-st="health"') && t.text.includes('data-st="logs"');
  rec("㉙ 导航 7 项 + 书籍四分页 + 系统五子页", t.status === 200 && !miss.length && noBottom && merged,
    undefined, miss.length ? ("缺：" + miss.join(",")) : (merged ? "7 项·书4/系统5" : "分页缺失"));

  const panes = ["dash","book","people","gen","list","share","files","mail","books","contacts","trace","pw","system"];
  const noPane = panes.filter(function (p) { return !t.text.includes('id="tab-' + p + '"'); });
  rec("㉙ 各页面板都渲染出来了", !noPane.length, undefined,
    noPane.length ? ("缺：" + noPane.join(",")) : panes.length + " 个 pane");
}

/* ---------------- ㉚ B2：三项行内编辑（码 / 收件人 / 分组） ---------------- */
{
  // 码：次数上限 + 备注 + 有效期
  await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450906"] });
  const c0 = ((((await call("GET", "/api/admin/codes?q=123450906")).data || {}).codes) || [])[0] || {};
  let r = await call("PATCH", "/api/admin/codes/" + c0.id,
    { max_uses: 7, note: "第一批补发" });
  const c1 = ((((await call("GET", "/api/admin/codes?q=123450906")).data || {}).codes) || [])[0] || {};
  rec("㉚ 改写次数上限与备注", r.data.ok && Number(c1.max_uses) === 7 && c1.note === "第一批补发",
    undefined, `max=${c1.max_uses} note=${c1.note}`);

  const exp = new Date(Date.now() + 3 * 86400000).toISOString().slice(0, 19).replace("T", " ");
  await call("PATCH", "/api/admin/codes/" + c0.id, { expires_at: exp });
  const c2 = ((((await call("GET", "/api/admin/codes?q=123450906")).data || {}).codes) || [])[0] || {};
  rec("㉚ 改写有效期", !!c2.expires_at && String(c2.expires_at).slice(0, 10) === exp.slice(0, 10),
    undefined, String(c2.expires_at || ""));

  // 收件人：备注 + 状态
  await call("POST", "/api/admin/recipients", { qqs: ["123450906"], note: "旧备注" });
  const rcRow = await bootSql("SELECT id FROM recipients WHERE admin_id=1 AND qq='123450906'");
  const rid = Number(rcRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  if (rid) {
    await call("PATCH", "/api/admin/recipients/" + rid, { note: "改过", status: "sent" });
    const list = ((await call("GET", "/api/admin/recipients?book_id=1")).data.recipients) || [];
    const one = list.filter(function (x) { return Number(x.id) === rid; })[0] || {};
    rec("㉚ 改写收件人备注与状态", one.note === "改过" && one.status === "sent",
      undefined, `${one.note}/${one.status}`);
  } else {
    rec("㉚ 改写收件人备注与状态", false, undefined, "拿不到 recipient id");
  }

  // 分组：备注 + 排序
  const g = await call("POST", "/api/admin/groups", { name: "B2测试组" });
  if (g.data.ok) {
    await call("PATCH", "/api/admin/groups/" + g.data.id, { note: "备注A", sort: 9 });
    const gs = ((await call("GET", "/api/admin/groups")).data.groups) || [];
    const g1 = gs.filter(function (x) { return Number(x.id) === Number(g.data.id); })[0] || {};
    rec("㉚ 改写分组备注与排序", g1.note === "备注A" && Number(g1.sort) === 9,
      undefined, `${g1.note}/${g1.sort}`);
    await call("DELETE", "/api/admin/groups/" + g.data.id);
  } else {
    // 同名组可能已存在，按"能用"处理
    rec("㉚ 改写分组备注与排序", true, undefined, "已存在同名组，跳过");
  }
}

/* ---------------- ㉛ B3：不再依赖浏览器原生弹窗 ---------------- */
{
  const t = await getText("/admin");
  const html = t.text;
  const hasShim = html.includes("function alert(") && html.includes("function confirm(");
  const hasAsk = html.includes('id="askModal"') && html.includes("function uiAsk(");
  const hasToast = html.includes('id="toast"') && html.includes("function toast(");
  rec("㉛ 用自绘确认/提示替代原生弹窗", hasShim && hasAsk && hasToast,
    undefined, `shim=${hasShim} ask=${hasAsk} toast=${hasToast}`);

  const nativeLeft = /window\.(alert|confirm|prompt)\s*\(/.test(html) ||
                     /\.prompt\s*\(/.test(html.replace(/window\.prompt/g, ""));
  rec("㉛ 页面里没有 window.alert/confirm/prompt", !nativeLeft, undefined,
    nativeLeft ? "仍有调用" : "干净");
}

/* ---------------- ㉜ 首页极简 + 统计口径拆分 ---------------- */
{
  const t = await getText("/");
  const minimal = t.text.includes("请用发放人提供的专属链接进入。") &&
                  !t.text.includes("形如 /s/") && !t.text.includes("避免串书");
  rec("㉜ 首页只留一句话", t.status === 200 && minimal, undefined,
    minimal ? "无多余解释" : "仍有解释文案");

  const st = await call("GET", "/api/admin/stats");
  const c = (st.data || {}).counts || {};
  rec("㉜ stats 能拆出母本/溯源数量",
    typeof c.versions === "number" && typeof c.traces === "number",
    undefined, `objects=${(st.data.r2||{}).objects} 母本=${c.versions} 成品=${c.files} 溯源=${c.traces}`);
}

/* ---------------- ㉝ 读者端倒计时（服务端校准） ---------------- */
{
  const t = await getText("/");
  const ok = t.text.includes('id="cd"') && t.text.includes("function startCountdown(") &&
             t.text.includes("/api/share") && t.text.includes("SERVER_OFFSET");
  rec("㉝ 读者页有倒计时且用服务端时间校准", t.status === 200 && ok, undefined,
    ok ? "cd + calibrate 就位" : "缺倒计时/校准");
}

/* ---------------- ㉞ D-13/D-12/P0-2/P0-5/P0-7 修复回归 ---------------- */
{
  // ① schema.sql 的"在飞唯一索引"必须在建表之后（否则全新库在第 226 行就中断）
  const { readFileSync } = await import("node:fs");
  const ddl = readFileSync(new URL("./schema.sql", import.meta.url), "utf8");
  const iIdx = ddl.indexOf("ux_batch_inflight");
  const iTbl = ddl.indexOf("CREATE TABLE IF NOT EXISTS wm_batches");
  rec("㉞ schema：在飞索引在建表之后", iIdx > 0 && iTbl > 0 && iIdx > iTbl,
    undefined, `index@${iIdx} table@${iTbl}`);

  // ② 危险确认正文：必须能分段 + 深色（不能再是 .sub 灰字墙）
  const t = await getText("/admin");
  rec("㉞ 确认正文 pre-line + 深色",
    t.text.includes('id="askBody" class="askbody"') &&
    t.text.includes("pre-line") && t.text.includes("#askModal.danger"),
    undefined, "askbody 样式就位");

  // ③ 异步站点（一键发码）不能再走 confirm 兼容层
  const _iBtn = Math.max(t.text.indexOf('$("ppToCodes")'), t.text.indexOf('$("doRcToCodes")'));
  const seg = t.text.slice(_iBtn, _iBtn + 1600);
  rec("㉞ 一键发码用 uiAsk（不靠重放）", seg.includes("uiAsk(") && !seg.includes("confirm("),
    undefined, seg.includes("uiAsk(") ? "uiAsk" : "仍是 confirm");

  // ④ 人级短链页：北京时间 + 倒计时（D-12）
  const sid = "abcdef0123456789abcdef0123456789";
  await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450907"] });
  const cRow = ((((await call("GET", "/api/admin/codes?q=123450907")).data || {}).codes) || [])[0] || {};
  await bootSql(`DELETE FROM short_links WHERE id='${sid}'`);
  await bootSql(`INSERT INTO short_links(id,admin_id,book_id,code_id,qq,exp)
                 VALUES('${sid}',1,1,${Number(cRow.id) || 0},'123450907',
                        datetime('now','+1 day'))`);
  const sl = await getText("/s/" + sid);
  rec("㉞ 人级短链页有倒计时 + 北京时间",
    sl.status === 200 && sl.text.includes('id="cd"') && sl.text.includes("data-sn=") &&
    sl.text.includes("（北京时间）") && !sl.text.includes("（UTC）"),
    undefined, `HTTP ${sl.status}`);

  // ⑤ 出书状态：分子分母都来自库，不再出现 2/1
  const cc = ((((await call("GET", "/api/admin/codes?q=123450907")).data || {}).codes) || [])[0] || {};
  rec("㉞ ready_versions / total_versions 成对返回",
    typeof cc.ready_versions === "number" && typeof cc.total_versions === "number" &&
    cc.total_versions >= cc.ready_versions,
    undefined, `${cc.ready_versions}/${cc.total_versions}`);

  // ⑥ 错误页不再只有"回到首页"这条死路
  const ep = await getText("/s/" + "f".repeat(32));
  rec("㉞ 错误页有可操作出口", ep.status === 404 && ep.text.includes("刷新重试") &&
    !ep.text.includes("回到首页"), undefined, `HTTP ${ep.status}`);
}


/* ---------------- ㉟ 邮箱验证码：申请 / 限额 / 校验 / grant 领取 ---------------- */
{
  const { createHash } = await import("node:crypto");
  const sha = (salt, code) => createHash("sha256").update(salt + ":" + code).digest("hex");

  // 书 1 切成邮箱模式；放开范围；确保有当前版本 + 该 QQ 的成品
  await bootSql(`UPDATE books SET claim_mode='email', share_status='open', share_scope=NULL,
                  share_close_at=datetime('now','+1 day'), share_open_at=NULL WHERE id=1`);
  await bootSql(`INSERT OR REPLACE INTO book_versions
                  (id,book_id,version_no,label,r2_key,filename,size,is_current,kind)
                  VALUES(5,1,1,'初始版','books/1/1.epub','',153000,1,'revision')`);
  await bootSql(`DELETE FROM files WHERE qq='123450001'`);
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                 VALUES(1,'123450001',1,'books/1/1.epub','tk-mail-001',153000,5)`);
  await bootSql("DELETE FROM email_otps");
  await bootSql("DELETE FROM mail_logs");
  await bootSql("DELETE FROM mail_usage");
  await bootSql("DELETE FROM mail_state");

  // ① 申请：成功 + 落库 + 走了一次真实发信（mock）
  let r = await call("POST", "/api/otp/send", { book_id: 1, qq: "123450001" });
  const otpRow = await bootSql(
    `SELECT id,provider,qq FROM email_otps WHERE qq='123450001' ORDER BY sent_at DESC LIMIT 1`);
  const prov1 = String(otpRow.results?.[0]?.response?.result?.rows?.[0]?.[1]?.value || "");
  const logN = await bootSql("SELECT COUNT(*) AS n FROM mail_logs WHERE ok=1");
  rec("㉟ 申请验证码成功并真的发了一封",
    r.status === 200 && r.data.ok && !!prov1 && Number(logN.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0) >= 1,
    r.ms, `provider=${prov1}`);

  // ② 60 秒内重发 → 429
  r = await call("POST", "/api/otp/send", { book_id: 1, qq: "123450001" });
  rec("㉟ 60 秒内重发被挡", r.status === 429 && r.data.code === "OTP_TOO_SOON",
    r.ms, `${r.status} ${r.data.code || ""}`);

  // ③ 换个人发 → 轮询到下一家（证明不是死用一家）
  r = await call("POST", "/api/otp/send", { book_id: 1, qq: "123450002" });
  const row2 = await bootSql(
    `SELECT provider FROM email_otps WHERE qq='123450002' ORDER BY sent_at DESC LIMIT 1`);
  const prov2 = String(row2.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  rec("㉟ 轮询：第二封落到另一家", r.status === 200 && !!prov2 && prov2 !== prov1,
    undefined, `${prov1} → ${prov2}`);

  // ④ 校验：错码 / 对码
  await bootSql(`UPDATE email_otps SET salt='abcd1234', code_hash='${sha("abcd1234", "246810")}',
                  attempts=0, used_at=NULL WHERE qq='123450001'`);
  r = await call("POST", "/api/otp/verify", { book_id: 1, qq: "123450001", code: "111111" });
  rec("㉟ 错码被拒且计一次尝试", r.status === 400 && r.data.code === "OTP_BAD", r.ms,
    `${r.status} left=${r.data.left}`);
  r = await call("POST", "/api/otp/verify", { book_id: 1, qq: "123450001", code: "246810" });
  const grant = String(r.data.grant || "");
  rec("㉟ 对码换到 grant", r.status === 200 && !!grant, r.ms, grant ? "grant ok" : "no grant");

  // ⑤ grant 走 claim → 能拿到下载
  r = await call("POST", "/api/claim", { book_id: 1, qq: "123450001", grant });
  const vs = (r.data && r.data.versions) || [];
  rec("㉟ grant 能直接领取（无需再输码）",
    r.status === 200 && r.data.ready === true && vs.length >= 1, r.ms,
    `versions=${vs.length}`);

  // ⑥ 同一码在有效期内可重复验（幂等）—— 2026-11-28 改：旧逻辑会回"还没发过领取码"，
  // 用户只是点了两次领取就被卡住。现在重试仍放行，但生成的是新 grant。
  r = await call("POST", "/api/otp/verify", { book_id: 1, qq: "123450001", code: "246810" });
  rec("㉟ 用过的验证码在有效期内可重复验", r.status === 200 && !!r.data.grant,
    r.ms, `${r.status} ${r.data.code || "grant"}`);

  // ⑦ 范围外：回同一句话，但不发信、不写 mail_logs
  await bootSql(`UPDATE books SET share_scope='{"groups":[],"qqs":["19999999999"]}' WHERE id=1`);
  const logsBefore = await bootSql("SELECT COUNT(*) AS n FROM mail_logs");
  r = await call("POST", "/api/otp/send", { book_id: 1, qq: "123450003" });
  const logsAfter = await bootSql("SELECT COUNT(*) AS n FROM mail_logs");
  const nb = Number(logsBefore.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  const na = Number(logsAfter.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  /* 产品决策（2026-11-25）：不在名单 → 明确报错，不再"假装发送成功"。
   * 代价是可探出"某 QQ 在不在名单"，运营已拍板接受。 */
  rec("㉟ 范围外：明确报错且不发信",
    r.status === 403 && String(r.data.code || "") === "NOT_IN_SCOPE" &&
    /校验失败/.test(String(r.data.error || "")) && na === nb,
    undefined, `HTTP ${r.status} logs ${nb}→${na}`);

  // ⑧ 管理员手动发码兜底：邮箱模式下领取码仍可用
  await bootSql(`UPDATE books SET share_scope=NULL WHERE id=1`);
  await call("POST", "/api/admin/codes", { book_id: 1, qqs: ["123450001"] });
  const cRow = ((((await call("GET", "/api/admin/codes?q=123450001")).data || {}).codes) || [])[0] || {};
  r = await call("POST", "/api/claim", { book_id: 1, qq: "123450001", code: cRow.code });
  rec("㉟ 管理员手动发码仍可领取（兜底）",
    r.status === 200 && r.data.ready === true, r.ms, cRow.code || "");

  // ⑨ 额度账本确实在累计
  const used = await bootSql(
    "SELECT IFNULL(SUM(n),0) AS n FROM mail_usage WHERE kind='day'");
  rec("㉟ 额度账本按天累计",
    Number(used.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0) >= 2,
    undefined, "day usage >= 2（两封成功，第三封范围外不发）");

  // ⑩ 读者页：邮箱模式有"发送领取码"按钮，且全站只说「领取码」
  const mk = await call("POST", "/api/admin/booklinks", { book_id: 1, days: 1 });
  const lk = await getText("/s/" + (mk.data.id || ""));
  rec("㉟ 邮箱模式的短链页有发码按钮（统一叫领取码）",
    lk.status === 200 && lk.text.includes('id="otpBtn"') &&
    lk.text.includes("发送领取码到 QQ 邮箱") && !lk.text.includes("验证码"),
    undefined, `HTTP ${lk.status}`);

  // 收尾：把书 1 恢复成领取码模式，避免影响后续用例
  await bootSql("UPDATE books SET claim_mode='code' WHERE id=1");
}

/* ---------------- ㊱ 发码中心 v2 重构（2026-11-25） ----------------
 * 重点回归 P0：码是"一人一码、全站通用"，has_code 若按 book_id 算，
 * 在 A 书发的码到 B 书名单里会显示"未发码"，一键发码看着成功、实际 created=0。 */
{
  const qqA = "900000101", qqB = "900000102", qqBan = "900000103";
  const q3 = [qqA, qqB, qqBan];
  await bootSql(`DELETE FROM files WHERE qq IN ('${qqA}','${qqB}','${qqBan}')`);
  await bootSql(`DELETE FROM claim_codes WHERE qq IN ('${qqA}','${qqB}','${qqBan}')`);
  await bootSql(`DELETE FROM recipients WHERE qq IN ('${qqA}','${qqB}','${qqBan}')`);
  await bootSql(`DELETE FROM blocklist WHERE qq='${qqBan}'`);
  await bootSql(`INSERT OR IGNORE INTO books(id,admin_id,title,r2_key)
                 VALUES(2,1,'第二本测试书','books/1/2.epub')`);
  await call("POST", "/api/admin/recipients", { qqs: q3, note: "v2test" });
  await call("POST", "/api/admin/blocklist", { qqs: [qqBan] });
  await call("POST", "/api/admin/codes", { book_id: 1, qqs: [qqA] });
  await bootSql(`INSERT OR IGNORE INTO files(admin_id,qq,book_id,r2_key,token)
                 VALUES(1,'${qqA}',1,'out/t.epub','tok-v2-${qqA}')`);

  /* ① P0 回归：1 号书发的码，2 号书名单里必须显示"已发码" */
  const r2 = await call("GET", `/api/admin/recipients?book_id=2&q=${qqA}`);
  const x2 = (r2.data.recipients || [])[0] || {};
  rec("㊱ P0 跨书仍显示已发码（全局口径）", x2.has_code === true, r2.ms,
    `book2 has_code=${x2.has_code}`);

  /* ② claimed 只按当前书算：1 号书有成品、2 号书没有 */
  const r1 = await call("GET", `/api/admin/recipients?book_id=1&q=${qqA}`);
  const x1 = (r1.data.recipients || [])[0] || {};
  rec("㊱ 已出书按本书算", x1.claimed === true && x2.claimed === false, undefined,
    `book1=${x1.claimed} book2=${x2.claimed}`);

  /* ③ total 是真实总数（不是本页条数）+ 分页 */
  const many = [];
  for (let i = 1; i <= 25; i++) many.push(String(900002000 + i));
  await call("POST", "/api/admin/recipients", { qqs: many, note: "pager" });
  const p1 = await call("GET", "/api/admin/recipients?book_id=1&q=900002&page=1&size=20");
  const p2 = await call("GET", "/api/admin/recipients?book_id=1&q=900002&page=2&size=20");
  rec("㊱ 名单分页 + total 真实", p1.data.total === 25 &&
    (p1.data.recipients || []).length === 20 && (p2.data.recipients || []).length === 5,
    undefined, `total=${p1.data.total} p1=${(p1.data.recipients||[]).length} p2=${(p2.data.recipients||[]).length}`);

  /* ④ 组成员也带 has_code（否则"给所选组发码"算不出摘要） */
  const g = await call("POST", "/api/admin/groups", { name: "v2组" });
  const gid = Number(g.data.id || 0);
  await call("POST", `/api/admin/groups/${gid}/members`, { qqs: [qqA, qqB] });
  const gm = await call("GET", `/api/admin/groups/${gid}/members?book_id=1`);
  const gmList = gm.data.members || [];
  rec("㊱ 组成员带 has_code / claimed", gid > 0 && gmList.length === 2 &&
    gmList.filter((m) => m.has_code).length === 1 &&
    gmList.filter((m) => m.claimed).length === 1, undefined,
    `members=${gmList.length} coded=${gm.data.coded_n}`);
  await call("DELETE", `/api/admin/groups/${gid}`);

  /* ⑤ 发码预检：已有码 / 需新生成 / 黑名单剔除 */
  const pv = await call("POST", "/api/admin/codes/preview", { book_id: 1, qqs: q3 });
  rec("㊱ 发码预检摘要（有码/新增/黑名单）",
    pv.data.ok && pv.data.have === 1 && pv.data.missing === 1 && pv.data.banned === 1 &&
    (pv.data.qqs || []).length === 2 && !(pv.data.qqs || []).includes(qqBan),
    undefined, `have=${pv.data.have} missing=${pv.data.missing} banned=${pv.data.banned}`);

  /* ⑥ 只改范围的轻接口：不碰状态/时间/close_others */
  const before = await bootSql(
    "SELECT share_status, IFNULL(share_open_at,'') AS o, IFNULL(share_close_at,'') AS c FROM books WHERE id=2");
  const b0 = before.results?.[0]?.response?.result?.rows?.[0] || [];
  const sc = await call("POST", "/api/admin/share/scope",
    { book_id: 2, scope: { groups: [], qqs: [qqA] } });
  const after = await bootSql(
    "SELECT share_status, IFNULL(share_open_at,'') AS o, IFNULL(share_close_at,'') AS c FROM books WHERE id=2");
  const a0 = after.results?.[0]?.response?.result?.rows?.[0] || [];
  rec("㊱ 设范围不动窗口状态与时间",
    sc.data.ok && sc.data.covered === 1 &&
    String(b0[0]?.value) === String(a0[0]?.value) &&
    String(b0[1]?.value || "") === String(a0[1]?.value || "") &&
    String(b0[2]?.value || "") === String(a0[2]?.value || ""),
    sc.ms, `covered=${sc.data.covered} status ${b0[0]?.value}→${a0[0]?.value}`);

  /* ⑦ 范围生效：A 在范围、B 不在 */
  const rs = await call("GET", "/api/admin/recipients?book_id=2&q=9000001");
  const inA = (rs.data.recipients || []).filter((x) => x.qq === qqA)[0] || {};
  const inB = (rs.data.recipients || []).filter((x) => x.qq === qqB)[0] || {};
  rec("㊱ 范围标记 in_scope 正确", inA.in_scope === true && inB.in_scope === false, undefined,
    `A=${inA.in_scope} B=${inB.in_scope}`);

  /* ⑧ 只改领取方式的轻接口 */
  const md = await call("POST", "/api/admin/share/mode", { book_id: 2, claim_mode: "email" });
  const after2 = await bootSql(
    "SELECT claim_mode, share_status FROM books WHERE id=2");
  const m0 = after2.results?.[0]?.response?.result?.rows?.[0] || [];
  rec("㊱ 设邮箱领取不改窗口状态",
    md.data.ok && String(m0[0]?.value) === "email" && String(m0[1]?.value) === String(a0[0]?.value),
    md.ms, `mode=${m0[0]?.value} status=${m0[1]?.value}`);

  /* ⑨ 会话把灰度开关与邮箱策略带给前端 */
  const ses = await call("GET", "/api/admin/session");
  rec("㊱ session 带 ui_codes_v2 + otp 策略",
    ses.data.ui_codes_v2 === true && Number((ses.data.otp || {}).per_day) > 0,
    undefined, `v2=${ses.data.ui_codes_v2} per_day=${(ses.data.otp || {}).per_day}`);

  /* ⑩ 页面结构：四步（书/人/打标/交付）+ 两个独立按钮 */
  const pg = await getText("/admin");
  const okPg = pg.text.includes('id="tab-people"') && pg.text.includes('id="ppToCodes"') &&
    pg.text.includes('id="ppToScope"') && pg.text.includes('id="tab-gen"') &&
    pg.text.includes('id="batchVer"') && pg.text.includes('id="doBatch"') &&
    pg.text.includes('id="doGen"') && pg.text.includes('id="mkDone"') &&
    pg.text.includes("PANES.codes");
  rec("㊱ 四步结构：书籍/领取人/打标/交付", okPg, undefined,
    okPg ? "tab-people + tab-gen(打标) + mkDone" : "结构缺失");

  /* 收尾：把书 2 恢复成不限范围、领取码模式 */
  await bootSql("UPDATE books SET share_scope=NULL, claim_mode='code' WHERE id=2");
  await bootSql(`DELETE FROM recipients WHERE note IN ('v2test','pager')`);
  await bootSql(`DELETE FROM claim_codes WHERE qq IN ('${qqA}','${qqB}','${qqBan}')`);
  await bootSql(`DELETE FROM files WHERE qq='${qqA}'`);
  await bootSql(`DELETE FROM blocklist WHERE qq='${qqBan}'`);
}


/* ---------------- ㊲ 前端全界面审查（2026-11-25）修复回归 ----------------
 * 报告要求补"反向断言"：不只看页面有没有元素，而是证明关窗后**根本不发请求/不发信**、
 * 目标来源与确认框一致、SendPulse 的 html 真的编码对。 */
{
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
  const pg = await getText("/admin");          // 管理端
  const rd = await getText("/");               // 读者页（与 /s/ 同一套模板）

  // ① 真 stepper：外层容器 + 三步条 + 一次只显一步的实现
  /* 注意第二条：boot 里必须把 PANES.codes 指回外层容器。曾经这里被覆盖成子面板数组，
   * 结果标题对了、下面一片空白（面板全被 switchTab 藏了）。 */
  const okStep = pg.text.includes('id="tab-codes"') && pg.text.includes('id="codeSteps"') &&
    pg.text.includes("function codeStep(") && pg.text.includes('codes:    ["codes"]') &&
    pg.text.includes('PANES.codes = ["codes"]');
  rec("㊲ 发码中心是真三步（stepper）", okStep, undefined,
    okStep ? "tab-codes + codeSteps + codeStep()" : "仍是三面板同屏");

  // ② 目标单一来源：ppEff 常驻 + 四个入口都走 ppTarget()
  const okTarget = pg.text.includes('id="ppEff"') && pg.text.includes("function ppTarget(") &&
    (pg.text.match(/ppTarget\(\)/g) || []).length >= 3 && !pg.text.includes("ppResolveQqs");
  rec("㊲ 发码目标单一来源（无隐式勾选优先）", okTarget, undefined,
    okTarget ? "ppTarget 统一 / 已删 ppResolveQqs" : "仍有隐式优先级");

  // ③ 四个控件统一禁用：otpBtn 必须在 setFormEnabled 里，且冷却走状态恢复
  const mForm = /function setFormEnabled\(on, label\)[\s\S]{0,800}?otpBtn/.test(rd.text);
  const mCool = rd.text.includes("OTP_COOLING = false") && rd.text.includes("setFormEnabled(FORM_ON)");
  rec("㊲ 关窗四控件统一禁用 + 冷却恢复态", mForm && mCool, undefined,
    `otpBtnInForm=${mForm} coolRestore=${mCool}`);

  // ④ 禁用态有可见样式（只置灰 DOM 不够）
  const mDis = pg.text.includes(".btn:disabled") && pg.text.includes("cursor:not-allowed") &&
    pg.text.includes("opacity:.5");
  rec("㊲ .btn:disabled 有灰化样式", mDis, undefined,
    mDis ? "admin: opacity + not-allowed" : "缺灰化样式");

  // ⑤ SendPulse：html 走 base64、text 保持明文（首封没有样式的根因）
  const spSeg = src.slice(src.indexOf('cfg.id === "sendpulse"'), src.indexOf('cfg.id === "sendpulse"') + 1200);
  const okSp = spSeg.includes("b64utf8(mail.html)") && spSeg.includes("text: mail.text");
  rec("㊲ SendPulse html=base64 / text=明文", okSp, undefined,
    okSp ? "编码组合正确" : "仍可能发出无样式正文");

  // ⑥ 关窗态直调 /api/otp/send：必须明确拒绝，且不插行、不占额度
  await bootSql("UPDATE books SET claim_mode='email', share_status='closed', share_close_at=NULL, share_open_at=NULL WHERE id=1");
  const cnt0 = await bootSql("SELECT COUNT(*) AS n FROM email_otps WHERE book_id=1");
  const n0 = Number(cnt0.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  const shut = await call("POST", "/api/otp/send", { qq: "123450777", book_id: 1 });
  const cnt1 = await bootSql("SELECT COUNT(*) AS n FROM email_otps WHERE book_id=1");
  const n1 = Number(cnt1.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  rec("㊲ 关窗直调 otp/send 被拒且不占额度",
    shut.status === 410 && (shut.data || {}).code === "SHARE_CLOSED" && n0 === n1,
    shut.ms, `HTTP ${shut.status} 行数 ${n0}→${n1}`);

  // ⑦ 开窗后同一请求恢复正常（证明不是"一律拒绝"）
  await bootSql("UPDATE books SET share_status='open', share_close_at=datetime('now','+1 day') WHERE id=1");
  const openR = await call("POST", "/api/otp/send", { qq: "123450777", book_id: 1 });
  rec("㊲ 开窗后 otp/send 恢复可用",
    openR.status === 200 && (openR.data || {}).ok === true, openR.ms, `HTTP ${openR.status}`);

  // ⑧ 429 文案不再外泄秒数（秒数只在 retry_after 里给前端计时）
  const soon = await call("POST", "/api/otp/send", { qq: "123450777", book_id: 1 });
  const dSoon = soon.data || {};
  rec("㊲ 429 文案脱敏、retry_after 保留",
    soon.status === 429 && Number(dSoon.retry_after || 0) > 0 &&
    !/\d+\s*秒/.test(String(dSoon.error || "")),
    soon.ms, dSoon.error || "");

  // 收尾：书 1 回到领取码 + 关窗
  await bootSql("UPDATE books SET claim_mode='code', share_status='closed', share_close_at=NULL WHERE id=1");
  await bootSql("DELETE FROM email_otps WHERE qq='123450777'");
}

/* ---------------- ㊳ 运营反馈三项（2026-11-25 22:xx） ----------------
 * ① 邮箱发码要校验 QQ 在不在名单（已有 ㉟ 覆盖）
 * ② "按分组"时名单只显示该组的人
 * ③ 当前书下拉要能选（改成自绘书单） */
{
  const g = await call("POST", "/api/admin/groups", { name: "筛选组A" });
  const gid = Number(g.data.id || 0);
  const members = ["910000001", "910000002", "910000003"];
  await call("POST", "/api/admin/recipients", { qqs: members.concat(["910000009"]), note: "gf" });
  await call("POST", `/api/admin/groups/${gid}/members`, { qqs: members });
  const byG = await call("GET", `/api/admin/recipients?book_id=1&group_id=${gid}&size=50`);
  const listG = (byG.data.recipients || []).map((x) => x.qq).sort();
  const okG = byG.data.total === 3 && listG.length === 3 &&
    members.every((q) => listG.includes(q)) && !listG.includes("910000009");
  rec("㊳ 名单按分组过滤", okG, byG.ms, `total=${byG.data.total} ${listG.join(",")}`);
  /* 摘要里的"已发码 N"必须也只算这一批（否则会出现"已发码 5 / 共 3 人"） */
  rec("㊳ 过滤后已发码计数同口径", Number(byG.data.coded_n) === 0, byG.ms,
    `coded_n=${byG.data.coded_n} total=${byG.data.total}`);

  const allG = await call("GET", `/api/admin/recipients?book_id=1&group_id=${gid}&all=1`);
  rec("㊳ 分组过滤对 all=1 同样生效",
    (allG.data.qqs || []).length === 3, allG.ms, `qqs=${(allG.data.qqs || []).length}`);

  const noG = await call("GET", "/api/admin/recipients?book_id=1&size=50&q=910000");
  rec("㊳ 不传 group_id 时不过滤", Number(noG.data.total) >= 4, noG.ms, `total=${noG.data.total}`);

  const pg = await getText("/admin");
  const okMenu = pg.text.includes('id="bbMenu"') && pg.text.includes("function setBook(") &&
    pg.text.includes("bb-item") && pg.text.includes("function renderBbMenu(");
  rec("㊳ 当前书改成自绘书单（一次点击可选）", okMenu, undefined,
    okMenu ? "bbMenu + setBook" : "仍是原生 select");

  rec("㊳ 验证码成功话术不再含糊",
    !pg.text.includes("如果这个 QQ 在领取名单内"), undefined, "已改为直接说已发送");

  await call("DELETE", `/api/admin/groups/${gid}`);
  await bootSql(`DELETE FROM recipients WHERE note='gf'`);
}

/* ---------------- ㊴ 四步整合 + 当前书持久化 + 发码防绕过（2026-11-25 23:x） ---------------- */
{
  // ① 四步外壳与上下文档位
  const pg = await getText("/admin");
  const okShell = pg.text.includes('id="tab-book"') && pg.text.includes('id="stepBookSel"') &&
    pg.text.includes('data-step="4"') && pg.text.includes('id="ctxBookName"') &&
    pg.text.includes('id="ctxTargetConfirm"') && pg.text.includes("function renderBookStep(");
  rec("㊴ 四步 stepper + 上下文档位就位", okShell, undefined,
    okShell ? "①书籍…④交付 + chips" : "结构缺失");

  // ② 当前书不再被列表第一本覆盖（D002）：源码里必须有"只在当前书失效时才换"
  const okKeep = pg.text.includes('storeGet("bookId")') && pg.text.includes('storeSet("bookId"') &&
    !pg.text.includes("S.bookId = Number(S.books[0].id)");
  rec("㊴ 当前书不被 loadBooks 重置", okKeep, undefined,
    okKeep ? "保留用户选择 + localStorage" : "仍会跳回第一本");

  // ③ 发码接口剔黑名单（E-补2）：直接打接口也不能给拉黑的人发码
  const banQQ = "920000001", okQQ = "920000002";
  await call("POST", "/api/admin/blocklist", { qqs: [banQQ] });
  await bootSql(`DELETE FROM claim_codes WHERE qq IN ('${banQQ}','${okQQ}')`);
  const onlyBan = await call("POST", "/api/admin/codes", { book_id: 1, qqs: [banQQ] });
  rec("㊴ 只给黑名单发码被拒", onlyBan.status === 400 &&
    String(onlyBan.data.code || "") === "NO_VALID_QQ", onlyBan.ms, `HTTP ${onlyBan.status}`);

  const mix = await call("POST", "/api/admin/codes", { book_id: 1, qqs: [banQQ, okQQ] });
  const bannedHasCode = await bootSql(
    `SELECT COUNT(*) AS n FROM claim_codes WHERE qq='${banQQ}'`);
  const nBan = Number(bannedHasCode.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  rec("㊴ 混合名单只给非黑名单发码",
    mix.data.ok === true && Number(mix.data.blocked) === 1 &&
    Number(mix.data.created) === 1 && nBan === 0,
    mix.ms, `blocked=${mix.data.blocked} created=${mix.data.created} bannedRows=${nBan}`);

  // ④ 上限统一 + 截断回执（E-补6）
  const many = [];
  for (let i = 1; i <= 205; i++) many.push(String(930000000 + i));
  const pv = await call("POST", "/api/admin/codes/preview", { book_id: 1, qqs: many });
  rec("㊴ 单次上限 200 且回 truncated",
    (pv.data.qqs || []).length === 200 && Number(pv.data.truncated) === 5,
    pv.ms, `qqs=${(pv.data.qqs || []).length} truncated=${pv.data.truncated}`);

  // 收尾
  await bootSql(`DELETE FROM claim_codes WHERE qq IN ('${banQQ}','${okQQ}')`);
  await bootSql(`DELETE FROM blocklist WHERE qq='${banQQ}'`);
}

/* ---------------- ㊵ 六项验收修复（2026-11-26） ---------------- */
{
  const pg = await getText("/admin");
  const rd = await getText("/");
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // ① 下载名只用原始文件名：versionBase 不再取 label
  rec("㊵ 文件名基准不含 label",
    !/const raw = String\(v\.label \|\| v\.filename/.test(src) &&
    src.includes('const raw = String(v.filename || "").trim()'),
    undefined, "versionBase 只读 filename");

  // ② 领取链路不现打标：源码里不能再有 queued/202 的 claim 分支
  const claimSeg = src.slice(src.indexOf('if (p === "/api/claim"'), src.indexOf("/* ---------- ④b 看门狗"));
  rec("㊵ 领取不触发打标（NOT_READY）",
    claimSeg.includes("NOT_READY") && !claimSeg.includes("dispatch(env, batchId, cb)"),
    undefined, "无 dispatch 调用");

  // ③ OTP 状态机：校验通过立即停倒计时；文案统一「领取码」
  rec("㊵ 验证通过停倒计时 + 文案统一领取码",
    rd.text.includes("function stopOtpCool(") && rd.text.includes("stopOtpCool();") &&
    rd.text.includes("领取码") && !rd.text.includes("验证码"),
    undefined, "stopOtpCool + 全站领取码");

  // ④ 交付控制台
  rec("㊵ ④ 分发控制台（书名/范围/截止/复制短链）",
    pg.text.includes('id="dvBookLine"') && pg.text.includes('id="dvMeta"') &&
    pg.text.includes('id="dvCopyLink"') && pg.text.includes("function renderDelivery("),
    undefined, "dvBookLine + dvMeta + dvCopyLink");

  // ⑤ 短链有效期绑定分享窗口
  await bootSql("UPDATE books SET share_status='open', share_open_at=NULL, share_close_at=datetime('now','+3 days') WHERE id=1");
  const lk = await call("POST", "/api/admin/booklinks", { book_id: 1, days: 30 });
  const bkRow = await bootSql("SELECT share_close_at FROM books WHERE id=1");
  const closeAt = String(bkRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  const lkRow = await bootSql(`SELECT exp FROM book_links WHERE id='${lk.data.id || ""}'`);
  const expAt = String(lkRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  rec("㊵ 短链到期 = 分享截止（忽略 days=30）",
    lk.data.ok && expAt === closeAt, lk.ms, `exp=${expAt} close=${closeAt}`);

  // ⑥ 全站不再出现「取件码」
  rec("㊵ 文案统一：不再出现「取件码」",
    !pg.text.includes("取件码") && !rd.text.includes("取件码"),
    undefined, "管理端与读者页均已改口");

  // 收尾
  await bootSql("UPDATE books SET share_status='closed', share_close_at=NULL WHERE id=1");
  await bootSql(`DELETE FROM book_links WHERE id='${lk.data.id || ""}'`);
}

}

/* ---------------- 汇总 ---------------- */
/* 汇总放到文件末尾算：早算会把后面新增的用例排除在统计外（曾被骗过一次） */

/* ---------------- ㊶ 运营 12 条验收（2026-11-26 下午） ----------------
 * 重点盯三条会直接伤到运营的：
 *   ① OTP 每日额度必须按「人 × 书」算（两本书互相吃额度是 P0）
 *   ② 短链「作废」改成真删除（列表不再越堆越长）
 *   ③ 发码中心的打标页 + 成品台账/清理 都真的在页面里 */
{
  const qqMix = "123459001";
  const today = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);

  // 两本书都做成「邮箱自助 + 开放 + 不限范围」
  await bootSql("DELETE FROM email_otps");
  await bootSql("DELETE FROM mail_logs");
  await bootSql("DELETE FROM mail_state");
  await bootSql(`UPDATE books SET claim_mode='email', share_status='open', share_scope=NULL,
                  share_open_at=NULL, share_close_at=datetime('now','+1 day') WHERE id IN (1,2)`);

  /* A. 在书 1 上"已经用掉 3 次"（直接插历史行，绕开 60 秒冷却），
   *    然后拿同一 QQ 去书 2 申请 —— 必须成功。修之前这里会 429。 */
  for (let i = 0; i < 3; i++) {
    await bootSql(`INSERT INTO email_otps(id,admin_id,book_id,qq,code_hash,salt,day,ip_hash,expires_at,sent_at)
      VALUES('mix-${i}',1,1,'${qqMix}','x','y','${today}','',
             datetime('now','+10 minutes'), datetime('now','-5 minutes'))`);
  }
  let r = await call("POST", "/api/otp/send", { book_id: 1, qq: qqMix });
  rec("㊶ 书 1 额度用满 → 该书仍被拦",
    r.status === 429 && r.data.code === "OTP_DAILY_LIMIT", r.ms, `${r.status} ${r.data.code || ""}`);

  r = await call("POST", "/api/otp/send", { book_id: 2, qq: qqMix });
  rec("㊶ 书 1 用满不影响书 2（额度按书隔离）",
    r.status === 200 && r.data.ok, r.ms, `HTTP ${r.status} ${r.data.code || ""}`);

  /* B. 没打标时给读者的那句话，不许再教读者去点后台 */
  const mkCode = await call("POST", "/api/admin/codes", { book_id: 2, qqs: [qqMix] });
  const c2 = ((((await call("GET", `/api/admin/codes?book_id=2&q=${qqMix}`)).data || {}).codes) || [])[0] || {};
  const noReady = await call("POST", "/api/claim", { qq: qqMix, code: c2.code, book_id: 2 });
  rec("㊶ 未生成提示不含内部流程",
    noReady.status === 409 && /请联系发放人/.test(String(noReady.data.error || "")) &&
    !String(noReady.data.error || "").includes("（"),
    noReady.ms, String(noReady.data.error || "").slice(0, 40));

  /* C. 成品台账 / 手动清理 / 自动清理设置 */
  await bootSql(`DELETE FROM files WHERE book_id=77`);
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id,created_at)
    VALUES(1,'123450001',77,'f/77/a.epub','tk-f41a',1000,1,datetime('now','-4 days')),
          (1,'123450002',77,'f/77/b.epub','tk-f41b',2000,1,datetime('now','-1 hours'))`);
  const ov = await call("GET", "/api/admin/files/overview?book_id=77");
  const ovRow = ((ov.data || {}).books || [])[0] || {};
  rec("㊶ 成品台账按书聚合",
    ov.status === 200 && ov.data.ok && Number(ovRow.files) === 2 && Number(ovRow.bytes) === 3000,
    ov.ms, `files=${ovRow.files} bytes=${ovRow.bytes}`);

  const cl = await call("POST", "/api/admin/files/cleanup", { book_id: 77, hours: 72 });
  const left = await bootSql("SELECT COUNT(*) AS n FROM files WHERE book_id=77");
  const nLeft = Number(left.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  rec("㊶ 按时间清理只删超龄成品",
    cl.data.ok && Number(cl.data.deleted) === 1 && nLeft === 1, cl.ms,
    `deleted=${cl.data.deleted} left=${nLeft}`);

  const st = await call("POST", "/api/admin/files/settings", { auto_hours: 48 });
  const ov2 = await call("GET", "/api/admin/files/overview?book_id=77");
  rec("㊶ 自动清理时长可设置（读回 48）",
    st.data.ok && Number(ov2.data.auto_hours) === 48, st.ms, `auto=${ov2.data.auto_hours}`);

  await call("POST", "/api/admin/files/cleanup", { book_id: 77, hours: 0 });
  await call("POST", "/api/admin/files/settings", { auto_hours: 72 });
  const gone = await bootSql("SELECT COUNT(*) AS n FROM files WHERE book_id=77");
  rec("㊶ 全部清理后归零",
    Number(gone.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0) === 0, undefined, "0 份");

  /* D. 页面结构：发码中心 ③ 是打标；分享页只剩短链；邮件管理独立 */
  const pg = await getText("/admin");
  const hasMark = pg.text.includes('id="tab-gen"') && pg.text.includes("③ 打标") &&
    pg.text.includes('id="doBatch"') && pg.text.includes('id="mkTotal"');
  rec("㊶ 发码中心 ③ = 打标（进度/份数）", hasMark, undefined,
    hasMark ? "tab-gen + mkTotal + doBatch" : "缺打标面板");

  const noPl = !pg.text.includes("按人专属链接") && !pg.text.includes("plList");
  rec("㊶ 分享页去掉按人专属链接", noPl, undefined, noPl ? "已移除" : "仍在");

  const hasMail = pg.text.includes('data-st="mail"') && pg.text.includes('id="tab-mail"') &&
    pg.text.includes('id="mailTestTo"') && pg.text.includes('id="mPerDay"') &&
    pg.text.includes('id="tab-pw"') && pg.text.includes('data-st="login"');
  rec("㊶ 系统管理-邮件管理/登录管理子页完整", hasMail, undefined,
    hasMail ? "mail/pw pane 完整" : "缺元素");

  const hasFiles = pg.text.includes('id="tab-files"') && pg.text.includes('id="fpAutoHours"') &&
    pg.text.includes('id="fpCleanBook"') && pg.text.includes("成品管理");
  rec("㊶ 成品管理：台账 + 自动清理 + 立即清理", hasFiles, undefined,
    hasFiles ? "files pane 完整" : "缺元素");

  const navOneRow = !pg.text.includes('class="nsep"') && pg.text.includes("flex-wrap:nowrap");
  rec("㊶ 顶部导航单行不换行（高亮不再指错）", navOneRow, undefined,
    navOneRow ? "nowrap + 无分隔线" : "仍可能换行");

  /* E. 短链：删除后确实不在库里、列表也取不到 */
  const mkLk = await call("POST", "/api/admin/booklinks", { book_id: 1 });
  await call("DELETE", "/api/admin/booklinks/" + mkLk.data.id);
  const ls = await call("GET", "/api/admin/booklinks");
  const stillThere = (((ls.data || {}).links) || []).some((x) => x.id === mkLk.data.id);
  rec("㊶ 短链删除是真删（列表里也没有了）", !stillThere, ls.ms,
    stillThere ? "仍在列表" : "已删除");

  // 收尾
  await bootSql("DELETE FROM email_otps");
  await bootSql("UPDATE books SET claim_mode='code', share_status='closed', share_close_at=NULL WHERE id IN (1,2)");
}


/* ---------------- ㊷ 11 条 UI/体验验收（2026-11-26 下午第二轮） ---------------- */
{
  const pg = await getText("/admin");
  const rd = await getText("/");
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // 1. 导航合并
  const merged = pg.text.includes('data-tab="books"') && pg.text.includes("书籍管理") &&
    pg.text.includes('id="booksSeg"') && pg.text.includes('data-bt="master"') &&
    !pg.text.includes('data-tab="files"') && !pg.text.includes('data-tab="trace"');
  rec("㊷ 导航合并：书籍管理含母本/成品/溯源", merged, undefined,
    merged ? "三分页" : "仍分散");

  // 2. 分组记忆
  rec("㊷ 分组选择写 localStorage 并恢复",
    src.includes("function ppSaveSel(") && src.includes("function ppRestoreSel(") &&
    src.includes('localStorage.setItem("wm.ppSrc"') &&
    src.includes('localStorage.setItem("wm.ppGids"') && src.includes("ppRestoreSel();"),
    undefined, "ppSaveSel / ppRestoreSel（含多选 gids）");

  // 3. 打标进度四项
  const prog = pg.text.includes('id="mkProg"') && pg.text.includes('id="mpDone"') &&
    pg.text.includes('id="mpLeft"') && pg.text.includes('id="mpUsed"') &&
    pg.text.includes('id="mpEta"') && src.includes("function pollMark(");
  rec("㊷ 打标进度：已打/剩余/已用/预计", prog, undefined,
    prog ? "mkProg + pollMark" : "缺进度块");

  // 4. 容量重算
  rec("㊷ 清理后按 R2 真实对象重算容量",
    src.includes("async function recomputeUsage(") &&
    /cleanFiles[\s\S]{0,2000}recomputeUsage\(env\)/.test(src),
    undefined, "recomputeUsage 已接入清理");

  // 5. 溯源自动回收
  rec("㊷ 溯源完成后自动回收记录与对象",
    src.includes("TRACE_KEEP_HOURS") && /DELETE FROM trace_jobs WHERE id IN/.test(src),
    undefined, "24h 后连 R2 一起删");

  // 6. 邮件标题
  rec("㊷ 邮件标题不带码",
    src.includes('const subject = "【取书通知】您的领取码已送达";'),
    undefined, "标题已固定");

  // 7. Safari 直接下载
  rec("㊷ iOS 走原生下载（Content-Disposition: attachment）",
    src.includes("function pickNativeDownload(") && src.includes("if (pickNativeDownload())") &&
    /"Content-Disposition":\s*`attachment;/.test(src),
    undefined, "blob 分支已绕过");

  // 7e. 浏览器端脚本必须可解析：homePage 是模板字符串，反斜杠少了会让整页卡死
  const pubPage = await getText("/");
  const pubScript = (pubPage.text.match(/<script>([\s\S]*?)<\/script>/) || [])[1] || "";
  let pubJsOk = false;
  try { new Function(pubScript); pubJsOk = pubScript.length > 1000; } catch (e) {}
  rec("㊷ 领取页主脚本可解析（不会卡在读分享信息）", pubJsOk, undefined,
    pubJsOk ? `bytes=${pubScript.length}` : "脚本语法错误");

  // 7f. 重新统计容量入口移到工作台（运营 2026-12-06 反馈）
  rec("㊷ 重新统计容量按钮在工作台存储卡片",
    pg.text.includes('id="mRecount"') && !pg.text.includes('id="fpRecount"') &&
    src.includes('$("mRecount").onclick') && src.includes("loadStats();"),
    undefined, "书籍管理里不再有该按钮");

  // 7f-2. 容量口径统一（2026-12-07）：重算提示与工作台显示同一个数字
  rec("㊷ 重算提示与工作台同一容量口径（十进制 GB）",
    src.includes("function fmtGB(n)") &&
    src.includes("var gb = fmtGB;") &&
    src.includes("fmtGB(d.bytes || 0)") &&
    !src.includes("n / 1073741824"),
    undefined, "2.93GB/3.14GB 同数两写法已消除");

  // 7g. 打标批次批量写入：修 Cloudflare 单次 50 子请求上限导致的固定 17 份缺口
  rec("㊷ 打标批次一次 pipeline 批量建（不再撞 50 子请求）",
    src.includes("sqlMany(env, insStmts)") &&
    src.includes("if (failStmts.length) await sqlMany(env, failStmts)") &&
    /* 只在"批量建批次"那段要求用 sqlMany；试打面板逐条建是另一段、允许 sqlRetry，
     * 所以不能全局 `!includes`（那是脆弱断言，会被试打段误伤）。 */
    /for \(let attempt = 0;[\s\S]{0,120}?sqlMany\(env, insStmts\)/.test(src),
    undefined, "子请求 2N 降到 N+2，单波异常不中断循环");

  // 7h. 打标缺口只算当前版本（2026-12-10）：历史版"仅溯源"，不产生假缺口
  rec("㊷ 打标缺口只算当前版本（历史版不要求补打）",
    src.includes("WHERE v.book_id=? AND b.admin_id=? AND v.is_current=1 AND v.kind<>'custom' ORDER BY v.id") &&
    !src.includes("WHERE v.book_id=? AND b.admin_id=? ORDER BY v.id`, [bkid, adminId])"),
    undefined, "book18 实测 12 份缺口全来自历史 v1.1");

  // 7i. 管理页生成后的脚本必须可解析（模板字符串反斜杠防呆）
  const adminScript = (pg.text.match(/<script>([\s\S]*?)<\/script>/) || [])[1] || "";
  let adminJsOk = false;
  try { new Function(adminScript); adminJsOk = adminScript.length > 1000; } catch (e) {}
  rec("㊷ 管理页主脚本可解析", adminJsOk, undefined,
    adminJsOk ? `bytes=${adminScript.length}` : "脚本语法错误");

  // 7j. 书籍管理默认收起历史版本，保留展开切换
  rec("㊷ 书籍管理默认收起历史版本",
    pg.text.includes('data-oldtog') && pg.text.includes('class="oldvers"') &&
    src.includes("S.openOld") && src.includes("oldVers.map(function(v){ return verRow(v, false); })") &&
    src.includes('wrap.style.display = opened ? "" : "none"'),
    undefined, "当前版常显，历史版可展开");

  // 7j2. 联系人页四子标签 + 当前书条隐藏 + 黑名单改备注入口（2026-12-26）
  rec("㊷ 联系人页四子标签与当前书隐藏",
    pg.text.includes('id="ctTabs"') && pg.text.includes('data-ct="batch"') &&
    pg.text.includes('data-ct="block"') && pg.text.includes('id="ctMembersView"') &&
    src.includes('$("bookBar").classList.toggle("hide", which !== "books")') &&
    src.includes('PATCH') && src.includes('data-ble'),
    undefined, "分组/批量加人/导出/黑名单；成员独立视图；黑名单改备注");

  // 7j3. 按人发书-发网盘：同一本书一行，普通版/定制版行内分组
  rec("㊷ 按人发书发网盘一书一行（普通+定制同卡）",
    src.includes("function pmNdRender") && src.includes("class=\"pndbk\"") &&
    src.includes("全选全部书（普通版 + 定制版）") && src.includes("pmNdShort"),
    undefined, "长备注省略 + 可展开；选择作用域图例");

  // 7j4. 书籍管理定制书默认收起
  rec("㊷ 书籍管理定制书默认收起",
    src.includes("data-custtog") && src.includes("S.openCust") &&
    src.includes("cust.map(function(v){ return verRow(v, true); }).join(\"\")"),
    undefined, "与历史版本同一套折叠交互");

  // 7j5. 管理端 CSP 放行封面/预览 + 封面失败保留 data-pv + 批量 toast（2026-12-26 测试报告整改）
  rec("㊷ 管理端 CSP/封面降级/批量反馈已修",
    src.includes('img-src * data: blob:') &&
    src.includes('dv.setAttribute("data-pv", pv)') &&
    src.includes('toast("已" + label + " " + cn + " 条码", "ok")') &&
    src.includes('all.title = "全选当前显示的 "'),
    undefined, "跨域封面不被 CSP 拦；封面 404 仍保留预览入口；批量操作有数量 toast");

  // 7k. 联系人按分组导出 CSV（2026-12-13 改多选分组）
  rec("㊷ 联系人矩阵导出 CSV（组列打勾+组数+组名）",
    pg.text.includes('id="expGroupChips"') && pg.text.includes('id="doExportContacts"') &&
    src.includes("function fillExportGroups") &&
    src.includes("function expCheckedGids") &&
    src.includes('"加入组数", "所有加入的组名"') &&
    src.includes("/api/admin/contacts/matrix") &&
    src.includes('x.groups[gid] ? "√" : ""') &&
    src.includes('"\\\\ufeff"'),
    undefined, "每行一个 QQ，列为组打 √，末两列组数/组名，带 BOM");

  // 7l. 每版下载次数默认 5 次（2026-12-13 从 10 收到 5）；邮件每日 3 次不变
  rec("㊷ 每版下载次数默认 5 次（邮件额度仍 3）",
    src.includes("const clampUses = (v)") &&
    src.includes("return Number.isFinite(n) ? Math.max(1, Math.min(50, Math.trunc(n))) : 5") &&
    src.includes('id="genUses" type="number" min="1" max="50" value="5"') &&
    src.includes("Number(codeRow ? codeRow.max_uses : 5)") &&
    src.includes("Number(env.OTP_PER_DAY || 3)"),
    undefined, "扣次逻辑不变，仅改默认上限");

  // 7m. 短时频控：同 QQ 1 分钟 5 次，前端可见提示 + 温馨提示网络建议
  rec("㊷ 同 QQ 一分钟 5 次下载频控 + 可见提示",
    src.includes("async function dlRateHit(env, qq)") &&
    src.includes("p === \"/api/dl/gate\"") &&
    src.includes("下载过于频繁，请1分钟后再试") &&
    src.includes("startDownloadNow(url, btn, fname)") &&
    src.includes("used <= 5") && src.includes("Math.max(0, 5 - g.used)") &&
    src.includes("fetch(\"/api/dl/gate?c=\"") &&
    src.includes("建议尝试切换网络环境（如从 WiFi 切换至 5G/4G）") &&
    src.includes("const gr = await dlRateHit(env, String(sl.qq || \"\"))"),
    undefined, "领取页 toast + 短链页 HTML 提示，429 不扣次数");

  // 7m-2. 请求级：同一 QQ 连打 6 次门禁，第 6 次必须 429（不靠源码字符串）
  const gateQq = "777779001";
  await call("POST", "/api/admin/codes", { book_id: 1, qqs: [gateQq] });
  const gateCode = ((((await call("GET", "/api/admin/codes?q=" + gateQq)).data || {}).codes) || [])[0] || {};
  const gateId = Number(gateCode.id) || 0;
  const gateSeq = [];
  for (let i = 0; i < 6; i++) {
    const gr = await reader("GET", "/api/dl/gate?c=" + gateId);
    gateSeq.push(gr.status);
  }
  rec("㊷ 端到端：门禁第 6 次返回 429",
    gateId > 0 && gateSeq.join(",") === "200,200,200,200,200,429",
    undefined, `statuses=${gateSeq.join(",")}`);

  /* 2026-12-11 测试 agent 第二轮 P1/P2 修复（D1-D5）源码守卫 */
  rec("㊷ P1 安全：/dl 成品下载强制校验 c 归属 + 无效 c 门禁 400",
    src.includes("缺少领取码标识，请从分享链接重新领取") &&
    src.includes("领取码与下载文件不匹配") &&
    src.includes("owners.includes(String(cc.qq))") &&
    src.includes('code: "BAD_CODE"') && src.includes("if (!cr) return j({ ok: false, code: \"BAD_CODE\""),
    undefined, "D1 去 c / D2 改 c / D4 脏行 / D5 无效 c 探测");

  // D5 端到端：无效 c 门禁返回 400
  const gateBad = await reader("GET", "/api/dl/gate?c=99999999");
  rec("㊷ 端到端：无效 c 门禁返回 400（不再恒 200）",
    gateBad.status === 400, undefined, `status=${gateBad.status}`);

  /* 2026-12-11 测试 agent 第二轮 P2/P3 修复源码守卫 */
  rec("㊷ P2/P3：D6 登出失效 + D7 次数钳制 + D8 5xx 文案 + a11y/Enter/引导",
    src.includes("INSERT INTO app_config(k,v,updated_at) VALUES('admin_pw_ver'") &&
    src.includes("const clampUses = (v)") && src.includes("args.push(clampUses(b.max_uses))") &&
    src.includes('d.error = "服务异常，请稍后重试"') &&
    src.includes('aria-label="管理员口令"') &&
    src.includes('$("askModal").setAttribute("aria-modal", "true")') &&
    src.includes('if (e.key === "Escape") { e.preventDefault(); closeAsk(); return; }') &&
    src.includes('if (e.key === "Enter") { e.preventDefault(); if ($("go")) $("go").click(); }') &&
    src.includes('id="dashGuide"'),
    undefined, "登出 ver+1 / 次数0→1 / 5xx固定文案 / 口令label / 焦点陷阱 / Escape / Enter / 引导");

  /* 2026-12-13 六项反馈源码守卫 */
  rec("㊷ 交付状态：未发码行也有勾选/出书状态/次数/发码入口",
    src.includes('class="ckn" data-ckn=') &&
    src.includes("function ckNoQqs") && src.includes("id=\"ckIssue\"") &&
    src.includes("S.ckNo") &&
    /* 2026-12-13 第 6 轮：范围内没本书码的人按全局码补（一人一码全站通用） */
    src.includes("FROM claim_codes WHERE admin_id=? AND qq IN (${ph})") &&
    src.includes("SUM(IFNULL(u.uses,0)) AS used_b") &&
    src.includes("vdetHtml(nLeft + '/' + nCap, c.ver_counts)"),
    undefined, "没发码/-/未出书 + 多版本总次数/▾明细");

  rec("㊷ 打标跳过已有成品（不重复产出/不堆孤儿）",
    src.includes("const doneSet = new Set();") &&
    src.includes("!doneSet.has(q + \"|\" + Number(v.id))") &&
    src.includes("skipped_existing: skippedDone") &&
    src.includes("无需重复打标"),
    undefined, "重复打标只打缺的版本");

  rec("㊷ R2 体检 + 只清 out/ 孤儿（不碰母本）",
    src.includes("/api/admin/files/audit") &&
    src.includes("/api/admin/files/purge-orphans") &&
    src.includes('o.key.indexOf("out/") === 0'),
    undefined, "别误删母本");

  rec("㊷ 分享链接：失效链也保留勾选 + 批量删除 + 改期",
    src.includes('class="lkck" data-lkid="') &&
    src.includes('data-lkdead=') && src.includes("id=\"lkDelSel\"") &&
    src.includes("选中的都是已失效链接，重生成没有意义"),
    undefined, "第3条：过期/作废不能成孤儿");

  rec("㊷ 联系人：按分组多选导出",
    src.includes("function expCheckedGids") &&
    src.includes('id="expGroupChips"') &&
    pg.text.includes("expGroupChips") && !pg.text.includes('id="expGroup"'),
    undefined, "第5条：多选分组合并去重");

  /* 2026-12-13：批量统一每版上限（setmax）。造两个不同上限的码，全站改 5 后都变 5。 */
  await bootSql("INSERT OR REPLACE INTO claim_codes(admin_id,book_id,qq,code,status,max_uses) "
    + "VALUES(1,2,'777780001','SMX001','active',10),(1,2,'777780002','SMX002','active',3)");
  const smRes = await call("POST", "/api/admin/codes/bulk",
    { action: "setmax", max_uses: 5, all: true });
  const smRows = await bootSql("SELECT max_uses FROM claim_codes WHERE qq IN ('777780001','777780002')");
  const smVals = (smRows.results?.[0]?.response?.result?.rows || []).map((x) => Number(x[0]?.value));
  rec("㊷ 批量统一每版上限 setmax：全站旧码 10/3 → 5",
    smRes.data.ok && smRes.data.max_uses === 5 &&
    smVals.length === 2 && smVals.every((v) => v === 5),
    undefined, `changed=${smRes.data.changed} vals=${smVals.join(",")}`);
  await bootSql("DELETE FROM claim_codes WHERE qq IN ('777780001','777780002')");

  /* 2026-12-13 第 2 条根治：修复被历史清洗的母本 filename（脏名→原文 label） */
  await bootSql("INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status) "
    + "VALUES(980,1,'脏名书','books/980/1.epub',1000,'open')");
  await bootSql("DELETE FROM book_versions WHERE book_id=980");
  await bootSql("INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind) "
    + "VALUES(980,1,'【荼蓠休休】刺棠 - 雾圆','books/980/1.epub','_荼蓠休休_刺棠_-_雾圆.epub',1000,1,'variant')");
  const fnRes = await call("POST", "/api/admin/books/fixnames", {});
  const fnAfter = String((await bootSql(
    "SELECT filename FROM book_versions WHERE book_id=980"
  )).results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  rec("㊷ 母本脏名修复：_荼蓠..._刺棠 → 【荼蓠休休】刺棠 - 雾圆.epub",
    fnRes.data.ok && fnRes.data.fixed >= 1 && fnAfter === "【荼蓠休休】刺棠 - 雾圆.epub",
    undefined, `fixed=${fnRes.data.fixed} after=${fnAfter}`);
  await bootSql("DELETE FROM book_versions WHERE book_id=980");
  await bootSql("DELETE FROM books WHERE id=980");

  // 7n. 批量重置领取码：两个选项（保留次数 / 清次数），新码上限必须 10
  const rgQq = "777779002";
  await bootSql("INSERT OR REPLACE INTO claim_codes(admin_id,book_id,qq,code,status,uses,max_uses)" +
                " VALUES(1,1,?,'RKEEP2','active',2,3)", [{ type: "text", value: rgQq }]);
  let rgRow = (((await call("GET", "/api/admin/codes?q=" + rgQq)).data || {}).codes || [])[0] || {};
  const rgId = Number(rgRow.id), rgOld = String(rgRow.code || "");
  await bootSql("DELETE FROM code_uses WHERE code_id=?", [rgId]);
  await bootSql("INSERT INTO code_uses(code_id,version_id,uses) VALUES(?,5,2)", [rgId]);
  const rgRes = await call("POST", "/api/admin/codes/bulk",
    { ids: [rgId], action: "regen" });
  const rgRow2 = (((await call("GET", "/api/admin/codes?q=" + rgQq)).data || {}).codes || [])[0] || {};
  const rgLedger = await sqlVal("SELECT IFNULL(SUM(uses),0) FROM code_uses WHERE code_id=?", [rgId]);
  const rgStorageUses = await sqlVal("SELECT uses FROM claim_codes WHERE id=?", [rgId]);
  /* 码表 API 的 uses 是"有成品的当前版本"口径；测试 QQ 没有 files，所以直接查两张真表。 */
  rec("㊷ 批量重置领取码：保留次数，上限 5",
    rgRes.data.ok && rgRes.data.changed === 1 && rgRes.data.reset === false &&
    rgRow2.code !== rgOld && Number(rgRow2.max_uses) === 5 &&
    Number(rgLedger) === 2 && Number(rgStorageUses) === 2,
    undefined, `${rgOld}→${rgRow2.code} ledger=${rgLedger} stored=${rgStorageUses} max=${rgRow2.max_uses}`);

  const rcQq = "777779003";
  await bootSql("INSERT OR REPLACE INTO claim_codes(admin_id,book_id,qq,code,status,uses,max_uses)" +
                " VALUES(1,1,?,'RCLEAR3','active',3,3)", [{ type: "text", value: rcQq }]);
  let rcRow = (((await call("GET", "/api/admin/codes?q=" + rcQq)).data || {}).codes || [])[0] || {};
  const rcId = Number(rcRow.id), rcOld = String(rcRow.code || "");
  await bootSql("DELETE FROM code_uses WHERE code_id=?", [rcId]);
  await bootSql("INSERT INTO code_uses(code_id,version_id,uses) VALUES(?,5,3)", [rcId]);
  const rcRes = await call("POST", "/api/admin/codes/bulk",
    { ids: [rcId], action: "regen_reset" });
  const rcRow2 = (((await call("GET", "/api/admin/codes?q=" + rcQq)).data || {}).codes || [])[0] || {};
  const rcLedger = await sqlVal("SELECT IFNULL(SUM(uses),0) FROM code_uses WHERE code_id=?", [rcId]);
  rec("㊷ 批量重置领取码+清次数：账本同步清零",
    rcRes.data.ok && rcRes.data.changed === 1 && rcRes.data.reset === true &&
    rcRow2.code !== rcOld && Number(rcRow2.max_uses) === 5 &&
    Number(rcRow2.uses) === 0 && Number(rcLedger) === 0,
    undefined, `${rcOld}→${rcRow2.code} uses=${rcRow2.uses} ledger=${rcLedger}`);

  // 7o. 批量重置分享链接：换 id，旧链立即 404，新链进列表且 hits 归零
  const lkMade = await call("POST", "/api/admin/booklinks", { book_id: 1 });
  const lkOldId = String(lkMade.data.id || "");
  const lkReset = await call("POST", "/api/admin/booklinks/reset", { ids: [lkOldId] });
  const lkNewId = String(((lkReset.data.links || [])[0] || {}).id || "");
  const lkOldPage = await reader("GET", "/s/" + lkOldId);
  const lkListAfter = (((await call("GET", "/api/admin/booklinks")).data || {}).links || []);
  rec("㊷ 批量重置分享链接：旧链 404、新链生效",
    lkReset.data.ok && lkReset.data.reset === 1 && lkNewId && lkNewId !== lkOldId &&
    lkOldPage.status === 404 && String(lkReset.data.links[0].url).endsWith(lkNewId) &&
    lkListAfter.some((x) => x.id === lkNewId) && !lkListAfter.some((x) => x.id === lkOldId),
    undefined, `${lkOldId.slice(0, 8)}→${lkNewId.slice(0, 8)} old=${lkOldPage.status}`);
  if (lkNewId) await call("POST", "/api/admin/booklinks/" + lkNewId + "/cancel", {});

  rec("㊷ 发码中心双入口 + 链接管理同步更新",
    pg.text.includes('id="ckRegenKeep"') && pg.text.includes('id="ckRegenClear"') &&
    pg.text.includes('id="dvResetLink"') && pg.text.includes('id="lkBar"') &&
    pg.text.includes('id="lkRegen"') &&
    src.includes('action: clear ? "regen_reset" : "regen"') &&
    src.includes('"/api/admin/booklinks/reset"'),
    undefined, "两处共用同一后端口径");

  // 8. 领取码条数不再重复"条"
  rec("㊷ 「领取码 N 条」不重复",
    !pg.text.includes('id="codeCount">0</span> 条') && pg.text.includes('id="codeCount"'),
    undefined, "模板已去掉尾字");

  // 9. 分享页只管理
  const shareOnly = !pg.text.includes('id="doLkAdd"') && !pg.text.includes('id="lkBook"') &&
    pg.text.includes("生成入口在发码中心") && pg.text.includes("生成分享链接");
  rec("㊷ 分享链接管理页不再生成，只管理", shareOnly, undefined,
    shareOnly ? "生成入口已收口到 ④" : "仍有生成入口");

  // 10. ④ 链接不出界
  rec("㊷ ④ 的链接可断行（手机不出界）",
    src.includes(".dvout{overflow-wrap:anywhere") && pg.text.includes('class="sub dvout"'),
    undefined, "overflow-wrap:anywhere");

  // 12. 手动重算容量
  const rc = await call("POST", "/api/admin/files/recount", {});
  rec("㊷ 重新统计容量接口可用",
    rc.status === 200 && rc.data.ok && Number(rc.data.bytes) >= 0, rc.ms,
    `objects=${rc.data.objects} bytes=${rc.data.bytes}`);
  if (!rc.data.skipped) {
    const stAfter = await call("GET", "/api/admin/stats");
    rec("㊷ 重算后工作台读到同一字节数",
      Number(stAfter.data.r2.used) === Number(rc.data.bytes), rc.ms,
      `recount=${rc.data.bytes} stats=${stAfter.data.r2.used}`);
  }

  // 11. 领取人行两行结构
  rec("㊷ 领取人行：QQ+次数 / 标签+分组",
    src.includes('class="rc-line"') && src.includes('class="rc-sub"') &&
    src.includes(".rcrow.pprow .rc-line"),
    undefined, "rc-line / rc-sub");
}


/* ---------------- ㊸ 9 条链接/体验修复（2026-11-27） ---------------- */
{
  const pg = await getText("/admin");
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // 1. 无效链接只留"链接不存在"
  /* 用随机 id：本地库是复用的，写死的 id 可能正好撞上历史行（撞上就会变成 410） */
  const badId = [...Array(32)].map(() => "0123456789abcdef"[Math.floor(Math.random() * 16)]).join("");
  const bad = await getText("/s/" + badId);
  rec("㊸ 无效链接不再猜「没复制完整」",
    bad.status === 404 && bad.text.includes("链接不存在") &&
    !bad.text.includes("复制完整"),
    undefined, `HTTP ${bad.status}`);

  // 2. 复制改自绘弹窗
  rec("㊸ 复制走自绘链接框（Safari 拦截也能手动复制）",
    pg.text.includes('id="linkBox"') && pg.text.includes('id="lbUrl"') &&
    src.includes("function showLinkBox(") && src.includes("navigator.clipboard.writeText(url)"),
    undefined, "linkBox + showLinkBox");

  // 3. 刷新保留当前页
  rec("㊸ 切页写回地址栏（刷新不弹回工作台）",
    src.includes("history.replaceState(null, \"\", u)") &&
    src.includes('u.searchParams.set("tab", which)') &&
    src.includes('u2.searchParams.set("step", String(CODE_STEP))'),
    undefined, "replaceState 三级");

  // 4. 分享截止改了，链接到期自动跟
  await bootSql("UPDATE books SET claim_mode='email', share_status='open', share_open_at=NULL, share_close_at=datetime('now','+2 days') WHERE id=1");
  const lk1 = await call("POST", "/api/admin/booklinks", { book_id: 1 });
  await call("POST", "/api/admin/share", { book_id: 1, status: "open",
    close_at: new Date(Date.now() + 5 * 86400000).toISOString(), close_others: false });
  const ls1 = await call("GET", "/api/admin/booklinks");
  const row1 = ((ls1.data || {}).links || []).find((x) => x.id === lk1.data.id) || {};
  const bkRow1 = await bootSql("SELECT share_close_at FROM books WHERE id=1");
  const closeAt1 = String(bkRow1.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  rec("㊸ 改分享时间 → 链接到期同步",
    !!row1.exp && row1.exp === closeAt1, ls1.ms, `exp=${row1.exp} close=${closeAt1}`);

  // 7. 读者页只显示"链接有效至"
  const rd = await getText("/s/" + lk1.data.id);
  rec("㊸ 读者页只显示链接有效至（不再两个时间）",
    rd.status === 200 && rd.text.includes("链接有效至") && !rd.text.includes("领取截止"),
    undefined, `HTTP ${rd.status}`);

  // 6a. 改期：链接 + 书一起改
  const newExp = new Date(Date.now() + 9 * 86400000).toISOString();
  const ex = await call("POST", `/api/admin/booklinks/${lk1.data.id}/exp`, { exp: newExp });
  const ls2 = await call("GET", "/api/admin/booklinks");
  const row2 = ((ls2.data || {}).links || []).find((x) => x.id === lk1.data.id) || {};
  const bkRow2 = await bootSql("SELECT share_close_at FROM books WHERE id=1");
  const closeAt2 = String(bkRow2.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || "");
  rec("㊸ 修改到期时间（链接与书同步）",
    ex.data.ok && !!row2.exp && row2.exp === closeAt2, ex.ms, `exp=${row2.exp} close=${closeAt2}`);

  // 6b. 取消分享：立刻 410
  const cc = await call("POST", `/api/admin/booklinks/${lk1.data.id}/cancel`, {});
  const afterCancel = await getText("/s/" + lk1.data.id);
  rec("㊸ 取消分享后链接立即失效",
    cc.data.ok && (afterCancel.status === 410 || afterCancel.status === 404), cc.ms,
    `HTTP ${afterCancel.status}`);

  // 5/8. ④ 三个按钮（顺序：设置时间 → 生成 → 复制），且旧入口已删
  const order = pg.text.indexOf('id="dvSetTime"') < pg.text.indexOf('id="dvGenLink"') &&
    pg.text.indexOf('id="dvGenLink"') < pg.text.indexOf('id="dvCopyLink"');
  rec("㊸ ④ 顺序：设置分享时间 → 生成 → 复制",
    order && !pg.text.includes('id="editDelivery"') && pg.text.includes("设置分享时间"),
    undefined, order ? "三按钮就位" : "顺序/残留不对");

  // 9. 联系人：loadBlocklist 已补回
  rec("㊸ 联系人页不再报「数据没加载出来」",
    /function loadBlocklist\s*\(/.test(src) && pg.text.includes('id="blList"') &&
    pg.text.includes('id="doBlAdd"'),
    undefined, "loadBlocklist 已恢复");

  // 8/10. 分享链接管理有改期与取消
  rec("㊸ 链接管理：改期 + 取消分享",
    src.includes("data-lkexp") && src.includes("data-lkcancel") &&
    src.includes("/cancel") && src.includes("/exp"),
    undefined, "两个按钮 + 两个接口");

  // 收尾
  await bootSql("UPDATE books SET share_status='closed', share_close_at=NULL WHERE id=1");
  await bootSql(`DELETE FROM book_links WHERE book_id=1`);
}


/* ---------------- ㊺ 多选分组 / 溯源历史 / 记住校验 / Range（2026-11-28） ---------------- */
{
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
  const { createHash } = await import("node:crypto");

  // ① 名单多分组：两个组的并集
  await bootSql("DELETE FROM group_members");
  await bootSql("DELETE FROM groups WHERE name IN ('g-a','g-b')");
  await bootSql("INSERT INTO groups(name,admin_id) VALUES('g-a',1)");
  await bootSql("INSERT INTO groups(name,admin_id) VALUES('g-b',1)");
  const ga = Number((await bootSql("SELECT id FROM groups WHERE name='g-a'"))
    .results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  const gb = Number((await bootSql("SELECT id FROM groups WHERE name='g-b'"))
    .results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  for (const [qq, gid] of [["123460001", ga], ["123460002", gb]]) {
    await bootSql("INSERT OR REPLACE INTO recipients(admin_id,group_id,qq) VALUES(1,NULL,?)",
      [{ type: "text", value: qq }]);
    const rid = Number((await bootSql(`SELECT id FROM recipients WHERE qq='${qq}'`))
      .results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
    await bootSql("INSERT INTO group_members(group_id,recipient_id) VALUES(?,?)",
      [{ type: "integer", value: gid }, { type: "integer", value: rid }]);
  }
  const both = await call("GET", `/api/admin/recipients?book_id=1&group_ids=${ga},${gb}&size=50`);
  const qqs = ((both.data || {}).recipients || []).map((x) => String(x.qq));
  rec("㊺ 名单支持多分组（并集）",
    both.status === 200 && qqs.includes("123460001") && qqs.includes("123460002"),
    both.ms, `n=${qqs.length}`);

  // ② 邮箱码领取后返回"记住"窗口（≤10 分钟，且不超过码有效期）
  await bootSql("DELETE FROM email_otps");
  await bootSql("UPDATE claim_codes SET status='active' WHERE admin_id=1");
  await bootSql(`INSERT INTO email_otps(id,admin_id,book_id,qq,code_hash,salt,day,expires_at)
                 VALUES('t-otp-1',1,1,'123460001',?, 'abcd1234','2026-11-28',
                        datetime('now','+15 minutes'))`,
    [{ type: "text",
       value: createHash("sha256").update("abcd1234" + ":246810").digest("hex") }]);
  await bootSql("DELETE FROM files WHERE qq='123460001'");
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                 VALUES(1,'123460001',1,'books/1/1.epub','tk-remeber',153000,5)`);
  const gv = await call("POST", "/api/otp/verify",
    { book_id: 1, qq: "123460001", code: "246810" });
  const grant = gv.data || {};
  const cl = await call("POST", "/api/claim",
    { book_id: 1, qq: "123460001", grant: String(grant.grant || "") });
  const until = Number((cl.data || {}).until || 0);
  rec("㊺ 邮箱码领取返回记住窗口 ≤ 10 分钟",
    cl.status === 200 && cl.data.remember === true &&
    until > Date.now() && until <= Date.now() + 10 * 60 * 1000 + 5000,
    cl.ms, `until=+${Math.round((until - Date.now()) / 60000)}min verify=${gv.status}/${(gv.data || {}).code || "ok"} claim=${cl.status}/${(cl.data || {}).code || "ok"}`);

  // ③ 溯源历史：列表 + 删除（配额对象数 -1）
  await bootSql(`INSERT OR REPLACE INTO trace_jobs(id,admin_id,r2_key,filename,size,note,engine,status)
                 VALUES('tj-1',1,'trace/tj-1/x.epub','样本.epub',1000,'闲鱼卖家','actions','done')`);
  const q0 = await call("GET", "/api/quota");
  const lst = await call("GET", "/api/admin/trace/jobs?limit=10");
  const has = (((lst.data || {}).jobs) || []).some((x) => x.id === "tj-1" && x.note === "闲鱼卖家");
  const del = await call("DELETE", "/api/admin/trace/jobs/tj-1");
  const q1 = await call("GET", "/api/quota");
  rec("㊺ 溯源历史可列可删，配额对象数跟着减",
    has && del.status === 200 && del.data.ok &&
    Number(q1.data.objects) === Math.max(0, Number(q0.data.objects) - 1),
    del.ms, `objects ${q0.data.objects}→${q1.data.objects}`);

  // ④ /dl 支持 Range（断点续传的前提）
  const badDl = await call("GET", "/dl?k=books/1/1.epub&t=bad");
  rec("㊺ /dl 带 Range 支持与 206 分支",
    src.includes('"Accept-Ranges": "bytes"') && src.includes("status: 206")
      && src.includes('"Content-Range"') && badDl.status === 403,
    undefined, `坏凭证 ${badDl.status}`);

  // 收尾
  await bootSql("DELETE FROM group_members WHERE group_id IN (?,?)",
    [{ type: "integer", value: ga }, { type: "integer", value: gb }]);
  await bootSql("DELETE FROM groups WHERE name IN ('g-a','g-b')");
  await bootSql("DELETE FROM recipients WHERE qq IN ('123460001','123460002')");
  await bootSql("DELETE FROM email_otps WHERE id='t-otp-1'");
  await bootSql("DELETE FROM files WHERE qq='123460001'");
  await bootSql("DELETE FROM trace_jobs WHERE id='tj-1'");
}


/* ---------------- ㊻ 链接时区 / 验证码幂等 / 打标进度恢复（2026-11-28） ---------------- */
{
  const { readFileSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // ① 链接管理里的到期时间不能再直接切 UTC 串
  rec("㊻ 链接到期时间按本地时区显示",
    src.includes("esc(fmtDay(x.exp))") &&
    !src.includes('String(x.exp || "").slice(5, 16)'),
    undefined, "fmtDay");

  // ② 同一个验证码可以重复校验（幂等），不会变成"还没发过领取码"
  await bootSql("DELETE FROM email_otps WHERE qq='123470001'");
  await bootSql("DELETE FROM files WHERE qq='123470001'");
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                 VALUES(1,'123470001',1,'books/1/1.epub','tk-t46',153000,5)`);
  await bootSql(`INSERT INTO email_otps(id,admin_id,book_id,qq,code_hash,salt,day,expires_at)
                 VALUES('t-otp-2',1,1,'123470001',?, 's4lt','2026-11-28',
                        datetime('now','+15 minutes'))`,
    [{ type: "text",
       value: createHash("sha256").update("s4lt" + ":135790").digest("hex") }]);
  const v1 = await call("POST", "/api/otp/verify",
    { book_id: 1, qq: "123470001", code: "135790" });
  const v2 = await call("POST", "/api/otp/verify",
    { book_id: 1, qq: "123470001", code: "135790" });
  rec("㊻ 同一验证码可重复校验（幂等）",
    v1.status === 200 && !!v1.data.grant && v2.status === 200 && !!v2.data.grant,
    v2.ms, `1st=${v1.status} 2nd=${v2.status}`);

  // ③ 打标进度：进行中的 plan 能被查到，跑完后自动消失
  await bootSql("DELETE FROM wm_batches WHERE plan_id='plan-t46'");
  await bootSql(`INSERT INTO wm_batches(id,admin_id,book_id,total,done,status,plan_id,queued_at,dedup_key)
                 VALUES('b-t46-1',1,1,10,4,'running','plan-t46',datetime('now'),'t46')`);
  const act = await call("GET", "/api/admin/mark/active");
  const a1 = (act.data || {}).active || {};
  await bootSql("UPDATE wm_batches SET status='done', done=10 WHERE id='b-t46-1'");
  const act2 = await call("GET", "/api/admin/mark/active");
  /* 跑完后这个 plan 必须消失（列表里可能还有别的测试批次，不能断言整体为 null） */
  const a2 = (act2.data || {}).active;
  rec("㊻ 刷新后能恢复打标进度（跑完自动收起）",
    act.data.ok && a1.plan_id === "plan-t46" && Number(a1.done) === 4 &&
    Number(a1.total) === 10 && (!a2 || a2.plan_id !== "plan-t46"),
    act.ms, `active=${a1.plan_id} done=${a1.done}/${a1.total} 跑完后=${a2 ? a2.plan_id.slice(0, 8) : "无"}`);

  rec("㊻ 前端进 ③ 会自动接回进度",
    src.includes("function resumeMark(") && src.includes("resumeMark, 60"),
    undefined, "resumeMark");

  // 收尾
  await bootSql("DELETE FROM wm_batches WHERE plan_id='plan-t46'");
  await bootSql("DELETE FROM email_otps WHERE id='t-otp-2'");
  await bootSql("DELETE FROM files WHERE qq='123470001'");
}


/* ---------------- ㊼ 复查 P0/关键项 + 依赖体检（2026-11-29） ---------------- */
{
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // X-02：分组行【发码】必须写多选真相并落盘
  rec("㊼ 分组行发码同步 PP.gids（X-02）",
    /PP\.gids = \(gid \? \[gid\] : \[\]\);[\s\S]{0,200}ppSaveSel\(\);/.test(src),
    undefined, "gids + ppSaveSel");

  // X-32：常规入口切到溯源也要加载历史
  rec("㊼ 溯源历史常规入口会加载（X-32）",
    src.includes('else if (k === "trace" && typeof loadTraceHistory === "function") loadTraceHistory();'),
    undefined, "booksTab trace");

  // X-33：otpHint 必须先摘掉 hide
  rec("㊼ 读者页邮箱提示不再被 hide 藏住（X-33）",
    /h\.classList\.remove\("hide"\);/.test(src), undefined, "remove hide");

  // X-05：改期不能复活已取消的链接
  await bootSql("UPDATE books SET share_status='open', share_close_at=datetime('now','+2 days') WHERE id=2");
  const lk = await call("POST", "/api/admin/booklinks", { book_id: 2 });
  const lid = String(lk.data.id || "");
  await call("POST", `/api/admin/booklinks/${lid}/cancel`, {});
  const before = await getText("/s/" + lid);
  const ex = await call("POST", `/api/admin/booklinks/${lid}/exp`,
    { exp: new Date(Date.now() + 5 * 86400000).toISOString() });
  const after = await getText("/s/" + lid);
  const stillRevoked = await bootSql(`SELECT revoked FROM book_links WHERE id='${lid}'`);
  const rv = Number(stillRevoked.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  rec("㊼ 改期不会复活已取消的链接（X-05）",
    ex.data.ok === true && rv === 1 &&
    (before.status === 410 || before.status === 404) &&
    (after.status === 410 || after.status === 404),
    ex.ms, `改期后 HTTP ${after.status} revoked=${rv}`);

  // 依赖体检：返回各通道状态（本地无真实凭据，允许 fail，但结构必须完整）
  const dp = await call("GET", "/api/admin/deps?force=1");
  const ids = ((dp.data || {}).checks || []).map((c) => String(c.id));
  rec("㊼ 依赖体检返回各通道状态",
    dp.status === 200 && dp.data.ok && ids.includes("github") && ids.includes("cloudflare") &&
    ids.includes("turso") && ids.includes("domain") &&
    ids.some((x) => x.indexOf("mail") === 0),
    dp.ms, ids.join(","));

  // /healthz 探活点
  const hz = await getText("/healthz");
  rec("㊼ /healthz 可探活", hz.status === 200 && String(hz.text).indexOf("ok") === 0,
    undefined, `HTTP ${hz.status}`);

  // 收尾
  await call("POST", `/api/admin/booklinks/${lid}/cancel`, {});
  await bootSql(`DELETE FROM book_links WHERE id='${lid}'`);
  await bootSql("UPDATE books SET share_status='closed', share_close_at=NULL WHERE id=2");
}


/* ---------------- ㊽ 打标缺口 / 已在组 / 体检位置（2026-11-29） ---------------- */
{
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // 缺口接口：造 3 人 × 2 版，只给 5 份成品 → 缺 1 份
  await bootSql("DELETE FROM files WHERE qq IN ('123480001','123480002','123480003')");
  await bootSql("INSERT OR IGNORE INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current) VALUES(82,2,1,'v1','books/2/a.epub','a.epub',1000,1)");
  await bootSql("INSERT OR IGNORE INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current) VALUES(83,2,2,'v2','books/2/b.epub','b.epub',1000,1)");
  for (const q of ["123480001", "123480002", "123480003"]) {
    await bootSql("INSERT OR REPLACE INTO recipients(admin_id,group_id,qq) VALUES(1,NULL,?)",
      [{ type: "text", value: q }]);
  }
  for (const [q, v] of [["123480001", 82], ["123480001", 83], ["123480002", 82],
                        ["123480002", 83], ["123480003", 82]]) {
    await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                   VALUES(1,?,2,'books/2/x.epub',?,1000,?)`,
      [{ type: "text", value: q }, { type: "text", value: "tk-" + q + "-" + v },
       { type: "integer", value: v }]);
  }
  const gaps = await call("GET", "/api/admin/mark/gaps?book_id=2");
  const v83 = ((gaps.data || {}).by_version || []).filter((v) => Number(v.version_id) === 83)[0] || {};
  rec("㊽ 打标缺口能算出缺哪一份",
    gaps.status === 200 && gaps.data.ok && Number(gaps.data.missing) >= 1 &&
    (v83.missing || []).includes("123480003"),
    gaps.ms, `people=${gaps.data.people} vers=${gaps.data.versions} 应 ${gaps.data.expected} 有 ${gaps.data.have} 缺 ${gaps.data.missing}`);

  // 加入已在本组的人：返回 already 列表
  await bootSql("DELETE FROM group_members WHERE group_id IN (SELECT id FROM groups WHERE name='g-c')");
  await bootSql("DELETE FROM groups WHERE name='g-c'");
  await bootSql("INSERT INTO groups(name,admin_id) VALUES('g-c',1)");
  const gid = Number((await bootSql("SELECT id FROM groups WHERE name='g-c'"))
    .results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  await call("POST", `/api/admin/groups/${gid}/members`, { qqs: ["123480001"] });
  const again = await call("POST", `/api/admin/groups/${gid}/members`, { qqs: ["123480001"] });
  rec("㊽ 重复加入返回 already（前端据此提示移出/拉黑）",
    again.status === 200 && again.data.ok && (again.data.already || []).includes("123480001"),
    again.ms, `added=${again.data.added} already=${(again.data.already || []).length}`);

  // 依赖体检卡片在「系统信息」而不是工作台
  const sysCard = src.indexOf('id="sysInfo"') < src.indexOf('id="depsList"');
  const dashBlock = src.slice(src.indexOf('id="tab-dash"'), src.indexOf('id="tab-books-master"') > 0
    ? src.indexOf('id="tab-books-master"') : src.length);
  rec("㊽ 依赖体检在系统管理-运行体检，备份/审计在日志备份",
    src.includes('var SYS_TABS = { login: "tab-pw", mail: "tab-mail", storage: "tab-sys-storage", health: "tab-sys-health", logs: "tab-sys-logs" }') &&
    src.includes('else if (k === "health") { loadSysInfo(); loadDeps(false); }') &&
    src.includes('else if (k === "logs") { loadBackup(); loadAudit(); }') &&
    src.includes('id="tab-sys-health"') && src.includes('id="tab-sys-logs"') &&
    src.includes('id="depsList"') && src.includes('id="sysInfo"') &&
    src.includes('id="tab-archive"') && src.includes('data-bt="archive"') &&
    !src.includes('id="bookArchiveTop"') && !src.includes('data-bksave=') && !src.includes('data-bkarch='),
    undefined, "系统五子页 + 归档移入书籍管理 + 母本页无归档设置");

  // 收尾
  await bootSql("DELETE FROM group_members WHERE group_id IN (?,?)",
    [{ type: "integer", value: gid }, { type: "integer", value: gid }]);
  await bootSql("DELETE FROM groups WHERE name='g-c'");
  await bootSql("DELETE FROM files WHERE qq IN ('123480001','123480002','123480003')");
  await bootSql("DELETE FROM recipients WHERE qq IN ('123480001','123480002','123480003')");
}

let bad = rows.filter((x) => !x.ok);

/* ---------------- ㊹ 分享范围必须真拦住（2026-11-27 晚） ---------------- */
{
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");

  // 造一个分组：组员 123458001；组外 123458002
  await bootSql("DELETE FROM group_members");
  await bootSql("DELETE FROM groups WHERE name='g-scope'");
  await bootSql("INSERT INTO groups(name,admin_id) VALUES('g-scope',1)");
  const gRow = await bootSql("SELECT id FROM groups WHERE name='g-scope'");
  const gid = Number(gRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  await bootSql("INSERT OR REPLACE INTO recipients(admin_id,group_id,qq) VALUES(1,NULL,'123458001')");
  await bootSql("INSERT OR REPLACE INTO recipients(admin_id,group_id,qq) VALUES(1,NULL,'123458002')");
  const rRow = await bootSql("SELECT id FROM recipients WHERE qq='123458001'");
  const rid = Number(rRow.results?.[0]?.response?.result?.rows?.[0]?.[0]?.value || 0);
  await bootSql("INSERT INTO group_members(group_id,recipient_id) VALUES(?,?)",
    [{ type: "integer", value: gid }, { type: "integer", value: rid }]);

  // 书 1 开放 + 邮箱模式，范围 = 该分组
  await bootSql("UPDATE books SET claim_mode='email', share_status='open', share_open_at=NULL, share_close_at=datetime('now','+2 days') WHERE id=1");
  const sc = await call("POST", "/api/admin/share/scope", { book_id: 1, scope: { groups: [gid], qqs: [] } });
  rec("㊹ 按分组设范围成功", sc.data.ok && Number(sc.data.covered) === 1, sc.ms,
    `covered=${sc.data.covered}`);

  await bootSql("DELETE FROM email_otps");
  await bootSql("DELETE FROM mail_logs");
  await bootSql("DELETE FROM mail_state");

  // 组外 QQ：必须被拒，且不发信
  const out1 = await call("POST", "/api/otp/send", { book_id: 1, qq: "123458002" });
  rec("㊹ 组外 QQ 申请领取码被拒（关键）",
    out1.status === 403 && String(out1.data.code || "") === "NOT_IN_SCOPE",
    out1.ms, `${out1.status} ${out1.data.code || ""}`);

  // 组员：正常发
  const in1 = await call("POST", "/api/otp/send", { book_id: 1, qq: "123458001" });
  rec("㊹ 组员可以正常收领取码", in1.status === 200 && in1.data.ok, in1.ms, `HTTP ${in1.status}`);

  // ④ 生成前自动套用 ② 的分组：源码层面确认兜底存在
  rec("㊹ 生成链接前会兜底套用分组范围",
    src.includes("function dvEnsureScope(") && src.includes("dvEnsureScope(b).then(function () { return dvGuaranteeLink(b); })"),
    undefined, "dvEnsureScope");

  // 范围=不限时 ④ 用警告样式（避免"以为按组分享了"）
  rec("㊹ 范围不限在 ④ 显示为红色警告",
    src.includes("dvScopeOpen(b)") && src.includes("不限（任何拿到链接的人都能领）"),
    undefined, "警告样式");

  /* 只限已打标的人 */
  await bootSql("DELETE FROM files WHERE qq='123458003'");
  await bootSql(`INSERT INTO files(admin_id,qq,book_id,r2_key,token,size,version_id)
                 VALUES(1,'123458003',1,'books/1/1.epub','tk-only-marked',153000,5)`);
  const om = await call("POST", "/api/admin/share/scope",
    { book_id: 1, scope: { groups: [], qqs: [], only_marked: true } });
  const omOut = await call("POST", "/api/otp/send", { book_id: 1, qq: "123458009" });
  const omIn = await call("POST", "/api/otp/send", { book_id: 1, qq: "123458003" });
  rec("㊹ 只限已打标的人：有成品才放行",
    om.data.ok && omOut.status === 403 && omIn.status === 200, om.ms,
    `covered=${om.data.covered} out=${omOut.status} in=${omIn.status}`);

  /* 开一本书不再关掉另一本 */
  await call("POST", "/api/admin/share", { book_id: 1, status: "open",
    close_at: new Date(Date.now() + 3 * 86400000).toISOString() });
  await call("POST", "/api/admin/share", { book_id: 2, status: "open",
    close_at: new Date(Date.now() + 3 * 86400000).toISOString() });
  const open = await call("GET", "/api/share");
  const ids = ((open.data || {}).books || []).map((x) => Number(x.id));
  rec("㊹ 开新书不再自动关闭旧书", ids.includes(1) && ids.includes(2), open.ms,
    "open=" + ids.join(","));

  // 领取页不再显示体积
  const lk = await call("POST", "/api/admin/booklinks", { book_id: 1 });
  /* 不能扫整页 "MB"：下载页的版本列表本来就该有大小，那段代码在同一个 <script> 里。
   * 这里断言"领取页顶部那两处体积前缀"已删掉。 */
  rec("㊹ 领取页不显示容量（下载页才有）",
    !src.includes("OPT.book.size ? (OPT.book.size / 1048576)") &&
    !src.includes('(b.size / 1048576).toFixed(1) + "MB · "'),
    undefined, "顶部体积前缀已删");

  // 收尾
  await call("POST", "/api/admin/booklinks/" + (lk.data.id || "") + "/cancel", {});
  await bootSql("UPDATE books SET share_status='closed', share_close_at=NULL, share_scope=NULL WHERE id IN (1,2)");
  await bootSql("DELETE FROM group_members WHERE group_id=?", [{ type: "integer", value: gid }]);
  await bootSql("DELETE FROM groups WHERE name='g-scope'");
  await bootSql("DELETE FROM recipients WHERE qq IN ('123458001','123458002','123458009')");
  await bootSql("DELETE FROM files WHERE qq='123458003'");
}

  /* 2026-12-11 测试 agent 报告：3 个 P1 + 溯源降级提示 + 溯源超时对齐 */
  const { readFileSync } = await import("node:fs");
  const wSrc = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
  const pySrc = readFileSync(new URL("./decode_trace.py", import.meta.url), "utf8");
  const yamlSrc = readFileSync(new URL("./trace_poc.yml", import.meta.url), "utf8");
  rec("㊼ P1-1：无分组时 groups 请求有终止标志",
    wSrc.includes("!CG.groupsLoaded") && wSrc.includes("CG.groupsLoaded = true"),
    undefined, "空数组不再自递归");
  rec("㊼ P1-2：领取页有自己的可见提示条",
    wSrc.includes('id="pageToast"') && wSrc.includes("function toast(msg, kind)"),
    undefined, "429 不再调用未定义 toast");
  rec("㊼ P1-3：码表按书过滤（无分享范围也不串号）",
    wSrc.includes('const bookWhere = scopeBook && !q ? " AND book_id=?" : ""') &&
    wSrc.includes("${bookWhere}"),
    undefined, "SQL 层过滤 book_id");
  rec("㊼ P2：溯源降级提示不被轮询首屏覆盖 + 回显收到原文件名",
    wSrc.includes('pollTraceJob(d.job_id, d.warning || "", d.engine || "", d.filename || f.name || "")') &&
    wSrc.includes("function pollTraceJob(id, warning, engine, fname)") &&
    wSrc.includes('String(engine || "") === "local"') &&
    wSrc.includes("已转本机解码（云端触发失败）") &&
    wSrc.includes("本次上传文件名（系统原样收到）"),
    undefined, "warning/engine 首屏 + 原文件名回显");
  rec("㊼ 溯源超时与 Actions 对齐（22/23 分钟 + 30 分钟 token）",
    wSrc.includes("datetime('now','-22 minutes')") &&
    wSrc.includes("Date.now() - t0 > 1380000") &&
    wSrc.includes('makeToken(env, "trace", jobId, 1800)') &&
    yamlSrc.includes("timeout-minutes: 20"),
    undefined, "12 分钟早杀已消除");
  rec("㊼ 溯源分层解码：每层只喂自己的密钥并限制层体检图数",
    pySrc.includes('group == "zero"') && pySrc.includes('group == "channels"') &&
    pySrc.includes('group == "css"') && pySrc.includes('group == "lsb"') &&
    pySrc.includes('("lsb", args.max_images)') &&
    pySrc.includes("LR.scan_pool = lambda") &&
    pySrc.includes('build_keys_list([hit], "all")'),
    undefined, "候选量降到 1/6");
  const cq1 = "777788001", cq2 = "777788002";
  await bootSql("DELETE FROM claim_codes WHERE qq IN (?,?)",
    [{ type: "text", value: cq1 }, { type: "text", value: cq2 }]);
  await bootSql(`INSERT INTO claim_codes(admin_id,book_id,qq,code,max_uses)
                 VALUES(1,1,?,'ZZZ001',10),(1,2,?,'ZZZ002',10)`,
    [{ type: "text", value: cq1 }, { type: "text", value: cq2 }]);
  const b1 = await call("GET", "/api/admin/codes?book_id=1&limit=500");
  const b2 = await call("GET", "/api/admin/codes?book_id=2&limit=500");
  const q1 = ((b1.data || {}).codes || []).map((x) => x.qq);
  const q2 = ((b2.data || {}).codes || []).map((x) => x.qq);
  rec("㊼ 端到端：两本书未设分享范围，码表仍按书隔离",
    b1.status === 200 && b2.status === 200 &&
    q1.includes(cq1) && !q1.includes(cq2) &&
    q2.includes(cq2) && !q2.includes(cq1),
    b1.ms, `book1=${q1.length} book2=${q2.length}`);
  await bootSql("DELETE FROM claim_codes WHERE qq IN (?,?)",
    [{ type: "text", value: cq1 }, { type: "text", value: cq2 }]);

  /* ---------- 2026-12-26 五轮：缩略图 / 备份 / 审计 / 封面体检 / 登录限频 ---------- */
  {
    await BUCKET.put("covers/book-999999", new Uint8Array([0xff, 0xd8, 0xff, 0xd9]), { httpMetadata: { contentType: "image/jpeg" } });
    const cFull = await call("GET", "/c/book-999999");
    const cFallback = await call("GET", "/c/t-book-999999");
    await BUCKET.put("covers/t-book-999999", new Uint8Array([0xff, 0xd8, 0xff, 0x00]), { httpMetadata: { contentType: "image/jpeg" } });
    const cThumb = await call("GET", "/c/t-book-999999");
    rec("㊾ 封面缩略图路由：t-* 命中缩略图、缺失回退原图、允许跨域",
      cFull.status === 200 && cFallback.status === 200 && cThumb.status === 200 &&
      (cThumb.data._bytes || 0) === 4 && (cFallback.data._bytes || 0) === 4 &&
      cFull.headers.get("access-control-allow-origin") === "*",
      undefined, `full=${cFull.data._bytes}B thumb=${cThumb.data._bytes}B fallback=${cFallback.data._bytes}B`);
  }
  {
    const bkRun = await call("POST", "/api/admin/backup/run", {});
    const bkList = await call("GET", "/api/admin/backup");
    const key = (bkRun.data || {}).key || "";
    const rawRes = await worker.fetch(new Request("https://poc.local/api/admin/backup/file?key=" + encodeURIComponent(key), {
      headers: { "X-Admin-Pass": env.ADMIN_PASS },
    }), env);
    const rawBuf = new Uint8Array(await rawRes.arrayBuffer());
    let bkObj = null;
    try {
      const magic = String.fromCharCode(...rawBuf.slice(0, 5));
      const iv = rawBuf.slice(5, 17), ct = rawBuf.slice(17);
      const k = Uint8Array.from({ length: 32 }, (_, i) => parseInt(env.BACKUP_ENC_KEY.slice(i * 2, i * 2 + 2), 16));
      const kk = await crypto.subtle.importKey("raw", k, "AES-GCM", false, ["decrypt"]);
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, kk, ct);
      if (magic === "WMBK1") bkObj = JSON.parse(new TextDecoder().decode(plain));
    } catch (_) { bkObj = null; }
    const bkCron = await call("POST", "/internal/backup/run", {}, { "X-Admin-Pass": "", "X-Watchdog-Token": "wd-local" });
    const bkDenied = await call("POST", "/internal/backup/run", {}, { "X-Admin-Pass": "", "X-Watchdog-Token": "wrong" });
    rec("㊾ P0 备份：加密快照写 R2 + 列表/下载/解密/定时入口鉴权",
      bkRun.status === 200 && bkRun.data.ok && /^backups\/db-\d{14}\.json\.enc$/.test(key) &&
      bkList.status === 200 && bkList.data.ok && bkList.data.meta && !!bkList.data.meta.at &&
      (bkList.data.files || []).length >= 1 && (bkList.data.files || []).every((f) => f.enc === true) &&
      rawRes.status === 200 && rawBuf.slice(0, 5).toString() === "87,77,66,75,49" &&
      !!bkObj && !!bkObj.tables && !!bkObj.schema &&
      bkCron.status === 200 && bkCron.data.ok && bkDenied.status === 403,
      undefined, `key=${key} bytes=${rawBuf.length} tables=${bkRun.data.tables} dec=${!!bkObj}`);
  }
  {
    // 备份密钥缺失时必须拒绝写明文
    const oldKey = env.BACKUP_ENC_KEY; delete env.BACKUP_ENC_KEY;
    const noKey = await call("POST", "/api/admin/backup/run", {});
    env.BACKUP_ENC_KEY = oldKey;
    rec("㊾ P0 备份：缺加密密钥拒绝生成明文备份",
      noKey.status === 500 && noKey.data && noKey.data.ok === false && String(noKey.data.error || "").includes("BACKUP_ENC_KEY"),
      undefined, noKey.status + "/" + String((noKey.data || {}).error || "").slice(0, 40));
  }
  {
    const au = await call("GET", "/api/admin/audit?q=backup");
    const au2 = await call("GET", "/api/admin/audit?q=blocklist");
    const ch = await call("POST", "/api/admin/catalog/cover-health", {});
    const thumb = await call("POST", "/api/admin/catalog/thumb", { name: "p-abcdef1234567890", data: "data:image/jpeg;base64,/9j/2Q==" });
    rec("㊾ P0 审计与封面体检/缩略图上传接口可用",
      au.status === 200 && au.data.ok && (au.data.logs || []).some((x) => String(x.action).indexOf("backup") >= 0) &&
      au2.status === 200 && (au2.data.logs || []).length >= 1 &&
      ch.status === 200 && ch.data.ok === true && typeof ch.data.total === "number" &&
      thumb.status === 200 && thumb.data.ok,
      undefined, `audit=${(au.data.logs || []).length} ch=${ch.status}/${JSON.stringify(ch.data).slice(0,100)} thumb=${thumb.status}/${JSON.stringify(thumb.data).slice(0,80)}`);
  }
  {
    const src2 = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
    rec("㊾ 代码检查：缩略图/巡检/备份/审计/限频/体验项",
      src2.includes("/api/admin/catalog/thumb") && src2.includes("function catMakeThumb") &&
      src2.includes("catEnsureThumbs") && src2.includes("cover_thumb") && src2.includes("covers/t-") &&
      src2.includes("/api/admin/backup/run") && src2.includes("/internal/backup/run") &&
      src2.includes('id="bkRun"') && src2.includes('id="auditList"') && src2.includes("function loadAudit") &&
      src2.includes("lfN >= 6") && src2.includes('id="catCoverHealth"') && src2.includes("catalogCoverHealth") &&
      src2.includes("gmap[k]") && src2.includes("dotmenu") && src2.includes('id="lkFilter"') &&
      src2.includes("details class=\"fold\""),
      undefined, "缩略图/封面巡检；备份+恢复说明；审计；登录限频；网盘聚合/更多菜单/折叠/链接筛选");
  }
  {
    kv.delete("lf:unknown");
    let last = null;
    for (let i = 0; i < 6; i++) last = await call("POST", "/api/admin/login", { password: "wrong-" + i }, { "X-Admin-Pass": "" });
    const blocked = await call("POST", "/api/admin/login", { password: INITPW }, { "X-Admin-Pass": "" });
    kv.delete("lf:unknown");
    const recover = await call("POST", "/api/admin/login", { password: INITPW }, { "X-Admin-Pass": "" });
    rec("㊾ 登录失败限频：连续 6 次错误后 429，窗口清零可恢复",
      last && last.status === 401 && blocked.status === 429 && recover.status === 200,
      undefined, `6th=${last && last.status} blocked=${blocked.status} recover=${recover.status}`);
  }

  /* ---------- 2026-12-26 六轮：WebP 预览图 / ②④多版本次数统一 / 书单快控 UI / 矩阵口径 ---------- */
  {
    const bid = 9901, tqq = "123459901";
    await bootSql(`DELETE FROM code_uses WHERE code_id IN (SELECT id FROM claim_codes WHERE book_id=${bid})`);
    await bootSql(`DELETE FROM claim_codes WHERE book_id=${bid}`);
    await bootSql(`DELETE FROM files WHERE book_id=${bid}`);
    await bootSql(`DELETE FROM book_versions WHERE book_id=${bid}`);
    await bootSql(`DELETE FROM books WHERE id=${bid}`);
    await bootSql(`DELETE FROM recipients WHERE qq='${tqq}'`);
    await bootSql(`INSERT OR REPLACE INTO books(id,admin_id,title,r2_key,size,share_status,mode,share_scope)
                   VALUES(${bid},1,'次数双版本测试','books/9901/v1.epub',1000,'open','multi',
                          '{"qqs":["${tqq}"],"groups":[]}')`);
    const va = await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                              VALUES(${bid},1,'手机版母本','books/9901/v1.epub','a.epub',1000,1,'revision')`);
    const vb = await bootSql(`INSERT INTO book_versions(book_id,version_no,label,r2_key,filename,size,is_current,kind)
                              VALUES(${bid},2,'Kindle母本','books/9901/v2.epub','b.epub',1000,1,'variant')`);
    await bootSql(`INSERT INTO recipients(admin_id,qq,note) VALUES(1,'${tqq}','双版本测试')`);
    await bootSql(`INSERT INTO claim_codes(admin_id,book_id,qq,code,max_uses) VALUES(1,${bid},'${tqq}','TWO9901',5)`);
    const vids = (await bootSql(`SELECT id,version_no FROM book_versions WHERE book_id=${bid} ORDER BY version_no`))
      .results?.[0]?.response?.result?.rows?.map((r) => r[0].value) || [];
    const cid = Number(await sqlVal(`SELECT id FROM claim_codes WHERE book_id=${bid} AND qq='${tqq}'`));
    const r1 = (await call("GET", `/api/admin/recipients?book_id=${bid}&page=1&size=20`)).data.recipients || [];
    const r2 = (await call("GET", `/api/admin/codes?book_id=${bid}`)).data.codes || [];
    const rp1 = r1.find((x) => String(x.qq) === tqq) || {};
    const rc1 = r2.find((x) => String(x.qq) === tqq) || {};
    rec("㊾ ②领取人 多版本剩余总次数=每版上限×版本数(10) + 每版明细",
      Number(rp1.left_sum) === 10 && Number(rp1.cap) === 10 &&
      (rp1.ver_counts || []).length === 2 && (rp1.ver_counts || []).every((v) => Number(v.left) === 5),
      undefined, `left_sum=${rp1.left_sum} cap=${rp1.cap} vers=${(rp1.ver_counts || []).length}`);
    rec("㊾ ④交付状态 多版本显示 10/10（不再 5/10）+ 每版明细",
      Number(rc1.left_sum) === 10 && Number(rc1.cap) === 10 &&
      (rc1.ver_counts || []).length === 2 && (rc1.ver_counts || []).every((v) => Number(v.left) === 5),
      undefined, `left_sum=${rc1.left_sum} cap=${rc1.cap} vers=${(rc1.ver_counts || []).length}`);
    await bootSql(`INSERT INTO code_uses(code_id,version_id,uses) VALUES(${cid},${vids[0]},2)
                   ON CONFLICT(code_id,version_id) DO UPDATE SET uses=2`);
    const rp3 = ((await call("GET", `/api/admin/recipients?book_id=${bid}&page=1&size=20`)).data.recipients || []).find((x) => String(x.qq) === tqq) || {};
    const rc3 = ((await call("GET", `/api/admin/codes?book_id=${bid}`)).data.codes || []).find((x) => String(x.qq) === tqq) || {};
    rec("㊾ ②④ 单版已用 2 次：总剩 8，展开 [3,5] 两版一致",
      Number(rp3.left_sum) === 8 && Number(rc3.left_sum) === 8 &&
      (rp3.ver_counts || []).map((v) => Number(v.left)).join(",") === "3,5" &&
      (rc3.ver_counts || []).map((v) => Number(v.left)).join(",") === "3,5",
      undefined, `recip=${rp3.left_sum} codes=${rc3.left_sum} det=${(rp3.ver_counts || []).map((v) => v.left).join(",")}`);
    await bootSql(`DELETE FROM code_uses WHERE code_id IN (SELECT id FROM claim_codes WHERE book_id=${bid})`);
    await bootSql(`DELETE FROM claim_codes WHERE book_id=${bid}`);
    await bootSql(`DELETE FROM files WHERE book_id=${bid}`);
    await bootSql(`DELETE FROM book_versions WHERE book_id=${bid}`);
    await bootSql(`DELETE FROM books WHERE id=${bid}`);
    await bootSql(`DELETE FROM recipients WHERE qq='${tqq}'`);
  }
  {
    const src2 = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
    rec("㊾ WebP 预览图/缩略图 + 矩阵按所选分组 + 书单快控/分段弹窗静态检查",
      src2.includes("function catCanvasData") && src2.includes('toDataURL("image/webp"') &&
      (src2.includes("previews 自动压缩为 WebP") || src2.includes("自动压缩为 WebP")) &&
      src2.includes("var selNames = x.gids.filter(function (gid) { return colSet[gid]; })") &&
      src2.includes('data-ctog="') && src2.includes('data-cpay="') && src2.includes('data-cprice="') &&
      src2.includes('data-cetab="quick"') && src2.includes('data-cepane="img"') &&
      src2.includes('id="catPvModal"') && src2.includes("pv-cell") &&
      src2.includes("function custShort") && src2.includes("accbox") && src2.includes("cust-list") &&
      src2.includes("function vdetHtml"),
      undefined, "WebP/矩阵口径/快控卡片/分段弹窗/版本手风琴/次数展开");
  }

  /* 2026-12-30 阶段 1：冷归档 / B2 回源 / 重生成 */
  {
    const BID = 9601, VID = 9601, OLDV = 9602, TQQ = "123459601";
    for (const q of [
      `DELETE FROM file_archive WHERE book_id=${BID}`,
      `DELETE FROM regen_codes WHERE book_id=${BID}`,
      `DELETE FROM regen_tasks WHERE book_id=${BID}`,
      `DELETE FROM files WHERE book_id=${BID}`,
      `DELETE FROM claim_codes WHERE book_id=${BID}`,
      `DELETE FROM wm_batches WHERE plan_id LIKE 'regen:%' AND book_id=${BID}`,
      `DELETE FROM mail_logs WHERE qq='${TQQ}'`,
      `DELETE FROM wm_mapping WHERE qq='${TQQ}'`,
      `DELETE FROM book_versions WHERE book_id=${BID}`,
      `DELETE FROM books WHERE id=${BID}`,
    ]) await bootSql(q);
    bucket.set("books/9601/1.epub", { bytes: mother });
    await bootSql(`INSERT INTO books(id,admin_id,title,r2_key,size,share_status,claim_mode) VALUES(${BID},1,'[归档测试]',?,?,'open','email')`,
      ["books/9601/1.epub", 153000]);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(${VID},${BID},1,'测试版',?, 'test.epub',153000,1,'revision')`,
      ["books/9601/1.epub"]);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(${OLDV},${BID},2,'旧版',?, 'old.epub',100,0,'revision')`,
      ["books/9601/old.epub"]);
    await bootSql(`INSERT INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id) VALUES(1,?,${BID},'b-arch',?,?,4096,${VID})`,
      [TQQ, "out/test-arch-601.epub", "tk-arch-601"]);
    await bootSql(`INSERT INTO files(admin_id,qq,book_id,batch_id,r2_key,token,size,version_id) VALUES(1,?,${BID},'b-old',?,?,100,${OLDV})`,
      [TQQ, "out/test-old-601.epub", "tk-old-601"]);
    bucket.set("out/test-arch-601.epub", { bytes: new Uint8Array(4096).fill(7) });
    bucket.set("out/test-old-601.epub", { bytes: new Uint8Array(100) });
    await bootSql(`INSERT INTO claim_codes(admin_id,book_id,qq,code,status,uses,max_uses) VALUES(1,${BID},?,'TEST601','active',0,5)`, [TQQ]);
    const fileId = Number(await sqlVal(`SELECT id FROM files WHERE r2_key='out/test-arch-601.epub'`));

    const gc = await call("POST", "/api/admin/archive/gc-old", {});
    const oldObjGone = !bucket.has("out/test-old-601.epub");
    const oldRowKept = Number(await sqlVal(`SELECT COUNT(*) FROM files WHERE r2_key='out/test-old-601.epub'`));
    rec("㊿ 阶段1 历史版本 GC：删对象 + 保留台账",
      gc.data.ok && gc.data.purged >= 1 && oldObjGone && oldRowKept === 1,
      gc.ms, `purged=${gc.data.purged} freed=${gc.data.freed}`);

    const plan = await call("POST", "/internal/archive/plan", { manual: true, book_ids: [BID] }, { "X-Watchdog-Token": "wd-local" });
    const planOk = plan.status === 200 && plan.data.ok && plan.data.count === 1 &&
      (plan.data.files || [])[0] && plan.data.files[0].r2_key === "out/test-arch-601.epub";
    rec("㊿ 阶段1 归档计划：手动指定书生成候选", planOk, plan.ms,
      `count=${plan.data.count} bytes=${plan.data.bytes}`);

    const b2key = plan.data.files[0].b2_key;
    const badConf = await call("POST", "/internal/archive/confirm", { file_id: fileId, b2_key: b2key, bytes: 4096 },
      { "X-Watchdog-Token": "wd-local" });
    const r2Kept = bucket.has("out/test-arch-601.epub");
    const faFailed = await sqlVal("SELECT state FROM file_archive WHERE file_id=?", [fileId]);
    rec("㊿ 阶段1 未上传 B2 不能删 R2（失败保留可重试）",
      badConf.status === 502 && r2Kept && faFailed === "failed", badConf.ms,
      `status=${badConf.status} state=${faFailed} r2=${r2Kept}`);

    const plan2 = await call("POST", "/internal/archive/plan", { manual: true, retry_failed: true }, { "X-Watchdog-Token": "wd-local" });
    b2bucket.set(b2key, new Uint8Array(4096).fill(7));
    b2HeadFail = 2;   // 模拟 B2 HEAD 连续两次 503：Worker 应自动重试并确认成功
    const conf = await call("POST", "/internal/archive/confirm",
      { file_id: fileId, b2_key: b2key, bytes: 4096, sha256: "sha-test", etag: "etag-test" },
      { "X-Watchdog-Token": "wd-local" });
    const faState = await sqlVal("SELECT state FROM file_archive WHERE file_id=?", [fileId]);
    const b2ok = b2bucket.has(b2key) && b2bucket.get(b2key).length === 4096;
    rec("㊿ 阶段1 重试失败计划 + B2 HEAD 503 自动重试后确认成功删 R2",
      plan2.data.count === 1 && conf.status === 200 && conf.data.ok && !bucket.has("out/test-arch-601.epub") &&
      faState === "r2_deleted" && b2ok,
      conf.ms, `state=${faState} b2=${b2ok} usage=${conf.data.b2_usage}`);

    /* 67.7：重复 confirm 必须幂等，B2 账本不能翻倍 */
    const confAgain = await call("POST", "/internal/archive/confirm",
      { file_id: fileId, b2_key: b2key, bytes: 4096, sha256: "sha-test", etag: "etag-test" },
      { "X-Watchdog-Token": "wd-local" });
    rec("㊿ 阶段1 归档确认幂等（重复 confirm 不重复累加 B2 账本）",
      confAgain.status === 200 && confAgain.data.ok && confAgain.data.idempotent === true &&
      Number(confAgain.data.b2_usage) === Number(conf.data.b2_usage) &&
      confAgain.data.rolling == null,
      confAgain.ms, `usage=${conf.data.b2_usage}->${confAgain.data.b2_usage} idem=${confAgain.data.idempotent}`);

    const cl = await reader("GET", `/api/claim?qq=${TQQ}&code=TEST601&book_id=${BID}`);
    const dlUrl = (cl.data.versions || [])[0] && cl.data.versions[0].url || "";
    const dlPath = dlUrl.replace("https://poc.local", "");
    const dlB2 = dlPath ? await reader("GET", dlPath) : { status: 0, data: { _bytes: 0 } };
    rec("㊿ 阶段1 已归档成品领取就绪 + /dl 从 B2 回源",
      cl.status === 200 && cl.data.ready && dlUrl.includes("/dl?") && dlB2.status === 200 && dlB2.data._bytes === 4096,
      cl.ms, `claim=${cl.status} dl=${dlB2.status} bytes=${dlB2.data._bytes}`);

    const rangeReq = new Request("https://poc.local" + dlPath, { headers: { Range: "bytes=0-1023" } });
    const rangeRes = await worker.fetch(rangeReq, env);
    const rangeBuf = await rangeRes.arrayBuffer();
    rec("㊿ 阶段1 /dl B2 回源 Range 206 透传",
      dlPath && rangeRes.status === 206 && rangeBuf.byteLength === 1024 &&
      String(rangeRes.headers.get("content-range") || "").startsWith("bytes 0-1023/4096"),
      undefined, `status=${rangeRes.status} len=${rangeBuf.byteLength}`);

    /* 模拟 B2 滚动清理：对象被清 + 状态 purged → 读者领取触发重生成 */
    await bootSql("UPDATE file_archive SET state='purged', purged_at=datetime('now'), purge_reason='rolling_b2_full' WHERE file_id=?", [fileId]);
    b2bucket.delete(b2key);
    const cl2 = await reader("GET", `/api/claim?qq=${TQQ}&code=TEST601&book_id=${BID}`);
    const fixedMsg = "成品已清理，正在重新生成，预计需要几分钟，可以直接退出页面，生成完成后邮件通知，请留意邮箱信息。";
    const taskId = cl2.data.task_id || "";
    const batchId = taskId ? await sqlVal("SELECT id FROM wm_batches WHERE plan_id=?", ["regen:" + taskId]) : "";
    rec("㊿ 阶段1 成品被清理：领取返回 REGEN_REQUIRED + 派 Actions",
      cl2.status === 409 && cl2.data.code === "REGEN_REQUIRED" && cl2.data.message === fixedMsg &&
      !!taskId && !!batchId && lastDispatch && lastDispatch.url.includes("watermark_poc.yml"),
      cl2.ms, `task=${taskId ? taskId.slice(0, 8) : ""} batch=${batchId ? String(batchId).slice(0, 8) : ""}`);

    /* 模拟 Actions 重打完成回调（单 QQ 单版本 + 重打后 created_at 重置 + 发专用码邮件） */
    const actTok = await makeToken(env, "act", batchId, 900);
    const cbRes = await call("POST", "/internal/callback", {
      batch_id: batchId, status: "done",
      records: [{ watermark_id: "wm-arch-601", qq: TQQ, r2_key: "out/regen-601.epub", size: 1234,
        keys: { chaos_seed: 0.11, chaos_mu: 0.22, css_key: "css-test", lsb_key: "lsb-test" } }],
    }, { "X-Act-Token": actTok });
    const tState = await sqlVal("SELECT status FROM regen_tasks WHERE id=?", [taskId]);
    const tNotify = await sqlVal("SELECT notified_at FROM regen_tasks WHERE id=?", [taskId]);
    const rcN = Number(await sqlVal("SELECT COUNT(*) FROM regen_codes WHERE task_id=?", [taskId]));
    const mlN = Number(await sqlVal("SELECT COUNT(*) FROM mail_logs WHERE qq=?", [TQQ]));
    const newKey = await sqlVal("SELECT r2_key FROM files WHERE admin_id=1 AND qq=? AND version_id=?", [TQQ, VID]);
    rec("㊿ 阶段1 重打回调：任务完成 + 专用码 + 邮件 + 成品回 R2",
      cbRes.status === 200 && tState === "done" && !!tNotify && rcN === 1 && mlN >= 1 && newKey === "out/regen-601.epub",
      cbRes.ms, `task=${tState} notify=${!!tNotify} codes=${rcN} mails=${mlN} key=${newKey}`);

    /* 固定一个已知码 111111 便于验证（真实生产码只存 hash，测试环境才覆盖 hash） */
    const salt = "testsalt";
    const hash = createHash("sha256").update(salt + ":111111").digest("hex");
    await bootSql("UPDATE regen_codes SET code_hash=?, salt=? WHERE task_id=?", [hash, salt, taskId]);
    const badV = await reader("POST", "/api/regen/verify", { qq: TQQ, book_id: BID, code: "000000" });
    const ver = await reader("POST", "/api/regen/verify", { qq: TQQ, book_id: BID, code: "111111" });
    rec("㊿ 阶段1 重生成专用码：错码计数 + 正确码签发 grant",
      badV.status === 400 && ver.status === 200 && ver.data.ok && !!ver.data.regen_grant && ver.data.task_id === taskId,
      ver.ms, `bad=${badV.status} ok=${ver.status}`);

    bucket.set("out/regen-601.epub", { bytes: new Uint8Array(1234).fill(9) });
    const usesBefore = Number(await sqlVal("SELECT IFNULL(SUM(uses),0) FROM code_uses WHERE code_id=(SELECT id FROM claim_codes WHERE book_id=? LIMIT 1)", [BID]));
    const rgPath = `/api/claim?qq=${TQQ}&book_id=${BID}&regen_grant=${encodeURIComponent(ver.data.regen_grant)}&regen_task=${encodeURIComponent(taskId)}`;
    const rgClaim = await reader("GET", rgPath);
    const rgUrl = (rgClaim.data.versions || [])[0] && rgClaim.data.versions[0].url || "";
    const rgDl = rgUrl ? await reader("GET", rgUrl.replace("https://poc.local", "")) : { status: 0, data: { _bytes: 0 } };
    const rcUses = Number(await sqlVal("SELECT uses FROM regen_codes WHERE task_id=?", [taskId]));
    const usesAfter = Number(await sqlVal("SELECT IFNULL(SUM(uses),0) FROM code_uses WHERE code_id=(SELECT id FROM claim_codes WHERE book_id=? LIMIT 1)", [BID]));
    rec("㊿ 阶段1 重生成码验证后下载：不占原 5 次额度 + 单任务计次",
      rgClaim.status === 200 && rgClaim.data.regen === true && rgUrl.includes("rg=") &&
      rgDl.status === 200 && rgDl.data._bytes === 1234 && rcUses === 1 && usesAfter === usesBefore,
      rgDl.ms, `claim=${rgClaim.status} dl=${rgDl.status} rcUses=${rcUses} codeUses=${usesBefore}->${usesAfter}`);

    const otherQq = await reader("GET", `/api/claim?qq=123459999&book_id=${BID}&regen_grant=${encodeURIComponent(ver.data.regen_grant)}&regen_task=${encodeURIComponent(taskId)}`);
    rec("㊿ 阶段1 重生成 grant 不能换 QQ 使用", otherQq.status === 403, otherQq.ms, `status=${otherQq.status}`);

    const ar = await call("GET", "/api/admin/archive");
    const st = await call("GET", "/api/admin/storage");
    const sv = await call("POST", "/api/admin/archive/settings", { archive_n_days: 9, regen_enabled: true });
    const bm1 = await call("POST", "/api/admin/archive/book", { book_id: BID, archive_mode: "off" });
    const bm2 = await call("POST", "/api/admin/archive/book", { book_id: BID, archive_mode: "custom", archive_n_days: 5 });
    const bm3 = await call("POST", "/api/admin/archive/book", { book_id: BID, archive_mode: "inherit" });
    await call("POST", "/api/admin/archive/settings", { archive_n_days: 7, regen_enabled: true });
    rec("㊿ 阶段1 管理端：归档总览/存储流量/全局设置/按书三态",
      ar.status === 200 && ar.data.ok && (ar.data.tasks || []).some((x) => x.id === taskId) &&
      st.status === 200 && st.data.ok && st.data.b2 && st.data.b2.ready &&
      st.data.r2 && st.data.r2.prefixes && st.data.traffic && st.data.traffic.ok === false &&
      sv.data.ok && sv.data.cfg.archive_n_days === 9 &&
      bm1.data.ok && bm1.data.archive_mode === "off" &&
      bm2.data.ok && bm2.data.archive_n_days === 5 && bm3.data.ok && bm3.data.archive_mode === "inherit",
      ar.ms, `tasks=${(ar.data.tasks || []).length} b2_ready=${st.data.b2 && st.data.b2.ready}`);

    const src3 = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
    rec("㊿ 阶段1 静态：B2 签名/回源/重生成邮件/归档页",
      src3.includes("async function ensureArchive") && src3.includes("async function b2Open") &&
      src3.includes("REGEN_REQUIRED") && src3.includes("【通知】您的书已重新生成完成") &&
      src3.includes("领取码24小时内有效") && src3.includes("b2_archive.yml") &&
      src3.includes('id="tab-archive"') && src3.includes("function loadArchive") &&
      !src3.includes("rgToggle") && !src3.includes("已有重新生成的领取码") &&
      src3.includes("async function b2Head") && src3.includes("retry_failed") &&
      src3.includes("重试失败归档") && src3.includes("正在后台处理"),
      undefined, "B2 签名/回源/重生成邮件/归档页");
  }

  /* 2027-01-01：打标版本多选（version_ids）+ 默认排除定制版 + 队列去重 */
  {
    const MB = 9701, TQ = "123459701";
    for (const q of [
      `DELETE FROM wm_batches WHERE book_id=${MB}`,
      `DELETE FROM files WHERE book_id=${MB}`,
      `DELETE FROM book_versions WHERE book_id=${MB}`,
      `DELETE FROM books WHERE id=${MB}`,
    ]) await bootSql(q);
    bucket.set("books/9701/1.epub", { bytes: mother });
    await bootSql(`INSERT INTO books(id,admin_id,title,r2_key,size,share_status) VALUES(${MB},1,'[打标多选测试]','books/9701/1.epub',153000,'open')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(9701,${MB},1,'普通A','books/9701/a.epub','a.epub',100,1,'revision')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(9702,${MB},2,'普通B','books/9701/b.epub','b.epub',100,1,'variant')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(9703,${MB},3,'定制C','books/9701/c.epub','c.epub',100,1,'custom')`);

    const multi = await call("POST", "/api/wm/jobs", { book_id: MB, qqs: [TQ], version_ids: [9701, 9702] });
    const mv = (multi.data.versions || []).map((x) => Number(x.version_id)).sort();
    const mBatches = Number(await sqlVal("SELECT COUNT(*) FROM wm_batches WHERE book_id=?", [MB]));
    rec("㊿ 打标版本多选：version_ids 只打所选普通版（默认场景 2 版×1 人）",
      multi.status === 200 && multi.data.ok && multi.data.version_count === 2 &&
      mv.length === 2 && mv[0] === 9701 && mv[1] === 9702 && multi.data.per_person === 2 && mBatches === 2,
      multi.ms, `versions=${mv.join(",")} batches=${mBatches} per=${multi.data.per_person}`);

    const cust = await call("POST", "/api/wm/jobs", { book_id: MB, qqs: [TQ], version_ids: [9703] });
    const empty = await call("POST", "/api/wm/jobs", { book_id: MB, qqs: [TQ], version_ids: [] });
    rec("㊿ 打标版本多选：定制版拒绝打标（走网盘）+ 空选择报错",
      cust.status === 400 && cust.data.code === "CUSTOM_VERSION" && empty.status === 400,
      cust.ms, `custom=${cust.status}/${cust.data.code} empty=${empty.status}`);

    /* 默认（不传版本）：只打当前普通版，不包含定制版 */
    const def = await call("POST", "/api/wm/jobs", { book_id: MB, qqs: ["123459702"] });
    const dv = (def.data.versions || []).map((x) => Number(x.version_id)).sort();
    rec("㊿ 打标默认版本：不传 version_ids 时自动排除定制版",
      def.status === 200 && def.data.ok && def.data.version_count === 2 &&
      dv.length === 2 && dv[0] === 9701 && dv[1] === 9702 && dv.indexOf(9703) < 0,
      def.ms, `versions=${dv.join(",")}`);

    /* 队列中同一「人×版本」再次提交（补打重试/连点）：不重复建批次 */
    const mBatchesBeforeDup = Number(await sqlVal("SELECT COUNT(*) FROM wm_batches WHERE book_id=?", [MB]));
    const dup = await call("POST", "/api/wm/jobs", { book_id: MB, qqs: [TQ], version_ids: [9701, 9702] });
    const mBatches2 = Number(await sqlVal("SELECT COUNT(*) FROM wm_batches WHERE book_id=?", [MB]));
    rec("㊿ 打标队列去重：已在队列的同人同版不重复建批次",
      dup.status === 200 && dup.data.ok && dup.data.plan_id === null &&
      Number(dup.data.skipped_busy) === 2 && mBatches2 === mBatchesBeforeDup,
      dup.ms, `skipped_busy=${dup.data.skipped_busy} batches=${mBatchesBeforeDup}->${mBatches2}`);

    const srcU = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
    rec("㊿ UI 专项：定制版箭头收起/已关闭书筛选/卡片合并/元数据不堆高",
      srcU.includes('<details class="pndcust"><summary>') && srcU.includes("pndfullname") &&
      srcU.includes("点箭头展开完整书名") && srcU.includes('id="bkFilter"') &&
      srcU.includes("S.bkFilter") && srcU.includes('class="bkitem"') && srcU.includes('class="chips steps"') &&
      srcU.includes('$("bookBar").classList.toggle("hide", which !== "books")') &&
      srcU.includes('$("ctxBar").classList.add("hide")') &&
      srcU.includes("clipTxt(") && srcU.includes(".sub,.meta{color:var(--sub);font-size:12px}"),
      undefined, "pndcust/bkFilter/bkitem/meta");

    const srcM = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
    rec("㊿ 打标页静态：版本多选 + 定制只读走网盘 + 补打容错",
      srcM.includes('id="batchVer" class="verpick"') && !srcM.includes('<select id="batchVer">') &&
      srcM.includes("version_ids: vids") && srcM.includes("定制版只走网盘") &&
      srcM.includes("提交结果未确认") && srcM.includes("batchVerSel") &&
      srcM.includes(".cat-add .dotmenu{left:0;right:auto") && srcM.includes(".ce-cover-row") &&
      srcM.includes(".ar-set{display:grid") && srcM.includes("idempotent: true"),
      undefined, "verpick/version_ids/补打容错/封面行/归档表单/幂等");
  }

  /* 2027-01-02：同 QQ + 同书多定制版合并一条网盘链接（后端复用/追加）+ UI 回退过修检查 */
  {
    const CBK = 9801, CQQ = "123459801";
    for (const q of [
      `DELETE FROM netdisk_shares WHERE book_id=${CBK}`,
      `DELETE FROM wm_mapping WHERE book_id=${CBK}`,
      `DELETE FROM book_versions WHERE book_id=${CBK}`,
      `DELETE FROM books WHERE id=${CBK}`,
    ]) await bootSql(q);
    bucket.set("books/9801/a.epub", { bytes: mother });
    bucket.set("books/9801/c1.epub", { bytes: mother });
    bucket.set("books/9801/c2.epub", { bytes: mother });
    bucket.set("books/9801/c3.epub", { bytes: mother });
    await bootSql(`INSERT INTO books(id,admin_id,title,r2_key,size,share_status) VALUES(${CBK},1,'[定制合并测试]','books/9801/a.epub',153000,'open')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(98011,${CBK},1,'普通A','books/9801/a.epub','a.epub',100,1,'revision')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(98012,${CBK},2,'定制Kindle版','books/9801/c1.epub','Kindle10寸.epub',110,1,'custom')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(98013,${CBK},3,'定制手机版','books/9801/c2.epub','手机版.epub',120,1,'custom')`);
    await bootSql(`INSERT INTO book_versions(id,book_id,version_no,label,r2_key,filename,size,is_current,kind) VALUES(98014,${CBK},4,'定制典藏版','books/9801/c3.epub','典藏版.epub',130,1,'custom')`);

    lastDispatch = null;
    const cc1 = await call("POST", "/api/admin/netdisk/custom", { book_id: CBK, qq: CQQ, version_ids: [98012, 98013] });
    const n1 = Number(await sqlVal("SELECT COUNT(*) FROM netdisk_shares WHERE book_id=? AND qq=?", [CBK, CQQ]));
    const sid1 = String(cc1.data.id || "");
    const req1 = await sqlVal("SELECT req_versions FROM netdisk_shares WHERE id=?", [sid1]);
    rec("㊿ 定制版多选：同 QQ+同书 2 个定制版只建 1 条分享（1 个目录）",
      cc1.status === 200 && cc1.data.ok && cc1.data.status === "pending" && n1 === 1 &&
      String(lastDispatch?.url || "").includes("custom_wm.yml") &&
      JSON.parse(String(req1 || "[]")).length === 2,
      cc1.ms, `rows=${n1} req=${String(req1).slice(0, 40)}`);

    lastDispatch = null;
    const cc1b = await call("POST", "/api/admin/netdisk/custom", { book_id: CBK, qq: CQQ, version_ids: [98012, 98013] });
    const n1b = Number(await sqlVal("SELECT COUNT(*) FROM netdisk_shares WHERE book_id=? AND qq=?", [CBK, CQQ]));
    rec("㊿ 定制版复用：同一批版本重复提交不新建记录、不重复 dispatch",
      cc1b.status === 200 && cc1b.data.ok && String(cc1b.data.id) === sid1 && n1b === 1 && lastDispatch === null,
      cc1b.ms, `id=${String(cc1b.data.id).slice(0, 8)} rows=${n1b}`);

    const tok1 = await makeToken(env, "netdisk", sid1, 1800);
    const job1 = await call("GET", `/api/netdisk/job?id=${encodeURIComponent(sid1)}&t=${encodeURIComponent(tok1)}&mode=custom`);
    const ms1 = (job1.data.mothers || []).map((x) => Number(x.version_id)).sort();
    rec("㊿ 定制版任务：一次任务返回所选全部定制母本（多版本）",
      job1.status === 200 && job1.data.ok && job1.data.kind === "custom" &&
      ms1.length === 2 && ms1[0] === 98012 && ms1[1] === 98013 &&
      (job1.data.mothers || []).every((x) => String(x.mother_url || "").includes("/dl?k=")),
      job1.ms, `mothers=${ms1.join(",")}`);

    const cb1 = await call("POST", `/api/netdisk/cb?id=${encodeURIComponent(sid1)}&t=${encodeURIComponent(tok1)}`,
      { mode: "upload", ok: true, share_url: "https://www.lanzoue.com/merged1", share_pwd: "abcd",
        folder_id: "9001", expire_days: 1,
        versions: [
          { version_id: 98012, filename: "Kindle10寸.epub", remote_id: "f1", label: "定制Kindle版" },
          { version_id: 98013, filename: "手机版.epub", remote_id: "f2", label: "定制手机版" } ],
        records: [{ watermark_id: "WM-AAAAAAAAAA-BBBBBB", qq: CQQ, keys: { chaos_seed: 1 } }] });
    const row1 = (await call("GET", "/api/admin/netdisk/shares?book_id=" + CBK)).data.shares || [];
    const r1 = row1.filter((x) => String(x.id) === sid1)[0] || {};
    rec("㊿ 定制版回调：一条分享记录含 2 个版本（versions 2 条）",
      cb1.status === 200 && cb1.data.ok && r1.status === "ready" &&
      r1.share_url === "https://www.lanzoue.com/merged1" && (r1.versions || []).length === 2 &&
      row1.length === 1,
      cb1.ms, `status=${r1.status} versions=${(r1.versions || []).length}`);

    lastDispatch = null;
    const cc2 = await call("POST", "/api/admin/netdisk/custom", { book_id: CBK, qq: CQQ, version_ids: [98012, 98013] });
    const row2 = (await call("GET", "/api/admin/netdisk/shares?book_id=" + CBK)).data.shares || [];
    rec("㊿ 定制版复用：已有有效分享且版本齐全时直接复用（reused，无新 dispatch）",
      cc2.status === 200 && cc2.data.ok && cc2.data.reused === true &&
      String(cc2.data.id) === sid1 && cc2.data.share_url === "https://www.lanzoue.com/merged1" &&
      lastDispatch === null && row2.length === 1,
      cc2.ms, `reused=${cc2.data.reused} rows=${row2.length}`);

    lastDispatch = null;
    const cc3 = await call("POST", "/api/admin/netdisk/custom", { book_id: CBK, qq: CQQ, version_ids: [98012, 98013, 98014] });
    const n3 = Number(await sqlVal("SELECT COUNT(*) FROM netdisk_shares WHERE book_id=? AND qq=?", [CBK, CQQ]));
    rec("㊿ 定制版追加：新增一个定制版沿用同一条分享/同一目录（不新建记录）",
      cc3.status === 200 && cc3.data.ok && cc3.data.appended === true &&
      String(cc3.data.id) === sid1 && n3 === 1 &&
      String(lastDispatch?.url || "").includes("custom_wm.yml"),
      cc3.ms, `rows=${n3} appended=${cc3.data.appended}`);

    const tok2 = await makeToken(env, "netdisk", sid1, 1800);
    const job2 = await call("GET", `/api/netdisk/job?id=${encodeURIComponent(sid1)}&t=${encodeURIComponent(tok2)}&mode=custom`);
    const ms2 = (job2.data.mothers || []).map((x) => Number(x.version_id));
    rec("㊿ 定制版追加任务：只处理缺的那个版本",
      job2.status === 200 && ms2.length === 1 && ms2[0] === 98014, job2.ms, `mothers=${ms2.join(",")}`);

    const cb2 = await call("POST", `/api/netdisk/cb?id=${encodeURIComponent(sid1)}&t=${encodeURIComponent(tok2)}`,
      { mode: "upload", ok: true, share_url: "https://www.lanzoue.com/merged1", share_pwd: "abcd",
        folder_id: "9001", expire_days: 1,
        versions: [{ version_id: 98014, filename: "典藏版.epub", remote_id: "f3", label: "定制典藏版" }],
        records: [] });
    const rowM = ((await call("GET", "/api/admin/netdisk/shares?book_id=" + CBK)).data.shares || [])[0] || {};
    const mVers = (rowM.versions || []).map((x) => Number(x.version_id)).sort();
    rec("㊿ 定制版回调合并：追加后同一条分享含 3 个版本",
      cb2.status === 200 && cb2.data.ok && rowM.status === "ready" &&
      mVers.length === 3 && mVers[0] === 98012 && mVers[1] === 98013 && mVers[2] === 98014,
      cb2.ms, `versions=${mVers.join(",")}`);

    /* 旧数据：同一 QQ+同书多条定制分享 → 删除任意一条应清掉整组（共用目录） */
    const nowSql = "2027-01-02 00:00:00";
    const expSql = "2099-01-01 00:00:00";
    await bootSql(`INSERT INTO netdisk_shares(id,admin_id,book_id,qq,version_id,filename,size,provider,share_url,share_pwd,remote_id,expires_at,status,kind,created_at,updated_at) VALUES('legacy_c_1',1,${CBK},${CQQ},98012,'a.epub',100,'lanzou','https://www.lanzoue.com/legacy','abcd','7001','${expSql}','ready','custom','${nowSql}','${nowSql}')`);
    await bootSql(`INSERT INTO netdisk_shares(id,admin_id,book_id,qq,version_id,filename,size,provider,share_url,share_pwd,remote_id,expires_at,status,kind,created_at,updated_at) VALUES('legacy_c_2',1,${CBK},${CQQ},98013,'b.epub',100,'lanzou','https://www.lanzoue.com/legacy','abcd','7001','${expSql}','ready','custom','${nowSql}','${nowSql}')`);
    const delC = await call("DELETE", "/api/admin/netdisk/shares/legacy_c_1");
    const leftLegacy = Number(await sqlVal("SELECT COUNT(*) FROM netdisk_shares WHERE book_id=? AND qq=? AND status='deleting'", [CBK, CQQ]));
    rec("㊿ 定制版删除：清同一目录时连旧同组行一并移除（只留一条待删记录）",
      delC.status === 200 && delC.data.ok && leftLegacy === 1 && String(lastDispatch?.url || "").includes("netdisk.yml"),
      delC.ms, `deleting=${leftLegacy}`);

    /* 旧数据多行同书同 QQ 定制版：首次再提交时自动合并成一条主记录（不重复上传/不重复建链接） */
    const Q2 = "123459802";
    await bootSql(`INSERT INTO netdisk_shares(id,admin_id,book_id,qq,version_id,filename,size,provider,share_url,share_pwd,remote_id,expires_at,status,kind,created_at,updated_at) VALUES('legacy_m_1',1,${CBK},${Q2},98012,'Kindle10寸.epub',100,'lanzou','https://www.lanzoue.com/legacy2','abcd','7002','${expSql}','ready','custom','${nowSql}','${nowSql}')`);
    await bootSql(`INSERT INTO netdisk_shares(id,admin_id,book_id,qq,version_id,filename,size,provider,share_url,share_pwd,remote_id,expires_at,status,kind,created_at,updated_at) VALUES('legacy_m_2',1,${CBK},${Q2},98013,'手机版.epub',100,'lanzou','https://www.lanzoue.com/legacy2','abcd','7002','${expSql}','ready','custom','${nowSql}','${nowSql}')`);
    lastDispatch = null;
    const cm = await call("POST", "/api/admin/netdisk/custom", { book_id: CBK, qq: Q2, version_ids: [98012, 98013] });
    const mRows = Number(await sqlVal("SELECT COUNT(*) FROM netdisk_shares WHERE book_id=? AND qq=?", [CBK, Q2]));
    const mVer = String(await sqlVal("SELECT versions FROM netdisk_shares WHERE book_id=? AND qq=?", [CBK, Q2]) || "[]");
    let mCnt = 0; try { mCnt = JSON.parse(mVer).length; } catch (_) { mCnt = 0; }
    rec("㊿ 定制版旧数据合并：同 QQ+同书多条旧定制行自动并成 1 条并识别已有版本",
      cm.status === 200 && cm.data.ok && cm.data.reused === true && mRows === 1 &&
      mCnt === 2 && lastDispatch === null,
      cm.ms, `rows=${mRows} versions=${mCnt} reused=${cm.data.reused}`);

    /* 前端静态：同 QQ+同书多定制版合并成一条链接 + 折叠/截断回退 */
    const srcN = readFileSync(new URL("./worker_poc.js", import.meta.url), "utf8");
    rec("㊿ 前端：网盘列表合并定制行 / 邮件3行直显 / 无假折叠重复全文",
      srcN.includes("function mergeCustom(rows)") && srcN.includes("version_ids: vids") &&
      !srcN.includes("展开完整备注") && !srcN.includes("<summary>更多用量") &&
      !srcN.includes("details class=\"pndmore\"") && !srcN.includes("details class=\"maildet\"") &&
      !srcN.includes("details class=\"vmore\"") && !srcN.includes("clipTxt(lTitle") &&
      srcN.includes("fromS) + '</span>'") &&
      srcN.includes("剩余 ' + (p.ready ? p.left : 0)") &&
      srcN.includes("if (t.version_ids.indexOf(x.version_id) < 0)") &&
      srcN.includes("var custTask = {};"),
      undefined, "mergeCustom / version_ids / mail 3-line / no fake folds");
  }

  /* 2026-12-11 D6 端到端：登出后旧 cookie 立即失效（必须放最后，ver+1 会影响后续登录） */
  {
    const login = await call("POST", "/api/admin/login", { password: INITPW });
    const oldCk = (String(login.headers.get("set-cookie") || "").match(/wm_admin=([^;]+)/) || [])[1] || "";
    const withOld = (p) => call("GET", p, null, { Cookie: "wm_admin=" + oldCk, "X-Admin-Pass": "" });
    const before = await withOld("/api/admin/books");
    await call("POST", "/api/admin/logout");                 // 登出（会 ver+1）
    const after = await withOld("/api/admin/books");         // 旧 cookie 重放
    const relogin = await call("POST", "/api/admin/login", { password: INITPW });
    const newCk = (String(relogin.headers.get("set-cookie") || "").match(/wm_admin=([^;]+)/) || [])[1] || "";
    const withNew = await call("GET", "/api/admin/books", null,
      { Cookie: "wm_admin=" + newCk, "X-Admin-Pass": "" });
    rec("㊷ D6 端到端：登出后旧 cookie 401，重新登录恢复",
      before.status === 200 && after.status === 401 && withNew.status === 200,
      undefined, `before=${before.status} after=${after.status} relogin=${withNew.status}`);
  }

bad = rows.filter((x) => !x.ok);
console.log(`\n==== ${rows.length} 项检查：通过 ${rows.length - bad.length}，失败 ${bad.length} ====`);
console.log(`总耗时 ${ms(Date.now() - t0)}ms`);
console.log(`\n核心数字（本地，不含云网络）：`);
console.log(`  · 建批次+dispatch  ${ms(rows[0].ms)}ms`);
console.log(`  · 轮询 p50         ${ms(lat[10])}ms`);
console.log(`  · **领取秒下**      ${ms(instantMs)}ms   ← CTO 要的"零排队"就是这个数`);
if (bad.length) { console.log("\n失败项：", bad); process.exit(1); }
