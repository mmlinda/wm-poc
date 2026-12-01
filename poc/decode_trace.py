#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""decode_trace.py —— 可疑 EPUB 溯源（Serverless 版：密钥在 Turso，不在本地 mapping.db）

为什么要单独写一个：
    引擎自带的 `decode_watermark.py` 从**本地 mapping.db** 取候选密钥。
    新架构下密钥在 Turso 的 `wm_mapping` 表里，Actions 的 mapping.db 早就没了。
    直接跑原脚本会得到「数据库中没有水印密钥，无法解码」。

用法：
    python poc/decode_trace.py 可疑.epub
    python poc/decode_trace.py 可疑.epub --batch <batch_id>   # 只试这个批次（更快）
    python poc/decode_trace.py --ls                            # 只列库里有密钥的记录数

输出：命中时打印 watermark_id → qq / book / batch，并给出层命中通道。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(HERE, ".env.poc")
TOOL = os.path.join(HERE, "..", "wm-portal", "tool")


def load_env() -> dict:
    """环境变量优先（GitHub Actions 里没有 .env.poc），文件只补缺的。"""
    env = {}
    for k in ("TURSO_URL", "TURSO_TOKEN", "POC_SERVER_SECRET", "POC_DB_KEY"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    if os.path.isfile(ENV_PATH):
        for ln in open(ENV_PATH, encoding="utf-8"):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, _, v = ln.partition("=")
                env.setdefault(k, v)
    return env


def norm_turso(url: str) -> str:
    """libsql://xxx → https://xxx（HTTP pipeline 走 https）。"""
    u = (url or "").strip().rstrip("/")
    if u.startswith("libsql://"):
        u = "https://" + u[len("libsql://"):]
    return u


def turso_pipeline(url: str, token: str, stmts, timeout: int = 60):
    """Turso HTTP pipeline。自己实现，避免 Actions 里还要拖 setup_and_run.py。"""
    payload = {"requests": [
        {"type": "execute", "stmt": {"sql": q, "args": [
            ({"type": "integer", "value": str(a)} if isinstance(a, int) else
             {"type": "float", "value": a} if isinstance(a, float) else
             {"type": "null"} if a is None else
             {"type": "text", "value": str(a)}) for a in (args or [])]}}
        for q, args in stmts]}
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url + "/v2/pipeline", data=body, method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                 "User-Agent": "wm-trace/1.0"})
    # 显式禁用系统代理：本机若有 HTTP_PROXY 会把 Turso 请求塞进不支持的隧道
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        d = json.loads(r.read().decode("utf-8"))
    out = []
    for item in d.get("results") or []:
        if item.get("type") == "ok":
            res = item.get("response", {}).get("result", {})
            cols = [c.get("name") for c in res.get("cols") or []]
            rows = []
            for row in res.get("rows") or []:
                vals = []
                for cell in row:
                    t = cell.get("type")
                    if t == "null":
                        vals.append(None)
                    elif t == "integer":
                        vals.append(int(cell.get("value") or 0))
                    elif t == "float":
                        vals.append(float(cell.get("value") or 0))
                    else:
                        vals.append(cell.get("value"))
                rows.append(vals)
            out.append(("ok", {"cols": cols, "rows": rows}))
        else:
            out.append(("err", item))
    return 200, out, b""


def fetch_keys(env, batch=""):
    """从 Turso 取所有带密钥的映射记录。"""
    url, tok = norm_turso(env["TURSO_URL"]), env["TURSO_TOKEN"]
    # css_key / lsb_key 必须一起取：缺了它们，CSS 与图片层永远解不出来
    # 带上书名：疑文件里的 dc:title 能先把候选从几百条缩到几本（见 narrow_by_title）
    sql = ("SELECT m.watermark_id,m.qq,m.book_id,m.batch_id,m.chaos_seed,m.chaos_mu,"
           "m.css_key,m.lsb_key,m.version_id,IFNULL(b.title,'') AS title "
           "FROM wm_mapping m LEFT JOIN books b ON b.id=m.book_id "
           "WHERE m.chaos_seed IS NOT NULL AND m.chaos_seed != ''")
    args = []
    if batch:
        sql += " AND batch_id=?"
        args.append(batch)
    st, out, raw = turso_pipeline(url, tok, [(sql, args)], timeout=60)
    rows = []
    for r in out or []:
        if r[0] == "ok":
            cols = r[1].get("cols") or []
            for row in r[1].get("rows") or []:
                rows.append(dict(zip(cols, row)))
    return rows


def epub_title(path: str) -> str:
    """从 OPF 里读 dc:title（不依赖第三方库）。"""
    import re
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            opf = next((n for n in z.namelist() if n.lower().endswith(".opf")), "")
            if not opf:
                return ""
            text = z.read(opf).decode("utf-8", "replace")
        m = re.search(r"<dc:title[^>]*>(.*?)</dc:title>", text, re.S | re.I)
        return re.sub(r"<[^>]+>", "", m.group(1)).strip() if m else ""
    except Exception:                     # noqa: BLE001
        return ""


def _norm(s: str) -> str:
    import re
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]", "", (s or "").lower())


def narrow_by_title(rows, title: str):
    """按书名把候选密钥缩到"这一本"。

    为什么必须做：每解码一份可疑文件，引擎要把**每条记录的 6 组密钥**都试一遍；
    库里 80 条记录 = 480 组，实测 2.2 秒/组 → 十几分钟（2026-11-27 真实卡死）。
    文件名/OPF 里的书名和 books.title 对得上时，候选通常只剩个位数。
    """
    t = _norm(title)
    if not t or len(t) < 2:
        return rows, 0
    hit = [r for r in rows if _norm(r.get("title", "")) and
           (_norm(r.get("title", "")) in t or t in _norm(r.get("title", "")))]
    return (hit, len(hit)) if hit else (rows, 0)


def build_keys_list(rows):
    """把库里的记录变成引擎要的候选密钥池。

    ⚠ 这里曾经只放 (chaos_seed, chaos_mu) —— 那只是**零宽层**的密钥。
    CSS 层用的是 css_key、图片 DCT 用的是 lsb_key，属性/OPF/ZIP 三层用
    channel_key(name) 派生出来的第三组。只喂 chaos 的话，另外六层永远"解不出"，
    层报告会把它们误判成 not_embedded（看起来像"没嵌进去"，其实是没给对钥匙）。

    正确做法：让引擎自己把一条记录的六个通道密钥都展开（WatermarkKeys.all_keys()）。
    """
    try:
        if TOOL not in sys.path:
            sys.path.insert(0, TOOL)                  # 引擎包在 wm-portal/tool 下
        from core.keys import WatermarkKeys          # noqa: E402
    except Exception:                                 # noqa: BLE001
        WatermarkKeys = None

    keys_list = []
    for r in rows:
        pairs = []
        if WatermarkKeys is not None and r.get("css_key") and r.get("lsb_key"):
            try:
                pairs = WatermarkKeys(
                    watermark_id=r["watermark_id"],
                    chaos_seed=float(r["chaos_seed"]),
                    chaos_mu=float(r["chaos_mu"]),
                    css_key=r["css_key"],
                    lsb_key=r["lsb_key"],
                ).all_keys()
            except Exception:                         # noqa: BLE001
                pairs = []
        if not pairs:
            try:
                pairs = [(float(r["chaos_seed"]), float(r["chaos_mu"]))]
            except (TypeError, ValueError):
                continue
        for p in pairs:
            if p not in keys_list:
                keys_list.append(p)
    return keys_list


def mark_running() -> None:
    """告诉 Worker"我开始解码了"。

    以前只有结束才回调，界面在整段解码期间都显示"排队中"、进度条卡在 92%，
    运营以为卡死了（2026-11-27 反馈）。这里打个卡，界面就能显示"解码中 + 已用时"。
    """
    worker = os.environ.get("WORKER", "").rstrip("/")
    tok = os.environ.get("TRACE_TOKEN", "")
    jid = os.environ.get("JOB_ID", "")
    if not (worker and tok and jid):
        return
    try:
        req = urllib.request.Request(
            worker + "/internal/trace/progress",
            data=json.dumps({"job_id": jid}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Trace-Token": tok,
                     "User-Agent": "wm-trace/1.0"})
        urllib.request.urlopen(req, timeout=10).read()
    except Exception:            # noqa: BLE001
        pass                     # 打卡失败不影响解码


def is_image_file(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(8)
        return head[:3] == b"\xff\xd8\xff" or head[:8] == b"\x89PNG\r\n\x1a\n"
    except OSError:
        return False


def trace_image(path: str, env: dict, rows: list, as_json: bool) -> int:
    """单张 jpg/png 的溯源：先新增强层，再老 img4 通道。

    盗版常见形态：只把带水印的那张插图截图发出来。整本 epub 拿不到，
    7 层扫描没有意义，只看图片层。
    """
    import os as _os
    sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    raw = open(path, "rb").read()
    layers, wid, chan = [], "", ""

    # ① 新增强层（DWT-SVD + tile 冗余 + 多数表决）
    #    截图场景用 fine=True：粗扫失败后按 ±0.5%/±1% 精扫一遍。
    try:
        import hw_proto as HW                    # noqa: E402
        w2 = HW.decode_file(path, fine=True)
        if w2:
            # 增强层解出的是"短 ID"（10 hex），映射回库里的完整 watermark_id
            full = next((r["watermark_id"] for r in rows
                         if w2.lower() in str(r["watermark_id"]).lower()), "")
            w2 = full or ""
        layers.append({"key": "image_hwv1", "group": "图片层", "name": "增强层（抗裁剪）",
                       "carrier": "DWT 低频 + SVD + tile 冗余",
                       "state": "alive" if w2 else "absent",
                       "note": "可解出" if w2 else "未检出（老成品没有这一层）", "trace": ""})
        if w2:
            wid, chan = w2, "image_hwv1"
    except Exception as e:                       # noqa: BLE001
        layers.append({"key": "image_hwv1", "group": "图片层", "name": "增强层（抗裁剪）",
                       "carrier": "-", "state": "absent",
                       "note": "解码器不可用：%s" % str(e)[:60], "trace": ""})

    # ② 老通道 img4：密钥来自库，Q 取决于容器格式
    #    注意：decode_image 会返回"候选"，有水印 id 但可能是误报 —— 必须
    #    ① 验签 ② 库里确实有这条，否则会把垃圾串当命中（实测踩过）。
    #    另外它要逐条试密钥（430 条 ≈ 几分钟），必须有时间预算。
    if not wid:
        import time as _t
        try:
            from core import image_watermark as QIM   # noqa: E402
            from crypto_utils import verify_watermark_id   # noqa: E402
            pairs = HW_pairs(rows)
            known = {str(r["watermark_id"]) for r in rows}
            # 0 = 不限时：溯源是低频但极关键的操作，宁可跑十几分钟也要穷举完
            budget = float(env.get("IMG_DECODE_SECONDS", 0) or 0)
            t0 = _t.time()
            hit, q_used, scanned, truncated = "", None, 0, False
            for q in (32, 16):
                for (x0, mu) in pairs:
                    if budget > 0 and _t.time() - t0 > budget:
                        truncated = True
                        break
                    scanned += 1
                    res = QIM.decode_image(raw, [(x0, mu)], q=q)
                    if not res:
                        continue
                    cand = str(res[0].get("watermark_id") or "")
                    if not cand or cand not in known:
                        continue
                    try:
                        if not verify_watermark_id(cand):
                            continue
                    except Exception:
                        continue
                    hit, q_used = cand, q
                    break
                if hit or truncated:
                    break
            note = ("可解出（Q=%s，试了 %d 组）" % (q_used, scanned)) if hit else \
                   ("未检出" + ("（超时，只试了 %d 组）" % scanned if truncated else "（试了 %d 组）" % scanned))
            layers.append({"key": "image_qim", "group": "图片层", "name": "图片 DCT（旧通道）",
                           "carrier": "真彩图亮度域中频 QIM",
                           "state": "alive" if hit else "absent", "note": note, "trace": ""})
            if hit:
                wid, chan = hit, "image_qim"
        except Exception as e:                   # noqa: BLE001
            layers.append({"key": "image_qim", "group": "图片层", "name": "图片 DCT（旧通道）",
                           "carrier": "-", "state": "absent",
                           "note": "解码器不可用：%s" % str(e)[:60], "trace": ""})

    hit = next((r for r in rows if r["watermark_id"] == wid), {}) if wid else {}
    if as_json:
        out = {"ok": bool(wid), "watermark_id": wid, "channel": chan,
               "qq": hit.get("qq"), "book_id": hit.get("book_id"),
               "batch_id": hit.get("batch_id"),
               "layers": layers,
               "verdict": "可溯源" if wid else "无法溯源",
               "summary": ("图片层命中（%s）" % chan) if wid else
                          "这张图里没解出水印：增强层不存在（老成品）或已被裁剪/缩放；"
                          "老通道要求图片是**原始字节**，另存/截图都会破坏它。"
                          "要单图可溯源，需要用新版重新打标。",
               "strongest": chan, "kind": "image"}
        print("TRACE_JSON=" + json.dumps(out, ensure_ascii=False))
        return 0 if wid else 1
    if wid:
        print("\n命中！watermark_id=%s 通道=%s qq=%s book=%s"
              % (wid, chan, hit.get("qq"), hit.get("book_id")))
        return 0
    print("未命中：这张图里没有可识别的水印")
    return 1


def HW_pairs(rows):
    """把库里的记录展开成 (x0, mu) 候选（老 img4 通道用）。"""
    try:
        from core.keys import WatermarkKeys
    except Exception:                             # noqa: BLE001
        return []
    out = []
    for r in rows:
        if not (r.get("css_key") and r.get("lsb_key")):
            continue
        try:
            out += WatermarkKeys(
                watermark_id=r["watermark_id"],
                chaos_seed=float(r["chaos_seed"]), chaos_mu=float(r["chaos_mu"]),
                css_key=r["css_key"], lsb_key=r["lsb_key"]).all_keys()
        except Exception:                         # noqa: BLE001
            continue
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="可疑 EPUB 溯源（密钥取 Turso）")
    ap.add_argument("epub", nargs="?", default="", help="可疑文件路径")
    ap.add_argument("--batch", default="", help="只试某个批次")
    # 零宽层是**铺开到每个正文页**的（embed 时 _zw_pages 全铺），
    # 所以溯源只要扫几页就够命中；多扫只会把"每条记录 × 每页"的代价乘上去。
    ap.add_argument("--max-pages", type=int, default=5,
                    help="扫多少页正文（默认 5；水印每页都有，扫多了只是更慢）")
    ap.add_argument("--max-images", type=int, default=2,
                    help="扫多少张图（图片层最贵；默认 2）")
    ap.add_argument("--ls", action="store_true", help="只统计库里有密钥的记录")
    ap.add_argument("--json", action="store_true", help="输出 TRACE_JSON= 一行，给网页回调消费")
    args = ap.parse_args()

    env = load_env()
    if not env.get("TURSO_URL"):
        print("缺少 .env.poc 里的 TURSO_URL", file=sys.stderr)
        return 2

    rows = fetch_keys(env, args.batch)
    print("库中可溯源的记录：%d 条%s" % (len(rows), ("（batch=%s）" % args.batch) if args.batch else ""))
    if args.ls:
        for r in rows[:10]:
            print("  %s → qq=%s batch=%s" % (r["watermark_id"], r["qq"], (r["batch_id"] or "")[:8]))
        if len(rows) > 10:
            print("  ...")
        return 0

    if not args.epub:
        print("请给出可疑文件路径（或用 --ls 只统计）", file=sys.stderr)
        return 2
    if not rows:
        print("库里没有任何带密钥的记录 —— 说明打标时没把密钥回传（历史上确实如此）", file=sys.stderr)
        return 2

    title = epub_title(args.epub)
    if not args.batch and title:
        orig_n = len(rows)
        rows2, kept = narrow_by_title(rows, title)
        if kept:
            rows = rows2
            print("按书名「%s」收窄候选：%d 条记录（原 %d 条）" % (title, kept, orig_n))
        else:
            print("书名「%s」在库里没对上，仍按全部 %d 条试" % (title, len(rows)))

    keys_list = build_keys_list(rows)
    if not keys_list:
        print("记录里没解析出合法密钥", file=sys.stderr)
        return 2

    # 引擎的 config 在 import 时就要求这两个环境变量（用于校验水印 ID 的签名段）。
    # 这里自动从 .env.poc 注入，省得每次手工 export。
    os.environ.setdefault("SERVER_SECRET", env.get("POC_SERVER_SECRET", ""))
    os.environ.setdefault("DB_KEY", env.get("POC_DB_KEY", ""))
    os.environ.setdefault("DB_PATH", os.path.join(HERE, "_decode_tmp.db"))
    if not os.environ.get("SERVER_SECRET"):
        print("缺少 POC_SERVER_SECRET（在 .env.poc 里）", file=sys.stderr)
        return 2

    sys.path.insert(0, os.path.abspath(TOOL))
    from watermark_embed import extract_watermark       # noqa: E402

    # ---- 单张图片：只跑图片层（截图溯源）----
    # 不能只看扩展名：Actions 里下载落地名固定是 suspect.epub，
    # 真正的格式要看文件头（JPEG FFD8 / PNG 89504E47）。
    if is_image_file(args.epub):
        return trace_image(args.epub, env, rows, args.json)

    print("用 %d 组候选密钥解码…" % len(keys_list))
    mark_running()
    wid, ch = extract_watermark(args.epub, keys_list=keys_list,
                                max_pages=args.max_pages,
                                max_images=args.max_images)
    # 增强层解出的是 "WM-短码"（没有后缀签名段），按前缀映射回库里的完整 ID
    if wid and wid.count("-") == 1:
        full = next((r["watermark_id"] for r in rows
                     if wid.split("-")[1].lower() in str(r["watermark_id"]).lower()), "")
        if full:
            wid = full

    # 8 层体检：**没命中也要做**。
    # "抓不到水印"本身需要解释 —— 是本来就没嵌过，还是被对方清干净了？
    # 层报告能区分（cleared vs absent），这直接决定要不要怀疑对方有备而来。 */
    try:
        import layer_report as LR          # noqa: E402
    except Exception as e:                 # noqa: BLE001
        LR = None
        print("[!] 层体检模块不可用：%s" % e, file=sys.stderr)

    rep = None
    if LR is not None:
        try:
            # 已命中时层体检只做浅扫：完整再扫一遍等于把时间翻倍，
            # 而命中的层已经由上面那次扫描给出了结论。
            rep = LR.analyze_layers(args.epub, keys_list,
                                    watermark_id=wid,
                                    max_pages=min(args.max_pages, 4),
                                    hw_hit=hw_hit)
        except Exception as e:             # noqa: BLE001
            print("[!] 层体检失败：%s" % e, file=sys.stderr)

    hit = next((r for r in rows if r["watermark_id"] == wid), {}) if wid else {}

    # ---- 增强层（image_hwv1）的独立判定 ----
    # 它不用候选密钥（载荷是本书短 ID），层体检的密钥扫描碰不到它。
    # 整本扫描命中它 → True；没命中 → 按打标时的同一抽样规则把候选图
    # 逐张试一遍（老成品没有这一层，全 absent 是正常的，不能标成"被清除"）。
    hw_hit = (ch == "image_hwv1")
    if not hw_hit:
        try:
            import hw_proto as _hw            # noqa: E402
            import hw_pick as _hp             # noqa: E402
            import zipfile as _zf             # noqa: E402
            picked, _meta = _hp.pick_images(args.epub, 10)
            shorts = {str(r["watermark_id"]).lower() for r in rows}
            names = [name for name, _why in picked]
            def _scan(names_list, fine):
                with _zf.ZipFile(args.epub) as z:
                    for name in names_list:
                        try:
                            s = _hw.decode_bytes(z.read(name), fine=fine)
                        except Exception:      # noqa: BLE001
                            continue
                        if s:
                            # 解出短 ID 即视为载体存活（库里没这条也不改判）
                            return True
                return False
            # 第一遍粗扫全部候选图；没有就前 4 张精扫（整本逐图精扫太慢）
            hw_hit = _scan(names, fine=False) or _scan(names[:4], fine=True)
        except Exception:                      # noqa: BLE001
            pass                               # 检测失败按"未检测"处理

    if args.json:
        out = {
            "ok": bool(wid), "watermark_id": wid, "channel": ch,
            "qq": hit.get("qq"), "book_id": hit.get("book_id"),
            "batch_id": hit.get("batch_id"),
        }
        if rep:
            out.update({
                "layers": rep.get("layers"), "summary": rep.get("summary"),
                "verdict": rep.get("verdict"), "strongest": rep.get("strongest"),
                "decoy_note": rep.get("decoy_note"),
                "alive": rep.get("alive"), "cleared": rep.get("cleared"),
                "damaged": rep.get("damaged"), "absent": rep.get("absent"),
            })
        else:
            # 没有体检报告时兜底：至少把增强层这一行给出来，
            # 否则页面标题写 8 层、详情只有一行还缺新层（2026-12-01 反馈）。
            out["layers"] = [{
                "key": "image_hwv1", "group": "图片层", "name": "抗裁剪增强层",
                "carrier": "DWT 低频 + SVD + tile 冗余",
                "state": "alive" if hw_hit else "absent",
                "note": "可解出（截图/缩放/压缩后仍可解）" if hw_hit
                        else "未检出增强层（老成品没有这一层，或图片已被重编码）",
                "trace": "",
            }]
        print("TRACE_JSON=" + json.dumps(out, ensure_ascii=False))
        return 0 if wid else 1

    if not wid:
        print("未命中：文件里没有可识别的水印（可能不是本系统产物，或已被剥离）")
        if rep and LR:
            print("\n" + LR.format_layer_report(rep))
        return 1

    print("\n命中！")
    print("  watermark_id : %s" % wid)
    print("  通道         : %s" % ch)
    print("  qq           : %s" % hit.get("qq", "(库里没这条)"))
    print("  book_id      : %s" % hit.get("book_id"))
    print("  batch_id     : %s" % hit.get("batch_id"))
    if rep and LR:
        print("\n" + LR.format_layer_report(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
