#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""定制版 C：同一 GitHub Actions 内跑水印引擎 → 直传蓝奏 → 建 1 天目录分享 → 回调。
不写 R2 成品、不产生 R2 孤儿；母本仍在 R2（book_versions.kind='custom'），用于打标与溯源。
目录：根 / 打标分享 / 定制 / 书名 / QQ号 / 成品文件
"""
import os
import re
import sys
import json
import time
import glob
import subprocess

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netdisk_lanzou as nl  # noqa: E402

WID_RE = re.compile(r"WM-[0-9A-Fa-f]{10}-[0-9A-Fa-f]{6}")


def log(msg):
    print(msg, flush=True)


def fail(msg):
    msg = str(msg)[:300]
    log("FAIL: " + msg)
    try:
        nl.post_cb(nl.JOB_ID, nl.JOB_CB, {"mode": "upload", "ok": False, "error": msg})
    except Exception:  # noqa: BLE001
        pass
    sys.exit(1)


def engine_dir():
    d = (os.environ.get("ENGINE_DIR") or "").strip()
    if d and os.path.isfile(os.path.join(d, "generate_and_send.py")):
        return d
    for c in ("wm-portal/tool", "tool"):
        if os.path.isfile(os.path.join(c, "generate_and_send.py")):
            return os.path.abspath(c)
    return ""


def download(url, path):
    with requests.get(url, stream=True, timeout=(15, 120)) as r:
        r.raise_for_status()
        with open(path, "wb") as f:
            for ch in r.iter_content(1024 * 256):
                if ch:
                    f.write(ch)
    return os.path.getsize(path)


def main():
    job_id = os.environ.get("ND_ID") or nl.JOB_ID
    cb = os.environ.get("ND_CB") or nl.JOB_CB
    worker = (os.environ.get("ND_WORKER") or nl.WORKER or "").rstrip("/")
    if not (job_id and cb and worker):
        fail("缺 ND_ID / ND_CB / ND_WORKER")
    try:
        job = nl.get_job(job_id, cb, "custom")
    except Exception as e:  # noqa: BLE001
        fail("取任务失败: %r" % e)
    if str(job.get("kind") or "") != "custom":
        fail("任务不是定制版（kind=%s）" % job.get("kind"))
    if job.get("status") != "pending":
        log("任务状态不是 pending（%s），退出" % job.get("status"))
        return
    qq = str(job.get("qq") or "").strip()
    book_title = str(job.get("book_title") or "").strip() or ("book_" + str(job.get("book_id") or ""))
    mother_url = str(job.get("mother_url") or "")
    if not mother_url:
        fail("没有定制母本下载地址")

    # 1) 下载定制母本
    mother = "/tmp/custom_mother.epub"
    try:
        sz = download(mother_url, mother)
    except Exception as e:  # noqa: BLE001
        fail("母本下载失败: %r" % e)
    if sz < 1000 or open(mother, "rb").read(2) != b"PK":
        fail("母本不是有效 epub（%s 字节）" % sz)
    log("母本已下载 %s 字节" % sz)

    # 2) 调现有水印引擎（与 watermark_poc.yml 完全一致：--dry-run --limit 1）
    edir = engine_dir()
    if not edir:
        fail("找不到 generate_and_send.py（ENGINE_DIR=%s）" % os.environ.get("ENGINE_DIR"))
    with open("qq.csv", "w", encoding="utf-8-sig", newline="") as f:
        f.write("qq_number,email\n")
        f.write("%s,%s@qq.com\n" % (qq, qq))
    creds = job.get("creds") or {}
    env = dict(os.environ)
    env["SERVER_SECRET"] = str(creds.get("server_secret") or "")
    env["DB_KEY"] = str(creds.get("db_key") or "")
    env["ENGINE_DIR"] = edir
    run_log = "run_custom.log"
    t0 = time.time()
    try:
        with open(run_log, "wb") as lf:
            proc = subprocess.run(
                [sys.executable, os.path.join(edir, "generate_and_send.py"),
                 "--epub", mother, "--csv", "qq.csv", "--title", "PoC",
                 "--dry-run", "--limit", "1"],
                stdout=lf, stderr=subprocess.STDOUT, env=env, cwd=os.getcwd())
    except Exception as e:  # noqa: BLE001
        fail("引擎调用异常: %r" % e)
    try:
        txt = open(run_log, encoding="utf-8", errors="replace").read()
    except Exception:  # noqa: BLE001
        txt = ""
    log("引擎退出码 %s，日志尾部：\n%s" % (proc.returncode, txt[-1200:]))
    if proc.returncode != 0:
        fail("水印引擎失败（rc=%s）" % proc.returncode)
    wids = []
    for w in WID_RE.findall(txt):
        if w not in wids:
            wids.append(w)
    if not wids:
        fail("引擎日志里没有 watermark_id")
    log("水印 ID：%s" % " ".join(wids))

    # 3) 导出水印密钥（溯源必需）
    try:
        kp = subprocess.run([sys.executable, os.path.join("poc", "keys_to_env.py")] + wids + [run_log],
                            capture_output=True, text=True, env=env, cwd=os.getcwd())
    except Exception as e:  # noqa: BLE001
        fail("密钥导出异常: %r" % e)
    report = None
    for line in (kp.stdout or "").splitlines():
        if line.startswith("REPORT_JSON="):
            try:
                report = json.loads(line[len("REPORT_JSON="):])
            except Exception:  # noqa: BLE001
                report = None
    if not report:
        fail("水印密钥导出失败: %s %s" % ((kp.stderr or "")[-200:], (kp.stdout or "")[:200]))
    for r in report:
        if not r.get("qq"):
            r["qq"] = qq
    log("已导出水印映射 %d 条" % len(report))

    # 4) 找到本次生成的成品 epub（不写 R2）
    cands = []
    for base in (os.path.join(edir, "out"), os.path.join(os.getcwd(), "out"), edir, os.getcwd()):
        if not os.path.isdir(base):
            continue
        for f in glob.glob(os.path.join(base, "**", "*.epub"), recursive=True):
            if os.path.abspath(f) == os.path.abspath(mother):
                continue
            try:
                if os.path.getmtime(f) >= t0 - 2:
                    cands.append(f)
            except Exception:  # noqa: BLE001
                pass
    cands = sorted(set(cands), key=lambda f: os.path.getmtime(f), reverse=True)
    out_file = ""
    for f in cands:
        if any(w in os.path.basename(f) for w in wids):
            out_file = f
            break
    if not out_file and cands:
        out_file = cands[0]
    if not out_file:
        fail("找不到引擎输出的 epub（out 目录为空？）")
    log("成品：%s（%s 字节）" % (out_file, os.path.getsize(out_file)))
    if os.path.getsize(out_file) > 100 * 1024 * 1024:
        fail("成品超过蓝奏单文件 100MB 限制")

    # 5) 上传蓝奏：打标分享/定制/书名/QQ号/
    ck = nl._parse_cookie(nl.LZ_COOKIE)
    if not ck.get("ylogin"):
        fail("缺 LANZOU_COOKIE（GitHub Secrets）")
    try:
        chk = requests.post("https://pc.woozooo.com/doupload.php",
                            data={"task": "5", "folder_id": "-1", "pg": "1"}, cookies=ck,
                            headers={"User-Agent": nl._UA,
                                     "Referer": "https://pc.woozooo.com/mydisk.php"}, timeout=20)
        if str(chk.json().get("zt")) != "1":
            fail("蓝奏 Cookie 未登录（task5 zt=%s）" % chk.json().get("zt"))
    except Exception as e:  # noqa: BLE001
        fail("蓝奏登录态检查异常: %r" % e)
    try:
        d_root = nl._ensure_dir(ck, "-1", "打标分享")
        d_custom = nl._ensure_dir(ck, d_root, "定制")
        d_book = nl._ensure_dir(ck, d_custom, book_title)
        d_qq = nl._ensure_dir(ck, d_book, qq or "unknown")
    except Exception as e:  # noqa: BLE001
        fail("蓝奏目录创建失败: %s" % e)
    fname = str(job.get("filename") or os.path.basename(out_file))
    if not fname.lower().endswith(".epub"):
        fname += ".epub"
    try:
        fid = nl._upload_raw(ck, out_file, fname, str(d_qq))
    except Exception as e:  # noqa: BLE001
        fail("蓝奏上传失败: %s" % e)
    log("已上传蓝奏：%s（fid=%s）" % (fname, fid))
    lzy = nl.lanzou_client_soft(ck)
    try:
        info = lzy.get_share_info(int(d_qq), is_file=False)
        share_url = str(getattr(info, "url", "") or "")
        share_pwd = str(getattr(info, "pwd", "") or "")
    except Exception as e:  # noqa: BLE001
        fail("建目录分享失败: %s" % e)
    if not share_url:
        fail("没取到目录分享链接")
    log("目录分享 %s 提取码 %s" % (share_url, share_pwd))
    versions = [{"version_id": job.get("version_id"), "filename": fname,
                 "remote_id": str(fid), "label": job.get("version_label") or ""}]
    nl.post_cb(job_id, cb, {
        "mode": "upload", "ok": True, "share_url": share_url, "share_pwd": share_pwd,
        "folder_id": str(d_qq), "versions": versions,
        "records": report, "expire_days": 1,
    })


if __name__ == "__main__":
    main()
