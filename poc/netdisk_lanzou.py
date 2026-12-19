#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""网盘备用链接 —— 蓝奏云上传/删除（GitHub Actions 临时执行，2026-12-19）

三种运行方式（同一个脚本）：
  1) upload：运营点【网盘分享】→ Worker 建 pending → dispatch 带 ND_ID/ND_CB
     脚本取任务 → 下载 R2 成品 → 上传蓝奏 → 生成分享链接（1 天）→ 回调 Worker
  2) delete：运营删某条 / 定时清理 → 回调同上，删蓝奏文件 → 回调删除记录
  3) clean：workflow schedule 每天跑 → 拉 /api/netdisk/expired 过期+删除中列表 → 逐个删

需要的 GitHub Secrets：
  LANZOU_COOKIE    蓝奏云小号登录 Cookie（必需，浏览器登录后复制；含 ylogin / phpdisk_info）
  WATCHDOG_TOKEN    Worker 的 env.WATCHDOG_TOKEN（定时清理用）

⚠️ 蓝奏已关闭账号密码登录（lanzou-api 的 login 文档标注"已弃用"），必须用 Cookie：
   浏览器登录蓝奏云 → F12 → Application → Cookies → 复制 pc.woozooo.com 下全部
   → 拼成 "k=v; k2=v2" 一整串填进 Secret。Cookie 几个月有效，失效后重配即可。

依赖：pip install requests lanzou-api
（lanzou-api 是社区维护的蓝奏非官方 SDK；接口偶发变动时看日志里的 err 字段）
"""
import os
import sys
import json
import time
import requests

WORKER = (os.environ.get("ND_WORKER") or "").rstrip("/")
JOB_ID = os.environ.get("ND_ID") or ""
JOB_CB = os.environ.get("ND_CB") or ""
MODE = (os.environ.get("ND_MODE") or "upload").strip()
LZ_COOKIE = os.environ.get("LANZOU_COOKIE") or ""
WATCHDOG = os.environ.get("WATCHDOG_TOKEN") or ""


def log(msg):
    print(msg, flush=True)


def post_cb(job_id, cb, body):
    if not (WORKER and job_id and cb):
        return
    try:
        r = requests.post("%s/api/netdisk/cb?id=%s&t=%s" % (WORKER, job_id, cb),
                          json=body, timeout=30)
        log("cb %s → %s %s" % (job_id[:8], r.status_code, r.text[:200]))
    except Exception as e:  # noqa: BLE001
        log("cb 异常: %s" % e)


def get_job(job_id, cb, mode):
    r = requests.get("%s/api/netdisk/job?id=%s&t=%s&mode=%s" % (WORKER, job_id, cb, mode),
                     timeout=30)
    r.raise_for_status()
    return r.json()


def _parse_cookie(raw):
    """把 "a=1; b=2" 解析成 dict（cookie 值里可能有 "="，只按第一个切）。"""
    out = {}
    for part in (raw or "").replace("\n", "").replace("\r", "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip():
            out[k.strip()] = v.strip()
    return out


def lanzou_client():
    """Cookie 登录（密码登录已被蓝奏废弃）。"""
    if not LZ_COOKIE:
        raise RuntimeError("缺 LANZOU_COOKIE（GitHub Secrets：浏览器登录蓝奏后复制 Cookie）")
    try:
        from lanzou.api import LanZouCloud  # type: ignore
    except Exception:  # noqa: BLE001
        try:
            from lanzou import LanZouCloud  # type: ignore
        except Exception as e:  # noqa: BLE001
            raise RuntimeError("没装 lanzou-api 或导入失败: %s" % e)
    ck = _parse_cookie(LZ_COOKIE)
    if "ylogin" not in ck:
        raise RuntimeError("Cookie 里没有 ylogin（要复制 pc.woozooo.com 的完整 Cookie）")
    lzy = LanZouCloud()
    code = lzy.login_by_cookie(ck)
    if code != LanZouCloud.SUCCESS:
        # 诊断：把 cookie 键名 + account.php 片段打出来（不含值），方便判断缺什么/是否登录页
        # 不以 account.php 的"含 网盘用户登录"为唯一判据（已登录页也可能带该字样）：
        # 直接调 doupload.php task=5（列文件）看 zt。"zt:1"=有登录态；zt:0=未登录。
        diag = "keys=%s" % ",".join(sorted(ck.keys()))
        try:
            import requests as _rq
            r = _rq.post("https://pc.woozooo.com/doupload.php",
                         data={"task": "5", "folder_id": "-1", "pg": "1"},
                         cookies=ck, headers={
                             "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                             "Referer": "https://pc.woozooo.com/mydisk.php",
                             "Origin": "https://pc.woozooo.com",
                         }, timeout=20)
            body = " ".join(r.text[:220].split())
            diag += " | task5 http=%s body=%s" % (r.status_code, body)
            try:
                j = r.json()
                if str(j.get("zt")) == "1":
                    # 有登录态 → 忽略 login_by_cookie 的页面误判，直接继续
                    log("task5 zt=1，Cookie 有登录态，继续")
                    return lzy
            except Exception:  # noqa: BLE001
                pass
        except Exception as _e:  # noqa: BLE001
            diag += " | task5异常=%s" % _e
        log("诊断: " + diag)
        raise RuntimeError("蓝奏 Cookie 登录失败 code=%s | %s" % (code, diag))
    return lzy


def _find_fid(lzy, name):
    """从文件列表按文件名找最新 fid（upload_file 不返回 id 时兜底）。"""
    try:
        fl = lzy.get_file_list() or []
        hit = [x for x in fl if getattr(x, "name", "") == name]
        if hit:
            hit.sort(key=lambda x: getattr(x, "id", 0), reverse=True)
            return int(getattr(hit[0], "id", 0))
    except Exception as e:  # noqa: BLE001
        log("get_file_list 失败: %s" % e)
    return 0


def _upload_raw(ck, path, filename):
    """按 AList 当前蓝奏驱动实现：PC 端 HTML5 上传（html5up.php）。
    旧 fileup.php 已 404。表单：task=1 vie=2 ve=2 id=WU_FILE_0 name=... folder_id_bb_n=-1
    + upload_file（multipart）；返回 {"zt":1,"text":[{"id":"..."}]}。
    主域 pc.woozooo.com，失败换 up.woozooo.com。"""
    import requests as _rq
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Referer": "https://pc.woozooo.com/mydisk.php",
        "Origin": "https://pc.woozooo.com",
        "Accept-Language": "zh-CN,zh;q=0.9",
    }
    data = {"task": "1", "vie": "2", "ve": "2", "id": "WU_FILE_0",
            "name": filename, "folder_id_bb_n": "-1"}
    last = ""
    for base in ("https://pc.woozooo.com", "https://up.woozooo.com"):
        sess = _rq.Session()
        sess.cookies.update(ck)
        try:
            with open(path, "rb") as fh:
                files = {"upload_file": (filename, fh, "application/octet-stream")}
                r = sess.post(base + "/html5up.php", data=data, files=files,
                              headers=headers, timeout=600)
        except Exception as e:  # noqa: BLE001
            last = "%s 异常 %r" % (base, e)
            log("html5up %s" % last)
            continue
        log("html5up %s http=%s body=%s" % (base, r.status_code, " ".join(r.text[:220].split())))
        if r.status_code != 200:
            last = "%s HTTP %s: %s" % (base, r.status_code, " ".join(r.text[:140].split()))
            continue
        try:
            jj = r.json()
        except Exception:  # noqa: BLE001
            last = "%s 非 JSON: %s" % (base, " ".join(r.text[:160].split()))
            continue
        if str(jj.get("zt")) != "1":
            last = "%s zt=%s info=%s" % (base, jj.get("zt"), str(jj.get("info"))[:120])
            continue
        try:
            fid = int(jj["text"][0]["id"])
        except Exception:  # noqa: BLE001
            last = "%s 返回无 id: %s" % (base, " ".join(r.text[:160].split()))
            continue
        if fid:
            return fid
    raise RuntimeError("蓝奏上传失败: " + (last or "未知"))


def lanzou_client_soft(ck):
    """只把 cookie 装进 session 的 LanZouCloud（get_share_info 走 doupload，不需要 login 判断）。"""
    try:
        from lanzou.api import LanZouCloud  # type: ignore
    except Exception:  # noqa: BLE001
        from lanzou import LanZouCloud  # type: ignore
    lzy = LanZouCloud()
    lzy._uid = ck.get("ylogin", 0)
    lzy._session.cookies.update(ck)
    return lzy


def upload_one(job_id, cb, job):
    """下载成品 → 上传蓝奏 → 取分享链接 → 回调。"""
    url = job.get("download_url") or ""
    name = job.get("filename") or "book.epub"
    if not url:
        post_cb(job_id, cb, {"mode": "upload", "ok": False, "error": "没有下载地址（成品 key 缺失）"})
        return
    tmp = "/tmp/" + name.replace("/", "_").replace("\\", "_")
    try:
        with requests.get(url, stream=True, timeout=120) as r:
            r.raise_for_status()
            with open(tmp, "wb") as f:
                for chunk in r.iter_content(1024 * 256):
                    if chunk:
                        f.write(chunk)
        size = os.path.getsize(tmp)
        log("下载完成 %s %.1fMB" % (name, size / 1048576.0))
        if size > 100 * 1024 * 1024:
            post_cb(job_id, cb, {"mode": "upload", "ok": False,
                                "error": "文件 %.1fMB 超过蓝奏单文件 100MB 限制" % (size / 1048576.0)})
            return
        ck = _parse_cookie(LZ_COOKIE)
        # 先确认登录态（task5 zt=1），不走 lzy.login_by_cookie 的 account 页面判断
        import requests as _rq2
        chk = _rq2.post("https://pc.woozooo.com/doupload.php",
                        data={"task": "5", "folder_id": "-1", "pg": "1"},
                        cookies=ck, headers={"User-Agent": "Mozilla/5.0", "Referer": "https://pc.woozooo.com/mydisk.php"},
                        timeout=20)
        try:
            if str(chk.json().get("zt")) != "1":
                post_cb(job_id, cb, {"mode": "upload", "ok": False,
                                     "error": "蓝奏 Cookie 未登录（task5 zt=%s）" % chk.json().get("zt")})
                return
        except Exception:  # noqa: BLE001
            post_cb(job_id, cb, {"mode": "upload", "ok": False,
                                 "error": "蓝奏登录态检查异常: " + " ".join(chk.text[:120].split())})
            return
        fid = _upload_raw(ck, tmp, os.path.basename(tmp))
        lzy = lanzou_client_soft(ck)
        info = lzy.get_share_info(fid)
        share_url = str(getattr(info, "url", "") or "")
        pwd = str(getattr(info, "pwd", "") or "")
        if not share_url:
            post_cb(job_id, cb, {"mode": "upload", "ok": False,
                                "error": "拿到文件 id=%s 但没取到分享链接" % fid})
            return
        log("分享链接 %s 提取码 %s" % (share_url, pwd))
        post_cb(job_id, cb, {"mode": "upload", "ok": True, "share_url": share_url,
                             "share_pwd": pwd, "remote_id": str(fid), "expire_days": 1})
    except Exception as e:  # noqa: BLE001
        log("upload 异常: %s" % e)
        post_cb(job_id, cb, {"mode": "upload", "ok": False, "error": str(e)[:280]})
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:  # noqa: BLE001
            pass


def delete_one(job_id, cb, remote_id):
    """删除蓝奏上的文件（让分享立即失效）。"""
    # 注意：定时清理每条带自己的 cb token（不是环境变量里的 JOB_CB）
    try:
        lzy = lanzou_client()
        fid = int(remote_id or 0)
        if not fid:
            post_cb(job_id, cb, {"mode": "delete", "ok": True})
            return
        lzy.delete(fid, is_file=True)
        post_cb(job_id, cb, {"mode": "delete", "ok": True})
    except Exception as e:  # noqa: BLE001
        log("delete 异常: %s" % e)
        post_cb(job_id, cb, {"mode": "delete", "ok": False, "error": str(e)[:280]})


def health_check():
    """蓝奏 Cookie 存活检测（Cookie 只在这里/GitHub Secret 一份）→ 上报 Worker 存状态。
    依赖体检页读 Worker 的状态，运营不用在 .env.poc 再填一次。"""
    ok = False
    msg = ""
    try:
        ck = _parse_cookie(LZ_COOKIE)
        if not ck.get("ylogin") or not ck.get("phpdisk_info"):
            msg = "cookie 缺 ylogin/phpdisk_info"
        else:
            r = requests.post(
                "https://pc.woozooo.com/doupload.php",
                data={"task": "5", "folder_id": "-1", "pg": "1"}, cookies=ck,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                       "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                         "Referer": "https://pc.woozooo.com/mydisk.php"}, timeout=20)
            try:
                zt = str(r.json().get("zt"))
            except Exception:  # noqa: BLE001
                zt = "non-json http=%s" % r.status_code
            ok = zt == "1"
            msg = "task5 zt=%s" % zt
    except Exception as e:  # noqa: BLE001
        msg = repr(e)[:150]
    try:
        rr = requests.post("%s/api/netdisk/health?t=%s" % (WORKER, WATCHDOG),
                           json={"ok": ok, "msg": msg}, timeout=30)
        log("health 上报 ok=%s http=%s (%s)" % (ok, rr.status_code, msg))
    except Exception as e:  # noqa: BLE001
        log("health 上报失败: %s" % e)


def main():
    if MODE == "check" and WORKER:
        health_check()
        return
    if JOB_ID and JOB_CB and WORKER:
        job = get_job(JOB_ID, JOB_CB, MODE)
        log("job=%s mode=%s status=%s" % (JOB_ID, MODE, job.get("status")))
        if MODE == "delete":
            delete_one(JOB_ID, JOB_CB, job.get("remote_id") or "")
        else:
            upload_one(JOB_ID, JOB_CB, job)
        return
    # 定时：先做 Cookie 存活检测（结果回写体检页），再清理过期分享
    if not (WORKER and WATCHDOG):
        log("无任务参数，且缺 WORKER/WATCHDOG_TOKEN，退出")
        return
    health_check()
    r = requests.get("%s/api/netdisk/expired?t=%s" % (WORKER, WATCHDOG), timeout=30)
    r.raise_for_status()
    items = (r.json() or {}).get("items") or []
    log("定时清理：待处理 %d 条" % len(items))
    for it in items:
        log("清理 %s qq=%s remote=%s" % (str(it.get("id"))[:8], it.get("qq"), it.get("remote_id")))
        # 每条带 cb token（/api/netdisk/expired 签发），删完蓝奏回写把记录销掉
        delete_one(it.get("id"), it.get("cb") or "", it.get("remote_id") or "")
        time.sleep(1)


if __name__ == "__main__":
    main()
