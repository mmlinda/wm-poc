#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""网盘备用链接 —— 蓝奏云上传/删除（GitHub Actions 临时执行，2026-12-19）

三种运行方式（同一个脚本）：
  1) upload：运营点【网盘分享】→ Worker 建 pending → dispatch 带 ND_ID/ND_CB
     脚本取任务 → 下载 R2 成品 → 上传蓝奏 → 生成分享链接（1 天）→ 回调 Worker
  2) delete：运营删某条 / 定时清理 → 回调同上，删蓝奏文件 → 回调删除记录
  3) clean：workflow schedule 每天跑 → 拉 /api/netdisk/expired 过期+删除中列表 → 逐个删

需要的 GitHub Secrets：
  LANZOU_USER / LANZOU_PASS   蓝奏云小号账号密码（必需）
  WATCHDOG_TOKEN              Worker 的 env.WATCHDOG_TOKEN（定时清理用）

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
LZ_USER = os.environ.get("LANZOU_USER") or ""
LZ_PASS = os.environ.get("LANZOU_PASS") or ""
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


def lanzou_client():
    """懒初始化蓝奏 SDK；兼容两种常见包名。"""
    if not LZ_USER or not LZ_PASS:
        raise RuntimeError("缺 LANZOU_USER / LANZOU_PASS（GitHub Secrets）")
    try:
        from lanzou.api import LanZouCloud  # type: ignore
    except Exception:  # noqa: BLE001
        try:
            from lanzou import LanZouCloud  # type: ignore
        except Exception as e:  # noqa: BLE001
            raise RuntimeError("没装 lanzou-api 或导入失败: %s" % e)
    lzy = LanZouCloud()
    code = lzy.login(LZ_USER, LZ_PASS)
    # 常见返回：0 成功；也有返回 None/True 的版本
    if code not in (0, None, True):
        raise RuntimeError("蓝奏登录失败 code=%s（可能触发滑块/验证码，换 cookie 或稍后再试）" % code)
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
        lzy = lanzou_client()
        ret = lzy.upload_file(tmp)
        # 兼容 (code, fid) / code / 对象
        fid = 0
        code = 0
        if isinstance(ret, (tuple, list)):
            if len(ret) >= 2:
                code, fid = ret[0], ret[1]
            elif len(ret) == 1:
                code = ret[0]
        elif isinstance(ret, int):
            code = ret
        if not fid:
            fid = _find_fid(lzy, os.path.basename(tmp))
        if not fid:
            post_cb(job_id, cb, {"mode": "upload", "ok": False,
                                "error": "上传返回 code=%s 但拿不到文件 id" % (code,)})
            return
        info = lzy.get_share_info(fid)
        share_url = ""
        pwd = ""
        if isinstance(info, dict):
            share_url = info.get("share_url") or ""
            pwd = info.get("passwd") or info.get("pwd") or ""
        else:
            share_url = str(getattr(info, "share_url", "") or "")
            pwd = str(getattr(info, "passwd", "") or getattr(info, "pwd", "") or "")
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
        try:
            lzy.delete_file(fid)
        except TypeError:
            lzy.delete_file([fid])
        post_cb(job_id, cb, {"mode": "delete", "ok": True})
    except Exception as e:  # noqa: BLE001
        log("delete 异常: %s" % e)
        post_cb(job_id, cb, {"mode": "delete", "ok": False, "error": str(e)[:280]})


def main():
    if JOB_ID and JOB_CB and WORKER:
        job = get_job(JOB_ID, JOB_CB, MODE)
        log("job=%s mode=%s status=%s" % (JOB_ID, MODE, job.get("status")))
        if MODE == "delete":
            delete_one(JOB_ID, JOB_CB, job.get("remote_id") or "")
        else:
            upload_one(JOB_ID, JOB_CB, job)
        return
    # 定时清理：拿过期/待删列表逐个删
    if not (WORKER and WATCHDOG):
        log("无任务参数，且缺 WORKER/WATCHDOG_TOKEN，退出")
        return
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
