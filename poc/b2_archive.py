#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 1 冷归档执行器（GitHub Actions）：R2 -> B2，先上传校验，再由 Worker 删 R2。

流程：
  1. POST Worker /internal/archive/plan（X-Watchdog-Token）拿候选文件；
  2. 逐个从 R2 S3 流式下载到临时文件，边读边算 MD5/SHA-256；
  3. PUT 到 B2 S3（archive/<r2_key>），带 Content-MD5；
  4. HEAD B2 校验大小与 ETag（单段 PUT 的 ETag = MD5）；
  5. 校验通过才 POST /internal/archive/confirm，由 Worker 复核 B2 HEAD 后删 R2；
  6. 任一步失败 POST /internal/archive/fail；R2 对象保持不动，下轮重试。
不打印任何密钥。
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
import urllib.parse

import requests

EMPTY_SHA = hashlib.sha256(b"").hexdigest()
UA = "curl/8.5.0"


def env(name, default=""):
    return os.environ.get(name, default).strip()


def rfc3986(s):
    return urllib.parse.quote(str(s), safe="-_.~")


def sign(method, endpoint, region, bucket, key, ak, sk, payload_hash, extra=None):
    u = urllib.parse.urlparse(endpoint.rstrip("/"))
    host = u.netloc
    path = "/" + rfc3986(bucket)
    if key:
        path += "/" + "/".join(rfc3986(p) for p in key.split("/"))
    now = datetime.datetime.now(datetime.timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = amzdate[:8]
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amzdate}
    for k, v in (extra or {}).items():
        headers[k.lower()] = str(v)
    names = sorted(headers)
    canon_headers = "".join(k + ":" + headers[k] + "\n" for k in names)
    signed = ";".join(names)
    creq = "\n".join([method, path, "", canon_headers, signed, payload_hash])
    scope = "%s/%s/s3/aws4_request" % (datestamp, region)
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope,
                     hashlib.sha256(creq.encode()).hexdigest()])

    def _h(k, m):
        return hmac.new(k, m.encode(), hashlib.sha256).digest()

    k1 = _h(("AWS4" + sk).encode(), datestamp)
    k2 = _h(k1, region)
    k3 = _h(k2, "s3")
    k4 = _h(k3, "aws4_request")
    sig = hmac.new(k4, sts.encode(), hashlib.sha256).hexdigest()
    auth = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        ak, scope, signed, sig)
    real = {"Authorization": auth, "x-amz-content-sha256": payload_hash,
            "x-amz-date": amzdate}
    for k, v in (extra or {}).items():
        real[k] = str(v)
    return u.scheme + "://" + host + path, real


def worker_post(worker, token, path, body):
    url = worker.rstrip("/") + path
    r = requests.post(url, headers={
        "X-Watchdog-Token": token, "Content-Type": "application/json",
        "User-Agent": UA, "Accept": "*/*"}, json=body, timeout=180)
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"ok": False, "error": (r.text or "")[:200]}


def r2_download_to_file(key, expected, tmp_path):
    endpoint, region = env("R2_ENDPOINT"), "auto"
    bucket, ak, sk = env("R2_BUCKET"), env("R2_AK"), env("R2_SK")
    url, headers = sign("GET", endpoint, region, bucket, key, ak, sk, EMPTY_SHA)
    md5 = hashlib.md5()
    sha = hashlib.sha256()
    size = 0
    with requests.get(url, headers=headers, stream=True, timeout=600) as r:
        if r.status_code != 200:
            raise RuntimeError("R2 GET %s: %s" % (r.status_code, (r.text or "")[:200]))
        with open(tmp_path, "wb") as f:
            for chunk in r.iter_content(1024 * 1024):
                if not chunk:
                    continue
                f.write(chunk)
                md5.update(chunk)
                sha.update(chunk)
                size += len(chunk)
    if expected and size != expected:
        raise RuntimeError("R2 size mismatch %s != %s" % (size, expected))
    return size, md5, sha


def b2_put_file(key, path, size, md5_hex):
    endpoint, region = env("B2_ENDPOINT"), env("B2_REGION", "us-east-005")
    bucket, ak, sk = env("B2_BUCKET"), env("B2_KEY_ID"), env("B2_APP_KEY")
    with open(path, "rb") as f:
        sha = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(chunk)
    payload_hash = sha.hexdigest()
    md5_b64 = base64.b64encode(bytes.fromhex(md5_hex)).decode()
    extra = {"content-type": "application/octet-stream", "content-md5": md5_b64,
             "content-length": str(size)}
    url, headers = sign("PUT", endpoint, region, bucket, key, ak, sk, payload_hash, extra=extra)
    with open(path, "rb") as f:
        r = requests.put(url, data=f, headers=headers, timeout=900)
    if r.status_code not in (200, 201):
        raise RuntimeError("B2 PUT %s: %s" % (r.status_code, (r.text or "")[:300]))
    etag = (r.headers.get("ETag") or "").strip('"')
    return etag


def b2_head(key):
    endpoint, region = env("B2_ENDPOINT"), env("B2_REGION", "us-east-005")
    bucket, ak, sk = env("B2_BUCKET"), env("B2_KEY_ID"), env("B2_APP_KEY")
    url, headers = sign("HEAD", endpoint, region, bucket, key, ak, sk, EMPTY_SHA)
    r = requests.head(url, headers=headers, timeout=120)
    return r.status_code, int(r.headers.get("Content-Length") or 0), (r.headers.get("ETag") or "").strip('"')


def main():
    worker = env("WORKER") or "https://xiuxiu.0668899.xyz"
    token = env("WATCHDOG_TOKEN")
    if not token:
        print("missing WATCHDOG_TOKEN")
        return 2
    for k in ("R2_ENDPOINT", "R2_AK", "R2_SK", "R2_BUCKET", "B2_ENDPOINT", "B2_BUCKET",
              "B2_KEY_ID", "B2_APP_KEY"):
        if not env(k):
            print("missing env " + k)
            return 2
    manual = env("MANUAL", "0") == "1"
    body = {
        "manual": manual,
        "book_ids": [int(x) for x in env("BOOK_IDS").split(",") if x.strip().isdigit()],
        "file_ids": [int(x) for x in env("FILE_IDS").split(",") if x.strip().isdigit()],
        "retry_failed": env("RETRY_FAILED", "0") == "1",
        "limit": int(env("LIMIT", "200") or "200"),
    }
    code, plan = worker_post(worker, token, "/internal/archive/plan", body)
    print("plan HTTP", code, "ok", plan.get("ok"), "count", plan.get("count"), "bytes", plan.get("bytes"),
          "skipped", plan.get("skipped") or plan.get("error") or "")
    if code != 200 or not plan.get("ok"):
        return 1
    files = plan.get("files") or []
    ok_n = fail_n = 0
    for i, f in enumerate(files):
        fid = int(f.get("file_id") or 0)
        r2key = str(f.get("r2_key") or "")
        b2key = str(f.get("b2_key") or ("archive/" + r2key))
        expected = int(f.get("bytes") or 0)
        if not fid or not r2key.startswith("out/") or not b2key.startswith("archive/"):
            print("skip bad entry", fid, r2key)
            continue
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(prefix="wm-arch-", suffix=".bin")
            os.close(fd)
            t0 = time.time()
            size, md5, sha = r2_download_to_file(r2key, expected, tmp)
            dl_s = time.time() - t0
            t1 = time.time()
            put_etag = b2_put_file(b2key, tmp, size, md5.hexdigest())
            up_s = time.time() - t1
            hcode, hsize, hetag = b2_head(b2key)
            md5_hex = md5.hexdigest()
            if hcode != 200 or hsize != size or (hetag and hetag.lower() != md5_hex.lower()):
                raise RuntimeError("B2 verify failed head=%s size=%s/%s etag=%s/%s" % (
                    hcode, hsize, size, hetag, md5_hex))
            cc, cr = 0, {}
            for attempt in range(2):
                cc, cr = worker_post(worker, token, "/internal/archive/confirm", {
                    "file_id": fid, "b2_key": b2key, "bytes": size,
                    "sha256": sha.hexdigest(), "etag": put_etag or hetag})
                if cc == 200 and cr.get("ok"):
                    break
                if attempt == 0 and (cc >= 500 or cc == 0):
                    time.sleep(1.5)
                    continue
                break
            if cc != 200 or not cr.get("ok"):
                raise RuntimeError("confirm HTTP %s %s" % (cc, str(cr.get("error") or cr)[:200]))
            ok_n += 1
            print("OK file=%s bytes=%s dl=%.1fs up=%.1fs" % (fid, size, dl_s, up_s))
        except Exception as e:  # noqa: BLE001
            fail_n += 1
            msg = str(e)[:300]
            print("FAIL file=%s %s" % (fid, msg))
            try:
                worker_post(worker, token, "/internal/archive/fail", {"file_id": fid, "error": msg})
            except Exception:  # noqa: BLE001
                pass
        finally:
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    print("DONE ok=%d fail=%d total=%d" % (ok_n, fail_n, len(files)))
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
