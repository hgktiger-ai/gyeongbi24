#!/usr/bin/env python3
"""
경비대근24 Worker 배포 스크립트 (Cloudflare API 직접 호출 — wrangler 불필요)

환경변수(모두 이름으로만 읽고 파일에 쓰지 않음):
  CLOUDFLARE_API_TOKEN   Workers Scripts:Edit 권한 토큰 (vault: CLOUDFLARE_API_TOKEN)
  ACCOUNT_ID             Cloudflare 계정 ID (기본값: ef04b5a36fdb742c4ef4f4c9042aa527)
  UPSTASH_URL            Upstash REST 엔드포인트
  UPSTASH_TOKEN          Upstash REST 토큰 (vault: UPSTASH_TOKEN)
  GYEONGBI24_MASTER_PIN  새 6자리 마스터 PIN (vault: GYEONGBI24_MASTER_PIN) — 해시만 서버로 전송

사용:
  CLOUDFLARE_API_TOKEN="$CLOUDFLARE_API_TOKEN" UPSTASH_TOKEN="$UPSTASH_TOKEN" \
  GYEONGBI24_MASTER_PIN="$GYEONGBI24_MASTER_PIN" UPSTASH_URL="$UPSTASH_URL" \
  python3 business/security-sub-matching/worker/deploy.py
"""
import hashlib
import json
import os
import sys
import urllib.request
import uuid

SCRIPT = "gyeongbi24-proxy"
ACCOUNT_ID = os.environ.get("ACCOUNT_ID", "ef04b5a36fdb742c4ef4f4c9042aa527")
TOKEN = os.environ["CLOUDFLARE_API_TOKEN"]
API = "https://api.cloudflare.com/client/v4"

HERE = os.path.dirname(os.path.abspath(__file__))
WORKER_JS = os.path.join(HERE, "worker.js")


def api(method, path, body=None, content_type="application/json"):
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + TOKEN)
    if body is not None:
        req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=120) as res:
            return json.load(res)
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        print("HTTP", e.code, text[:1000], file=sys.stderr)
        raise


def upload_script():
    with open(WORKER_JS, "rb") as f:
        src = f.read()
    boundary = "----gyeongbi24" + uuid.uuid4().hex
    metadata = json.dumps({
        "main_module": "worker.js",
        "compatibility_date": "2026-12-04"
    }).encode()
    parts = []
    parts.append(("--" + boundary + "\r\n"
                  'Content-Disposition: form-data; name="metadata"\r\n'
                  "Content-Type: application/json\r\n\r\n").encode() + metadata + b"\r\n")
    parts.append(("--" + boundary + "\r\n"
                  'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n'
                  "Content-Type: application/javascript+module\r\n\r\n").encode() + src + b"\r\n")
    parts.append(("--" + boundary + "--\r\n").encode())
    body = b"".join(parts)
    r = api("PUT", "/accounts/%s/workers/scripts/%s" % (ACCOUNT_ID, SCRIPT), body,
            "multipart/form-data; boundary=" + boundary)
    print("upload:", r.get("success"), [e.get("message") for e in (r.get("errors") or [])])


def put_secret(name, text):
    r = api("PUT", "/accounts/%s/workers/scripts/%s/secrets" % (ACCOUNT_ID, SCRIPT), {
        "name": name, "text": text, "type": "secret_text"
    })
    print("secret %s: %s %s" % (name, r.get("success"), [e.get("message") for e in (r.get("errors") or [])]))


def enable_subdomain():
    r = api("POST", "/accounts/%s/workers/scripts/%s/subdomain" % (ACCOUNT_ID, SCRIPT), {"enabled": True})
    print("subdomain:", r.get("success"), r.get("result"), [e.get("message") for e in (r.get("errors") or [])])


def main():
    upload_script()
    put_secret("UPSTASH_URL", os.environ["UPSTASH_URL"])
    put_secret("UPSTASH_TOKEN", os.environ["UPSTASH_TOKEN"])
    pin = os.environ["GYEONGBI24_MASTER_PIN"].strip()
    pin_hash = hashlib.sha256(("gyeongbi24-master:" + pin).encode()).hexdigest()
    put_secret("MASTER_PIN_HASH", pin_hash)
    enable_subdomain()


if __name__ == "__main__":
    main()
