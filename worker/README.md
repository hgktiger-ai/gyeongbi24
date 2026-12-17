# 경비대근24 API 프록시 (Cloudflare Worker)

경비대근24의 정적 페이지(GitHub Pages)는 더 이상 Upstash Redis에 직접 접속하지 않는다.
모든 데이터 조회·등록·열람·마감·삭제는 이 Worker를 거치며, 아래 비밀 값은 Cloudflare Worker 시크릿에만 있다.

- Worker 주소: `https://gyeongbi24-proxy.hgktiger.workers.dev`
- 계정: `hgktiger@gmail.com` (Cloudflare Workers Free 플랜, 카드 등록 없음)
- Worker 시크릿(값은 Cloudflare에만 있음): `UPSTASH_URL`, `UPSTASH_TOKEN`, `MASTER_PIN_HASH`
  - `MASTER_PIN_HASH` = sha256("gyeongbi24-master:" + 운영자 6자리 PIN). PIN 원문은 vault named secret `GYEONGBI24_MASTER_PIN`에만 있다.
- 데이터 키(Upstash, prefix `gyeongbi24:`): `jobs`, `applies`, `pool`, `img:<id>:cert|res`, `rl:*`(비밀번호 시도 제한)

## 엔드포인트

| 메서드 | 경로 | 내용 |
| --- | --- | --- |
| GET | /api/jobs | 공고 목록 (pinHash/pinSalt 제외, 접수 인원수만) |
| POST | /api/jobs | 공고 등록 (최저임금 서버 검사 + PIN 해시 생성) |
| POST | /api/jobs/:id/manage | {pin} 검증 후 지원자 + 이수증/이력서 사진 반환, 오답 403 |
| POST | /api/jobs/:id/close | {pin, closed} 검증 후 마감/취소 |
| DELETE | /api/jobs/:id | {pin} 검증 후 공고 + 지원자 + 사진 파기 |
| POST | /api/applies | 지원 등록 (동의 여부 서버 확인) |
| GET | /api/pool | 비식별 통계·요약만 |
| POST | /api/pool | 급구 알림(인재풀) 신청 (동의 여부 서버 확인) |
| POST | /api/pool/admin | 마스터 PIN 검증 후 전체 인재풀 + 미분류 지원 반환 |
| DELETE | /api/pool/:id | 마스터 PIN 검증 후 인재풀 1건 파기 |
| POST | /api/admin/reset | 마스터 PIN 검증 후 전체 초기화 + 샘플 공고 재생성 |
| GET | /api/health | 상태 확인 |

- CORS 허용: `https://hgktiger-ai.github.io`, `http://localhost:*`, `http://127.0.0.1:*`
- 비밀번호 연속 오입력: 같은 IP 10회 / 전체 120회 (10분) → 429
- 마감 후 30일 지난 공고는 조회 시 서버가 지원자·사진까지 자동 파기

## 재배포

```sh
CLOUDFLARE_API_TOKEN="$CLOUDFLARE_API_TOKEN" UPSTASH_TOKEN="$UPSTASH_TOKEN" \
GYEONGBI24_MASTER_PIN="$GYEONGBI24_MASTER_PIN" UPSTASH_URL="$UPSTASH_URL" \
python3 business/security-sub-matching/worker/deploy.py
```

(값은 vault에서만 이름으로 읽는다. 토큰: `CLOUDFLARE_API_TOKEN`, `UPSTASH_TOKEN`, `GYEONGBI24_MASTER_PIN`)
