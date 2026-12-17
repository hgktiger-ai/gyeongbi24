// 경비대근24 API 프록시 — Cloudflare Worker (ES Module)
//
// 업스트림 DB 자격증명(UPSTASH_URL, UPSTASH_TOKEN)과 운영자 PIN 해시(MASTER_PIN_HASH)는
// 오직 Worker 시크릿(env)에만 둔다. 클라이언트(index.html)는 이 Worker 주소만 알고,
// DB 토큰·마스터 PIN 해시·공고별 PIN 해시는 절대 내려가지 않는다.
//
// 엔드포인트
//   GET    /api/jobs               공고 목록 (pinHash/pinSalt 제거, 접수 인원수만 포함)
//   POST   /api/jobs               공고 등록 (서버 최저임금 검사 + PIN 해시 생성)
//   POST   /api/jobs/:id/manage    {pin} 검증 후 해당 공고 지원자 + 이수증/이력서 사진 반환
//   POST   /api/jobs/:id/close     {pin, closed} 검증 후 모집 마감/취소
//   DELETE /api/jobs/:id           {pin} 검증 후 공고 + 지원자 + 사진 일괄 파기
//   POST   /api/applies            지원 등록 (동의 여부 서버 확인)
//   GET    /api/pool               비식별 통계·요약만 반환
//   POST   /api/pool               급구 알림(인재풀) 신청 (동의 여부 서버 확인)
//   POST   /api/pool/admin         {pin} 마스터 PIN 검증 후 전체 인재풀 + 미분류 지원 반환
//   DELETE /api/pool/:id           {pin} 마스터 PIN 검증 후 인재풀 1건 파기
//   POST   /api/admin/reset        {pin} 마스터 PIN 검증 후 전체 초기화 + 샘플 공고 재생성
//   GET    /api/health             상태 확인

const PREFIX = "gyeongbi24:";
const MAX = { jobs: 300, applies: 800, pool: 800 };
const RETAIN_DAYS = 30;
const MAX_IMG_CHARS = 400000;
const MAX_BODY = 2000000;
const RL_IP_MAX = 10;     // 같은 IP에서 10분간 틀린 횟수
const RL_SCOPE_MAX = 120; // 전체에서 10분간 틀린 횟수
const RL_TTL = 600;

const MIN_WAGE = [
  { from: "2026-01-01", hourly: 10320, label: "2026년" },
  { from: "2027-01-01", hourly: 10700, label: "2027년" }
];

// 샘플(안내용) 공고의 관리 PIN 0000 — 해시만 둔다 (sha256("sample-salt:0000"))
const SAMPLE_PIN_SALT = "sample-salt";
const SAMPLE_PIN_HASH = "dc485494848382a0fc32195eb140e1145f8c1263ea46654d6f7bdc5e6c68a78f";
const MASTER_PIN_SALT = "gyeongbi24-master";

const SAMPLE_JOBS = [
  {
    id: "j1", urgent: true, orgType: "company", company: "(주)OO종합관리", site: "OO동 OO아파트 정문초소",
    region: "서울 강서", schedule: "12/17(목) 07:00 ~ 12/18(금) 07:00 (24시간 격일)", pay: 170000,
    manager: "홍길동", role: "이사", phone: "010-0000-0000", req: "일반경비원 신임교육 이수증 필수 · 식대 별도 지원"
  },
  {
    id: "j2", urgent: true, orgType: "company", company: "삼성건물관리(주)", site: "서초잠원 OO오피스텔 야간전담",
    region: "서울 강남", schedule: "12/17(목) 22:00 ~ 12/18(금) 07:00 (야간)", pay: 120000,
    manager: "", role: "", phone: "010-0000-1111", req: "신임교육 이수자 · 로비 출입통제 및 순찰"
  },
  {
    id: "j3", urgent: false, orgType: "company", company: "대양시설관리", site: "광교 OO지식산업센터 주간대근",
    region: "경기 남부", schedule: "12/18(금) 09:00 ~ 12/20(일) 18:00 (주간)", pay: 110000,
    manager: "", role: "", phone: "010-0000-2222", req: "주차 유도·출입 안내 경력자 우대"
  }
];

/* ── 공통 유틸 ─────────────────────────────────────────────── */

function originAllowed(origin) {
  if (!origin) return false;
  if (origin === "https://hgktiger-ai.github.io") return true;
  if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return true;
  return false;
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const h = {
    "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  };
  if (originAllowed(origin)) h["Access-Control-Allow-Origin"] = origin;
  return h;
}

function json(request, data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: Object.assign({ "Content-Type": "application/json; charset=utf-8" }, corsHeaders(request))
  });
}

function httpError(status, error, message) {
  const e = new Error(error);
  e.status = status;
  e.userMessage = message || "";
  throw e;
}

function txt(v, n) { return String(v == null ? "" : v).trim().slice(0, n || 120); }
function num(v) { const n = Number(v); return isFinite(n) ? n : 0; }

function safeEqual(a, b) {
  a = String(a || ""); b = String(b || "");
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(str)));
  return Array.from(new Uint8Array(buf)).map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
}

function hashPin(pin, salt) { return sha256Hex(String(salt || "") + ":" + String(pin)); }

function randomSalt() {
  const a = new Uint8Array(8);
  crypto.getRandomValues(a);
  return Array.from(a).map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
}

function randomSuffix() { return String(Math.floor(Math.random() * 900) + 100); }

function parseList(raw) {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v : null;
  } catch (e) { return null; }
}

function minWageFor(dateIso) {
  const d = String(dateIso || "");
  let rate = MIN_WAGE[0];
  MIN_WAGE.forEach(function (r) { if (!d || d >= r.from) rate = r; });
  return rate;
}

function fmtBirth(birth) {
  const m = String(birth || "").match(/(19|20)(\d{2})/);
  return m ? m[2] + "년생" : "연령 미상";
}

function areaShort(area) {
  return String(area || "지역 미상").split(" ").slice(0, 2).join(" ");
}

/* ── 업스트림(Upstash Redis REST) ───────────────────────────── */

async function redis(env, args) {
  if (!env.UPSTASH_URL || !env.UPSTASH_TOKEN) {
    throw new Error("missing_upstream_config");
  }
  const res = await fetch(env.UPSTASH_URL, {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + env.UPSTASH_TOKEN,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(args)
  });
  if (!res.ok) throw new Error("upstream_http_" + res.status);
  const data = await res.json();
  if (data && data.error) throw new Error("upstream_" + data.error);
  return data ? data.result : null;
}

async function readJson(request, maxBytes) {
  const len = Number(request.headers.get("Content-Length") || 0);
  if (len > (maxBytes || MAX_BODY)) httpError(413, "too_large", "요청이 너무 큽니다.");
  let body;
  try { body = await request.json(); } catch (e) { httpError(400, "bad_json", "요청 형식이 올바르지 않습니다."); }
  if (!body || typeof body !== "object" || Array.isArray(body)) httpError(400, "bad_json", "요청 형식이 올바르지 않습니다.");
  return body;
}

/* ── 비밀번호 검증 + 시도 제한 ──────────────────────────────── */

async function isMasterPin(env, pin) {
  if (!pin || !env.MASTER_PIN_HASH) return false;
  const h = await hashPin(pin, MASTER_PIN_SALT);
  return safeEqual(h, String(env.MASTER_PIN_HASH).toLowerCase());
}

async function verifyJobPin(env, job, pin) {
  if (!pin) return { ok: false };
  if (await isMasterPin(env, pin)) return { ok: true, master: true };
  if (job && job.pinHash && job.pinSalt) {
    const h = await hashPin(pin, job.pinSalt);
    if (safeEqual(h, job.pinHash)) return { ok: true, master: false };
  }
  return { ok: false };
}

function rlKeys(env, scope, request) {
  const ip = (request.headers.get("CF-Connecting-IP") || "unknown").replace(/[^0-9a-fA-F:.]/g, "_");
  return {
    ip: PREFIX + "rl:" + scope + ":" + ip,
    global: PREFIX + "rl:" + scope + ":__all__"
  };
}

async function rlCheck(env, keys) {
  const a = Number((await redis(env, ["GET", keys.ip])) || 0);
  const b = Number((await redis(env, ["GET", keys.global])) || 0);
  if (a >= RL_IP_MAX || b >= RL_SCOPE_MAX) {
    httpError(429, "rate_limited", "비밀번호를 여러 번 틀렸습니다. 10분 후 다시 시도해 주세요.");
  }
}

async function rlFail(env, keys) {
  const n1 = Number(await redis(env, ["INCR", keys.ip]));
  if (n1 === 1) await redis(env, ["EXPIRE", keys.ip, RL_TTL]);
  const n2 = Number(await redis(env, ["INCR", keys.global]));
  if (n2 === 1) await redis(env, ["EXPIRE", keys.global, RL_TTL]);
}

async function rlClear(env, keys) {
  await redis(env, ["DEL", keys.ip]);
  await redis(env, ["DEL", keys.global]);
}

/* ── 데이터 정리 도우미 ────────────────────────────────────── */

function cleanJob(j) {
  return {
    id: txt(j.id, 60),
    urgent: !!j.urgent,
    orgType: j.orgType === "self_apt" ? "self_apt" : "company",
    company: txt(j.company, 60),
    site: txt(j.site, 80),
    region: txt(j.region, 20),
    schedule: txt(j.schedule, 120),
    pay: num(j.pay),
    manager: txt(j.manager, 20),
    role: txt(j.role, 20),
    phone: txt(j.phone, 20),
    req: txt(j.req, 200),
    pinSalt: txt(j.pinSalt, 40),
    pinHash: txt(j.pinHash, 64),
    sample: j.sample ? 1 : 0,
    closed: j.closed ? 1 : 0,
    closedTs: num(j.closedTs),
    ts: num(j.ts) || Date.now()
  };
}

function sampleJobs() {
  const now = Date.now();
  return SAMPLE_JOBS.map(function (j) {
    return cleanJob(Object.assign({}, j, {
      sample: 1, closed: 0, closedTs: 0, ts: now,
      pinSalt: SAMPLE_PIN_SALT, pinHash: SAMPLE_PIN_HASH
    }));
  });
}

// 공개 응답 — pinHash/pinSalt 는 절대 포함하지 않는다.
function publicJob(j, counts) {
  const c = (counts && counts[j.id]) || { n: 0, cert: 0 };
  return {
    id: j.id,
    urgent: !!j.urgent,
    orgType: j.orgType || "company",
    company: txt(j.company, 60),
    site: txt(j.site, 80),
    region: txt(j.region, 20),
    schedule: txt(j.schedule, 120),
    pay: num(j.pay),
    manager: txt(j.manager, 20),
    role: txt(j.role, 20),
    phone: txt(j.phone, 20),
    req: txt(j.req, 200),
    sample: j.sample ? 1 : 0,
    closed: j.closed ? 1 : 0,
    closedTs: num(j.closedTs),
    ts: num(j.ts),
    hasPin: j.pinHash ? 1 : 0,
    applyCount: c.n,
    certCount: c.cert
  };
}

function countApplies(applies) {
  const m = {};
  (applies || []).forEach(function (a) {
    if (!a || !a.jobId) return;
    const c = m[a.jobId] || (m[a.jobId] = { n: 0, cert: 0 });
    c.n++;
    if (a.cert) c.cert++;
  });
  return m;
}

async function delImages(env, rec) {
  if (!rec || !rec.id) return;
  const id = rec.id;
  if (rec.cert) await redis(env, ["DEL", PREFIX + "img:" + id + ":cert"]);
  if (rec.res) await redis(env, ["DEL", PREFIX + "img:" + id + ":res"]);
}

async function fetchImages(env, recs) {
  const keys = [];
  (recs || []).forEach(function (r) {
    if (!r || !r.id) return;
    if (r.cert) keys.push(r.id + ":cert");
    if (r.res) keys.push(r.id + ":res");
  });
  const out = {};
  for (let i = 0; i < keys.length; i += 50) {
    const chunk = keys.slice(i, i + 50);
    const args = ["MGET"].concat(chunk.map(function (k) { return PREFIX + "img:" + k; }));
    const res = await redis(env, args);
    chunk.forEach(function (k, idx) {
      if (res && res[idx]) out[k] = res[idx];
    });
  }
  return out;
}

async function loadJobs(env) {
  let jobs = parseList(await redis(env, ["GET", PREFIX + "jobs"]));
  if (!Array.isArray(jobs)) {
    jobs = sampleJobs();
    await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(jobs)]);
    return jobs;
  }
  // 옛 버전이 넣은 샘플 공고(j1~j3)에 관리 PIN 해시가 비어 있으면 기본값(0000)을 채운다.
  let fixed = false;
  jobs.forEach(function (j) {
    if (j && j.sample && !j.pinHash && /^j[123]$/.test(String(j.id))) {
      j.pinSalt = SAMPLE_PIN_SALT;
      j.pinHash = SAMPLE_PIN_HASH;
      fixed = true;
    }
  });
  if (fixed) await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(jobs.map(cleanJob))]);
  return jobs;
}

async function loadList(env, kind) {
  return parseList(await redis(env, ["GET", PREFIX + kind])) || [];
}

// 마감 후 30일이 지난 공고 + 그 지원자·사진을 서버에서 자동 파기
async function purgeExpired(env, jobs, applies) {
  const now = Date.now();
  const dead = {};
  const keptJobs = (jobs || []).filter(function (j) {
    if (j && j.closed && num(j.closedTs) && (now - num(j.closedTs) > RETAIN_DAYS * 86400000)) {
      dead[j.id] = 1;
      return false;
    }
    return true;
  });
  const deadApplies = [];
  const keptApplies = (applies || []).filter(function (a) {
    if (a && a.jobId && dead[a.jobId]) { deadApplies.push(a); return false; }
    return true;
  });
  if (keptJobs.length !== (jobs || []).length) {
    await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(keptJobs.map(cleanJob))]);
  }
  if (keptApplies.length !== (applies || []).length) {
    await redis(env, ["SET", PREFIX + "applies", JSON.stringify(keptApplies)]);
    for (let i = 0; i < deadApplies.length; i++) await delImages(env, deadApplies[i]);
  }
  return { jobs: keptJobs, applies: keptApplies };
}

function validImage(v) {
  if (typeof v !== "string") return "";
  if (v.length > MAX_IMG_CHARS) return "";
  if (!/^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=\r\n\s]+$/.test(v)) return "";
  return v;
}

/* ── 핸들러 ───────────────────────────────────────────────── */

async function handleJobsList(request, env) {
  let jobs = await loadJobs(env);
  let applies = await loadList(env, "applies");
  const p = await purgeExpired(env, jobs, applies);
  const counts = countApplies(p.applies);
  return json(request, {
    ok: true,
    jobs: p.jobs.map(function (j) { return publicJob(j, counts); }),
    ts: Date.now()
  });
}

async function handleJobCreate(request, env) {
  const b = await readJson(request, 100000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (!/^\d{4}$/.test(pin)) httpError(400, "bad_pin", "공고 관리 비밀번호는 숫자 4자리여야 합니다.");
  if (b.consent !== true) httpError(400, "consent_required", "구인 게시 및 담당자 연락처 공개 동의가 필요합니다.");

  const site = txt(b.site, 80), company = txt(b.company, 60), region = txt(b.region, 20);
  const phone = txt(b.phone, 20), schedule = txt(b.schedule, 120);
  if (!site || !company || !region || !phone) httpError(400, "missing_fields", "필수 항목이 비어 있습니다.");
  const pay = num(b.pay);
  if (pay <= 0) httpError(400, "bad_pay", "일당을 입력해 주세요.");

  // 최저임금 기준 확인은 서버가 직접 계산한다 (직업안정법 제25조·시행령 제28조 제6호)
  const w = b.wage || {};
  function minutes(s) {
    const m = String(s || "").match(/^(\d{1,2}):(\d{2})$/);
    if (!m) return NaN;
    return Number(m[1]) * 60 + Number(m[2]);
  }
  const m1 = minutes(w.start), m2 = minutes(w.end);
  if (!isFinite(m1) || !isFinite(m2)) httpError(400, "wage_check_required", "근무시간 확인 값이 필요합니다.");
  let mins = m2 - m1;
  if (mins <= 0) mins += 1440;
  const nominal = mins / 60;
  const brk = num(w.breakHours);
  if (brk < 0 || brk > nominal - 1) httpError(400, "bad_wage_check", "휴게시간이 근무시간보다 깁니다. 다시 확인해 주세요.");
  const eff = Math.max(1, nominal - brk);
  const rate = minWageFor(txt(w.dateIso, 10));
  const hourly = pay / eff;
  if (hourly < rate.hourly) {
    httpError(400, "min_wage",
      "최저임금 미달입니다. 환산 시급 " + Math.round(hourly) + "원이 " + rate.label +
      " 최저임금 " + rate.hourly + "원보다 낮아 등록할 수 없습니다.");
  }

  const now = Date.now();
  const id = "j" + now + randomSuffix();
  const salt = randomSalt();
  const pinHash = await hashPin(pin, salt);
  const job = cleanJob({
    id: id, ts: now, urgent: b.urgent !== false, orgType: b.orgType,
    company: company, site: site, region: region, schedule: schedule, pay: pay,
    manager: b.manager, role: b.role, phone: phone, req: b.req,
    pinSalt: salt, pinHash: pinHash, sample: 0, closed: 0, closedTs: 0
  });

  let jobs = await loadJobs(env);
  jobs.unshift(job);
  if (jobs.length > MAX.jobs) jobs = jobs.slice(0, MAX.jobs);
  await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(jobs.map(cleanJob))]);
  return json(request, { ok: true, job: publicJob(job, null) }, 201);
}

async function handleJobManage(request, env, id) {
  const b = await readJson(request, 5000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (pin.length < 4 || pin.length > 6) httpError(403, "forbidden", "비밀번호가 필요합니다.");
  const jobs = await loadJobs(env);
  const job = jobs.find(function (j) { return j && j.id === id; });
  if (!job) httpError(404, "not_found", "공고를 찾을 수 없습니다.");

  const keys = rlKeys(env, "job:" + id, request);
  await rlCheck(env, keys);
  const v = await verifyJobPin(env, job, pin);
  if (!v.ok) {
    await rlFail(env, keys);
    httpError(403, "forbidden", "비밀번호가 맞지 않습니다.");
  }
  await rlClear(env, keys);

  const applies = await loadList(env, "applies");
  const mine = applies.filter(function (a) { return a && a.jobId === id; });
  const images = await fetchImages(env, mine);
  const counts = countApplies(applies);
  return json(request, { ok: true, job: publicJob(job, counts), applies: mine, images: images, master: !!v.master });
}

async function handleJobClose(request, env, id) {
  const b = await readJson(request, 5000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (pin.length < 4 || pin.length > 6) httpError(403, "forbidden", "비밀번호가 필요합니다.");
  const jobs = await loadJobs(env);
  const job = jobs.find(function (j) { return j && j.id === id; });
  if (!job) httpError(404, "not_found", "공고를 찾을 수 없습니다.");

  const keys = rlKeys(env, "job:" + id, request);
  await rlCheck(env, keys);
  const v = await verifyJobPin(env, job, pin);
  if (!v.ok) {
    await rlFail(env, keys);
    httpError(403, "forbidden", "비밀번호가 맞지 않습니다.");
  }
  await rlClear(env, keys);

  const willClose = !!b.closed;
  job.closed = willClose ? 1 : 0;
  job.closedTs = willClose ? Date.now() : 0;
  job.ts = Math.max(num(job.ts), Date.now());
  await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(jobs.map(cleanJob))]);
  const applies = await loadList(env, "applies");
  return json(request, { ok: true, job: publicJob(job, countApplies(applies)) });
}

async function handleJobDelete(request, env, id) {
  const b = await readJson(request, 5000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (pin.length < 4 || pin.length > 6) httpError(403, "forbidden", "비밀번호가 필요합니다.");
  const jobs = await loadJobs(env);
  const job = jobs.find(function (j) { return j && j.id === id; });
  if (!job) httpError(404, "not_found", "공고를 찾을 수 없습니다.");

  const keys = rlKeys(env, "job:" + id, request);
  await rlCheck(env, keys);
  const v = await verifyJobPin(env, job, pin);
  if (!v.ok) {
    await rlFail(env, keys);
    httpError(403, "forbidden", "비밀번호가 맞지 않습니다.");
  }
  await rlClear(env, keys);

  const remainingJobs = jobs.filter(function (j) { return j && j.id !== id; });
  const applies = await loadList(env, "applies");
  const doomed = applies.filter(function (a) { return a && a.jobId === id; });
  const keep = applies.filter(function (a) { return !(a && a.jobId === id); });
  await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(remainingJobs.map(cleanJob))]);
  await redis(env, ["SET", PREFIX + "applies", JSON.stringify(keep)]);
  for (let i = 0; i < doomed.length; i++) await delImages(env, doomed[i]);
  return json(request, { ok: true, deletedApplies: doomed.length });
}

async function handleApplyCreate(request, env) {
  const b = await readJson(request, MAX_BODY);
  if (b.consent !== true) httpError(400, "consent_required", "개인정보 수집·이용 및 제3자 제공 동의가 필요합니다.");
  const jobId = txt(b.jobId, 60);
  const jobs = await loadJobs(env);
  const job = jobs.find(function (j) { return j && j.id === jobId; });
  if (!job) httpError(404, "job_not_found", "공고를 찾을 수 없습니다.");
  if (job.sample) httpError(400, "sample_job", "샘플 공고에는 지원할 수 없습니다.");
  if (job.closed) httpError(400, "job_closed", "이미 마감된 공고입니다.");

  const name = txt(b.name, 20), birth = txt(b.birth, 20), phone = txt(b.phone, 20), area = txt(b.area, 40);
  if (!name || !birth || !phone) httpError(400, "missing_fields", "이름·출생연도·연락처를 입력해 주세요.");
  const certImg = validImage(b.certImg), resImg = validImage(b.resImg);

  const applies = await loadList(env, "applies");
  let id;
  do { id = "a" + Date.now() + randomSuffix(); } while (applies.some(function (a) { return a && a.id === id; }));

  const rec = {
    id: id,
    ts: Date.now(),
    jobId: jobId,
    ack: 1,
    name: name,
    birth: birth,
    phone: phone,
    area: area,
    exp: txt(b.exp, 200),
    edu: txt(b.edu, 120),
    isActiveGuard: !!b.isActiveGuard,
    time: txt(b.time, 30),
    site: txt(job.site, 80)
  };
  if (certImg) rec.cert = 1;
  if (resImg) rec.res = 1;

  applies.unshift(rec);
  const capped = applies.slice(0, MAX.applies);
  await redis(env, ["SET", PREFIX + "applies", JSON.stringify(capped)]);
  if (certImg) await redis(env, ["SET", PREFIX + "img:" + id + ":cert", certImg]);
  if (resImg) await redis(env, ["SET", PREFIX + "img:" + id + ":res", resImg]);
  return json(request, { ok: true, id: id }, 201);
}

async function handlePoolAggregate(request, env) {
  const pool = await loadList(env, "pool");
  const byRegion = {};
  let certCount = 0, activeCount = 0;
  const items = pool.map(function (p) {
    const key = areaShort(p.area);
    byRegion[key] = (byRegion[key] || 0) + 1;
    if (p.cert) certCount++;
    if (p.isActiveGuard) activeCount++;
    return {
      areaShort: key,
      birthYear: fmtBirth(p.birth),
      isActiveGuard: !!p.isActiveGuard,
      regions: Array.isArray(p.regions) ? p.regions.slice(0, 12).map(function (x) { return txt(x, 20); }) : [],
      shift: txt(p.shift, 30),
      time: txt(p.time, 30),
      cert: p.cert ? 1 : 0,
      res: p.res ? 1 : 0
    };
  });
  return json(request, {
    ok: true,
    total: pool.length,
    certCount: certCount,
    activeCount: activeCount,
    byRegion: byRegion,
    items: items,
    ts: Date.now()
  });
}

async function handlePoolCreate(request, env) {
  const b = await readJson(request, MAX_BODY);
  if (b.consent !== true) httpError(400, "consent_required", "개인정보 수집·이용 및 제3자 제공 동의가 필요합니다.");
  const name = txt(b.name, 20), birth = txt(b.birth, 20), phone = txt(b.phone, 20), area = txt(b.area, 40);
  if (!name || !birth || !phone) httpError(400, "missing_fields", "이름·출생연도·연락처를 입력해 주세요.");
  const regions = Array.isArray(b.regions) ? b.regions.slice(0, 12).map(function (x) { return txt(x, 20); }).filter(Boolean) : [];
  if (!regions.length) httpError(400, "regions_required", "출근 가능 지역을 1개 이상 선택해 주세요.");
  const certImg = validImage(b.certImg), resImg = validImage(b.resImg);

  const pool = await loadList(env, "pool");
  let id;
  do { id = "p" + Date.now() + randomSuffix(); } while (pool.some(function (p) { return p && p.id === id; }));

  const rec = {
    id: id,
    ts: Date.now(),
    ack: 1,
    name: name,
    birth: birth,
    phone: phone,
    area: area,
    exp: txt(b.exp, 200),
    regions: regions,
    shift: txt(b.shift, 30),
    edu: txt(b.edu, 120),
    isActiveGuard: !!b.isActiveGuard,
    time: txt(b.time, 30)
  };
  if (certImg) rec.cert = 1;
  if (resImg) rec.res = 1;

  pool.unshift(rec);
  await redis(env, ["SET", PREFIX + "pool", JSON.stringify(pool.slice(0, MAX.pool))]);
  if (certImg) await redis(env, ["SET", PREFIX + "img:" + id + ":cert", certImg]);
  if (resImg) await redis(env, ["SET", PREFIX + "img:" + id + ":res", resImg]);
  return json(request, { ok: true, id: id }, 201);
}

async function handlePoolAdmin(request, env) {
  const b = await readJson(request, 5000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (pin.length < 4 || pin.length > 6) httpError(403, "forbidden", "비밀번호가 필요합니다.");
  const keys = rlKeys(env, "master", request);
  await rlCheck(env, keys);
  if (!(await isMasterPin(env, pin))) {
    await rlFail(env, keys);
    httpError(403, "forbidden", "운영자 PIN이 맞지 않습니다.");
  }
  await rlClear(env, keys);

  const pool = await loadList(env, "pool");
  const applies = await loadList(env, "applies");
  const unassigned = applies.filter(function (a) { return a && !a.jobId; });
  const images = await fetchImages(env, pool.concat(unassigned));
  return json(request, { ok: true, pool: pool, unassigned: unassigned, images: images });
}

async function handlePoolDelete(request, env, id) {
  const b = await readJson(request, 5000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (pin.length < 4 || pin.length > 6) httpError(403, "forbidden", "비밀번호가 필요합니다.");
  const keys = rlKeys(env, "master", request);
  await rlCheck(env, keys);
  if (!(await isMasterPin(env, pin))) {
    await rlFail(env, keys);
    httpError(403, "forbidden", "운영자 PIN이 맞지 않습니다.");
  }
  await rlClear(env, keys);

  const pool = await loadList(env, "pool");
  const doomed = pool.filter(function (p) { return p && p.id === id; });
  const keep = pool.filter(function (p) { return !(p && p.id === id); });
  await redis(env, ["SET", PREFIX + "pool", JSON.stringify(keep)]);
  for (let i = 0; i < doomed.length; i++) await delImages(env, doomed[i]);
  return json(request, { ok: true, deleted: doomed.length });
}

async function handleAdminReset(request, env) {
  const b = await readJson(request, 5000);
  const pin = String(b.pin || "").replace(/[^0-9]/g, "");
  if (pin.length < 4 || pin.length > 6) httpError(403, "forbidden", "비밀번호가 필요합니다.");
  const keys = rlKeys(env, "master", request);
  await rlCheck(env, keys);
  if (!(await isMasterPin(env, pin))) {
    await rlFail(env, keys);
    httpError(403, "forbidden", "운영자 PIN이 맞지 않습니다.");
  }

  const all = await redis(env, ["KEYS", PREFIX + "*"]);
  const list = Array.isArray(all) ? all : [];
  for (let i = 0; i < list.length; i += 50) {
    const chunk = list.slice(i, i + 50);
    await redis(env, ["DEL"].concat(chunk));
  }
  await redis(env, ["SET", PREFIX + "jobs", JSON.stringify(sampleJobs())]);
  return json(request, { ok: true, reset: true });
}

/* ── 라우터 ───────────────────────────────────────────────── */

export default {
  async fetch(request, env, ctx) {
    const method = request.method.toUpperCase();
    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const origin = request.headers.get("Origin");
    if (method !== "GET" && origin && !originAllowed(origin)) {
      return json(request, { error: "bad_origin", message: "허용되지 않은 출처입니다." }, 403);
    }
    try {
      if (path === "/api/health" && method === "GET") {
        return json(request, { ok: true, service: "gyeongbi24-proxy", ts: Date.now() });
      }
      if (path === "/api/jobs" && method === "GET") return await handleJobsList(request, env);
      if (path === "/api/jobs" && method === "POST") return await handleJobCreate(request, env);

      let m = path.match(/^\/api\/jobs\/([^\/]+)\/manage$/);
      if (m && method === "POST") return await handleJobManage(request, env, decodeURIComponent(m[1]));
      m = path.match(/^\/api\/jobs\/([^\/]+)\/close$/);
      if (m && method === "POST") return await handleJobClose(request, env, decodeURIComponent(m[1]));
      m = path.match(/^\/api\/jobs\/([^\/]+)$/);
      if (m && method === "DELETE") return await handleJobDelete(request, env, decodeURIComponent(m[1]));

      if (path === "/api/applies" && method === "POST") return await handleApplyCreate(request, env);

      if (path === "/api/pool/admin" && method === "POST") return await handlePoolAdmin(request, env);
      if (path === "/api/pool" && method === "GET") return await handlePoolAggregate(request, env);
      if (path === "/api/pool" && method === "POST") return await handlePoolCreate(request, env);
      m = path.match(/^\/api\/pool\/([^\/]+)$/);
      if (m && method === "DELETE") return await handlePoolDelete(request, env, decodeURIComponent(m[1]));

      if (path === "/api/admin/reset" && method === "POST") return await handleAdminReset(request, env);

      return json(request, { error: "not_found" }, 404);
    } catch (e) {
      const status = (e && e.status >= 400 && e.status < 500) ? e.status : 500;
      return json(request, {
        error: (e && e.status) ? e.message : "server_error",
        message: (e && e.userMessage) ? e.userMessage : ""
      }, status);
    }
  }
};
