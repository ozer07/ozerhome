# -*- coding: utf-8 -*-
"""
ÖZER AİLESİ PC KONTROL v3.1 - Bulut Kontrol Merkezi (Cloud Server)
Telefondan her yerden (Wi-Fi / Mobil Veri) erişilir.
PC üzerindeki ajan yalnızca giden HTTPS/HTTP polling ile buluta bağlanır;
port açma, güvenlik duvarı izni veya yerel IP takibi gerektirmez.
"""

import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

DATA_DIR = os.environ.get("DATA_DIR", os.path.dirname(os.path.abspath(__file__)))
os.makedirs(DATA_DIR, exist_ok=True)
STORE_PATH = os.path.join(DATA_DIR, "cloud_store.json")

LOCK = threading.RLock()
DAYS_TR = ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar"]

DEFAULT_STORE = {
    "admin_pin_hash": {},
    "agent_token": "",
    "pc_name": "Ev Bilgisayarı",
    "warn_minutes": [3, 1],
    "idle_timeout_sec": 120,
    "extra_unlock_until": None,
    "extra_person": "Ek Süre",
    "blocked_domains": [],
    "person_blocked_domains": {"Yusuf": []},
    "block_vpn_processes": True,
    "block_taskmgr": True,
    "schedules": {
        "0": [{"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60}],
        "1": [{"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60}],
        "2": [{"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60}],
        "3": [{"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60}],
        "4": [{"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60}],
        "5": [
            {"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60},
            {"person": "Mehmet", "start": "16:00", "end": "17:00", "daily_limit_min": 60},
            {"person": "Tahir Bey", "start": "20:00", "end": "22:00", "daily_limit_min": 120}
        ],
        "6": [
            {"person": "Yusuf", "start": "09:00", "end": "10:00", "daily_limit_min": 60},
            {"person": "Mehmet", "start": "16:00", "end": "17:00", "daily_limit_min": 60},
            {"person": "Tahir Bey", "start": "20:00", "end": "22:00", "daily_limit_min": 120}
        ]
    },
    "command_queue": [],
    "agent_status": {
        "last_seen_iso": "",
        "agent_active": True,
        "allowed": False,
        "counting_now": False,
        "active_person": "Yok",
        "remaining_min": 0,
        "reason": "PC bekleniyor...",
        "pc_time": "",
        "used_seconds": {},
        "effective_blocked_domains": []
    },
    "logs": []
}


def load_store():
    with LOCK:
        if not os.path.exists(STORE_PATH):
            data = json.loads(json.dumps(DEFAULT_STORE))
            data["agent_token"] = secrets.token_hex(24)
            env_pin = os.environ.get("ADMIN_PIN", "").strip()
            if len(env_pin) >= 6:
                data["admin_pin_hash"] = hash_pin(env_pin)
            save_store(data)
            return data
        try:
            with open(STORE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not data.get("agent_token"):
                data["agent_token"] = secrets.token_hex(24)
                save_store(data)
            return data
        except Exception:
            return json.loads(json.dumps(DEFAULT_STORE))


def save_store(data):
    with LOCK:
        tmp = STORE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, STORE_PATH)


def hash_pin(pin, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", str(pin).encode("utf-8"), bytes.fromhex(salt), 200000).hex()
    return {"salt": salt, "hash": digest}


def verify_pin(pin, saved):
    if not isinstance(saved, dict) or "salt" not in saved or "hash" not in saved:
        return False
    calc = hash_pin(str(pin), saved["salt"])["hash"]
    return hmac.compare_digest(calc, saved["hash"])


def add_log(store, event_type, detail):
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC")
    logs = store.setdefault("logs", [])
    logs.insert(0, {"time": now_str, "type": event_type, "detail": detail})
    store["logs"] = logs[:120]


def queue_command(store, cmd_type, payload=None):
    q = store.setdefault("command_queue", [])
    q.append({
        "id": secrets.token_hex(8),
        "type": cmd_type,
        "payload": payload or {},
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat()
    })
    store["command_queue"] = q[-30:]


def is_pc_online(agent_status):
    iso = (agent_status or {}).get("last_seen_iso", "")
    if not iso:
        return False, 999999
    try:
        last_dt = dt.datetime.fromisoformat(iso)
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=dt.timezone.utc)
        diff = (dt.datetime.now(dt.timezone.utc) - last_dt).total_seconds()
        return diff <= 20, max(0, int(diff))
    except Exception:
        return False, 999999


def normalize_domain(raw):
    d = str(raw or "").strip().lower()
    if not d:
        return ""
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    if not d or "." not in d or any(ch.isspace() for ch in d):
        return ""
    return d


def get_known_persons(store):
    persons = []
    for p in store.get("person_blocked_domains", {}).keys():
        ps = str(p).strip()
        if ps and ps not in persons and ps not in ("Yok", "Ek Süre"):
            persons.append(ps)
    for slots in store.get("schedules", {}).values():
        for s in slots or []:
            ps = str(s.get("person", "")).strip()
            if ps and ps not in persons and ps not in ("Yok", "Ek Süre"):
                persons.append(ps)
    for default_p in ("Yusuf", "Mehmet", "Tahir Bey"):
        if default_p not in persons:
            persons.append(default_p)
    return persons


CLOUD_HTML = """<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>ÖZER AİLESİ PC KONTROL · Bulut Paneli</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --card2: #0b1220; --border: #334155;
    --text: #f8fafc; --muted: #94a3b8; --green: #22c55e; --red: #ef4444;
    --amber: #f59e0b; --primary: #2563eb;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top, #1e293b 0%, #0f172a 75%);
    color: var(--text); padding: 14px;
  }
  main { max-width: 780px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  h1 { font-size: 19px; margin: 0; letter-spacing: 0.3px; }
  .pill { font-size: 12px; padding: 5px 11px; border-radius: 99px; font-weight: 700; background: #334155; }
  .pill.online { background: rgba(34,197,94,0.2); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }
  .pill.offline { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 18px;
    padding: 16px; margin-bottom: 14px; box-shadow: 0 10px 25px rgba(0,0,0,0.25);
  }
  .card h2 { font-size: 15px; margin: 0 0 10px 0; color: #e2e8f0; }
  .status-banner {
    display: flex; align-items: center; gap: 14px; background: var(--card2);
    border: 1px solid var(--border); border-radius: 14px; padding: 14px; margin-bottom: 12px;
  }
  .led { width: 16px; height: 16px; border-radius: 50%; background: var(--red); box-shadow: 0 0 12px var(--red); flex-shrink: 0; }
  .led.on { background: var(--green); box-shadow: 0 0 14px var(--green); }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  input, select, button {
    font-size: 14px; padding: 10px 12px; border-radius: 10px;
    border: 1px solid var(--border); background: var(--card2); color: var(--text);
  }
  button { background: var(--primary); border: none; font-weight: 700; cursor: pointer; }
  button.success { background: #16a34a; }
  button.danger { background: #dc2626; }
  button.darkred { background: #7f1d1d; border: 1px solid #ef4444; }
  button.warn { background: #d97706; }
  button.ghost { background: #334155; }
  .muted { color: var(--muted); font-size: 12px; }
  .status-detail {
    background: var(--card2); border-left: 4px solid #3b82f6; padding: 11px;
    border-radius: 8px; font-size: 13.5px; line-height: 1.5; margin-top: 10px;
  }
  .slot-row { display: grid; grid-template-columns: 1.2fr 0.9fr 0.9fr 0.8fr auto; gap: 6px; margin-bottom: 8px; }
  @media (max-width: 600px) { .slot-row { grid-template-columns: 1fr 1fr; } }
  .site-tag {
    display: inline-flex; align-items: center; gap: 6px; background: rgba(220,38,38,0.2);
    color: #fecaca; border: 1px solid rgba(248,113,113,0.4); padding: 4px 9px;
    border-radius: 8px; font-size: 12.5px; margin: 3px; font-weight: 600;
  }
  .site-tag button { padding: 2px 6px; font-size: 11px; }
  .person-block { background: var(--card2); border: 1px solid var(--border); border-radius: 10px; padding: 10px; margin-top: 8px; }
  .log-list { max-height: 220px; overflow-y: auto; font-size: 12.5px; }
  .log-item { padding: 6px 0; border-bottom: 1px solid #1e293b; display: flex; gap: 8px; }
  .log-type { color: #60a5fa; font-weight: 700; min-width: 78px; }
  .usage-pill { display: inline-block; background: rgba(37,99,235,0.22); color: #93c5fd; padding: 4px 10px; border-radius: 8px; font-size: 12.5px; margin: 3px; font-weight: 700; }
  .token-box { font-family: monospace; font-size: 12px; background: #020617; padding: 8px; border-radius: 8px; word-break: break-all; color: #38bdf8; margin-top: 8px; }
</style>
</head>
<body>
<main>
  <header>
    <h1>ÖZER AİLESİ PC KONTROL · BULUT</h1>
    <span id="connPill" class="pill offline">Kontrol Ediliyor...</span>
  </header>

  <div id="setupCard" class="card" style="display:none; border-color:#f59e0b;">
    <h2>İlk Bulut Kurulumu · Ebeveyn PIN'i Belirleyin</h2>
    <p class="muted">Bulut sunucuda henüz PIN tanımlı değil. En az 6 karakterli PIN belirleyin:</p>
    <div class="row">
      <input id="newPin1" type="password" inputmode="numeric" placeholder="Yeni PIN (en az 6 hane)">
      <input id="newPin2" type="password" inputmode="numeric" placeholder="PIN Tekrar">
      <button class="success" onclick="setupFirstPin()">PIN Kaydet</button>
    </div>
  </div>

  <div class="card">
    <div class="status-banner">
      <div id="pcLed" class="led"></div>
      <div>
        <div id="pcHeadline" style="font-weight:800; font-size:15.5px;">PC Durumu Bekleniyor...</div>
        <div id="pcSubline" class="muted">Bulut ajanı bağlantısı kontrol ediliyor.</div>
      </div>
    </div>

    <div class="row">
      <input id="pin" type="password" inputmode="numeric" placeholder="Ebeveyn PIN'i" style="flex:1; min-width:140px;">
      <button onclick="refreshDashboard()">Bağlan / Yenile</button>
    </div>

    <div id="statusDetail" class="status-detail">PIN girip <b>Bağlan / Yenile</b> butonuna basın.</div>

    <div class="row" style="margin-top:12px;">
      <button class="success" onclick="sendCmd('start_guard')">KORUMAYI BAŞLAT (START)</button>
      <button class="warn" onclick="sendCmd('pause_guard')">KORUMAYI DURAKLAT (STOP)</button>
      <button class="danger" onclick="sendCmd('lock')">ŞİMDİ KİLİTLE</button>
      <button class="darkred" onclick="confirmPcShutdown()">PC KAPAT (BİLGİSAYARI KAPAT)</button>
    </div>
    <div class="row" style="margin-top:8px;">
      <button class="ghost" onclick="grantExtra(15)">+15 Dk Ek Süre</button>
      <button class="ghost" onclick="grantExtra(30)">+30 Dk Ek Süre</button>
      <button class="ghost" onclick="cancelExtra()">Ek Süreyi İptal Et</button>
    </div>
    <div id="tokenInfo" class="token-box" style="display:none;"></div>
  </div>

  <div class="card">
    <h2>Bilgisayar Ekranına Mesaj Gönder</h2>
    <div class="row">
      <input id="msgText" type="text" placeholder="Örn: Ödev saati başladı, 5 dk içinde kapatın." style="flex:1; min-width:200px;">
      <button onclick="sendMessage()">Gönder</button>
    </div>
  </div>

  <div class="card">
    <h2>Kişi Bazlı Site Engelleme & VPN Koruması</h2>
    <div class="row" style="margin-bottom:8px;">
      <select id="targetUserSelect" onchange="renderBlockedDomains()"></select>
      <input id="domainInput" type="text" placeholder="Site (örn: youtube.com)" style="flex:1; min-width:160px;">
      <button class="danger" onclick="addDomain()">Siteyi Engelle</button>
    </div>
    <div class="row" style="margin-bottom:8px;">
      <label class="muted" style="display:flex; align-items:center; gap:6px; font-size:13.5px; color:#e2e8f0;">
        <input id="blockVpnChk" type="checkbox" onchange="toggleVpn()"> Bilinen VPN programlarını otomatik kapat
      </label>
    </div>
    <div id="blockedList"></div>
  </div>

  <div class="card">
    <h2>Haftalık Kullanım Programı</h2>
    <div class="row" style="margin-bottom:10px;">
      <select id="daySelect" onchange="renderDay()"></select>
      <button class="ghost" onclick="addSlotRow()">+ Zaman Ekle</button>
      <button onclick="saveSchedule()">Günü Kaydet</button>
    </div>
    <div id="slotsContainer"></div>
  </div>

  <div class="card">
    <h2>Kullanım Özeti & Bulut Kayıtları</h2>
    <div id="usageSummary" style="margin-bottom:10px;"></div>
    <div id="logList" class="log-list"></div>
  </div>
</main>

<script>
const DAYS = ['Pazartesi','Salı','Çarşamba','Perşembe','Cuma','Cumartesi','Pazar'];
let schedules = {};
let blockedDomains = [];
let personBlockedDomains = {};
let knownPersons = ['Yusuf', 'Mehmet', 'Tahir Bey'];

function getPin() { return document.getElementById('pin').value.trim(); }

async function api(path, body = {}) {
  body.pin = getPin();
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return await res.json();
}

function initDays() {
  const sel = document.getElementById('daySelect');
  sel.innerHTML = '';
  DAYS.forEach((d, idx) => {
    const o = document.createElement('option');
    o.value = idx; o.textContent = d; sel.appendChild(o);
  });
  const jsDay = new Date().getDay();
  sel.value = jsDay === 0 ? 6 : jsDay - 1;
}

function populateUsers() {
  const sel = document.getElementById('targetUserSelect');
  const prev = sel.value || 'Yusuf';
  sel.innerHTML = '<option value="__ALL__">Tüm Kullanıcılar (Genel)</option>';
  knownPersons.forEach(p => {
    const o = document.createElement('option');
    o.value = p; o.textContent = p; sel.appendChild(o);
  });
  sel.value = [...sel.options].some(o => o.value === prev) ? prev : 'Yusuf';
}

function renderBlockedDomains() {
  const box = document.getElementById('blockedList');
  const selected = document.getElementById('targetUserSelect').value || 'Yusuf';
  let html = '<div class="person-block"><b>Genel (Tüm Kullanıcılar):</b><br>';
  html += (blockedDomains && blockedDomains.length)
    ? blockedDomains.map(d => `<span class="site-tag">${d} <button class="danger" onclick="removeDomain('__ALL__','${d}')">×</button></span>`).join('')
    : '<span class="muted">Genel engelli site yok.</span>';
  html += '</div>';

  const listP = selected === '__ALL__' ? knownPersons : [selected];
  listP.forEach(p => {
    const pList = (personBlockedDomains && personBlockedDomains[p]) || [];
    html += `<div class="person-block"><b>${p} için Engelli Siteler:</b><br>`;
    html += pList.length
      ? pList.map(d => `<span class="site-tag">${d} <button class="danger" onclick="removeDomain('${p.replace(/'/g,"\\'")}','${d}')">×</button></span>`).join('')
      : `<span class="muted">${p} için özel engelli site yok.</span>`;
    html += '</div>';
  });
  box.innerHTML = html;
}

function addSlotRow(data = { person: '', start: '09:00', end: '10:00', daily_limit_min: 60 }) {
  const container = document.getElementById('slotsContainer');
  const div = document.createElement('div');
  div.className = 'slot-row';
  div.innerHTML = `
    <input class="p-name" placeholder="Kişi adı" value="${data.person || ''}">
    <input class="p-start" type="time" value="${data.start || '09:00'}">
    <input class="p-end" type="time" value="${data.end || '10:00'}">
    <input class="p-limit" type="number" min="0" max="720" placeholder="Kota (dk)" value="${data.daily_limit_min || ''}">
    <button class="danger" onclick="this.parentElement.remove()">Sil</button>
  `;
  container.appendChild(div);
}

function renderDay() {
  const day = document.getElementById('daySelect').value;
  const list = schedules[day] || [];
  const container = document.getElementById('slotsContainer');
  container.innerHTML = '';
  if (!list.length) container.innerHTML = '<p class="muted">Bu gün için tanımlı saat yok (Tüm gün kilitli).</p>';
  else list.forEach(s => addSlotRow(s));
}

async function checkPublicStatus() {
  try {
    const res = await fetch('/api/public_status');
    const d = await res.json();
    if (!d.pin_configured) {
      document.getElementById('setupCard').style.display = 'block';
    }
    const pill = document.getElementById('connPill');
    const led = document.getElementById('pcLed');
    if (d.pc_online) {
      pill.textContent = 'PC ÇEVRİMİÇİ';
      pill.className = 'pill online';
      led.className = 'led on';
      document.getElementById('pcHeadline').textContent = `${d.pc_name} · AÇIK (${d.agent_active ? 'Koruma Aktif' : 'Duraklatıldı'})`;
      document.getElementById('pcSubline').textContent = `Son sinyal: ${d.last_seen_sec} sn önce`;
    } else {
      pill.textContent = 'PC ÇEVRİMDİŞI';
      pill.className = 'pill offline';
      led.className = 'led';
      document.getElementById('pcHeadline').textContent = `${d.pc_name} · KAPALI / BAĞLANTI YOK`;
      document.getElementById('pcSubline').textContent = 'Bilgisayar kapalı veya internet bağlantısı yok.';
    }
  } catch (e) {}
}

async function setupFirstPin() {
  const p1 = document.getElementById('newPin1').value.trim();
  const p2 = document.getElementById('newPin2').value.trim();
  if (p1.length < 6 || p1 !== p2) { alert('PIN en az 6 karakter olmalı ve eşleşmelidir.'); return; }
  const res = await fetch('/api/setup_pin', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: p1 })
  });
  const data = await res.json();
  if (data.ok) {
    document.getElementById('setupCard').style.display = 'none';
    document.getElementById('pin').value = p1;
    localStorage.setItem('ozer_cloud_pin', p1);
    refreshDashboard();
  } else alert(data.error || 'Kurulum başarısız.');
}

async function refreshDashboard() {
  if (!getPin()) { alert('Lütfen PIN girin.'); return; }
  const d = await api('/api/dashboard');
  if (!d.ok) { alert(d.error || 'Hata'); return; }
  localStorage.setItem('ozer_cloud_pin', getPin());

  schedules = d.schedules || {};
  blockedDomains = d.blocked_domains || [];
  personBlockedDomains = d.person_blocked_domains || {};
  knownPersons = d.known_persons || ['Yusuf', 'Mehmet', 'Tahir Bey'];
  document.getElementById('blockVpnChk').checked = !!d.block_vpn_processes;

  populateUsers();
  renderBlockedDomains();
  renderDay();

  const st = d.agent_status || {};
  document.getElementById('statusDetail').innerHTML = `
    <b>Koruma Modu:</b> ${st.agent_active ? 'Aktif' : 'Duraklatılmış'} · <b>Ekran:</b> ${st.allowed ? 'Kullanıma Açık' : 'Kilitli'}<br>
    <b>Aktif Kullanıcı:</b> ${st.active_person || 'Yok'} · <b>Kalan Süre:</b> ${st.remaining_min || 0} dk<br>
    <b>Aktif Engelli Siteler:</b> ${(st.effective_blocked_domains || []).join(', ') || 'Yok'}<br>
    <b>Durum Notu:</b> ${st.reason || '-'}
  `;

  const tokBox = document.getElementById('tokenInfo');
  tokBox.style.display = 'block';
  tokBox.textContent = `Ajan Bağlantı Anahtarı (AGENT_TOKEN): ${d.agent_token}`;

  const uDiv = document.getElementById('usageSummary');
  const entries = Object.entries(st.used_seconds || {});
  uDiv.innerHTML = entries.length
    ? entries.map(([k, v]) => `<span class="usage-pill">${k}: ${Math.round(v/60)} dk</span>`).join('')
    : '<span class="muted">Henüz kullanım verisi yok.</span>';

  document.getElementById('logList').innerHTML = (d.logs || []).map(l =>
    `<div class="log-item"><span class="log-type">[${l.type}]</span><span>${l.time} - ${l.detail}</span></div>`
  ).join('');
}

async function sendCmd(cmd) {
  const res = await api('/api/command', { command: cmd });
  if (res.ok) {
    alert(cmd === 'shutdown_pc'
      ? 'PC KAPAT komutu buluta gönderildi. Bilgisayar birkaç saniye içinde kapatılacak.'
      : 'Komut bulut kuyruğuna eklendi (PC birkaç saniye içinde uygular).');
    refreshDashboard();
  }
  else alert(res.error || 'Hata');
}

async function confirmPcShutdown() {
  if (!confirm('Bilgisayarı tamamen kapatmak istediğinize emin misiniz? (5 saniye içinde kapanacak)')) return;
  await sendCmd('shutdown_pc');
}

async function grantExtra(mins) {
  const person = prompt('Ek süre kime veriliyor?', 'Yusuf') || 'Ek Süre';
  const res = await api('/api/extra', { minutes: mins, person });
  if (res.ok) { alert(`+${mins} dk ek süre tanımlandı.`); refreshDashboard(); }
  else alert(res.error || 'Hata');
}

async function cancelExtra() {
  const res = await api('/api/extra', { minutes: 0 });
  if (res.ok) { alert('Ek süre iptal edildi.'); refreshDashboard(); }
}

async function sendMessage() {
  const text = document.getElementById('msgText').value.trim();
  if (!text) return;
  const res = await api('/api/command', { command: 'message', text });
  if (res.ok) { document.getElementById('msgText').value = ''; alert('Mesaj PC ekranına gönderildi.'); refreshDashboard(); }
  else alert(res.error || 'Hata');
}

async function addDomain() {
  const domain = document.getElementById('domainInput').value.trim();
  const person = document.getElementById('targetUserSelect').value || 'Yusuf';
  if (!domain) return;
  const res = await api('/api/domains', { action: 'add', domain, person });
  if (res.ok) { document.getElementById('domainInput').value = ''; refreshDashboard(); }
  else alert(res.error || 'Hata');
}

async function removeDomain(person, domain) {
  const res = await api('/api/domains', { action: 'remove', domain, person });
  if (res.ok) refreshDashboard();
}

async function toggleVpn() {
  const enabled = document.getElementById('blockVpnChk').checked;
  await api('/api/vpn_setting', { enabled });
  refreshDashboard();
}

async function saveSchedule() {
  const day = document.getElementById('daySelect').value;
  const rows = [...document.querySelectorAll('#slotsContainer .slot-row')];
  const slots = rows.map(r => ({
    person: r.querySelector('.p-name').value.trim(),
    start: r.querySelector('.p-start').value,
    end: r.querySelector('.p-end').value,
    daily_limit_min: parseInt(r.querySelector('.p-limit').value || '0', 10)
  }));
  const res = await api('/api/save_day', { day, slots });
  if (res.ok) { alert('Program kaydedildi!'); refreshDashboard(); }
  else alert(res.error || 'Hata');
}

initDays();
populateUsers();
checkPublicStatus();
setInterval(checkPublicStatus, 4000);
const saved = localStorage.getItem('ozer_cloud_pin');
if (saved) { document.getElementById('pin').value = saved; refreshDashboard(); }
</script>
</body>
</html>"""


class CloudHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, obj, status=200):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html):
        raw = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path
        store = load_store()
        if path in ("/", "/index.html"):
            self._send_html(CLOUD_HTML)
        elif path == "/health":
            self._send_json({"ok": True, "service": "ozer-cloud-controller"})
        elif path == "/api/public_status":
            st = store.get("agent_status", {})
            online, diff = is_pc_online(st)
            self._send_json({
                "ok": True,
                "pin_configured": bool(store.get("admin_pin_hash", {}).get("hash")),
                "pc_name": store.get("pc_name", "Ev Bilgisayarı"),
                "pc_online": online,
                "last_seen_sec": diff,
                "agent_active": bool(st.get("agent_active", True))
            })
        else:
            self.send_error(404)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
        except Exception:
            self._send_json({"ok": False, "error": "Geçersiz JSON"}, 400)
            return

        store = load_store()

        # 1. PC Gözlemci Ajanı Senkronizasyon Ucu (Giden bağlantı, port gerektirmez)
        if path == "/api/agent/sync":
            token = str(self.headers.get("X-Agent-Token", "") or data.get("token", "")).strip()
            if not token or not hmac.compare_digest(token, store.get("agent_token", "")):
                self._send_json({"ok": False, "error": "Yetkisiz ajan anahtarı"}, 403)
                return

            with LOCK:
                store = load_store()
                status_in = data.get("status")
                if isinstance(status_in, dict):
                    status_in["last_seen_iso"] = dt.datetime.now(dt.timezone.utc).isoformat()
                    store["agent_status"] = status_in
                for ev in data.get("events", []) or []:
                    add_log(store, str(ev.get("type", "PC")), str(ev.get("detail", "")))

                cmds = list(store.get("command_queue", []))
                store["command_queue"] = []
                save_store(store)

                self._send_json({
                    "ok": True,
                    "policy": {
                        "pc_name": store.get("pc_name", "Ev Bilgisayarı"),
                        "warn_minutes": store.get("warn_minutes", [3, 1]),
                        "idle_timeout_sec": store.get("idle_timeout_sec", 120),
                        "extra_unlock_until": store.get("extra_unlock_until"),
                        "extra_person": store.get("extra_person", "Ek Süre"),
                        "blocked_domains": store.get("blocked_domains", []),
                        "person_blocked_domains": store.get("person_blocked_domains", {}),
                        "block_vpn_processes": store.get("block_vpn_processes", True),
                        "block_taskmgr": store.get("block_taskmgr", True),
                        "schedules": store.get("schedules", {})
                    },
                    "commands": cmds
                })
            return

        # 2. İlk PIN kurulumu (henüz PIN yoksa)
        if path == "/api/setup_pin":
            if store.get("admin_pin_hash", {}).get("hash"):
                self._send_json({"ok": False, "error": "PIN zaten tanımlı."}, 400)
                return
            pin = str(data.get("pin", "")).strip()
            if len(pin) < 6:
                self._send_json({"ok": False, "error": "PIN en az 6 karakter olmalı."}, 400)
                return
            with LOCK:
                store = load_store()
                store["admin_pin_hash"] = hash_pin(pin)
                add_log(store, "KURULUM", "Bulut paneli ebeveyn PIN'i oluşturuldu.")
                save_store(store)
            self._send_json({"ok": True})
            return

        # 3. Ebeveyn PIN doğrulamalı işlemler
        if not verify_pin(data.get("pin", ""), store.get("admin_pin_hash")):
            self._send_json({"ok": False, "error": "Ebeveyn PIN'i hatalı!"}, 403)
            return

        with LOCK:
            store = load_store()
            if path == "/api/dashboard":
                self._send_json({
                    "ok": True,
                    "agent_token": store.get("agent_token", ""),
                    "schedules": store.get("schedules", {}),
                    "blocked_domains": store.get("blocked_domains", []),
                    "person_blocked_domains": store.get("person_blocked_domains", {}),
                    "known_persons": get_known_persons(store),
                    "block_vpn_processes": store.get("block_vpn_processes", True),
                    "agent_status": store.get("agent_status", {}),
                    "logs": store.get("logs", [])[:40]
                })

            elif path == "/api/command":
                cmd = str(data.get("command", "")).strip()
                if cmd in ("start_guard", "pause_guard", "lock", "shutdown_pc"):
                    queue_command(store, cmd)
                    add_log(store, "KOMUT", f"Uzaktan komut gönderildi: {cmd}")
                    save_store(store)
                    self._send_json({"ok": True})
                elif cmd == "message":
                    txt = str(data.get("text", "")).strip()[:300]
                    if not txt:
                        self._send_json({"ok": False, "error": "Mesaj boş olamaz"}, 400)
                        return
                    queue_command(store, "message", {"text": txt})
                    add_log(store, "MESAJ", f"PC ekranına gönderildi: {txt}")
                    save_store(store)
                    self._send_json({"ok": True})
                else:
                    self._send_json({"ok": False, "error": "Geçersiz komut"}, 400)

            elif path == "/api/extra":
                mins = int(data.get("minutes", 0))
                person = str(data.get("person", "Ek Süre")).strip() or "Ek Süre"
                if mins <= 0:
                    store["extra_unlock_until"] = None
                    add_log(store, "EK SÜRE", "Geçici ek süre iptal edildi.")
                else:
                    until = dt.datetime.now() + dt.timedelta(minutes=mins)
                    store["extra_unlock_until"] = until.isoformat()
                    store["extra_person"] = person
                    add_log(store, "EK SÜRE", f"{person} için +{mins} dk ek süre verildi.")
                save_store(store)
                self._send_json({"ok": True})

            elif path == "/api/domains":
                action = str(data.get("action", "")).strip()
                person = str(data.get("person", "__ALL__")).strip()
                nd = normalize_domain(data.get("domain", ""))
                if not nd:
                    self._send_json({"ok": False, "error": "Geçerli bir alan adı girin."}, 400)
                    return
                if action == "add":
                    if person == "__ALL__":
                        if nd not in store["blocked_domains"]:
                            store["blocked_domains"].append(nd)
                    else:
                        plist = store.setdefault("person_blocked_domains", {}).setdefault(person, [])
                        if nd not in plist:
                            plist.append(nd)
                    add_log(store, "SİTE ENGEL", f"[{person}] {nd} engellendi.")
                elif action == "remove":
                    if person == "__ALL__":
                        store["blocked_domains"] = [d for d in store.get("blocked_domains", []) if d != nd]
                    else:
                        plist = store.get("person_blocked_domains", {}).get(person, [])
                        store["person_blocked_domains"][person] = [d for d in plist if d != nd]
                    add_log(store, "SİTE ENGEL", f"[{person}] {nd} kaldırıldı.")
                save_store(store)
                self._send_json({"ok": True})

            elif path == "/api/vpn_setting":
                store["block_vpn_processes"] = bool(data.get("enabled", True))
                add_log(store, "VPN AYAR", f"VPN engelleme: {store['block_vpn_processes']}")
                save_store(store)
                self._send_json({"ok": True})

            elif path == "/api/save_day":
                day = str(data.get("day", ""))
                slots = data.get("slots", [])
                cleaned = []
                for s in slots:
                    p_name = str(s.get("person", "")).strip()[:30]
                    if not p_name or not s.get("start") or not s.get("end"):
                        continue
                    cleaned.append({
                        "person": p_name,
                        "start": str(s["start"]),
                        "end": str(s["end"]),
                        "daily_limit_min": max(0, int(s.get("daily_limit_min", 0) or 0))
                    })
                    store.setdefault("person_blocked_domains", {}).setdefault(p_name, [])
                store["schedules"][day] = cleaned
                add_log(store, "PROGRAM", f"{DAYS_TR[int(day)]} güncellendi ({len(cleaned)} aralık).")
                save_store(store)
                self._send_json({"ok": True})
            else:
                self._send_json({"ok": False, "error": "Bilinmeyen istek"}, 404)


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), CloudHandler)
    print(f"ÖZER AİLESİ BULUT KONTROL MERKEZİ ÇALIŞIYOR (Port {port})")
    server.serve_forever()


if __name__ == "__main__":
    main()
