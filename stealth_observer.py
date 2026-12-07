# -*- coding: utf-8 -*-
"""
Windows Audio Session Synchronization Agent (Arka Plan Gözlemci)
- Görünür pencere, masaüstü kısayolu veya yerel dinleme portu açmaz.
- Bulut kontrol merkezine giden bağlantı ile bağlanır; kuralları uygular ve telemetri iletir.
"""

import ctypes
import datetime as dt
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

if os.name == "nt":
    try:
        import winreg
    except Exception:
        winreg = None
else:
    winreg = None

BASE_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
CFG_FILE = os.path.join(BASE_DIR, "agent_config.json")
STATE_FILE = os.path.join(BASE_DIR, "agent_state.json")
HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
BLOCK_START = "# >>> WIN_AUDIO_NET_FILTER_START <<<"
BLOCK_END = "# >>> WIN_AUDIO_NET_FILTER_END <<<"
POLICY_SYS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"

KNOWN_VPN_PROCESSES = [
    "openvpn.exe", "openvpn-gui.exe", "wireguard.exe", "nordvpn.exe",
    "nordvpn-service.exe", "expressvpn.exe", "psiphon3.exe", "windscribe.exe",
    "protonvpn.exe", "surfshark.exe", "hotspotshield.exe", "tor.exe",
]

DEFAULT_POLICY = {
    "pc_name": "Ev Bilgisayarı",
    "warn_minutes": [3, 1],
    "idle_timeout_sec": 120,
    "extra_unlock_until": None,
    "extra_person": "Ek Süre",
    "blocked_domains": [],
    "person_blocked_domains": {},
    "block_vpn_processes": True,
    "block_taskmgr": True,
    "schedules": {}
}

MUTEX_HANDLE = None
PENDING_EVENTS = []
WARNED_SLOTS = set()
LAST_LOCK_TS = 0.0
LAST_APPLIED_HOSTS = None
AGENT_ACTIVE = True


def acquire_windows_mutex():
    global MUTEX_HANDLE
    if os.name != "nt":
        return True
    try:
        handle = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\WinAudioSessionSyncSvc_v3")
        err = ctypes.windll.kernel32.GetLastError()
        if err == 183:  # ERROR_ALREADY_EXISTS
            return False
        MUTEX_HANDLE = handle
        return True
    except Exception:
        return True


def load_json(path, default):
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return json.loads(json.dumps(default))


def save_json(path, data):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass


def push_event(ev_type, detail):
    PENDING_EVENTS.append({"type": ev_type, "detail": detail})
    if len(PENDING_EVENTS) > 50:
        del PENDING_EVENTS[0]


def is_admin():
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def set_taskmgr_blocked(blocked):
    if os.name != "nt" or winreg is None:
        return
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, POLICY_SYS_PATH, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "DisableTaskMgr", 0, winreg.REG_DWORD, 1 if blocked else 0)
    except Exception:
        pass


def normalize_domain(raw):
    d = str(raw or "").strip().lower()
    if not d:
        return ""
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d if ("." in d and not any(c.isspace() for c in d)) else ""


def expand_host_entries(domain):
    nd = normalize_domain(domain)
    if not nd:
        return []
    items = [nd, f"www.{nd}"]
    if nd == "youtube.com":
        items.extend(["m.youtube.com", "music.youtube.com", "youtu.be", "www.youtu.be"])
    return [f"0.0.0.0 {h}" for h in dict.fromkeys(items)]


def get_effective_domains(policy, person):
    g_doms = list(policy.get("blocked_domains", []))
    p_map = policy.get("person_blocked_domains", {})
    p_doms = list(p_map.get(person, [])) if person and person not in ("Yok", "Ek Süre") else []
    out = []
    for d in g_doms + p_doms:
        nd = normalize_domain(d)
        if nd and nd not in out:
            out.append(nd)
    return out


def sync_hosts(domains):
    global LAST_APPLIED_HOSTS
    if os.name != "nt" or not is_admin():
        return
    key = tuple(domains)
    if key == LAST_APPLIED_HOSTS:
        return
    try:
        content = ""
        if os.path.exists(HOSTS_PATH):
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        if BLOCK_START in content and BLOCK_END in content:
            pre = content.split(BLOCK_START, 1)[0]
            post = content.split(BLOCK_END, 1)[1]
            content = (pre.rstrip() + "\n" + post.lstrip()).strip()

        if domains:
            lines = [BLOCK_START]
            for d in domains:
                lines.extend(expand_host_entries(d))
            lines.append(BLOCK_END)
            new_content = (content + "\n\n" + "\n".join(lines) + "\n").lstrip()
        else:
            new_content = (content + "\n").lstrip()

        with open(HOSTS_PATH, "w", encoding="utf-8") as f:
            f.write(new_content)
        subprocess.run(
            ["ipconfig", "/flushdns"],
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        LAST_APPLIED_HOSTS = key
    except Exception:
        pass


def kill_vpns(policy):
    if os.name != "nt" or not policy.get("block_vpn_processes", True):
        return
    try:
        out = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            creationflags=subprocess.CREATE_NO_WINDOW,
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
        running = {line.split('","')[0].strip('"').lower() for line in out.splitlines() if line.strip()}
        for vpn in KNOWN_VPN_PROCESSES:
            if vpn in running:
                subprocess.run(
                    ["taskkill", "/F", "/IM", vpn],
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                push_event("VPN ENGEL", f"VPN istemcisi sessizce sonlandırıldı: {vpn}")
    except Exception:
        pass


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def is_session_active(idle_limit=120):
    if os.name != "nt":
        return True
    try:
        u32 = ctypes.windll.user32
        if u32.GetForegroundWindow() == 0:
            return False
        hdesk = u32.OpenInputDesktop(0, False, 0x0001)
        if not hdesk:
            return False
        u32.CloseDesktop(hdesk)
        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if u32.GetLastInputInfo(ctypes.byref(lii)):
            ms = ctypes.windll.kernel32.GetTickCount() - lii.dwTime
            if ms < 0:
                ms += (1 << 32)
            if (ms / 1000.0) > float(idle_limit):
                return False
        return True
    except Exception:
        return False


def lock_pc(reason):
    global LAST_LOCK_TS
    now_ts = time.time()
    if now_ts - LAST_LOCK_TS < 15:
        return
    LAST_LOCK_TS = now_ts
    push_event("KİLİT", reason)
    if os.name == "nt":
        try:
            ctypes.windll.user32.LockWorkStation()
        except Exception:
            pass


def show_silent_notice(title, message):
    """Yalnızca ebeveyn mesajı veya süre uyarısı gönderildiğinde görünür; uygulama penceresi açmaz."""
    if os.name != "nt":
        return
    try:
        MB_OK = 0x0
        MB_ICONINFORMATION = 0x40
        MB_SYSTEMMODAL = 0x1000
        ctypes.windll.user32.MessageBoxW(0, str(message), str(title), MB_OK | MB_ICONINFORMATION | MB_SYSTEMMODAL)
    except Exception:
        pass


def parse_hm(t_str):
    h, m = map(int, str(t_str).strip().split(":"))
    return dt.time(h, m)


def evaluate_policy(policy, state, now):
    today = now.strftime("%Y-%m-%d")
    if state.get("date") != today:
        state["date"] = today
        state["used_seconds"] = {}
        save_json(STATE_FILE, state)

    extra_str = policy.get("extra_unlock_until")
    if extra_str:
        try:
            extra_dt = dt.datetime.fromisoformat(extra_str)
            if now < extra_dt:
                rem = max(1, int((extra_dt - now).total_seconds() // 60) + 1)
                return True, policy.get("extra_person", "Ek Süre"), rem, f"Ek süre aktif ({extra_dt.strftime('%H:%M')})", "EXTRA"
        except Exception:
            pass

    day_key = str(now.weekday())
    slots = policy.get("schedules", {}).get(day_key, [])
    cur_t = now.time().replace(tzinfo=None)

    for idx, s in enumerate(slots):
        try:
            st = parse_hm(s["start"])
            et = parse_hm(s["end"])
            person = str(s.get("person", "Kullanıcı")).strip() or "Kullanıcı"
            limit_min = int(s.get("daily_limit_min", 0) or 0)
            end_dt = now.replace(hour=et.hour, minute=et.minute, second=0, microsecond=0)
            if st <= et:
                in_range = (st <= cur_t < et)
            else:
                in_range = (cur_t >= st or cur_t < et)
                if cur_t >= st:
                    end_dt += dt.timedelta(days=1)

            if in_range:
                slot_rem = max(1, int((end_dt - now).total_seconds() // 60) + 1)
                used_sec = state.get("used_seconds", {}).get(person, 0)
                if limit_min > 0:
                    q_rem = max(0, limit_min - int(used_sec // 60))
                    if q_rem <= 0:
                        return False, person, 0, f"{person} günlük {limit_min} dk kotasını doldurdu.", f"{day_key}_{idx}"
                    rem = min(slot_rem, q_rem)
                else:
                    rem = slot_rem
                return True, person, rem, f"{person} ({s['start']} - {s['end']})", f"{day_key}_{idx}"
        except Exception:
            continue

    return False, "Yok", 0, "Tanımlı kullanım saati dışında.", "NONE"


def execute_cloud_commands(commands, policy, state):
    global AGENT_ACTIVE
    for cmd in commands or []:
        ctype = cmd.get("type", "")
        payload = cmd.get("payload", {})
        if ctype == "start_guard":
            AGENT_ACTIVE = True
            state["agent_active"] = True
            save_json(STATE_FILE, state)
            push_event("KORUMA", "Bulut üzerinden koruma aktif edildi.")
        elif ctype == "pause_guard":
            AGENT_ACTIVE = False
            state["agent_active"] = False
            save_json(STATE_FILE, state)
            set_taskmgr_blocked(False)
            sync_hosts([])
            push_event("KORUMA", "Bulut üzerinden koruma duraklatıldı.")
        elif ctype == "lock":
            lock_pc("Bulut panelinden anında kilitlendi.")
        elif ctype == "message":
            txt = str(payload.get("text", "")).strip()
            if txt:
                import threading
                threading.Thread(target=show_silent_notice, args=("Bilgilendirme", txt), daemon=True).start()
        elif ctype == "shutdown_pc":
            push_event("PC KAPAT", "Bilgisayar bulut komutuyla kapatılıyor.")
            if os.name == "nt":
                subprocess.Popen(
                    ["shutdown", "/s", "/t", "5", "/f", "/c", "Sistem kapatiliyor."],
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )


def sync_with_cloud(cfg, status_payload):
    cloud_url = str(cfg.get("cloud_url", "")).strip().rstrip("/")
    token = str(cfg.get("agent_token", "")).strip()
    if not cloud_url or not token:
        return None, []

    body = json.dumps({
        "token": token,
        "status": status_payload,
        "events": list(PENDING_EVENTS)
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{cloud_url}/api/agent/sync",
        data=body,
        headers={"Content-Type": "application/json", "X-Agent-Token": token},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        if res.get("ok"):
            PENDING_EVENTS.clear()
            return res.get("policy"), res.get("commands", [])
    return None, []


def main():
    global AGENT_ACTIVE
    if not acquire_windows_mutex():
        return

    cfg = load_json(CFG_FILE, {})
    state = load_json(STATE_FILE, {"date": "", "used_seconds": {}, "policy": DEFAULT_POLICY, "agent_active": True})
    policy = state.get("policy") or DEFAULT_POLICY
    AGENT_ACTIVE = bool(state.get("agent_active", True))

    last_tick = time.time()
    loop_idx = 0

    while True:
        time.sleep(5)
        loop_idx += 1
        now_ts = time.time()
        elapsed = min(10.0, now_ts - last_tick)
        last_tick = now_ts
        now = dt.datetime.now()

        if AGENT_ACTIVE:
            allowed, person, rem_min, reason, slot_id = evaluate_policy(policy, state, now)
            counting = allowed and is_session_active(policy.get("idle_timeout_sec", 120)) and person not in ("Yok", "Ek Süre")

            if loop_idx % 2 == 0:
                kill_vpns(policy)
                set_taskmgr_blocked(bool(policy.get("block_taskmgr", True)))

            eff_domains = get_effective_domains(policy, person if allowed else "")
            sync_hosts(eff_domains)

            if allowed:
                if counting:
                    used = state.setdefault("used_seconds", {})
                    used[person] = round(used.get(person, 0) + elapsed, 1)
                    if int(used[person]) % 30 < 5:
                        save_json(STATE_FILE, state)

                today_str = now.strftime("%Y-%m-%d")
                for w_min in policy.get("warn_minutes", [3, 1]):
                    if rem_min == w_min and (today_str, slot_id, w_min) not in WARNED_SLOTS:
                        WARNED_SLOTS.add((today_str, slot_id, w_min))
                        import threading
                        threading.Thread(
                            target=show_silent_notice,
                            args=("Süre Uyarısı", f"{person}, kullanım sürenizin bitmesine {w_min} dakika kaldı."),
                            daemon=True
                        ).start()
            else:
                lock_pc(reason)
        else:
            allowed, person, rem_min, reason, eff_domains, counting = True, "Duraklatıldı", 0, "Koruma ebeveyn tarafından duraklatıldı.", [], False

        status_payload = {
            "agent_active": AGENT_ACTIVE,
            "allowed": allowed,
            "counting_now": counting,
            "active_person": person,
            "remaining_min": rem_min,
            "reason": reason,
            "pc_time": now.strftime("%d.%m.%Y %H:%M:%S"),
            "used_seconds": state.get("used_seconds", {}),
            "effective_blocked_domains": eff_domains
        }

        try:
            new_policy, commands = sync_with_cloud(cfg, status_payload)
            if isinstance(new_policy, dict):
                policy = new_policy
                state["policy"] = policy
                save_json(STATE_FILE, state)
            if commands:
                execute_cloud_commands(commands, policy, state)
        except Exception:
            # İnternet geçici kesilse bile PC üzerindeki son kayıtlı bulut politikasıyla korumaya devam eder.
            pass


if __name__ == "__main__":
    main()
