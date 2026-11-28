#!/usr/bin/env python3
"""Yousj CAPTCHA —— 自研人机验证服务（纯 Python 标准库，完全离线）。

两道关卡，全部出题与判分都在服务器端完成：
  第一关：小学算术题（答案只存在服务器，永不发给前端）。
    秒答（<1 秒）时强制做严格的人类抖动检测：指针/触摸轨迹的
    微抖、弯路、变速、停顿；直线匀速、瞬移、无轨迹 = 机器人。
  第二关：拖动一个模糊字母，到同样模糊的同字母目标处，点确定。
    字母与目标位置每次随机；字母是服务器渲染的带噪模糊 PNG，
    DOM 里没有任何字母文本；落点坐标只在服务器验。

防护（全部本地规则，不依赖任何外部 IP 情报）：
  * 一次性挑战 token，短 TTL，用完即焚
  * 每个挑战绑定浏览器（User-Agent）；IP 只用于限流与风控，不硬绑——
    移动网络、CGNAT、轮换出口的用户做题中途也会换 IP，硬绑会误杀真人
  * IP 限流 + 失败计数 + 阶梯封禁（10 分钟 -> 30 分钟 -> 2 小时）
  * 失败越多难度越高（算术变难、拖拽容差变小、干扰字母变多、TTL 变短）
  * 蜜罐字段、nonce 防重放、行为指纹（指针事件密度、按键间隔方差）
  * 答案与目标坐标永不发给前端

机器人密钥旁路（只给 Yousj 自己的机器人）：
  POST /api/verify {"bypass_key": "..."} 或请求头 X-Yousj-Bypass，
  通过后直接发一张有效通行证。密钥只从环境变量
  YOUSJ_CAPTCHA_BYPASS_KEY 或 bypass.key 文件（600 权限）读取，
  绝不写进代码、仓库、日志。

路由：
  GET  /                     演示页
  GET  /widget.js /widget.css  可嵌入小部件
  GET  /health               健康检查
  GET  /api/img?c=&s=         第二关字母图片（按需渲染，不嵌进 JSON）
  POST /api/challenge        创建第一关挑战 {question, challenge_id, ...}
  POST /api/verify-stage1    {challenge_id, answer, trajectory, key_intervals, honeypot}
                             成功返回第二关 {challenge_id, letter_img, slots, ...}
  POST /api/verify-stage2    {challenge_id, x, y, trajectory}
                             成功返回 {pass_token, expires_in}
  POST /api/verify           {pass_token} 校验通行证；或 {bypass_key} 旁路
  GET  /api/verify?token=    校验通行证（供服务端 GET 校验）

铁律：密钥、答案、目标坐标、轨迹原文绝不写进日志；未通过绝不发假数据。
"""
import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from letters import render_letter_png

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(BASE_DIR, "state.db")
PORT = int(os.environ.get("YOUSJ_CAPTCHA_PORT", "18796"))
HOST = "127.0.0.1"
VERSION = "1.0.0"

CHALLENGE_TTL = 180        # 挑战有效 180 秒
PASS_TTL = 600             # 通行证有效 10 分钟
CREATE_LIMIT = 20          # 每 IP 每分钟最多创建 20 个挑战
CREATE_WINDOW = 60
FAIL_WINDOW = 600          # 失败计数窗口 10 分钟
BAN_STEPS = [600, 1800, 7200]   # 阶梯封禁：10 分钟、30 分钟、2 小时
INSTANT_THRESHOLD = 1.0    # 低于 1 秒算秒答
TOO_FAST = 0.3             # 低于 0.3 秒直接判机器人（没读题不可能答）
LETTERS = "abcdefghijklmnopqrstuvwxyz"

_lock = threading.RLock()   # 可重入：辅助函数内部也加锁，调用方可嵌套持有
_db = None


# ---------------- 密钥 ----------------

def _load_bypass_key():
    """只从环境变量或 600 权限文件读密钥；读不到则旁路关闭。"""
    key = os.environ.get("YOUSJ_CAPTCHA_BYPASS_KEY", "").strip()
    if key:
        return key
    for path in (os.path.join(BASE_DIR, "bypass.key"),
                 "/opt/yousj-captcha/bypass.key"):
        try:
            with open(path) as f:
                key = f.read().strip()
            if key:
                return key
        except Exception:
            continue
    return ""


BYPASS_KEY = _load_bypass_key()


# ---------------- 数据库 ----------------

def _db_init():
    global _db
    _db = sqlite3.connect(DB_PATH, check_same_thread=False)
    _db.execute("""CREATE TABLE IF NOT EXISTS challenges(
        id TEXT PRIMARY KEY, stage INTEGER, ip TEXT, ua TEXT,
        created_at REAL, expires_at REAL, used INTEGER DEFAULT 0,
        payload TEXT, difficulty INTEGER)""")
    _db.execute("""CREATE TABLE IF NOT EXISTS ip_state(
        ip TEXT PRIMARY KEY, fails INTEGER DEFAULT 0,
        fail_window_start REAL DEFAULT 0, banned_until REAL DEFAULT 0,
        ban_level INTEGER DEFAULT 0, creates INTEGER DEFAULT 0,
        create_window_start REAL DEFAULT 0, bypass_fails INTEGER DEFAULT 0,
        bypass_window_start REAL DEFAULT 0)""")
    _db.execute("""CREATE TABLE IF NOT EXISTS passes(
        token TEXT PRIMARY KEY, ip TEXT, created_at REAL,
        expires_at REAL, via TEXT)""")
    _db.commit()


def _ip_row(ip, now):
    cur = _db.execute("SELECT * FROM ip_state WHERE ip=?", (ip,))
    row = cur.fetchone()
    if row:
        return {"ip": row[0], "fails": row[1], "fail_window_start": row[2],
                "banned_until": row[3], "ban_level": row[4],
                "creates": row[5], "create_window_start": row[6],
                "bypass_fails": row[7], "bypass_window_start": row[8]}
    _db.execute("INSERT INTO ip_state(ip, fail_window_start, "
                "create_window_start, bypass_window_start) VALUES(?,?,?,?)",
                (ip, now, now, now))
    _db.commit()
    return {"ip": ip, "fails": 0, "fail_window_start": now,
            "banned_until": 0, "ban_level": 0, "creates": 0,
            "create_window_start": now, "bypass_fails": 0,
            "bypass_window_start": now}


def _ip_save(st):
    _db.execute("""UPDATE ip_state SET fails=?, fail_window_start=?,
        banned_until=?, ban_level=?, creates=?, create_window_start=?,
        bypass_fails=?, bypass_window_start=? WHERE ip=?""",
        (st["fails"], st["fail_window_start"], st["banned_until"],
         st["ban_level"], st["creates"], st["create_window_start"],
         st["bypass_fails"], st["bypass_window_start"], st["ip"]))
    _db.commit()


def _difficulty_for(ip, now):
    """按该 IP 最近一小时失败数定难度：0 容易 / 1 中等 / 2 困难。"""
    st = _ip_row(ip, now)
    if now - st["fail_window_start"] > 3600:
        return 0
    if st["fails"] >= 5:
        return 2
    if st["fails"] >= 2:
        return 1
    return 0


def _record_fail(ip, now, weight=1):
    """记一次失败；达到阈值则阶梯封禁。返回 (banned, ban_seconds)。"""
    st = _ip_row(ip, now)
    if now - st["fail_window_start"] > FAIL_WINDOW:
        st["fails"] = 0
        st["fail_window_start"] = now
    st["fails"] += weight
    banned = False
    ban_seconds = 0
    if st["fails"] >= 15:
        level = 2
    elif st["fails"] >= 10:
        level = 1
    elif st["fails"] >= 5:
        level = 0
    else:
        level = -1
    if level >= 0 and level >= st["ban_level"]:
        ban_seconds = BAN_STEPS[level]
        st["banned_until"] = now + ban_seconds
        st["ban_level"] = level + 1 if level < 2 else 2
        banned = True
    _ip_save(st)
    return banned, ban_seconds


def _record_bypass_fail(ip, now):
    st = _ip_row(ip, now)
    if now - st["bypass_window_start"] > FAIL_WINDOW:
        st["bypass_fails"] = 0
        st["bypass_window_start"] = now
    st["bypass_fails"] += 1
    if st["bypass_fails"] >= 10:
        st["banned_until"] = now + BAN_STEPS[0]
        st["ban_level"] = max(st["ban_level"], 1)
    _ip_save(st)


def _check_create_limit(ip, now):
    """创建限流。返回 (allowed, retry_after)。"""
    st = _ip_row(ip, now)
    if now < st["banned_until"]:
        return False, int(st["banned_until"] - now)
    if now - st["create_window_start"] > CREATE_WINDOW:
        st["creates"] = 0
        st["create_window_start"] = now
    if st["creates"] >= CREATE_LIMIT:
        return False, int(st["create_window_start"] + CREATE_WINDOW - now)
    st["creates"] += 1
    _ip_save(st)
    return True, 0


def _sweep():
    now = time.time()
    _db.execute("DELETE FROM challenges WHERE expires_at < ? OR used=1",
                (now - 60,))
    _db.execute("DELETE FROM passes WHERE expires_at < ?", (now,))
    _db.commit()


# ---------------- 轨迹人类度评分 ----------------

def _trajectory_score(points):
    """points: [[t_ms, x, y], ...]（坐标已归一化到 0..1000）。

    人类特征：弯路（路径/直线比 > 1.08）、变速（速度变异系数大）、
    方向多次改变、中间有停顿。机器人特征：直线匀速、瞬移。
    返回 0.0..1.0。
    """
    if not points or len(points) < 3:
        return 0.0
    pts = []
    for p in points[:400]:
        try:
            pts.append((float(p[0]), float(p[1]), float(p[2])))
        except Exception:
            continue
    if len(pts) < 3:
        return 0.0
    total = 0.0
    speeds = []
    turns = 0
    pauses = 0
    for i in range(1, len(pts)):
        t0, x0, y0 = pts[i - 1]
        t1, x1, y1 = pts[i]
        dt = t1 - t0
        d = math.hypot(x1 - x0, y1 - y0)
        if dt <= 0:
            dt = 1
        # 瞬移：16ms 内跳 600 以上，直接判 0
        if d > 600 and dt < 20:
            return 0.0
        total += d
        speeds.append(d / dt)
        if dt > 150 and d < 3:
            pauses += 1
        if i >= 2:
            _, px0, py0 = pts[i - 2]
            ang = math.atan2(y1 - y0, x1 - x0) - math.atan2(y0 - py0, x0 - px0)
            ang = abs((ang + math.pi) % (2 * math.pi) - math.pi)
            if ang > 0.5:  # 方向明显拐弯
                turns += 1
    straight = math.hypot(pts[-1][1] - pts[0][1], pts[-1][2] - pts[0][2])
    ratio = total / max(straight, 1.0)
    if speeds:
        mean = sum(speeds) / len(speeds)
        var = sum((s - mean) ** 2 for s in speeds) / len(speeds)
        cv = math.sqrt(var) / mean if mean > 0 else 0.0
    else:
        cv = 0.0
    score = 0.0
    if len(pts) >= 8:
        score += 0.20
    elif len(pts) >= 4:
        score += 0.10
    if ratio > 1.08:
        score += 0.25
    if cv > 0.25:
        score += 0.20
    if turns >= 2:
        score += 0.15
    if pauses >= 1:
        score += 0.20
    return min(score, 1.0)


def _key_timing_score(intervals):
    """按键间隔（毫秒）方差：人类打字间隔不均匀，脚本常为固定间隔。"""
    if not intervals or len(intervals) < 3:
        return 0.0
    try:
        iv = [float(x) for x in intervals[:50]]
    except Exception:
        return 0.0
    mean = sum(iv) / len(iv)
    if mean <= 0:
        return 0.0
    var = sum((x - mean) ** 2 for x in iv) / len(iv)
    cv = math.sqrt(var) / mean
    if cv > 0.35:
        return 0.6
    if cv > 0.2:
        return 0.35
    return 0.1


# ---------------- 出题 ----------------

def _gen_arithmetic(difficulty):
    rnd = random.Random()
    if difficulty == 0:
        a, b = rnd.randint(2, 9), rnd.randint(2, 9)
        op = rnd.choice(["+", "-"])
        if op == "-" and b > a:
            a, b = b, a
    elif difficulty == 1:
        kind = rnd.choice(["add2", "mul"])
        if kind == "add2":
            a, b = rnd.randint(11, 59), rnd.randint(11, 59)
            op = "+"
        else:
            a, b = rnd.randint(3, 6), rnd.randint(3, 6)
            op = "×"
    else:
        kind = rnd.choice(["mul", "add2", "sub2"])
        if kind == "mul":
            a, b = rnd.randint(4, 9), rnd.randint(4, 9)
            op = "×"
        elif kind == "add2":
            a, b = rnd.randint(23, 89), rnd.randint(23, 89)
            op = "+"
        else:
            a, b = rnd.randint(31, 99), rnd.randint(11, 30)
            op = "-"
    if op == "+":
        ans = a + b
    elif op == "-":
        ans = a - b
    else:
        ans = a * b
    return f"{a} {op} {b} = ?", ans


def _gen_drag(difficulty):
    """第二关：随机字母 + 目标位置 + 干扰字母。

    只返回 payload（存服务器）与槽位描述；字母图片不直接嵌进响应，
    而是由 GET /api/img 按需渲染返回——响应体保持很小（约 1KB），
    避免大 JSON 在弱网下被截断。payload 里存每个槽位的字母与随机
    种子，图片每次渲染的噪点都不同。
    坐标系：棋盘 1000 x 750（归一化），前端按比例换算成像素。
    """
    rnd = random.Random()
    letter = rnd.choice(LETTERS)
    n_distract = 2 + difficulty  # 难度越高干扰越多
    others = [c for c in LETTERS if c != letter]
    rnd.shuffle(others)
    distractors = others[:n_distract]

    def _rand_pos(used, x_lo, x_hi, y_lo, y_hi, min_dist=200):
        for _ in range(40):
            x = rnd.randint(x_lo, x_hi)
            y = rnd.randint(y_lo, y_hi)
            if all(math.hypot(x - ux, y - uy) >= min_dist for ux, uy in used):
                return (x, y)
        return (rnd.randint(x_lo, x_hi), rnd.randint(y_lo, y_hi))

    used = [(120, 375)]  # 拖动起点附近不放槽位
    target = _rand_pos(used, 560, 920, 140, 610)
    used.append(target)
    slots = [{"x": target[0], "y": target[1], "is_target": True,
              "letter": letter, "seed": rnd.randrange(1 << 30)}]
    for d in distractors:
        pos = _rand_pos(used, 480, 920, 120, 630)
        used.append(pos)
        slots.append({"x": pos[0], "y": pos[1], "is_target": False,
                      "letter": d, "seed": rnd.randrange(1 << 30)})
    rnd.shuffle(slots)
    tile_seed = rnd.randrange(1 << 30)
    tolerance = [70, 55, 45][difficulty]
    payload = {"letter": letter, "target": target, "tolerance": tolerance,
               "slots": slots, "tile_seed": tile_seed}
    return payload


def _new_pass(ip, via):
    with _lock:
        token = secrets.token_urlsafe(32)
        now = time.time()
        _db.execute("INSERT INTO passes(token, ip, created_at, expires_at, via) "
                    "VALUES(?,?,?,?,?)", (token, ip, now, now + PASS_TTL, via))
        _db.commit()
        return token


# ---------------- HTTP ----------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # 只记方法+路径+状态，不记任何请求体/敏感值
        try:
            line = f"{self.address_string()} {args[0] if args else ''}"
            with open(os.path.join(BASE_DIR, "app.log"), "a") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")
        except Exception:
            pass

    def _client_ip(self):
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _ua_hash(self):
        ua = self.headers.get("User-Agent") or ""
        return hashlib.sha256(ua.encode()).hexdigest()[:16]

    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path, ctype):
        try:
            with open(path, "rb") as f:
                body = f.read()
        except FileNotFoundError:
            self._send_json(404, {"error": "not_found"})
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > 65536:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Yousj-Bypass")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        try:
            if path == "/":
                self._send_file(os.path.join(STATIC_DIR, "index.html"),
                                "text/html; charset=utf-8")
            elif path == "/widget.js":
                self._send_file(os.path.join(STATIC_DIR, "widget.js"),
                                "application/javascript; charset=utf-8")
            elif path == "/widget.css":
                self._send_file(os.path.join(STATIC_DIR, "widget.css"),
                                "text/css; charset=utf-8")
            elif path == "/health":
                with _lock:
                    n = _db.execute(
                        "SELECT COUNT(*) FROM challenges WHERE used=0 "
                        "AND expires_at > ?", (time.time(),)).fetchone()[0]
                self._send_json(200, {"ok": True, "service": "yousj-captcha",
                                      "version": VERSION, "time": int(time.time()),
                                      "active_challenges": n,
                                      "bypass_enabled": bool(BYPASS_KEY)})
            elif path == "/api/img":
                # 第二关字母图片：按挑战 + 槽位按需渲染（响应体小，不易被截断）
                cid = (qs.get("c") or [""])[0]
                slot = (qs.get("s") or [""])[0]
                with _lock:
                    row = _db.execute(
                        "SELECT stage, ua, expires_at, used, payload "
                        "FROM challenges WHERE id=?", (cid,)).fetchone()
                if not row or row[0] != 2 or row[3] or time.time() > row[2]:
                    self._send_json(404, {"error": "not_found"})
                    return
                if row[1] != self._ua_hash():
                    self._send_json(403, {"error": "forbidden"})
                    return
                payload = json.loads(row[4])
                try:
                    if slot == "tile":
                        raw = render_letter_png(
                            payload["letter"], seed=payload["tile_seed"],
                            blur_passes=2, scale_jitter=2)
                    else:
                        s = payload["slots"][int(slot)]
                        raw = render_letter_png(
                            s["letter"], seed=s["seed"], blur_passes=2)
                except (ValueError, IndexError, KeyError):
                    self._send_json(404, {"error": "not_found"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif path == "/api/verify":
                token = (qs.get("token") or [""])[0]
                if not token:
                    self._send_json(400, {"error": "bad_token"})
                    return
                with _lock:
                    row = _db.execute(
                        "SELECT ip, expires_at, via FROM passes WHERE token=?",
                        (token,)).fetchone()
                if not row:
                    self._send_json(200, {"valid": False})
                    return
                if time.time() > row[1]:
                    self._send_json(200, {"valid": False, "reason": "expired"})
                    return
                # 通行证一次性：校验成功即作废，防止盗用重放
                with _lock:
                    _db.execute("DELETE FROM passes WHERE token=?", (token,))
                    _db.commit()
                self._send_json(200, {"valid": True, "via": row[2],
                                      "expires_in": int(row[1] - time.time())})
            else:
                self._send_json(404, {"error": "not_found"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._send_json(500, {"error": "internal"})

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        ip = self._client_ip()
        now = time.time()
        try:
            if path == "/api/challenge":
                with _lock:
                    allowed, retry = _check_create_limit(ip, now)
                if not allowed:
                    self._send_json(429, {"error": "rate_limited",
                                          "detail": "请求太频繁，请稍后再试",
                                          "retry_after": retry})
                    return
                with _lock:
                    difficulty = _difficulty_for(ip, now)
                question, answer = _gen_arithmetic(difficulty)
                cid = secrets.token_urlsafe(24)
                honeypot = "hp_" + secrets.token_hex(4)
                ttl = [CHALLENGE_TTL, CHALLENGE_TTL, 120][difficulty]
                payload = {"answer": answer, "honeypot": honeypot}
                with _lock:
                    _db.execute(
                        "INSERT INTO challenges(id, stage, ip, ua, created_at, "
                        "expires_at, payload, difficulty) VALUES(?,?,?,?,?,?,?,?)",
                        (cid, 1, ip, self._ua_hash(), now, now + ttl,
                         json.dumps(payload), difficulty))
                    _db.commit()
                self._send_json(200, {"challenge_id": cid, "stage": 1,
                                      "question": question,
                                      "difficulty": difficulty,
                                      "honeypot_name": honeypot,
                                      "expires_in": ttl})
            elif path == "/api/verify-stage1":
                body = self._read_json()
                cid = str(body.get("challenge_id") or "")
                with _lock:
                    row = _db.execute(
                        "SELECT stage, ip, ua, created_at, expires_at, used, "
                        "payload, difficulty FROM challenges WHERE id=?",
                        (cid,)).fetchone()
                if not row:
                    self._send_json(400, {"error": "bad_challenge",
                                          "detail": "验证已过期，请重新验证"})
                    return
                stage, cip, cua, created, expires, used, payload_s, diff = row
                if stage != 1 or used or now > expires:
                    self._send_json(400, {"error": "bad_challenge",
                                          "detail": "验证已过期，请重新验证"})
                    return
                if cua != self._ua_hash():
                    with _lock:
                        _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                    (cid,))
                        _db.commit()
                    self._send_json(400, {"error": "bad_challenge",
                                          "detail": "验证环境变了，请重新验证"})
                    return
                # IP 只用于限流与风控，不硬绑：移动网络/CGNAT/轮换出口
                # 的用户做题中途也会换 IP，硬绑会误杀真人。
                payload = json.loads(payload_s)
                # 蜜罐：机器人常会填满所有输入框
                hp_name = payload.get("honeypot", "")
                hp_val = str(body.get(hp_name) or body.get("honeypot") or "")
                if hp_val:
                    with _lock:
                        _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                    (cid,))
                        _db.commit()
                        _record_fail(ip, now, weight=2)
                    self._send_json(403, {"error": "bot_detected",
                                          "detail": "检测到异常行为"})
                    return
                # 答案
                try:
                    given = int(str(body.get("answer") or "").strip())
                except ValueError:
                    given = None
                if given != payload.get("answer"):
                    with _lock:
                        _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                    (cid,))
                        _db.commit()
                        banned, secs = _record_fail(ip, now)
                    self._send_json(200, {"ok": False, "error": "wrong_answer",
                                          "detail": "算错了，再试一次",
                                          "banned": banned,
                                          "retry_after": secs})
                    return
                # 人类抖动检测
                elapsed = now - created
                traj = body.get("trajectory") or []
                key_iv = body.get("key_intervals") or []
                score = max(_trajectory_score(traj),
                            _key_timing_score(key_iv))
                if elapsed < TOO_FAST:
                    with _lock:
                        _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                    (cid,))
                        _db.commit()
                        _record_fail(ip, now)
                    self._send_json(200, {"ok": False, "error": "too_fast",
                                          "detail": "答得太快了，不像真人"})
                    return
                need = 0.6 if elapsed < INSTANT_THRESHOLD else 0.15
                if score < need:
                    with _lock:
                        _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                    (cid,))
                        _db.commit()
                        _record_fail(ip, now)
                    self._send_json(200, {"ok": False,
                                          "error": "no_human_signal",
                                          "detail": "没检测到真人操作痕迹，请用鼠标/手指正常操作"})
                    return
                # 第一关通过：发第二关（图片走 /api/img 按需取，不嵌进 JSON）
                drag_payload = _gen_drag(diff)
                cid2 = secrets.token_urlsafe(24)
                ttl = [CHALLENGE_TTL, CHALLENGE_TTL, 120][diff]
                with _lock:
                    _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                (cid,))
                    _db.execute(
                        "INSERT INTO challenges(id, stage, ip, ua, created_at, "
                        "expires_at, payload, difficulty) VALUES(?,?,?,?,?,?,?,?)",
                        (cid2, 2, ip, self._ua_hash(), now, now + ttl,
                         json.dumps(drag_payload), diff))
                    _db.commit()
                public_slots = [
                    {"x": s["x"], "y": s["y"],
                     "img": f"api/img?c={cid2}&s={i}"}
                    for i, s in enumerate(drag_payload["slots"])]
                self._send_json(200, {
                    "ok": True, "stage": 2, "challenge_id": cid2,
                    "expires_in": ttl,
                    "letter_img": f"api/img?c={cid2}&s=tile",
                    "slots": public_slots,
                    "board": {"w": 1000, "h": 750},
                    "start": {"x": 120, "y": 375}})
            elif path == "/api/verify-stage2":
                body = self._read_json()
                cid = str(body.get("challenge_id") or "")
                with _lock:
                    row = _db.execute(
                        "SELECT stage, ip, ua, created_at, expires_at, used, "
                        "payload, difficulty FROM challenges WHERE id=?",
                        (cid,)).fetchone()
                if not row:
                    self._send_json(400, {"error": "bad_challenge",
                                          "detail": "验证已过期，请重新验证"})
                    return
                stage, cip, cua, created, expires, used, payload_s, diff = row
                if stage != 2 or used or now > expires:
                    self._send_json(400, {"error": "bad_challenge",
                                          "detail": "验证已过期，请重新验证"})
                    return
                if cua != self._ua_hash():
                    with _lock:
                        _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                    (cid,))
                        _db.commit()
                    self._send_json(400, {"error": "bad_challenge",
                                          "detail": "验证环境变了，请重新验证"})
                    return
                # IP 只用于限流与风控，不硬绑（见第一关同款注释）。
                payload = json.loads(payload_s)
                try:
                    x = float(body.get("x"))
                    y = float(body.get("y"))
                except (TypeError, ValueError):
                    x = y = -1
                tx, ty = payload["target"]
                tol = payload["tolerance"]
                dist = math.hypot(x - tx, y - ty)
                drag_score = _trajectory_score(body.get("trajectory") or [])
                ok = dist <= tol and drag_score >= 0.25 and len(
                    body.get("trajectory") or []) >= 5
                with _lock:
                    _db.execute("UPDATE challenges SET used=1 WHERE id=?",
                                (cid,))
                    _db.commit()
                if not ok:
                    with _lock:
                        banned, secs = _record_fail(ip, now)
                    reason = ("拖得不准，再试一次" if dist > tol
                              else "拖动轨迹不像真人，请慢慢拖过去")
                    self._send_json(200, {"ok": False, "error": "drag_failed",
                                          "detail": reason, "banned": banned,
                                          "retry_after": secs})
                    return
                token = _new_pass(ip, "challenge")
                self._send_json(200, {"ok": True, "pass_token": token,
                                      "expires_in": PASS_TTL,
                                      "detail": "验证通过"})
            elif path == "/api/verify":
                body = self._read_json()
                # 1) 机器人密钥旁路
                key = (str(body.get("bypass_key") or "")
                       or (self.headers.get("X-Yousj-Bypass") or ""))
                if key:
                    if BYPASS_KEY and hmac.compare_digest(key.strip(), BYPASS_KEY):
                        token = _new_pass(ip, "bypass")
                        self._send_json(200, {"ok": True, "valid": True,
                                              "pass_token": token,
                                              "expires_in": PASS_TTL,
                                              "via": "bypass"})
                        return
                    with _lock:
                        _record_bypass_fail(ip, now)
                    self._send_json(403, {"error": "bad_bypass_key",
                                          "detail": "密钥不对"})
                    return
                # 2) 通行证校验
                token = str(body.get("pass_token") or "")
                if not token:
                    self._send_json(400, {"error": "bad_token"})
                    return
                with _lock:
                    row = _db.execute(
                        "SELECT expires_at, via FROM passes WHERE token=?",
                        (token,)).fetchone()
                if not row or now > row[0]:
                    self._send_json(200, {"ok": False, "valid": False})
                    return
                # 通行证一次性：校验成功即作废，防止盗用重放
                with _lock:
                    _db.execute("DELETE FROM passes WHERE token=?", (token,))
                    _db.commit()
                self._send_json(200, {"ok": True, "valid": True,
                                      "via": row[1],
                                      "expires_in": int(row[0] - now)})
            else:
                self._send_json(404, {"error": "not_found"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._send_json(500, {"error": "internal"})


def _janitor():
    while True:
        time.sleep(60)
        try:
            with _lock:
                _sweep()
        except Exception:
            pass


if __name__ == "__main__":
    os.makedirs(STATIC_DIR, exist_ok=True)
    _db_init()
    threading.Thread(target=_janitor, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"yousj-captcha {VERSION} listening on {HOST}:{PORT} "
          f"bypass={'on' if BYPASS_KEY else 'off'}", flush=True)
    srv.serve_forever()
