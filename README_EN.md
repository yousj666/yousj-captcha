# Yousj CAPTCHA · Self-Hosted Human Verification

A fully self-hosted, fully offline human-verification system: the server issues the challenge and grades it; answers and target coordinates never leave the server. Pure Python standard library backend + vanilla JS widget. Zero external requests, zero CDN dependencies.

Demo: https://yousj.cc/captcha/ · 中文：[README.md](README.md)

## Two stages

**Stage 1: elementary arithmetic** (e.g. `7 + 5 = ?`)

- The question is generated server-side; the answer lives only on the server, never in page source.
- Timing is recorded: an **instant answer (< 1s) triggers strict human-jitter analysis** of the pointer/touch trajectory — micro-tremor, curved paths, variable speed, pauses. Straight lines at constant speed, teleports, or no movement at all = bot.
- Under 0.3s is rejected outright (nobody can read the question that fast).

**Stage 2: drag a blurry letter**

- Drag a very blurry letter (e.g. `d`) onto the matching blurry letter target, then confirm.
- The letter and target position are randomized every time. Letters are noisy blurred PNGs rendered server-side (5x7 bitmap font, scaled up, salt-and-pepper noise, two box-blur passes). No letter text exists in the DOM.
- Drop coordinates are verified server-side only; the drag path goes through the same jitter checks.

## Protections

| Measure | Detail |
|---|---|
| Single-use challenge tokens | 180s TTL, burned after use |
| Bound to browser | Changing browser invalidates the challenge; the IP is used only for rate limiting and abuse control, not hard-bound (mobile/CGNAT users change IPs mid-flow — hard-binding rejects real humans) |
| Per-IP rate limiting | Max 20 challenge creations per IP per minute, then 429 |
| Failure counting + escalating bans | 5 failures in 10 min → 10 min ban; 10 → 30 min; 15 → 2 h |
| Escalating difficulty | More failures = harder arithmetic, smaller drop tolerance, more distractor letters, shorter TTL |
| Honeypot field | A hidden input; bots that fill every field give themselves away |
| Nonce replay protection | Each challenge can be verified once |
| Behavior fingerprinting | Pointer-event density, key-interval variance |
| Single-use pass tokens | Consumed on first successful verification |
| Answers never sent to the client | Answers and target coordinates stay on the server |

## Bot bypass key (only for Yousj's own bots)

```bash
# In the request body
curl -X POST https://yousj.cc/captcha/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"bypass_key": "your-key"}'

# Or as a header
curl -X POST https://yousj.cc/captcha/api/verify \
  -H 'X-Yousj-Bypass: your-key'
```

On success it returns a `pass_token` valid for 10 minutes, exactly like passing the challenges.

The key is **not in this repo**: the server only reads it from the `YOUSJ_CAPTCHA_BYPASS_KEY` environment variable or a `bypass.key` file (mode 600). Ten wrong bypass attempts also ban the IP.

## Quick start

```bash
git clone https://github.com/yousj666/yousj-captcha.git
cd yousj-captcha/server
python3 app.py          # listens on 127.0.0.1:18796
```

Production (Nginx reverse proxy + autostart):

```bash
# 1. Place the key (never commit it!)
echo 'your-key' > /opt/yousj-captcha/bypass.key
chmod 600 /opt/yousj-captcha/bypass.key

# 2. Add the reverse proxy block (see deploy/nginx-captcha.conf)
# 3. Autostart
(crontab -l 2>/dev/null; echo "@reboot /opt/yousj-captcha/run.sh") | crontab -
nohup /opt/yousj-captcha/run.sh >/dev/null 2>&1 &
```

## Embed in your site

```html
<link rel="stylesheet" href="https://yousj.cc/captcha/widget.css">
<div id="my-captcha"></div>
<script src="https://yousj.cc/captcha/widget.js"></script>
<script>
  YousjCaptcha.init({
    el: document.getElementById('my-captcha'),
    api: 'https://yousj.cc/captcha',
    onPass: function (passToken) {
      // Send passToken to your backend, which verifies it via /api/verify
    }
  });
</script>
```

## API

| Endpoint | Description |
|---|---|
| `GET /health` | Health check |
| `GET /api/img?c=&s=` | Stage-2 letter image, rendered on demand (`s=tile` is the draggable letter, `s=0..n` are slots) |
| `POST /api/challenge` | Create stage-1 challenge → `{challenge_id, question, honeypot_name, expires_in}` |
| `POST /api/verify-stage1` | `{challenge_id, answer, trajectory, key_intervals}` → on success returns stage 2 `{challenge_id, letter_img, slots, board, start}` (images are relative `api/img?...` URLs; the widget resolves them against the api base) |
| `POST /api/verify-stage2` | `{challenge_id, x, y, trajectory}` → on success `{pass_token, expires_in}` |
| `POST /api/verify` | `{pass_token}` to validate; or `{bypass_key}` / `X-Yousj-Bypass` for the bypass |
| `GET /api/verify?token=` | Validate a pass token |

Trajectory format: `[[t_ms, x, y], ...]`, coordinates normalized to 0–1000 (stage 2 y-axis is 0–750), `t` in milliseconds since the challenge started.

## Honest limits

It stops ordinary scripts and bulk bots. It does not stop human solvers or advanced behavior simulation. Each letter render uses a different random seed so naive pixel matching fails, but a patient attacker can still use template matching plus simulated human movement. Don't rely on it as your only line of defense — add login, rate limiting, and risk controls for important actions.

## License

MIT
