# Yousj CAPTCHA · 自研人机验证

完全自托管、完全离线的人机验证系统：服务器出题、服务器判分，答案与目标坐标永不发给前端。纯 Python 标准库后端 + 原生 JS 小部件，零外部请求、零 CDN 依赖。

演示：https://yousj.cc/captcha/ · English: [README_EN.md](README_EN.md)

## 两道关卡

**第一关：小学算术题**（如 `7 + 5 = ?`）

- 题目由服务器生成，答案只存在服务器，页面源码里没有
- 记录答题用时：**秒答（< 1 秒）时强制做严格的人类抖动检测**——指针/触摸轨迹的微抖、弯路、变速、停顿；直线匀速、瞬移、无轨迹 = 机器人
- 低于 0.3 秒直接判机器人（没读题不可能答出来）

**第二关：拖模糊字母**

- 把一个很模糊的字母（比如 `d`）拖到同样模糊的同字母目标上，再点确定
- 字母与目标位置每次随机；字母是服务器渲染的带噪模糊 PNG（5x7 点阵字模放大 + 椒盐噪点 + 两次盒式模糊），DOM 里没有任何字母文本
- 落点坐标只在服务器验；拖动轨迹同样过抖动检测

## 防护措施

| 措施 | 说明 |
|---|---|
| 一次性挑战 token | 180 秒过期，用完即焚 |
| 绑定浏览器 | 换浏览器即失效；IP 只用于限流与风控，不硬绑（移动网络/CGNAT 下 IP 会变，硬绑误杀真人） |
| IP 限流 | 每 IP 每分钟最多创建 20 个挑战，超了回 429 |
| 失败计数 + 阶梯封禁 | 10 分钟内失败 5 次封 10 分钟，10 次封 30 分钟，15 次封 2 小时 |
| 难度递增 | 失败越多题目越难：算术变难、拖拽容差变小、干扰字母变多、TTL 变短 |
| 蜜罐字段 | 隐藏输入框，机器人填满就露馅 |
| nonce 防重放 | 每个挑战只能验一次 |
| 行为指纹 | 指针事件密度、按键间隔方差 |
| 通行证一次性 | 校验成功即作废，防止盗用重放 |
| 答案永不下发 | 答案与目标坐标只在服务器 |

## 机器人密钥旁路（只给 Yousj 自己的机器人）

```bash
# 方式一：请求体
curl -X POST https://yousj.cc/captcha/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"bypass_key": "你的密钥"}'

# 方式二：请求头
curl -X POST https://yousj.cc/captcha/api/verify \
  -H 'X-Yousj-Bypass: 你的密钥'
```

通过后返回一张有效 10 分钟的 `pass_token`，和正常过关一样用。

密钥**不在仓库里**：服务器只从环境变量 `YOUSJ_CAPTCHA_BYPASS_KEY` 或 `bypass.key` 文件（600 权限）读取。密钥错 10 次以上也会封 IP。

## 快速开始

```bash
git clone https://github.com/yousj666/yousj-captcha.git
cd yousj-captcha/server
python3 app.py          # 监听 127.0.0.1:18796
```

生产部署（Nginx 反代 + 开机自启）：

```bash
# 1. 放密钥（不要提交进仓库！）
echo '你的密钥' > /opt/yousj-captcha/bypass.key
chmod 600 /opt/yousj-captcha/bypass.key

# 2. Nginx 加一段反代（见 deploy/nginx-captcha.conf）
# 3. 开机自启
(crontab -l 2>/dev/null; echo "@reboot /opt/yousj-captcha/run.sh") | crontab -
nohup /opt/yousj-captcha/run.sh >/dev/null 2>&1 &
```

## 嵌入到你的网站

```html
<link rel="stylesheet" href="https://yousj.cc/captcha/widget.css">
<div id="my-captcha"></div>
<script src="https://yousj.cc/captcha/widget.js"></script>
<script>
  YousjCaptcha.init({
    el: document.getElementById('my-captcha'),
    api: 'https://yousj.cc/captcha',
    onPass: function (passToken) {
      // 把 passToken 发给你的后端，后端调 /api/verify 校验
    }
  });
</script>
```

## API

| 接口 | 说明 |
|---|---|
| `GET /health` | 健康检查 |
| `GET /api/img?c=&s=` | 第二关字母图片（按需渲染；`s=tile` 是待拖的字母，`s=0..n` 是槽位） |
| `POST /api/challenge` | 创建第一关挑战 → `{challenge_id, question, honeypot_name, expires_in}` |
| `POST /api/verify-stage1` | `{challenge_id, answer, trajectory, key_intervals}` → 通过返回第二关 `{challenge_id, letter_img, slots, board, start}`（图片是 `api/img?...` 相对地址，小部件会按 api 基地址拼成完整 URL） |
| `POST /api/verify-stage2` | `{challenge_id, x, y, trajectory}` → 通过返回 `{pass_token, expires_in}` |
| `POST /api/verify` | `{pass_token}` 校验通行证；或 `{bypass_key}` / `X-Yousj-Bypass` 旁路 |
| `GET /api/verify?token=` | 校验通行证 |

轨迹格式：`[[t毫秒, x, y], ...]`，坐标归一化到 0–1000（第二关 y 轴 0–750），t 为相对挑战开始的毫秒数。

## 诚实说明

它能挡住普通脚本和批量机器人，挡不住真人代答和高级行为模拟。模糊字母每次渲染用不同随机种子，简单像素比对配不上，但有耐心的攻击者仍可用模板匹配 + 行为模拟绕过。不要把它当成唯一的防线，重要操作请再加登录、限流、风控。

## License

MIT
