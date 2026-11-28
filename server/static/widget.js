/* Yousj CAPTCHA 可嵌入小部件（纯原生 JS，无任何外部依赖）。
 *
 * 用法（在任何页面里加两行即可）：
 *   <link rel="stylesheet" href="https://yousj.cc/captcha/widget.css">
 *   <div id="my-captcha"></div>
 *   <script src="https://yousj.cc/captcha/widget.js"></script>
 *   <script>
 *     YousjCaptcha.init({
 *       el: document.getElementById('my-captcha'),
 *       api: 'https://yousj.cc/captcha',
 *       onPass: function (passToken) { console.log('通过', passToken); }
 *     });
 *   </script>
 *
 * 小部件只收集指针移动/按键时间戳（用于真人抖动检测），不收集
 * 按键内容、不收集页面其他信息。答案与落点只在服务器判定。
 */
(function () {
  'use strict';

  function YousjCaptcha() {}

  YousjCaptcha.init = function (opts) {
    if (!opts || !opts.el) throw new Error('YousjCaptcha: 需要 el');
    var api = (opts.api || '').replace(/\/$/, '') || window.location.origin;
    var onPass = opts.onPass || function () {};
    var onFail = opts.onFail || function () {};
    var root = opts.el;
    root.classList.add('yousj-captcha');

    var state = {
      challengeId: null, stage: 1, honeypotName: '',
      traj: [], keyTimes: [], keyIntervals: [],
      dragTraj: [], startPos: null, boardEl: null, tileEl: null,
      dropX: null, dropY: null, t0: 0
    };

    /* ---------- 轨迹收集：指针 + 按键时间戳 ---------- */
    function recordPoint(e) {
      var r = root.getBoundingClientRect();
      var x = ((e.clientX - r.left) / Math.max(r.width, 1)) * 1000;
      var y = ((e.clientY - r.top) / Math.max(r.height, 1)) * 1000;
      var t = Date.now() - state.t0;
      var arr = state.stage === 2 ? state.dragTraj : state.traj;
      if (arr.length < 400) arr.push([t, Math.round(x), Math.round(y)]);
    }
    var lastMove = 0;
    function onMove(e) {
      var now = Date.now();
      if (now - lastMove < 16) return; // 约 60Hz 采样
      lastMove = now;
      recordPoint(e);
    }
    function onDown(e) { recordPoint(e); }
    function onKey(e) {
      var now = Date.now();
      if (state.keyTimes.length) {
        state.keyIntervals.push(now - state.keyTimes[state.keyTimes.length - 1]);
      }
      state.keyTimes.push(now);
      if (state.keyIntervals.length > 50) state.keyIntervals.shift();
    }
    window.addEventListener('pointermove', onMove, { passive: true });
    window.addEventListener('pointerdown', onDown, { passive: true });
    root.addEventListener('keydown', onKey);

    function msg(text, ok) {
      var m = root.querySelector('.yc-msg');
      if (m) { m.textContent = text || ''; m.className = 'yc-msg' + (ok ? ' ok' : ''); }
    }

    function post(path, body) {
      return fetch(api + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      }).then(function (r) { return r.json(); });
    }

    /* ---------- 第一关：算术 ---------- */
    function renderStage1(data) {
      state.challengeId = data.challenge_id;
      state.stage = 1;
      state.traj = [];
      state.keyTimes = [];
      state.keyIntervals = [];
      state.t0 = Date.now();
      state.honeypotName = data.honeypot_name || '';
      root.innerHTML =
        '<h3>人机验证 · 第一关</h3>' +
        '<div class="yc-sub">请算出下面这道题（真人验证）</div>' +
        '<div class="yc-q">' + escapeHtml(data.question) + '</div>' +
        '<input type="text" id="yc-answer" inputmode="numeric" autocomplete="off" placeholder="输入答案">' +
        '<input type="text" class="yc-hp" name="' + escapeHtml(state.honeypotName) + '" tabindex="-1" autocomplete="off">' +
        '<button id="yc-submit">提交答案</button>' +
        '<div class="yc-msg"></div>';
      var input = root.querySelector('#yc-answer');
      input.focus();
      input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') submitStage1();
      });
      root.querySelector('#yc-submit').addEventListener('click', submitStage1);
    }

    function submitStage1() {
      var input = root.querySelector('#yc-answer');
      var hp = root.querySelector('.yc-hp');
      var btn = root.querySelector('#yc-submit');
      btn.disabled = true;
      var body = {
        challenge_id: state.challengeId,
        answer: input.value,
        trajectory: state.traj,
        key_intervals: state.keyIntervals
      };
      if (state.honeypotName) body[state.honeypotName] = hp ? hp.value : '';
      post('/api/verify-stage1', body).then(function (res) {
        if (res.ok && res.stage === 2) {
          renderStage2(res);
        } else if (res.error === 'wrong_answer' || res.error === 'too_fast' ||
                   res.error === 'no_human_signal' || res.error === 'drag_failed') {
          msg(res.detail || '没通过，再试一次');
          setTimeout(newChallenge, 800);
        } else if (res.error === 'bot_detected') {
          msg('检测到异常行为，请稍后再试');
          onFail(res);
        } else {
          msg(res.detail || '验证过期，请重新验证');
          setTimeout(newChallenge, 800);
        }
      }).catch(function () {
        msg('网络异常，请重试');
        btn.disabled = false;
      });
    }

    /* ---------- 第二关：拖模糊字母 ---------- */
    function imgUrl(u) {
      // 服务器给的是相对路径 api/img?...，按 api 基地址拼成完整 URL；
      // data: 与绝对地址原样用
      if (!u) return u;
      if (u.indexOf('data:') === 0 || u.indexOf('http://') === 0 ||
          u.indexOf('https://') === 0) return u;
      return api + '/' + u.replace(/^\//, '');
    }

    function renderStage2(data) {
      state.challengeId = data.challenge_id;
      state.stage = 2;
      state.dragTraj = [];
      state.dropX = null;
      state.dropY = null;
      state.t0 = Date.now();
      var slots = data.slots.map(function (s) {
        return '<div class="yc-slot" style="left:' + (s.x / 10) + '%;top:' + (s.y / 7.5) + '%">' +
          '<img src="' + imgUrl(s.img) + '" alt="" draggable="false"></div>';
      }).join('');
      root.innerHTML =
        '<h3>人机验证 · 第二关</h3>' +
        '<div class="yc-sub">把下面这个模糊字母，拖到和它一样的模糊字母上面，再点确定</div>' +
        '<div class="yc-board" id="yc-board">' + slots +
        '<div class="yc-tile" id="yc-tile" style="left:' + (data.start.x / 10) + '%;top:' + (data.start.y / 7.5) + '%">' +
        '<img src="' + imgUrl(data.letter_img) + '" alt="" draggable="false"></div>' +
        '</div>' +
        '<button id="yc-confirm">确定</button>' +
        '<button class="yc-ghost" id="yc-retry">换一题</button>' +
        '<div class="yc-msg"></div>';
      state.boardEl = root.querySelector('#yc-board');
      state.tileEl = root.querySelector('#yc-tile');
      var dragging = false;

      state.tileEl.addEventListener('pointerdown', function (e) {
        dragging = true;
        state.tileEl.setPointerCapture(e.pointerId);
        state.dragTraj = [];
        recordDragPoint(e);
        e.preventDefault();
      });
      state.tileEl.addEventListener('pointermove', function (e) {
        if (!dragging) return;
        moveTile(e);
        recordDragPoint(e);
      });
      state.tileEl.addEventListener('pointerup', function (e) {
        if (!dragging) return;
        dragging = false;
        moveTile(e);
        recordDragPoint(e);
      });
      root.querySelector('#yc-confirm').addEventListener('click', submitStage2);
      root.querySelector('#yc-retry').addEventListener('click', newChallenge);
    }

    function recordDragPoint(e) {
      var r = state.boardEl.getBoundingClientRect();
      var x = ((e.clientX - r.left) / Math.max(r.width, 1)) * 1000;
      var y = ((e.clientY - r.top) / Math.max(r.height, 1)) * 750;
      var t = Date.now() - state.t0;
      if (state.dragTraj.length < 400) {
        state.dragTraj.push([t, Math.round(x), Math.round(y)]);
      }
      state.dropX = Math.round(x);
      state.dropY = Math.round(y);
    }

    function moveTile(e) {
      var r = state.boardEl.getBoundingClientRect();
      var px = ((e.clientX - r.left) / Math.max(r.width, 1)) * 100;
      var py = ((e.clientY - r.top) / Math.max(r.height, 1)) * 100;
      px = Math.max(2, Math.min(98, px));
      py = Math.max(3, Math.min(97, py));
      state.tileEl.style.left = px + '%';
      state.tileEl.style.top = py + '%';
    }

    function submitStage2() {
      if (state.dropX === null) { msg('请先把字母拖到目标上'); return; }
      var btn = root.querySelector('#yc-confirm');
      btn.disabled = true;
      post('/api/verify-stage2', {
        challenge_id: state.challengeId,
        x: state.dropX,
        y: state.dropY,
        trajectory: state.dragTraj
      }).then(function (res) {
        if (res.ok) {
          root.innerHTML = '<div class="yc-done">✓ 验证通过</div>';
          onPass(res.pass_token);
        } else if (res.error === 'drag_failed') {
          msg(res.detail || '没拖对，再试一次');
          setTimeout(newChallenge, 800);
        } else {
          msg(res.detail || '验证过期，请重新验证');
          setTimeout(newChallenge, 800);
        }
      }).catch(function () {
        msg('网络异常，请重试');
        btn.disabled = false;
      });
    }

    /* ---------- 入口 ---------- */
    function newChallenge() {
      root.innerHTML = '<h3>人机验证</h3><div class="yc-sub">正在出题…</div><div class="yc-msg"></div>';
      post('/api/challenge', {}).then(function (res) {
        if (res.challenge_id) {
          renderStage1(res);
        } else if (res.error === 'rate_limited') {
          msg('请求太频繁，请 ' + (res.retry_after || 60) + ' 秒后再试');
          onFail(res);
        } else {
          msg(res.detail || '出题失败，请刷新重试');
        }
      }).catch(function () {
        msg('网络异常，请刷新重试');
      });
    }

    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
      });
    }

    newChallenge();
    return { refresh: newChallenge };
  };

  window.YousjCaptcha = YousjCaptcha;
})();
