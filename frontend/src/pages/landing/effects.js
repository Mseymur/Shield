// Landing page behaviour, ported from the design artifact. startLanding(root, options) wires up every demo and
// returns a dispose function: all timers, animation frames, observers and window listeners go through T so they
// stop when the page unmounts.
/* eslint-disable no-use-before-define */

function tracker() {
  let alive = true;
  const timeouts = new Set(), intervals = new Set(), observers = new Set(), listeners = [];
  return {
    timeout(fn, ms) { const id = setTimeout(() => { timeouts.delete(id); if (alive) fn(); }, ms); timeouts.add(id); return id; },
    interval(fn, ms) { const id = setInterval(() => { if (alive) fn(); }, ms); intervals.add(id); return id; },
    raf(fn) { return alive ? requestAnimationFrame(fn) : 0; },
    io(cb, opts) { const o = new IntersectionObserver(cb, opts); observers.add(o); return o; },
    ro(cb) { const o = new ResizeObserver(cb); observers.add(o); return o; },
    on(target, type, fn, opts) { target.addEventListener(type, fn, opts); listeners.push([target, type, fn, opts]); },
    dispose() {
      alive = false;
      timeouts.forEach(clearTimeout); intervals.forEach(clearInterval); observers.forEach((o) => o.disconnect());
      listeners.forEach(([t, type, fn, opts]) => t.removeEventListener(type, fn, opts));
    },
  };
}

// Calls to action: navigate inside the app; signed-in visitors get "Open chats" instead of sign-up and sign-in
function wireLinks(root, { navigate, isAuthenticated }) {
  if (isAuthenticated) {
    root.querySelectorAll('[data-cta], [data-open]').forEach((a) => { a.textContent = 'Open chats'; a.setAttribute('href', '/chat'); });
    root.querySelectorAll('[data-guest]').forEach((a) => { a.hidden = true; });
  }
  const onClick = (e) => {
    const a = e.target.closest('a[data-route]');
    if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(a.getAttribute('href'));
  };
  root.addEventListener('click', onClick);
  return () => root.removeEventListener('click', onClick);
}

// Live count pill, as on the website: a simulated number (not real data) that drifts by tens and rolls like an
// odometer. GET /api/stats/active can replace fake() once a real, aggregate-only endpoint exists.
function liveCount(root, T, still) {
  const MIN = 100000, MAX = 120000, STEP = 10, REFRESH_MS = [24000, 38000];
  const pill = document.createElement('p');
  pill.className = 'live';
  pill.innerHTML = '<span class="visually-hidden">People in rooms right now</span><i class="live-dot" aria-hidden="true"></i>'
    + `<b aria-hidden="true"${still ? ' class="still"' : ''}></b><span aria-hidden="true">in rooms now</span>`;
  root.querySelector('.hero-copy').prepend(pill);
  const el = pill.querySelector('b');
  const render = (n) => {
    const text = n.toLocaleString('en-US');
    if (el.children.length !== text.length) {
      el.innerHTML = [...text].map((ch) => (/\d/.test(ch)
        ? `<span class="odo"><span class="odo-col">${'0123456789'.split('').map((d) => `<i>${d}</i>`).join('')}</span></span>`
        : `<span class="odo-sep">${ch}</span>`)).join('');
    }
    [...text].forEach((ch, i) => {
      const col = el.children[i].firstElementChild;
      if (col) col.style.transform = `translateY(${-Number(ch) * 1.2}em)`;
    });
  };
  // Drift a few steps of 10 at a time, gently toward a slow daily curve
  const target = 108000 + Math.sin((Date.now() / 3.6e6 / 24) * Math.PI * 2) * 6000;
  let value = Math.round((114000 + Math.random() * 4000) / STEP) * STEP;
  const fake = () => {
    const pull = Math.sign(target - value) * (Math.random() < 0.6 ? 1 : 0);
    const delta = (Math.round((Math.random() - 0.5) * 4) + pull) * STEP;
    return Math.max(MIN, Math.min(MAX, value + delta));
  };
  const update = () => {
    value = fake();
    render(value);
    T.timeout(update, REFRESH_MS[0] + Math.random() * (REFRESH_MS[1] - REFRESH_MS[0]));
  };
  render(value);
  T.timeout(update, 6000);
}

export default function startLanding(root, options) {
  const T = tracker();
  const unwire = wireLinks(root, options);
  liveCount(root, T, window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  root.classList.add('js');
  // Look at the server: the real stored message.
  const RAW = "AAEAAhVzaGllbGQtY2hhdC0xLW93bmVyLTEAAAAAAAAAAgEAHM//9yEfnzoaS/QihwMc9W6Ns3KMZHHVwCwjt+hBVDGo4k8m0/dEWBOpQF49ptiDITJ/t3rGY912g9p9gwLhxbBzBT5t0tZIwH3DzgX6vTLh+573n0lLdkDBE6WIVNpi022PlGHc75qZOZYN9ssYnU9m1RBjoq+L93neMWlrs2A1SRq8jT1/xbXV26ptZ+P4tVaDYekOzfTqps7nRXov6/KU/07Xk3/aSAGIi9c4kO8ZO82n36SEBusYXs7yEy9JZZc6m5dko62QBhsUGKdtRT3hJFwKw8pMxB0O6WyTt6WrP4XH/0IIFEsdLr9WumYQe0yhF8gwhb9qNmhuMHtYN+H+osuqIV6nMkgrMwRilrbIQeXEgwev5ROvQFPqyACWXb2tog7Ymh41bgtvKHzQ03q7d03bknaTOigBQLGmSAncVCBy38RSYnRxZxK1wYsiRZF1O1SSoaFjSP0dab+c/iIWc6nzIsW4yp547+7viaZ7uIU=";
  // Readable bytes: the 36-byte header (version, wire format, group id, epoch, content type), plus the length
  // fields in front of the encrypted sender data (byte 36) and the ciphertext (bytes 65-66). Everything else is encrypted.
  const READABLE = (b) => b < 37 || b === 65 || b === 66;

  // The first 48 base64 characters hold the 36 header bytes exactly.
  document.getElementById('raw').innerHTML = `<b>${RAW.slice(0, 48)}</b>${RAW.slice(48)}`;
  document.getElementById('copy-raw').addEventListener('click', async (e) => {
    try { await navigator.clipboard.writeText(RAW); e.target.textContent = 'Copied'; }
    catch { const r = document.createRange(); r.selectNodeContents(document.getElementById('raw')); getSelection().removeAllRanges(); getSelection().addRange(r); e.target.textContent = 'Selected'; }
    T.timeout(() => { e.target.textContent = 'Copy'; }, 2000);
  });


  // Reveal-once motion: anything marked data-anim gets .on when it scrolls in; ledger tiles replay on hover.
  document.querySelectorAll('.steps li').forEach((li, i) => li.style.setProperty('--i', i));
  document.querySelectorAll('.scramble').forEach((el) => {
    el.innerHTML = [...el.dataset.text].map((ch, i) => (ch === '|' ? '<span class="br"></span>' : `<span class="ch${ch === ' ' ? ' sp' : ''}" style="--i:${i}">${ch === ' ' ? '&nbsp;' : ch}</span>`)).join('');
  });
  const reveal = T.io((entries) => entries.forEach((entry) => {
    if (!entry.isIntersecting) return;
    entry.target.classList.add('on'); reveal.unobserve(entry.target);
    entry.target.dispatchEvent(new Event('reveal'));
    const scramble = entry.target.querySelector('.scramble');
    if (scramble) cycleScramble(scramble);
  }), { threshold: 0, rootMargin: '0px 0px -18% 0px' });
  document.querySelectorAll('[data-anim]').forEach((el) => reveal.observe(el));
  document.querySelectorAll('.bcard').forEach((li) => li.addEventListener('mouseenter', () => {
    const tile = li.querySelector('.tile');
    if (reduced || !tile.classList.contains('on') || tile.querySelector('.scramble')) return;
    if (tile.getAnimations({ subtree: true }).some((a) => a.playState === 'running')) return; // don't snap back mid-play
    tile.classList.remove('on'); void tile.offsetWidth; tile.classList.add('on');
  }));
  // What you write: plain, then encrypted, and back, while the page is open
  function cycleScramble(el) {
    if (reduced) { el.classList.add('enc'); return; }
    let encrypted = false, timer = 0;
    const flip = () => { encrypted = !encrypted; el.classList.toggle('enc', encrypted); };
    T.io((entries) => {
      clearInterval(timer);
      if (entries[0].isIntersecting) { flip(); timer = T.interval(flip, 3200); }
    }).observe(el);
  }

  // Identicons: same algorithm as frontend/src/components/Avatar.js (seeded by account ID, never the name).
  function hash(seed) {
    let h = 2166136261;
    for (const ch of seed) { h ^= ch.codePointAt(0); h = Math.imul(h, 16777619); }
    h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
    return h >>> 0;
  }
  function random(seed) {
    let a = hash(seed);
    return () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  }
  // 7 x 7 mirrored pattern (28 bits), variant 0: same as frontend/src/components/Avatar.js patternCells()
  function cells(seed) {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const next = random(`${seed}:v0#${attempt}`), half = [];
      for (let y = 0; y < 7; y += 1) for (let x = 0; x < 4; x += 1) if (next() < 0.52) half.push([x, y]);
      if (half.length >= 11 && half.length <= 18) return half.flatMap(([x, y]) => (x === 3 ? [[x, y]] : [[x, y], [6 - x, y]]));
    }
    return [[3, 3]];
  }
  document.querySelectorAll('.av[data-id]').forEach((el) => {
    el.innerHTML = `<svg viewBox="0.2 0.2 8.6 8.6" width="100%" height="100%" aria-hidden="true">${cells(el.dataset.id).map(([x, y]) => `<circle cx="${x + 1.5}" cy="${y + 1.5}" r="0.38" fill="currentColor"/>`).join('')}</svg>`;
  });

  document.querySelectorAll('.ident .av circle').forEach((c, i) => c.style.setProperty('--d', i % 40));

  // Hero moment: in a group of three, two have approved kestrel and yours is the last yes. It plays when the phone
  // is on screen and starts over by itself after showing the result; viewers can also tap. It only restarts while
  // the phone is visible and the tab is in front. Desk and phone show the same chat, so both update together.
  const screen = document.getElementById('screen'), sheet = document.getElementById('sheet'), desc = document.getElementById('screen-desc');
  const ok = document.getElementById('sys-ok'), no = document.getElementById('sys-no'), count = document.getElementById('count');
  const deskSys = document.getElementById('desk-sys'), deskCount = document.getElementById('desk-count');
  const approveBtn = document.getElementById('approve'), declineBtn = document.getElementById('decline');
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const HOLD_MS = 4500;       // how long the result stays before the demo starts over
  const HOLD_TAPPED_MS = 7000; // longer after the viewer chose themselves
  let heroTimers = [], onScreen = false, started = false, restartDue = false;
  function reset() {
    heroTimers.forEach(clearTimeout); heroTimers = [];
    screen.classList.remove('done'); ok.hidden = true; no.hidden = true; sheet.inert = false;
    count.textContent = '3 members'; deskCount.textContent = '3 members'; deskSys.textContent = 'kestrel asked to join · 2 of 3 approved';
    desc.textContent = 'A group chat on a phone. kestrel asked to join; two of three members have approved and yours is the last yes.';
  }
  function settle(approved, fromUser) {
    heroTimers.forEach(clearTimeout); heroTimers = [];
    screen.classList.add('done'); sheet.inert = true;
    (approved ? ok : no).hidden = false;
    if (approved) { count.textContent = '4 members'; deskCount.textContent = '4 members'; deskSys.textContent = 'maya.k added kestrel (approved by jonas, ana, you)'; }
    else deskSys.textContent = "maya.k declined kestrel's request";
    desc.textContent = approved ? 'Everyone said yes, so kestrel joined: the chat shows who approved.' : 'The request was declined; kestrel stays out.';
    heroTimers.push(T.timeout(restart, fromUser ? HOLD_TAPPED_MS : HOLD_MS));
  }
  function restart() {
    if (!onScreen || document.hidden) { restartDue = true; return; } // picked up when the phone is seen again
    restartDue = false;
    reset(); play();
  }
  approveBtn.addEventListener('click', () => settle(true, true));
  declineBtn.addEventListener('click', () => settle(false, true));
  T.on(document, 'visibilitychange', () => { if (!document.hidden && restartDue) restart(); });
  function play() {
    if (reduced) return; // leave the request on screen; the viewer can approve it themselves
    heroTimers.push(T.timeout(() => {
      approveBtn.style.transform = 'scale(0.96)';
      heroTimers.push(T.timeout(() => { approveBtn.style.transform = ''; settle(true, false); }, 220));
    }, 1800));
  }
  T.io((entries) => {
    onScreen = entries[0].isIntersecting;
    if (!onScreen) return;
    if (!started) { started = true; play(); } else if (restartDue) restart();
  }, { threshold: 0.5 }).observe(screen);

  // ---------- Interactions ----------
  const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)').matches;

  // Dot grid behind the hero: Nothing-style dots that swell and brighten near the pointer
  (function dotGrid() {
    const canvas = document.getElementById('dotgrid'), ctx = canvas.getContext('2d');
    const GAP = 22, R = 1.1, REACH = 140;
    let w = 0, h = 0, dpr = 1, mx = -1e4, my = -1e4, raf = 0;
    const color = () => getComputedStyle(canvas).getPropertyValue('--text').trim();
    let end = 0, top = 0, fill = '';
    function size() {
      dpr = Math.min(2, window.devicePixelRatio || 1);
      w = canvas.clientWidth; h = canvas.clientHeight;
      const stage = document.querySelector('.stage'), facts = document.querySelector('.hero-facts');
      end = stage ? stage.offsetTop + 60 : h * 0.6; top = facts ? facts.offsetTop + facts.offsetHeight + 12 : 0; fill = color();
      canvas.width = w * dpr; canvas.height = h * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); draw();
    }
    let flowing = false;
    function draw(now = performance.now()) {
      raf = 0; ctx.clearRect(0, 0, w, h); ctx.fillStyle = fill;
      // light falling down the beam: a soft band travelling from the top to the app
      const band = flowing ? ((now / 6) % (end + 240)) - 120 : -1e4;
      for (let y = GAP / 2; y < h; y += GAP) for (let x = GAP / 2; x < w; x += GAP) {
        const d = Math.hypot(x - mx, y - my), k = Math.max(0, 1 - d / REACH);
        // The beam: a column of light down the middle, strongest where it meets the app
        const bx = (x - w / 2) / (w * 0.07), fall = y < top ? 0 : Math.min(1, (y - top) / Math.max(1, end - top)) * Math.max(0, 1 - Math.max(0, y - end) / 160);
        const beam = Math.exp(-bx * bx) * (fall * fall * 0.85 + Math.exp(-(((y - band) / 70) ** 2)) * 0.5);
        ctx.globalAlpha = Math.min(1, 0.1 + beam + k * 0.7);
        const push = k * 6, ang = Math.atan2(y - my, x - mx);
        ctx.beginPath(); ctx.arc(x + Math.cos(ang) * push, y + Math.sin(ang) * push, R + k * 2.2 + beam * 1.1, 0, Math.PI * 2); ctx.fill();
      }
      ctx.globalAlpha = 1;
    }
    const queue = () => { if (!raf) raf = T.raf(draw); };
    const host = canvas.parentElement;
    if (finePointer && !reduced) {
      host.addEventListener('pointermove', (e) => { const r = canvas.getBoundingClientRect(); mx = e.clientX - r.left; my = e.clientY - r.top; queue(); });
      host.addEventListener('pointerleave', () => { mx = my = -1e4; queue(); });
    }
    T.ro(size).observe(canvas);
    if (!reduced) {
      let last = 0;
      const loop = (now) => { if (!flowing) return; if (now - last > 33) { last = now; draw(now); } T.raf(loop); };
      T.io((entries) => {
        const visible = entries[0].isIntersecting;
        if (visible && !flowing) { flowing = true; T.raf(loop); }
        if (!visible) flowing = false;
      }).observe(canvas);
    }
  })();

  // Decrypting headings: the headline and section titles resolve from random glyphs when they scroll in, and again on hover
  (function decryptHeadings() {
    const GLYPHS = '01#%*+=ABCDEFabcdef';
    const DURATION_MS = 900, GLYPH_MS = 70; // by the clock, so 120 Hz screens don't play it twice as fast
    const running = new WeakSet();
    // parts: the heading's lines, decoded as one text, so the second line starts where the first ends
    const run = (heading, parts) => {
      if (running.has(heading)) return; // let it finish: overlapping runs fight over the same letters
      running.add(heading);
      const total = parts.reduce((sum, part) => sum + part.dataset.text.length, 0), started = performance.now();
      const draw = () => {
        const done = Math.floor(((performance.now() - started) / DURATION_MS) * total);
        if (done >= total) { parts.forEach((part) => { part.textContent = part.dataset.text; }); running.delete(heading); return; }
        let i = 0;
        parts.forEach((part) => {
          // Each word stays in one piece, so a random glyph can't move the line breaks
          part.innerHTML = part.dataset.text.split(/( )/).map((word) => {
            const letters = [...word].map((ch) => (i++ < done || ch === ' ' ? ch : `<span class="dc">${GLYPHS[(Math.random() * GLYPHS.length) | 0]}</span>`)).join('');
            return word === ' ' ? letters : `<span class="word">${letters}</span>`;
          }).join('');
        });
        T.timeout(draw, GLYPH_MS);
      };
      draw();
    };
    document.querySelectorAll('.hero h1, .sec-head h2, .closing h2').forEach((heading) => {
      const lines = heading.querySelectorAll('.ln'), parts = lines.length ? [...lines] : [heading];
      parts.forEach((part) => { part.dataset.text = part.textContent; });
      heading.setAttribute('aria-label', parts.map((part) => part.dataset.text).join(' ')); heading.classList.add('decrypt');
      if (reduced) return;
      const play = () => run(heading, parts);
      const io = T.io((entries) => { if (entries[0].isIntersecting) { io.disconnect(); play(); } }, { threshold: 0.6 });
      io.observe(heading);
      if (finePointer) heading.addEventListener('mouseenter', play);
    });
  })();

  // Spotlight cards: a soft light follows the pointer
  document.querySelectorAll('.spot').forEach((card) => card.addEventListener('pointermove', (e) => {
    const r = card.getBoundingClientRect();
    card.style.setProperty('--mx', `${e.clientX - r.left}px`); card.style.setProperty('--my', `${e.clientY - r.top}px`);
  }));

  // Phones tilt toward the pointer, a few degrees at most
  if (finePointer && !reduced) document.querySelectorAll('.tilt').forEach((phone) => {
    const host = phone.parentElement;
    host.addEventListener('pointermove', (e) => {
      const r = phone.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5;
      phone.classList.add('moving');
      phone.style.transform = `perspective(900px) rotateY(${x * 8}deg) rotateX(${-y * 8}deg)`;
    });
    host.addEventListener('pointerleave', () => { phone.classList.remove('moving'); phone.style.transform = ''; });
  });

  // Closing mark: [ • ] built from dots on a grid centred on the canvas. The dots gather once, then the red core
  // keeps a slow heartbeat: each beat lights the core from the centre out and sends a ring of light through the
  // beams and brackets. Dots near the pointer brighten. Runs only while on screen; reduced motion shows it still.
  (function drawMark() {
    const canvas = document.getElementById('mark'), ctx = canvas.getContext('2d');
    const W = canvas.width, H = canvas.height, GAP = 12, CX = W / 2, CY = H / 2;
    const white = getComputedStyle(canvas).getPropertyValue('--text').trim(), red = '#C8102E';
    const CORE = 3.2 * GAP, CLEAR = 6 * GAP, MAX_R = Math.hypot(CX, CY), BEAT_MS = 2800, REVEAL_MS = 1400;
    const bracket = (i, j) => {
      const a = Math.abs(i);
      return Math.abs(j) <= 12 && ((a >= 8 && a <= 10) || (a >= 6 && a <= 10 && Math.abs(j) >= 11));
    };
    const dots = [], next = random('mark');
    for (let j = -Math.floor(CY / GAP); j <= Math.floor(CY / GAP); j += 1) {
      for (let i = -Math.floor(CX / GAP); i <= Math.floor(CX / GAP); i += 1) {
        const x = CX + i * GAP, y = CY + j * GAP, dist = Math.hypot(x - CX, y - CY);
        let kind = null, a = 0;
        if (dist <= CORE) { kind = 'core'; a = 1; }
        else if (bracket(i, j)) { kind = 'mark'; a = 1; }
        else if (dist > CLEAR) {
          // two beams crossing behind the mark, fading away from the middle
          const b = Math.min(Math.abs((y - CY) - (x - CX) * 0.675), Math.abs((y - CY) + (x - CX) * 0.675)) / H;
          const near = Math.max(0, 1 - b / 0.09) * Math.max(0, 1 - (Math.abs(x - CX) / W) * 1.6);
          if (near > 0.05) { kind = 'beam'; a = near * 0.3; }
        }
        if (kind) dots.push({ x, y, kind, a, dist, t: next() });
      }
    }
    let mx = -1e4, my = -1e4;
    const paint = (now, start) => {
      const age = now - start, reveal = Math.min(1, age / REVEAL_MS);
      const phase = age > REVEAL_MS ? ((age - REVEAL_MS) % BEAT_MS) / BEAT_MS : -1;
      const ring = phase * MAX_R * 1.1;
      ctx.clearRect(0, 0, W, H);
      for (const d of dots) {
        const k = Math.max(0, Math.min(1, (reveal - d.t * 0.6) / 0.4));
        if (!k) continue;
        const near = Math.max(0, 1 - Math.hypot(d.x - mx, d.y - my) / 110);
        let alpha = d.a, r = d.kind === 'beam' ? 2 : 3.6;
        if (phase >= 0) {
          if (d.kind === 'core') {
            // the beat starts at the centre of the dot and moves to its edge
            const beat = Math.max(0, Math.sin(Math.PI * Math.min(1, Math.max(0, phase * 5 - (d.dist / CORE) * 0.6))));
            r += beat * 0.9; alpha = 0.78 + beat * 0.22;
          } else {
            const wave = Math.exp(-(((d.dist - ring) / 26) ** 2)) * (1 - phase);
            alpha = Math.min(1, alpha + wave * (d.kind === 'beam' ? 0.7 : 0));
            r += wave * (d.kind === 'beam' ? 1.2 : 0.8);
          }
        }
        if (d.kind === 'beam') alpha = Math.min(1, alpha + near * 0.6);
        ctx.globalAlpha = alpha * k; ctx.fillStyle = d.kind === 'core' ? red : white;
        ctx.beginPath(); ctx.arc(d.x, d.y, r, 0, Math.PI * 2); ctx.fill();
      }
      ctx.globalAlpha = 1;
    };
    if (reduced) { paint(REVEAL_MS, 0); return; }
    let start = 0, running = false;
    let last = 0;
    const loop = (now) => { if (!running) return; if (!start) start = now; if (now - last > 33) { last = now; paint(now, start); } T.raf(loop); };
    T.io((entries) => {
      const visible = entries[0].isIntersecting;
      if (visible && !running) { running = true; T.raf(loop); }
      if (!visible) running = false;
    }, { threshold: 0.2 }).observe(canvas);
    canvas.addEventListener('pointermove', (e) => {
      const r = canvas.getBoundingClientRect();
      mx = ((e.clientX - r.left) / r.width) * W; my = ((e.clientY - r.top) / r.height) * H;
    });
    canvas.addEventListener('pointerleave', () => { mx = my = -1e4; });
  })();
  // Steps: each step has a small working picture, played once when it scrolls in (and on hover)
  (function stepVisuals() {
    const announce = (el, fn) => { el.addEventListener('reveal', fn); el.parentElement.addEventListener('mouseenter', () => { if (el.classList.contains('on')) fn(); }); };

    // 02: the join code settles flap by flap (an example code that opens nothing)
    const flaps = document.getElementById('flaps');
    const CODE = flaps.dataset.code, GLYPHS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
    flaps.innerHTML = [...CODE].map((ch) => `<span class="flap${ch === '-' ? ' dash' : ''}">${ch}</span>`).join('');
    const cells = [...flaps.children];
    let flipping = 0; // cells still turning; a hover meanwhile starts nothing
    const settle = () => {
      if (reduced || flipping) return;
      cells.forEach((cell, i) => {
        if (cell.classList.contains('dash')) return;
        let turns = 4 + i * 2;
        flipping += 1;
        const flip = () => {
          cell.textContent = turns > 0 ? GLYPHS[(Math.random() * GLYPHS.length) | 0] : CODE[i];
          cell.classList.remove('flip'); void cell.offsetWidth; cell.classList.add('flip');
          if (turns-- > 0) T.timeout(flip, 70); else flipping -= 1;
        };
        flip();
      });
    };
    announce(flaps.closest('.step-vis'), settle);

    // 03: every member's yes (group) or the owner's (community), then the newcomer joins
    const quorum = document.getElementById('quorum');
    const dots = [...quorum.querySelectorAll('.q-dot')], newcomer = quorum.querySelector('.q-new'), count = quorum.querySelector('.q-count');
    const kindButtons = [...quorum.querySelectorAll('[data-kind]')];
    let kind = 'group', timers = [];
    const run = () => {
      timers.forEach(clearTimeout); timers = [];
      const voters = kind === 'group' ? dots : dots.slice(0, 1);
      dots.forEach((d, i) => { d.classList.remove('yes'); d.classList.toggle('idle', kind === 'community' && i > 0); });
      newcomer.classList.remove('in');
      const total = voters.length;
      count.textContent = kind === 'group' ? `0 of ${total} approved` : 'the owner decides';
      const step = reduced ? 0 : 520;
      voters.forEach((d, i) => timers.push(T.timeout(() => {
        d.classList.add('yes');
        if (kind === 'group') count.textContent = `${i + 1} of ${total} approved`;
      }, step * (i + 1))));
      timers.push(T.timeout(() => { newcomer.classList.add('in'); count.textContent = kind === 'group' ? 'everyone said yes · joined' : 'owner added them · joined';
        document.getElementById('q-say').textContent = kind === 'group' ? 'Group: every member approved, then the newcomer joined.' : 'Community: the owner added the newcomer.'; }, step * (total + 1)));
    };
    kindButtons.forEach((b) => b.addEventListener('click', () => {
      kind = b.dataset.kind;
      kindButtons.forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
      run();
    }));
    announce(quorum.closest('.step-vis'), run);
  })();


  // Look at the server: jon's sentence breaks into dots that fly into the server's copy of the real 407-byte message.
  // The 39 readable bytes (header and lengths) light up first; every other bit lands as scramble.
  (function sealDemo() {
    const panel = document.getElementById('seal'), canvas = panel.querySelector('canvas'), ctx = canvas.getContext('2d');
    const gridEl = panel.querySelector('.seal-grid'), textEl = panel.querySelector('.seal-text'), readout = panel.querySelector('.seal-readout');
    const bytes = Uint8Array.from(atob(RAW), (c) => c.charCodeAt(0));
    const COLS = 64, BITS = bytes.length * 8, HEADER_MS = 500, FLY_MS = 650, FILL_END = 2400;
    const css = getComputedStyle(panel), ON = css.getPropertyValue('--text').trim(), DIM = css.getPropertyValue('--field').trim(), OFF = css.getPropertyValue('--surface-2').trim();
    textEl.textContent = '';
    const chars = [...textEl.dataset.text].map((ch) => { const s = document.createElement('span'); s.textContent = ch; textEl.append(s); return s; });
    const next = random('seal');
    // when each bit appears: readable ones early, the rest in a random wave; one in three gets a flying dot
    const appear = new Float32Array(BITS), fliers = [];
    for (let n = 0; n < BITS; n += 1) {
      const b = n >> 3;
      if (READABLE(b)) appear[n] = 100 + (n / 312) * HEADER_MS;
      else {
        appear[n] = HEADER_MS + 500 + next() * (FILL_END - HEADER_MS - 500);
        if (next() < 0.34) fliers.push({ n, from: (next() * chars.length) | 0, lift: 20 + next() * 50 });
      }
    }
    let geo = null, start = 0, running = false, hover = -1, rafId = 0, said = '';
    const layout = () => {
      const dpr = Math.min(2, window.devicePixelRatio || 1), p = panel.getBoundingClientRect(), g = gridEl.getBoundingClientRect();
      canvas.width = p.width * dpr; canvas.height = p.height * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const cell = g.width / COLS;
      geo = { w: p.width, h: p.height, gx: g.left - p.left, gy: g.top - p.top, cell,
        from: chars.map((c) => { const r = c.getBoundingClientRect(); return [r.left - p.left + r.width / 2, r.top - p.top + r.height / 2]; }) };
    };
    const cellXY = (n) => [geo.gx + (n % COLS) * geo.cell, geo.gy + Math.floor(n / COLS) * geo.cell];
    const draw = (t) => {
      ctx.clearRect(0, 0, geo.w, geo.h);
      const c = geo.cell;
      for (let n = 0; n < BITS; n += 1) {
        const [x, y] = cellXY(n), b = n >> 3, set = (bytes[b] >> (7 - (n & 7))) & 1, k = Math.max(0, Math.min(1, (t - appear[n]) / 220));
        ctx.globalAlpha = 0.35; ctx.fillStyle = OFF; ctx.fillRect(x + 1, y + 1, c - 2, c - 2);
        if (!k) continue;
        ctx.globalAlpha = k * (hover >= 0 && (READABLE(b) !== READABLE(hover)) ? 0.25 : 1);
        ctx.fillStyle = set ? (READABLE(b) ? ON : DIM) : OFF;
        ctx.fillRect(x + 1, y + 1, c - 2, c - 2);
      }
      ctx.fillStyle = ON;
      for (const f of fliers) {
        const k = (t - (appear[f.n] - FLY_MS)) / FLY_MS;
        if (k <= 0 || k >= 1) continue;
        const e = k * k * (3 - 2 * k), [sx, sy] = geo.from[f.from], [tx, ty] = cellXY(f.n);
        ctx.globalAlpha = 0.9;
        ctx.fillRect(sx + (tx + c / 2 - sx) * e - 1.5, sy + (ty + c / 2 - sy) * e - Math.sin(Math.PI * k) * f.lift - 1.5, 3, 3);
      }
      ctx.globalAlpha = 1;
      // the sentence on jon's phone breaks up as its dots leave, then comes back
      chars.forEach((ch, i) => ch.classList.toggle('gone', t > HEADER_MS + 300 + i * 40 && t < FILL_END + 900));
      panel.classList.toggle('done', t > FILL_END + 200);
    };
    const loop = (now) => { if (!running) return; const t = now - start; draw(t); if (t < FILL_END + 1000) rafId = T.raf(loop); else running = false; };
    const play = () => { cancelAnimationFrame(rafId); layout(); if (reduced) { draw(1e9); return; } start = performance.now(); running = true; rafId = T.raf(loop); };
    T.io((entries, observer) => { if (entries[0].isIntersecting) { observer.disconnect(); play(); } }, { threshold: 0.35 }).observe(panel);
    panel.querySelector('.seal-replay').addEventListener('click', play);
    T.ro(() => { if (!running && geo) { layout(); draw(1e9); } }).observe(panel);
    // Point at the grid: what this part is, in plain words
    gridEl.addEventListener('pointermove', (e) => {
      if (!geo) return;
      const r = gridEl.getBoundingClientRect(), n = Math.floor((e.clientY - r.top) / geo.cell) * COLS + Math.floor((e.clientX - r.left) / geo.cell);
      const b = n >> 3; if (n < 0 || b >= bytes.length) return;
      hover = b;
      const say = READABLE(b) ? '<b>Readable label.</b> Which chat it belongs to, its owner, and that it’s a message.' : '<b>Scrambled.</b> Jonas’s words. Only members’ devices can unscramble them.';
      if (say !== said) { said = say; readout.innerHTML = say; }
      if (!running) draw(1e9);
    });
    gridEl.addEventListener('pointerleave', () => { if (!geo) return; hover = -1; said = ''; readout.textContent = 'Point at the grid.'; if (!running) draw(1e9); });
  })();

  // Nav: tightens after scrolling, brackets the section you're in, opens as a menu on narrow screens
  (function nav() {
    const header = document.querySelector('.nav'), toggle = header.querySelector('.nav-toggle');
    const links = [...header.querySelectorAll('.nav-links a')];
    const onScroll = () => header.classList.toggle('scrolled', window.scrollY > 40);
    T.on(window, 'scroll', onScroll, { passive: true }); onScroll();
    const close = () => { header.classList.remove('open'); toggle.setAttribute('aria-expanded', 'false'); };
    toggle.addEventListener('click', () => { const open = !header.classList.contains('open'); header.classList.toggle('open', open); toggle.setAttribute('aria-expanded', String(open)); if (open) links[0].focus(); });
    links.forEach((a) => a.addEventListener('click', close));
    T.on(document, 'keydown', (e) => { if (e.key === 'Escape' && header.classList.contains('open')) { close(); toggle.focus(); } });
    const sections = [...root.querySelectorAll('#top > section, #top > .hero-wrap')];
    const io = T.io((entries) => entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      links.forEach((a) => { if (entry.target.id && a.getAttribute('href') === `#${entry.target.id}` && !a.classList.contains('nav-signin')) a.setAttribute('aria-current', 'location'); else a.removeAttribute('aria-current'); });
    }), { rootMargin: '-45% 0px -50% 0px' });
    sections.forEach((sec) => io.observe(sec));
  })();

  return () => { unwire(); T.dispose(); };
}
