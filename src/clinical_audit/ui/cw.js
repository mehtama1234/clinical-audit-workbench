/* Clinical Audit Workbench prototype v1: behaviour. Pages declare <body data-page="...">.
   Uses kit/guide-kit.js (Guide) for the evidence swatches and the test dial. */
(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); };
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- test state: window.name survives page changes in this tab, even where storage is blocked ---------- */
  var store = {
    all: function () { try { var o = JSON.parse(window.name || '{}'); return o && o.cw ? o.cw : {}; } catch (e) { return {}; } },
    get: function (k) { var v = store.all()[k]; return v === undefined ? null : v; },
    set: function (k, v) { var a = store.all(); a[k] = v; try { window.name = JSON.stringify({ cw: a }); } catch (e) { /* ignore */ } }
  };
  var TASKS = {
    1: 'On the home model, switch the route to the abstain path. How many of the 5 synthetic cases were escalated?',
    2: 'On the evidence page, find the source file and line for the LOW confidence threshold.',
    3: 'The review queue failed to load. Get it back.',
    4: 'Sign escalated case SYN-002 as APPROVED. Fix any field the form flags, then submit.',
    5: 'Open the deck and go to the slide on what is not proven.'
  };
  var qs = new URLSearchParams(location.search);
  if (qs.get('task') && TASKS[qs.get('task')]) store.set('task', +qs.get('task'));
  function done(n) {
    if (store.get('task') !== n) return;
    var res = store.get('results') || {}; res[n] = 'pass'; store.set('results', res); store.set('task', null);
    var b = $('.task-banner'); if (b) b.remove();
    var t = document.createElement('div'); t.className = 'toast'; t.setAttribute('role', 'status');
    t.innerHTML = '<span>Task ' + n + ' complete.</span><a href="test.html">Back to the tasks</a>';
    document.body.appendChild(t);
  }
  function taskBanner() {
    var n = store.get('task'); if (!n || document.body.dataset.page === 'test') return;
    var b = document.createElement('div'); b.className = 'notice ghostbox task-banner'; b.setAttribute('role', 'note');
    b.style.cssText = 'margin:12px auto;max-width:1248px;width:calc(100% - 32px)';
    b.innerHTML = '<span><span class="mono" style="font-size:13px">TASK ' + n + ' · </span>' + esc(TASKS[n]) + '</span><a href="test.html">Leave task</a>';
    var m = $('main'); if (m) m.insertBefore(b, m.firstChild);
  }

  /* ---------- chrome ---------- */
  function chrome() {
    var btn = $('.menu-btn'), nav = $('#nav');
    if (btn && nav) btn.addEventListener('click', function () { var o = nav.classList.toggle('open'); btn.setAttribute('aria-expanded', String(o)); btn.textContent = o ? 'Close' : 'Menu'; });
    $$('[data-tb]').forEach(function (el) {
      var d = el.dataset, cells = [['DWG', d.tb], ['REV', d.rev || 'A'], ['SCALE', d.scale || 'NTS'], ['STATUS', d.status || 'PROTOTYPE']];
      el.innerHTML = '<dl class="tblock">' + cells.map(function (c) { return '<div><dt>' + c[0] + '</dt><dd>' + esc(c[1]) + '</dd></div>'; }).join('') + '</dl>';
    });
    $$('[data-ev]').forEach(function (el) { el.innerHTML = Guide.svg('evidence', { kind: el.dataset.ev, label: false }); });
    taskBanner();
  }

  /* ---------- the 2.5D scale model ---------- */
  var T = { paper: '#fbf8f2', sand: '#ece4d5', line: '#dccfba', ink: '#211a16', muted: '#54493f', ctl: '#8f7d69', esp: '#3a2e26', rust: '#9b4019', hi: '#fffdf8', tint: 'rgba(155,64,25,.12)', contact: 'rgba(58,46,38,.10)' };
  var CO = 0.8660254, MONO = "'JetBrains Mono',ui-monospace,monospace", SANS = "'Inter Tight',system-ui,sans-serif";
  function f1(v) { return Math.round(v * 10) / 10; }
  function M(ox, oy) {
    var m = { out: [], defs: [], b: [1e9, 1e9, -1e9, -1e9], uid: 0 };
    m.p = function (X, Y, Z) { var q = [ox + (X - Y) * CO, oy + (X + Y) * 0.5 - (Z || 0)]; m.grow(q[0], q[1]); return q; };
    m.grow = function (x, y) { if (x < m.b[0]) m.b[0] = x; if (y < m.b[1]) m.b[1] = y; if (x > m.b[2]) m.b[2] = x; if (y > m.b[3]) m.b[3] = y; };
    m.poly = function (ps) { return 'M' + ps.map(function (q) { return f1(q[0]) + ' ' + f1(q[1]); }).join('L') + 'Z'; };
    m.pl = function (ps) { return 'M' + ps.map(function (q) { return f1(q[0]) + ' ' + f1(q[1]); }).join('L'); };
    m.sh = function (d, o) { o = o || {}; m.out.push('<path d="' + d + '" fill="' + (o.fill || 'none') + '" stroke="' + (o.stroke || 'none') + '" stroke-width="' + (o.sw || 0) + '"' + (o.dash ? ' stroke-dasharray="' + o.dash + '"' : '') + (o.clip ? ' clip-path="url(#' + o.clip + ')"' : '') + (o.op != null ? ' opacity="' + o.op + '"' : '') + ' stroke-linejoin="round" stroke-linecap="round"/>'); };
    m.tx = function (x, y, t, o) { o = o || {}; var fs = o.fs || 18, w = String(t).length * fs * (o.ff === SANS ? 0.52 : 0.6); m.grow(o.anchor === 'end' ? x - w : x, y - fs); m.grow(o.anchor === 'end' ? x : x + w, y + 4); m.out.push('<text x="' + f1(x) + '" y="' + f1(y) + '" font-family="' + (o.ff || MONO) + '" font-size="' + fs + '" font-weight="' + (o.fw || 400) + '" fill="' + (o.fill || T.ink) + '"' + (o.anchor ? ' text-anchor="' + o.anchor + '"' : '') + (o.cls ? ' class="' + o.cls + '"' : '') + '>' + esc(t) + '</text>'); };
    m.clip = function (d) { var id = 'cwc' + (++M.n); m.defs.push('<clipPath id="' + id + '"><path d="' + d + '"/></clipPath>'); return id; };
    m.open = function (s) { m.out.push(s); };
    return m;
  }
  M.n = 0;
  function box(m, x, y, z, a, b, h, o) {
    o = o || {}; var p = m.p, dark = o.tone === 'esp';
    var tone = dark ? ['#4a3b31', '#3a2e26', '#2e241e'] : [T.paper, T.sand, T.line];
    var top = [p(x, y, z + h), p(x + a, y, z + h), p(x + a, y + b, z + h), p(x, y + b, z + h)];
    var L = [p(x, y + b, z + h), p(x + a, y + b, z + h), p(x + a, y + b, z), p(x, y + b, z)];
    var R = [p(x + a, y, z + h), p(x + a, y + b, z + h), p(x + a, y + b, z), p(x + a, y, z)];
    var st = o.ghost ? T.ctl : (o.focus ? T.rust : T.ink), sw = o.focus ? 2 : 1.5;
    if (o.ghost) {
      var hex = [p(x, y, z + h), p(x + a, y, z + h), p(x + a, y, z), p(x + a, y + b, z), p(x, y + b, z), p(x, y + b, z + h)], id = m.clip(m.poly(hex)), hd = '', c0 = p(x, y + b, z);
      for (var k = -300; k < 300; k += 9) hd += 'M' + f1(c0[0] + k - 150) + ' ' + f1(c0[1] + 150) + 'L' + f1(c0[0] + k + 150) + ' ' + f1(c0[1] - 150);
      m.sh(m.poly(L) + m.poly(R) + m.poly(top), { fill: 'rgba(251,248,242,.55)', stroke: st, sw: 1.5, dash: '5 4' });
      m.sh(hd, { stroke: T.ctl, sw: 1, clip: id, op: 0.6 }); return;
    }
    m.sh(m.poly(L), { fill: tone[1], stroke: st, sw: sw }); m.sh(m.poly(R), { fill: tone[2], stroke: st, sw: sw }); m.sh(m.poly(top), { fill: o.topFill || tone[0], stroke: st, sw: sw });
    var sd = '', i;
    if (o.sz) for (i = 1; i < o.sz; i++) { var Zs = z + h * i / o.sz; sd += m.pl([p(x, y + b, Zs), p(x + a, y + b, Zs), p(x + a, y, Zs)]); }
    if (o.sx) for (i = 1; i < o.sx; i++) { var Xs = x + a * i / o.sx; sd += m.pl([p(Xs, y + b, z + 1), p(Xs, y + b, z + h - 1)]); }
    if (sd) m.sh(sd, { stroke: dark ? '#6b5a4c' : (o.focus ? T.rust : T.ctl), sw: 1, op: o.focus ? 0.6 : 1 });
    if (!dark) m.sh(m.pl([p(x, y + b, z + h), p(x + a, y + b, z + h), p(x + a, y, z + h)].map(function (q) { return [q[0], q[1] - 1.3]; })), { stroke: T.hi, sw: 1 });
    if (o.focus) m.sh(m.poly(L) + m.poly(R) + m.poly(top), { fill: T.tint });
  }
  function shadow(m, X, Y, a, b) { var c = m.p(X + a / 2, Y + b / 2, 0), rx = (a + b) * CO * 0.58, ry = (a + b) * 0.25; m.sh('M' + f1(c[0] - rx) + ' ' + f1(c[1] + 4) + 'a' + f1(rx) + ' ' + f1(ry) + ' 0 1 0 ' + f1(2 * rx) + ' 0a' + f1(rx) + ' ' + f1(ry) + ' 0 1 0 ' + f1(-2 * rx) + ' 0Z', { fill: T.contact }); }
  /* leader: dot on a vertex, straight vertical run into open space, short horizontal tail, label beside the tail. */
  function leader(m, at, toY, n, name, value, focus, fs) {
    fs = fs || 18; var cls = '';
    var col = focus ? T.rust : T.muted, E = [at[0], toY], F = [at[0] + 14, toY], up = toY < at[1];
    m.open('<g class="' + (cls || '') + '">');
    m.sh(m.pl([at, E, F]), { stroke: col, sw: focus ? 1.5 : 1 });
    m.sh('M' + f1(at[0] - 3) + ' ' + f1(at[1]) + 'a3 3 0 1 0 6 0a3 3 0 1 0 -6 0Z', { fill: col });
    m.tx(F[0] + 8, toY + 6, n + '  ' + name, { fs: fs, fw: 500, fill: focus ? T.rust : T.ink });
    if (value) m.tx(F[0] + 8, toY + (up ? -fs : fs + 12), value, { fs: fs, ff: SANS, fill: T.muted, cls: 'lv' + n });
    m.open('</g>');
  }

  var SP = 140, FP = 80;
  /* mode: 'abstain' | 'propose'. Content from README.md:71-75 and the code paths cited on the evidence page. */
  function model(o) {
    o = o || {}; var mode = o.mode || 'abstain', m = M(100, 160), p = m.p, X = function (k) { return k * SP; };
    var abst = mode === 'abstain';
    // contact shadows first
    for (var k = 0; k < 5; k++) shadow(m, X(k), 0, FP, FP);
    // ghost: escalation-rate KPI feed (declared in ossie/clinical_cohort_kpis.yaml, read by no code)
    var gX = X(4) + 10, gY = -130;
    m.sh(m.pl([p(X(4) + 40, 0, 0), p(X(4) + 40, gY + 70, 0)]), { stroke: T.ctl, sw: 1.5, dash: '5 4' });
    box(m, gX, gY, 0, 70, 70, 44, { ghost: true });
    var gb = p(gX + 70, gY + 70, 0);
    // conveyors
    for (k = 0; k < 4; k++) box(m, X(k) + FP, 30, 0, SP - FP, 20, 8, { tone: 'esp', sx: 4 });
    // 1 intake: low desk with a note sheet
    box(m, X(0), 0, 0, FP, FP, 30, { sz: 2 });
    box(m, X(0) + 14, 12, 30, 52, 56, 4, {});
    var ln = ''; for (k = 0; k < 4; k++) ln += m.pl([p(X(0) + 22 + k * 10, 20, 34), p(X(0) + 22 + k * 10, 58, 34)]); m.sh(ln, { stroke: T.ctl, sw: 1 });
    // 2 PHI redactor: press with an espresso stamp
    box(m, X(1), 0, 0, FP, FP, 54, { sz: 3 });
    box(m, X(1) + 20, 20, 54, 40, 40, 16, { tone: 'esp' });
    // 3 triage + mandatory abstention gate (FOCUS)
    box(m, X(2), 0, 0, FP, FP, 22, { focus: true, sz: 2 });
    box(m, X(2) + 8, 30, 22, 12, 20, 70, { focus: true });
    box(m, X(2) + 60, 30, 22, 12, 20, 70, { focus: true });
    box(m, X(2) + 4, 28, 92, 72, 24, 12, { focus: true });
    // tokens on the 3 -> 4 conveyor: cases leaving the gate
    var ids = abst ? ['SYN-002', 'SYN-003', 'SYN-005'] : ['SYN-001', 'SYN-004'];
    ids.forEach(function (id, i) { m.open('<g class="tok" style="transition-delay:' + (i * 70) + 'ms">'); box(m, X(2) + FP + 6 + i * 18, 35, 8, 10, 10, 10, abst ? { tone: 'esp' } : {}); m.open('<title>' + id + ' (synthetic)</title></g>'); });
    // 4 clinician sign-off: desk with signed trays
    box(m, X(3), 0, 0, FP, FP, 24, { sz: 2 });
    for (k = 0; k < 3; k++) box(m, X(3) + 10, 10, 30 + k * 14, 60, 60, 6, {});
    // 5 hash-chained vault: five checkpoint courses
    box(m, X(4), 0, 0, FP, FP, 100, { tone: 'esp', sz: 5 });

    // leaders: top row for 1, 3, 5; bottom row for 2, 4. Crop mode keeps only the focus leader.
    var fs = o.crop ? 20 : 18;
    var top1 = p(X(0), 0, 34), top3 = p(X(2) + 4, 28, 104), top5 = p(X(4), 0, 100);
    var bot2 = p(X(1) + FP, FP, 0), bot4 = p(X(3) + FP, FP, 0);
    var rowT = Math.min(top1[1], top3[1], top5[1]) - 64, rowB = Math.max(p(X(4) + FP, FP, 0)[1], bot4[1]) + 40;
    var full = m.b.slice();
    if (!o.crop) {
      leader(m, top1, rowT, 1, 'Intake', '5 synthetic notes', false, fs);
      leader(m, top5, rowT, 5, 'Vault', '15 chained events', false, fs);
      leader(m, bot2, rowB, 2, 'PHI redactor', '30 redactions', false, fs);
      leader(m, bot4, rowB, 4, 'Sign-off', '5 e-signatures', false, fs);
      // ghost tag naming the missing source, under the ghost and clear of the vault
      m.tx(gb[0] - 30, gb[1] + 26, '—  KPI feed', { fs: 18, fw: 500, fill: T.muted });
      m.tx(gb[0] - 30, gb[1] + 50, 'ghost · no code reads it', { fs: 18, ff: SANS, fill: T.muted });
    }
    leader(m, top3, rowT, 3, 'Abstention gate', abst ? '3 of 5 abstained' : '2 of 5 proposed', true, fs);
    var pad = 16, vb = [m.b[0] - pad, m.b[1] - pad, m.b[2] - m.b[0] + 2 * pad, m.b[3] - m.b[1] + 2 * pad];
    if (o.crop) {
      var W0 = o.fullW || 860, cx = p(X(2) + 40, 40, 0)[0] + 70, y0 = rowT - fs - 30, y1 = p(X(2) + FP, FP, 0)[1] + 34;
      vb = [cx - W0 / 4, y0, W0 / 2, y1 - y0];
      m.out.push('<path d="M' + f1(vb[0] + 2) + ' ' + f1(vb[1] + 2) + 'h' + f1(vb[2] - 4) + 'v' + f1(vb[3] - 4) + 'h' + f1(-(vb[2] - 4)) + 'Z" fill="none" stroke="' + T.rust + '" stroke-width="2" stroke-dasharray="8 5"/>');
      m.out.push('<text x="' + f1(vb[0] + vb[2] - 14) + '" y="' + f1(vb[1] + vb[3] - 12) + '" font-family="' + MONO + '" font-size="20" font-weight="500" fill="' + T.rust + '" text-anchor="end">DETAIL A · 2:1</text>');
    }
    var alt = 'Scale model of the clinical audit pipeline: 1 intake of 5 synthetic notes, 2 PHI redactor (30 redactions), 3 abstention gate in focus (' + (abst ? '3 of 5 abstained and escalated' : '2 of 5 proposed for review') + '), 4 clinician sign-off (5 e-signatures), 5 hash-chained vault (15 events, 5 checkpoints). Ghost: KPI feed, no code reads the KPI file.';
    return { W: vb[2], svg: '<svg xmlns="http://www.w3.org/2000/svg" class="model' + (o.crop ? ' crop' : '') + '" viewBox="' + vb.map(f1).join(' ') + '" role="img" aria-label="' + esc(alt) + '"><defs>' + m.defs.join('') + '</defs>' + m.out.join('') + '</svg>' };
  }
  window.CW = { model: model };

  function fitLabels(sheet) {
    var d = $('.model-desk svg', sheet); if (!d || !d.dataset.w) return;
    var r = d.getBoundingClientRect().width; if (!r) return;
    sheet.classList.toggle('tight', r / +d.dataset.w * 18 < 13 && window.innerWidth >= 700);
  }

  /* ---------- pages ---------- */
  function homePage() {
    var sheet = $('#fig1'), desk = $('.model-desk', sheet), phone = $('.model-phone', sheet), btn = $('#routeBtn'), panel = $('#routePanel'), mode = 'abstain';
    var TXT = {
      abstain: '<b>Abstain route · 3 of 5 cases.</b> SYN-002 and SYN-003 (HIGH) and SYN-005 (INDETERMINATE) were escalated to a clinician. README.md:72-75',
      propose: '<b>Propose route · 2 of 5 cases.</b> SYN-001 (LOW) and SYN-004 (MODERATE) were proposed, pending clinician review. README.md:71,74'
    };
    function draw(animate) {
      var a = model({ mode: mode }), b = model({ mode: mode, crop: true, fullW: a.W });
      desk.innerHTML = a.svg; desk.firstChild.dataset.w = a.W; phone.innerHTML = b.svg;
      btn.textContent = '[ route : ' + mode + ' ]'; btn.setAttribute('aria-pressed', String(mode === 'abstain'));
      panel.innerHTML = TXT[mode];
      if (animate && !reduce) $$('.tok', sheet).forEach(function (t) { t.style.transform = 'translateY(-36px)'; t.style.opacity = '0'; requestAnimationFrame(function () { requestAnimationFrame(function () { t.style.transform = ''; t.style.opacity = ''; }); }); });
      fitLabels(sheet);
    }
    btn.addEventListener('click', function () { mode = mode === 'abstain' ? 'propose' : 'abstain'; draw(true); if (mode === 'abstain') done(1); });
    // the task starts from the propose route so the switch is observable
    if (store.get('task') === 1) mode = 'propose';
    draw(false); window.addEventListener('resize', function () { fitLabels(sheet); });
  }

  function evidencePage() {
    var q = $('#evq'), rows = $$('#evt tbody tr'), cnt = $('#evcount');
    function run() {
      var v = q.value.trim().toLowerCase(), n = 0;
      rows.forEach(function (r) { var hit = !v || r.textContent.toLowerCase().indexOf(v) >= 0; r.hidden = !hit; if (hit) n++; });
      cnt.textContent = n + ' of ' + rows.length + ' rows';
      var thr = $('#row-thr'); if (v && !thr.hidden && n <= 3) done(2);
    }
    q.addEventListener('input', run); run();
  }

  var CASES = [
    { id: 'SYN-001', acuity: 'LOW', dec: 'PROPOSED_PENDING_REVIEW', conf: '0.9052', red: 8, st: 'APPROVED', line: 69 },
    { id: 'SYN-002', acuity: 'HIGH', dec: 'ABSTAIN_ESCALATE', conf: '0.7983', red: 7, st: 'ESCALATED', line: 70 },
    { id: 'SYN-003', acuity: 'HIGH', dec: 'ABSTAIN_ESCALATE', conf: '0.1760', red: 6, st: 'ESCALATED', line: 71 },
    { id: 'SYN-004', acuity: 'MODERATE', dec: 'PROPOSED_PENDING_REVIEW', conf: '0.9052', red: 6, st: 'APPROVED', line: 72 },
    { id: 'SYN-005', acuity: 'INDETERMINATE', dec: 'ABSTAIN_ESCALATE', conf: '0.1279', red: 3, st: 'ESCALATED', line: 73 }
  ];
  /* hitl.py:38-43 */
  var ALLOWED = { PENDING: ['APPROVED', 'OVERRIDDEN', 'ESCALATED'], ESCALATED: ['APPROVED', 'OVERRIDDEN'], APPROVED: [], OVERRIDDEN: [] };

  var LIVE = !!window.CW_LIVE;
  function liveCase(c) {
    var t = c.triage || {}, r = c.phi_receipt || {};
    return { id: c.case_id, acuity: t.acuity || '—', dec: t.decision_status || '—', conf: typeof t.calibrated_confidence === 'number' ? t.calibrated_confidence.toFixed(4) : '—', red: r.total_redactions != null ? r.total_redactions : '—', st: c.status };
  }
  function appPage() {
    var box = $('#qbox'), seg = $$('.seg button'), side = $('#side'), sel = null, timer = null, viaRetry = false;
    if (LIVE) { CASES = []; $('#qsub').textContent = 'GET /v1/queue · live from this server'; }
    function load() {
      show('loading', 'live');
      fetch('/v1/queue', { headers: { Accept: 'application/json' } }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .then(function (j) { CASES = (j.cases || []).map(liveCase); show(CASES.length ? 'populated' : 'empty', viaRetry ? 'retry' : 'live'); viaRetry = false; form(); })
        .catch(function (e) { show('error', 'live', e.message); });
      fetch('/v1/audit/verify').then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
        if (!j) return; var v = j.vault || {};
        $('#vstat').innerHTML = '<div><b>' + esc(v.event_count) + '</b><span>events · /v1/audit/verify</span></div><div><b>' + esc(v.checkpoint_count) + '</b><span>checkpoints</span></div><div><b>' + (j.valid ? 'valid' : 'INVALID') + '</b><span>chain + signatures</span></div>';
      }).catch(function () {});
    }
    var initial = qs.get('state') || (store.get('task') === 3 ? 'error' : 'populated');
    function setSeg(s) { seg.forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.state === s)); }); }
    function show(s, from, why) {
      clearTimeout(timer); setSeg(s);
      if (s === 'empty') { box.innerHTML = '<div class="statebox ghostbox"><span class="big" aria-hidden="true">—</span><h3>No cases in the review queue</h3><p>Cases arrive here after <code>POST /v1/triage</code> runs a synthetic note through redaction and the abstention gate.' + (LIVE ? ' To load the 5 synthetic samples, run <code>clinical-audit demo --db</code> against this server\'s database.' : '') + '</p><a class="cta ghost" href="how.html">How a case gets here</a></div>'; side.hidden = true; }
      if (s === 'loading' && LIVE && from !== 'live') { load(); return; }
      if (s === 'loading') { box.innerHTML = '<div class="skel" role="status" aria-live="polite"><span class="vh">Loading the review queue</span></div><p class="cap" style="margin-top:8px">Loading <code>GET /v1/queue</code> …</p>'; side.hidden = true; if (from === 'retry') timer = setTimeout(function () { show('populated', 'retry'); }, reduce ? 300 : 900); }
      if (s === 'error') { box.innerHTML = '<div class="statebox errbox" role="alert"><h3>The review queue did not load</h3><p><code>GET /v1/queue</code> returned no response' + (why ? ' (' + esc(why) + ')' : '') + '. Nothing was signed or changed.</p><button class="cta" type="button" id="retry">Retry</button></div>'; side.hidden = true; $('#retry').addEventListener('click', function () { if (LIVE) { viaRetry = true; load(); } else show('loading', 'retry'); }); }
      if (s === 'populated' && LIVE && from !== 'live' && from !== 'retry') { load(); return; }
      if (s === 'populated') { table(); side.hidden = false; if (from === 'retry') { done(3); var f = $('#qtable .rowbtn'); if (f) f.focus(); } }
    }
    function table() {
      box.innerHTML = '<div class="tbl-wrap q"><table id="qtable"><caption class="vh">Review queue, synthetic cases</caption><thead><tr><th scope="col">Case</th><th scope="col">Acuity</th><th scope="col">AI decision</th><th scope="col">Conf.</th><th scope="col">PHI red.</th><th scope="col">HITL status</th></tr></thead><tbody>' +
        CASES.map(function (c) { return '<tr data-id="' + c.id + '"' + (sel === c.id ? ' class="sel"' : '') + '><td><button class="rowbtn" type="button" aria-pressed="' + (sel === c.id) + '">' + c.id + '</button></td><td>' + c.acuity + '</td><td><span class="pill' + (c.dec === 'ABSTAIN_ESCALATE' ? ' esc' : '') + '">' + c.dec + '</span></td><td class="mono">' + c.conf + '</td><td class="mono">' + c.red + '</td><td><span class="pill">' + c.st + '</span></td></tr>'; }).join('') + '</tbody></table></div><p class="cap" style="margin-top:8px">' + (LIVE ? 'Live rows from this server\'s database · synthetic data only (README.md:10).' : 'Rows from the measured demo run, README.md:71-75 · all records synthetic.') + '</p>';
      $$('#qtable .rowbtn').forEach(function (b) { b.addEventListener('click', function () { sel = b.closest('tr').dataset.id; table(); form(); var nb = $('#qtable tr[data-id="' + sel + '"] .rowbtn'); if (nb) nb.focus(); }); });
    }
    function form() {
      var c = CASES.filter(function (x) { return x.id === sel; })[0], fx = $('#signbox');
      if (!c) { fx.innerHTML = '<p class="cap">Pick a case in the queue to review and sign it.</p>'; return; }
      var al = ALLOWED[c.st];
      if (!al.length) { fx.innerHTML = '<h3>' + c.id + ' <span class="synth">synthetic</span></h3><p>Status <span class="pill">' + c.st + '</span> is terminal. No further transition is allowed (<code>hitl.py:41</code>).</p>'; return; }
      fx.innerHTML = '<h3>' + c.id + ' <span class="synth">synthetic</span></h3><p class="cap" style="margin:6px 0 12px">Status ' + c.st + ' · allowed: ' + al.join(' | ') + ' (hitl.py:38-43)</p>' +
        '<form id="sign" novalidate><div class="form-grid">' +
        fld('sname', 'Signer name', 'text', 'name') + fld('sid', 'Signer ID', 'text', 'off') + fld('srole', 'Role', 'text', 'organization-title') +
        '</div><div class="field" style="margin-top:12px"><label for="rat">Clinical rationale</label><textarea id="rat" aria-describedby="rat-h rat-e"></textarea><span class="hint" id="rat-h">At least 10 characters (hitl.py:347).</span><span class="err" id="rat-e"></span></div>' +
        '<fieldset style="border:0;padding:0;margin:12px 0 0"><legend class="eyebrow" style="color:#211a16">Decision</legend><div class="decisions">' + al.map(function (d, i) { return '<button type="submit" class="cta' + (i ? ' ghost' : '') + '" value="' + d + '">Sign: ' + d + '</button>'; }).join('') + '</div></fieldset>' +
        '<p style="margin:12px 0 0"><span class="sent-note">' + (LIVE ? 'sends to POST /v1/queue/' + esc(c.id) + '/sign · synthetic data only' : 'prototype · nothing sent') + '</span></p><div id="sres" aria-live="polite"></div></form>';
      var fm = $('#sign'), last = null;
      $$('button[type=submit]', fm).forEach(function (b) { b.addEventListener('click', function () { last = b.value; }); });
      fm.addEventListener('submit', function (e) {
        e.preventDefault(); var bad = null;
        [['sname', 'Enter the signer name.'], ['sid', 'Enter the signer ID.'], ['srole', 'Enter the role.']].forEach(function (f) { var el = $('#' + f[0]), er = $('#' + f[0] + '-e'), ok = el.value.trim().length > 0; el.setAttribute('aria-invalid', String(!ok)); er.textContent = ok ? '' : f[1]; if (!ok && !bad) bad = el; });
        var r = $('#rat'), re = $('#rat-e'), n = r.value.trim().length, rok = n >= 10;
        r.setAttribute('aria-invalid', String(!rok)); re.textContent = rok ? '' : 'Rationale has ' + n + ' of 10 required characters.'; if (!rok && !bad) bad = r;
        if (bad) { bad.focus(); $('#sres').innerHTML = ''; return; }
        var dec = last || al[0];
        if (LIVE) {
          $('#sres').innerHTML = '<p class="cap" role="status">Signing…</p>';
          fetch('/v1/queue/' + encodeURIComponent(c.id) + '/sign', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ decision: dec, rationale: r.value.trim(), signer_name: $('#sname').value.trim(), signer_id: $('#sid').value.trim(), signer_role: $('#srole').value.trim() }) })
            .then(function (res) { return res.json().then(function (j) { return { ok: res.ok, j: j }; }); })
            .then(function (o) {
              if (!o.ok) { $('#sres').innerHTML = '<div class="result" role="alert"><b>Not signed.</b> ' + esc(typeof o.j.detail === 'string' ? o.j.detail : 'The server rejected the request.') + '</div>'; return; }
              $('#signmsg').innerHTML = '<div class="result"><b>Signed ' + esc(c.id) + ' as ' + esc(dec) + '.</b> Signature ' + esc((o.j.signature || {}).signature_id || '') + ', bound with HMAC-SHA256.</div>';
              load();
            }).catch(function (e) { $('#sres').innerHTML = '<div class="result" role="alert"><b>Not signed.</b> ' + esc(e.message) + '. Retry when the server is reachable.</div>'; });
          return;
        }
        $('#sres').innerHTML = '<div class="result" role="status"><b>Would sign ' + esc(c.id) + ' as ' + dec + '.</b> The server would bind the signer, role, UTC time and meaning with HMAC-SHA256 (README.md:20). <span class="sent-note">prototype · nothing sent</span></div>';
        if (c.id === 'SYN-002' && dec === 'APPROVED') done(4);
      });
    }
    function fld(id, label, type, ac) { return '<div class="field"><label for="' + id + '">' + label + '</label><input type="' + type + '" id="' + id + '" autocomplete="' + ac + '" aria-describedby="' + id + '-e"><span class="err" id="' + id + '-e"></span></div>'; }
    seg.forEach(function (b) { b.addEventListener('click', function () { show(b.dataset.state); }); });
    if (store.get('task') === 4) sel = 'SYN-002';
    if (LIVE) { load(); form(); return; }
    show(initial); form();
  }

  function deckPage() {
    var shell = $('.deck-shell'), frame = $('.frame'), stage = $('.stage'), slides = $$('.slide'), dots = $('.dots'), i = Math.max(0, Math.min(slides.length - 1, (parseInt(location.hash.slice(2), 10) || 1) - 1));
    var m = $('#deckModel'); if (m) m.innerHTML = model({ mode: 'abstain' }).svg;
    $$('[data-stb]').forEach(function (el) { el.innerHTML = Guide.svg('titleblock', { dwg: el.dataset.stb, rev: 'B', scale: 'NTS', status: 'PROTOTYPE', w: 560 }); });
    var dtext = $('#dtext');
    dtext.innerHTML = slides.map(function (s, k) {
      var parts = $$('.eyebrow, h2, p.big, ul.big li, .stat, .cap', s).map(function (e) { return e.classList.contains('stat') ? e.textContent.replace(/\s+/g, ' ').trim() : e.textContent.trim(); });
      return '<li id="dt' + (k + 1) + '"><p class="dt-h">' + esc(parts[1] || '') + '</p><ul>' + parts.filter(function (x, n) { return n > 1; }).map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></li>';
    }).join('');
    var full = $('#dfull');
    function setFull(on) {
      shell.classList.toggle('rot', on && window.innerWidth < window.innerHeight);
      shell.classList.toggle('fs', on); full.setAttribute('aria-pressed', String(on)); full.textContent = on ? 'Exit full screen' : 'Full screen';
      requestAnimationFrame(fit); setTimeout(fit, 300);
    }
    full.addEventListener('click', function () {
      var on = !shell.classList.contains('fs');
      if (on && shell.requestFullscreen) { shell.requestFullscreen().then(function () { try { screen.orientation.lock('landscape').catch(function () {}); } catch (e) {} }).catch(function () {}); }
      if (!on && document.fullscreenElement) { document.exitFullscreen().catch(function () {}); }
      setFull(on);
    });
    document.addEventListener('fullscreenchange', function () { if (!document.fullscreenElement && shell.classList.contains('fs')) setFull(false); });
    dots.innerHTML = slides.map(function (s, k) { return '<button class="dot" type="button" aria-label="Slide ' + (k + 1) + ': ' + esc(s.dataset.title) + '">' + (k + 1) + '</button>'; }).join('');
    function fit() { var w = shell.classList.contains('rot') ? frame.offsetWidth : frame.getBoundingClientRect().width; stage.style.transform = 'scale(' + Math.max(0.05, w / 1920) + ')'; }
    function go(k, quiet) {
      i = Math.max(0, Math.min(slides.length - 1, k));
      slides.forEach(function (s, n) { s.classList.toggle('on', n === i); s.setAttribute('aria-hidden', String(n !== i)); if ('inert' in s) s.inert = n !== i; });
      $$('.dot', dots).forEach(function (d, n) { d.setAttribute('aria-current', String(n === i)); });
      $('#dcount').textContent = (i + 1) + ' / ' + slides.length;
      $('#dlive').textContent = 'Slide ' + (i + 1) + ' of ' + slides.length + ': ' + slides[i].dataset.title;
      $$('#dtext > li').forEach(function (li, n) { li.hidden = n !== i; });
      if (!quiet) history.replaceState(null, '', '#s' + (i + 1));
      if (slides[i].dataset.title === 'What is not proven') done(5);
    }
    $('#dprev').addEventListener('click', function () { go(i - 1); });
    $('#dnext').addEventListener('click', function () { go(i + 1); });
    $$('.dot', dots).forEach(function (d, n) { d.addEventListener('click', function () { go(n); }); });
    document.addEventListener('keydown', function (e) {
      var t = e.target && e.target.tagName; if (t === 'INPUT' || t === 'TEXTAREA') return;
      if (e.key === 'ArrowRight' || e.key === 'PageDown') { go(i + 1); e.preventDefault(); }
      if (e.key === 'ArrowLeft' || e.key === 'PageUp') { go(i - 1); e.preventDefault(); }
      if (e.key === 'Escape' && shell.classList.contains('fs')) { if (document.fullscreenElement) document.exitFullscreen().catch(function () {}); setFull(false); }
      if (e.key === 'Home') { go(0); e.preventDefault(); } if (e.key === 'End') { go(slides.length - 1); e.preventDefault(); }
    });
    window.addEventListener('resize', fit); fit(); go(i, true);
  }

  function testPage() {
    var res = store.get('results') || {}, n = 0;
    $$('[data-task]').forEach(function (row) { var k = row.dataset.task, s = $('.st', row); if (res[k] === 'pass') { n++; s.textContent = 'pass'; } else { s.textContent = '—'; } });
    $('#tdial').innerHTML = Guide.svg('dial', { label: 'Tasks passed', value: n, flip: 4, min: 0, max: 5, unit: 'of 5', decimals: 0, flipLabel: 'bar', holds: 'BELOW BAR', flips: 'CLEARS BAR', focus: true });
    $('#tnum').textContent = n + ' of 5';
    $('#treset').addEventListener('click', function () { store.set('results', {}); store.set('task', null); location.reload(); });
  }

  document.addEventListener('DOMContentLoaded', function () {
    chrome();
    var pg = document.body.dataset.page;
    ({ home: homePage, evidence: evidencePage, app: appPage, deck: deckPage, test: testPage }[pg] || function () {})();
    document.documentElement.setAttribute('data-ready', pg || 'x');
  });
})();
