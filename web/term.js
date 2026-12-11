/* 网页终端：重新输入口令（和两步验证码）换一次性票据，再开 WebSocket。
   依赖 app.js 的 $ / esc / toast / srvCur / openModal / closeModal，
   servers.js 的 srvName，admin.js 的 postJSON。xterm.js 打开时才加载。 */

var termTarget = 'local';
var termSess = null;

function termNonce(){
  const s = document.querySelector('script[nonce]');
  return (s && (s.nonce || (s.getAttribute && s.getAttribute('nonce')))) || '';
}

function termAsset(tag, attrs){
  return new Promise((ok, bad) => {
    const id = 'asset-' + (attrs.src || attrs.href);
    if(document.getElementById(id)) return ok();
    const e = document.createElement(tag);
    e.id = id;
    Object.keys(attrs).forEach(k => { e[k] = attrs[k]; });
    e.onload = () => ok();
    e.onerror = () => bad(new Error('加载失败'));
    (document.head || document.body).appendChild(e);
  });
}

async function termLoadLib(){
  if(window.Terminal && window.FitAddon) return;
  // xterm 运行时会插 <style>：带上页面 nonce，CSP 才放行
  const n = termNonce();
  if(n && !document.__termStyleNonce){
    const orig = document.createElement.bind(document);
    document.createElement = function(t, o){
      const e = orig(t, o);
      if(String(t).toLowerCase() === 'style') e.nonce = n;
      return e;
    };
    document.__termStyleNonce = true;
  }
  await termAsset('link', {rel: 'stylesheet', href: 'vendor/xterm.css'});
  await termAsset('script', {src: 'vendor/xterm.js'});
  await termAsset('script', {src: 'vendor/addon-fit.js'});
}

async function openTermAuth(id){
  termTarget = id || srvCur || 'local';
  $('#taTitle').textContent = '终端 · ' + srvName(termTarget);
  $('#taPw').value = '';
  $('#taCode').value = '';
  $('#taCodeRow').hidden = true;
  $('#taGo').disabled = false;
  openModal('termauth');
  try{
    const r = await fetch('login?q=totp');
    const d = await r.json();
    $('#taCodeRow').hidden = !d.totp;
  }catch(e){}
  setTimeout(() => { try{ $('#taPw').focus(); }catch(e){} }, 50);
}

async function termAuthGo(){
  const go = $('#taGo');
  if(go.disabled) return;
  const pw = $('#taPw').value;
  if(!pw) return toast('填口令', true);
  go.disabled = true;
  let d;
  try{ d = await postJSON('/api/term/ticket', {server: termTarget, password: pw, code: $('#taCode').value.trim()}, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  go.disabled = false;
  $('#taPw').value = '';
  $('#taCode').value = '';
  if(!d || d.error || !d.ticket) return toast((d && d.error) || '失败', true);
  closeModal('termauth');
  openTerm(d.ticket, d.name || srvName(termTarget));
}

// 票据不进 URL（会落进 nginx 访问日志 / 浏览器历史），放在 WebSocket 子协议里。
function termWSURL(cols, rows){
  const u = new URL('api/term/ws', location.href);
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
  u.hash = '';
  u.search = new URLSearchParams({cols: String(cols), rows: String(rows)}).toString();
  return u.toString();
}

function termProtocols(ticket){ return ['fanout-term', 't.' + ticket]; }

function termState(t){
  const el = $('#tvState');
  if(el) el.textContent = t || '';
}

// 服务端文本帧：{"t":"exit"|"idle"|"error","msg":"…"}
function termCtlMsg(raw){
  let c;
  try{ c = JSON.parse(raw); }catch(e){ return ''; }
  if(!c || typeof c !== 'object') return '';
  return {exit: '已退出', idle: '空闲超时', error: c.msg || '连接失败'}[c.t] || '';
}

async function openTerm(ticket, name){
  try{ await termLoadLib(); }catch(e){ return toast('终端组件加载失败', true); }
  termClose();
  $('#termView').hidden = false;
  document.body.classList.add('termopen');
  $('#tvName').textContent = name;
  termState('连接中');
  const small = window.innerWidth < 600;
  const term = new Terminal({cursorBlink: true, fontSize: small ? 12 : 14, scrollback: 5000,
    fontFamily: 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace', theme: {background: '#0b0e12'}});
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('#termBox'));
  try{ fit.fit(); }catch(e){}
  const ws = new WebSocket(termWSURL(term.cols, term.rows), termProtocols(ticket));
  ws.binaryType = 'arraybuffer';
  const enc = new TextEncoder();
  const s = termSess = {term, fit, ws, enc, closed: false};
  ws.onopen = () => { termState(''); term.focus(); };
  ws.onmessage = ev => {
    if(typeof ev.data === 'string'){
      const m = termCtlMsg(ev.data);
      if(m){ termState(m); if(m !== '已退出') toast(m, true); }
      return;
    }
    term.write(new Uint8Array(ev.data));
  };
  ws.onclose = () => {
    if(s.closed) return;
    s.closed = true;
    if(!$('#tvState').textContent || $('#tvState').textContent === '连接中') termState('已断开');
    term.write('\r\n\x1b[90m[已断开]\x1b[0m\r\n');
  };
  term.onData(d => { if(ws.readyState === 1) ws.send(enc.encode(d)); });
  term.onResize(sz => { if(ws.readyState === 1) ws.send(JSON.stringify({t: 'resize', cols: sz.cols, rows: sz.rows})); });
  s.onWin = () => { try{ fit.fit(); }catch(e){} };
  window.addEventListener('resize', s.onWin);
}

function termClose(){
  const s = termSess;
  termSess = null;
  if(s){
    s.closed = true;
    try{ s.ws.close(); }catch(e){}
    window.removeEventListener('resize', s.onWin);
    try{ s.term.dispose(); }catch(e){}
  }
  const v = $('#termView');
  if(v) v.hidden = true;
  document.body.classList.remove('termopen');
}

var TERM_KEYS = {esc: '\x1b', tab: '\t', ctrlc: '\x03', ctrld: '\x04', up: '\x1b[A', down: '\x1b[B', right: '\x1b[C', left: '\x1b[D'};

function termKey(k){
  const s = termSess;
  if(!s || s.ws.readyState !== 1 || !TERM_KEYS[k]) return;
  s.ws.send(s.enc.encode(TERM_KEYS[k]));
  s.term.focus();
}

// 终端只从 VPS 页各台卡片上的「终端」进入（顶部不再有终端按钮）。
function initTerm(){
  const go = $('#taGo');
  if(go) go.onclick = termAuthGo;
  const pw = $('#taPw'), code = $('#taCode');
  [pw, code].forEach(i => { if(i && i.addEventListener) i.addEventListener('keydown', e => { if(e.key === 'Enter') termAuthGo(); }); });
  const c = $('#tvClose');
  if(c) c.onclick = termClose;
}

// 点快捷键别把焦点从终端抢走（手机上会收起键盘）
if(typeof document !== 'undefined') document.addEventListener('mousedown', e => {
  const t = e.target && e.target.closest ? e.target.closest('[data-tk]') : null;
  if(t && e.preventDefault) e.preventDefault();
});

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  const k = t.closest('[data-tk]');
  if(k){ e.preventDefault && e.preventDefault(); termKey(k.dataset.tk); }
});
