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
// 续连：令牌同样只放子协议
function termResumeProtocols(tok){ return ['fanout-term', 'r.' + tok]; }

function termState(t){
  const el = $('#tvState');
  if(el) el.textContent = t || '';
}

function termCtl(raw){
  let c;
  try{ c = JSON.parse(raw); }catch(e){ return null; }
  return c && typeof c === 'object' ? c : null;
}

// 服务端文本帧：{"t":"exit"|"idle"|"error"|"gone"|"taken","msg":"…"}；sess / hb 不显示
function termCtlMsg(raw){
  const c = termCtl(raw);
  if(!c) return '';
  return {exit: '已退出', idle: '空闲超时', error: c.msg || '连接失败', gone: '已断开', taken: '已断开'}[c.t] || '';
}

// 断线重连：退避，切到后台就等回前台再连；超过次数算断开
var TERM_BACKOFF = [500, 1000, 2000, 4000, 8000, 15000];
var TERM_MAX_TRIES = 40;
var TERM_STALE = 60000; // 服务端 25 秒一次 hb，一分钟没动静就当连接已死
var TERM_SAVE = 'fanoutTerm';

function termStore(){
  try{ return typeof sessionStorage !== 'undefined' ? sessionStorage : null; }catch(e){ return null; }
}

function termSave(s){
  const st = termStore();
  if(st && s.token) try{ st.setItem(TERM_SAVE, JSON.stringify({server: s.server, name: s.name, token: s.token})); }catch(e){}
}

function termForget(){
  const st = termStore();
  if(st) try{ st.removeItem(TERM_SAVE); }catch(e){}
}

function termHidden(){ return typeof document !== 'undefined' && !!document.hidden; }

async function openTerm(ticket, name, resume){
  try{ await termLoadLib(); }catch(e){ return toast('终端组件加载失败', true); }
  termClose();
  $('#termView').hidden = false;
  document.body.classList.add('termopen');
  $('#tvName').textContent = name;
  const small = window.innerWidth < 600;
  const term = new Terminal({cursorBlink: true, fontSize: small ? 12 : 14, scrollback: 5000,
    fontFamily: 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace', theme: {background: '#0b0e12'}});
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('#termBox'));
  try{ fit.fit(); }catch(e){}
  const enc = new TextEncoder();
  const s = termSess = {term, fit, enc, ws: null, name, server: termTarget, token: (resume && resume.token) || '',
    closed: false, over: false, tries: 0, timer: 0, lastRx: Date.now()};
  // 刷新页面后接回：只试几次
  if(resume && resume.reload) s.tries = TERM_MAX_TRIES - 3;
  if(s.token) termSave(s);
  term.onData(d => { if(s.ws && s.ws.readyState === 1) s.ws.send(enc.encode(d)); });
  term.onResize(sz => { if(s.ws && s.ws.readyState === 1) s.ws.send(JSON.stringify({t: 'resize', cols: sz.cols, rows: sz.rows})); });
  s.onWin = () => { try{ fit.fit(); }catch(e){} };
  window.addEventListener('resize', s.onWin);
  s.tick = setInterval(termWake, 15000);
  if(s.token) termConnect(s, termResumeProtocols(s.token), true);
  else termConnect(s, termProtocols(ticket), false);
}

function termDrop(ws){
  if(!ws) return;
  ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
  try{ ws.close(); }catch(e){}
}

function termConnect(s, protos, resuming){
  termDrop(s.ws);
  s.ws = null;
  termState(resuming ? '重连中' : '连接中');
  let ws;
  try{ ws = new WebSocket(termWSURL(s.term.cols, s.term.rows), protos); }
  catch(e){ return termRetry(s); }
  ws.binaryType = 'arraybuffer';
  s.ws = ws;
  ws.onopen = () => {
    if(s.ws !== ws) return;
    s.tries = 0;
    s.lastRx = Date.now();
    termState('');
    // 续连：服务端先回放最近输出，清屏后照着重画
    if(resuming) try{ s.term.reset(); }catch(e){}
    try{ s.term.focus(); }catch(e){}
  };
  ws.onmessage = ev => {
    if(s.ws !== ws) return;
    s.lastRx = Date.now();
    if(typeof ev.data === 'string'){
      const c = termCtl(ev.data);
      if(c && c.t === 'sess' && c.id){ s.token = c.id; termSave(s); return; }
      const m = termCtlMsg(ev.data);
      if(m){
        s.over = true;
        termForget();
        termState(m);
        if(m !== '已退出' && m !== '已断开') toast(m, true);
      }
      return;
    }
    s.term.write(new Uint8Array(ev.data));
  };
  ws.onclose = () => {
    if(s.ws !== ws || s.closed) return;
    s.ws = null;
    if(s.over || !s.token) return termEnd(s);
    termRetry(s);
  };
}

function termEnd(s){
  s.over = true;
  clearTimeout(s.timer);
  termForget();
  const st = $('#tvState').textContent;
  if(!st || st === '连接中' || st === '重连中') termState('已断开');
  try{ s.term.write('\r\n\x1b[90m[已断开]\x1b[0m\r\n'); }catch(e){}
}

function termRetry(s){
  if(s.closed || s.over || termSess !== s) return;
  if(s.tries >= TERM_MAX_TRIES) return termEnd(s);
  termState('重连中');
  clearTimeout(s.timer);
  s.timer = 0;
  if(termHidden()) return; // 回到前台再连
  const d = TERM_BACKOFF[Math.min(s.tries, TERM_BACKOFF.length - 1)];
  s.tries++;
  s.timer = setTimeout(() => {
    s.timer = 0;
    if(termSess === s && !s.ws && !s.closed && !s.over) termConnect(s, termResumeProtocols(s.token), true);
  }, d);
}

// 回到前台 / 网络恢复 / 定时检查：连接没了或僵了就马上续连
function termWake(){
  const s = termSess;
  if(!s || s.closed || s.over || !s.token || termHidden()) return;
  if(s.ws && s.ws.readyState === 0) return;
  if(s.ws && s.ws.readyState === 1 && Date.now() - s.lastRx < TERM_STALE) return;
  if(!s.ws && s.timer) return; // 已在退避等待
  clearTimeout(s.timer);
  s.timer = 0;
  termConnect(s, termResumeProtocols(s.token), true);
}

function termOnVisible(){
  const s = termSess;
  if(!s || termHidden()) return;
  if(s.timer){ clearTimeout(s.timer); s.timer = 0; }
  termWake();
}

// 点关闭：真关，服务端杀掉整个会话；连接不在就另开一条去关
function termKill(tok){
  let ws;
  try{ ws = new WebSocket(termWSURL(80, 24), termResumeProtocols(tok)); }catch(e){ return; }
  ws.onopen = () => { try{ ws.send(JSON.stringify({t: 'close'})); }catch(e){} };
  ws.onmessage = ev => { if(typeof ev.data === 'string') try{ ws.close(); }catch(e){} };
  ws.onerror = () => {};
}

function termClose(){
  const s = termSess;
  termSess = null;
  if(s){
    s.closed = true;
    clearTimeout(s.timer);
    clearInterval(s.tick);
    if(s.token && !s.over){
      if(s.ws && s.ws.readyState === 1){
        try{ s.ws.send(JSON.stringify({t: 'close'})); }catch(e){}
      }else termKill(s.token);
    }
    termDrop(s.ws);
    s.ws = null;
    window.removeEventListener('resize', s.onWin);
    try{ s.term.dispose(); }catch(e){}
  }
  termForget();
  const v = $('#termView');
  if(v) v.hidden = true;
  document.body.classList.remove('termopen');
}

// 页面被系统回收后重新加载：接回原来的会话
function termResumeSaved(){
  const st = termStore();
  if(!st || termSess) return;
  let d = null;
  try{ d = JSON.parse(st.getItem(TERM_SAVE) || 'null'); }catch(e){}
  if(!d || !d.token) return;
  termTarget = d.server || 'local';
  openTerm('', d.name || srvName(termTarget), {token: d.token, reload: true});
}

var TERM_KEYS = {esc: '\x1b', tab: '\t', ctrlc: '\x03', ctrld: '\x04', up: '\x1b[A', down: '\x1b[B', right: '\x1b[C', left: '\x1b[D'};

function termKey(k){
  const s = termSess;
  if(!s || !s.ws || s.ws.readyState !== 1 || !TERM_KEYS[k]) return;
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
  if(!document.__termWake){
    document.__termWake = true;
    document.addEventListener('visibilitychange', termOnVisible);
    if(typeof window !== 'undefined' && window.addEventListener){
      window.addEventListener('online', termOnVisible);
      window.addEventListener('pageshow', termOnVisible);
    }
  }
  setTimeout(termResumeSaved, 0);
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
