/* 网页终端：重新输入口令（和两步验证码）或用通行密钥换一次性票据，再开 WebSocket。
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
  $('#taPk').hidden = true;
  $('#taPk').disabled = false;
  $('#taPkState').hidden = true;
  openModal('termauth');
  try{
    const r = await fetch('login?q=totp');
    const d = await r.json();
    $('#taCodeRow').hidden = !d.totp;
  }catch(e){}
  termPkInit();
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

// 通行密钥按钮：本域名下有通行密钥才亮；IP 访问时置灰并写「需用域名访问」
async function termPkInit(){
  let d;
  try{ const r = await fetch('api/settings/passkeys'); d = await r.json(); }catch(e){ return; }
  const keys = (d && d.keys) || [];
  if(!keys.length) return;
  const st = pkState() || (d.ok === false ? (d.error || '需用域名访问') : '');
  const mine = keys.some(k => k.rp_id === d.host);
  if(!st && !mine) return;
  $('#taPk').hidden = false;
  $('#taPk').disabled = !!st;
  $('#taPkState').textContent = st;
  $('#taPkState').hidden = !st;
}

async function termPasskeyGo(){
  const b = $('#taPk');
  if(b.disabled) return;
  b.disabled = true;
  let d;
  try{
    const cred = await pkTermAssert();
    d = await postJSON('/api/term/ticket', {server: termTarget, passkey: cred}, 'local');
  }catch(e){ d = {error: pkErrMsg(e)}; }
  b.disabled = false;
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
  termVVMax = 0;
  termFitView();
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
    closed: false, over: false, tries: 0, timer: 0, lastRx: Date.now(), mod: null, fitT: 0};
  // 刷新页面后接回：只试几次
  if(resume && resume.reload) s.tries = TERM_MAX_TRIES - 3;
  if(s.token) termSave(s);
  term.onData(d => termInput(s, d));
  termSyncMods();
  // 电脑上：鼠标选中即复制；Ctrl+Shift+C 复制选区（Ctrl+C 仍是中断）
  if(term.attachCustomKeyEventHandler) term.attachCustomKeyEventHandler(e => {
    if(e.ctrlKey && e.shiftKey && !e.altKey && (e.key === 'C' || e.key === 'c' || e.code === 'KeyC')){
      if(e.type === 'keydown'){ e.preventDefault && e.preventDefault(); termCopySel(s); }
      return false;
    }
    return true;
  });
  s.onUp = e => { if(e.pointerType === 'mouse' && e.button === 0 && termSelection(s)) termCopySel(s); };
  const box = $('#termBox');
  if(box && box.addEventListener) box.addEventListener('pointerup', s.onUp);
  term.onResize(sz => { if(s.ws && s.ws.readyState === 1) s.ws.send(JSON.stringify({t: 'resize', cols: sz.cols, rows: sz.rows})); });
  termWatchViewport(true);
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
    clearTimeout(s.fitT);
    termWatchViewport(false);
    const box = $('#termBox');
    if(box && box.removeEventListener && s.onUp) box.removeEventListener('pointerup', s.onUp);
    try{ s.term.dispose(); }catch(e){}
  }
  termForget();
  termCloseSheets();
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

/* ---- 终端下方快捷键栏（v1.7.6）----
   按键组合与默认顺序参考 CloudSSH（Apache-2.0，© TanXin / newbietan，
   https://github.com/newbietan/CloudSSH）的移动端快捷键栏，代码为本项目自写。
   Ctrl / Alt 是一次性锁定：按一下亮起，作用于下一个键（含软键盘输入），用完熄灭。 */
var TERM_BAR = [
  ['escape', 'k', 'Esc'], ['tab', 'k', 'Tab'], ['ctrl', 'm', 'Ctrl'], ['alt', 'm', 'Alt'],
  ['copy', 'a', '复制'], ['paste', 'a', '粘贴'], ['hide', 'a', '收起键盘'],
  ['left', 'k', '←'], ['up', 'k', '↑'], ['down', 'k', '↓'], ['right', 'k', '→'],
  ['home', 'k', 'Home'], ['end', 'k', 'End'], ['pgup', 'k', 'PgUp'], ['pgdn', 'k', 'PgDn'],
  ['/', 't', '/'], ['-', 't', '-'], ['_', 't', '_'], ['|', 't', '|'], ['~', 't', '~'],
];
var TERM_CURSOR = {up: 'A', down: 'B', right: 'C', left: 'D', home: 'H', end: 'F'};
var TERM_TILDE = {pgup: '5', pgdn: '6'};
var TERM_MODCODE = {ctrl: 5, alt: 3};

function termBarHTML(){
  return TERM_BAR.map(b => '<button type="button" data-tk="' + esc(b[0]) + '"' +
    (b[1] === 'm' ? ' aria-pressed="false"' : '') + '>' + esc(b[2]) + '</button>').join('');
}

// 功能键的转义序列：方向键 / Home / End 随 xterm 的 application cursor mode 变（vim、less 里要 \x1bO?）
function termKeySeq(k, appCursor, mod){
  const code = mod ? TERM_MODCODE[mod] : 0;
  if(k === 'escape') return mod === 'alt' ? '\x1b\x1b' : '\x1b';
  if(k === 'tab') return mod === 'alt' ? '\x1b\t' : '\t';
  if(TERM_TILDE[k]) return code ? '\x1b[' + TERM_TILDE[k] + ';' + code + '~' : '\x1b[' + TERM_TILDE[k] + '~';
  const f = TERM_CURSOR[k];
  if(!f) return '';
  if(code) return '\x1b[1;' + code + f;
  return (appCursor ? '\x1bO' : '\x1b[') + f;
}

// 把锁定的 Ctrl / Alt 套到一段输入上
function termApplyMod(d, mod){
  if(!mod || !d) return d;
  if(mod === 'alt') return '\x1b' + d;
  if(d.length !== 1) return d;
  if(d === ' ') return '\x00';
  if(d === '?') return '\x7f';
  let c = d.charCodeAt(0);
  if(c >= 97 && c <= 122) c -= 32;
  if(c >= 64 && c <= 95) return String.fromCharCode(c & 0x1f);
  return d;
}

// 焦点 / 鼠标上报不能被修饰键改写，也不消耗锁定
function termIsReport(d){
  return d === '\x1b[I' || d === '\x1b[O' || /^\x1b\[(<|M)/.test(d);
}

function termSend(s, d){
  if(!s || !d || !s.ws || s.ws.readyState !== 1) return false;
  s.ws.send(s.enc.encode(d));
  return true;
}

// 键盘 / 软键盘 / 粘贴进来的数据都走这里
function termInput(s, d){
  if(s.mod && !termIsReport(d)){
    d = termApplyMod(d, s.mod);
    termSetMod(s, null);
  }
  termSend(s, d);
}

function termSetMod(s, m){
  if(!s) return;
  s.mod = m || null;
  termSyncMods();
}

function termSyncMods(){
  const s = termSess, m = s ? s.mod : null;
  document.querySelectorAll('#termKeys [data-tk]').forEach(b => {
    const on = b.dataset.tk === m;
    b.classList.toggle('on', on);
    if(b.setAttribute) b.setAttribute('aria-pressed', String(on));
  });
}

function termAppCursor(term){
  try{ return !!(term.modes && term.modes.applicationCursorKeysMode); }catch(e){ return false; }
}

function termPress(k){
  const s = termSess;
  const b = TERM_BAR.find(x => x[0] === k);
  if(!s || !b) return;
  if(b[1] === 'm'){
    termSetMod(s, s.mod === k ? null : k);
    return;
  }
  if(b[1] === 'a'){
    if(k === 'copy') return termCopyAction();
    if(k === 'paste') return termPaste();
    if(k === 'hide') return termHideKbd();
    return;
  }
  const mod = s.mod;
  termSetMod(s, null);
  if(b[1] === 'k') termSend(s, termKeySeq(k, termAppCursor(s.term), mod));
  else termSend(s, termApplyMod(k, mod));
}

function termHideKbd(){
  const s = termSess;
  try{ if(s) s.term.blur(); }catch(e){}
  try{
    const a = document.activeElement;
    if(a && a.blur && a !== document.body) a.blur();
  }catch(e){}
}

/* ---- 复制 ----
   面板多半是 http://IP 打开的，navigator.clipboard 不存在，所以一定要有 execCommand 兜底。 */
function termCopyText(text){
  if(!text) return Promise.resolve(false);
  const legacy = () => {
    let ok = false;
    const prev = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;padding:0;border:0';
    document.body.appendChild(ta);
    try{
      ta.focus();
      ta.select && ta.select();
      ta.setSelectionRange && ta.setSelectionRange(0, text.length);
      ok = !!document.execCommand('copy');
    }catch(e){ ok = false; }
    try{ ta.remove(); }catch(e){}
    try{ if(prev && prev.focus && prev !== document.body) prev.focus(); }catch(e){}
    return ok;
  };
  const cb = typeof navigator !== 'undefined' ? navigator.clipboard : null;
  if(cb && cb.writeText && window.isSecureContext !== false){
    return cb.writeText(text).then(() => true, () => legacy());
  }
  return Promise.resolve(legacy());
}

// 最近的缓冲区转成纯文本（软换行的行接回去，末尾空行去掉）
function termBufferText(term, max){
  const b = term && term.buffer && term.buffer.active;
  if(!b) return '';
  const n = b.length, start = Math.max(0, n - (max || 3000));
  const rows = [];
  for(let i = start; i < n; i++){
    const l = b.getLine(i);
    if(l) rows.push(l);
  }
  const out = [];
  rows.forEach((l, i) => {
    const next = rows[i + 1];
    const t = l.translateToString(!(next && next.isWrapped));
    if(l.isWrapped && out.length) out[out.length - 1] += t;
    else out.push(t);
  });
  while(out.length && !out[out.length - 1].trim()) out.pop();
  return out.join('\n');
}

function termSelection(s){
  try{ return s && s.term.hasSelection && s.term.hasSelection() ? s.term.getSelection() : ''; }catch(e){ return ''; }
}

async function termCopySel(s){
  const t = termSelection(s);
  if(!t) return false;
  const ok = await termCopyText(t);
  toast(ok ? '已复制' : '复制失败', !ok);
  return ok;
}

// 复制键：有选区直接复制；没有选区（手机上很难在终端里选）就打开纯文本视图，长按选或全部复制
async function termCopyAction(){
  const s = termSess;
  if(!s) return;
  if(termSelection(s)){
    if(await termCopySel(s)) try{ s.term.clearSelection(); }catch(e){}
    return;
  }
  termOpenCopy();
}

function termOpenCopy(){
  const s = termSess;
  if(!s) return;
  termHideKbd();
  const ta = $('#tcText');
  ta.value = termBufferText(s.term);
  $('#termCopy').hidden = false;
  setTimeout(() => { try{ ta.scrollTop = ta.scrollHeight; }catch(e){} }, 0);
}

function termCloseCopy(){
  const c = $('#termCopy');
  if(c) c.hidden = true;
  const ta = $('#tcText');
  if(ta) ta.value = '';
}

async function termCopyAll(){
  const ok = await termCopyText($('#tcText').value);
  toast(ok ? '已复制' : '复制失败，请长按选中后复制', !ok);
  if(ok) termCloseCopy();
}

async function termCopyPicked(){
  const ta = $('#tcText');
  const a = ta.selectionStart || 0, b = ta.selectionEnd || 0;
  const t = b > a ? ta.value.slice(a, b) : '';
  if(!t) return toast('先长按选中文字', true);
  const ok = await termCopyText(t);
  toast(ok ? '已复制' : '复制失败，请用系统菜单复制', !ok);
  if(ok) termCloseCopy();
}

/* ---- 粘贴：读剪贴板；读不到（http 下没有剪贴板接口、或被拒）就弹输入框让人手动粘 ---- */
function termPasteText(text){
  const s = termSess;
  if(!s || !text) return false;
  termSetMod(s, null);
  try{ s.term.paste(text); }catch(e){ termSend(s, text); } // paste 会按需加 bracketed paste，再走 onData
  return true;
}

async function termPaste(){
  const s = termSess;
  if(!s) return;
  const cb = typeof navigator !== 'undefined' ? navigator.clipboard : null;
  if(cb && cb.readText){
    try{
      const t = await cb.readText();
      if(t){ termPasteText(t); return; }
    }catch(e){}
  }
  termOpenPaste();
}

function termOpenPaste(){
  $('#tpText').value = '';
  $('#termPaste').hidden = false;
  setTimeout(() => { try{ $('#tpText').focus(); }catch(e){} }, 30);
}

function termClosePaste(){
  const p = $('#termPaste');
  if(p) p.hidden = true;
  const ta = $('#tpText');
  if(ta) ta.value = '';
}

function termPasteSend(){
  const t = $('#tpText').value;
  termClosePaste();
  if(t) termPasteText(t);
  try{ termSess && termSess.term.focus(); }catch(e){}
}

function termCloseSheets(){ termCloseCopy(); termClosePaste(); }

/* ---- 软键盘弹出时：终端整体缩到可视区，快捷键栏贴在键盘正上方 ---- */
var termVVMax = 0;
function termFitView(){
  const v = $('#termView');
  if(!v || v.hidden || !v.style) return null;
  const vv = typeof window !== 'undefined' ? window.visualViewport : null;
  const h = Math.max(1, Math.round(vv ? vv.height : (window.innerHeight || 0)));
  const top = Math.max(0, Math.round(vv ? (vv.offsetTop || 0) : 0));
  if(!termVVMax || h > termVVMax) termVVMax = h;
  v.style.height = h + 'px';
  v.style.top = top + 'px';
  v.classList.toggle('kbd', termVVMax - h >= 120);
  return {h, top};
}

function termRefit(s){
  if(!s) return;
  clearTimeout(s.fitT);
  s.fitT = setTimeout(() => {
    s.fitT = 0;
    if(termSess === s) try{ s.fit.fit(); }catch(e){}
  }, 120);
}

function termOnViewport(){
  termFitView();
  termRefit(termSess);
}

function termOnRotate(){
  termVVMax = 0;
  termOnViewport();
}

function termWatchViewport(on){
  if(typeof window === 'undefined' || !window.addEventListener) return;
  const f = on ? 'addEventListener' : 'removeEventListener';
  window[f]('resize', termOnViewport);
  window[f]('orientationchange', termOnRotate);
  const vv = window.visualViewport;
  if(vv && vv[f]){
    vv[f]('resize', termOnViewport);
    vv[f]('scroll', termOnViewport);
  }
}

// 终端只从 VPS 页各台卡片上的「终端」进入（顶部不再有终端按钮）。
function initTerm(){
  const go = $('#taGo');
  if(go) go.onclick = termAuthGo;
  const pk = $('#taPk');
  if(pk) pk.onclick = termPasskeyGo;
  const pw = $('#taPw'), code = $('#taCode');
  [pw, code].forEach(i => { if(i && i.addEventListener) i.addEventListener('keydown', e => { if(e.key === 'Enter') termAuthGo(); }); });
  const c = $('#tvClose');
  if(c) c.onclick = termClose;
  const keys = $('#termKeys');
  if(keys) keys.innerHTML = termBarHTML();
  [['#tcAll', termCopyAll], ['#tcSel', termCopyPicked], ['#tcClose', termCloseCopy],
    ['#tpSend', termPasteSend], ['#tpClose', termClosePaste]].forEach(x => { const b = $(x[0]); if(b) b.onclick = x[1]; });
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

// 点快捷键别把焦点从终端抢走（手机上会收起键盘）；复制要用的点击手势仍在 click 里
if(typeof document !== 'undefined') document.addEventListener('mousedown', e => {
  const t = e.target && e.target.closest ? e.target.closest('[data-tk]') : null;
  if(t && e.preventDefault) e.preventDefault();
});

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  const k = t.closest('[data-tk]');
  if(k){ e.preventDefault && e.preventDefault(); termPress(k.dataset.tk); }
});
