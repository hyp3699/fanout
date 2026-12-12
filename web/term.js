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
  termLockPage(true);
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
    closed: false, over: false, tries: 0, timer: 0, lastRx: Date.now(), mod: null, fitT: 0,
    touch: null, fling: null, flingRaf: 0, vvDirty: false, swallow: null,
    composing: false, compSeq: 0, compEndT: 0, keySeq: 0};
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
  termTouchBind(s, box, true);
  termImeBind(s, true);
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
  // 续连时服务端先升级再找会话 / 连子机：握手成功不算连上，收到第一帧才清零退避、清屏（v1.7.13）
  let fresh = true;
  ws.onopen = () => {
    if(s.ws !== ws) return;
    s.lastRx = Date.now();
    if(!resuming){ s.tries = 0; termState(''); }
    try{ s.term.focus(); }catch(e){}
  };
  ws.onmessage = ev => {
    if(s.ws !== ws) return;
    s.lastRx = Date.now();
    const c0 = typeof ev.data === 'string' ? termCtl(ev.data) : null;
    if(fresh && !(c0 && termCtlMsg(ev.data))){
      fresh = false;
      s.tries = 0;
      termState('');
      // 续连：服务端先回放最近输出，清屏后照着重画
      if(resuming) try{ s.term.reset(); }catch(e){}
    }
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
    termTouchBind(s, box, false);
    termImeBind(s, false);
    termFlingStop(s);
    try{ s.term.dispose(); }catch(e){}
  }
  termForget();
  termCloseSheets();
  const v = $('#termView');
  if(v) v.hidden = true;
  termLockPage(false);
}

// 终端打开时锁住后面的页面：html / body 都不滚，回到原来的滚动位置
var termPageY = 0;
function termLockPage(on){
  const b = document.body, h = document.documentElement;
  if(on){
    if(!b.classList.contains('termopen')) termPageY = (typeof window !== 'undefined' && window.scrollY) || 0;
    b.classList.add('termopen');
    if(h && h.classList) h.classList.add('termopen');
  }else{
    const was = b.classList.contains('termopen');
    b.classList.remove('termopen');
    if(h && h.classList) h.classList.remove('termopen');
    if(was && termPageY && typeof window !== 'undefined' && window.scrollTo) try{ window.scrollTo(0, termPageY); }catch(e){}
  }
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
  if(d === '/') return '\x1f'; // 同 xterm：Ctrl+/ = ^_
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

// 键盘 / 软键盘 / 粘贴进来的数据都走这里（term.onData → WebSocket 前的唯一出口）
// Ctrl / Alt 锁定只作用于「一个字符」：软键盘提交的一整段词、焦点 / 鼠标上报都不吃掉锁定（v1.7.8）。
// v1.7.14：锁定被一个字用掉后（不管这个字先从 beforeinput 还是 onData 到），记下「被吃掉的字」：
//   · 这一下按键的重影（xterm 的 keydown(229) 比对、input 事件、compositionend 定稿、输入法再提交…）
//     在 300ms 内从哪条路、以什么顺序到都去掉，不只丢一次；
//   · 这个字是在一段组字里打的：认这段组字本身（不限时）——组字没结束前接着打的字会和它连成
//     "cls" 一起定稿，只去掉打头的 c；中文输入法定稿成汉字则原样发；
//   · 组字中绝不改 textarea 的值（安卓 Chrome 上改值会让输入法把组字里的字再提交一遍，
//     v1.7.9 多出来的 c 就是这么来的），等这段组字结束、xterm 读完再清空。
var TERM_EAT_MS = 300;
function termEatSame(a, b){
  return typeof a === 'string' && typeof b === 'string' && a.length > 0 && b.length > 0 &&
    a.charAt(0).toLowerCase() === b.charAt(0).toLowerCase();
}
// fromData：字是从 onData 到的——刚结束的组字定稿交出的，也算那段组字的
function termEatArm(s, d, composing, fromData){
  const now = Date.now();
  const justEnded = !!fromData && !composing && s.compEndT && now - s.compEndT <= TERM_EAT_MS;
  s.swallow = {d, t: now, sess: (composing || justEnded) ? (s.compSeq || 0) : 0, endT: justEnded ? s.compEndT : 0};
}
// 被吃掉的字还要不要拦：它那段组字还没结束（或刚结束、xterm 还在定稿），或者离它不到 300ms
function termEatLive(s, w, now){
  if(w.sess && w.sess === s.compSeq && (s.composing || (w.endT && now - w.endT <= TERM_EAT_MS))) return true;
  return now - w.t <= TERM_EAT_MS;
}
function termEatInSess(s, w){
  return !!(w.sess && w.sess === s.compSeq);
}
function termInput(s, d){
  if(typeof d !== 'string' || !d) return;
  const w = s.swallow;
  if(w && !termIsReport(d)){
    const now = Date.now();
    if(!termEatLive(s, w, now)) s.swallow = null;
    else{
      const inSess = termEatInSess(s, w);
      if(termEatSame(d, w.d)){
        // 组字结束时可能连着后面的字一起交出来（"c" + "ls"）：只去掉打头那个
        d = d.slice(1);
        if(inSess){ w.sess = 0; w.t = now; } // 这段组字交过了；之后 300ms 内别的路来的重影照样去掉
      }else if(inSess && !s.composing){
        w.sess = 0; // 这段组字定稿成了别的（如汉字）：原样发，不再按组字认
      }
      if(!d) return;
    }
  }
  if(s.mod && termModApplies(d)){
    const mod = s.mod;
    termSetMod(s, null);
    termEatArm(s, d, !!s.composing, true);
    termSend(s, termApplyMod(d, mod));
    if(!s.composing) termImeClear(s);
    return;
  }
  termSend(s, d);
}

function termModApplies(d){
  return typeof d === 'string' && d.length === 1 && !termIsReport(d);
}

/* 安卓输入法常走 composition / input（keydown 是 229），字可能迟迟不进 onData。
   锁定 Ctrl / Alt 时在 xterm 的隐藏 textarea 上先看 beforeinput：单个字直接换成控制码发出、
   消耗锁定、能取消就取消；同一个字之后再从 xterm 吐出来，由 termInput 按上面的规则去掉。 */
function termImeBeforeInput(s, e){
  if(!s || !e) return false;
  const t = e.inputType || '';
  if(t !== 'insertText' && t !== 'insertCompositionText') return false;
  const d = e.data;
  const composing = !!s.composing || t === 'insertCompositionText';
  if(!s.mod){
    // 锁定已被这一下用掉（字先从 onData 到了），输入法又提交同一个字：能取消就取消
    const w = s.swallow;
    if(w && t === 'insertText' && typeof d === 'string' && d.length === 1 && termEatSame(d, w.d) && termEatLive(s, w, Date.now())){
      if(e.cancelable && e.preventDefault) e.preventDefault();
      return true;
    }
    return false;
  }
  if(!termModApplies(d)) return false;
  const mod = s.mod;
  termSetMod(s, null);
  if(t === 'insertCompositionText' && !s.composing){ s.composing = true; s.compSeq = (s.compSeq || 0) + 1; } // 没收到 compositionstart 也按组字认
  termEatArm(s, d, composing, false);
  termSend(s, termApplyMod(d, mod));
  if(e.cancelable && e.preventDefault) e.preventDefault();
  if(!composing) termImeClear(s);
  return true;
}

// 清空 xterm 的隐藏 textarea，免得被吃掉的字留在里面被输入法当上下文再组字 / 再提交。
// 只在没有组字时清；xterm 在 keydown(229) 时记下旧值、setTimeout(0) 后比对发差值，
// 中间插进新的按键就不清（否则旧值比新值长会被当成退格发出去）。
function termImeClear(s){
  const k = s.keySeq || 0;
  setTimeout(() => {
    if(termSess !== s || s.composing || (s.keySeq || 0) !== k) return;
    let ta = null;
    try{ ta = s.term.textarea; }catch(e){}
    if(ta && ta.value) try{ ta.value = ''; }catch(e){}
  }, 0);
}

function termImeCompStart(s){
  s.composing = true;
  s.compSeq = (s.compSeq || 0) + 1;
}
function termImeCompUpdate(s, e){
  // xterm 的组字浮层会显示整段组字（"cl"）：被吃掉的 c 已经发成 ^C，不再显示它
  const w = s.swallow;
  if(!w || !termEatInSess(s, w) || !e || !termEatSame(e.data, w.d)) return;
  let v = null;
  try{ v = s.term.element.querySelector('.composition-view'); }catch(x){}
  if(v) v.textContent = String(e.data).slice(1);
}
function termImeCompEnd(s){
  const now = Date.now();
  s.composing = false;
  s.compEndT = now;
  const w = s.swallow;
  if(w && termEatInSess(s, w)){
    w.endT = now;
    // 等 xterm 的定稿（setTimeout 0）读完 textarea 再清
    setTimeout(() => termImeClear(s), 0);
  }
}

function termImeBind(s, on){
  let ta = null;
  try{ ta = s.term.textarea; }catch(e){}
  if(!ta || !ta.addEventListener) return;
  if(on){
    s.onBI = e => termImeBeforeInput(s, e);
    s.onKD = () => { s.keySeq = (s.keySeq || 0) + 1; };
    s.onCS = () => termImeCompStart(s);
    s.onCU = e => termImeCompUpdate(s, e);
    s.onCE = () => termImeCompEnd(s);
    ta.addEventListener('beforeinput', s.onBI, true);
    ta.addEventListener('keydown', s.onKD, true);
    ta.addEventListener('compositionstart', s.onCS, true);
    ta.addEventListener('compositionupdate', s.onCU); // 冒泡阶段：在 xterm 自己的处理之后
    ta.addEventListener('compositionend', s.onCE, true);
    // 收起键盘（textarea 失焦）后系统可能先缩 / 后放 visualViewport：稍后再量一次
    s.onBlur = () => termViewportLater();
    ta.addEventListener('blur', s.onBlur);
  }else if(s.onBI && ta.removeEventListener){
    ta.removeEventListener('beforeinput', s.onBI, true);
    if(s.onKD) ta.removeEventListener('keydown', s.onKD, true);
    if(s.onCS) ta.removeEventListener('compositionstart', s.onCS, true);
    if(s.onCU) ta.removeEventListener('compositionupdate', s.onCU);
    if(s.onCE) ta.removeEventListener('compositionend', s.onCE, true);
    if(s.onBlur) ta.removeEventListener('blur', s.onBlur);
  }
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

// 一次点按只算一次：pointerdown 记下这一下，同一下里多来的 click（触摸 + 兼容鼠标事件）丢掉
var termBarArm = null;
function termBarDown(k){ termBarArm = {k, used: false}; }
function termBarClick(k){
  const a = termBarArm;
  if(a && a.k === k){
    if(a.used) return false;
    a.used = true;
  }else termBarArm = null;
  termPress(k);
  return true;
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

function termPasteCancel(){
  termClosePaste();
  try{ termSess && termSess.term.focus(); }catch(e){}
}

function termCloseSheets(){ termCloseCopy(); termClosePaste(); }

/* ---- 软键盘弹出时：终端整体缩到可视区，快捷键栏贴在键盘正上方 ---- */
/* v1.7.9：没键盘时不写死像素高度，清掉内联样式交给 CSS（position:fixed; inset:0; 100dvh）铺满整屏；
   只有键盘弹出（可视区比全高矮 120px 以上）才按 visualViewport 缩高、跟随 offsetTop。
   以前一直写像素，收键盘的事件被推迟 / 漏掉时就卡在键盘高度，下面露出面板页面。 */
var termVVMax = 0;
var TERM_KBD_MIN = 120;
function termFitView(){
  const v = $('#termView');
  if(!v || v.hidden || !v.style) return null;
  const vv = typeof window !== 'undefined' ? window.visualViewport : null;
  const ih = Math.round((typeof window !== 'undefined' && window.innerHeight) || 0);
  const h = Math.max(1, Math.round(vv ? vv.height : ih));
  const top = Math.max(0, Math.round(vv ? (vv.offsetTop || 0) : 0));
  if(!termVVMax || h > termVVMax) termVVMax = h;
  const full = Math.max(termVVMax, ih);
  const kbd = !!vv && full - h >= TERM_KBD_MIN;
  if(kbd){
    v.style.height = h + 'px';
    v.style.top = top + 'px';
    v.style.bottom = 'auto';
  }else{
    v.style.height = '';
    v.style.top = '';
    v.style.bottom = '';
  }
  v.classList.toggle('kbd', kbd);
  return {h, top, kbd};
}

// 收键盘时安卓常先发 resize、过一会儿 visualViewport 才稳定：补量两次
function termViewportLater(){
  [80, 400].forEach(ms => setTimeout(() => { if(termSess) termOnViewport(); }, ms));
}

// 行列真的变了才 fit；手指正在滑 / 惯性中先不动，结束后补一次
function termRefit(s){
  if(!s) return;
  clearTimeout(s.fitT);
  s.fitT = setTimeout(() => {
    s.fitT = 0;
    if(termSess !== s) return;
    if(termTouchBusy(s)){ s.vvDirty = true; return; }
    try{
      const p = s.fit.proposeDimensions ? s.fit.proposeDimensions() : null;
      if(p && p.cols === s.term.cols && p.rows === s.term.rows) return;
      s.fit.fit();
    }catch(e){}
  }, 120);
}

function termOnViewport(){
  const s = termSess;
  if(s && termTouchBusy(s)){ s.vvDirty = true; return; }
  termFitView();
  termRefit(s);
}

function termOnWinResize(){
  termOnViewport();
  termViewportLater();
}

function termOnRotate(){
  termVVMax = 0;
  termOnViewport();
}

function termWatchViewport(on){
  if(typeof window === 'undefined' || !window.addEventListener) return;
  const f = on ? 'addEventListener' : 'removeEventListener';
  window[f]('resize', termOnWinResize);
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
    ['#tpSend', termPasteSend], ['#tpClose', termPasteCancel]].forEach(x => { const b = $(x[0]); if(b) b.onclick = x[1]; });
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
function termBarTarget(e){
  return e && e.target && e.target.closest ? e.target.closest('[data-tk]') : null;
}
if(typeof document !== 'undefined') document.addEventListener('pointerdown', e => {
  const t = termBarTarget(e);
  if(!t) return;
  if(e.preventDefault) e.preventDefault(); // 不抢焦点，输入法不收
  termBarDown(t.dataset.tk);
});
if(typeof document !== 'undefined') document.addEventListener('mousedown', e => {
  if(termBarTarget(e) && e.preventDefault) e.preventDefault();
});

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  const k = t.closest('[data-tk]');
  if(k){ e.preventDefault && e.preventDefault(); termBarClick(k.dataset.tk); }
});

/* ---- 手机上滑动终端翻页（v1.7.8）----
   xterm 自带的触摸滚动把每次 touchmove 的几像素加到 viewport.scrollTop，再按行四舍五入，
   光标闪烁 / 输出一刷新又被拉回整行，慢慢滑几乎不动，也没有惯性；没被它处理的 touchmove
   还会让浏览器去拖整页（软键盘弹出时触发 visualViewport scroll → 重排、重 fit）。
   这里自己接管：手指 1:1 跟随（按真实行高换算、小数留着累加），松手按速度惯性衰减。 */
var TERM_TAP_SLOP = 10;      // px：超过才算滑动，否则是点按（点按照旧聚焦 / 弹键盘）
var TERM_VEL_WINDOW = 100;   // ms：松手速度取最后这段
var TERM_FLING_MIN = 0.3;    // px/ms：低于这个不惯性
var TERM_FLING_MAX = 8;      // px/ms
var TERM_FLING_STOP = 0.02;  // px/ms：惯性降到这个就停
var TERM_FLING_DECAY = 0.95; // 每 16ms 速度剩下的比例

function termCellHeight(term){
  try{
    const h = term._core._renderService.dimensions.css.cell.height;
    if(h > 0) return h;
  }catch(e){}
  try{
    const r = term.element && term.element.querySelector && term.element.querySelector('.xterm-rows');
    if(r && r.offsetHeight > 0 && term.rows > 0) return r.offsetHeight / term.rows;
  }catch(e){}
  const fs = (term && term.options && term.options.fontSize) || 14;
  return Math.max(1, fs * 1.2);
}

// 像素 → 整行，余下的小数留给下一次。px > 0 = 手指往上推 = 看更新的内容
function termTouchLines(acc, px, cellH){
  const a = (acc || 0) + px;
  const h = cellH > 0 ? cellH : 1;
  const n = Math.trunc(a / h);
  return {lines: n, acc: a - n * h};
}

// 松手速度（px/ms，正 = 往上推）：只看最后 TERM_VEL_WINDOW 内的样本；停住再松手就是 0
function termTouchVelocity(samples, now){
  if(!samples || samples.length < 2) return 0;
  const last = samples[samples.length - 1];
  if(now - last.t > TERM_VEL_WINDOW) return 0;
  let first = last;
  for(let i = samples.length - 1; i >= 0; i--){
    if(last.t - samples[i].t > TERM_VEL_WINDOW) break;
    first = samples[i];
  }
  const dt = last.t - first.t;
  if(dt <= 0) return 0;
  const v = (first.y - last.y) / dt;
  return Math.max(-TERM_FLING_MAX, Math.min(TERM_FLING_MAX, v));
}

function termFlingDecay(v, dt){ return v * Math.pow(TERM_FLING_DECAY, dt / 16); }

// 鼠标模式（htop / 开了 mouse 的 vim、tmux）→ 发滚轮；备用屏没鼠标 → 不管；其余滚回滚缓冲
function termScrollMode(term){
  try{ if(term.modes && term.modes.mouseTrackingMode && term.modes.mouseTrackingMode !== 'none') return 'mouse'; }catch(e){}
  try{ if(term.buffer.active.type === 'alternate') return 'none'; }catch(e){}
  return 'buffer';
}

// 滚 n 行；返回是否真的动了（到顶 / 到底就停惯性）
function termScrollBy(s, n, pt){
  if(!n) return true;
  const term = s.term;
  const mode = termScrollMode(term);
  if(mode === 'buffer'){
    let before = null;
    try{ before = term.buffer.active.viewportY; }catch(e){}
    try{ term.scrollLines(n); }catch(e){ return false; }
    let after = null;
    try{ after = term.buffer.active.viewportY; }catch(e){}
    return before === null || after === null || before !== after;
  }
  if(mode === 'mouse'){
    const tgt = (term.element && term.element.querySelector && term.element.querySelector('.xterm-screen')) || term.element;
    if(!tgt || !tgt.dispatchEvent || typeof WheelEvent === 'undefined') return false;
    const p = pt || s.touchPt || {x: 0, y: 0};
    for(let i = 0; i < Math.abs(n); i++){
      try{
        tgt.dispatchEvent(new WheelEvent('wheel', {deltaY: n > 0 ? 1 : -1, deltaMode: 1,
          clientX: p.x, clientY: p.y, bubbles: true, cancelable: true}));
      }catch(e){ return false; }
    }
    return true;
  }
  return false;
}

// 手指按着 / 惯性中算忙；但一个手势 3 秒没任何触摸事件（touchend 丢了）就当已结束，别永远卡住重排
var TERM_TOUCH_STALE = 3000;
function termTouchBusy(s){
  if(!s) return false;
  if(s.touch && termNow() - (s.touch.last || 0) > TERM_TOUCH_STALE) termTouchDrop(s);
  return !!(s.touch || s.fling);
}

function termTouchDrop(s){
  termTouchUntarget(s);
  s.touch = null;
}

function termTouchFind(list, id){
  if(!list) return null;
  for(let i = 0; i < list.length; i++) if(list[i].identifier === id) return list[i];
  return null;
}

function termNow(){ return (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now(); }

function termFlingStop(s){
  if(!s || !s.fling) return;
  try{ if(s.flingRaf) cancelAnimationFrame(s.flingRaf); }catch(e){}
  s.fling = null;
  s.flingRaf = 0;
  termTouchIdle(s);
}

// 手势全部结束：补做期间被推迟的 visualViewport 调整
function termTouchIdle(s){
  if(termTouchBusy(s) || !s.vvDirty) return;
  s.vvDirty = false;
  if(termSess === s) termOnViewport();
}

function termTouchStart(s, e){
  const hadFling = !!s.fling;
  termFlingStop(s);
  if(!e.touches || e.touches.length !== 1){ termTouchDrop(s); return; }
  const t = e.touches[0];
  const now = termNow();
  termTouchUntarget(s);
  s.touch = {id: t.identifier, y0: t.clientY, x0: t.clientX, y: t.clientY, acc: 0, moved: false,
    stopped: hadFling, samples: [{y: t.clientY, t: now}], cell: termCellHeight(s.term), last: now};
  s.touchPt = {x: t.clientX, y: t.clientY};
  if(e.stopPropagation) e.stopPropagation(); // 不让 xterm 自己的触摸滚动再滚一遍
  termTouchTarget(s, e.target);
}

/* v1.7.9 关键修复：手指按在有字的地方，触摸目标是 .xterm-rows 里的 <span>。xterm 的 DOM 渲染器
   每滚一行 / 光标一闪就 row.replaceChildren() 换掉这些 span，按住的那个 span 脱离文档后，
   后续 touchmove / touchend 只派发给这个游离节点，再也到不了 #termBox（捕获阶段也到不了），
   于是只滚第一下；touchend 丢了 s.touch 还一直挂着，visualViewport 调整被永远推迟（键盘收起后
   终端停在键盘高度）。所以 touchstart 时把 move / end 也直接挂到触摸目标本身上。 */
function termTouchTarget(s, el){
  if(!el || !el.addEventListener || el === s.touchBox) return;
  s.touchEl = el;
  el.addEventListener('touchmove', s.onTM, {passive: false});
  el.addEventListener('touchend', s.onTE, {passive: false});
  el.addEventListener('touchcancel', s.onTE, {passive: false});
}

function termTouchUntarget(s){
  const el = s.touchEl;
  s.touchEl = null;
  if(!el || !el.removeEventListener) return;
  el.removeEventListener('touchmove', s.onTM);
  el.removeEventListener('touchend', s.onTE);
  el.removeEventListener('touchcancel', s.onTE);
}

// 同一个事件经 #termBox 捕获和目标本身各来一次时只算一次
function termTouchSeen(s, e){
  if(!e || typeof e !== 'object') return false;
  if(s.lastTouchEv === e) return true;
  s.lastTouchEv = e;
  return false;
}

function termTouchMove(s, e){
  const g = s.touch;
  if(!g) return;
  if(termTouchSeen(s, e)) return;
  g.last = termNow();
  const t = termTouchFind(e.touches, g.id) || termTouchFind(e.changedTouches, g.id);
  if(e.stopPropagation) e.stopPropagation();
  if(e.cancelable && e.preventDefault) e.preventDefault(); // 页面不跟着动
  if(!t) return;
  if(!g.moved && Math.abs(t.clientY - g.y0) < TERM_TAP_SLOP && Math.abs(t.clientX - g.x0) < TERM_TAP_SLOP) return;
  g.moved = true;
  const now = termNow();
  const r = termTouchLines(g.acc, g.y - t.clientY, g.cell);
  g.acc = r.acc;
  g.y = t.clientY;
  g.samples.push({y: t.clientY, t: now});
  if(g.samples.length > 20) g.samples.shift();
  s.touchPt = {x: t.clientX, y: t.clientY};
  if(r.lines) termScrollBy(s, r.lines);
}

function termTouchEnd(s, e){
  const g = s.touch;
  if(!g) return;
  if(termTouchSeen(s, e)) return;
  if(e.stopPropagation) e.stopPropagation();
  if(e.touches && termTouchFind(e.touches, g.id)){ g.last = termNow(); return; } // 还有这根手指
  termTouchUntarget(s);
  s.touch = null;
  // 滑过 / 只是按停惯性：别再合成点击（不弹键盘）
  if((g.moved || g.stopped) && e.cancelable && e.preventDefault) e.preventDefault();
  const v = g.moved && e.type !== 'touchcancel' ? termTouchVelocity(g.samples, termNow()) : 0;
  if(Math.abs(v) >= TERM_FLING_MIN) termFlingStart(s, v, g.acc, g.cell);
  else termTouchIdle(s);
}

function termFlingStart(s, v, acc, cell){
  if(typeof requestAnimationFrame === 'undefined') return termTouchIdle(s);
  let last = termNow();
  const st = {v, acc: acc || 0};
  s.fling = st;
  const step = () => {
    s.flingRaf = 0;
    if(termSess !== s || s.fling !== st) return;
    const now = termNow();
    const dt = Math.min(64, Math.max(1, now - last));
    last = now;
    const r = termTouchLines(st.acc, st.v * dt, cell);
    st.acc = r.acc;
    st.v = termFlingDecay(st.v, dt);
    const moved = r.lines ? termScrollBy(s, r.lines) : true;
    if(!moved || Math.abs(st.v) < TERM_FLING_STOP){ s.fling = null; return termTouchIdle(s); }
    s.flingRaf = requestAnimationFrame(step);
  };
  s.flingRaf = requestAnimationFrame(step);
}

// 只在触摸设备上接管（鼠标 / 触控板滚轮照旧走 xterm）
function termTouchBind(s, box, on){
  if(!box || !box.addEventListener) return;
  if(on){
    s.touchBox = box;
    s.onTS = e => termTouchStart(s, e);
    s.onTM = e => termTouchMove(s, e);
    s.onTE = e => termTouchEnd(s, e);
    box.addEventListener('touchstart', s.onTS, {capture: true, passive: true});
    box.addEventListener('touchmove', s.onTM, {capture: true, passive: false});
    box.addEventListener('touchend', s.onTE, {capture: true, passive: false});
    box.addEventListener('touchcancel', s.onTE, {capture: true, passive: false});
  }else if(s.onTS && box.removeEventListener){
    box.removeEventListener('touchstart', s.onTS, {capture: true});
    box.removeEventListener('touchmove', s.onTM, {capture: true});
    box.removeEventListener('touchend', s.onTE, {capture: true});
    box.removeEventListener('touchcancel', s.onTE, {capture: true});
    termTouchUntarget(s);
    s.touch = null;
  }
}
