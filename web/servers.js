/* 多 VPS：顶部切换器、VPS 管理弹窗、添加入站时多选 VPS。
   依赖 app.js 的 $ / api / esc / toast / srvCur / srvOpts / openModal，
   admin.js 的 postJSON / confirmBox / promptBox / loadPane / curTab。 */

var srvList = [{id: 'local', name: '本机', online: true}];

function srvName(id){
  const s = srvList.find(x => x.id === id);
  return s ? s.name : id;
}

function fmtUptime(sec){
  sec = Number(sec) || 0;
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if(d) return d + '天' + h + '时';
  if(h) return h + '时' + m + '分';
  return m + '分';
}

function srvInfoLine(s){
  const i = s.info;
  if(!s.online) return '<span class="bad">' + esc(s.error || '离线') + '</span>';
  if(!i) return '<span class="dim">检测中</span>';
  return esc(i.hostname || '') + ' · fanout ' + esc(i.version || '?')
    + ' · sing-box ' + (i.singbox_running ? '<span class="ok">运行</span>' : '<span class="bad">停止</span>')
    + (i.singbox_version ? ' ' + esc(i.singbox_version) : '')
    + ' · CPU ' + esc(i.cpu) + '% · 内存 ' + esc(i.mem) + '% · ' + esc(fmtUptime(i.uptime))
    + (i.terminal === false ? ' · 终端关' : '');
}

function srvRowHTML(s){
  const local = s.id === 'local';
  const termOn = !!(s.info && s.info.terminal);
  const termBtn = s.online && termOn ? '<button data-term="' + esc(s.id) + '">终端</button>' : '';
  const acts = local
    ? '<div class="acts">' + termBtn + '<button data-termlocal="' + (termOn ? '0' : '1') + '">' + (termOn ? '关闭终端' : '开启终端') + '</button></div>'
    : '<div class="acts">' + termBtn
    + '<button data-srvren="' + esc(s.id) + '">改名</button>'
    + '<button data-srvtest="' + esc(s.id) + '">测试</button>'
    + '<button class="danger" data-srvdel="' + esc(s.id) + '">删除</button></div>';
  return '<div class="card srvrow' + (s.id === srvCur ? ' cur' : '') + '">'
    + '<div class="srvtop"><span class="dot' + (s.online ? ' up' : '') + '"></span>'
    + '<strong>' + esc(s.name) + '</strong>'
    + (s.host ? '<span class="dim">' + esc(s.host) + '</span>' : '')
    + '<span class="spacer"></span><span class="' + (s.online ? 'ok' : 'bad') + '">' + (s.online ? '在线' : '离线') + '</span></div>'
    + '<div class="srvinfo">' + srvInfoLine(s) + '</div>' + acts + '</div>';
}

function renderSrvBox(){
  const el = $('#srvList');
  if(el) el.innerHTML = srvList.map(srvRowHTML).join('');
}

function renderSrvSwitch(){
  const wrap = $('#srvSelWrap'), sel = $('#srvSel');
  if(!wrap || !sel) return;
  wrap.hidden = srvList.length <= 1;
  sel.innerHTML = srvList.map(s => '<option value="' + esc(s.id) + '"' + (s.id === srvCur ? ' selected' : '') + '>'
    + esc(s.name) + (s.online ? '' : '（离线）') + '</option>').join('');
  sel.value = srvCur;
  if(typeof dselSync === 'function') dselSync(sel);
}

async function loadServers(){
  let d;
  try{ d = await api('/api/servers'); }catch(e){ return; }
  if(!d || !Array.isArray(d.servers)) return;
  srvList = d.servers;
  // 选中的 VPS 已被删掉：回到本机
  if(!srvList.some(s => s.id === srvCur)) srvSwitch('local');
  renderSrvSwitch();
  renderSrvBox();
}

function srvSwitch(id){
  if(id === srvCur) return;
  srvCur = id || 'local';
  try{ localStorage.setItem('fanout-server', srvCur); }catch(e){}
  renderSrvSwitch();
  renderSrvBox();
  if(typeof poll === 'function') poll();
  if(typeof loadPane === 'function' && typeof curTab !== 'undefined') loadPane(curTab);
}

function openSrvBox(){
  renderSrvBox();
  openModal('srvbox');
  loadServers();
}

async function srvAdd(){
  const conn = ($('#srvConn').value || '').trim();
  const name = ($('#srvName').value || '').trim();
  if(!conn) return toast('填连接串', true);
  const btn = $('#srvAdd');
  btn.disabled = true;
  const d = await postJSON('/api/servers/add', {conn, name});
  btn.disabled = false;
  if(d.error) return toast(d.error, true);
  $('#srvConn').value = ''; $('#srvName').value = '';
  toast('已添加 ' + (d.name || ''));
  await loadServers();
}

async function srvRename(id){
  const v = await promptBox('新名称', srvName(id));
  if(v === null || !String(v).trim()) return;
  const d = await postJSON('/api/servers/rename', {id, name: String(v).trim()});
  if(d.error) return toast(d.error, true);
  toast('已改名');
  loadServers();
}

async function srvTest(id){
  const d = await postJSON('/api/servers/test', {id});
  if(d.error) return toast(d.error, true);
  toast(d.online ? '在线' : ('离线：' + (d.error || '')), !d.online);
  loadServers();
}

async function srvDelete(id){
  if(!(await confirmBox('删除 ' + srvName(id) + '？'))) return;
  const d = await postJSON('/api/servers/delete', {id});
  if(d.error) return toast(d.error, true);
  toast('已删除');
  if(srvCur === id) srvSwitch('local');
  loadServers();
}

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  let b;
  if((b = t.closest('[data-srvren]'))) srvRename(b.dataset.srvren);
  else if((b = t.closest('[data-srvtest]'))) srvTest(b.dataset.srvtest);
  else if((b = t.closest('[data-srvdel]'))) srvDelete(b.dataset.srvdel);
  else if((b = t.closest('[data-term]'))){ closeModal('srvbox'); openTermAuth(b.dataset.term); }
  else if((b = t.closest('[data-termlocal]'))) srvTermLocal(b.dataset.termlocal === '1');
});

async function srvTermLocal(on){
  if(!on || await confirmBox('开启本机网页终端？')){
    const d = await postJSON('/api/term/local', {on}, 'local');
    if(d.error) return toast(d.error, true);
    toast(on ? '终端已开启' : '终端已关闭');
    loadServers();
  }
}

// ---- 添加入站：多选 VPS ----

function ncSrvRender(){
  const wrap = $('#ncSrvWrap'), list = $('#ncSrvList'), res = $('#ncResult');
  if(res){ res.hidden = true; res.innerHTML = ''; }
  if(!wrap || !list) return;
  wrap.hidden = srvList.length <= 1;
  list.innerHTML = '<label class="chk"><input type="checkbox" id="ncSrvAll"> 全部</label>'
    + srvList.map(s => '<label class="chk"><input type="checkbox" name="ncSrv" value="' + esc(s.id) + '"'
      + (s.id === srvCur ? ' checked' : '') + '> ' + esc(s.name) + (s.online ? '' : '（离线）') + '</label>').join('');
  const all = document.getElementById('ncSrvAll');
  if(all) all.onchange = () => {
    document.querySelectorAll('input[name="ncSrv"]').forEach(c => { c.checked = all.checked; });
  };
}

// 选中的 VPS id；没有多选框（只有本机）时就是当前 VPS。
function ncSrvPicked(){
  const boxes = Array.from(document.querySelectorAll('input[name="ncSrv"]'));
  const wrap = $('#ncSrvWrap');
  if(!boxes.length || (wrap && wrap.hidden)) return [srvCur];
  return boxes.filter(c => c.checked).map(c => c.value);
}

// 同一个创建请求并发发给每台，互不影响。
async function createOnServers(body, ids){
  return Promise.all(ids.map(async id => {
    let d;
    try{ d = await postJSON('/api/nodes/create', body, id); }
    catch(e){ d = {error: '离线'}; }
    return d && !d.error
      ? {id, name: srvName(id), ok: true, tag: (d.node && d.node.tag) || ''}
      : {id, name: srvName(id), ok: false, error: (d && d.error) || '失败'};
  }));
}

function ncResultHTML(res){
  return res.map(r => '<div class="srvresrow"><strong>' + esc(r.name) + '</strong> '
    + (r.ok ? '<span class="ok">成功</span> ' + esc(r.tag) : '<span class="bad">失败：' + esc(r.error) + '</span>')
    + '</div>').join('');
}

function initServers(){
  const b = $('#srvBtn');
  if(b) b.onclick = openSrvBox;
  const add = $('#srvAdd');
  if(add) add.onclick = srvAdd;
  const sel = $('#srvSel');
  if(sel) sel.onchange = () => srvSwitch(sel.value);
  renderSrvSwitch();
  loadServers();
  setInterval(loadServers, 10000);
}
