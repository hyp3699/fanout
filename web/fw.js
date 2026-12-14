/* 防火墙管理（v1.7.17）：系统页「已放行端口」卡片上的「防火墙管理」。
   对应脚本主菜单 12 的 3–12，按当前选中的 VPS 执行（/api/fwmgr，带 X-Fanout-Server 由主面板转发）。
   依赖 app.js 的 $ / api / esc / toast / openModal / closeModal / fmtBytes / withBusy / copy，
   admin.js 的 postJSON / confirmBox / promptBox / tag / loadSystem。 */

var fwm = {st: null, srv: 'local', pmEdit: 0};

async function openFwMgr(){
  fwm.srv = srvCur;
  $('#fwmgrTitle').textContent = '防火墙管理' + (srvCur !== 'local' && typeof srvName === 'function' ? ' · ' + srvName(srvCur) : '');
  $('#fwmgrBody').innerHTML = '<div class="hintline">加载中</div>';
  openModal('fwmgr');
  await fwmLoad();
}

async function fwmLoad(){
  let d;
  try{ d = await api('/api/fwmgr'); }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(d.error){
    const m = /404/.test(d.error) ? '版本过旧，先更新' : d.error;
    $('#fwmgrBody').innerHTML = '<div class="hintline bad">' + esc(m) + '</div>';
    return;
  }
  fwm.st = d;
  fwmRender();
}

function fwmKV(k, v, cls){ return '<div class="kvitem"><b' + (cls ? ' class="' + cls + '"' : '') + '>' + esc(v) + '</b><span>' + esc(k) + '</span></div>'; }

function fwmQuota(l){ return l.quota === 'UNLIMITED' ? '无限制' : l.quota + 'MB'; }
function fwmRate(l){ return l.rate === 'UNLIMITED' ? '无限制' : String(l.rate).replace(/mbit$/, 'Mbps'); }

function fwmRender(){
  const s = fwm.st || {};
  const run = s.status === '运行中';
  let h = '<div class="kvgrid">'
    + fwmKV('防火墙', s.status || '未知', run ? '' : 'bad')
    + fwmKV('拦截', s.mode || '未知', s.mode === '开启' ? '' : 'bad')
    + fwmKV('流量管控', s.pm ? '运行中 · ' + (s.pm_count || 0) : '未启用')
    + fwmKV('SSH 端口', s.ssh || '22')
    + '</div>';
  if((s.nat || []).length) h += '<div class="dlist" style="margin-top:8px">' + s.nat.map(n => '<div class="drow"><span class="grow">转发 ' + esc(n) + '</span></div>').join('') + '</div>';

  h += '<div class="fwsec"><h3>防火墙</h3><div class="fwbtns">'
    + '<button data-fwa="on">开启拦截</button>'
    + '<button data-fwa="off">关闭拦截</button>'
    + '<button data-fwa="install">安装更新</button>'
    + '<button data-fwa="stop">停止运行</button>'
    + '<button data-fwa="restart">程序重启</button>'
    + '<button data-fwa="clean">清理未运行端口</button>'
    + '</div></div>';

  const lim = s.limits || [];
  h += '<div class="fwsec"><h3>端口流量网速</h3><div class="fwbtns">'
    + '<button data-fwpm="0">新增</button><button data-fwa="pm_refresh">刷新</button></div>'
    + '<div class="dlist" style="margin-top:8px">'
    + (lim.map(l => '<div class="drow"><span class="grow">:' + l.port + ' <span class="dim">'
        + esc(fwmQuota(l)) + ' · ' + esc(fwmRate(l)) + ' · 已用 ' + esc(fmtBytes(l.used)) + ' · ' + (l.monthly ? '每月' : '一次性') + '</span></span>'
        + (l.blocked ? tag('bad', '阻断') : tag('ok', '正常'))
        + '<button data-fwpm="' + l.port + '">修改</button><button data-fwpmdel="' + l.port + '">删除</button></div>').join('')
      || '<div class="hintline">无</div>')
    + '</div></div>';

  h += '<div class="fwsec"><h3>SSH</h3><div class="fwbtns">'
    + '<button data-fwa="ssh_port">修改端口</button>'
    + '<button data-fwa="ssh_key">密钥登录</button>'
    + '</div></div>';

  h += '<div class="fwsec"><h3>Fail2ban ' + (s.f2b ? (s.f2b_run ? tag('ok', '运行中') : tag('bad', '未运行')) : tag('bad', '未安装')) + '</h3><div class="fwbtns">'
    + (s.f2b
      ? '<button data-fwa="f2b_status">状态</button><button data-fwa="f2b_jail">封禁 IP</button><button data-fwf2b="1">启动 / 配置</button><button data-fwa="f2b_stop">停止</button>'
      : '<button data-fwa="f2b_install">安装</button>')
    + '</div></div>';
  $('#fwmgrBody').innerHTML = h;
}

var FWM_CONFIRM = {
  on: '开启拦截？', off: '关闭拦截？', stop: '停止防火墙并清空脚本规则？', restart: '重载防火墙规则？',
  clean: '清理未运行端口的放行规则？', install: '安装 / 更新 nftables？', f2b_stop: '停止 Fail2ban？', f2b_install: '安装 Fail2ban？',
  ssh_key: '重新生成密钥并关闭密码登录？'
};

// 输出要整段看的动作：结果放进文本弹窗
var FWM_SHOW = {f2b_status: 'Fail2ban 状态', f2b_jail: '封禁 IP', ssh_key: 'SSH 私钥', clean: '清理未运行端口'};

function fwmShow(title, text){
  $('#logtitle').textContent = title;
  $('#logtext').value = text || '';
  $('#logcopy').onclick = () => copy($('#logtext').value);
  openModal('logbox');
}

async function fwmRun(body, btn){
  if(fwm.srv !== srvCur) return toast('VPS 已切换，请重新打开', true);
  let d;
  await withBusy(btn, async () => { d = await postJSON('/api/fwmgr', body); });
  if(d.error){
    if(d.output) fwmShow('失败', d.output);
    toast(d.error, true);
  }else if(FWM_SHOW[body.action]){
    fwmShow(FWM_SHOW[body.action], d.output);
  }else{
    const lines = String(d.output || '').trim().split('\n');
    toast(lines[lines.length - 1] || '完成');
  }
  if(!/^f2b_(status|jail)$/.test(body.action)){
    await fwmLoad();
    if(typeof loadSystem === 'function') loadSystem(true);
  }
  return d;
}

async function fwmAction(a, btn){
  const body = {action: a};
  if(a === 'ssh_port'){
    const cur = String((fwm.st && fwm.st.ssh) || '22').split(' ')[0];
    const v = await promptBox('新 SSH 端口', cur);
    if(v == null) return;
    const p = parseInt(String(v).trim(), 10);
    if(!(p >= 1 && p <= 65535)) return toast('端口无效', true);
    if(String(p) === cur) return;
    if(!(await confirmBox('SSH 端口改为 ' + p + '？', true))) return;
    body.port = p;
  }else if(a === 'f2b_jail'){
    const v = await promptBox('监控项', 'sshd');
    if(v == null) return;
    body.jail = String(v).trim() || 'sshd';
  }else if(FWM_CONFIRM[a] && !(await confirmBox(FWM_CONFIRM[a], true))) return;
  return fwmRun(body, btn);
}

function fwmPMOpen(port){
  fwm.pmEdit = port;
  const l = port ? ((fwm.st && fwm.st.limits) || []).find(x => x.port === port) : null;
  $('#fwpmTitle').textContent = port ? '修改 :' + port : '新增端口限制';
  $('#fwpmPort').value = port ? String(port) : '';
  $('#fwpmPort').disabled = !!port;
  $('#fwpmQuota').value = l && l.quota !== 'UNLIMITED' ? l.quota : '';
  $('#fwpmRate').value = l && l.rate !== 'UNLIMITED' ? String(l.rate).replace(/mbit$/, '') : '';
  $('#fwpmMonthly').checked = !!(l && l.monthly);
  openModal('fwpm');
}

async function fwmPMSave(){
  const port = parseInt($('#fwpmPort').value.trim(), 10);
  if(!(port >= 1 && port <= 65535)) return toast('端口无效', true);
  const q = $('#fwpmQuota').value.trim(), r = $('#fwpmRate').value.trim();
  if(q && !/^\d+$/.test(q)) return toast('流量上限填整数', true);
  if(r && !/^\d+$/.test(r)) return toast('网速上限填整数', true);
  if(fwm.pmEdit && !(await confirmBox('修改会清零已用流量，继续？', true))) return;
  const d = await fwmRun({action: 'pm_set', port, quota: q, rate: r, monthly: $('#fwpmMonthly').checked, modify: !!fwm.pmEdit}, $('#fwpmGo'));
  if(d && !d.error) closeModal('fwpm');
}

async function fwmPMDel(port, btn){
  if(!(await confirmBox('删除 :' + port + ' 的限制？', true))) return;
  fwmRun({action: 'pm_del', port}, btn);
}

function fwmF2BOpen(){
  const s = fwm.st || {};
  const n = v => String(v || '').replace(/[^0-9].*$/, '');
  $('#fwf2bFind').value = n(s.f2b_findtime) || '10';
  $('#fwf2bRetry').value = n(s.f2b_maxretry) || '3';
  $('#fwf2bBan').value = n(s.f2b_bantime) || '60';
  openModal('fwf2b');
}

async function fwmF2BSave(){
  const f = $('#fwf2bFind').value.trim(), m = $('#fwf2bRetry').value.trim(), b = $('#fwf2bBan').value.trim();
  if(![f, m, b].every(v => /^[1-9]\d*$/.test(v))) return toast('请输入大于 0 的整数', true);
  const d = await fwmRun({action: 'f2b_config', findtime: f, maxretry: m, bantime: b}, $('#fwf2bGo'));
  if(d && !d.error) closeModal('fwf2b');
}

function initFw(){
  const on = (sel, fn) => { const b = $(sel); if(b) b.onclick = fn; };
  on('#fwpmGo', fwmPMSave);
  on('#fwf2bGo', fwmF2BSave);
}

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  let b;
  if(t.closest('[data-fwmgr]')) return openFwMgr();
  if(!t.closest('#fwmgrBody')) return;
  if((b = t.closest('[data-fwa]'))) fwmAction(b.dataset.fwa, b);
  else if((b = t.closest('[data-fwpm]'))) fwmPMOpen(+b.dataset.fwpm);
  else if((b = t.closest('[data-fwpmdel]'))) fwmPMDel(+b.dataset.fwpmdel, b);
  else if(t.closest('[data-fwf2b]')) fwmF2BOpen();
});
