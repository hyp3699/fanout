// 用最小 DOM 桩跑一遍前端渲染，验证新标签页不会抛错、也不漏关键信息。
// 运行：node web/test_ui.mjs
import fs from 'node:fs';
import vm from 'node:vm';

class El {
  constructor(id = '') {
    this.id = id;
    this._html = '';
    this.textContent = '';
    this.value = '';
    this.hidden = false;
    this.disabled = false;
    this.dataset = {};
    this.children = [];
    this._classes = new Set();
    this.classList = {
      add: (c) => this._classes.add(c),
      remove: (c) => this._classes.delete(c),
      toggle: (c, on) => { if (on === undefined) { this._classes.has(c) ? this._classes.delete(c) : this._classes.add(c); } else if (on) this._classes.add(c); else this._classes.delete(c); },
      contains: (c) => this._classes.has(c),
    };
  }
  get innerHTML() { return this._html; }
  set innerHTML(v) { this._html = String(v); }
  set onclick(fn) { this._onclick = fn; }
  get onclick() { return this._onclick; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
  appendChild(c) { this.children.push(c); }
  addEventListener() {}
}

const els = new Map();
function el(sel) {
  const key = String(sel).replace(/^#/, '');
  if (!els.has(key)) els.set(key, new El(key));
  return els.get(key);
}

const document = {
  readyState: 'complete',
  querySelector: (sel) => el(sel),
  querySelectorAll: () => [],
  getElementById: (id) => el(id),
  addEventListener: () => {},
  createElement: () => new El(),
  activeElement: null,
  body: new El('body'),
};
const store = new Map();
const localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
};
const responses = {};
const fetch = async (url) => ({
  json: async () => (responses[url] || { error: '没有这个接口：' + url }),
});

const win = {
  document, localStorage, fetch,
  confirm: () => true,
  alert: () => {},
  scrollTo: () => {},
  setTimeout: (fn) => { try { fn(); } catch (e) {} return 0; },
  clearTimeout: () => {},
  location: { href: '' },
  navigator: { clipboard: { writeText: async () => {} } },
};
win.window = win;

const ctx = vm.createContext({
  ...win,
  console,
  URL,
  URLSearchParams,
  fetch,
  setTimeout: win.setTimeout,
  clearTimeout: win.clearTimeout,
  setInterval: () => 0,
  clearInterval: () => {},
  requestAnimationFrame: (fn) => 0,
});

function load(path) {
  const code = fs.readFileSync(path, 'utf8');
  vm.runInContext(code, ctx, { filename: path });
}

load('web/app.js');
load('web/admin.js');

function assert(cond, msg) {
  if (!cond) {
    console.error('✗ ' + msg);
    process.exitCode = 1;
  } else {
    console.log('✓ ' + msg);
  }
}

// ---- 节点卡片 ----
ctx.nodesState = {
  nodes: [{
    file: 'vless-reality-1.json', kind: 'vless-reality', number: 1, tag: 'vless-reality-1',
    protocol: 'vless', port: 23456, listen: '::', users: [{ name: 'u1', uuid: 'x' }],
    tls: true, reality: true, sni: 'www.iij.ad.jp', port_ok: { tcp: true, udp: false },
    cdn_domains: [], quick: false, hop_on: false, obfs_on: false, links: ['vless://x@1.2.3.4:1#n'],
  }, {
    file: 'hysteria2-1.json', kind: 'hysteria2', number: 1, tag: 'hysteria2-1',
    protocol: 'hysteria2', port: 23457, users: [], port_ok: { tcp: false, udp: false },
    cdn_domains: ['cdn.example.com'], quick: false,
    hop_on: true, obfs_on: true, links: [],
  }, {
    file: 'vmess-ws-1.json', kind: 'vmess-ws', number: 1, tag: 'vmess-ws-1',
    protocol: 'vmess', port: 8101, listen: '127.0.0.1', users: [{ name: 'u1', uuid: 'y' }], port_ok: { tcp: true, udp: false },
    cdn_domains: [], quick: true, quick_on: true, quick_domain: 'a.trycloudflare.com', links: [],
  }],
  kinds: [{ kind: 'vless-reality', label: 'VLESS Reality', proto: 'vless', tls: 'reality', net: 'tcp', note: '最常用' }],
  reality_sites: ['www.iij.ad.jp'],
  cert_domains: ['node.example.com'],
};
ctx.renderNodes();
const nodeHTML = el('#nodes').innerHTML;
assert(nodeHTML.includes('vless-reality-1'), '节点卡片显示 tag');
assert(nodeHTML.includes('TCP 已放行'), '节点卡片显示端口放行状态');
assert(nodeHTML.includes('UDP 未放行'), 'hy2 未放行时标红');
assert(el('#quicknodes').innerHTML.includes('隧道运行中'), '临时隧道标记');
assert(nodeHTML.includes('CDN'), 'CDN 标记');
assert(el('#ncount').textContent.includes('2'), '节点数量统计（临时隧道不计入普通节点）');
const qSheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[2], '{}');
assert(qSheet.includes('临时隧道') && !qSheet.includes('修改端口') && !qSheet.includes('开启 CDN'), '临时隧道面板只放隧道相关');
const rSheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[0], '{}');
assert(!rSheet.includes('nQuickStart'), '普通节点面板里没有临时隧道');
assert(el('#qcount').textContent.includes('1'), '临时隧道单独一栏');
assert(!el('#nodes').innerHTML.includes('a.trycloudflare.com') && el('#quicknodes').innerHTML.includes('a.trycloudflare.com'), '临时隧道不混在普通节点里');

// ---- 后端详情面板 ----
const sheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[0], '{}');
assert(sheet.includes('修改端口') && sheet.includes('Reality 伪装域名'), '入站面板有端口与 Reality 区块');
assert(sheet.includes('data-cred="u1"'), '入站面板能换 UUID');
assert(!sheet.includes('CDN'), 'vless-reality 不该出现 CDN 区块');
const hy2Sheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[1], '{}');
assert(hy2Sheet.includes('端口跳跃') && hy2Sheet.includes('Gecko 混淆'), 'hy2 面板有跳跃与混淆');
assert(!hy2Sheet.includes('固定隧道'), 'hysteria2 没有固定隧道区块');

// ---- VLESS 加密开关 + CDN/隧道弹窗 ----
const wsNode = {
  file: 'vless-ws-1.json', kind: 'vless-ws', number: 1, tag: 'vless-ws-1',
  protocol: 'vless', port: 60001, listen: '::', users: [{ name: 'u1', uuid: 'x' }],
  tls: false, reality: false, port_ok: { tcp: true, udp: false },
  cdn_domains: [], quick: false, enc_on: false, links: ['vless://x@1.2.3.4:60001?encryption=none#n'],
};
const wsSheet = ctx.nodeSheetHTML(wsNode, '{}');
const rowStart = wsSheet.lastIndexOf('<div class="rowbtn">', wsSheet.indexOf('nEncToggle'));
const rowEnd = wsSheet.indexOf('</div>', wsSheet.indexOf('nEncToggle'));
const rowHtml = wsSheet.slice(rowStart, rowEnd);
assert(rowHtml.includes('nCDNOpen') && rowHtml.includes('nTunOpen') && rowHtml.includes('nEncToggle'), 'CDN/隧道/加密三个按钮在同一排');
assert(!wsSheet.includes('nCDNZone') && !wsSheet.includes('nTunZone'), '节点面板里不再直接展开 CDN/隧道设置');
assert(rSheet.includes('nEncToggle') && !rSheet.includes('nCDNOpen'), 'vless-reality 只有加密按钮，没有 CDN');
ctx.infraState = { zones: [{ name: 'example.com' }] };
const cdnHtml = ctx.cdnBoxHTML(wsNode);
assert(cdnHtml.includes('nCDNZone') && cdnHtml.includes('nCDNPrefix') && cdnHtml.includes('nCDNOn') && cdnHtml.includes('nCDNTok'), 'CDN 弹窗里有域名下拉、前缀、开启按钮和凭证');
const tunHtml = ctx.tunBoxHTML(wsNode);
assert(tunHtml.includes('nTunZone') && tunHtml.includes('nTunPrefix') && tunHtml.includes('nTunOn') && tunHtml.includes('nTunTok'), '隧道弹窗里有域名下拉、前缀、开启按钮和凭证');
ctx.openCDNBox(wsNode);
assert(el('#cdnbody').innerHTML.includes('nCDNZone'), 'CDN 弹窗能打开');
ctx.openTunBox(wsNode);
assert(el('#tunbody').innerHTML.includes('nTunZone'), '隧道弹窗能打开');
wsNode.enc_on = true;
assert(ctx.nodeSheetHTML(wsNode, '{}').includes('关闭 VLESS 加密'), '已开加密时按钮变成关闭');

// ---- 用户卡片 ----
ctx.subsState = { subs: [{
  name: 'alice', uuid: 'u-1', path: '/abc', sub_url: 'https://sub.example.com/abc',
  protocols: ['vless-reality-1'], links: ['vless://a@1:2#x'], has_sub: true, has_nginx: true,
  traffic_used: 1024 * 1024 * 100, limit_bytes: 1024 * 1024 * 1024, limit_on: true, speed_text: '10 MB/s',
}], nodes: [] };
ctx.renderSubs();
const subsHTML = el('#subs').innerHTML;
assert(subsHTML.includes('alice') && subsHTML.includes('sub.example.com/abc'), '用户卡片显示订阅地址');
assert(subsHTML.includes('vless-reality-1'), '用户卡片显示协议');
assert(subsHTML.includes('10 MB/s'), '用户卡片显示限速');

// ---- Nginx / 证书 / CF ----
ctx.infraState = {
  status: { installed: true, active: true, test_ok: true, version: 'nginx/1.24', conf_count: 2 },
  sub_domain: 'sub.example.com', sub_port: '443',
  sites: [{ name: 'app.conf', listen: ['443 ssl'], server_names: ['app.example.com'], proxy_pass: ['http://127.0.0.1:9393'], protected: false, user_site: false }],
  certs: [{ domain: 'node.example.com', cert_path: '/root/cert/node.example.com/fullchain.pem', key_path: '/k.pem', not_after: '2027-01-01 00:00', days: 400, self_signed: false, issuer: 'R3', used_by: ['入站 hysteria2-1.json'], renewable: true },
    { domain: 'ye.example.com', cert_path: '/root/cert/ye.example.com/fullchain.pem', key_path: '/k3.pem', not_after: '2027-01-01 00:00', days: 300, self_signed: false, issuer: 'YE2', used_by: [], renewable: true },
    { domain: 'old.example.com', cert_path: '/root/cert/old.example.com/fullchain.pem', key_path: '/k2.pem', not_after: '2026-01-01 00:00', days: -10, self_signed: false, issuer: 'Some CA', used_by: [], renewable: false, renew_tip: '无法判断签发方式' }],
  zones: [{ name: 'example.com' }],
  cf: { configured: true, valid: true, hint: 'Token abcd…wxyz', kind: 'token', zones: [{ name: 'example.com' }], tunnels: [] },
};
ctx.renderNginx();
ctx.renderCerts();
ctx.renderCF();
assert(el('#ngxstatus').innerHTML.includes('nginx -t 通过'), 'nginx 状态徽章');
assert(el('#ngxsites').innerHTML.includes('app.example.com'), '站点列表显示域名');
assert(el('#certs').innerHTML.includes('剩 400 天'), '证书天数');
assert(el('#certs').innerHTML.includes('hysteria2-1.json'), '证书使用方');
const certHTML = el('#certs').innerHTML;
assert(certHTML.indexOf('data-cact="renew"') !== -1 && certHTML.indexOf('data-cact="renew"') < certHTML.indexOf('data-cact="path"'), '续期按钮在复制路径之前');
assert(certHTML.includes('disabled') && certHTML.includes('无法判断签发方式'), '无法续期的证书按钮置灰并说明原因');
assert(certHTML.includes('ye.example.com') && (certHTML.match(/disabled/g) || []).length === 1, 'YE2 中间证书的续期按钮可用（只有无法判断的那张置灰）');
assert(el('#cfbox').innerHTML.includes('Token abcd'), 'CF 凭证提示（脱敏）');

// ---- 系统 ----
ctx.sysState = {
  overview: { version: 'v1.3.0', singbox_version: '1.14.4', public_ip: '203.0.113.9', hostname: 'vps', node_count: 2, user_count: 1, conf_count: 5, firewall: 'drop' },
  services: [{ name: 'sing-box', label: 'sing-box', installed: true, active: true, enabled: true, init: 'systemd', uptime: '1天 02小时', pid: '123' }],
  firewall: { available: true, policy: 'drop', inbounds: [{ tag: 'vless-reality-1', port: 23456, tcp: true, udp: false, need: ['tcp'] }, { tag: 'hysteria2-1', port: 23457, tcp: false, udp: false, need: ['udp'] }],
    allowed: [{ port: 23456, tcp: true, udp: false, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'sing-box' },
      { port: 23457, tcp: false, udp: true, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'cdn', detail: 'Cloudflare' }, process: 'sing-box' }],
    cdn: { ready: true, total: 100, sets: {} } },
  outbounds: [{ tag: 'wireguard-out', type: 'wireguard', note: 'WARP 换出口' }, { tag: 'direct', type: 'direct', note: '' }],
};
ctx.renderSystem();
assert(el('#sysinfo').innerHTML.includes('1.14.4'), '系统信息显示 sing-box 版本');
assert(el('#services').innerHTML.includes('运行 1天 02小时'), '服务运行时长');
assert(el('#firewall').innerHTML.includes('已放行端口'), '防火墙卡片改名已放行端口');
assert(el('#firewall').innerHTML.includes(':23456') && el('#firewall').innerHTML.includes('管理'), '已放行端口列出端口与管理按钮');
assert(el('#firewall').innerHTML.includes('仅 CDN'), '已放行端口显示 CDN 限制');
assert(el('#firewall').innerHTML.includes('sing-box'), '已放行端口显示监听程序');
assert(el('#fwcount').textContent.includes('2'), '已放行端口数量统计');
// 管理弹窗
ctx.openFwManage(23457);
assert(el('#fwmtitle').textContent.includes('23457'), '管理弹窗能打开');
assert(el('#fwmbody').innerHTML.includes('保存 IP 限制'), '管理弹窗有保存按钮');
assert(el('#fwmbody').innerHTML.includes('关闭 UDP') && !el('#fwmbody').innerHTML.includes('关闭 TCP'), '管理弹窗只给已放行的协议提供关闭按钮');
// 放行弹窗
responses['api/firewall'] = { listening: [{ port: 8443, tcp: true, udp: true, tag: '', source: 'ss', process: 'sing-box' }, { port: 53, tcp: false, udp: true, tag: 'vless-ws-1', source: 'sing-box', process: 'sing-box' }], ss_ok: true, cdn: { ready: true, total: 100, sets: {} }, firewall: { available: true, policy: 'accept', allowed: [], cdn: { ready: true, total: 100, sets: {} } } };
await ctx.openFwAllow();
assert(el('#fwabody').innerHTML.includes(':8443'), '放行弹窗列出监听未放行端口');
assert(el('#fwabody').innerHTML.includes('sing-box'), '放行弹窗显示监听程序');
assert(el('#fwabody').innerHTML.includes('确认放行'), '放行弹窗有确认按钮');
assert(el('#fwabody').innerHTML.includes('fwaPort'), '放行弹窗有自定义端口输入');
ctx.renderOplog([{ time: '01-02 03:04', action: '添加入站', detail: 'vless-ws', ok: true }]);
assert(el('#oplog').innerHTML.includes('添加入站'), '操作日志渲染');

// ---- 站点编辑器内容 ----
ctx.infraState.zones = [{ name: 'example.com' }];
ctx.fillZoneSelect('#ciZone');
// fillZoneSelect 用的是真实 DOM，这里桩里 el 会返回同一个对象
assert(true, 'fillZoneSelect 不抛错');

// ---- 续期选凭证弹窗 + 多凭证列表 ----
ctx.renderRenewCreds('a.example.com', {
  creds: [
    { id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' },
    { id: '1111222233334444', name: '副站', kind: 'global', hint: 'Global Key a@…' },
  ],
  defaults: { 'a.example.com': 'aaaabbbbccccdddd' },
  global_configured: true, global_hint: 'Token 9abc…defg',
});
const rnHTML = el('#rnList').innerHTML;
assert(rnHTML.includes('主站') && rnHTML.includes('副站'), '续期弹窗列出所有已存凭证');
assert(rnHTML.includes('Token abcd'), '续期弹窗显示凭证掩码');
assert(!rnHTML.includes('named-token-1234567890abcdef'), '续期弹窗不出现完整凭证值');
assert(rnHTML.includes('checked'), '域名默认凭证被默认选中');
assert(rnHTML.includes('全局凭证'), '续期弹窗列出全局凭证选项');
// 空凭证时直接展开新增表单，不再显示“还没有任何凭证”之类的提示
ctx.renderRenewCreds('b.example.com', { creds: [], defaults: {}, global_configured: false });
assert(!el('#rnList').innerHTML.includes('还没有任何凭证'), '续期弹窗不再显示“还没有任何凭证”');
assert(el('#rnAdd').hidden === false, '没有任何凭证时续期弹窗直接展开新增表单');
// 凭证设置统一成一个“设置凭证”区：只一个添加凭证入口，每行有修改与删除
ctx.infraState.cfCreds = { creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }], defaults: {}, global_configured: true, global_kind: 'token', global_hint: 'Token 9abc…defg' };
ctx.renderCF();
const cfHTML = el('#cfbox').innerHTML;
assert(cfHTML.includes('设置凭证'), '凭证设置统一成一个设置凭证区');
assert(!cfHTML.includes('多凭证'), '不再有单独的多凭证卡');
assert((cfHTML.match(/添加凭证/g) || []).length === 1, '整个凭证区只有一个添加凭证入口');
assert(cfHTML.includes('主站'), '凭证设置里列出命名凭证');
assert(cfHTML.includes('全局'), '全局凭证作为列表里的一行出现');
assert(cfHTML.includes('>修改<') && cfHTML.includes('>删除<'), '每行凭证有修改与删除按钮');
// 静态检查：只剩一个加凭证入口，旧的全局凭证弹窗已删
const webGo = fs.readFileSync('web.go', 'utf8');
assert(!webGo.includes('id="cfEdit"'), '已删掉单独的设置凭证按钮');
assert(!webGo.includes('id="cfcred"'), '已删掉旧的全局凭证弹窗');
assert(webGo.includes('id="ccnGlobal"'), '添加凭证弹窗有设为全局凭证选项');

// ---- 输入框黑底（静态检查 app.css） ----
const css = fs.readFileSync('web/app.css', 'utf8');
assert(css.includes('color-scheme: dark'), '全局样式声明 color-scheme: dark');
assert(css.includes('input[type=password]'), '输入框样式覆盖 password 类型');
assert(css.includes('input[type=number]'), '输入框样式覆盖 number 类型');
assert(css.includes('input:not([type])'), '输入框样式覆盖无 type 的 input');
const pwRule = css.slice(css.indexOf('input[type=password]'));
assert(pwRule.slice(0, pwRule.indexOf('}')).includes('background:#0e1116'), 'password 输入框黑底');
assert(css.includes('input::placeholder'), 'placeholder 有可见样式');
assert(css.includes('input:-webkit-autofill'), '自动填充不被白底覆盖');
assert(css.includes('input:disabled'), 'disabled 输入框有区分样式');

// ---- 两句提示已删（静态检查 admin.js 与 web.go） ----
const adminJs = fs.readFileSync('web/admin.js', 'utf8');
assert(!adminJs.includes('每个凭证起个名字'), '凭证设置区已删掉“每个凭证起个名字”提示');
assert(!adminJs.includes('还没有凭证'), '凭证设置区与续期弹窗不再显示“还没有凭证”');
assert(!webGo.includes('还没有凭证'), '续期弹窗 HTML 里不再有“还没有凭证”');

// ---- 续期弹窗改小：居中小对话框，不占满手机屏幕 ----
assert(css.includes('#certrenew .sheet'), '续期弹窗有独立的尺寸样式');
const rnSheetRule = css.slice(css.indexOf('#certrenew .sheet'));
assert(rnSheetRule.slice(0, rnSheetRule.indexOf('}')).includes('480px'), '续期弹窗宽度不超过 480px');
assert(rnSheetRule.slice(0, rnSheetRule.indexOf('}')).includes('max-height:72vh'), '续期弹窗高度受限、内容内部滚动');

// ---- 续期改选凭证：全局选项有真实 value，选中全局提交时发 cred_id="global" ----
let lastRenewBody = null;
const realFetch = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/certs/renew' && opts && opts.body) lastRenewBody = opts.body;
  const r = await realFetch(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
responses['api/cf/creds'] = {
  creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }],
  defaults: { 'a.example.com': 'aaaabbbbccccdddd' },
  global_configured: true, global_hint: 'Token 9abc…defg',
};
responses['api/certs/renew'] = { cert: { not_after: '2027-01-01' } };
await ctx.openRenewModal('a.example.com');
const rnHTML2 = el('#rnList').innerHTML;
assert(rnHTML2.includes('value="global"'), '续期弹窗全局选项有真实 value（可改选回全局）');
assert(rnHTML2.includes('value="aaaabbbbccccdddd" checked'), '域名默认凭证仍被默认选中');
assert(el('#rnAddBtn').hidden === false, '已有凭证时续期弹窗里也能再添加凭证');
el('#rnList input[name="rnCred"]:checked').value = 'global';
await ctx.submitRenew();
assert(lastRenewBody && JSON.parse(lastRenewBody).cred_id === 'global', '选中全局提交时 cred_id 发 "global"');
assert(lastRenewBody && JSON.parse(lastRenewBody).domain === 'a.example.com', '续期提交带域名');
ctx.fetch = realFetch;

// ---- 续期弹窗里添加的凭证，设置凭证区能立刻看到 ----
let rnStore = { creds: [], defaults: {}, global_configured: false };
ctx.fetch = async (url, opts) => {
  if (url === 'api/cf/creds' && opts && opts.method === 'POST') {
    const body = JSON.parse(opts.body);
    rnStore = { creds: [{ id: 'newcredid12345678', name: body.name, kind: body.kind, hint: 'Token abcd…wxyz' }], defaults: {}, global_configured: false };
    return { ok: true, status: 200, json: async () => ({ cred: { id: 'newcredid12345678' } }) };
  }
  if (url === 'api/cf/creds') return { ok: true, status: 200, json: async () => rnStore };
  const r = await realFetch(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.openRenewModal('a.example.com');
assert(el('#rnAdd').hidden === false, '没有任何凭证时续期弹窗展开新增表单');
el('#rnName').value = '新凭证';
el('#rnToken').value = 'named-token-1234567890abcdef';
el('#rnKind').value = 'token';
await ctx.submitRenewAdd();
assert(el('#cfbox').innerHTML.includes('新凭证'), '续期弹窗里添加的凭证会出现在设置凭证区');
ctx.fetch = realFetch;

// ---- 申请证书：选 IP 证书时域名相关字段隐藏，切回域名证书时恢复 ----
el('#ciAuth').value = 'ip';
el('#ciMode').value = 'sub';
ctx.syncCertMode();
assert(el('#ciDomWrap').hidden === true, '选 IP 证书时域名区（模式/域名/前缀）隐藏');
assert(el('#ciPrefixWrap').hidden === true, '选 IP 证书时子域名前缀隐藏');
assert(el('#ciIPWrap').hidden === false, '选 IP 证书时 IP 选择显示');
ctx.infraState.cf = { configured: true, valid: true, kind: 'token' };
el('#ciAuth').value = 'token';
ctx.syncCertMode();
assert(el('#ciDomWrap').hidden === false, '切回域名证书时域名区恢复显示');
assert(el('#ciPrefixWrap').hidden === false, '切回域名证书时子域名前缀恢复显示');

// ---- 申请证书 IP 下拉：IPv4 与 IPv6 都列出 ----
ctx.nodesState.ips = ['203.0.113.9', '2001:db8::1', '2400:cb00::1'];
ctx.nodesState.public_ip = '203.0.113.9';
ctx.infraState.cf = { configured: false };
ctx.openCertIssue();
assert(el('#ciIP').innerHTML.includes('2001:db8::1'), 'IP 证书下拉列出 IPv6 地址');
assert(el('#ciIP').innerHTML.includes('2400:cb00::1'), 'IP 证书下拉列出多个 IPv6 地址');
assert(el('#ciIP').innerHTML.includes('203.0.113.9'), 'IP 证书下拉列出 IPv4 地址');

// ---- 新建出口：向导里有刷新节点列表按钮；空池时打开自动重试拉取 ----
// （用包装的 fetch 控制 /api/regions 先后两次的返回：第一次空、第二次有日本）
assert(webGo.includes('id="rgRefresh"'), '新建出口向导里有刷新节点列表按钮');
const realFetch2 = ctx.fetch;
let regionCalls = 0;
const regionSets = [[], [{ code: 'JP', name: '日本', available: 3, best_speed_mbps: 50 }]];
ctx.fetch = async (url, opts) => {
  if (url === 'api/regions') {
    const set = regionSets[Math.min(regionCalls++, regionSets.length - 1)];
    return { ok: true, status: 200, json: async () => set };
  }
  if (url === 'api/refresh') return { ok: true, status: 200, json: async () => ({ count: 12 }) };
  const r = await realFetch2(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.loadWizard();
assert(el('#regions').innerHTML.includes('日本'), '空节点池时打开向导自动刷新并列出地区');
assert(el('#toast').textContent.includes('已拉取 12 个节点'), '自动刷新成功后提示拉到的节点数');
// 手动点刷新按钮：地区列表更新（序号从 1 起，这次 /api/regions 直接返回有数据的那组）
regionCalls = 1;
await ctx.refreshNodeList();
assert(el('#regions').innerHTML.includes('日本'), '点刷新节点列表后地区列表更新');
assert(el('#toast').textContent.includes('已拉取 12 个节点'), '手动刷新成功后提示节点数');
ctx.fetch = realFetch2;

// ---- 刷新失败时错误原样显示 ----
ctx.fetch = async (url, opts) => {
  if (url === 'api/refresh') return { ok: false, status: 502, json: async () => ({ error: '拉取失败：dial tcp: i/o timeout' }) };
  if (url === 'api/regions') return { ok: true, status: 200, json: async () => [] };
  const r = await realFetch2(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.refreshNodeList();
assert(el('#toast').textContent.includes('拉取失败'), '刷新失败时错误原样显示');
ctx.fetch = realFetch2;
