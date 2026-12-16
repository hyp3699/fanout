package main

// Reality「偷自己」伪装站（v1.7.38）。
//
// 原理：自己域名 DNS 直指服务器，nginx 真网站只听 127.0.0.1:8443，
// Reality 入站站 443、handshake 目标指 127.0.0.1:8443、SNI 填自己域名。
// 探测者暗号不对就被整条转给本机 nginx，看到真域名/真证书/真网站，
// 查 DNS 也确实指向这个 IP，每一项都对得上（不再借微软/苹果的脸）。
//
// 伪装站三选一（用户定的构成）：测速站 / File Browser 网盘 /
// Cloudreve 云盘（主脚本 aa.sh 里装的那个网盘）。只下载安装选中的
// 一个，根路径直接就是该服务；之后可在面板切换，旧网盘文件保留不删。
// 三个服务都只绑 127.0.0.1，经 nginx 反代对外；网盘鉴权默认开，
// 管理员密码面板生成并显示；测速端点限流防刷。
//
// 状态存 /etc/sing-box/selfsteal.json（0600，含网盘管理员密码），
// 数据在 /etc/sing-box/selfsteal/ 下（两网盘分目录，切换不删）。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	selfStealSpeedtest   = "speedtest"
	selfStealFileBrowser = "filebrowser"
	selfStealCloudreve   = "cloudreve"

	selfStealNginxConf  = "fanout-selfsteal.conf"
	selfStealFBUnit     = "fanout-selfsteal-filebrowser"
	selfStealCRUnit     = "fanout-selfsteal-cloudreve"
	selfStealDefaultTLS = 8443 // nginx 伪装站回环端口（冲突时避让，状态里记实际值）
)

// selfStealDrive 是单个网盘的安装状态（切换服务时保留，文件不删）。
type selfStealDrive struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Port      int    `json:"port"`
	Admin     string `json:"admin"`
	Password  string `json:"password"`
}

// selfStealState 是偷自己伪装站的持久状态。
type selfStealState struct {
	Enabled   bool           `json:"enabled"`
	Domain    string         `json:"domain"`
	Service   string         `json:"service"` // speedtest / filebrowser / cloudreve
	NginxPort int            `json:"nginx_port"`
	SpeedPort int            `json:"speed_port"`
	FB        selfStealDrive `json:"filebrowser"`
	CR        selfStealDrive `json:"cloudreve"`

	// 443 共用方式：direct = Reality 直接听 443；sni = nginx stream
	// 按 SNI 分流（443 被 nginx 占时）。SNI 模式下 Reality 入站只听
	// 回环 RealityPort、原有 https 站点挪到回环 HTTPSPort，链接仍 443。
	Mode            string                 `json:"mode,omitempty"`
	RealityPort     int                    `json:"reality_port,omitempty"`
	HTTPSPort       int                    `json:"https_port,omitempty"`
	StreamInstalled bool                   `json:"stream_installed,omitempty"`
	SNIBackups      []selfStealNginxBackup `json:"sni_backups,omitempty"`
}

var selfStealMu sync.Mutex

func selfStealDir() string {
	lp := panelPaths()
	if lp.SelfStealDir != "" {
		return lp.SelfStealDir
	}
	return filepath.Join(filepath.Dir(lp.ConfDir), "selfsteal")
}

func selfStealStatePath() string {
	lp := panelPaths()
	if lp.SelfStealFile != "" {
		return lp.SelfStealFile
	}
	return filepath.Join(filepath.Dir(lp.ConfDir), "selfsteal.json")
}

func loadSelfStealState() selfStealState {
	var st selfStealState
	blob, err := os.ReadFile(selfStealStatePath())
	if err == nil {
		_ = json.Unmarshal(blob, &st)
	}
	if st.NginxPort == 0 {
		st.NginxPort = selfStealDefaultTLS
	}
	return st
}

func saveSelfStealState(st selfStealState) error {
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(selfStealStatePath()), 0700); err != nil {
		return err
	}
	return writeFileAtomic(selfStealStatePath(), append(blob, '\n'), 0600)
}

// selfStealHandshakePort 给 buildInboundDoc 用：偷自己入站的 handshake
// 目标端口。状态里记了实际 nginx 回环端口就用它，没记用默认 8443。
func selfStealHandshakePort() int {
	st := loadSelfStealState()
	if st.NginxPort > 0 {
		return st.NginxPort
	}
	return selfStealDefaultTLS
}

func validSelfStealService(s string) bool {
	switch s {
	case selfStealSpeedtest, selfStealFileBrowser, selfStealCloudreve:
		return true
	}
	return false
}

func selfStealServiceLabel(s string) string {
	switch s {
	case selfStealSpeedtest:
		return "测速站"
	case selfStealFileBrowser:
		return "File Browser 网盘"
	case selfStealCloudreve:
		return "Cloudreve 云盘"
	}
	return s
}

// selfStealServicePort 返回当前选中服务在本机回环上的端口。
func (st selfStealState) servicePort() int {
	switch st.Service {
	case selfStealFileBrowser:
		return st.FB.Port
	case selfStealCloudreve:
		return st.CR.Port
	default:
		return st.SpeedPort
	}
}

// pickSelfStealPort 优先用 preferred，被占就让内核挑一个空闲的。
// already 是状态里已记的端口（服务已在跑时它必然被占，不能误判冲突）。
func pickSelfStealPort(preferred, already int) (int, error) {
	if already > 0 {
		return already, nil
	}
	if preferred > 0 && !portInUse(preferred, "tcp") {
		return preferred, nil
	}
	return pickFreePort("tcp")
}

// ---- 启用 / 切换 / 关闭 ----

// enableSelfSteal 开启（或切换）偷自己伪装站：装选中的服务、写 nginx
// 站点、拉起服务。domain 必须已有域名证书。切换服务时旧网盘停掉但
// 文件与账号保留，之后切回来还能用。单独开伪装站按 443 节点准备：
// 443 空闲走直连，443 被 nginx 占走 SNI 分流，被别的程序占报错。
func enableSelfSteal(domain, service string) (selfStealState, error) {
	return enableSelfStealForPort(domain, service, 443)
}

// enableSelfStealForPort 同 enableSelfSteal，desiredPort 是节点对外端口。
// 填非 443 端口时不碰 443、不装分流（已有分流保持不动）；443 时按占用
// 情况决定直连还是 SNI 分流。
func enableSelfStealForPort(domain, service string, desiredPort int) (selfStealState, error) {
	domain = strings.TrimSpace(domain)
	service = strings.TrimSpace(service)
	if !validSelfStealService(service) {
		return selfStealState{}, fmt.Errorf("伪装站服务只能选测速站 / File Browser / Cloudreve")
	}
	if !validDomain(domain) {
		return selfStealState{}, fmt.Errorf("偷自己要用自己域名的证书，请先在「Nginx与证书」申请域名证书再选")
	}
	certPath, keyPath := certPathsFor(domain)
	if !pathExists(certPath) || !pathExists(keyPath) {
		return selfStealState{}, fmt.Errorf("没有找到 %s 的证书（%s），请先在「Nginx与证书」申请", domain, certPath)
	}
	if !nginxInstalled() {
		return selfStealState{}, fmt.Errorf("本机没有安装 nginx，偷自己伪装站需要 nginx")
	}
	if err := selfStealDNSCheck(domain); err != nil {
		return selfStealState{}, err
	}
	if desiredPort == 0 {
		desiredPort = 443
	}
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	if !st.StreamInstalled && selfStealStreamPresent() {
		// 状态丢了但分流配置还在盘上：认回来，免得重复装/漏恢复。
		st.StreamInstalled = true
		st.Mode = selfStealModeSNI
		parseSelfStealStreamPorts(&st)
	}
	// nginx 回环端口：状态里已有且站点在跑就沿用；8443 被别的占了就避让。
	if !st.Enabled {
		p, err := pickSelfStealPort(selfStealDefaultTLS, 0)
		if err != nil {
			return st, err
		}
		// 分流已在盘上时伪装站端口不能换，stream 的无 SNI 路由指着它。
		if !st.StreamInstalled {
			st.NginxPort = p
		}
	}
	if st.StreamInstalled && st.Domain != "" && domain != st.Domain &&
		selfStealRoutedNode(st) != nil {
		return st, fmt.Errorf("SNI 分流正指向 %s 的偷自己节点，换域名会把路由改掉；请先删掉那个节点再换域名", st.Domain)
	}
	st.Domain = domain
	st.Service = service

	// 先定 443 共用方式并做 SNI 预检（模块/站点/备份计划），
	// 不行就早报错，别下载完网盘才发现 443 用不了。
	mode := selfStealModeDirect
	var sniPlan *selfStealSNIPlan
	if st.StreamInstalled {
		mode = selfStealModeSNI
		plan, err := prepareSelfStealSNI(&st)
		if err != nil {
			return st, err
		}
		sniPlan = plan
	} else if desiredPort == 443 {
		if selfStealRoutedNode(st) != nil {
			// 已有只听回环的偷自己入站（分流曾被撤/状态丢了）：装回分流。
			mode = selfStealModeSNI
			plan, err := prepareSelfStealSNI(&st)
			if err != nil {
				return st, err
			}
			sniPlan = plan
		} else {
			info, err := classifySelfSteal443(st)
			if err != nil {
				return st, err
			}
			switch info.Class {
			case selfSteal443Free, selfSteal443OwnNode:
				mode = selfStealModeDirect
			case selfSteal443Nginx:
				if len(info.Sites) == 0 {
					return st, fmt.Errorf("443 被 nginx 占用，但在面板能管的 nginx 配置里找不到 443 站点，没法安全挪站分流；请检查 nginx 配置，或建节点时填非 443 端口")
				}
				mode = selfStealModeSNI
				plan, err := prepareSelfStealSNI(&st)
				if err != nil {
					return st, err
				}
				sniPlan = plan
			default:
				return st, fmt.Errorf("443 已被 %s 占用，不能开偷自己 443 节点；请停掉它/改它的端口，或建节点时填非 443 端口（伪装效果打折）", info.Process)
			}
		}
	}
	if desiredPort == 443 {
		// 443 照常放行（直连是 Reality 听，分流是 nginx stream 听）。
		if err := allowPort(443, "tcp"); err != nil {
			return st, fmt.Errorf("放行 443 失败: %w", err)
		}
	}

	// 先装/拉起选中的服务（下载二进制可能要一会儿），再写 nginx 站点；
	// 服务没起来就不动 nginx，旧伪装站保持原样。
	var err error
	switch service {
	case selfStealSpeedtest:
		if st.SpeedPort == 0 {
			if st.SpeedPort, err = pickSelfStealPort(18081, 0); err != nil {
				return st, err
			}
		}
		if err = startSpeedtestServer(st.SpeedPort); err != nil {
			return st, fmt.Errorf("测速站起不来: %w", err)
		}
	case selfStealFileBrowser:
		if err = ensureFileBrowser(&st); err != nil {
			return st, err
		}
	case selfStealCloudreve:
		if err = ensureCloudreve(&st); err != nil {
			return st, err
		}
	}
	// 服务端口定了以后若与分流后端撞上（新装网盘挑端口时还不知道），
	// 重新做一遍分流计划避开它。
	if sniPlan != nil && (st.servicePort() == st.RealityPort || st.servicePort() == st.HTTPSPort) {
		if st.servicePort() == st.RealityPort && selfStealRoutedNode(st) == nil {
			st.RealityPort = 0
		}
		if st.servicePort() == st.HTTPSPort {
			st.HTTPSPort = 0
		}
		plan, err := prepareSelfStealSNI(&st)
		if err != nil {
			return st, err
		}
		sniPlan = plan
	}

	conf := buildSelfStealNginxConf(st, certPath, keyPath)
	lp := panelPaths()
	if err := os.MkdirAll(lp.NginxConfDir, 0755); err != nil {
		return st, err
	}
	changes := []nginxFileChange{{
		Path: filepath.Join(lp.NginxConfDir, selfStealNginxConf),
		Data: []byte(conf), Mode: 0644,
	}}
	if sniPlan != nil {
		changes = append(changes, sniPlan.Changes...)
	}
	tx, err := applyNginxChanges(changes)
	if err != nil {
		return st, fmt.Errorf("伪装站 nginx 配置没生效（已回滚）: %w", err)
	}

	// 切走的旧服务停掉省资源（文件保留）；测速监听同理。
	if service != selfStealSpeedtest {
		stopSpeedtestServer()
	}
	if service != selfStealFileBrowser && st.FB.Installed {
		_ = selfStealUnitAction(selfStealFBUnit, "stop")
	}
	if service != selfStealCloudreve && st.CR.Installed {
		_ = selfStealUnitAction(selfStealCRUnit, "stop")
	}

	st.Enabled = true
	st.Mode = mode
	if sniPlan != nil {
		st.StreamInstalled = true
		st.SNIBackups = sniPlan.Backups
	}
	if err := saveSelfStealState(st); err != nil {
		_ = tx.rollback()
		return st, err
	}
	return st, nil
}

// rollbackSelfStealCreate 建偷自己节点失败时把伪装站恢复到建节点前：
// 原来没开就关掉（删站点/撤分流/停服务，网盘文件保留）；原来开着但被
// 这次建节点切了域名/服务就切回去；原来开着且没变只撤这次新装的分流。
func rollbackSelfStealCreate(prior selfStealState) {
	if !prior.Enabled {
		_, _ = disableSelfSteal()
		return
	}
	cur := loadSelfStealState()
	if !cur.Enabled || cur.Domain != prior.Domain || cur.Service != prior.Service {
		port := 0
		if prior.StreamInstalled {
			port = 443
		}
		_, _ = enableSelfStealForPort(prior.Domain, prior.Service, port)
	}
	if !prior.StreamInstalled {
		_ = removeSelfStealStreamIfNoNodes()
	}
}

// disableSelfSteal 关伪装站：删 nginx 站点、停三服务；装了 SNI 分流的
// 一并撤掉并恢复原有 443 站点。网盘文件与状态保留，重新开启直接恢复。
// 注意：已建的偷自己 Reality 入站关站后伪装失效——界面上要提醒。
func disableSelfSteal() (selfStealState, error) {
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	if !st.StreamInstalled && selfStealStreamPresent() {
		st.StreamInstalled = true
		st.Mode = selfStealModeSNI
		parseSelfStealStreamPorts(&st)
	}
	lp := panelPaths()
	changes := []nginxFileChange{{
		Path:   filepath.Join(lp.NginxConfDir, selfStealNginxConf),
		Remove: true,
	}}
	var removePlan *selfStealSNIPlan
	if st.StreamInstalled {
		plan, err := prepareSelfStealSNIRemove(&st)
		if err != nil {
			return st, err
		}
		removePlan = plan
		changes = append(changes, plan.Changes...)
	}
	tx, err := applyNginxChanges(changes)
	if err != nil {
		return st, fmt.Errorf("关闭伪装站失败（nginx 配置已回滚）: %w", err)
	}
	stopSpeedtestServer()
	if st.FB.Installed {
		_ = selfStealUnitAction(selfStealFBUnit, "stop")
	}
	if st.CR.Installed {
		_ = selfStealUnitAction(selfStealCRUnit, "stop")
	}
	backups := st.SNIBackups
	st.Enabled = false
	st.Mode = ""
	st.StreamInstalled = false
	st.SNIBackups = nil
	if err := saveSelfStealState(st); err != nil {
		_ = tx.rollback()
		return st, err
	}
	if removePlan != nil {
		clearSelfStealSNIBackups(backups)
	}
	return st, nil
}

// removeSelfStealStreamIfNoNodes 删掉最后一个偷自己节点后撤分流、
// 恢复原 443 站点（伪装站本身保持开启，之后建节点再按占用情况决定）。
func removeSelfStealStreamIfNoNodes() error {
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	if !st.StreamInstalled && selfStealStreamPresent() {
		st.StreamInstalled = true
		st.Mode = selfStealModeSNI
		parseSelfStealStreamPorts(&st)
	}
	if !st.StreamInstalled {
		return nil
	}
	if len(scanSelfStealNodes()) > 0 {
		return nil
	}
	plan, err := prepareSelfStealSNIRemove(&st)
	if err != nil {
		return err
	}
	tx, err := applyNginxChanges(plan.Changes)
	if err != nil {
		return fmt.Errorf("撤 SNI 分流失败（nginx 配置已回滚）: %w", err)
	}
	backups := st.SNIBackups
	st.StreamInstalled = false
	st.Mode = ""
	st.SNIBackups = nil
	if err := saveSelfStealState(st); err != nil {
		_ = tx.rollback()
		return err
	}
	clearSelfStealSNIBackups(backups)
	return nil
}

// buildSelfStealNginxConf 渲染伪装站 nginx 配置：只听回环 8443，
// 根路径反代到选中服务；80 跳 HTTPS（普通网站的样子）。
func buildSelfStealNginxConf(st selfStealState, certPath, keyPath string) string {
	// 「http2 on;」要 nginx ≥ 1.25.1，Debian 12 / Ubuntu 22.04 自带的
	// 1.22 / 1.18 不认，nginx -t 直接失败；老版本用 listen … http2。
	listenH2, h2On := " http2", ""
	if selfStealNginxHTTP2On() {
		listenH2, h2On = "", "\n    http2 on;"
	}
	return fmt.Sprintf(`# fanout Reality 偷自己伪装站（%s）：只听本机回环，
# Reality 入站把探测连接整条转到这里。不要改成对外监听，
# 否则同一网站会在两个端口出现，反而露馅。
server {
    listen 80;
    server_name %s;
    location / {
        return 301 https://$host$request_uri;
    }
}
server {
    listen 127.0.0.1:%d ssl%s;%s
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 0;
    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_request_buffering off;
    }
}
`, selfStealServiceLabel(st.Service), st.Domain, st.NginxPort, listenH2, h2On, st.Domain,
		certPath, keyPath, st.servicePort())
}

// selfStealNginxHTTP2On 本机 nginx 是否认「http2 on;」（≥ 1.25.1）。
// 读不到版本按老版本处理（listen … http2 新版也认，只多一条弃用警告）。
var selfStealNginxHTTP2On = func() bool {
	v, err := nginxCurrentVersion()
	if err != nil || v == "" {
		return false
	}
	return !nginxVersionLess(v, "1.25.1")
}

// selfStealDNSCheck 偷自己域名必须灰云直指本机：链接地址就是域名，
// 解析到别处（开了 CF 代理 / 指向另一台 VPS）时客户端连的根本不是这台。
// 解析失败（网络问题）不拦，NXDOMAIN 与指向别处才报错。单测替换。
var selfStealDNSCheck = checkSelfStealDNS

func checkSelfStealDNS(domain string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return fmt.Errorf("%s 还没解析，先把它灰云解析到本机", domain)
		}
		return nil
	}
	own := map[string]bool{}
	for _, ip := range localIPs() {
		own[ip] = true
	}
	if ip := hostPublicIP(); ip != "" {
		own[ip] = true
	}
	if ip := hostGlobalIPv6(); ip != "" {
		own[ip] = true
	}
	if len(own) == 0 {
		return nil
	}
	var got []string
	for _, a := range addrs {
		ip := a.IP.String()
		if own[ip] {
			return nil
		}
		got = append(got, ip)
	}
	if len(got) == 0 {
		return nil
	}
	return fmt.Errorf("%s 解析到 %s，不是本机；偷自己要灰云直指本机", domain, strings.Join(got, ","))
}

// selfStealCleanupIfNoNodes 最后一个偷自己节点没了（删除或切回普通
// Reality）：整个伪装站关掉（撤分流、删站点、停服务，网盘文件保留）。
// 伪装站只在偷自己节点的管理里能看到，节点没了留着它就成了没人管的孤儿。
func selfStealCleanupIfNoNodes() error {
	if len(scanSelfStealNodes()) > 0 {
		return nil
	}
	st := loadSelfStealState()
	if !st.Enabled && !st.StreamInstalled && !selfStealStreamPresent() {
		return nil
	}
	_, err := disableSelfSteal()
	return err
}

// migrateSelfStealStreamConf v1.7.39/40 写的分流配置用 ~^$ 匹配无 SNI，
// nginx 匹配不到空值，按 IP 扫 443 会看到原有 https 站点。启动时就地改成 ""。
func migrateSelfStealStreamConf() {
	path := nginxStreamConfFile()
	blob, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(blob, []byte("~^$ 127.0.0.1:")) {
		return
	}
	next := bytes.Replace(blob, []byte("~^$ 127.0.0.1:"), []byte(`"" 127.0.0.1:`), 1)
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	if _, err := applyNginxChanges([]nginxFileChange{{Path: path, Data: next, Mode: 0644}}); err != nil {
		log.Printf("偷自己分流配置升级失败: %v", err)
	}
}

// ---- 第三方二进制：官方 Release 下载 + SHA256 校验 ----

// fetchRepoLatestRelease 拉某仓库最新正式 Release 元数据（照 cloudflared 的模式）。
func fetchRepoLatestRelease(repo string) (*releaseInfo, error) {
	url := githubAPI + "/repos/" + repo + "/releases/latest"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fanout-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub 返回 HTTP %d", resp.StatusCode)
	}
	var rel releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// selfStealArch 资产名里的架构段。File Browser 新版资产是
// linux-amd64-filebrowser.tar.gz、老版 linuxamd64-…，两种都认（按
// 资产列表匹配，不拼死名字）；Cloudreve 是
// cloudreve_<版本>_linux_amd64.tar.gz（主脚本 aa.sh 同款）。
func selfStealArch() (string, error) {
	switch machineArch() {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("不支持的架构：%s（伪装站网盘只提供 amd64/arm64 包）", machineArch())
	}
}

// pickReleaseAsset 在资产列表里找同时含全部关键片段的 tar.gz。
func pickReleaseAsset(rel *releaseInfo, parts ...string) (releaseAsset, bool) {
	for _, a := range rel.Assets {
		name := strings.ToLower(a.Name)
		if !strings.HasSuffix(name, ".tar.gz") {
			continue
		}
		ok := true
		for _, p := range parts {
			if !strings.Contains(name, strings.ToLower(p)) {
				ok = false
				break
			}
		}
		if ok {
			return a, true
		}
	}
	return releaseAsset{}, false
}

// downloadVerifiedTarball 下载资产并校验 SHA256：Release 的
// checksums 资产与 API digest 有几个对几个，一个都没有就拒绝安装
// （照 cloudflared 更新的校验模式，不装来路不明的二进制）。
func downloadVerifiedTarball(rel *releaseInfo, asset releaseAsset, dst string) error {
	if err := downloadFile(asset.URL, dst); err != nil {
		return fmt.Errorf("下载 %s 失败: %w", asset.Name, err)
	}
	got, err := sha256File(dst)
	if err != nil {
		return err
	}
	checked := 0
	if digest := assetDigestSHA256(rel, asset.Name); digest != "" {
		checked++
		if got != digest {
			return fmt.Errorf("%s SHA256 对不上（API digest），包可能损坏，拒绝安装", asset.Name)
		}
	}
	// checksums 资产：名字含 checksum 的文本文件（checksums.txt /
	// filebrowser_<版本>_checksums.txt 都算）。
	for _, a := range rel.Assets {
		if !strings.Contains(strings.ToLower(a.Name), "checksum") {
			continue
		}
		sumsPath := dst + ".checksums"
		if err := downloadFile(a.URL, sumsPath); err != nil {
			return fmt.Errorf("下载校验和失败: %w", err)
		}
		want, err := sha256FromList(sumsPath, asset.Name)
		_ = os.Remove(sumsPath)
		if err != nil {
			continue // 列表里没这一项就看下一个校验源
		}
		checked++
		if !strings.EqualFold(want, got) {
			return fmt.Errorf("%s SHA256 对不上（checksums 列表），包可能损坏，拒绝安装", asset.Name)
		}
		break
	}
	if checked == 0 {
		return fmt.Errorf("Release 里找不到 %s 的 SHA256 校验和（checksums 与 API digest 都没有），拒绝安装", asset.Name)
	}
	return nil
}

// installDriveBinary 下载官方 Release、校验、解出二进制到 dst。
// matchParts 是资产名必须包含的片段。返回版本号（tag）。
func installDriveBinary(repo, member, dst string, matchParts ...string) (string, error) {
	rel, err := fetchRepoLatestRelease(repo)
	if err != nil {
		return "", fmt.Errorf("查 %s 最新版失败: %w", repo, err)
	}
	asset, ok := pickReleaseAsset(rel, matchParts...)
	if !ok {
		return "", fmt.Errorf("%s 最新版里找不到适配本机的包（%s）", repo, strings.Join(matchParts, " "))
	}
	tmp, err := os.MkdirTemp("", "selfsteal-dl-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	tarball := filepath.Join(tmp, asset.Name)
	if err := downloadVerifiedTarball(rel, asset, tarball); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return "", err
	}
	staged := dst + ".new"
	if err := extractBinary(tarball, member, staged); err != nil {
		return "", err
	}
	if err := os.Chmod(staged, 0755); err != nil {
		return "", err
	}
	if err := os.Rename(staged, dst); err != nil {
		return "", err
	}
	return strings.TrimSpace(rel.TagName), nil
}

// ---- systemd 单元 ----

func selfStealUnitPath(unit string) string {
	return filepath.Join(panelPaths().QuickUnitDir, unit+".service")
}

// writeSelfStealUnit 写单元并 daemon-reload。没有 systemd 直接报错，
// 不静默装一个跑不起来的服务。
func writeSelfStealUnit(unit, content string) error {
	if !hasCmd("systemctl") {
		return fmt.Errorf("本机没有 systemd，伪装站网盘服务需要 systemd 托管")
	}
	if err := os.MkdirAll(panelPaths().QuickUnitDir, 0755); err != nil {
		return err
	}
	if err := writeFileAtomic(selfStealUnitPath(unit), []byte(content), 0644); err != nil {
		return err
	}
	_, _ = adminExec("systemctl", "daemon-reload")
	return nil
}

func selfStealUnitAction(unit, action string) error {
	if !hasCmd("systemctl") {
		return fmt.Errorf("本机没有 systemd")
	}
	out, err := adminExec("systemctl", action, unit)
	if err != nil {
		return fmt.Errorf("%s %s 失败：%s", action, unit, trimOut(out))
	}
	return nil
}

func selfStealUnitActive(unit string) bool {
	if !hasCmd("systemctl") {
		return false
	}
	out, err := adminExec("systemctl", "is-active", unit)
	return err == nil && strings.TrimSpace(out) == "active"
}

// waitLoopbackHTTP 等本机服务端口能应答 HTTP（任意状态码都算起来了）。
func waitLoopbackHTTP(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err == nil {
			_ = resp.Body.Close()
			return nil
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("等 127.0.0.1:%d 应答超时: %v", port, lastErr)
}

// ---- File Browser 网盘 ----
//
// 照主脚本 aa.sh 的装法（官方包、/usr/local 式布局、systemd 单元、
// admin 管理员），区别：只绑 127.0.0.1（脚本直装是 0.0.0.0:8080，
// 配域名后才改回环）、管理员密码面板随机生成（脚本写死
// admin12345678）、二进制走官方 Release + SHA256 校验（脚本是
// curl | bash 官方安装脚本）。

func fbPaths() (bin, db, root, logPath string) {
	base := filepath.Join(selfStealDir(), "filebrowser")
	return filepath.Join(base, "filebrowser"),
		filepath.Join(base, "filebrowser.db"),
		filepath.Join(base, "files"),
		filepath.Join(base, "filebrowser.log")
}

func fbUnitContent(st selfStealState) string {
	bin, db, root, logPath := fbPaths()
	return fmt.Sprintf(`[Unit]
Description=File Browser (fanout Reality self-steal site)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=%s --database %s --address 127.0.0.1 --port %d --root %s --baseurl ""
StandardOutput=append:%s
StandardError=append:%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, bin, db, st.FB.Port, root, logPath, logPath)
}

// ensureFileBrowser 装好并拉起 File Browser（已装就只确保在跑）。
func ensureFileBrowser(st *selfStealState) error {
	bin, db, root, _ := fbPaths()
	if st.FB.Port == 0 {
		p, err := pickSelfStealPort(8080, 0)
		if err != nil {
			return err
		}
		st.FB.Port = p
	}
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}
	if !pathExists(bin) {
		arch, err := selfStealArch()
		if err != nil {
			return err
		}
		ver, err := installDriveBinary("filebrowser/filebrowser", "filebrowser", bin, "linux", arch, "filebrowser")
		if err != nil {
			return err
		}
		st.FB.Version = ver
	}
	if !pathExists(db) {
		if st.FB.Password == "" {
			st.FB.Password = randomAPIKey(20)
		}
		st.FB.Admin = "admin"
		steps := [][]string{
			{"config", "init", "--database", db},
			{"config", "set", "--database", db, "--address", "127.0.0.1",
				"--port", strconv.Itoa(st.FB.Port), "--root", root, "--baseurl", ""},
			{"users", "add", "admin", st.FB.Password, "--perm.admin", "--database", db},
		}
		for _, args := range steps {
			out, err := adminExec(bin, args...)
			if err != nil {
				return fmt.Errorf("File Browser 初始化失败（%s）：%s", strings.Join(args[:2], " "), trimOut(out))
			}
		}
	}
	if err := writeSelfStealUnit(selfStealFBUnit, fbUnitContent(*st)); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealFBUnit, "enable"); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealFBUnit, "restart"); err != nil {
		return err
	}
	if err := waitLoopbackHTTP(st.FB.Port, 20*time.Second); err != nil {
		return fmt.Errorf("File Browser 没起来: %w（看面板日志）", err)
	}
	st.FB.Installed = true
	if st.FB.Admin == "" {
		st.FB.Admin = "admin"
	}
	return nil
}

// setFileBrowserPassword 改管理员密码：停服务改 db 再拉起
// （File Browser 运行时 db 被锁，CLI 改不动）。
func setFileBrowserPassword(st *selfStealState, password string) error {
	if len(password) < 8 {
		return fmt.Errorf("密码至少 8 位")
	}
	bin, db, _, _ := fbPaths()
	wasActive := selfStealUnitActive(selfStealFBUnit)
	if wasActive {
		if err := selfStealUnitAction(selfStealFBUnit, "stop"); err != nil {
			return err
		}
	}
	out, err := adminExec(bin, "users", "update", "admin", "--password", password, "--database", db)
	if err != nil {
		if wasActive {
			_ = selfStealUnitAction(selfStealFBUnit, "start")
		}
		return fmt.Errorf("改 File Browser 密码失败：%s", trimOut(out))
	}
	st.FB.Password = password
	if wasActive {
		if err := selfStealUnitAction(selfStealFBUnit, "start"); err != nil {
			return err
		}
		return waitLoopbackHTTP(st.FB.Port, 20*time.Second)
	}
	return nil
}

// ---- Cloudreve 云盘 ----
//
// 主脚本 aa.sh 装的网盘就是它：cloudreve/cloudreve 官方 Release
// tar.gz、/usr/local/cloudreve 工作目录、systemd 单元、默认 5212、
// data/conf.ini 里改 Listen。面板照着接，区别：只绑 127.0.0.1、
// SHA256 校验、管理员账号面板在对外暴露前先注册好（Cloudreve
// 第一个注册的账号就是管理员，注册开着时谁先注册谁是管理员，
// 所以必须先在本机注册完再写 nginx 站点，注册完关公开注册）。

func crPaths() (bin, workDir, confIni, logPath string) {
	workDir = filepath.Join(selfStealDir(), "cloudreve")
	return filepath.Join(workDir, "cloudreve"), workDir,
		filepath.Join(workDir, "data", "conf.ini"),
		filepath.Join(workDir, "cloudreve.log")
}

// crUnitContent closeRegister 为真时带 CR_SETTING_register_enabled=0
// 关公开注册（管理员注册完之后才加，之前加了自己也注册不了）。
func crUnitContent(st selfStealState, closeRegister bool) string {
	bin, workDir, _, logPath := crPaths()
	env := fmt.Sprintf("Environment=CR_SETTING_DEFAULT_siteURL=https://%s\n", st.Domain)
	if closeRegister {
		env += "Environment=CR_SETTING_register_enabled=0\n"
	}
	return fmt.Sprintf(`[Unit]
Description=Cloudreve (fanout Reality self-steal site)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=%s
%sExecStart=%s
StandardOutput=append:%s
StandardError=append:%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, workDir, env, bin, logPath, logPath)
}

// patchCloudreveConf 把 conf.ini 的 Listen 改到回环端口、加 ProxyHeader
// （反代后日志里记真实 IP）。文件不存在就先写一份最小的，Cloudreve
// 首启会补齐其余项。
func patchCloudreveConf(confIni string, port int) error {
	blob, _ := os.ReadFile(confIni)
	lines := strings.Split(string(blob), "\n")
	listen := fmt.Sprintf("Listen = 127.0.0.1:%d", port)
	foundListen, foundProxy := false, false
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "Listen") && strings.Contains(t, "=") {
			lines[i] = listen
			foundListen = true
		}
		if strings.HasPrefix(t, "ProxyHeader") {
			foundProxy = true
		}
	}
	out := strings.Join(lines, "\n")
	if !foundListen || !foundProxy {
		extra := "\n[System]\n"
		if !foundListen {
			extra += listen + "\n"
		}
		if !foundProxy {
			extra += "ProxyHeader = X-Forwarded-For\n"
		}
		out = strings.TrimRight(out, "\n") + "\n" + extra
	}
	if err := os.MkdirAll(filepath.Dir(confIni), 0755); err != nil {
		return err
	}
	return writeFileAtomic(confIni, []byte(out), 0644)
}

// cloudreveAPI 调本机 Cloudreve API（HTTP 200 + JSON code，0 是成功）。
func cloudreveAPI(port int, method, path, token string, body any) (map[string]any, error) {
	var rdr io.Reader
	if body != nil {
		blob, _ := json.Marshal(body)
		rdr = bytes.NewReader(blob)
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("Cloudreve API 返回看不懂（HTTP %d）", resp.StatusCode)
	}
	if code, _ := out["code"].(float64); code != 0 {
		msg, _ := out["msg"].(string)
		if msg == "" {
			msg, _ = out["message"].(string)
		}
		return out, fmt.Errorf("Cloudreve API 错误 code=%v %s", out["code"], msg)
	}
	return out, nil
}

func cloudreveLogin(port int, email, password string) (string, error) {
	out, err := cloudreveAPI(port, http.MethodPost, "/api/v4/session/token", "",
		map[string]any{"email": email, "password": password})
	if err != nil {
		return "", err
	}
	data, _ := out["data"].(map[string]any)
	token, _ := data["token"].(map[string]any)
	access, _ := token["access_token"].(string)
	if access == "" {
		return "", fmt.Errorf("Cloudreve 登录没拿到 token")
	}
	return access, nil
}

// ensureCloudreve 装好并拉起 Cloudreve，管理员账号确保已注册。
func ensureCloudreve(st *selfStealState) error {
	bin, workDir, confIni, _ := crPaths()
	if st.CR.Port == 0 {
		p, err := pickSelfStealPort(5212, 0)
		if err != nil {
			return err
		}
		st.CR.Port = p
	}
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return err
	}
	if !pathExists(bin) {
		arch, err := selfStealArch()
		if err != nil {
			return err
		}
		ver, err := installDriveBinary("cloudreve/cloudreve", "cloudreve", bin, "linux", arch)
		if err != nil {
			return err
		}
		st.CR.Version = ver
	}
	if err := patchCloudreveConf(confIni, st.CR.Port); err != nil {
		return err
	}
	needRegister := st.CR.Password == ""
	if needRegister {
		st.CR.Admin = "admin@cloudreve.org"
		st.CR.Password = randomAPIKey(20)
	}
	// 第一阶段：不关注册地拉起（已注册过则直接带关注册拉起）。
	if err := writeSelfStealUnit(selfStealCRUnit, crUnitContent(*st, !needRegister)); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealCRUnit, "enable"); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealCRUnit, "restart"); err != nil {
		return err
	}
	if err := waitLoopbackHTTP(st.CR.Port, 30*time.Second); err != nil {
		return fmt.Errorf("Cloudreve 没起来: %w（看面板日志）", err)
	}
	if needRegister {
		// 第一个注册的账号就是管理员。必须在 nginx 站点写出去之前
		// 注册完，否则外人抢先注册就拿走管理员。
		if _, err := cloudreveAPI(st.CR.Port, http.MethodPost, "/api/v4/user", "",
			map[string]any{"email": st.CR.Admin, "password": st.CR.Password}); err != nil {
			st.CR.Password = ""
			return fmt.Errorf("注册 Cloudreve 管理员失败: %w", err)
		}
		if _, err := cloudreveLogin(st.CR.Port, st.CR.Admin, st.CR.Password); err != nil {
			return fmt.Errorf("Cloudreve 管理员已注册但登录验证失败: %w", err)
		}
		// 注册完关公开注册再重启生效。
		if err := writeSelfStealUnit(selfStealCRUnit, crUnitContent(*st, true)); err != nil {
			return err
		}
		if err := selfStealUnitAction(selfStealCRUnit, "restart"); err != nil {
			return err
		}
		if err := waitLoopbackHTTP(st.CR.Port, 30*time.Second); err != nil {
			return fmt.Errorf("Cloudreve 关注册重启后没起来: %w", err)
		}
	}
	st.CR.Installed = true
	if st.CR.Admin == "" {
		st.CR.Admin = "admin@cloudreve.org"
	}
	return nil
}

// setCloudrevePassword 用当前密码登录后走 API 改密码。
func setCloudrevePassword(st *selfStealState, password string) error {
	if len(password) < 8 {
		return fmt.Errorf("密码至少 8 位")
	}
	token, err := cloudreveLogin(st.CR.Port, st.CR.Admin, st.CR.Password)
	if err != nil {
		return fmt.Errorf("Cloudreve 当前密码登录失败（可能已在 Cloudreve 里改过）：%w", err)
	}
	if _, err := cloudreveAPI(st.CR.Port, http.MethodPatch, "/api/v4/user/setting", token,
		map[string]any{"current_password": st.CR.Password, "new_password": password}); err != nil {
		return fmt.Errorf("改 Cloudreve 密码失败: %w", err)
	}
	st.CR.Password = password
	return nil
}

// ---- 测速站（面板原生，LibreSpeed 式端点） ----
//
// 不下第三方二进制：fanout 进程自己在回环端口起一个小 HTTP 服务，
// nginx 反代。下载/上传端点天然大流量；限流：单 IP 并发 ≤4、
// 全局并发 ≤32、单请求 ≤200MB，防被刷流量。

const (
	speedMaxBytes   = 200 << 20
	speedPerIPConc  = 4
	speedGlobalConc = 32
	speedChunk      = 64 << 10
)

var (
	speedMu     sync.Mutex
	speedSrv    *http.Server
	speedPortOn int
	speedConcMu sync.Mutex
	speedConc   = map[string]int{}
	speedTotal  int
)

// speedAcquire 占一个测速并发名额，超限返回 false。
func speedAcquire(ip string) bool {
	speedConcMu.Lock()
	defer speedConcMu.Unlock()
	if speedTotal >= speedGlobalConc || speedConc[ip] >= speedPerIPConc {
		return false
	}
	speedConc[ip]++
	speedTotal++
	return true
}

func speedRelease(ip string) {
	speedConcMu.Lock()
	defer speedConcMu.Unlock()
	if speedConc[ip] > 0 {
		speedConc[ip]--
	}
	if speedTotal > 0 {
		speedTotal--
	}
}

func speedClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func speedtestMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, speedtestPage)
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "pong")
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		ip := speedClientIP(r)
		if !speedAcquire(ip) {
			http.Error(w, "too many concurrent speedtests", http.StatusTooManyRequests)
			return
		}
		defer speedRelease(ip)
		n := int64(50 << 20)
		if v, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64); err == nil && v > 0 {
			n = v
		}
		if n > speedMaxBytes {
			n = speedMaxBytes
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		chunk := make([]byte, speedChunk)
		for i := range chunk {
			chunk[i] = byte(i * 31)
		}
		flusher, _ := w.(http.Flusher)
		for sent := int64(0); sent < n; {
			m := int64(len(chunk))
			if rem := n - sent; rem < m {
				m = rem
			}
			if _, err := w.Write(chunk[:m]); err != nil {
				return
			}
			sent += m
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		ip := speedClientIP(r)
		if !speedAcquire(ip) {
			http.Error(w, "too many concurrent speedtests", http.StatusTooManyRequests)
			return
		}
		defer speedRelease(ip)
		got, _ := io.Copy(io.Discard, io.LimitReader(r.Body, speedMaxBytes))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "%d", got)
	})
	return mux
}

func startSpeedtestServer(port int) error {
	speedMu.Lock()
	defer speedMu.Unlock()
	if speedSrv != nil && speedPortOn == port {
		return nil
	}
	if speedSrv != nil {
		_ = speedSrv.Close()
		speedSrv = nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: speedtestMux(), ReadHeaderTimeout: 10 * time.Second}
	speedSrv = srv
	speedPortOn = port
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func stopSpeedtestServer() {
	speedMu.Lock()
	defer speedMu.Unlock()
	if speedSrv != nil {
		_ = speedSrv.Close()
		speedSrv = nil
		speedPortOn = 0
	}
}

func speedtestRunning() bool {
	speedMu.Lock()
	defer speedMu.Unlock()
	return speedSrv != nil
}

// ensureSelfStealRuntime 面板启动时把测速监听接回来（网盘是 systemd
// 单元自己会起来；nginx 站点文件也在盘上）。
func ensureSelfStealRuntime() {
	migrateSelfStealStreamConf()
	st := loadSelfStealState()
	if st.Enabled && st.Service == selfStealSpeedtest && st.SpeedPort > 0 {
		if err := startSpeedtestServer(st.SpeedPort); err != nil {
			log.Printf("偷自己测速站监听失败: %v", err)
		}
	}
}

const speedtestPage = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>网络测速</title>
<style>body{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;margin:0;padding:24px}
.card{max-width:560px;margin:40px auto;background:#161c24;border:1px solid #26303c;border-radius:12px;padding:28px}
h1{font-size:20px;margin:0 0 4px}.sub{color:#8b98a5;font-size:13px;margin-bottom:20px}
.big{font-size:44px;font-weight:700}.unit{font-size:15px;color:#8b98a5}
.grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;margin:18px 0}
.cell{background:#0f1419;border:1px solid #26303c;border-radius:8px;padding:12px}
.cell .k{color:#8b98a5;font-size:12px}.cell .v{font-size:20px;font-weight:600;margin-top:4px}
button{background:#1f6feb;color:#fff;border:0;border-radius:8px;padding:12px 28px;font-size:16px;cursor:pointer}
button:disabled{opacity:.5}</style></head><body>
<div class="card"><h1>网络测速</h1><div class="sub">下载 / 上传 / 延迟测试</div>
<div class="big"><span id="main">—</span> <span class="unit">Mbps</span></div>
<div class="grid">
<div class="cell"><div class="k">下载</div><div class="v" id="dl">—</div></div>
<div class="cell"><div class="k">上传</div><div class="v" id="ul">—</div></div>
<div class="cell"><div class="k">延迟</div><div class="v" id="ping">—</div></div>
</div>
<button id="go">开始测速</button></div>
<script>
const $=id=>document.getElementById(id);
async function pingTest(){let best=1e9;for(let i=0;i<5;i++){const t=performance.now();
await fetch('ping?'+Math.random(),{cache:'no-store'});best=Math.min(best,performance.now()-t);}
return best;}
async function dlTest(){const t=performance.now();let got=0;
const r=await fetch('download?bytes='+(100<<20)+'&'+Math.random(),{cache:'no-store'});
const rd=r.body.getReader();while(true){const{done,value}=await rd.read();if(done)break;
got+=value.length;const s=(performance.now()-t)/1000;
$('main').textContent=(got*8/s/1e6).toFixed(1);
if(s>10){rd.cancel();break;}}
return got*8/((performance.now()-t)/1000)/1e6;}
async function ulTest(){const data=new Uint8Array(20<<20);const t=performance.now();
await fetch('upload',{method:'POST',body:data,cache:'no-store'});
return data.length*8/((performance.now()-t)/1000)/1e6;}
$('go').onclick=async()=>{$('go').disabled=true;$('go').textContent='测速中…';
try{const p=await pingTest();$('ping').textContent=p.toFixed(0)+' ms';
const d=await dlTest();$('dl').textContent=d.toFixed(1);$('main').textContent=d.toFixed(1);
const u=await ulTest();$('ul').textContent=u.toFixed(1);}
catch(e){$('main').textContent='失败';}
$('go').disabled=false;$('go').textContent='再测一次';};
</script></body></html>
`

// ---- 状态与 API ----

type selfStealServiceStatus struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Version   string `json:"version,omitempty"`
	Admin     string `json:"admin,omitempty"`
	Password  string `json:"password,omitempty"`
}

func selfStealStatus() map[string]any {
	st := loadSelfStealState()
	services := []selfStealServiceStatus{
		{ID: selfStealSpeedtest, Label: selfStealServiceLabel(selfStealSpeedtest),
			Installed: true, Active: speedtestRunning()},
		{ID: selfStealFileBrowser, Label: selfStealServiceLabel(selfStealFileBrowser),
			Installed: st.FB.Installed, Active: selfStealUnitActive(selfStealFBUnit),
			Version: st.FB.Version, Admin: st.FB.Admin, Password: st.FB.Password},
		{ID: selfStealCloudreve, Label: selfStealServiceLabel(selfStealCloudreve),
			Installed: st.CR.Installed, Active: selfStealUnitActive(selfStealCRUnit),
			Version: st.CR.Version, Admin: st.CR.Admin, Password: st.CR.Password},
	}
	return map[string]any{
		"enabled": st.Enabled, "domain": st.Domain, "service": st.Service,
		"nginx_port": st.NginxPort, "services": services,
		"cert_domains":     selfStealCertDomains(),
		"mode":             st.Mode,
		"stream_installed": st.StreamInstalled,
		"reality_port":     st.RealityPort,
		"https_port":       st.HTTPSPort,
		"public_port":      443,
	}
}

func selfStealCertDomains() []string {
	var out []string
	for _, c := range listCerts() {
		if !c.SelfSign && c.Days > 0 {
			out = append(out, c.Domain)
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func handleSelfSteal(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealEnable(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain  string `json:"domain"`
		Service string `json:"service"`
	}
	if !c.decode(&body) {
		return
	}
	_, err := enableSelfSteal(body.Domain, body.Service)
	recordOp("开启偷自己伪装站", body.Domain+" / "+selfStealServiceLabel(body.Service), err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealDisable(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	_, err := disableSelfSteal()
	recordOp("关闭偷自己伪装站", "", err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

// handleSelfStealService 启停当前伪装站服务（start/stop/restart）。
func handleSelfStealService(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if !c.decode(&body) {
		return
	}
	st := loadSelfStealState()
	var err error
	switch st.Service {
	case selfStealSpeedtest:
		switch body.Action {
		case "start", "restart":
			stopSpeedtestServer()
			err = startSpeedtestServer(st.SpeedPort)
		case "stop":
			stopSpeedtestServer()
		default:
			err = fmt.Errorf("不支持的操作 %q", body.Action)
		}
	case selfStealFileBrowser, selfStealCloudreve:
		unit := selfStealFBUnit
		if st.Service == selfStealCloudreve {
			unit = selfStealCRUnit
		}
		switch body.Action {
		case "start", "stop", "restart":
			err = selfStealUnitAction(unit, body.Action)
		default:
			err = fmt.Errorf("不支持的操作 %q", body.Action)
		}
	default:
		err = fmt.Errorf("伪装站还没开启")
	}
	recordOp("伪装站服务"+body.Action, selfStealServiceLabel(st.Service), err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealPassword(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Service  string `json:"service"`
		Password string `json:"password"`
	}
	if !c.decode(&body) {
		return
	}
	selfStealMu.Lock()
	st := loadSelfStealState()
	var err error
	switch body.Service {
	case selfStealFileBrowser:
		err = setFileBrowserPassword(&st, body.Password)
	case selfStealCloudreve:
		err = setCloudrevePassword(&st, body.Password)
	default:
		err = fmt.Errorf("只有网盘能改管理员密码")
	}
	if err == nil {
		err = saveSelfStealState(st)
	}
	selfStealMu.Unlock()
	recordOp("改伪装站网盘密码", selfStealServiceLabel(body.Service), err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealLog(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	st := loadSelfStealState()
	var logPath string
	switch st.Service {
	case selfStealFileBrowser:
		_, _, _, logPath = fbPaths()
	case selfStealCloudreve:
		_, _, _, logPath = crPaths()
	default:
		c.ok(map[string]any{"log": "测速站是面板原生服务，没有单独日志"})
		return
	}
	c.ok(map[string]any{"log": readLastLines(logPath, 200)})
}
