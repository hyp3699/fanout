package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const selfStealPanelSite = `server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name panel.example.com;
    ssl_certificate /root/cert/panel.example.com/fullchain.pem;
    ssl_certificate_key /root/cert/panel.example.com/privkey.pem;
    location / { proxy_pass http://127.0.0.1:18080; }
}
`

const selfStealSubSite = `server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name sub.example.com;
    ssl_certificate /root/cert/sub.example.com/fullchain.pem;
    ssl_certificate_key /root/cert/sub.example.com/privkey.pem;
    location / { return 404; }
}
`

// setupSelfStealSNIPanel 造一个 nginx 已占 443（面板+订阅站）的环境。
func setupSelfStealSNIPanel(t *testing.T) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")
	if err := os.WriteFile(filepath.Join(lp.NginxConfDir, "fanout-panel.conf"),
		[]byte(selfStealPanelSite), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp.NginxSubConf, []byte(selfStealSubSite), 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["nginx -V"] = "nginx version: nginx/1.27.0\nconfigure arguments: --prefix=/etc/nginx --with-stream --with-stream_ssl_preread_module\n"
	fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=100,fd=6))\n" +
		"tcp LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=100,fd=7))\n"
	t.Cleanup(stopSpeedtestServer)
	return lp, fake
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读 %s 失败: %v", path, err)
	}
	return string(blob)
}

// 443 占用分类：空闲 / nginx / 自己直连节点 / 其他程序。
func TestSelfSteal443Classify(t *testing.T) {
	t.Run("nginx", func(t *testing.T) {
		setupSelfStealSNIPanel(t)
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443Nginx || len(info.Sites) != 2 {
			t.Fatalf("应判 nginx 且找到 2 个站点: %+v err=%v", info, err)
		}
	})
	t.Run("other", func(t *testing.T) {
		_, fake := setupPanel(t)
		fake.out["ss -lntup"] = "tcp LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=200,fd=3))\n"
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443Other || info.Process != "caddy" {
			t.Fatalf("应判其他程序 caddy: %+v err=%v", info, err)
		}
	})
	t.Run("own-node", func(t *testing.T) {
		lp, _ := setupPanel(t)
		writeSelfStealCert(t, lp, "drive.example.com")
		doc, _, err := buildInboundDoc(nodeCreateSpec{
			Kind: "vless-reality", SelfSteal: true, Domain: "drive.example.com",
		}, 1, 443)
		if err != nil {
			t.Fatal(err)
		}
		if err := saveNodeDoc("vless-reality-1.json", doc); err != nil {
			t.Fatal(err)
		}
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443OwnNode {
			t.Fatalf("应判自己直连节点: %+v err=%v", info, err)
		}
	})
	t.Run("free", func(t *testing.T) {
		_, fake := setupPanel(t)
		fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443Free {
			t.Fatalf("应判空闲: %+v err=%v", info, err)
		}
	})
}

// stream 配置渲染：SNI map、默认路由、无 SNI 路由、load_module。
func TestSelfStealStreamConfRender(t *testing.T) {
	st := selfStealState{
		Domain: "drive.example.com", NginxPort: 8443,
		RealityPort: 18443, HTTPSPort: 18444,
	}
	conf := buildSelfStealStreamConf(st, true, []string{"/usr/lib/nginx/modules/ngx_stream_module.so"})
	for _, want := range []string{
		"load_module /usr/lib/nginx/modules/ngx_stream_module.so;",
		"stream {",
		"map $ssl_preread_server_name $fanout_selfsteal_backend",
		`"" 127.0.0.1:8443;`,
		`~*^drive\.example\.com\.?$ 127.0.0.1:18443;`,
		"default 127.0.0.1:18444;",
		"listen 443;",
		"listen [::]:443;",
		"ssl_preread on;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("stream 配置缺 %q:\n%s", want, conf)
		}
	}
	// 已有 stream 块时文件不带外壳，include 塞进块里。
	main := "events {}\nstream {\n    server { listen 1234; }\n}\nhttp {}\n"
	next, wrap, err := prepareMainConfForStream(main, nil)
	if err != nil || wrap {
		t.Fatalf("已有 stream 块应 wrap=false: wrap=%v err=%v", wrap, err)
	}
	if !strings.Contains(next, "stream {\n    include ") {
		t.Fatalf("include 应塞进 stream 块:\n%s", next)
	}
	if stripped := stripSelfStealStreamMarkers(next); strings.Contains(stripped, "fanout-selfsteal-stream") {
		t.Fatalf("撤分流应删掉 include 行:\n%s", stripped)
	}
	// 没有 stream 块时 include 写在 http 前。
	next, wrap, err = prepareMainConfForStream("events {}\nhttp {}\n", nil)
	if err != nil || !wrap || !strings.Contains(next, "include ") ||
		strings.Index(next, "include ") > strings.Index(next, "http {") {
		t.Fatalf("include 应在 http 前且 wrap=true:\n%s err=%v", next, err)
	}
}

// 现有站点 listen 改写：v4/v6 挪回环，QUIC 不动；非 TLS/proxy_protocol 拒绝。
func TestSelfStealRewrite443Sites(t *testing.T) {
	lp, _ := setupPanel(t)
	site := `server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    listen 443 quic reuseport;
    # listen 443 ssl; 注释里的不算
    server_name a.example.com;
}
`
	if err := os.WriteFile(filepath.Join(lp.NginxConfDir, "a.conf"), []byte(site), 0644); err != nil {
		t.Fatal(err)
	}
	rewrites, err := scanNginx443Sites(18444)
	if err != nil || len(rewrites) != 1 {
		t.Fatalf("应改写 1 个文件: %d err=%v", len(rewrites), err)
	}
	got := string(rewrites[0].Rewritten)
	for _, want := range []string{
		// stream 会给回环上游带 PROXY 头，listen 必须声明收它；
		// 站点再从 PROXY 头取真实客户端 IP，重定向不带后端端口。
		"listen 127.0.0.1:18444 ssl http2 proxy_protocol;",
		"listen [::1]:18444 ssl http2 proxy_protocol;",
		"set_real_ip_from 127.0.0.1; # " + selfStealStreamMarker,
		"real_ip_header proxy_protocol; # " + selfStealStreamMarker,
		"port_in_redirect off; # " + selfStealStreamMarker,
		"listen 443 quic reuseport;",
		"# listen 443 ssl; 注释里的不算",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("改写结果缺 %q:\n%s", want, got)
		}
	}
	if len(rewrites[0].OriginalListens) != 2 {
		t.Fatalf("应记 2 条原 listen: %v", rewrites[0].OriginalListens)
	}

	for name, bad := range map[string]string{
		"plain": "server {\n    listen 443;\n    server_name b.example.com;\n}\n",
		"proxy": "server {\n    listen 443 ssl proxy_protocol;\n    server_name b.example.com;\n}\n",
	} {
		if err := os.WriteFile(filepath.Join(lp.NginxConfDir, "a.conf"), []byte(bad), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := scanNginx443Sites(18444); err == nil {
			t.Fatalf("%s 站点应拒绝自动迁移", name)
		}
	}
}

// nginx 占 443 时开偷自己：走 SNI 分流，站点挪回环，关站恢复原样。
func TestEnableSelfStealSNIAndDisableRestores(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	mainBefore := readFileString(t, lp.NginxMainConf)

	st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("开偷自己失败: %v", err)
	}
	if st.Mode != selfStealModeSNI || !st.StreamInstalled ||
		st.RealityPort == 0 || st.HTTPSPort == 0 || st.RealityPort == st.HTTPSPort {
		t.Fatalf("应是 SNI 分流模式: %+v", st)
	}
	panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf"))
	if !strings.Contains(panel, "listen 127.0.0.1:"+itoa(st.HTTPSPort)+" ssl http2 proxy_protocol;") ||
		!strings.Contains(panel, "real_ip_header proxy_protocol;") ||
		!strings.Contains(panel, "port_in_redirect off;") ||
		strings.Contains(panel, "listen 443 ssl") {
		t.Fatalf("面板站应挪到回环后端并透传真实 IP:\n%s", panel)
	}
	stream := readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "drive") || !strings.Contains(stream, itoa(st.RealityPort)) {
		t.Fatalf("stream 配置不对:\n%s", stream)
	}
	if main := readFileString(t, lp.NginxMainConf); !strings.Contains(main, "fanout-selfsteal-stream.conf") {
		t.Fatalf("主配置应 include stream 文件:\n%s", main)
	}
	if !fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Fatalf("443 应放行，calls=%v", fake.calls)
	}
	// 订阅站对外仍报 443，链接不带后端端口。
	if host, port := nginxSubDomain(); host != "sub.example.com" || port != "443" {
		t.Fatalf("订阅站应仍是 sub.example.com:443，实际 %s:%s", host, port)
	}
	status := selfStealStatus()
	if status["mode"] != selfStealModeSNI || status["stream_installed"] != true {
		t.Fatalf("状态应明示 SNI 模式: %v", status)
	}

	// 分流期间站点被改过（加注释）：关闭时只逆 listen，保留改动。
	panelPath := filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	if err := os.WriteFile(panelPath, []byte(panel+"# user tweak\n"), 0644); err != nil {
		t.Fatal(err)
	}
	st, err = disableSelfSteal()
	if err != nil {
		t.Fatalf("关偷自己失败: %v", err)
	}
	if st.Enabled || st.StreamInstalled || st.Mode != "" {
		t.Fatalf("关后状态不对: %+v", st)
	}
	panel = readFileString(t, panelPath)
	if !strings.Contains(panel, "listen 443 ssl http2;") ||
		!strings.Contains(panel, "listen [::]:443 ssl http2;") ||
		strings.Contains(panel, "proxy_protocol") || strings.Contains(panel, "port_in_redirect") ||
		strings.Contains(panel, "real_ip_header") || strings.Contains(panel, selfStealStreamMarker) ||
		!strings.Contains(panel, "# user tweak") {
		t.Fatalf("面板站应恢复 443（撤掉注入的 proxy_protocol/real_ip/port_in_redirect）且保留用户改动:\n%s", panel)
	}
	if sub := readFileString(t, lp.NginxSubConf); sub != selfStealSubSite {
		t.Fatalf("订阅站应原样恢复:\n%s", sub)
	}
	if main := readFileString(t, lp.NginxMainConf); main != mainBefore {
		t.Fatalf("主配置应恢复原样:\n%s", main)
	}
	if pathExists(lp.NginxStreamConf) {
		t.Fatal("stream 文件应删掉")
	}
}

// SNI 模式建偷自己节点：入站只听回环后端，链接仍域名:443，
// 删掉最后一个节点撤分流恢复站点。
func TestCreateSelfStealNodeSNI(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	st := loadSelfStealState()
	if n.Listen != "127.0.0.1" || n.Port != st.RealityPort ||
		n.PublicPort != 443 || n.SelfStealMode != selfStealModeSNI {
		t.Fatalf("入站应只听回环后端且对外 443: %+v state=%+v", n, st)
	}
	links := buildNodeLinks(n, n.Users[0], nil)
	if len(links) == 0 || !strings.Contains(links[0], "@drive.example.com:443?") {
		t.Fatalf("链接应是域名:443: %v", links)
	}
	if fake.has("nft add rule inet filter script_input tcp dport " + itoa(st.RealityPort) + " accept") {
		t.Fatal("回环后端端口不应放行")
	}
	if !fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Fatal("443 应放行")
	}
	// 第二个 443 偷自己节点应拒绝（同一域名只能路由一个）。
	if _, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	}); err == nil {
		t.Fatal("第二个 443 偷自己节点应报错")
	}
	// SNI 节点不能用普通改端口。
	if _, err := setNodePort(n.File, 24443); err == nil {
		t.Fatal("SNI 节点改端口应报错")
	}

	if err := deleteNode(n.File, false); err != nil {
		t.Fatalf("删节点失败: %v", err)
	}
	st = loadSelfStealState()
	if st.StreamInstalled || st.Mode != "" {
		t.Fatalf("删最后一个节点应撤分流: %+v", st)
	}
	if st.Enabled {
		t.Fatal("删最后一个偷自己节点应关掉伪装站（节点没了伪装站就没地方管）")
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("伪装站 nginx 配置应删掉")
	}
	if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); panel != selfStealPanelSite {
		t.Fatalf("面板站应恢复原样:\n%s", panel)
	}
	if pathExists(lp.NginxStreamConf) {
		t.Fatal("stream 文件应删掉")
	}
}

// nginx -t 失败时全部回滚：站点/主配置原样，不留 stream 与伪装站配置。
func TestEnableSelfStealSNIRollback(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	mainBefore := readFileString(t, lp.NginxMainConf)
	fake.fail = append(fake.fail, "nginx -t")
	if _, err := enableSelfSteal("drive.example.com", selfStealSpeedtest); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); panel != selfStealPanelSite {
		t.Fatalf("面板站应回滚原样:\n%s", panel)
	}
	if sub := readFileString(t, lp.NginxSubConf); sub != selfStealSubSite {
		t.Fatalf("订阅站应回滚原样:\n%s", sub)
	}
	if main := readFileString(t, lp.NginxMainConf); main != mainBefore {
		t.Fatalf("主配置应回滚原样:\n%s", main)
	}
	if pathExists(lp.NginxStreamConf) {
		t.Fatal("回滚后不应留 stream 文件")
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("回滚后不应留伪装站配置")
	}
	if st := loadSelfStealState(); st.Enabled || st.StreamInstalled {
		t.Fatalf("失败后状态不应开启: %+v", st)
	}
}

// 443 被其他程序占 / nginx 缺 stream 模块且自动安装没装上：明确报错，不动配置。
func TestEnableSelfSteal443Blocked(t *testing.T) {
	t.Run("other-process", func(t *testing.T) {
		lp, fake := setupPanel(t)
		writeSelfStealCert(t, lp, "drive.example.com")
		fake.out["ss -lntup"] = "tcp LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=200,fd=3))\n"
		_, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
		if err == nil || !strings.Contains(err.Error(), "caddy") {
			t.Fatalf("应报被 caddy 占用: %v", err)
		}
	})
	t.Run("no-stream-module", func(t *testing.T) {
		lp, fake := setupSelfStealSNIPanel(t)
		fake.out["nginx -V"] = "nginx version: nginx/1.27.0\nconfigure arguments: --prefix=/etc/nginx\n"
		_, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
		if err == nil || !strings.Contains(err.Error(), "stream 模块，自动安装失败") {
			t.Fatalf("应报 stream 模块自动安装失败: %v", err)
		}
		if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); panel != selfStealPanelSite {
			t.Fatalf("报错时不应动站点:\n%s", panel)
		}
	})
}

// 直连模式不变：443 空闲开偷自己不装分流，节点直接听 443。
func TestEnableSelfStealDirectUnchanged(t *testing.T) {
	lp, fake := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")
	fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	t.Cleanup(stopSpeedtestServer)
	st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("直连开偷自己失败: %v", err)
	}
	if st.Mode != selfStealModeDirect || st.StreamInstalled {
		t.Fatalf("443 空闲应直连: %+v", st)
	}
	if pathExists(lp.NginxStreamConf) {
		t.Fatal("直连不应写 stream 文件")
	}
}
