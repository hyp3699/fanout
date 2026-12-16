package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// VPNGate 配置的典型形态：裸 auth-user-pass、老 cipher、内嵌证书。
const testOVPNRaw = `client
dev tun
proto udp
remote vpn123456789.opengw.net 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-128-CBC
auth SHA1
verb 3
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
FAKECA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
FAKECERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
FAKEKEY
-----END PRIVATE KEY-----
</key>
`

func TestBuildExportOVPN(t *testing.T) {
	cfg, err := buildExportOVPN(testOVPNRaw)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"client", "dev tun", "remote vpn123456789.opengw.net 1194",
		"cipher AES-128-CBC", "auth SHA1",
		"data-ciphers AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>",
		"<ca>", "<cert>", "<key>",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("导出配置缺少 %q\n%s", want, cfg)
		}
	}
	// 裸 auth-user-pass 行必须被换掉，不能留着让手机手填
	for _, ln := range strings.Split(cfg, "\n") {
		if strings.TrimSpace(ln) == "auth-user-pass" {
			t.Errorf("导出配置仍有裸 auth-user-pass 行\n%s", cfg)
		}
	}
	if !strings.HasSuffix(cfg, "\n") {
		t.Error("导出配置应以换行结尾")
	}
}

func TestBuildExportOVPNVariants(t *testing.T) {
	// 已有内嵌凭据块：原样保留，不重复加
	raw := "client\nremote 1.2.3.4 443\nauth-user-pass auth.txt\n<auth-user-pass>\nu\np\n</auth-user-pass>\n"
	cfg, err := buildExportOVPN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(cfg, "<auth-user-pass>") != 1 || !strings.Contains(cfg, "\nu\np\n") {
		t.Errorf("已有凭据块不应改动\n%s", cfg)
	}
	// 没有 auth 行：补内嵌块（VPNGate 要 vpn/vpn）
	cfg, err = buildExportOVPN("client\nremote 1.2.3.4 443\n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>") {
		t.Errorf("缺 auth 行应补内嵌凭据\n%s", cfg)
	}
	// 已有 data-ciphers：不重复加
	cfg, err = buildExportOVPN("client\nremote 1.2.3.4 443\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(cfg, "data-ciphers ") != 1 {
		t.Errorf("data-ciphers 不应重复\n%s", cfg)
	}
	// 存量无配置原文 / 配置残缺：明确报错，不导出残缺配置
	if _, err := buildExportOVPN(""); err != errExitNoConfig {
		t.Errorf("空配置应报 errExitNoConfig，实际 %v", err)
	}
	if _, err := buildExportOVPN("client\ndev tun\n"); err == nil {
		t.Error("没有 remote 的配置应报错")
	}
}

func TestOVPNShareLinkRoundTrip(t *testing.T) {
	cfg, err := buildExportOVPN(testOVPNRaw)
	if err != nil {
		t.Fatal(err)
	}
	link := ovpnShareLink(cfg, "🇯🇵 日本 1.2.3.4")
	if !strings.HasPrefix(link, "ovpn://") {
		t.Fatalf("链接应以 ovpn:// 开头：%s", link)
	}
	payload, frag, ok := strings.Cut(strings.TrimPrefix(link, "ovpn://"), "#")
	if !ok {
		t.Fatalf("链接缺少 #名称：%s", link)
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("链接 payload 不是标准 Base64：%v", err)
	}
	if string(decoded) != cfg {
		t.Error("链接解码后应与导出配置逐字一致")
	}
	for _, want := range []string{"remote vpn123456789.opengw.net 1194", "<auth-user-pass>", "vpn"} {
		if !strings.Contains(string(decoded), want) {
			t.Errorf("链接解出的配置缺少 %q", want)
		}
	}
	name, err := url.QueryUnescape(frag)
	if err != nil || name != "🇯🇵 日本 1.2.3.4" {
		t.Errorf("链接名称往返不一致：%q %v", name, err)
	}
}

func testExportManager() *Manager {
	m := NewManager(8, "")
	m.tunnels[0] = &Tunnel{Slot: 0, Status: "up", Node: Node{
		HostName: "vpn123456789.opengw.net", IP: "1.2.3.4",
		Country: "Japan", CountryCode: "JP", Config: testOVPNRaw,
	}}
	m.tunnels[1] = &Tunnel{Slot: 1, Status: "up", Node: Node{
		HostName: "old.example.com", CountryCode: "KR",
	}}
	return m
}

func TestExportExit(t *testing.T) {
	m := testExportManager()
	exp, err := m.exportExit(0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(exp.FileName, ".ovpn") || !strings.Contains(exp.FileName, "JP") {
		t.Errorf("文件名不对：%s", exp.FileName)
	}
	if !strings.Contains(exp.Config, "<auth-user-pass>") || !strings.HasPrefix(exp.Link, "ovpn://") {
		t.Errorf("导出内容不完整：%+v", exp)
	}
	// 存量无配置：明确提示重新创建
	if _, err := m.exportExit(1); err != errExitNoConfig {
		t.Errorf("无配置存量应报 errExitNoConfig，实际 %v", err)
	}
	if _, err := m.exportExit(99); err != errExitGone {
		t.Errorf("不存在的出口应报 errExitGone，实际 %v", err)
	}
}

func TestAPIExitExport(t *testing.T) {
	h := apiExitExport(testExportManager())

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/exits/export?slot=0", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("导出应 200，实际 %d %s", rec.Code, rec.Body)
	}
	var exp exitExport
	if err := json.Unmarshal(rec.Body.Bytes(), &exp); err != nil {
		t.Fatal(err)
	}
	if exp.Config == "" || exp.Link == "" || exp.FileName == "" {
		t.Errorf("导出响应字段不齐：%+v", exp)
	}

	for _, tc := range []struct {
		url  string
		code int
	}{
		{"/api/exits/export?slot=1", http.StatusBadRequest},   // 存量无配置
		{"/api/exits/export?slot=99", http.StatusNotFound},    // 出口不存在
		{"/api/exits/export?slot=abc", http.StatusBadRequest}, // 参数无效
		{"/api/exits/export", http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
		if rec.Code != tc.code {
			t.Errorf("%s 应 %d，实际 %d %s", tc.url, tc.code, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "error") {
			t.Errorf("%s 应带 error 说明：%s", tc.url, rec.Body)
		}
	}
}
