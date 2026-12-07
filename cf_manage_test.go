package main

// v1.5.33：顶部 CF 按钮的管理弹窗（脚本 manage_cf 的面板版）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func callCFManage(t *testing.T, h http.HandlerFunc, body map[string]any) map[string]any {
	t.Helper()
	blob, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/cf/manage/x", strings.NewReader(string(blob)))
	rr := httptest.NewRecorder()
	h(rr, req)
	var out map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatalf("接口返回的不是 JSON: %v（body=%s）", err, rr.Body.String())
	}
	return out
}

func setupManageCred(t *testing.T) string {
	t.Helper()
	setupNamedCredForCF(t)
	creds := sortedNamedCreds()
	if len(creds) == 0 {
		t.Fatal("命名凭证没加上")
	}
	return creds[0].ID
}

func TestCFManageTunnels(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.tunnels = []map[string]any{
		{"id": "tun-1", "name": "主隧道", "status": "healthy",
			"connections": []any{map[string]any{"origin_ip": "203.0.113.9"}}},
		{"id": "tun-2", "name": "备用隧道", "status": "down", "connections": []any{}},
	}
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "service": "http://127.0.0.1:8080"},
		map[string]any{"hostname": "b.example.com", "service": "http://127.0.0.1:8081"},
		map[string]any{"service": "http_status:404"},
	}
	out := callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("查看隧道应成功，实际 %v", out["error"])
	}
	tunnels, _ := out["tunnels"].([]any)
	if len(tunnels) != 2 {
		t.Fatalf("应列出 2 条隧道，实际 %v", out["tunnels"])
	}
	first := obj(tunnels[0])
	if str(first["name"]) != "主隧道" || str(first["status"]) != "healthy" {
		t.Errorf("第一条隧道名/状态不对：%v", first)
	}
	hosts, _ := first["hostnames"].([]any)
	if len(hosts) != 2 {
		t.Errorf("主隧道应带 2 个 ingress 域名，实际 %v", first["hostnames"])
	}
	conns, _ := first["connections"].([]any)
	if len(conns) != 1 || str(conns[0]) != "203.0.113.9" {
		t.Errorf("主隧道出口 IP 不对：%v", first["connections"])
	}
	// 响应里不许出现凭证（token 只在请求头里，不进响应体）。
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), namedCredByID(credID).Token) {
		t.Errorf("响应里泄露了凭证")
	}
	if mock.lastAuth != "Bearer "+namedCredByID(credID).Token {
		t.Errorf("应用指定凭证的 Token，实际 Authorization=%s", mock.lastAuth)
	}
}

func TestCFManageTunnelRoute(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.tunnels = []map[string]any{
		{"id": "tun-1", "name": "主隧道", "status": "healthy", "connections": []any{}},
	}
	mock.ingress = []any{}
	body := map[string]any{"cred_id": credID, "tunnel_id": "tun-1",
		"hostname": "node.example.com", "path": "/ws", "port": 8080}
	out := callCFManage(t, handleCFManageTunnelRoute, body)
	if out["error"] != nil {
		t.Fatalf("添加隧道路由应成功，实际 %v", out["error"])
	}
	if str(out["hostname"]) != "node.example.com" {
		t.Errorf("返回的域名不对：%v", out)
	}
	if len(mock.ingress) != 2 { // 新路由 + 兜底 404
		t.Fatalf("ingress 应有 2 条，实际 %v", mock.ingress)
	}
	rule := obj(mock.ingress[0])
	if str(rule["hostname"]) != "node.example.com" || str(rule["service"]) != "http://127.0.0.1:8080" {
		t.Errorf("ingress 规则不对：%v", rule)
	}
	foundCNAME := false
	for _, rec := range mock.dns {
		if str(rec["type"]) == "CNAME" && str(rec["name"]) == "node.example.com" &&
			str(rec["content"]) == "tun-1.cfargotunnel.com" {
			foundCNAME = true
		}
	}
	if !foundCNAME {
		t.Errorf("应给域名加上 Tunnel CNAME，实际 DNS=%v", mock.dns)
	}
	// 重复路由拒绝
	out = callCFManage(t, handleCFManageTunnelRoute, body)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "路由已存在") {
		t.Errorf("重复路由应报错，实际 %v", out["error"])
	}
	// 校验分支：端口无效、域名无效、没选隧道
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"端口无效", map[string]any{"cred_id": credID, "tunnel_id": "tun-1", "hostname": "x.example.com", "port": 0}, "端口无效"},
		{"域名无效", map[string]any{"cred_id": credID, "tunnel_id": "tun-1", "hostname": "not a domain", "port": 8080}, "隧道域名无效"},
		{"没选隧道", map[string]any{"cred_id": credID, "hostname": "x.example.com", "port": 8080}, "先选一个 Tunnel"},
	} {
		out := callCFManage(t, handleCFManageTunnelRoute, tc.body)
		if out["error"] == nil || !strings.Contains(out["error"].(string), tc.want) {
			t.Errorf("%s：应报 %q，实际 %v", tc.name, tc.want, out["error"])
		}
	}
}

func TestCFManageDNSLifecycle(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	// 添加：主机记录 www，IP 留空（用本机公网 IP 203.0.113.9）
	out := callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "subdomain": "www", "ip": ""})
	if out["error"] != nil {
		t.Fatalf("添加 DNS 应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "www.example.com" || str(out["type"]) != "A" || str(out["ip"]) != "203.0.113.9" {
		t.Errorf("添加 DNS 返回不对：%v", out)
	}
	// 添加 IPv6 → AAAA
	out = callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "subdomain": "v6", "ip": "2001:db8::1"})
	if out["error"] != nil || str(out["type"]) != "AAAA" {
		t.Fatalf("IPv6 应建成 AAAA，实际 %v", out)
	}
	// 列出
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	recs, _ := out["records"].([]any)
	if len(recs) != 2 {
		t.Fatalf("应列出 2 条记录，实际 %v", out["records"])
	}
	// 删除第一条
	id := str(obj(recs[0])["id"])
	out = callCFManage(t, handleCFManageDNSDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_id": id})
	if out["error"] != nil {
		t.Fatalf("删除 DNS 应成功，实际 %v", out["error"])
	}
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if recs, _ := out["records"].([]any); len(recs) != 1 {
		t.Errorf("删后应剩 1 条记录，实际 %v", out["records"])
	}
	_ = mock
}

func TestCFManageOriginRules(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.sslMode = "flexible"
	mock.origin = []any{
		map[string]any{"description": "Auto_Script:VLESS_WSTLS_CDN_old.example.com", "enabled": true,
			"expression":        `(http.host eq "old.example.com")`,
			"action_parameters": map[string]any{"origin": map[string]any{"port": 8080}}},
	}
	// 列出：域名与端口从规则里解析出来，SSL 模式也带上
	out := callCFManage(t, handleCFManageOriginList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if out["error"] != nil {
		t.Fatalf("列回源规则应成功，实际 %v", out["error"])
	}
	if str(out["ssl"]) != "flexible" {
		t.Errorf("SSL 模式应是 flexible，实际 %v", out["ssl"])
	}
	rules, _ := out["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("应列出 1 条规则，实际 %v", out["rules"])
	}
	rv := obj(rules[0])
	if str(rv["domain"]) != "old.example.com" || num(rv["port"]) != 8080 {
		t.Errorf("规则解析不对：%v", rv)
	}
	// 新建：前缀 cdn、端口 9090、SSL 改 full
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "cdn", "port": 9090, "ssl": "full"})
	if out["error"] != nil {
		t.Fatalf("新建回源规则应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "cdn.example.com" {
		t.Errorf("新建的域名不对：%v", out)
	}
	if mock.sslMode != "full" {
		t.Errorf("SSL 模式应改成 full，实际 %s", mock.sslMode)
	}
	foundDNS, foundRule := false, false
	for _, rec := range mock.dns {
		if str(rec["name"]) == "cdn.example.com" && str(rec["content"]) == "203.0.113.9" {
			foundDNS = true
		}
	}
	for _, r := range mock.origin {
		if str(obj(r)["description"]) == "Auto_Script:VLESS_WSTLS_CDN_cdn.example.com" {
			foundRule = true
		}
	}
	if !foundDNS || !foundRule {
		t.Errorf("新建应同时写 DNS 与回源规则，DNS=%v 规则=%v", mock.dns, mock.origin)
	}
	// 前缀为空拒绝
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "", "port": 9090})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "域名前缀不能为空") {
		t.Errorf("前缀为空应报错，实际 %v", out["error"])
	}
	// 删除第 0 条（old.example.com）：规则没了，DNS 也一起删
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0})
	if out["error"] != nil {
		t.Fatalf("删除回源规则应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "old.example.com" {
		t.Errorf("删除返回的域名不对：%v", out)
	}
	if len(mock.origin) != 1 {
		t.Errorf("删后应剩 1 条规则，实际 %v", mock.origin)
	}
	// 序号越界拒绝
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 9})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "规则不存在") {
		t.Errorf("序号越界应报错，实际 %v", out["error"])
	}
}

func TestCFManageRequiresCred(t *testing.T) {
	_, _ = setupCF(t) // 有 mock API，但没有命名凭证
	out := callCFManage(t, handleCFManageTunnels, map[string]any{})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "先配置凭证") {
		t.Errorf("没凭证应报先配置凭证，实际 %v", out["error"])
	}
}

func TestCFManageServerIP(t *testing.T) {
	_, _ = setupPanel(t)
	req := httptest.NewRequest(http.MethodGet, "/api/cf/manage/server-ip", nil)
	rr := httptest.NewRecorder()
	handleCFManageServerIP(rr, req)
	var out map[string]any
	_ = json.NewDecoder(rr.Body).Decode(&out)
	if str(out["ip"]) != "203.0.113.9" {
		t.Errorf("本机公网 IP 应是测试覆盖值，实际 %v", out)
	}
}

func TestParseOriginRuleDomain(t *testing.T) {
	cases := map[string]string{
		`(http.host eq "cdn.example.com")`: "cdn.example.com",
		`(http.host eq "a.b.example.com")`: "a.b.example.com",
		`http.host eq "x.example.org"`:     "x.example.org",
		`(ip.src eq 1.2.3.4)`:              "",
		``:                                 "",
	}
	for expr, want := range cases {
		if got := parseOriginRuleDomain(expr); got != want {
			t.Errorf("parseOriginRuleDomain(%q) = %q，应为 %q", expr, got, want)
		}
	}
}
