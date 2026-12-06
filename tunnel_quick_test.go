package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const vmessWSSample = `{
  "inbounds": [
    {
      "type": "vmess",
      "tag": "vmess-ws-1",
      "listen": "127.0.0.1",
      "listen_port": 8101,
      "users": [{"name": "vmess-ws-user1", "uuid": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"}],
      "transport": {"type": "ws", "path": "/qt-ws", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
    }
  ]
}`

func TestQuickUnitNameAndState(t *testing.T) {
	lp, _ := setupPanel(t)
	if got := quickUnitName("vmess-ws", 1); got != "cf-quick-vmess-ws-1" {
		t.Fatalf("单元名不对: %s", got)
	}
	// 没有单元时状态是「不存在」
	domain, active, exists := quickTunnelState("cf-quick-vmess-ws-1")
	if exists || active || domain != "" {
		t.Fatalf("空环境状态不对: %q %v %v", domain, active, exists)
	}
	unit := "cf-quick-vmess-ws-1"
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, unit+".service"), []byte("[Unit]\n"), 0644)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, unit+".log"),
		[]byte("INF |  https://aaa-bbb.trycloudflare.com  |\nINF |  https://ccc-ddd.trycloudflare.com  |\n"), 0644)
	domain, _, exists = quickTunnelState(unit)
	if !exists {
		t.Fatal("单元应该存在")
	}
	if domain != "ccc-ddd.trycloudflare.com" {
		t.Fatalf("应该取最后一个域名: %q", domain)
	}
}

func TestQuickLinkRecognitionAndStrip(t *testing.T) {
	if !isQuickLink("vless://u@1.1.1.1:443?type=ws#🇯🇵临时隧道") {
		t.Error("临时隧道链接没认出来")
	}
	if !isQuickLink("vless://u@1.1.1.1:443?type=ws#QuickTunnel-old") {
		t.Error("旧版 QuickTunnel 备注没认出来")
	}
	if isQuickLink("vless://u@1.1.1.1:443?type=ws#普通节点") {
		t.Error("普通链接被误判")
	}
	vm := vmessLink(map[string]any{"ps": "🇯🇵临时隧道", "add": "1.1.1.1"})
	if !isQuickLink(vm) {
		t.Error("vmess 临时隧道链接没认出来")
	}
}

func TestQuickRefreshLinkVlessWS(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#旧链接\n"+
			"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.1.1.1:443?type=ws#旧临时隧道\n"), 0644)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickRefreshLink(n, "abc-def.trycloudflare.com"); err != nil {
		t.Fatalf("刷新链接失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	text := string(blob)
	if !strings.Contains(text, "sni=abc-def.trycloudflare.com") || !strings.Contains(text, "host=abc-def.trycloudflare.com") {
		t.Fatalf("隧道域名没写进链接: %s", text)
	}
	if !strings.Contains(text, cdnPreferredHost+":443") {
		t.Errorf("应该用优选域名做地址: %s", text)
	}
	if strings.Contains(text, "旧临时隧道") {
		t.Errorf("旧的临时隧道链接应该被清掉: %s", text)
	}
	if !strings.Contains(text, "旧链接") {
		t.Errorf("普通链接不该被动: %s", text)
	}
}

// TestQuickRefreshLinkVlessWSWithEnc 临时隧道刷新时，开了 enc 的链接要带密钥，
// 不能写死 encryption=none（服务端开了 decryption，客户端不带密钥握手会失败）。
func TestQuickRefreshLinkVlessWSWithEnc(t *testing.T) {
	lp, _ := setupPanel(t)
	dec, enc, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	nodeJSON := `{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-ws-1",
      "listen": "::",
      "listen_port": 23457,
      "users": [{"name": "vless-ws-user1", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}],
      "decryption": "` + dec + `",
      "transport": {"type": "ws", "path": "/abcd-ws", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
    }
  ]
}`
	writeTestNode(t, lp, "vless-ws-1.json", nodeJSON)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#旧链接\n"), 0644)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if !n.EncOn {
		t.Fatal("节点应该识别为已开 enc")
	}
	if err := quickRefreshLink(n, "abc-def.trycloudflare.com"); err != nil {
		t.Fatalf("刷新链接失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	text := string(blob)
	if !strings.Contains(text, "encryption="+enc) {
		t.Errorf("临时隧道链接应该带当前 encryption 密钥: %s", text)
	}
	if strings.Contains(text, "encryption=none") {
		t.Errorf("开了 enc，临时隧道链接里不应该有 encryption=none: %s", text)
	}
}

func TestQuickRefreshLinkVmessWS(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"), []byte(""), 0644)
	n, _, err := loadNode("vmess-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickRefreshLink(n, "xyz.trycloudflare.com"); err != nil {
		t.Fatalf("刷新失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	vm, ok := decodeVmess(firstLinkLine(string(blob)))
	if !ok {
		t.Fatalf("vmess 链接解不开: %s", blob)
	}
	if str(vm["add"]) != cdnPreferredHost || str(vm["sni"]) != "xyz.trycloudflare.com" || str(vm["port"]) != "443" {
		t.Fatalf("vmess 隧道链接不对: %+v", vm)
	}
	if !strings.Contains(str(vm["ps"]), "临时隧道") {
		t.Errorf("备注应该标出临时隧道: %v", vm["ps"])
	}
}

func TestQuickWriteUnitContent(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickWriteUnit(n); err != nil {
		t.Fatalf("写单元失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-ws-1.service"))
	text := string(blob)
	for _, want := range []string{
		"ExecStart=" + lp.QuickBin + " tunnel",
		"--url http://localhost:23457",
		"--logfile " + lp.QuickDir + "/cf-quick-vless-ws-1.log",
		"Restart=always",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("单元里缺 %q:\n%s", want, text)
		}
	}
}

func TestListQuickTunnels(t *testing.T) {
	lp, _ := setupPanel(t)
	for _, name := range []string{"cf-quick-vmess-ws-1.service", "cf-quick-watchdog.timer", "other.service"} {
		_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, name), []byte("x"), 0644)
	}
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("https://q1.trycloudflare.com\n"), 0644)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	list := listQuickTunnels()
	if len(list) != 1 {
		t.Fatalf("应该只列出一条临时隧道: %+v", list)
	}
	if list[0].Kind != "vmess-ws" || list[0].Number != 1 || list[0].Domain != "q1.trycloudflare.com" {
		t.Fatalf("临时隧道信息不对: %+v", list[0])
	}
	if list[0].Port != 8101 {
		t.Errorf("端口没读出来: %+v", list[0])
	}
}

func TestQuickResetCreds(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	id, path, err := quickResetCreds("vmess-ws-1.json")
	if err != nil {
		t.Fatalf("重置凭据失败: %v", err)
	}
	if len(id) != 36 || !strings.HasSuffix(path, "-ws") {
		t.Fatalf("新凭据不对: %s %s", id, path)
	}
	doc, _ := readNodeDoc("vmess-ws-1.json")
	ib := firstInbound(doc)
	if str(inboundUserMaps(ib)[0]["uuid"]) != id {
		t.Error("UUID 没写进配置")
	}
	if str(obj(ib["transport"])["path"]) != path {
		t.Error("路径没写进配置")
	}
	_ = lp
}

// TestQuickSwitchProtocolSevenKinds v1.5.26：7 种临时隧道协议互切。
// 切到 trojan 时用户字段必须是 password（写 uuid 会被 sing-box check 以
// unknown field 拒掉）；VLESS 之间切 decryption 跟着走，切出 VLESS 时删掉。
func TestQuickSwitchProtocolSevenKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	dec, _, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	// 带加密的 VLESS XHTTP 专用入站
	body := `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,
      "users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],
      "decryption": "` + dec + `",
      "transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`
	writeTestNode(t, lp, "vless-xhttp-1.json", body)
	_ = os.MkdirAll(lp.QuickDir, 0755)
	_ = writeFileAtomic(filepath.Join(lp.QuickDir, "vless-xhttp-1.dedicated"), nil, 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"), []byte(""), 0644)

	// 1) vless-xhttp（带加密）→ trojan-xhttp：协议与传输都变，用户变 password，decryption 删掉
	n, err := quickSwitchProtocol("vless-xhttp-1.json", "trojan-xhttp")
	if err != nil {
		t.Fatalf("切到 trojan-xhttp 失败: %v", err)
	}
	if n.Kind != "trojan-xhttp" || n.Protocol != "trojan" || n.Transport != "xhttp" {
		t.Fatalf("切换结果不对: %+v", n)
	}
	if n.Path != "/abc-xhttp" {
		t.Errorf("路径应该保持不变: %s", n.Path)
	}
	doc, _ := readNodeDoc(n.File)
	ib := firstInbound(doc)
	if _, hasDec := ib["decryption"]; hasDec {
		t.Error("切出 VLESS 后 decryption 应该删掉")
	}
	users := inboundUserMaps(ib)
	if len(users) != 1 {
		t.Fatalf("用户数不对: %d", len(users))
	}
	if _, hasUUID := users[0]["uuid"]; hasUUID {
		t.Error("trojan 用户不该有 uuid 字段（sing-box check 会拒掉）")
	}
	if str(users[0]["password"]) != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("trojan 密码应该沿用原 UUID: %+v", users[0])
	}
	if pathExists(filepath.Join(lp.ConfDir, "vless-xhttp-1.json")) {
		t.Error("旧配置文件没删掉")
	}

	// 2) trojan-xhttp → vmess-xhttp：密码变回 uuid
	n, err = quickSwitchProtocol(n.File, "vmess-xhttp")
	if err != nil {
		t.Fatalf("切到 vmess-xhttp 失败: %v", err)
	}
	if n.Protocol != "vmess" || n.Transport != "xhttp" {
		t.Fatalf("切换结果不对: %+v", n)
	}
	doc, _ = readNodeDoc(n.File)
	users = inboundUserMaps(firstInbound(doc))
	if str(users[0]["uuid"]) != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("vmess uuid 应该沿用原密码值: %+v", users[0])
	}

	// 3) vmess-xhttp → xhttp-udp-tls：本质是 VLESS + xhttp，不配 TLS
	n, err = quickSwitchProtocol(n.File, "xhttp-udp-tls")
	if err != nil {
		t.Fatalf("切到 xhttp-udp-tls 失败: %v", err)
	}
	if n.Protocol != "vless" || n.Transport != "xhttp" {
		t.Fatalf("切换结果不对: %+v", n)
	}
	doc, _ = readNodeDoc(n.File)
	if _, hasTLS := firstInbound(doc)["tls"]; hasTLS {
		t.Error("隧道形态的 xhttp-udp-tls 不该配 TLS（TLS 由 trycloudflare 边缘终结）")
	}

	// 4) xhttp-udp-tls → vless-ws：回到 WS，带 early-data
	n, err = quickSwitchProtocol(n.File, "vless-ws")
	if err != nil {
		t.Fatalf("切回 vless-ws 失败: %v", err)
	}
	doc, _ = readNodeDoc(n.File)
	tr := obj(firstInbound(doc)["transport"])
	if str(tr["type"]) != "ws" || num(tr["max_early_data"]) != 2048 {
		t.Errorf("WS 传输应该带 early-data: %+v", tr)
	}

	// 5) vless-ws（带加密）→ vless-xhttp：decryption 跟着走
	dec2, _, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	doc, _ = readNodeDoc(n.File)
	firstInbound(doc)["decryption"] = dec2
	if err := saveNodeDoc(n.File, doc); err != nil {
		t.Fatal(err)
	}
	n, err = quickSwitchProtocol(n.File, "vless-xhttp")
	if err != nil {
		t.Fatalf("VLESS 之间切换失败: %v", err)
	}
	doc, _ = readNodeDoc(n.File)
	if str(firstInbound(doc)["decryption"]) != dec2 {
		t.Error("VLESS 之间切换，decryption 应该原样保留")
	}
	if !n.EncOn {
		t.Error("切换后的节点应该识别为已开 enc")
	}

	// 6) 同种拒绝、非法目标拒绝
	if _, err := quickSwitchProtocol(n.File, "vless-xhttp"); err == nil {
		t.Error("切到同一种应该拒绝")
	}
	if _, err := quickSwitchProtocol(n.File, "trojan-tcp"); err == nil {
		t.Error("切到临时隧道不支持的协议应该拒绝")
	}
	if _, err := quickSwitchProtocol(n.File, ""); err != nil {
		// 空目标走老默认：VLESS WS 与 VMess WS 互切
		t.Errorf("空目标应该按老默认互切: %v", err)
	}
}

// TestQuickRefreshLinkNewXhttpKinds v1.5.26：新增的 3 种隧道链接格式
// 直接搬 CDN 的 enableCDN（链接格式与 REPORT.md 里实测通过的格式一致）。
func TestQuickRefreshLinkNewXhttpKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	dec, enc, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		kind, file, body, want string
	}{
		{"vmess-xhttp", "vmess-xhttp-1.json",
			`{"inbounds":[{"type":"vmess","tag":"vmess-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`,
			"vmess://"},
		{"trojan-xhttp", "trojan-xhttp-1.json",
			`{"inbounds":[{"type":"trojan","tag":"trojan-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","password":"trojan-pass-1"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`,
			"trojan://trojan-pass-1@" + cdnPreferredHost + ":443?security=tls&sni=xyz.trycloudflare.com&type=xhttp&host=xyz.trycloudflare.com&path=/abc-xhttp"},
		{"xhttp-udp-tls", "xhttp-udp-tls-1.json",
			`{"inbounds":[{"type":"vless","tag":"xhttp-udp-tls-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"decryption":"` + dec + `","transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`,
			"vless://11111111-2222-3333-4444-555555555555@" + cdnPreferredHost + ":443?encryption=" + enc + "&security=tls&sni=xyz.trycloudflare.com&type=xhttp&host=xyz.trycloudflare.com&path=/abc-xhttp"},
	}
	for _, c := range cases {
		writeTestNode(t, lp, c.file, c.body)
		_ = os.WriteFile(filepath.Join(lp.URLDir, strings.TrimSuffix(c.file, ".json")+".txt"), []byte(""), 0644)
		n, _, err := loadNode(c.file)
		if err != nil {
			t.Fatal(err)
		}
		if err := quickRefreshLink(n, "xyz.trycloudflare.com"); err != nil {
			t.Fatalf("%s 刷新链接失败: %v", c.kind, err)
		}
		blob, _ := os.ReadFile(filepath.Join(lp.URLDir, strings.TrimSuffix(c.file, ".json")+".txt"))
		line := firstLinkLine(string(blob))
		if c.kind == "vmess-xhttp" {
			vm, ok := decodeVmess(line)
			if !ok {
				t.Fatalf("vmess 链接解不开: %s", line)
			}
			if str(vm["net"]) != "xhttp" || str(vm["sni"]) != "xyz.trycloudflare.com" || str(vm["path"]) != "/abc-xhttp" {
				t.Fatalf("vmess-xhttp 隧道链接不对: %+v", vm)
			}
			continue
		}
		if !strings.HasPrefix(line, c.want) {
			t.Fatalf("%s 隧道链接不对:\n得到: %s\n想要前缀: %s", c.kind, line, c.want)
		}
		if c.kind == "xhttp-udp-tls" && strings.Contains(line, "encryption=none") {
			t.Errorf("开了 enc，隧道链接里不应该有 encryption=none: %s", line)
		}
	}
}

// TestQuickStartAcceptsSevenKinds quickStart 白名单扩到 7 种：
// 7 种都通过类型检查（走到 systemd 检查才失败，本机没有 systemd）；
// 非 WS/XHTTP 类在类型检查就被拒。
func TestQuickStartAcceptsSevenKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	if systemdAvailable() {
		t.Skip("本机有 systemd，跳过（会真去启动隧道）")
	}
	for _, kind := range quickKinds {
		file := kind + "-1.json"
		writeTestNode(t, lp, file, `{"inbounds":[{"type":"vless","tag":"`+kind+`-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`)
		_, err := quickStart(file)
		if err == nil || strings.Contains(err.Error(), "不支持临时隧道") {
			t.Errorf("%s 应该通过类型检查: %v", kind, err)
		}
	}
	writeTestNode(t, lp, "trojan-tcp-1.json", `{"inbounds":[{"type":"trojan","tag":"trojan-tcp-1","listen":"::","listen_port":8101,"users":[{"name":"u1","password":"x"}]}]}`)
	if _, err := quickStart("trojan-tcp-1.json"); err == nil || !strings.Contains(err.Error(), "不支持临时隧道") {
		t.Errorf("trojan-tcp 应该在类型检查被拒: %v", err)
	}
}

// TestQuickResetCredsAllXhttpKinds 重置凭据时，4 种 xhttp 入站的路径后缀都是 -xhttp。
func TestQuickResetCredsAllXhttpKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	for _, kind := range []string{"vmess-xhttp", "trojan-xhttp", "xhttp-udp-tls"} {
		proto := "vmess"
		if strings.HasPrefix(kind, "trojan") {
			proto = "trojan"
		} else if kind == "xhttp-udp-tls" {
			proto = "vless"
		}
		user := `{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}`
		if proto == "trojan" {
			user = `{"name":"u1","password":"trojan-pass-1"}`
		}
		body := `{"inbounds":[{"type":"` + proto + `","tag":"` + kind + `-1","listen":"127.0.0.1","listen_port":8101,"users":[` + user + `],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`
		writeTestNode(t, lp, kind+"-1.json", body)
		_, path, err := quickResetCreds(kind + "-1.json")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(path, "-xhttp") {
			t.Errorf("%s 重置后的路径后缀应该是 -xhttp: %s", kind, path)
		}
	}
}

// TestNodeEncToggleUpdatesQuickLink VLESS 临时隧道入站开加密后，
// 隧道链接里的 encryption 要跟着换成新密钥（只 reload，不动隧道进程）。
func TestNodeEncToggleUpdatesQuickLink(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-xhttp-1.json", `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@cf.877774.xyz:443?encryption=none&security=tls&sni=abc-def.trycloudflare.com&type=xhttp&host=abc-def.trycloudflare.com&path=/abc-xhttp#%F0%9F%87%AF%E4%B8%B4%E6%97%B6%E9%9A%A7%E9%81%93\n"), 0644)
	if err := setNodeEnc("vless-xhttp-1.json", true); err != nil {
		t.Fatalf("开加密失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"))
	text := string(blob)
	if strings.Contains(text, "encryption=none") {
		t.Errorf("开加密后隧道链接里不应该还有 encryption=none: %s", text)
	}
	if !strings.Contains(text, "encryption=mlkem768x25519plus.native.1rtt.") {
		t.Errorf("开加密后隧道链接应该带新密钥: %s", text)
	}
	if !strings.Contains(text, "sni=abc-def.trycloudflare.com") {
		t.Errorf("开加密不该动隧道域名: %s", text)
	}
}

func TestQuickResetCredsUsesXhttpPath(t *testing.T) {
	lp, _ := setupPanel(t)
	body := `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,
      "users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],
      "transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`
	writeTestNode(t, lp, "vless-xhttp-1.json", body)
	_, path, err := quickResetCreds("vless-xhttp-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, "-xhttp") {
		t.Errorf("XHTTP 入站的路径后缀应该是 -xhttp: %s", path)
	}
}

func TestCreateQuickTunnelInbound(t *testing.T) {
	lp, fake := setupPanel(t)
	// 假装 cloudflared 已装、systemd 可用、隧道已经拿到域名
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("INF |  https://qt-test.trycloudflare.com  |\n"), 0644)
	oldSystemd := systemdAvailable
	systemdAvailable = func() bool { return true }
	t.Cleanup(func() { systemdAvailable = oldSystemd })
	fake.out["systemctl is-active"] = "active"

	n, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true})
	if err != nil {
		t.Fatalf("建临时隧道入站失败: %v", err)
	}
	if n.File != "vmess-ws-1.json" || n.Kind != "vmess-ws" {
		t.Fatalf("应该建一条 vmess-ws 入站: %+v", n)
	}
	if n.Port != 8101 {
		t.Errorf("临时隧道专用入站默认端口应该是 8101: %d", n.Port)
	}
	doc, _ := readNodeDoc(n.File)
	if listen := str(firstInbound(doc)["listen"]); listen != "127.0.0.1" {
		t.Errorf("只应监听本机: %q", listen)
	}
	if !pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("应该写 dedicated 标记")
	}
	if !pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("应该写 cf-quick 单元")
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	lines := strings.Fields(strings.TrimSpace(string(blob)))
	if len(lines) != 1 {
		t.Fatalf("专用隧道入站只该有一条隧道链接，实际 %d 条:\n%s", len(lines), blob)
	}
	vm, ok := decodeVmess(lines[0])
	if !ok || str(vm["sni"]) != "qt-test.trycloudflare.com" || str(vm["port"]) != "443" {
		t.Fatalf("隧道链接不对: %s", lines[0])
	}
	if n.QuickDomain != "qt-test.trycloudflare.com" {
		t.Errorf("返回的节点应该带上隧道域名: %+v", n)
	}
	if !fake.has("systemctl restart cf-quick-vmess-ws-1") {
		t.Error("应该启动隧道服务")
	}
}
