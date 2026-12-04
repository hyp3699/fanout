package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVLESSEncKeysRoundTrip 密钥现生成后，从 decryption 能推导出同一对 encryption。
func TestVLESSEncKeysRoundTrip(t *testing.T) {
	dec, enc, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	if !strings.HasPrefix(dec, "mlkem768x25519plus.native.0s.") {
		t.Errorf("decryption 格式不对: %.40s", dec)
	}
	if !strings.HasPrefix(enc, "mlkem768x25519plus.native.1rtt.") {
		t.Errorf("encryption 格式不对: %.40s", enc)
	}
	derived, err := encClientKeyFromDecryption(dec)
	if err != nil {
		t.Fatalf("从 decryption 推导失败: %v", err)
	}
	if derived != enc {
		t.Error("推导出的 encryption 与生成的不一致")
	}
	if _, err := encClientKeyFromDecryption(""); err == nil {
		t.Error("空密钥应该报错")
	}
	if _, err := encClientKeyFromDecryption("mlkem768x25519plus.native.0s.!!!"); err == nil {
		t.Error("非法 base64 应该报错")
	}
}

// TestReplaceEncInLinks 只动 vless 链接，vmess 的 encryption 字段不动。
func TestReplaceEncInLinks(t *testing.T) {
	text := "vless://u@1.2.3.4:443?encryption=none&security=tls#n\n" +
		"vmess://eyJ2IjoiMiIsImVuY3J5cHRpb24iOiJhdXRvIn0=\n"
	out := replaceEncInLinks(text, "mlkem768x25519plus.native.1rtt.KEY")
	if !strings.Contains(out, "encryption=mlkem768x25519plus.native.1rtt.KEY") {
		t.Errorf("vless 链接没换上密钥: %s", out)
	}
	if strings.Contains(out, "encryption=none") {
		t.Errorf("还残留 encryption=none: %s", out)
	}
	if !strings.Contains(out, "vmess://eyJ2IjoiMiIsImVuY3J5cHRpb24iOiJhdXRvIn0=") {
		t.Errorf("vmess 链接被动了: %s", out)
	}
	back := replaceEncInLinks(out, "none")
	if !strings.Contains(back, "encryption=none") {
		t.Errorf("关掉后应该恢复 encryption=none: %s", back)
	}
}

// TestNodeEncToggleAPI 面板开关 enc：开 → 配置里有 decryption、链接带密钥；
// 关 → decryption 没了、链接恢复 encryption=none。非 VLESS 入站拒绝。
func TestNodeEncToggleAPI(t *testing.T) {
	lp, _ := setupPanel(t)
	mux := newAdminMux()

	code, out := callAPI(t, mux, http.MethodPost, "/api/nodes/create", `{"kind":"vless-ws"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("建 vless-ws 节点失败: %d %+v", code, out)
	}
	file := "vless-ws-1.json"

	// 开
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"`+file+`","action":"on"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("开 enc 失败: %d %+v", code, out)
	}
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, file))
	if err != nil {
		t.Fatalf("读配置失败: %v", err)
	}
	if !strings.Contains(string(blob), `"decryption"`) {
		t.Error("开了之后配置里应该有 decryption")
	}
	if strings.Contains(string(blob), "mlkem768x25519plus") == false {
		t.Error("decryption 值格式不对")
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file="+file, "")
	node, _ := out["node"].(map[string]any)
	if node["enc_on"] != true {
		t.Errorf("详情里 enc_on 应该是 true: %+v", node)
	}
	urlBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(urlBlob), "encryption=mlkem768x25519plus.native.1rtt.") {
		t.Errorf("链接里应该带 encryption 密钥: %s", urlBlob)
	}
	if strings.Contains(string(urlBlob), "encryption=none") {
		t.Errorf("开了之后链接里不应该有 encryption=none: %s", urlBlob)
	}

	// 关
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"`+file+`","action":"off"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("关 enc 失败: %d %+v", code, out)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.ConfDir, file))
	if strings.Contains(string(blob), "decryption") {
		t.Error("关了之后配置里不应该有 decryption")
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file="+file, "")
	node, _ = out["node"].(map[string]any)
	if node["enc_on"] == true {
		t.Errorf("详情里 enc_on 应该是 false: %+v", node)
	}
	urlBlob, _ = os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(urlBlob), "encryption=none") {
		t.Errorf("关了之后链接应该恢复 encryption=none: %s", urlBlob)
	}

	// 非 VLESS 入站拒绝
	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/create", `{"kind":"vmess-ws"}`)
	if out["error"] != nil {
		t.Fatalf("建 vmess-ws 节点失败: %+v", out)
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"vmess-ws-1.json","action":"on"}`)
	if out["error"] == nil {
		t.Error("vmess 入站开 enc 应该报错")
	}
	// 非法 action
	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"`+file+`","action":"bogus"}`)
	if out["error"] == nil {
		t.Error("非法 action 应该报错")
	}
}

// 开 enc 后，用户订阅文件里的链接要跟着换上密钥；
// 已经丢了链接的用户（旧版 bug），开关一次要能补回来。
// 开 enc 后，用户订阅文件里的链接要跟着换上密钥；
// 已经丢了链接的用户（旧版 bug），开关一次要能补回来。
func TestNodeEncToggleUpdatesUserSubs(t *testing.T) {
	lp, _ := setupPanel(t)
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodPost, "/api/nodes/create", `{"kind":"vless-ws"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("建节点失败: %d %+v", code, out)
	}
	file := "vless-ws-1.json"
	// 入站第一个用户的名字和 UUID（订阅用户就是入站成员）
	cfgBlob, _ := os.ReadFile(filepath.Join(lp.ConfDir, file))
	var cfg struct {
		Inbounds []struct {
			Users []struct {
				Name string `json:"name"`
				UUID string `json:"uuid"`
			} `json:"users"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfgBlob, &cfg); err != nil || len(cfg.Inbounds) == 0 || len(cfg.Inbounds[0].Users) == 0 {
		t.Fatalf("读入站用户失败: %v", err)
	}
	name, uuid := cfg.Inbounds[0].Users[0].Name, cfg.Inbounds[0].Users[0].UUID
	urlBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(urlBlob), "encryption=none") {
		t.Fatalf("新建节点的链接应该是 encryption=none: %s", urlBlob)
	}
	userDir := filepath.Join(lp.URLDir, name)
	_ = os.MkdirAll(userDir, 0755)
	_ = os.WriteFile(filepath.Join(userDir, name+"-uuid"), []byte(name+"\n"+uuid+"\n"), 0644)
	// 场景 A：用户文件里有旧链接（encryption=none），开 enc 后要跟着换
	_ = os.WriteFile(filepath.Join(userDir, name), urlBlob, 0644)
	_ = os.WriteFile(filepath.Join(userDir, name+"-sub"), []byte("old"), 0644)

	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"`+file+`","action":"on"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("开 enc 失败: %d %+v", code, out)
	}
	blob, _ := os.ReadFile(filepath.Join(userDir, name))
	if !strings.Contains(string(blob), "encryption=mlkem768x25519plus.native.1rtt.") || strings.Contains(string(blob), "encryption=none") {
		t.Errorf("场景 A：用户订阅没跟着换上密钥: %s", string(blob))
	}
	sub, _ := os.ReadFile(filepath.Join(userDir, name+"-sub"))
	dec, _ := base64.StdEncoding.DecodeString(string(sub))
	if !strings.Contains(string(dec), "encryption=mlkem768x25519plus.native.1rtt.") {
		t.Errorf("场景 A：用户 -sub 里没有带密钥的链接: %s", string(dec))
	}

	// 场景 B：模拟旧版 bug 丢了链接（用户文件里没这条），再开关一次要补回来
	_ = os.WriteFile(filepath.Join(userDir, name), []byte(""), 0644)
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"`+file+`","action":"off"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("关 enc 失败: %d %+v", code, out)
	}
	blob, _ = os.ReadFile(filepath.Join(userDir, name))
	if !strings.Contains(string(blob), "encryption=none") {
		t.Errorf("场景 B：关掉后用户订阅应该补回 encryption=none 的链接: %s", string(blob))
	}
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/enc", `{"file":"`+file+`","action":"on"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("再开 enc 失败: %d %+v", code, out)
	}
	blob, _ = os.ReadFile(filepath.Join(userDir, name))
	if !strings.Contains(string(blob), "encryption=mlkem768x25519plus.native.1rtt.") {
		t.Errorf("场景 B：再开后用户订阅应该补回带密钥的链接: %s", string(blob))
	}
	sub, _ = os.ReadFile(filepath.Join(userDir, name+"-sub"))
	dec, _ = base64.StdEncoding.DecodeString(string(sub))
	if !strings.Contains(string(dec), "encryption=mlkem768x25519plus.native.1rtt.") {
		t.Errorf("场景 B：再开后用户 -sub 里没有带密钥的链接: %s", string(dec))
	}
}
