package main

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// 出口导出到手机：把出口的 OpenVPN 配置发给手机客户端直连，
// 流量不再经过服务器。配置原文一直存在 state.json 里
// （persistedTunnel.Config），存量出口也能直接导出。

var errExitGone = errors.New("这个出口不在了")
var errExitNoConfig = errors.New("这个出口没有存配置原文，重新创建出口后再导出")

type exitExport struct {
	Name     string `json:"name"`
	FileName string `json:"file_name"`
	Config   string `json:"config"`
	Link     string `json:"link"`
}

// buildExportOVPN 把建隧道用的配置改成手机能直接导入的形态：
// 面板启动 openvpn 时凭据走 --auth-user-pass auth.txt（vpn/vpn），
// 配置原文里只有一行裸的 auth-user-pass，手机导入会让用户手填。
// 导出时换成内嵌 <auth-user-pass> 块；data-ciphers 与面板命令行
// 传的一致（老 cipher AES-128-CBC 在新客户端上要靠它放行）。
func buildExportOVPN(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errExitNoConfig
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	hasRemote := false
	hasAuthBlock := false
	hasDataCiphers := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "remote "):
			hasRemote = true
		case t == "<auth-user-pass>":
			hasAuthBlock = true
		case strings.HasPrefix(t, "data-ciphers "):
			hasDataCiphers = true
		}
	}
	if !hasRemote {
		return "", errors.New("出口配置不完整（没有 remote），重新创建出口后再导出")
	}

	authBlock := []string{"<auth-user-pass>", "vpn", "vpn", "</auth-user-pass>"}
	out := make([]string, 0, len(lines)+6)
	authDone := hasAuthBlock
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if !authDone && (t == "auth-user-pass" || strings.HasPrefix(t, "auth-user-pass ")) {
			out = append(out, authBlock...)
			authDone = true
			continue
		}
		out = append(out, ln)
		if !hasDataCiphers && strings.HasPrefix(t, "cipher ") {
			out = append(out, "data-ciphers AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
			hasDataCiphers = true
		}
	}
	if !authDone {
		out = append(out, authBlock...)
	}
	cfg := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	return cfg, nil
}

// ovpnShareLink 生成 ovpn:// 分享链接：标准 Base64 内嵌整份配置。
// Throne 没有 OpenVPN 标准分享链接（文档确认，分享走 throne:// 深链，
// 或直接导入 .ovpn 文件/粘贴文本）；ovpn:// 是 Hiddify、Cipher 等
// 客户端认的生态格式。界面上要注明这个兼容范围。
func ovpnShareLink(config, name string) string {
	link := "ovpn://" + base64.StdEncoding.EncodeToString([]byte(config))
	if name = strings.TrimSpace(name); name != "" {
		link += "#" + strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
	}
	return link
}

func (m *Manager) exportExit(slot int) (exitExport, error) {
	for _, t := range m.Tunnels() {
		if t.Slot != slot {
			continue
		}
		node := t.node()
		cfg, err := buildExportOVPN(node.Config)
		if err != nil {
			return exitExport{}, err
		}
		name := exitLabel(t)
		fileName := node.CountryCode + "-" + node.HostName
		fileName = strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
				r == '.', r == '-', r == '_':
				return r
			default:
				return '-'
			}
		}, fileName)
		return exitExport{
			Name:     name,
			FileName: fileName + ".ovpn",
			Config:   cfg,
			Link:     ovpnShareLink(cfg, name),
		}, nil
	}
	return exitExport{}, errExitGone
}

// apiExitExport 导出一个出口的 OpenVPN 配置给手机直连。
// 路由在 auth.Wrap + unlockGate 之后，仅管理员可达；
// 配置含凭据，不写日志。
func apiExitExport(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slot, err := strconv.Atoi(r.URL.Query().Get("slot"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slot 参数无效"})
			return
		}
		exp, err := m.exportExit(slot)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errExitGone) {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, exp)
	}
}
