package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Nginx、证书、Cloudflare 凭证的网页接口。

// ---- Nginx ----

func handleNginxStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	domain, port := nginxSubDomain()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     getNginxStatus(),
		"sub_domain": domain,
		"sub_port":   port,
		"has_sub":    pathExists(panelPaths().NginxSubConf),
	})
}

func handleNginxSites(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": listNginxSites()})
}

func handleNginxSite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	userSite := r.URL.Query().Get("user") == "1"
	content, err := readNginxSite(name, userSite)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "content": content,
		"protected": isProtectedSite(name)})
}

func handleNginxSave(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name     string `json:"name"`
		Content  string `json:"content"`
		UserSite bool   `json:"user_site"`
	}
	if !c.decode(&body) {
		return
	}
	err := saveNginxSite(body.Name, body.Content, body.UserSite)
	recordOp("保存 Nginx 配置", body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"status": getNginxStatus()})
}

func handleNginxDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name     string `json:"name"`
		UserSite bool   `json:"user_site"`
	}
	if !c.decode(&body) {
		return
	}
	err := deleteNginxSite(body.Name, body.UserSite)
	recordOp("删除 Nginx 配置", body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"sites": listNginxSites()})
}

func handleNginxProxy(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var spec proxySpec
	if !c.decode(&spec) {
		return
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = strings.TrimPrefix(strings.TrimSpace(spec.Domain), "www.")
	}
	name = strings.NewReplacer(".", "-", " ", "-", ":", "-", "*", "wildcard").Replace(name)
	if !strings.HasSuffix(name, ".conf") {
		name += ".conf"
	}
	if !validConfName(name) {
		c.fail(http.StatusBadRequest, "文件名只能用字母、数字、- _ 和 .conf：%s", name)
		return
	}
	content, err := buildProxyConf(spec)
	if err != nil {
		c.fail(http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := saveNginxSite(name, content, false); err != nil {
		recordOp("新增反代站点", name, err)
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	recordOp("新增反代站点", fmt.Sprintf("%s → %s", spec.Domain, spec.Target), nil)
	c.ok(map[string]any{"name": name, "content": content, "sites": listNginxSites(),
		"status": getNginxStatus()})
}

func handleNginxService(w http.ResponseWriter, r *http.Request) {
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
	err := nginxService(body.Action)
	recordOp("nginx 服务", body.Action, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"status": getNginxStatus()})
}

func handleNginxLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	lines := 120
	if v := r.URL.Query().Get("lines"); v != "" {
		if n, err := parseIntSafe(v); err == nil {
			lines = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"log": nginxLogs(lines)})
}

// ---- 证书 ----

func handleCerts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		creds := loadCFCreds()
		out := map[string]any{
			"certs":         listCerts(),
			"cf_configured": creds != nil,
		}
		if creds != nil {
			out["cf_hint"] = creds.masked()
			if zones, err := cfZones(); err == nil {
				out["zones"] = zones
			} else {
				out["zones_error"] = safeErrText(err.Error())
			}
		}
		writeJSON(w, http.StatusOK, out)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
	}
}

// certIssueMu 防止两个人同时点「申请证书」把 acme.sh 搅在一起。
var certIssueMu sync.Mutex

func handleCertIssue(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var spec certIssueSpec
	if !c.decode(&spec) {
		return
	}
	if !certIssueMu.TryLock() {
		c.fail(http.StatusOK, "正在申请中，请等上一次结束")
		return
	}
	defer certIssueMu.Unlock()
	var item *certItem
	var logs string
	err := withCFOnce(spec.cfOnce, func() error {
		var e error
		item, logs, e = issueCert(spec)
		return e
	})
	recordOp("申请证书", spec.Zone+"/"+spec.Mode, err)
	if err != nil {
		c.fail(http.StatusOK, "%s\n%s", safeErrText(err.Error()), logs)
		return
	}
	c.ok(map[string]any{"cert": item, "log": logs})
}

func handleCertDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain    string `json:"domain"`
		DeleteDNS bool   `json:"delete_dns"`
	}
	if !c.decode(&body) {
		return
	}
	note, err := deleteCert(body.Domain, body.DeleteDNS)
	recordOp("删除证书", body.Domain, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"note": note})
}

// handleCertRenew 立即续期一张证书。body 可带 cred_id（命名凭证 id）：
// 显式指定 > 该域名默认 > 全局凭证；续期成功后把用的命名凭证记为该域名默认。
func handleCertRenew(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain string `json:"domain"`
		CredID string `json:"cred_id"`
	}
	if !c.decode(&body) {
		return
	}
	if !certIssueMu.TryLock() {
		c.fail(http.StatusOK, "正在处理证书操作，请等上一次结束")
		return
	}
	defer certIssueMu.Unlock()
	item, logs, credName, err := renewCert(body.Domain, body.CredID)
	detail := body.Domain
	if credName != "" {
		detail += "（凭证：" + credName + "）"
	}
	recordOp("续期证书", detail, err)
	if err != nil {
		c.fail(http.StatusOK, "%s\n%s", safeErrText(err.Error()), safeErrText(logs))
		return
	}
	c.ok(map[string]any{"cert": item, "log": logs})
}

// handleCFCreds 管理凭证（统一列表：命名凭证 + 全局凭证行）。
// GET：列出凭证（只返回 id、名字、kind 与掩码，不返回凭证值）+ 各域名默认映射
// + 全局凭证行（global，没有全局凭证时为 null）。为兼容旧前端，仍保留
// global_configured / global_kind / global_hint 三个字段。
// POST action=add：新增 {name, kind, token, email, key}，global=true 时存进全局槽位；
// POST action=rename：只改名 {id, name}，id="global" 时改全局显示名；
// POST action=delete：删除 {id}，id="global" 时删全局凭证。
func handleCFCreds(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if r.Method == http.MethodGet {
		s := loadCredStore()
		public := make([]namedCredPublic, 0, len(s.Creds))
		for _, cred := range s.Creds {
			public = append(public, cred.public())
		}
		global := loadCFCreds()
		out := map[string]any{"creds": public, "defaults": s.Defaults, "global_configured": global != nil}
		if global != nil {
			out["global_kind"] = global.Kind
			out["global_hint"] = global.masked()
			if row := globalCredRow(); row != nil {
				out["global"] = row
			}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"` // add / rename / delete
		ID     string `json:"id"`
		Name   string `json:"name"`
		Kind   string `json:"kind"` // token / global
		Token  string `json:"token"`
		Email  string `json:"email"`
		Key    string `json:"key"`
		Global bool   `json:"global"` // add 时为 true 表示存进全局槽位（兜底）
	}
	if !c.decode(&body) {
		return
	}
	switch body.Action {
	case "add":
		if body.Global {
			creds := &cfCreds{Kind: body.Kind, Token: body.Token, Email: body.Email, Key: body.Key}
			if body.Kind == "" {
				creds.Kind = "token"
			}
			if strings.TrimSpace(body.Name) == "" {
				body.Name = "全局凭证"
			}
			if err := validateNamedCred(&namedCred{Name: body.Name, Kind: creds.Kind, Token: creds.Token, Email: creds.Email, Key: creds.Key}); err != nil {
				c.fail(http.StatusBadRequest, "%s", err.Error())
				return
			}
			if err := saveGlobalCred(creds, body.Name); err != nil {
				c.fail(http.StatusBadRequest, "%s", err.Error())
				return
			}
			recordOp("保存全局凭证", body.Name, nil)
			c.ok(map[string]any{"cred": globalCredRow()})
			return
		}
		p, err := addNamedCred(&namedCred{Name: body.Name, Kind: body.Kind, Token: body.Token, Email: body.Email, Key: body.Key})
		if err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("添加凭证", body.Name, nil)
		c.ok(map[string]any{"cred": p})
	case "rename":
		if body.ID == "global" {
			if err := setGlobalCredName(body.Name); err != nil {
				c.fail(http.StatusBadRequest, "%s", err.Error())
				return
			}
			recordOp("凭证改名", body.Name, nil)
			c.ok(nil)
			return
		}
		if err := renameNamedCred(body.ID, body.Name); err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("凭证改名", body.Name, nil)
		c.ok(nil)
	case "delete":
		if body.ID == "global" {
			if err := deleteGlobalCred(); err != nil {
				c.fail(http.StatusBadRequest, "%s", err.Error())
				return
			}
			recordOp("删除凭证", "全局凭证", nil)
			c.ok(nil)
			return
		}
		if err := deleteNamedCred(body.ID); err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("删除凭证", body.ID, nil)
		c.ok(nil)
	default:
		c.fail(http.StatusBadRequest, "未知操作")
	}
}

// ---- Cloudflare ----

// handleCFZonesOnce 用一次性凭证列出域名（填表用），凭证不保存。
func handleCFZonesOnce(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfOnce
	if !c.decode(&body) {
		return
	}
	// 已存命名凭证（cred_id）与一次性凭证二选一；都没给才报错
	if strings.TrimSpace(body.CredID) == "" {
		if cr, err := body.creds(); err != nil || cr == nil {
			if err == nil {
				err = fmt.Errorf("先填 Token 或 邮箱 + Global API Key")
			}
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
	}
	var zones any
	err := withCFOnce(body, func() error {
		if e := cfVerify(); e != nil {
			return e
		}
		z, e := cfZones()
		zones = z
		return e
	})
	if err != nil {
		c.fail(http.StatusOK, "凭证不可用：%s", err.Error())
		return
	}
	c.ok(map[string]any{"zones": zones})
}

func handleCFStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	creds := loadCFCreds()
	out := map[string]any{"configured": creds != nil}
	if creds == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["kind"] = creds.Kind
	out["hint"] = creds.masked()
	if err := cfVerify(); err != nil {
		out["valid"] = false
		out["error"] = safeErrText(err.Error())
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["valid"] = true
	if zones, err := cfZones(); err == nil {
		out["zones"] = zones
	}
	if acct, err := cfAccountID(); err == nil {
		out["account"] = acct
		if tunnels, err := cfListTunnels(acct); err == nil {
			var brief []map[string]any
			for _, t := range tunnels {
				brief = append(brief, map[string]any{
					"id": t.ID, "name": t.Name, "status": t.Status,
					"connections": len(t.Connections),
				})
			}
			out["tunnels"] = brief
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCFCred 保存 / 删除 / 验证 Cloudflare 凭证。保存后立刻验证，失败就退回去。
func handleCFCred(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"` // save / delete
		Kind   string `json:"kind"`   // token / global
		Token  string `json:"token"`
		Email  string `json:"email"`
		Key    string `json:"key"`
	}
	if !c.decode(&body) {
		return
	}
	switch body.Action {
	case "delete":
		clearCFCreds()
		recordOp("Cloudflare 凭证", "已删除", nil)
		c.ok(nil)
		return
	case "save":
	default:
		c.fail(http.StatusBadRequest, "未知操作")
		return
	}
	old := loadCFCreds()
	creds := &cfCreds{Kind: body.Kind, Token: body.Token, Email: body.Email, Key: body.Key}
	if body.Kind == "" {
		creds.Kind = "token"
	}
	if err := saveCFCreds(creds); err != nil {
		c.fail(http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := cfVerify(); err != nil {
		// 验证不通过就把原凭证放回去，避免把能用的凭证换成不能用的
		if old != nil {
			_ = saveCFCreds(old)
		} else {
			clearCFCreds()
		}
		recordOp("Cloudflare 凭证", "验证失败", err)
		c.fail(http.StatusOK, "凭证验证没通过：%s", safeErrText(err.Error()))
		return
	}
	recordOp("Cloudflare 凭证", creds.masked(), nil)
	out := map[string]any{"hint": creds.masked(), "kind": creds.Kind}
	if zones, err := cfZones(); err == nil {
		out["zones"] = zones
	}
	c.ok(out)
}
