package main

// Cloudflare 管理（v1.5.33）：顶部 CF 按钮打开的弹窗，脚本主菜单 manage_cf()
// 的面板版，共 6 项：查看隧道、添加隧道路由、添加/删除 DNS 解析、
// 新建/删除回源规则。凭证复用命名凭证（cred_id，走 withCFOnce；
// 弹窗顶部可切换，见 web/admin.js 的 cfmCred），只返回掩码、不进日志、
// 不把 token 写进响应；失败时把 Cloudflare 的错误原文（脱敏后）带回去。

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// parseOriginRuleDomain 从回源规则的 expression 里取出域名
// （形如 `(http.host eq "cdn.example.com")`）。
var reOriginHost = regexp.MustCompile(`http\.host eq "([^"]+)"`)

func parseOriginRuleDomain(expr string) string {
	m := reOriginHost.FindStringSubmatch(expr)
	if m == nil {
		return ""
	}
	return m[1]
}

// originRuleView 把一条回源规则转成界面要的字段。
func originRuleView(index int, rule any) map[string]any {
	o := obj(rule)
	if o == nil {
		return map[string]any{"index": index, "description": "", "domain": "", "port": 0, "enabled": false}
	}
	port := 0
	if ap := obj(o["action_parameters"]); ap != nil {
		if org := obj(ap["origin"]); org != nil {
			port = num(org["port"])
		}
	}
	enabled, _ := o["enabled"].(bool)
	return map[string]any{
		"index":       index,
		"description": str(o["description"]),
		"domain":      parseOriginRuleDomain(str(o["expression"])),
		"port":        port,
		"enabled":     enabled,
	}
}

// cfManageBody 是各管理接口的通用请求体：cfOnce 凭证字段 + 各操作自己的字段。
type cfManageBody struct {
	cfOnce
	TunnelID  string `json:"tunnel_id"`
	Hostname  string `json:"hostname"`
	Path      string `json:"path"`
	Port      int    `json:"port"`
	HTTPS     bool   `json:"https"`
	Zone      string `json:"zone"`
	Subdomain string `json:"subdomain"`
	IP        string `json:"ip"`
	RecordID  string `json:"record_id"`
	Prefix    string `json:"prefix"`
	SSL       string `json:"ssl"` // keep / full / flexible（新建回源规则用）
	Index     int    `json:"index"`
}

func (b *cfManageBody) decodeZone(c *apiCtx) (cfZone, bool) {
	zone := strings.TrimSpace(b.Zone)
	if zone == "" {
		c.fail(http.StatusOK, "先选域名")
		return cfZone{}, false
	}
	z, err := cfFindZone(zone)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return cfZone{}, false
	}
	return z, true
}

// handleCFManageTunnels 查看隧道：列出账号下的命名隧道（名、状态、
// 已连上来的出口 IP、ingress 里的域名）。ingress 读不到不影响整表，
// 那条隧道只显示不出域名。
func handleCFManageTunnels(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var out []map[string]any
	err := withCFOnce(body.cfOnce, func() error {
		acct, err := cfAccountID()
		if err != nil {
			return err
		}
		tunnels, err := cfListTunnels(acct)
		if err != nil {
			return err
		}
		for _, t := range tunnels {
			var hostnames []string
			if ingress, err := cfTunnelIngress(acct, t.ID); err == nil {
				seen := map[string]bool{}
				for _, e := range ingress {
					if h := str(obj(e)["hostname"]); h != "" && !seen[h] {
						seen[h] = true
						hostnames = append(hostnames, h)
					}
				}
			}
			out = append(out, map[string]any{
				"id": t.ID, "name": t.Name, "status": t.Status,
				"connections": t.Connections, "hostnames": hostnames,
			})
		}
		return nil
	})
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if out == nil {
		out = []map[string]any{}
	}
	c.ok(map[string]any{"tunnels": out})
}

// handleCFManageTunnelRoute 添加隧道路由：选隧道、填域名与回源
// （域名+路径 → 本地端口），同时把域名 CNAME 到该 Tunnel。
func handleCFManageTunnelRoute(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	hostname := strings.TrimSpace(body.Hostname)
	if hostname == "" || !validDomain(hostname) {
		c.fail(http.StatusBadRequest, "隧道域名无效")
		return
	}
	if strings.TrimSpace(body.TunnelID) == "" {
		c.fail(http.StatusBadRequest, "先选一个 Tunnel")
		return
	}
	if !validPort(body.Port) {
		c.fail(http.StatusBadRequest, "端口无效")
		return
	}
	path := strings.TrimSpace(body.Path)
	if path == "" {
		path = "/"
	}
	err := withCFOnce(body.cfOnce, func() error {
		acct, err := cfAccountID()
		if err != nil {
			return err
		}
		return cfAddTunnelRoute(acct, body.TunnelID, hostname, path, body.Port, body.HTTPS)
	})
	recordOp("添加 Tunnel 路由", hostname+path, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"hostname": hostname, "path": path, "port": body.Port})
}

// handleCFManageDNSList 列出一个 Zone 的 DNS 记录（删除 DNS 用）。
func handleCFManageDNSList(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var recs []map[string]any
	err := withCFOnce(body.cfOnce, func() error {
		zone, ok := body.decodeZone(c)
		if !ok {
			return errZoneResolve
		}
		list, err := cfListDNS(zone.ID)
		if err != nil {
			return err
		}
		for _, rec := range list {
			recs = append(recs, map[string]any{
				"id": rec.ID, "type": rec.Type, "name": rec.Name,
				"content": rec.Content, "proxied": rec.Proxied,
			})
		}
		return nil
	})
	if err != nil {
		if err == errZoneResolve {
			return // decodeZone 已经回过错了
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if recs == nil {
		recs = []map[string]any{}
	}
	c.ok(map[string]any{"records": recs})
}

// errZoneResolve 是 decodeZone 内部用的哨兵：zone 解析失败时错误已经
// 直接回给前端了，外层不要再回一次。
var errZoneResolve = fmt.Errorf("zone resolve failed")

// handleCFManageDNSAdd 添加 DNS 解析：选 Zone、填主机记录与 IP
// （留空用本机公网 IP；A/AAAA 按 IP 自动判，小黄云默认开，与脚本一致）。
func handleCFManageDNSAdd(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var domain, typ string
	ip := strings.TrimSpace(body.IP)
	if ip == "" {
		ip = hostPublicIP()
	}
	if ip == "" {
		c.fail(http.StatusBadRequest, "拿不到本机公网 IP，请手动填 IP")
		return
	}
	typ = "A"
	if strings.Contains(ip, ":") {
		typ = "AAAA"
	}
	err := withCFOnce(body.cfOnce, func() error {
		zone, ok := body.decodeZone(c)
		if !ok {
			return errZoneResolve
		}
		sub := strings.Trim(strings.TrimSpace(body.Subdomain), ".")
		switch {
		case sub == "" || sub == "@":
			domain = zone.Name
		case sub == zone.Name || strings.HasSuffix(sub, "."+zone.Name):
			domain = sub
		default:
			domain = sub + "." + zone.Name
		}
		if !validDomain(domain) {
			return fmt.Errorf("域名无效：%s", domain)
		}
		return cfUpsertDNS(zone.ID, domain, ip, true)
	})
	recordOp("添加 DNS 解析", domain+" → "+ip, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"domain": domain, "type": typ, "ip": ip})
}

// handleCFManageDNSDelete 删除 DNS 解析：按记录 ID 删一条。
func handleCFManageDNSDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if strings.TrimSpace(body.RecordID) == "" {
		c.fail(http.StatusBadRequest, "先选一条 DNS 记录")
		return
	}
	err := withCFOnce(body.cfOnce, func() error {
		zone, ok := body.decodeZone(c)
		if !ok {
			return errZoneResolve
		}
		return cfDeleteDNSRecord(zone.ID, body.RecordID)
	})
	recordOp("删除 DNS 解析", body.RecordID, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(nil)
}

// handleCFManageOriginList 列出一个 Zone 的回源规则 + 当前 SSL 模式。
func handleCFManageOriginList(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var views []map[string]any
	ssl := ""
	err := withCFOnce(body.cfOnce, func() error {
		zone, ok := body.decodeZone(c)
		if !ok {
			return errZoneResolve
		}
		rules, err := cfGetOriginRules(zone.ID)
		if err != nil {
			return err
		}
		for i, rule := range rules {
			views = append(views, originRuleView(i, rule))
		}
		if mode, err := cfGetSSL(zone.ID); err == nil {
			ssl = mode
		}
		return nil
	})
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if views == nil {
		views = []map[string]any{}
	}
	c.ok(map[string]any{"rules": views, "ssl": ssl})
}

// handleCFManageOriginAdd 新建回源规则：脚本 cf_add_origin_rule_menu 的
// 面板版——填回源端口、选 Zone、填域名前缀；可选改 SSL 模式；
// 先把域名 DNS 指到本机（开小黄云），再加回源端口规则。
func handleCFManageOriginAdd(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !validPort(body.Port) {
		c.fail(http.StatusBadRequest, "端口无效")
		return
	}
	prefix := strings.Trim(strings.TrimSpace(body.Prefix), ".")
	if prefix == "" {
		c.fail(http.StatusBadRequest, "域名前缀不能为空")
		return
	}
	ssl := strings.TrimSpace(body.SSL)
	switch ssl {
	case "", "keep", "full", "flexible":
	default:
		c.fail(http.StatusBadRequest, "SSL 模式无效")
		return
	}
	var domain string
	err := withCFOnce(body.cfOnce, func() error {
		zone, ok := body.decodeZone(c)
		if !ok {
			return errZoneResolve
		}
		domain = prefix + "." + zone.Name
		if !validDomain(domain) {
			return fmt.Errorf("域名无效：%s", domain)
		}
		if ssl == "full" || ssl == "flexible" {
			if err := cfSetSSL(zone.ID, ssl); err != nil {
				return err
			}
		}
		ip := hostPublicIP()
		if ip == "" {
			return fmt.Errorf("拿不到本机公网 IP，无法配 DNS")
		}
		if err := cfUpsertDNS(zone.ID, domain, ip, true); err != nil {
			return err
		}
		return cfSetOriginPort(zone.ID, domain, body.Port)
	})
	recordOp("新建回源规则", domain, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if ssl == "" || ssl == "keep" {
		ssl = "保持当前"
	}
	c.ok(map[string]any{"domain": domain, "port": body.Port, "ssl": ssl})
}

// handleCFManageOriginDelete 删除回源规则：按序号删一条，同时删掉
// 该域名的 DNS 解析（与脚本 cf_delete_origin_rule_menu 一致）。
func handleCFManageOriginDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var domain string
	err := withCFOnce(body.cfOnce, func() error {
		zone, ok := body.decodeZone(c)
		if !ok {
			return errZoneResolve
		}
		rules, err := cfGetOriginRules(zone.ID)
		if err != nil {
			return err
		}
		if body.Index < 0 || body.Index >= len(rules) {
			return fmt.Errorf("规则不存在")
		}
		domain = parseOriginRuleDomain(str(obj(rules[body.Index])["expression"]))
		if domain == "" {
			return fmt.Errorf("无法从回源规则中获取域名")
		}
		kept := append(append([]any{}, rules[:body.Index]...), rules[body.Index+1:]...)
		if err := cfPutOriginRules(zone.ID, kept); err != nil {
			return err
		}
		return cfDeleteDNS(zone.ID, domain)
	})
	recordOp("删除回源规则", domain, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"domain": domain})
}

// handleCFManageServerIP 返回本机公网 IP（DNS 添加时默认填它）。
func handleCFManageServerIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": hostPublicIP()})
}
