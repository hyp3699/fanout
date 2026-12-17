package main

// Reality 偷自己与现有 nginx 站点共用 443：nginx stream 按 SNI 分流。
//
// 443 被 nginx 占时不硬抢：stream 在 443 上 ssl_preread 只看 SNI、不解密，
// 偷自己域名原样转给只听回环的 Reality 入站，其他 SNI 转给挪到回环端口的
// 原有 https 站点（面板/订阅站等），无 SNI 转给伪装站。节点链接仍是域名:443。
// 所有 nginx 文件改动走多文件事务：先快照，nginx -t + reload 任一步失败
// 全部恢复，避免把面板/订阅站改挂。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	selfStealModeDirect = "direct"
	selfStealModeSNI    = "sni"

	selfStealStreamMarker = "fanout-selfsteal-sni"
	selfStealRealityPort  = 18443
	selfStealHTTPSPort    = 18444
)

// selfStealNginxBackup 记录 SNI 分流改过的一个 nginx 文件，关闭时按它恢复。
// 备份原文放在 selfsteal/sni-backup/ 下（0600，面板反代配置里有密钥头）。
type selfStealNginxBackup struct {
	Path            string   `json:"path"`
	Backup          string   `json:"backup"`
	OriginalSHA256  string   `json:"original_sha256"`
	RewrittenSHA256 string   `json:"rewritten_sha256"`
	Mode            int      `json:"mode"`
	OriginalListens []string `json:"original_listens,omitempty"`
}

// ---- 路径 ----

func nginxMainConfFile() string {
	lp := panelPaths()
	if lp.NginxMainConf != "" {
		return lp.NginxMainConf
	}
	return filepath.Join(filepath.Dir(lp.NginxConfDir), "nginx.conf")
}

func nginxSitesEnabledDir() string {
	lp := panelPaths()
	if lp.NginxSitesEnabledDir != "" {
		return lp.NginxSitesEnabledDir
	}
	return filepath.Join(filepath.Dir(lp.NginxConfDir), "sites-enabled")
}

func nginxStreamConfFile() string {
	lp := panelPaths()
	if lp.NginxStreamConf != "" {
		return lp.NginxStreamConf
	}
	return filepath.Join(filepath.Dir(lp.NginxConfDir), "fanout-selfsteal-stream.conf")
}

// canonicalNginxPath 解析符号链接：sites-enabled 里的链接要改目标文件，
// 直接原子写链接路径会把链接替换成普通文件。
func canonicalNginxPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

func sha256Hex(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

// ---- nginx 配置解析（只够安全地找 listen / stream 块）----

type nginxToken struct {
	Text       string
	Start, End int
}

type nginxDirective struct {
	Name       string
	Args       []string
	Start, End int // 含结尾分号
	Context    []string
}

type nginxBlock struct {
	Name       string
	Context    []string
	Start      int // 块名 token 起点
	OpenBrace  int
	CloseBrace int
}

type nginxParsedConf struct {
	Directives []nginxDirective
	Blocks     []nginxBlock
}

func tokenizeNginxConf(text string) ([]nginxToken, error) {
	var toks []nginxToken
	i := 0
	for i < len(text) {
		c := text[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '#' {
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		}
		if c == ';' || c == '{' || c == '}' {
			toks = append(toks, nginxToken{Text: string(c), Start: i, End: i + 1})
			i++
			continue
		}
		start := i
		var sb strings.Builder
		for i < len(text) {
			c = text[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '{' || c == '}' {
				break
			}
			if c == '#' && sb.Len() == 0 {
				break
			}
			if c == '\'' || c == '"' {
				quote := c
				sb.WriteByte(c)
				i++
				closed := false
				for i < len(text) {
					sb.WriteByte(text[i])
					if text[i] == '\\' && i+1 < len(text) {
						i++
						sb.WriteByte(text[i])
						i++
						continue
					}
					if text[i] == quote {
						i++
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, fmt.Errorf("引号没闭合")
				}
				continue
			}
			sb.WriteByte(c)
			i++
		}
		if sb.Len() == 0 {
			i++
			continue
		}
		toks = append(toks, nginxToken{Text: sb.String(), Start: start, End: i})
	}
	return toks, nil
}

func parseNginxConf(text string) (nginxParsedConf, error) {
	toks, err := tokenizeNginxConf(text)
	if err != nil {
		return nginxParsedConf{}, err
	}
	var out nginxParsedConf
	var stack []string
	var blockIdx []int
	var pending []nginxToken
	for _, tok := range toks {
		switch tok.Text {
		case ";":
			if len(pending) > 0 {
				args := make([]string, 0, len(pending)-1)
				for _, p := range pending[1:] {
					args = append(args, p.Text)
				}
				out.Directives = append(out.Directives, nginxDirective{
					Name: pending[0].Text, Args: args,
					Start: pending[0].Start, End: tok.End,
					Context: append([]string{}, stack...),
				})
			}
			pending = nil
		case "{":
			name := ""
			start := tok.Start
			if len(pending) > 0 {
				name = pending[0].Text
				start = pending[0].Start
			}
			out.Blocks = append(out.Blocks, nginxBlock{
				Name: name, Context: append([]string{}, stack...),
				Start: start, OpenBrace: tok.Start, CloseBrace: -1,
			})
			blockIdx = append(blockIdx, len(out.Blocks)-1)
			stack = append(stack, name)
			pending = nil
		case "}":
			if len(stack) == 0 {
				return nginxParsedConf{}, fmt.Errorf("多了一个 }")
			}
			out.Blocks[blockIdx[len(blockIdx)-1]].CloseBrace = tok.Start
			blockIdx = blockIdx[:len(blockIdx)-1]
			stack = stack[:len(stack)-1]
			pending = nil
		default:
			pending = append(pending, tok)
		}
	}
	if len(stack) != 0 {
		return nginxParsedConf{}, fmt.Errorf("块没闭合: %s", strings.Join(stack, "/"))
	}
	return out, nil
}

func nginxContextIsHTTPServer(ctx []string) bool {
	if len(ctx) == 0 || ctx[len(ctx)-1] != "server" {
		return false
	}
	for _, c := range ctx[:len(ctx)-1] {
		if c == "stream" || c == "location" || c == "upstream" {
			return false
		}
	}
	return true
}

type nginxListenDirective struct {
	Directive nginxDirective
	Address   string
	Port      int
	Params    []string
}

func (l nginxListenDirective) hasParam(p string) bool {
	for _, x := range l.Params {
		if x == p {
			return true
		}
	}
	return false
}

func parseNginxListenAddress(addr string) (host string, port int, ok bool) {
	if strings.HasPrefix(addr, "unix:") {
		return "", 0, false
	}
	if strings.HasPrefix(addr, "[") {
		end := strings.Index(addr, "]")
		if end < 0 || end+1 >= len(addr) || addr[end+1] != ':' {
			return "", 0, false
		}
		p, err := strconv.Atoi(addr[end+2:])
		if err != nil {
			return "", 0, false
		}
		return addr[:end+1], p, true
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		p, err := strconv.Atoi(addr[i+1:])
		if err != nil {
			return "", 0, false
		}
		return addr[:i], p, true
	}
	p, err := strconv.Atoi(addr)
	if err != nil {
		return "", 0, false
	}
	return "", p, true
}

func nginxHTTPListens(parsed nginxParsedConf) []nginxListenDirective {
	var out []nginxListenDirective
	for _, d := range parsed.Directives {
		if d.Name != "listen" || len(d.Args) == 0 || !nginxContextIsHTTPServer(d.Context) {
			continue
		}
		_, port, ok := parseNginxListenAddress(d.Args[0])
		if !ok {
			continue
		}
		out = append(out, nginxListenDirective{
			Directive: d, Address: d.Args[0], Port: port, Params: d.Args[1:],
		})
	}
	return out
}

// nginxConfigCandidateFiles 列出可能写 443 站点的配置文件（去重、解析链接）。
func nginxConfigCandidateFiles() []string {
	lp := panelPaths()
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if path == "" {
			return
		}
		fi, err := os.Stat(path)
		if err != nil || fi.IsDir() {
			return
		}
		canon := canonicalNginxPath(path)
		if canon == canonicalNginxPath(nginxStreamConfFile()) {
			return
		}
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, canon)
	}
	add(nginxMainConfFile())
	if entries, err := os.ReadDir(lp.NginxConfDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				add(filepath.Join(lp.NginxConfDir, e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(nginxSitesEnabledDir()); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasSuffix(name, ".bak") || strings.Contains(name, ".dpkg-") {
				continue
			}
			add(filepath.Join(nginxSitesEnabledDir(), name))
		}
	}
	add(panelNginxConf)
	sort.Strings(out)
	return out
}

type nginxSiteRewrite struct {
	Path            string
	Original        []byte
	Rewritten       []byte
	Mode            os.FileMode
	OriginalListens []string
}

// scanNginx443Sites 找所有 http 443 ssl 站点并生成挪到回环 httpsPort 的版本。
// 443 非 TLS / proxy_protocol 站点 SNI 分流会弄坏，直接报错不硬改。
// QUIC（UDP）listen 不动，它与 TCP stream 443 可以共存。
func scanNginx443Sites(httpsPort int) ([]nginxSiteRewrite, error) {
	var out []nginxSiteRewrite
	for _, path := range nginxConfigCandidateFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("读 nginx 配置 %s 失败: %w", path, err)
		}
		rewritten, originals, err := rewrite443SitesInText(string(blob), httpsPort, path)
		if err != nil {
			return nil, err
		}
		if rewritten == string(blob) {
			continue
		}
		mode := os.FileMode(0644)
		if fi, err := os.Stat(path); err == nil {
			mode = fi.Mode().Perm()
		}
		out = append(out, nginxSiteRewrite{
			Path: path, Original: blob, Rewritten: []byte(rewritten),
			Mode: mode, OriginalListens: originals,
		})
	}
	return out, nil
}

// nginxBlockHasDirective 看某个 server 块自己（不含 location 等子块）里
// 有没有某条指令，注入前用来避免重复写。
func nginxBlockHasDirective(parsed nginxParsedConf, b nginxBlock, name string) bool {
	for _, d := range parsed.Directives {
		if d.Name != name || d.Start < b.OpenBrace || d.End > b.CloseBrace {
			continue
		}
		if len(d.Context) > 0 && d.Context[len(d.Context)-1] == "server" {
			return true
		}
	}
	return false
}

// selfStealSiteProxyDirectives 是挪到回环的 https 站点要补的规则：
// listen 带 proxy_protocol 后 nginx 从 PROXY 头取真实客户端 IP（否则
// 站点看到的来源恒为 127.0.0.1，日志/限流/封 IP 全失效）；
// port_in_redirect off 防止 301 与目录重定向把后端端口（:18444）写进
// Location。原块已有 real_ip_header（比如 CF-Connecting-IP）时不覆盖它，
// 只补可信来源。每行带分流标记注释，撤分流时按标记删掉。
func selfStealSiteProxyDirectives(hasRealIPHeader, hasPortInRedirect bool) string {
	mark := " # " + selfStealStreamMarker
	var b strings.Builder
	fmt.Fprintf(&b, "    set_real_ip_from 127.0.0.1;%s\n", mark)
	fmt.Fprintf(&b, "    set_real_ip_from ::1;%s\n", mark)
	if !hasRealIPHeader {
		fmt.Fprintf(&b, "    real_ip_header proxy_protocol;%s\n", mark)
	}
	if !hasPortInRedirect {
		fmt.Fprintf(&b, "    port_in_redirect off;%s\n", mark)
	}
	return b.String()
}

// selfStealListen443Text 把一条原 listen 原文变成对外 443 的写法：
// 原 listen 若是回环后端（老版本分流就是这样挪的）就换回 443，
// 参数里的 proxy_protocol 一律去掉。解析不了返回空串。
func selfStealListen443Text(text string) string {
	t := strings.TrimSuffix(strings.TrimSpace(text), ";")
	if !strings.HasPrefix(t, "listen ") {
		return ""
	}
	fields := strings.Fields(strings.TrimPrefix(t, "listen "))
	if len(fields) == 0 {
		return ""
	}
	host, _, ok := parseNginxListenAddress(fields[0])
	if !ok {
		return ""
	}
	addr := "443"
	if strings.HasPrefix(host, "[") {
		addr = "[::]:443"
	}
	var params []string
	for _, p := range fields[1:] {
		if p != "proxy_protocol" {
			params = append(params, p)
		}
	}
	out := "listen " + addr
	if len(params) > 0 {
		out += " " + strings.Join(params, " ")
	}
	return out + ";"
}

// nginxTextRepl 是文本里的一处替换（start==end 是插入）。
type nginxTextRepl struct {
	start, end int
	text       string
}

// rewrite443SitesInText 把文本里 http 的 443 ssl listen 挪到回环 httpsPort、
// 追加 proxy_protocol，并给所在 server 块补真实 IP 与 port_in_redirect 规则。
// 443 由 nginx stream 收，站点在回环上只能靠 PROXY 头拿真实客户端 IP。
// 返回改写后的文本与每条原 listen 的原文（撤分流时逆回去用，顺序与
// 出现的 443 listen 一致）。没有 443 ssl listen 时原样返回。
func rewrite443SitesInText(text string, httpsPort int, label string) (string, []string, error) {
	parsed, err := parseNginxConf(text)
	if err != nil {
		return "", nil, fmt.Errorf("解析 nginx 配置 %s 失败（%v），不敢自动改，请先修好配置或节点改非 443 端口", label, err)
	}
	var repls []nginxTextRepl
	var originals []string
	var blocks []nginxBlock
	seenBlock := map[int]bool{}
	for _, l := range nginxHTTPListens(parsed) {
		host, _, _ := parseNginxListenAddress(l.Address)
		loopback := host == "127.0.0.1" || host == "[::1]"
		alreadyMoved := l.Port == httpsPort && loopback && l.hasParam("ssl")
		if l.Port != 443 && !alreadyMoved {
			continue
		}
		if l.hasParam("quic") {
			continue
		}
		if l.hasParam("proxy_protocol") {
			// 已挪好且带了 PROXY 头：什么都不用改。
			if alreadyMoved {
				continue
			}
			return "", nil, fmt.Errorf("nginx 站点 %s 的 443 用了 proxy_protocol，SNI 分流暂时接不了；请先改掉，或建节点时填非 443 端口", label)
		}
		if !l.hasParam("ssl") {
			return "", nil, fmt.Errorf("nginx 站点 %s 有 443 非 TLS listen，SNI 分流会弄坏它；请先改掉这个站点，或建节点时填非 443 端口", label)
		}
		newAddr := l.Address
		if !alreadyMoved {
			newAddr = fmt.Sprintf("127.0.0.1:%d", httpsPort)
			if strings.HasPrefix(host, "[") {
				newAddr = fmt.Sprintf("[::1]:%d", httpsPort)
			}
		}
		params := append([]string{}, l.Params...)
		params = append(params, "proxy_protocol")
		repls = append(repls, nginxTextRepl{l.Directive.Start, l.Directive.End,
			"listen " + newAddr + " " + strings.Join(params, " ") + ";"})
		originals = append(originals, text[l.Directive.Start:l.Directive.End])
		for i, b := range parsed.Blocks {
			if b.Name != "server" || seenBlock[i] {
				continue
			}
			if l.Directive.Start > b.OpenBrace && l.Directive.Start < b.CloseBrace {
				seenBlock[i] = true
				blocks = append(blocks, b)
			}
		}
	}
	if len(repls) == 0 {
		return text, nil, nil
	}
	for _, b := range blocks {
		ins := selfStealSiteProxyDirectives(
			nginxBlockHasDirective(parsed, b, "real_ip_header"),
			nginxBlockHasDirective(parsed, b, "port_in_redirect"))
		repls = append(repls, nginxTextRepl{b.OpenBrace + 1, b.OpenBrace + 1, "\n" + ins})
	}
	// 从后往前改，靠前的位置才不会被挪动。
	sort.Slice(repls, func(i, j int) bool {
		if repls[i].start != repls[j].start {
			return repls[i].start > repls[j].start
		}
		return repls[i].end > repls[j].end
	})
	out := text
	for _, r := range repls {
		out = out[:r.start] + r.text + out[r.end:]
	}
	return out, originals, nil
}

// nginx443SitePaths 只列有 443 ssl 站点的文件（占用分类用）。
func nginx443SitePaths() ([]string, error) {
	rewrites, err := scanNginx443Sites(selfStealHTTPSPort)
	if err != nil {
		// 非 TLS / proxy_protocol 也算 nginx 占着，分类先报 nginx，
		// 真要装分流时 prepare 会把具体原因报出来。
		if strings.Contains(err.Error(), "SNI 分流") {
			return []string{"(unsupported)"}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(rewrites))
	for _, r := range rewrites {
		out = append(out, r.Path)
	}
	return out, nil
}

// nginxConfigListenPorts 收集配置里已写的监听端口（挑后端端口时避让）。
func nginxConfigListenPorts() map[int]bool {
	out := map[int]bool{}
	for _, path := range nginxConfigCandidateFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		parsed, err := parseNginxConf(string(blob))
		if err != nil {
			continue
		}
		for _, d := range parsed.Directives {
			if d.Name != "listen" || len(d.Args) == 0 {
				continue
			}
			if _, port, ok := parseNginxListenAddress(d.Args[0]); ok {
				out[port] = true
			}
		}
	}
	return out
}

// ---- 443 占用分类 ----

const (
	selfSteal443Free    = "free"
	selfSteal443Nginx   = "nginx"
	selfSteal443OwnNode = "own-node"
	selfSteal443Other   = "other"
)

type selfSteal443Info struct {
	Class   string
	Process string
	Sites   []string
}

// selfSteal443ProbeOverride 单测用：直接给分类结果。
var selfSteal443ProbeOverride func() (selfSteal443Info, error)

// ss443Processes 从 ss 输出里找听 443/tcp 的进程名集合。
func ss443Processes() map[string]bool {
	out := map[string]bool{}
	if !haveCmd("ss") {
		return out
	}
	blob, err := adminExec("ss", "-lntup")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(blob, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "tcp" {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 || local[i+1:] != "443" {
			continue
		}
		if m := ssProcRe.FindStringSubmatch(line); m != nil {
			out[m[1]] = true
		} else {
			out[""] = true
		}
	}
	return out
}

// scanSelfStealNodes 读配置目录里的偷自己入站（不补运行态）。
func scanSelfStealNodes() []*node {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return nil
	}
	var out []*node
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || !knownNodeFile(e.Name()) {
			continue
		}
		doc, err := readNodeDoc(e.Name())
		if err != nil {
			continue
		}
		if n := describeNode(e.Name(), doc); n != nil && n.SelfSteal {
			out = append(out, n)
		}
	}
	return out
}

// selfStealRoutedNode 找 SNI 分流当前指向的偷自己入站（只听回环 RealityPort）。
func selfStealRoutedNode(st selfStealState) *node {
	if st.RealityPort <= 0 {
		return nil
	}
	for _, n := range scanSelfStealNodes() {
		if n.Port == st.RealityPort && (n.Listen == "127.0.0.1" || n.Listen == "::1") {
			return n
		}
	}
	return nil
}

func classifySelfSteal443(st selfStealState) (selfSteal443Info, error) {
	if selfSteal443ProbeOverride != nil {
		return selfSteal443ProbeOverride()
	}
	sites, err := nginx443SitePaths()
	if err != nil {
		return selfSteal443Info{}, err
	}
	procs := ss443Processes()
	procName := ""
	for p := range procs {
		if p != "" {
			procName = p
			break
		}
	}
	ownDirect := false
	for _, n := range scanSelfStealNodes() {
		if n.Port == 443 && n.Listen != "127.0.0.1" && n.Listen != "::1" {
			ownDirect = true
		}
	}
	if ownDirect && !procs["nginx"] {
		return selfSteal443Info{Class: selfSteal443OwnNode, Process: "sing-box", Sites: sites}, nil
	}
	if len(sites) > 0 {
		if len(procs) == 0 || procs["nginx"] {
			return selfSteal443Info{Class: selfSteal443Nginx, Process: "nginx", Sites: sites}, nil
		}
		return selfSteal443Info{Class: selfSteal443Other, Process: procName, Sites: sites}, nil
	}
	if len(procs) == 0 && !portInUse(443, "tcp") {
		return selfSteal443Info{Class: selfSteal443Free}, nil
	}
	if procs["nginx"] {
		return selfSteal443Info{Class: selfSteal443Nginx, Process: "nginx"}, nil
	}
	if procName == "" {
		procName = "未知程序"
	}
	return selfSteal443Info{Class: selfSteal443Other, Process: procName}, nil
}

// ---- stream 模块检测 ----

type nginxStreamSupport struct {
	Available   bool
	LoadModules []string // 还需要 load_module 的 .so 路径
	Reason      string
}

func nginxConfigureArgs(out string) []string {
	i := strings.Index(out, "configure arguments:")
	if i < 0 {
		return nil
	}
	rest := strings.TrimSpace(out[i+len("configure arguments:"):])
	var args []string
	var cur strings.Builder
	var quote byte
	for j := 0; j < len(rest); j++ {
		c := rest[j]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

// nginxLoadedStreamModules 看主配置及它 include 的 modules 目录里
// 已经 load_module 了哪些 stream 模块（我们自己的标记行不算）。
func nginxLoadedStreamModules(mainContent string) map[string]bool {
	loaded := map[string]bool{}
	scan := func(text string) {
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, selfStealStreamMarker) {
				continue
			}
			t := strings.TrimSpace(line)
			if !strings.HasPrefix(t, "load_module") {
				continue
			}
			if strings.Contains(t, "ngx_stream_module.so") {
				loaded["stream"] = true
			}
			if strings.Contains(t, "ngx_stream_ssl_preread_module.so") {
				loaded["preread"] = true
			}
		}
	}
	scan(mainContent)
	// modules-enabled / modules 目录的 include 在主配置里很常见，一并看。
	lp := panelPaths()
	base := filepath.Dir(lp.NginxConfDir)
	seen := map[string]bool{}
	scanFile := func(p string) {
		if seen[p] {
			return
		}
		seen[p] = true
		if blob, err := os.ReadFile(p); err == nil {
			scan(string(blob))
		}
	}
	for _, dir := range []string{
		filepath.Join(base, "modules-enabled"),
		filepath.Join(base, "modules"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".so") {
				continue
			}
			scanFile(filepath.Join(dir, e.Name()))
		}
	}
	// 主配置 include 的模块配置（RHEL 的 /usr/share/nginx/modules/*.conf 等）。
	for _, f := range nginxIncludedModuleConfs(mainContent) {
		scanFile(f)
	}
	return loaded
}

// nginxStdModuleDirs 是常见发行版放动态模块的目录（单测里清空，免得读到本机）。
var nginxStdModuleDirs = []string{"/usr/lib/nginx/modules", "/usr/lib64/nginx/modules", "/etc/nginx/modules"}

func detectNginxStreamSupport(mainContent string) nginxStreamSupport {
	out, _ := adminExec("nginx", "-V")
	args := nginxConfigureArgs(out)
	flags := map[string]bool{}
	modulesPath, prefix := "", "/etc/nginx"
	for _, a := range args {
		flags[a] = true
		if strings.HasPrefix(a, "--modules-path=") {
			modulesPath = strings.TrimPrefix(a, "--modules-path=")
		}
		if strings.HasPrefix(a, "--prefix=") {
			prefix = strings.TrimPrefix(a, "--prefix=")
		}
	}
	loaded := nginxLoadedStreamModules(mainContent)
	// 主配置里已有 stream 块 / ssl_preread 用法，说明对应模块已可用。
	hasStreamBlock := false
	if parsed, err := parseNginxConf(mainContent); err == nil {
		for _, b := range parsed.Blocks {
			if b.Name == "stream" && len(b.Context) == 0 {
				hasStreamBlock = true
			}
		}
		for _, d := range parsed.Directives {
			if d.Name == "ssl_preread" {
				loaded["preread"] = true
			}
		}
	}
	if hasStreamBlock {
		loaded["stream"] = true
	}

	dirs := []string{}
	if modulesPath != "" {
		if filepath.IsAbs(modulesPath) {
			dirs = append(dirs, modulesPath)
		} else {
			dirs = append(dirs, filepath.Join(prefix, modulesPath))
		}
	}
	dirs = append(dirs, nginxStdModuleDirs...)
	dirs = append(dirs, filepath.Join(prefix, "modules"))
	findSO := func(name string) string {
		for _, d := range dirs {
			p := filepath.Join(d, name)
			if pathExists(p) {
				return p
			}
		}
		return ""
	}

	var loads []string
	streamOK := flags["--with-stream"] || loaded["stream"]
	if !streamOK {
		if so := findSO("ngx_stream_module.so"); so != "" {
			loads = append(loads, so)
			streamOK = true
		}
	}
	prereadOK := flags["--with-stream_ssl_preread_module"] || loaded["preread"]
	if !prereadOK {
		if so := findSO("ngx_stream_ssl_preread_module.so"); so != "" {
			loads = append(loads, so)
			prereadOK = true
		}
	}
	if !streamOK || !prereadOK {
		missing := []string{}
		if !streamOK {
			missing = append(missing, "stream")
		}
		if !prereadOK {
			missing = append(missing, "stream_ssl_preread")
		}
		return nginxStreamSupport{
			Available: false,
			Reason:    "nginx 没有 " + strings.Join(missing, " / ") + " 模块",
		}
	}
	return nginxStreamSupport{Available: true, LoadModules: loads}
}

// ---- stream 配置渲染 ----

func buildSelfStealStreamConf(st selfStealState, wrap bool, loadModules []string) string {
	domainRe := regexp.QuoteMeta(st.Domain)
	// 有剥头中转端口时 443 上游一律带 PROXY protocol（真实客户端 IP）；
	// 没有（状态异常）就退回不带 PROXY 的老形态，先保证不把站点弄坏。
	proxy := st.StripNginxPort > 0 && st.StripRealityPort > 0
	noSNI := st.NginxPort
	reality := st.RealityPort
	if proxy {
		noSNI = st.StripNginxPort
		reality = st.StripRealityPort
	}
	var b strings.Builder
	b.WriteString("# fanout Reality 偷自己 SNI 分流（" + selfStealStreamMarker + "）：\n")
	b.WriteString("# 443 上只看 SNI 不解密：偷自己域名转 Reality 入站，其他 SNI 转原有 https 站点，\n")
	b.WriteString("# 无 SNI（按 IP 扫 443）转伪装站。\n")
	if proxy {
		b.WriteString("# 443 上游带 PROXY protocol 头，原有 https 站点靠它拿真实客户端 IP；\n")
		b.WriteString("# Reality 与伪装站收不了这个头（Reality 直接做 TLS 握手、伪装站还要接\n")
		b.WriteString("# Reality 自己的握手），经本机中转端口剥掉再转，两头零侵入。\n")
	}
	if wrap {
		for _, so := range loadModules {
			fmt.Fprintf(&b, "load_module %s; # %s\n", so, selfStealStreamMarker)
		}
		b.WriteString("stream {\n")
	}
	indent := ""
	if wrap {
		indent = "    "
	}
	fmt.Fprintf(&b, "%smap $ssl_preread_server_name $fanout_selfsteal_backend {\n", indent)
	// 无 SNI（按 IP 直连的扫描）转伪装站。map 里空串要写 ""：
	// 正则 ~^$ 匹配不到空值，会落到 default 把原有 https 站点露出去。
	fmt.Fprintf(&b, "%s    \"\" 127.0.0.1:%d;\n", indent, noSNI)
	fmt.Fprintf(&b, "%s    ~*^%s\\.?$ 127.0.0.1:%d;\n", indent, domainRe, reality)
	fmt.Fprintf(&b, "%s    default 127.0.0.1:%d;\n", indent, st.HTTPSPort)
	fmt.Fprintf(&b, "%s}\n", indent)
	fmt.Fprintf(&b, "%sserver {\n", indent)
	fmt.Fprintf(&b, "%s    listen 443;\n", indent)
	fmt.Fprintf(&b, "%s    listen [::]:443;\n", indent)
	fmt.Fprintf(&b, "%s    proxy_pass $fanout_selfsteal_backend;\n", indent)
	if proxy {
		fmt.Fprintf(&b, "%s    proxy_protocol on;\n", indent)
	}
	fmt.Fprintf(&b, "%s    ssl_preread on;\n", indent)
	fmt.Fprintf(&b, "%s    proxy_connect_timeout 5s;\n", indent)
	fmt.Fprintf(&b, "%s    proxy_timeout 24h;\n", indent)
	fmt.Fprintf(&b, "%s}\n", indent)
	if proxy {
		// 中转层只剥 PROXY 头：转发给入口的连接不带 PROXY，因此这里必须
		// listen … proxy_protocol（只接带头的连接），proxy_pass 不带头。
		for _, t := range []struct {
			Port   int
			Target int
		}{{st.StripRealityPort, st.RealityPort}, {st.StripNginxPort, st.NginxPort}} {
			fmt.Fprintf(&b, "%sserver {\n", indent)
			fmt.Fprintf(&b, "%s    listen 127.0.0.1:%d proxy_protocol;\n", indent, t.Port)
			fmt.Fprintf(&b, "%s    proxy_pass 127.0.0.1:%d;\n", indent, t.Target)
			fmt.Fprintf(&b, "%s    proxy_connect_timeout 5s;\n", indent)
			fmt.Fprintf(&b, "%s    proxy_timeout 24h;\n", indent)
			fmt.Fprintf(&b, "%s}\n", indent)
		}
	}
	if wrap {
		b.WriteString("}\n")
	}
	return b.String()
}

// stripSelfStealStreamMarkers 删掉主配置里我们加的 include / load_module 行。
func stripSelfStealStreamMarkers(content string) string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if strings.Contains(line, selfStealStreamMarker) {
			continue
		}
		// 没标记但 include 的正是我们的 stream 文件，也算我们的。
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "include") && strings.Contains(t, filepath.Base(nginxStreamConfFile())) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// prepareMainConfForStream 把 stream include 写进主配置。
// 已有 stream 块就把 include 塞进块里（文件不带 stream 外壳，
// load_module 另写主上下文标记行）；没有就在 http 前 include 带外壳的文件。
func prepareMainConfForStream(content string, loadModules []string) (string, bool, error) {
	clean := stripSelfStealStreamMarkers(content)
	parsed, err := parseNginxConf(clean)
	if err != nil {
		return "", false, fmt.Errorf("解析 nginx 主配置失败（%v），不敢自动改", err)
	}
	includeLine := "include " + nginxStreamConfFile() + "; # " + selfStealStreamMarker + "\n"
	for _, b := range parsed.Blocks {
		if b.Name == "stream" && len(b.Context) == 0 {
			var head strings.Builder
			for _, so := range loadModules {
				fmt.Fprintf(&head, "load_module %s; # %s\n", so, selfStealStreamMarker)
			}
			next := head.String() + clean[:b.OpenBrace+1] + "\n    " + includeLine + clean[b.OpenBrace+1:]
			return next, false, nil
		}
	}
	for _, b := range parsed.Blocks {
		if b.Name == "http" && len(b.Context) == 0 {
			return clean[:b.Start] + includeLine + clean[b.Start:], true, nil
		}
	}
	if !strings.HasSuffix(clean, "\n") {
		clean += "\n"
	}
	return clean + includeLine, true, nil
}

// selfStealStreamPresent 判断分流配置是否已在盘上生效（状态丢失时也能认）。
func selfStealStreamPresent() bool {
	if !pathExists(nginxStreamConfFile()) {
		return false
	}
	blob, err := os.ReadFile(nginxMainConfFile())
	if err != nil {
		return false
	}
	return strings.Contains(string(blob), filepath.Base(nginxStreamConfFile()))
}

// parseSelfStealStreamPorts 从 stream 文件里读回后端端口（状态丢失时恢复用）。
func parseSelfStealStreamPorts(st *selfStealState) {
	blob, err := os.ReadFile(nginxStreamConfFile())
	if err != nil {
		return
	}
	text := string(blob)
	// 剥头中转层：listen 127.0.0.1:A proxy_protocol; 后跟 proxy_pass 127.0.0.1:B;，
	// A 是本机中转端口，B 是真实后端（伪装站或 Reality 入站）。
	type stripPair struct{ listen, target int }
	var pairs []stripPair
	listenRe := regexp.MustCompile(`listen\s+127\.0\.0\.1:(\d+)\s+proxy_protocol;`)
	targetRe := regexp.MustCompile(`proxy_pass\s+127\.0\.0\.1:(\d+);`)
	for _, chunk := range strings.Split(text, "server {") {
		lm := listenRe.FindStringSubmatch(chunk)
		if lm == nil {
			continue
		}
		pm := targetRe.FindStringSubmatch(chunk)
		if pm == nil {
			continue
		}
		listenPort, _ := strconv.Atoi(lm[1])
		target, _ := strconv.Atoi(pm[1])
		pairs = append(pairs, stripPair{listenPort, target})
	}
	resolve := func(port int) int {
		for _, p := range pairs {
			if p.listen == port {
				return p.target
			}
		}
		return port
	}
	if m := regexp.MustCompile(`(?:~\^\$|"")\s+127\.0\.0\.1:(\d+);`).FindStringSubmatch(text); m != nil && st.NginxPort == 0 {
		v, _ := strconv.Atoi(m[1])
		st.NginxPort = resolve(v)
	}
	if m := regexp.MustCompile(`default\s+127\.0\.0\.1:(\d+);`).FindStringSubmatch(text); m != nil && st.HTTPSPort == 0 {
		v, _ := strconv.Atoi(m[1])
		st.HTTPSPort = resolve(v)
	}
	// 伪装站那头的中转认出来后，剩下那个就是 Reality 的。
	for _, p := range pairs {
		if st.NginxPort > 0 && p.target == st.NginxPort {
			st.StripNginxPort = p.listen
			continue
		}
		if st.StripRealityPort == 0 {
			st.StripRealityPort = p.listen
			if st.RealityPort == 0 {
				st.RealityPort = p.target
			}
		}
	}
	// 老配置（没有中转层）里 Reality 端口是 map 里剩下的那个回环端口。
	for _, m := range regexp.MustCompile(`127\.0\.0\.1:(\d+);`).FindAllStringSubmatch(text, -1) {
		p, _ := strconv.Atoi(m[1])
		if p != st.NginxPort && p != st.HTTPSPort && st.RealityPort == 0 {
			st.RealityPort = p
		}
	}
}

// ---- 多文件 nginx 事务 ----

type nginxFileChange struct {
	Path   string
	Data   []byte
	Remove bool
	Mode   os.FileMode
}

type nginxSnapshot struct {
	Path string
	Data []byte
	Had  bool
	Mode os.FileMode
}

type nginxTransaction struct {
	snapshots []nginxSnapshot
}

func applyNginxChanges(changes []nginxFileChange) (*nginxTransaction, error) {
	// 同路径多条改动只留最后一条。
	byPath := map[string]nginxFileChange{}
	var order []string
	for _, c := range changes {
		c.Path = canonicalNginxPath(c.Path)
		if _, ok := byPath[c.Path]; !ok {
			order = append(order, c.Path)
		}
		byPath[c.Path] = c
	}
	tx := &nginxTransaction{}
	for _, path := range order {
		snap := nginxSnapshot{Path: path, Mode: 0644}
		if blob, err := os.ReadFile(path); err == nil {
			snap.Data, snap.Had = blob, true
			if fi, err := os.Stat(path); err == nil {
				snap.Mode = fi.Mode().Perm()
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("读 %s 失败: %w", path, err)
		}
		tx.snapshots = append(tx.snapshots, snap)
	}
	apply := func() error {
		for _, path := range order {
			c := byPath[path]
			if c.Remove {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("删 %s 失败: %w", path, err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return err
			}
			mode := c.Mode
			if mode == 0 {
				mode = 0644
			}
			if err := writeFileAtomic(path, c.Data, mode); err != nil {
				return fmt.Errorf("写 %s 失败: %w", path, err)
			}
		}
		if err := nginxTest(); err != nil {
			return err
		}
		return nginxApply()
	}
	if err := apply(); err != nil {
		if rbErr := tx.rollback(); rbErr != nil {
			return nil, fmt.Errorf("%v（回滚也失败: %v，请手动检查 nginx 配置）", err, rbErr)
		}
		return nil, err
	}
	return tx, nil
}

func (tx *nginxTransaction) rollback() error {
	if tx == nil {
		return nil
	}
	var firstErr error
	for _, snap := range tx.snapshots {
		if snap.Had {
			if err := os.MkdirAll(filepath.Dir(snap.Path), 0755); err != nil && firstErr == nil {
				firstErr = err
			}
			if err := writeFileAtomic(snap.Path, snap.Data, snap.Mode); err != nil && firstErr == nil {
				firstErr = err
			}
		} else if err := os.Remove(snap.Path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	// 让 nginx 读回旧配置，别停在坏状态。
	_ = nginxApply()
	return firstErr
}

// ---- SNI 分流安装 / 恢复计划 ----

type selfStealSNIPlan struct {
	Changes []nginxFileChange
	Backups []selfStealNginxBackup
}

func selfStealBackupDir() string {
	return filepath.Join(selfStealDir(), "sni-backup")
}

func writeSelfStealBackup(path string, original []byte) (string, error) {
	dir := selfStealBackupDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	name := sha256Hex([]byte(path)) + ".bak"
	dst := filepath.Join(dir, name)
	if err := writeFileAtomic(dst, original, 0600); err != nil {
		return "", err
	}
	return dst, nil
}

// pickSelfStealBackendPort 挑回环后端端口：已有端口能沿用就沿用，
// 否则优先 preferred，被占/被配置引用就换空闲的。
func pickSelfStealBackendPort(preferred, existing int, reserved map[int]bool, reuseOccupied bool) (int, error) {
	if existing > 0 && !reserved[existing] && (reuseOccupied || !portInUse(existing, "tcp")) {
		return existing, nil
	}
	if preferred > 0 && !reserved[preferred] && !portInUse(preferred, "tcp") {
		return preferred, nil
	}
	for i := 0; i < 50; i++ {
		p, err := pickFreePort("tcp")
		if err != nil {
			return 0, err
		}
		if !reserved[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("找不到空闲的本机端口")
}

// prepareSelfStealSNI 生成安装/更新分流的改动计划（不落盘，备份文件除外）。
// st 的 RealityPort/HTTPSPort 会被填好；调用方把计划改动与伪装站配置
// 一起走 applyNginxChanges，成功后再把 Backups 存进状态。
func prepareSelfStealSNI(st *selfStealState) (*selfStealSNIPlan, error) {
	mainPath := canonicalNginxPath(nginxMainConfFile())
	mainBlob, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, fmt.Errorf("读不到 nginx 主配置 %s（%v），没法装 SNI 分流；可建节点时填非 443 端口", mainPath, err)
	}
	support := detectNginxStreamSupport(string(mainBlob))
	if !support.Available {
		// v1.7.42：缺 stream 模块就自动装上再继续。
		if err := installNginxStreamModuleFn(); err != nil {
			return nil, fmt.Errorf("nginx 缺 stream 模块，自动安装失败：%v", err)
		}
		if mainBlob, err = os.ReadFile(mainPath); err != nil {
			return nil, fmt.Errorf("读不到 nginx 主配置 %s", mainPath)
		}
		support = detectNginxStreamSupport(string(mainBlob))
		if !support.Available {
			return nil, fmt.Errorf("nginx 缺 stream 模块，自动安装失败：%s", support.Reason)
		}
	}

	// 挑后端端口：避开伪装站/服务/入站/已有 nginx listen。
	reserved := map[int]bool{80: true, 443: true, st.NginxPort: true}
	if st.SpeedPort > 0 {
		reserved[st.SpeedPort] = true
	}
	if st.FB.Port > 0 {
		reserved[st.FB.Port] = true
	}
	if st.CR.Port > 0 {
		reserved[st.CR.Port] = true
	}
	for p := range nginxConfigListenPorts() {
		reserved[p] = true
	}
	routed := selfStealRoutedNode(*st)
	realityExisting := st.RealityPort
	if routed != nil {
		realityExisting = routed.Port
	}
	// 已有端口若正是配置里挪好的回环 listen / 已路由入站，占用是自己的。
	httpsReuse := st.HTTPSPort > 0 && reserved[st.HTTPSPort]
	delete(reserved, st.HTTPSPort)
	delete(reserved, realityExisting)
	rp, err := pickSelfStealBackendPort(selfStealRealityPort, realityExisting, reserved, routed != nil)
	if err != nil {
		return nil, err
	}
	st.RealityPort = rp
	reserved[rp] = true
	hp, err := pickSelfStealBackendPort(selfStealHTTPSPort, st.HTTPSPort, reserved, httpsReuse)
	if err != nil {
		return nil, err
	}
	st.HTTPSPort = hp
	// 剥 PROXY 头的中转端口：更新时优先沿用（此时 nginx 正听着它们，
	// 端口“被占”是我们自己）。
	stripReuse := st.StreamInstalled
	sn, err := pickSelfStealBackendPort(0, st.StripNginxPort, reserved, stripReuse)
	if err != nil {
		return nil, err
	}
	reserved[sn] = true
	sr, err := pickSelfStealBackendPort(0, st.StripRealityPort, reserved, stripReuse)
	if err != nil {
		return nil, err
	}
	reserved[sr] = true
	st.StripNginxPort, st.StripRealityPort = sn, sr

	rewrites, err := scanNginx443Sites(st.HTTPSPort)
	if err != nil {
		return nil, err
	}

	plan := &selfStealSNIPlan{}
	backupsByPath := map[string]*selfStealNginxBackup{}
	for i := range st.SNIBackups {
		b := st.SNIBackups[i]
		backupsByPath[b.Path] = &b
	}
	recordBackup := func(path string, original, rewritten []byte, mode os.FileMode, listens []string) error {
		if string(original) == string(rewritten) {
			return nil
		}
		if existing, ok := backupsByPath[path]; ok {
			// 最早的原文备份保留，只更新改后哈希与新挪的 listen。
			existing.RewrittenSHA256 = sha256Hex(rewritten)
			for _, l := range listens {
				found := false
				for _, x := range existing.OriginalListens {
					if x == l {
						found = true
					}
				}
				if !found {
					existing.OriginalListens = append(existing.OriginalListens, l)
				}
			}
			return nil
		}
		backupPath, err := writeSelfStealBackup(path, original)
		if err != nil {
			return fmt.Errorf("备份 %s 失败: %w", path, err)
		}
		backupsByPath[path] = &selfStealNginxBackup{
			Path: path, Backup: backupPath,
			OriginalSHA256: sha256Hex(original), RewrittenSHA256: sha256Hex(rewritten),
			Mode: int(mode), OriginalListens: listens,
		}
		return nil
	}

	mainContent := mainBlob
	for _, rw := range rewrites {
		if rw.Path == mainPath {
			mainContent = rw.Rewritten
			continue
		}
		plan.Changes = append(plan.Changes, nginxFileChange{
			Path: rw.Path, Data: rw.Rewritten, Mode: rw.Mode,
		})
		if err := recordBackup(rw.Path, rw.Original, rw.Rewritten, rw.Mode, rw.OriginalListens); err != nil {
			return nil, err
		}
	}
	nextMain, wrap, err := prepareMainConfForStream(string(mainContent), support.LoadModules)
	if err != nil {
		return nil, err
	}
	mainMode := os.FileMode(0644)
	if fi, err := os.Stat(mainPath); err == nil {
		mainMode = fi.Mode().Perm()
	}
	var mainListens []string
	for _, rw := range rewrites {
		if rw.Path == mainPath {
			mainListens = rw.OriginalListens
		}
	}
	if string(mainBlob) != nextMain {
		plan.Changes = append(plan.Changes, nginxFileChange{
			Path: mainPath, Data: []byte(nextMain), Mode: mainMode,
		})
		if err := recordBackup(mainPath, mainBlob, []byte(nextMain), mainMode, mainListens); err != nil {
			return nil, err
		}
	}
	plan.Changes = append(plan.Changes, nginxFileChange{
		Path: nginxStreamConfFile(),
		Data: []byte(buildSelfStealStreamConf(*st, wrap, support.LoadModules)),
		Mode: 0644,
	})
	for _, b := range backupsByPath {
		plan.Backups = append(plan.Backups, *b)
	}
	sort.Slice(plan.Backups, func(i, j int) bool { return plan.Backups[i].Path < plan.Backups[j].Path })
	return plan, nil
}

// prepareSelfStealSNIRemove 生成撤掉分流、恢复原站点的改动计划。
func prepareSelfStealSNIRemove(st *selfStealState) (*selfStealSNIPlan, error) {
	if st.HTTPSPort == 0 || st.RealityPort == 0 {
		parseSelfStealStreamPorts(st)
	}
	plan := &selfStealSNIPlan{}
	backupsByPath := map[string]selfStealNginxBackup{}
	for _, b := range st.SNIBackups {
		backupsByPath[b.Path] = b
	}

	restoreContent := func(path string, current []byte) []byte {
		if b, ok := backupsByPath[path]; ok && sha256Hex(current) == b.RewrittenSHA256 {
			if blob, err := os.ReadFile(b.Backup); err == nil {
				return blob
			}
		}
		// 文件在分流期间被改过：只把挪走的 listen 逆回去，保留其他改动。
		parsed, err := parseNginxConf(string(current))
		if err != nil || st.HTTPSPort <= 0 {
			return current
		}
		type repl struct {
			start, end int
			text       string
		}
		var repls []repl
		origIdx := 0
		var origListens []string
		if b, ok := backupsByPath[path]; ok {
			origListens = b.OriginalListens
		}
		for _, l := range nginxHTTPListens(parsed) {
			if l.Port != st.HTTPSPort || l.hasParam("quic") || !l.hasParam("ssl") {
				continue
			}
			host, _, _ := parseNginxListenAddress(l.Address)
			if host != "127.0.0.1" && host != "[::1]" {
				continue
			}
			if origIdx < len(origListens) {
				if t := selfStealListen443Text(origListens[origIdx]); t != "" {
					repls = append(repls, repl{l.Directive.Start, l.Directive.End, t})
					origIdx++
					continue
				}
				origIdx++
			}
			newAddr := "443"
			if host == "[::1]" {
				newAddr = "[::]:443"
			}
			// 平移回 443 时不能带着 proxy_protocol（那是回环后端才用的）。
			var params []string
			for _, p := range l.Params {
				if p != "proxy_protocol" {
					params = append(params, p)
				}
			}
			text := "listen " + newAddr
			if len(params) > 0 {
				text += " " + strings.Join(params, " ")
			}
			repls = append(repls, repl{l.Directive.Start, l.Directive.End, text + ";"})
		}
		out := current
		for i := len(repls) - 1; i >= 0; i-- {
			r := repls[i]
			next := make([]byte, 0, len(out)-(r.end-r.start)+len(r.text))
			next = append(next, out[:r.start]...)
			next = append(next, r.text...)
			next = append(next, out[r.end:]...)
			out = next
		}
		return out
	}

	for _, path := range nginxConfigCandidateFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		restored := restoreContent(path, blob)
		// 不管走哪条路都把注入的规则行（带分流标记）清掉：
		// real_ip / port_in_redirect 都是分流期间临时加的。
		restored = []byte(stripSelfStealStreamMarkers(string(restored)))
		if string(restored) != string(blob) {
			mode := os.FileMode(0644)
			if fi, err := os.Stat(path); err == nil {
				mode = fi.Mode().Perm()
			}
			plan.Changes = append(plan.Changes, nginxFileChange{
				Path: path, Data: restored, Mode: mode,
			})
		}
	}
	// 备份清单里有、但现在扫不到的文件（被删/挪走）不动它。
	if pathExists(nginxStreamConfFile()) {
		plan.Changes = append(plan.Changes, nginxFileChange{
			Path: nginxStreamConfFile(), Remove: true,
		})
	}
	return plan, nil
}

// clearSelfStealSNIBackups 分流成功撤掉后删备份文件。
func clearSelfStealSNIBackups(backups []selfStealNginxBackup) {
	for _, b := range backups {
		if b.Backup != "" {
			_ = os.Remove(b.Backup)
		}
	}
}
