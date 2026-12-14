package main

// 主面板侧反向连接：一次性加入令牌、生成子机一行命令、登记新子机、直连子机切到反向。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	joinFile   = "join.json"
	joinTTL    = time.Hour
	installURL = "https://raw.githubusercontent.com/hyp3699/fanout/main/install.sh"
)

type joinTok struct {
	Token string `json:"token"`
	Exp   int64  `json:"exp"`
}

// joinNow 单测里换。
var joinNow = time.Now

func (s *serverStore) loadJoinsLocked() []joinTok {
	var list []joinTok
	if b, err := os.ReadFile(filepath.Join(s.dir, joinFile)); err == nil {
		_ = json.Unmarshal(b, &list)
	}
	now := joinNow().Unix()
	out := list[:0]
	for _, t := range list {
		if t.Exp > now {
			out = append(out, t)
		}
	}
	return out
}

func (s *serverStore) saveJoinsLocked(list []joinTok) error {
	b, _ := json.Marshal(list)
	return writeFileAtomic(filepath.Join(s.dir, joinFile), b, 0600)
}

// newJoin 生成加入串；之前没用掉的令牌全部作废（「重新生成」）。
func (s *serverStore) newJoin(urls []string) (string, time.Time, error) {
	urls, err := cleanMasterURLs(urls)
	if err != nil {
		return "", time.Time{}, err
	}
	cert, err := s.clientCert()
	if err != nil {
		return "", time.Time{}, err
	}
	tok, err := newAgentToken()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := joinNow().Add(joinTTL)
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	if err := s.saveJoinsLocked([]joinTok{{Token: tok, Exp: exp.Unix()}}); err != nil {
		return "", time.Time{}, fmt.Errorf("保存失败: %w", err)
	}
	return encodeJoin(joinInfo{Token: tok, FP: certFP(cert.Certificate[0]), URLs: urls}), exp, nil
}

// consumeJoin 门里带的 HMAC 对上哪个令牌就用掉它。
func (s *serverStore) consumeJoin(g revGate) bool {
	if len(g.mac) == 0 {
		return false
	}
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	list := s.loadJoinsLocked()
	for i, t := range list {
		if g.joinOK(t.Token) {
			list = append(list[:i], list[i+1:]...)
			_ = s.saveJoinsLocked(list)
			return true
		}
	}
	return false
}

func joinCommand(join string) string {
	return "bash <(curl -fsSL " + installURL + ") --join '" + join + "'"
}

var errRevLocked = errors.New("locked")

// revAdmit 反向连接的门：签名对、子机已登记（同一配对身份）就放行；新子机要用加入令牌。
// 失败按来源 IP 计数：同一 IP 10 分钟 5 次锁定，全局 20 次锁 30 分钟（同配对）。已登记子机不受锁定影响。
func (s *serverStore) revAdmit(h http.Header, ip string) (serverEntry, error) {
	cert, err := s.clientCert()
	if err != nil {
		return serverEntry{}, err
	}
	g, gerr := verifyRevGate(h, certFP(cert.Certificate[0]), time.Now(), s.rev.rc)
	if gerr == nil {
		if e, ok := s.byFP(g.FP); ok {
			if !e.Rev {
				// 子机自己 join 过来（同一身份）：记成反向
				e, _ = s.updateEntry(e.ID, func(x *serverEntry) error { x.Rev = true; return nil })
			}
			return e, nil
		}
	}
	if !s.rev.lim.allowed(ip) {
		return serverEntry{}, errRevLocked
	}
	if gerr != nil || !s.consumeJoin(g) {
		s.rev.lim.fail(ip)
		if gerr == nil && len(g.mac) > 0 {
			log.Printf("反向加入失败（令牌无效或过期）来自 %s", ip)
		}
		return serverEntry{}, errRevGate
	}
	s.rev.lim.clear(ip)
	return s.addRevEntry(g.FP, h.Get(revHdrHost))
}

func (s *serverStore) byFP(fp string) (serverEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.list {
		if eqFP(strings.ToLower(e.FP), strings.ToLower(fp)) {
			return e, true
		}
	}
	return serverEntry{}, false
}

// addRevEntry 登记一台新反向子机，名称用它的主机名（重名加序号）。
func (s *serverStore) addRevEntry(fp, host string) (serverEntry, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	name := cleanServerName(host)
	if name == "" {
		name = "VPS"
	}
	base := name
	for i := 2; s.nameTakenLocked(name, ""); i++ {
		name = cleanServerName(base + "-" + strconv.Itoa(i))
	}
	e := serverEntry{ID: newServerID(), Name: name, FP: strings.ToLower(fp), Rev: true, Added: time.Now().Unix()}
	next := append(append([]serverEntry{}, s.list...), e)
	if err := s.commitLocked(next); err != nil {
		return e, err
	}
	log.Printf("已添加 VPS %s（反向）", e.Name)
	recordOp("添加 VPS（反向）", e.Name, nil)
	return e, nil
}

// updateEntry 改一台的条目并写盘；路径变了换客户端。
func (s *serverStore) updateEntry(id string, fn func(e *serverEntry) error) (serverEntry, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.findLocked(id)
	if !ok {
		return serverEntry{}, errors.New("VPS 不存在")
	}
	e := cur
	if err := fn(&e); err != nil {
		return cur, err
	}
	next := make([]serverEntry, len(s.list))
	for i, x := range s.list {
		if x.ID == id {
			x = e
		}
		next[i] = x
	}
	if err := s.commitLocked(next); err != nil {
		return cur, fmt.Errorf("保存失败: %w", err)
	}
	if clientKey(e) != clientKey(cur) {
		s.dropClientLocked(id)
	}
	return e, nil
}

// ---- 主面板地址候选 ----

var (
	reNgxListen = regexp.MustCompile(`(?m)^\s*listen\s+(\d+)\s+ssl`)
	reNgxName   = regexp.MustCompile(`(?m)^\s*server_name\s+([^;\s]+)`)
)

// masterURLCandidates 子机能连的主面板地址：浏览器当前地址、面板 nginx 站点（域名、公网 IP）。
func masterURLCandidates(origin string) []string {
	var out []string
	add := func(u string) {
		if pu, err := parseMasterURL(u); err == nil {
			k := pu.String()
			for _, x := range out {
				if x == k {
					return
				}
			}
			out = append(out, k)
		}
	}
	if origin != "" {
		add(origin)
	}
	if b, err := os.ReadFile(panelNginxConf); err == nil {
		port := ""
		if m := reNgxListen.FindSubmatch(b); m != nil {
			port = string(m[1])
		}
		hp := func(h string) string {
			if port == "" || port == "443" {
				return "https://" + h
			}
			return "https://" + h + ":" + port
		}
		if m := reNgxName.FindSubmatch(b); m != nil && string(m[1]) != "_" {
			add(hp(string(m[1])))
		}
		if ip := hostPublicIP(); ip != "" && port != "" {
			if strings.Contains(ip, ":") {
				ip = "[" + ip + "]"
			}
			add(hp(ip))
		}
	}
	return out
}

// ---- 已直连的子机切到反向 / 关掉反向 ----

func (s *serverStore) setRev(e serverEntry, urls []string, on bool) (serverEntry, error) {
	if on {
		var err error
		if urls, err = cleanMasterURLs(urls); err != nil {
			return e, err
		}
	} else {
		if e.Host == "" || e.Port == 0 {
			return e, errors.New("没有直连地址，不能关反向")
		}
		urls = []string{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout(e)+10*time.Second)
	defer cancel()
	err := s.agentJSON(ctx, e, http.MethodPost, "/api/agent/rev", map[string]any{"urls": urls}, nil)
	if err != nil && (errors.Is(err, errAgentOld) || strings.Contains(err.Error(), "不支持")) {
		return e, errAgentOld
	}
	if err != nil && on {
		return e, err
	}
	ne, uerr := s.updateEntry(e.ID, func(x *serverEntry) error { x.Rev = on; return nil })
	if uerr != nil {
		return e, uerr
	}
	if !on {
		s.rev.drop(e.FP)
	}
	return ne, nil
}

// waitRev 等反向连上（切换后给界面一个结果）。
var waitRevMax = 20 * time.Second

func (s *serverStore) waitRev(fp string) bool {
	deadline := time.Now().Add(waitRevMax)
	for time.Now().Before(deadline) {
		if s.rev.connected(fp) {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return s.rev.connected(fp)
}

func registerRevRoutes(mux *http.ServeMux, store *serverStore) {
	post := func(fn func(c *apiCtx)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := newAPICtx(w, r)
			if !c.needMethod(http.MethodPost) {
				return
			}
			fn(c)
		}
	}
	mux.HandleFunc("/api/servers/join/urls", post(func(c *apiCtx) {
		var b struct {
			Origin string `json:"origin"`
		}
		if !c.decode(&b) {
			return
		}
		c.ok(map[string]any{"urls": masterURLCandidates(b.Origin)})
	}))
	mux.HandleFunc("/api/servers/join", post(func(c *apiCtx) {
		var b struct {
			URLs []string `json:"urls"`
		}
		if !c.decode(&b) {
			return
		}
		join, exp, err := store.newJoin(b.URLs)
		recordOp("生成反向加入命令", "", err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"cmd": joinCommand(join), "join": join, "expires": exp.Unix()})
	}))
	mux.HandleFunc("/api/servers/rev", post(func(c *apiCtx) {
		var b struct {
			ID   string   `json:"id"`
			URLs []string `json:"urls"`
			Off  bool     `json:"off"`
		}
		if !c.decode(&b) {
			return
		}
		e, ok := store.get(b.ID)
		if !ok {
			c.fail(http.StatusOK, "VPS 不存在")
			return
		}
		ne, err := store.setRev(e, b.URLs, !b.Off)
		op := "开启反向连接"
		if b.Off {
			op = "关闭反向连接"
		}
		recordOp(op, e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		out := map[string]any{"ok": true, "rev": ne.Rev}
		if ne.Rev {
			out["connected"] = store.waitRev(ne.FP)
		}
		store.checkAsync(ne)
		c.ok(out)
	}))
}
