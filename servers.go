package main

// 主面板管理多台 VPS：servers.json 记子机（名称、地址、端口、子机证书指纹），
// 主面板自己的客户端证书（master-client.*）用来做 mTLS。浏览器只看得到名称、地址、状态。
// 浏览器请求带 X-Fanout-Server: <id> 时，在本面板的登录/CSRF 检查之后经钉住证书的
// mTLS 原样转给子机。转发集中在 forwardToAgent，第二阶段的 WebSocket 终端也从这里接。

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	serversFile        = "servers.json"
	masterClientCert   = "master-client.crt"
	masterClientKey    = "master-client.key"
	agentMaxResp       = 64 << 20
	proxyTimeout       = 15 * time.Minute
	serverNameMaxRunes = 32
)

// 浏览器 → 子机只带这几个头；cookie、鉴权、来源一类全剥掉。
var forwardReqHeaders = []string{"Content-Type", "Accept"}

// 子机 → 浏览器只回这几个头；安全头由本面板自己加。
var forwardRespHeaders = []string{"Content-Type", "Content-Disposition"}

func copyHeaders(dst, src http.Header, keys []string) {
	for _, k := range keys {
		if v := src.Values(k); len(v) > 0 {
			dst.Del(k)
			for _, x := range v {
				dst.Add(k, x)
			}
		}
	}
}

// streamCopy 边读边写并及时 flush（日志类接口不至于憋到最后），总量有上限。
func streamCopy(w http.ResponseWriter, r io.Reader, limit int64) {
	buf := make([]byte, 32<<10)
	lr := io.LimitReader(r, limit)
	rc := http.NewResponseController(w)
	for {
		n, err := lr.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// serverEntry 一台子机。
type serverEntry struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	FP    string `json:"fp"`
	Added int64  `json:"added"`
}

func (e serverEntry) addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

type serverStatus struct {
	Online  bool       `json:"online"`
	Error   string     `json:"error,omitempty"`
	Info    *agentInfo `json:"info,omitempty"`
	Checked int64      `json:"checked"`
}

// serverStore 子机清单 + 状态缓存 + 每台的 HTTP 客户端。
type serverStore struct {
	dir string

	mu      sync.RWMutex
	list    []serverEntry
	status  map[string]serverStatus
	clients map[string]*http.Client
	local   serverStatus

	certOnce sync.Once
	cert     tls.Certificate
	certErr  error
}

var servers *serverStore

// 心跳间隔与单次超时（变量：单测里调短）。
var (
	heartbeatInterval = 10 * time.Second
	heartbeatTimeout  = 6 * time.Second
)

func newServerStore(dir string) (*serverStore, error) {
	s := &serverStore{dir: dir, status: map[string]serverStatus{}, clients: map[string]*http.Client{}}
	b, err := os.ReadFile(filepath.Join(dir, serversFile))
	if err == nil {
		if err := json.Unmarshal(b, &s.list); err != nil {
			return nil, fmt.Errorf("servers.json 损坏: %w", err)
		}
		_ = os.Chmod(filepath.Join(dir, serversFile), 0600)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *serverStore) saveLocked() error {
	b, _ := json.MarshalIndent(s.list, "", "  ")
	return writeFileAtomic(filepath.Join(s.dir, serversFile), b, 0600)
}

// clientCert 主面板客户端证书，首次用到时生成（0600）。
func (s *serverStore) clientCert() (tls.Certificate, error) {
	s.certOnce.Do(func() {
		cp, kp := filepath.Join(s.dir, masterClientCert), filepath.Join(s.dir, masterClientKey)
		c, _, err := loadKeyPairFP(cp, kp)
		if err != nil {
			certPEM, keyPEM, gerr := genSelfSignedPEM("fanout-master", true)
			if gerr != nil {
				s.certErr = gerr
				return
			}
			if err := writeFileAtomic(kp, keyPEM, 0600); err != nil {
				s.certErr = err
				return
			}
			if err := writeFileAtomic(cp, certPEM, 0600); err != nil {
				s.certErr = err
				return
			}
			c, err = tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				s.certErr = err
				return
			}
		}
		s.cert = c
	})
	return s.cert, s.certErr
}

var errFPMismatch = errors.New("子机证书指纹不符")

// agentTLSConfig 只认连接串里那张证书（不走 CA），只用 TLS 1.3，带主面板客户端证书。
func agentTLSConfig(e serverEntry, cert tls.Certificate) *tls.Config {
	want := strings.ToLower(e.FP)
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // 自签证书，由 VerifyConnection 按指纹钉住
		ServerName:         "fanout-agent",
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !eqFP(certFP(cs.PeerCertificates[0].Raw), want) {
				return errFPMismatch
			}
			return nil
		},
	}
}

// newAgentClient 钉住证书的 mTLS 客户端，不跟随跳转，不走环境代理。
func (s *serverStore) newAgentClient(e serverEntry) (*http.Client, error) {
	cert, err := s.clientCert()
	if err != nil {
		return nil, fmt.Errorf("主面板证书不可用: %w", err)
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: proxyTimeout,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       agentTLSConfig(e, cert),
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (s *serverStore) client(e serverEntry) (*http.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.clients[e.ID]; ok {
		return c, nil
	}
	c, err := s.newAgentClient(e)
	if err != nil {
		return nil, err
	}
	s.clients[e.ID] = c
	return c, nil
}

func (s *serverStore) get(id string) (serverEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.list {
		if e.ID == id {
			return e, true
		}
	}
	return serverEntry{}, false
}

// statusOf 最近一次心跳结果。
func (s *serverStore) statusOf(id string) serverStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if id == "local" {
		return s.local
	}
	return s.status[id]
}

// agentJSON 向子机发一个 JSON 请求（主面板自己用，不经浏览器）。
func (s *serverStore) agentJSON(ctx context.Context, e serverEntry, method, p string, in, out any) error {
	c, err := s.client(e)
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+e.addr()+p, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New(describeAgentErr(err))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return errAgentOld
	case http.StatusUnauthorized:
		return errors.New("子机拒绝访问")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, agentMaxResp))
	if err != nil {
		return errors.New("读取失败")
	}
	var eb struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &eb) == nil && eb.Error != "" {
		return errors.New(eb.Error)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return errors.New("子机返回格式不对")
		}
	}
	return nil
}

var errAgentOld = errors.New("子机版本过旧，先升级")

// setLocalTerminal 本机终端开关改了，状态缓存立刻跟上（不等下一次心跳）。
func (s *serverStore) setLocalTerminal(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.local.Info != nil {
		in := *s.local.Info
		in.Terminal = &on
		s.local.Info = &in
	}
}

func (s *serverStore) entries() []serverEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]serverEntry(nil), s.list...)
}

// ---- 连接串 ----

// parseConnString 解析 fanout://<token>@<host>:<port>#<sha256-hex>
func parseConnString(raw string) (token, host string, port int, fp string, err error) {
	raw = strings.TrimSpace(raw)
	bad := errors.New("连接串格式错误")
	if !strings.HasPrefix(raw, "fanout://") || len(raw) > 512 {
		return "", "", 0, "", bad
	}
	u, perr := url.Parse(raw)
	if perr != nil || u.User == nil || u.Host == "" {
		return "", "", 0, "", bad
	}
	token = u.User.Username()
	if _, hasPw := u.User.Password(); hasPw || len(token) < 32 || len(token) > 128 {
		return "", "", 0, "", bad
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", "", 0, "", bad
		}
	}
	host = u.Hostname()
	port, perr = strconv.Atoi(u.Port())
	if perr != nil || port < 1 || port > 65535 || host == "" {
		return "", "", 0, "", bad
	}
	if ip := net.ParseIP(host); ip == nil {
		for _, c := range host {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
				return "", "", 0, "", bad
			}
		}
	}
	fp = strings.ToLower(u.Fragment)
	if b, herr := hex.DecodeString(fp); herr != nil || len(b) != 32 {
		return "", "", 0, "", bad
	}
	if u.Path != "" || u.RawQuery != "" {
		return "", "", 0, "", bad
	}
	return token, host, port, fp, nil
}

func cleanServerName(n string) string {
	n = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, n))
	if rs := []rune(n); len(rs) > serverNameMaxRunes {
		n = string(rs[:serverNameMaxRunes])
	}
	return n
}

func newServerID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// describeAgentErr 把连接错误说成人话。
func describeAgentErr(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	switch {
	case errors.Is(err, errFPMismatch):
		return "证书指纹不符"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "超时"
	case strings.Contains(err.Error(), "connection refused"):
		return "离线：端口未开放"
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "remote error"):
		return "握手失败（已被其它面板配对？）"
	}
	return "离线"
}

// pairWith 用令牌向子机配对。成功后才写入 servers.json。
func (s *serverStore) pairWith(ctx context.Context, conn, name string) (serverEntry, error) {
	token, host, port, fp, err := parseConnString(conn)
	if err != nil {
		return serverEntry{}, err
	}
	name = cleanServerName(name)
	if name == "" {
		name = host
	}
	s.mu.RLock()
	for _, e := range s.list {
		if e.FP == fp || (e.Host == host && e.Port == port) {
			s.mu.RUnlock()
			return serverEntry{}, errors.New("这台 VPS 已添加")
		}
	}
	s.mu.RUnlock()
	e := serverEntry{ID: newServerID(), Name: name, Host: host, Port: port, FP: fp, Added: time.Now().Unix()}
	c, err := s.newAgentClient(e)
	if err != nil {
		return e, err
	}
	body, _ := json.Marshal(map[string]string{"token": token})
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.addr()+"/api/agent/pair", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return e, errors.New(describeAgentErr(err))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return e, errors.New("尝试过多，子机已暂时锁定")
	default:
		return e, errors.New("令牌无效或已被使用")
	}
	s.mu.Lock()
	s.list = append(s.list, e)
	s.clients[e.ID] = c
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return e, fmt.Errorf("保存失败: %w", err)
	}
	log.Printf("已添加 VPS %s（%s）", e.Name, e.addr())
	go s.check(e)
	return e, nil
}

func (s *serverStore) rename(id, name string) error {
	name = cleanServerName(name)
	if name == "" {
		return errors.New("名称不能为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.list {
		if s.list[i].ID == id {
			s.list[i].Name = name
			return s.saveLocked()
		}
	}
	return errors.New("VPS 不存在")
}

func (s *serverStore) remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.list {
		if s.list[i].ID == id {
			s.list = append(s.list[:i], s.list[i+1:]...)
			if c, ok := s.clients[id]; ok {
				c.CloseIdleConnections()
				delete(s.clients, id)
			}
			delete(s.status, id)
			return s.saveLocked()
		}
	}
	return errors.New("VPS 不存在")
}

// check 取一次 /api/agent/info 更新状态。
func (s *serverStore) check(e serverEntry) serverStatus {
	st := serverStatus{Checked: time.Now().Unix()}
	c, err := s.client(e)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), heartbeatTimeout)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+e.addr()+"/api/agent/info", nil)
		var resp *http.Response
		resp, err = c.Do(req)
		if err == nil {
			var in agentInfo
			if resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&in) == nil {
				st.Online, st.Info = true, &in
			} else {
				st.Error = "拒绝访问"
			}
			resp.Body.Close()
		}
	}
	if err != nil {
		st.Error = describeAgentErr(err)
	}
	s.mu.Lock()
	if _, ok := s.status[e.ID]; ok || s.has(e.ID) {
		s.status[e.ID] = st
	}
	s.mu.Unlock()
	return st
}

func (s *serverStore) has(id string) bool {
	for _, e := range s.list {
		if e.ID == id {
			return true
		}
	}
	return false
}

func (s *serverStore) checkAll() {
	var wg sync.WaitGroup
	for _, e := range s.entries() {
		wg.Add(1)
		go func(e serverEntry) { defer wg.Done(); s.check(e) }(e)
	}
	in := collectAgentInfo()
	s.mu.Lock()
	s.local = serverStatus{Online: true, Info: &in, Checked: time.Now().Unix()}
	s.mu.Unlock()
	wg.Wait()
}

// heartbeat 后台每 10 秒探一轮。
func (s *serverStore) heartbeat() {
	for {
		s.checkAll()
		time.Sleep(heartbeatInterval)
	}
}

// serverView 给浏览器看的一行：不含端口、指纹、令牌。
type serverView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
	serverStatus
}

func (s *serverStore) views() []serverView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []serverView{{ID: "local", Name: "本机", serverStatus: s.local}}
	out[0].Online = true
	for _, e := range s.list {
		out = append(out, serverView{ID: e.ID, Name: e.Name, Host: e.Host, serverStatus: s.status[e.ID]})
	}
	sort.SliceStable(out[1:], func(i, j int) bool { return out[1+i].Name < out[1+j].Name })
	return out
}

// ---- 转发 ----

// serverProxy 放在登录检查之内：带 X-Fanout-Server 的 /api/ 请求转给对应子机。
// 面板专属接口（登录、设置、VPS 管理）永远在本机处理。
func serverProxy(store *serverStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get("X-Fanout-Server"))
		r.Header.Del("X-Fanout-Server")
		if id == "" || id == "local" || store == nil || panelOnlyPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		e, ok := store.get(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "VPS 不存在"})
			return
		}
		p, ok := cleanAPIPath(r.URL.Path)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "只能转发 /api/ 接口"})
			return
		}
		store.forwardToAgent(w, r, e, p)
	})
}

// forwardToAgent 把一个请求经 mTLS 发给子机并把响应流回浏览器。
func (s *serverStore) forwardToAgent(w http.ResponseWriter, r *http.Request, e serverEntry, p string) {
	c, err := s.client(e)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = http.MaxBytesReader(w, r.Body, agentMaxBody)
	}
	ctx, cancel := context.WithTimeout(r.Context(), proxyTimeout)
	defer cancel()
	u := url.URL{Scheme: "https", Host: e.addr(), Path: p, RawQuery: r.URL.RawQuery}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求无效"})
		return
	}
	copyHeaders(req.Header, r.Header, forwardReqHeaders)
	resp, err := c.Do(req)
	if err != nil {
		msg := describeAgentErr(err)
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			msg = "请求太大"
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": e.Name + "：" + msg})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": e.Name + "：子机拒绝访问"})
		return
	}
	copyHeaders(w.Header(), resp.Header, forwardRespHeaders)
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, resp.Body, agentMaxResp)
}

// ---- 接口（只在主面板） ----

func registerServerRoutes(mux *http.ServeMux, store *serverStore) {
	mux.HandleFunc("/api/servers", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"servers": store.views()})
	})
	post := func(fn func(c *apiCtx)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := newAPICtx(w, r)
			if !c.needMethod(http.MethodPost) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			fn(c)
		}
	}
	mux.HandleFunc("/api/servers/add", post(func(c *apiCtx) {
		var b struct{ Conn, Name string }
		if !c.decode(&b) {
			return
		}
		e, err := store.pairWith(c.r.Context(), b.Conn, b.Name)
		recordOp("添加 VPS", e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"id": e.ID, "name": e.Name})
	}))
	mux.HandleFunc("/api/servers/rename", post(func(c *apiCtx) {
		var b struct{ ID, Name string }
		if !c.decode(&b) {
			return
		}
		if err := store.rename(b.ID, b.Name); err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(nil)
	}))
	mux.HandleFunc("/api/servers/delete", post(func(c *apiCtx) {
		var b struct{ ID string }
		if !c.decode(&b) {
			return
		}
		e, _ := store.get(b.ID)
		err := store.remove(b.ID)
		recordOp("删除 VPS", e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(nil)
	}))
	mux.HandleFunc("/api/servers/test", post(func(c *apiCtx) {
		var b struct{ ID string }
		if !c.decode(&b) {
			return
		}
		e, ok := store.get(b.ID)
		if !ok {
			c.fail(http.StatusOK, "VPS 不存在")
			return
		}
		st := store.check(e)
		c.ok(map[string]any{"online": st.Online, "error": st.Error, "info": st.Info})
	}))
}
