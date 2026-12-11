package main

// 网页终端（哪吒探针那种）：
//
//	浏览器 ⇄ 主面板：同源 WebSocket（会话 cookie + Origin 校验 + 一次性票据）
//	主面板 ⇄ 子机：钉住证书的 TLS 1.3 + mTLS 上的 WebSocket（/api/agent/term）
//	本机：主面板进程自己开 PTY。
//
// 安全要点：
//   - 开终端前要重新输入面板口令（开了两步验证还要验证码，验证码用过即作废），
//     换一张 60 秒有效、只能用一次、绑定当前会话与目标 VPS 的票据。
//     票据不绑来源 IP：套 Cloudflare 或双栈切换时，验证请求与 WS 握手的
//     回源 IP 会变，强绑会让终端直接 403「已断开」。
//   - 没有会话 cookie 的请求（本机脚本令牌 X-Fanout-Local）一律不能开终端。
//   - 重新验证失败按来源 IP 节流（同 IP 10 分钟错 5 次锁定，全局错 20 次锁 30 分钟），
//     同时计入登录失败。
//   - 子机的终端开关只能在子机上用 fanout agent terminal on|off 改，主面板改不了，
//     关着就拒绝；本机开关在面板里（<workdir>/terminal，默认开）。
//   - 每台 VPS 同时最多 3 个终端；30 分钟没有输入自动断开；断开时杀掉整个会话的进程。
//   - 打开 / 关闭都记进面板操作日志，带来源 IP。

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
)

const (
	termTicketTTL = 60 * time.Second
	termMaxPerVPS = 3
	termLocalFile = "terminal"
	termMaxMsg    = 64 << 10
)

// 变量：单测里调短。
var (
	termIdleTimeout = 30 * time.Minute
	termFailDelay   = 600 * time.Millisecond
)

// ---- 本机终端开关 ----

func termLocalOn(workDir string) bool {
	b, err := os.ReadFile(filepath.Join(workDir, termLocalFile))
	return err != nil || strings.TrimSpace(string(b)) != "off"
}

func setTermLocal(workDir string, on bool) error {
	v := "off"
	if on {
		v = "on"
	}
	return writeFileAtomic(filepath.Join(workDir, termLocalFile), []byte(v+"\n"), 0600)
}

// seedTermDefault 新装（fresh）且还没有开关文件时写成关：网页 root 终端默认不开，
// 在 VPS 页本机卡片上手动打开。老安装没有文件仍按开处理，行为不变。
func seedTermDefault(workDir string, fresh bool) {
	if !fresh || pathExists(filepath.Join(workDir, termLocalFile)) {
		return
	}
	if err := setTermLocal(workDir, false); err != nil {
		log.Printf("写终端开关失败: %v", err)
	}
}

// termEnabledHere 心跳信息里报告的终端开关：面板读 <workdir>/terminal，子机读 agent.json。
var termEnabledHere = func() bool { return termLocalOn(fanoutWorkDir()) }

// ---- 重新验证 ----

// reauth 开终端前的重新验证：口令 + 两步验证码（开了才要，用过即作废）。
func (a *Auth) reauth(pw, code string) bool {
	a.mu.RLock()
	secret := a.totpSecret
	a.mu.RUnlock()
	okPw := a.check(pw)
	step, okCode := int64(0), true
	if secret != "" {
		step, okCode = totpMatchStep(secret, code)
	}
	if !(okPw && okCode) {
		return false
	}
	if secret != "" && !a.totpConsume(secret, step) {
		return false
	}
	return true
}

// ---- 票据与并发 ----

type termTicket struct {
	server string
	sess   [32]byte
	ip     string
	exp    time.Time
}

type termHub struct {
	workDir string
	auth    *Auth
	store   *serverStore
	lim     *pairLimiter
	now     func() time.Time

	mu      sync.Mutex
	tickets map[string]termTicket
	active  map[string]int
}

func newTermHub(workDir string, auth *Auth, store *serverStore) *termHub {
	return &termHub{workDir: workDir, auth: auth, store: store, lim: newPairLimiter(), now: time.Now,
		tickets: map[string]termTicket{}, active: map[string]int{}}
}

func normServer(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return "local"
	}
	return id
}

func (h *termHub) issue(server, sess, ip string) (string, error) {
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, t := range h.tickets {
		if now.After(t.exp) {
			delete(h.tickets, k)
		}
	}
	h.tickets[tok] = termTicket{server: server, sess: sha256.Sum256([]byte(sess)), ip: ip, exp: now.Add(termTicketTTL)}
	return tok, nil
}

// consume 取出并作废票据：过期、会话不符都算无效（取了就删，只能用一次）。
// 不比对来源 IP，见文件头注释。
func (h *termHub) consume(tok, sess string) (termTicket, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.tickets[tok]
	if !ok || tok == "" {
		return termTicket{}, false
	}
	delete(h.tickets, tok)
	if h.now().After(t.exp) || t.sess != sha256.Sum256([]byte(sess)) {
		return termTicket{}, false
	}
	return t, true
}

func (h *termHub) acquire(server string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[server] >= termMaxPerVPS {
		return false
	}
	h.active[server]++
	return true
}

func (h *termHub) release(server string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[server] > 0 {
		h.active[server]--
	}
}

// target 检查目标 VPS 能不能开终端，返回显示名。
func (h *termHub) target(server string) (string, *serverEntry, error) {
	if server == "local" {
		if !termLocalOn(h.workDir) {
			return "本机", nil, errors.New("本机终端已关闭")
		}
		return "本机", nil, nil
	}
	if h.store == nil {
		return "", nil, errors.New("VPS 不存在")
	}
	e, ok := h.store.get(server)
	if !ok {
		return "", nil, errors.New("VPS 不存在")
	}
	st := h.store.statusOf(e.ID)
	if st.Info != nil {
		if st.Info.Terminal == nil {
			return e.Name, nil, errors.New(e.Name + " 版本过旧，不支持终端")
		}
		if !*st.Info.Terminal {
			return e.Name, nil, errors.New(e.Name + " 终端已关闭")
		}
	}
	return e.Name, &e, nil
}

// termSession 终端只给浏览器会话用：本机脚本令牌不行。
func termSession(r *http.Request) (string, bool) {
	sess := sessionFrom(r)
	if sess == "" || r.Header.Get("X-Fanout-Local") != "" {
		return "", false
	}
	return sess, true
}

func registerTermRoutes(mux *http.ServeMux, h *termHub) {
	mux.HandleFunc("/api/term/local", h.handleLocal)
	mux.HandleFunc("/api/term/ticket", h.handleTicket)
	mux.HandleFunc("/api/term/ws", h.handleWS)
}

func (h *termHub) handleLocal(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if r.Method == http.MethodGet {
		c.ok(map[string]any{"on": termLocalOn(h.workDir)})
		return
	}
	if !c.needMethod(http.MethodPost) {
		return
	}
	if _, ok := termSession(r); !ok {
		c.fail(http.StatusForbidden, "只能在网页上操作")
		return
	}
	var b struct {
		On bool `json:"on"`
	}
	if !c.decode(&b) {
		return
	}
	err := setTermLocal(h.workDir, b.On)
	if err == nil && h.store != nil {
		h.store.setLocalTerminal(b.On)
	}
	recordOp("本机终端", map[bool]string{true: "开", false: "关"}[b.On]+" "+h.auth.clientIP(r), err)
	if err != nil {
		c.fail(http.StatusOK, "保存失败")
		return
	}
	c.ok(map[string]any{"on": b.On})
}

func (h *termHub) handleTicket(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	sess, ok := termSession(r)
	if !ok {
		c.fail(http.StatusForbidden, "只能在网页上开终端")
		return
	}
	var b struct {
		Server   string `json:"server"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !c.decode(&b) {
		return
	}
	ip := h.auth.clientIP(r)
	if !h.lim.allowed(ip) || h.auth.blocked(ip) {
		recordOp("终端验证", ip, errors.New("尝试过多，已锁定"))
		c.fail(http.StatusTooManyRequests, "尝试过多，稍后再试")
		return
	}
	if !h.auth.reauth(b.Password, b.Code) {
		h.lim.fail(ip)
		h.auth.recordFail(ip)
		recordOp("终端验证失败", ip, errors.New("口令或验证码不对"))
		log.Printf("终端验证失败，来自 %s", ip)
		time.Sleep(termFailDelay)
		c.fail(http.StatusForbidden, "口令或验证码不对")
		return
	}
	h.lim.clear(ip)
	server := normServer(b.Server)
	name, _, err := h.target(server)
	if err != nil {
		c.fail(http.StatusForbidden, "%s", err.Error())
		return
	}
	h.mu.Lock()
	full := h.active[server] >= termMaxPerVPS
	h.mu.Unlock()
	if full {
		c.fail(http.StatusForbidden, "%s 已有 %d 个终端", name, termMaxPerVPS)
		return
	}
	tok, err := h.issue(server, sess, ip)
	if err != nil {
		c.fail(http.StatusInternalServerError, "生成票据失败")
		return
	}
	c.ok(map[string]any{"ticket": tok, "ttl": int(termTicketTTL.Seconds()), "name": name})
}

func termSize(q url.Values) (uint16, uint16) {
	p := func(k string, def int) uint16 {
		n, err := strconv.Atoi(q.Get(k))
		if err != nil || n < 2 || n > 1000 {
			return uint16(def)
		}
		return uint16(n)
	}
	return p("cols", 80), p("rows", 24)
}

// 票据放在 WebSocket 子协议里（Sec-WebSocket-Protocol: fanout-term, t.<票据>），
// 不进 URL，就不会落进 nginx 访问日志和浏览器历史。
const termSubproto = "fanout-term"

func termTicketFrom(r *http.Request) string {
	for _, p := range websocket.Subprotocols(r) {
		if strings.HasPrefix(p, "t.") {
			return p[2:]
		}
	}
	return ""
}

var termUpgrader = websocket.Upgrader{
	Subprotocols:    []string{termSubproto},
	ReadBufferSize:  8 << 10,
	WriteBufferSize: 32 << 10,
	// 来源在调用前已核对过（主面板）或由 mTLS 保证（子机）
	CheckOrigin: func(*http.Request) bool { return true },
}

func (h *termHub) handleWS(w http.ResponseWriter, r *http.Request) {
	sess, ok := termSession(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只能在网页上开终端"})
		return
	}
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "需要 WebSocket"})
		return
	}
	// WebSocket 不受同源策略保护：Origin 必须有且是本站
	if o := r.Header.Get("Origin"); o == "" || !h.auth.originIsHost(r, o) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "跨站请求被拒绝"})
		return
	}
	tk, ok := h.consume(termTicketFrom(r), sess)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "票据无效或已过期"})
		return
	}
	name, e, err := h.target(tk.server)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if !h.acquire(tk.server) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("%s 已有 %d 个终端", name, termMaxPerVPS)})
		return
	}
	defer h.release(tk.server)
	cols, rows := termSize(r.URL.Query())
	ws, err := termUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	_ = ws.NetConn().SetDeadline(time.Time{})
	ws.SetReadLimit(termMaxMsg)
	ip := tk.ip
	recordOp("终端打开", name+" "+ip, nil)
	log.Printf("终端打开：%s，来自 %s", name, ip)
	start := time.Now()
	if e == nil {
		err = servePTY(ws, cols, rows)
	} else {
		err = h.store.relayTerm(ws, *e, cols, rows, ip)
	}
	dur := time.Since(start).Round(time.Second)
	recordOp("终端关闭", fmt.Sprintf("%s %s %v", name, ip, dur), err)
	log.Printf("终端关闭：%s，来自 %s，%v", name, ip, dur)
}

// ---- 控制消息 ----

// 二进制帧是终端数据；文本帧是控制消息：
// 浏览器 → 服务端 {"t":"resize","cols":N,"rows":N}
// 服务端 → 浏览器 {"t":"exit"} / {"t":"idle"} / {"t":"error","msg":"…"}
type termCtl struct {
	T    string `json:"t"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
	Msg  string `json:"msg,omitempty"`
}

func ctlJSON(c termCtl) []byte {
	b, _ := json.Marshal(c)
	return b
}

// wsWriter 给一个 WebSocket 连接串行化写。
type wsWriter struct {
	mu sync.Mutex
	c  *websocket.Conn
}

func (w *wsWriter) send(mt int, b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return w.c.WriteMessage(mt, b)
}

func (w *wsWriter) closeWith(c termCtl) {
	_ = w.send(websocket.TextMessage, ctlJSON(c))
	w.mu.Lock()
	_ = w.c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	w.mu.Unlock()
	_ = w.c.Close()
}

// ---- PTY ----

// rootShell root 的登录 shell 与家目录（/etc/passwd），不可用时退回 /bin/bash、/bin/sh。
func rootShell() (string, string) {
	shell, home := "", "/root"
	if f, err := os.Open("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) >= 7 && p[0] == "root" {
				shell, home = strings.TrimSpace(p[6]), strings.TrimSpace(p[5])
				break
			}
		}
		f.Close()
	}
	ok := func(s string) bool {
		if s == "" || strings.HasSuffix(s, "nologin") || strings.HasSuffix(s, "/false") {
			return false
		}
		fi, err := os.Stat(s)
		return err == nil && !fi.IsDir() && fi.Mode()&0111 != 0
	}
	if !ok(shell) {
		shell = "/bin/bash"
		if !ok(shell) {
			shell = "/bin/sh"
		}
	}
	if !dirExists(home) || syscall.Access(home, 1) != nil { // 1 = X_OK：进不去就退到 /
		home = "/"
	}
	return shell, home
}

func termEnv(shell, home string) []string {
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}
	return []string{
		"TERM=xterm-256color", "COLORTERM=truecolor",
		"HOME=" + home, "USER=root", "LOGNAME=root", "SHELL=" + shell,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=" + lang,
	}
}

// procStat /proc/<pid>/stat 里的状态、进程组与会话。
func procStat(pid string) (state byte, pgid, sid int, ok bool) {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return 0, 0, 0, false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 4 || len(f[0]) == 0 {
		return 0, 0, 0, false
	}
	pg, e1 := strconv.Atoi(f[2])
	sd, e2 := strconv.Atoi(f[3])
	if e1 != nil || e2 != nil {
		return 0, 0, 0, false
	}
	return f[0][0], pg, sd, true
}

// procHasEnv 进程环境里有没有 kv（终端标记）。
func procHasEnv(pid, kv string) bool {
	b, err := os.ReadFile("/proc/" + pid + "/environ")
	if err != nil {
		return false
	}
	for _, e := range strings.Split(string(b), "\x00") {
		if e == kv {
			return true
		}
	}
	return false
}

// termProcs 属于这个终端的活进程（僵尸不算，它们已经死了，只等父进程回收）：
// 会话 sid 或进程组 sid 里的，加上环境里带终端标记 mark 的——
// setsid / nohup / 两次 fork 逃出会话的后台进程也继承着这个环境变量。
func termProcs(sid int, mark string) []int {
	ents, _ := os.ReadDir("/proc")
	var out []int
	self := os.Getpid()
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self || pid <= 1 {
			continue
		}
		state, pg, sd, ok := procStat(e.Name())
		if !ok || state == 'Z' || state == 'X' {
			continue
		}
		if (sid > 1 && (sd == sid || pg == sid)) || (mark != "" && procHasEnv(e.Name(), mark)) {
			out = append(out, pid)
		}
	}
	return out
}

// sessionPIDs 会话 sid 里的活进程（兼容旧调用）。
func sessionPIDs(sid int) []int { return termProcs(sid, "") }

// ---- cgroup v2：能用就把 shell 放进单独的 cgroup，关闭时整组杀 ----

var cgroupRoot = "/sys/fs/cgroup"

// termCgroup 在本进程所在 cgroup 下建一个子 cgroup（cgroup v2，root 才行）；不可用返回 ""。
func termCgroup(id string) string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	var rel string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::") {
			rel = strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		}
	}
	if rel == "" || !pathExists(filepath.Join(cgroupRoot, "cgroup.controllers")) {
		return ""
	}
	dir := filepath.Join(cgroupRoot, rel, "fanout-term-"+id)
	if err := os.Mkdir(dir, 0700); err != nil {
		return ""
	}
	return dir
}

// killCgroup 整组杀掉并删掉 cgroup。
func killCgroup(dir string) {
	if dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0); err != nil {
		for i := 0; i < 5; i++ {
			b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
			pids := strings.Fields(string(b))
			if len(pids) == 0 {
				break
			}
			for _, p := range pids {
				if n, err := strconv.Atoi(p); err == nil && n > 1 {
					_ = syscall.Kill(n, syscall.SIGKILL)
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	for i := 0; i < 20; i++ {
		if os.Remove(dir) == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// killSession 先给进程组发 SIGHUP，再把同一会话、同一进程组、带终端标记的进程（含 setsid 逃出去的）
// 全部 SIGKILL；有 cgroup 时整组杀。
func killSession(sid int, mark, cg string) {
	if sid > 1 {
		_ = syscall.Kill(-sid, syscall.SIGHUP)
		time.Sleep(200 * time.Millisecond)
		_ = syscall.Kill(-sid, syscall.SIGKILL)
	}
	killCgroup(cg)
	for i := 0; i < 10; i++ {
		pids := termProcs(sid, mark)
		if len(pids) == 0 {
			return
		}
		for _, p := range pids {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// servePTY 在本进程开一个 root 登录 shell，接到 WebSocket 上，直到任一端结束或空闲超时。
func servePTY(ws *websocket.Conn, cols, rows uint16) error {
	out := &wsWriter{c: ws}
	shell, home := rootShell()
	cmd := exec.Command(shell)
	cmd.Args = []string{"-" + filepath.Base(shell)}
	cmd.Dir = home
	id, _ := randomToken(8)
	mark := "FANOUT_TERM=" + id
	cmd.Env = append(termEnv(shell, home), mark)
	cg := termCgroup(id)
	if cg != "" {
		if fd, err := syscall.Open(cg, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0); err == nil {
			defer syscall.Close(fd)
			cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		}
	}
	var f *os.File
	err := inMainNetns(func() error {
		var e error
		f, e = pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
		return e
	})
	if err != nil && cmd.SysProcAttr != nil {
		// 内核不支持 clone3 进 cgroup：不用 cgroup 再起一次
		cmd = exec.Command(shell)
		cmd.Args = []string{"-" + filepath.Base(shell)}
		cmd.Dir = home
		cmd.Env = append(termEnv(shell, home), mark)
		err = inMainNetns(func() error {
			var e error
			f, e = pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
			return e
		})
	}
	if err != nil {
		killCgroup(cg)
		out.closeWith(termCtl{T: "error", Msg: "启动 shell 失败"})
		return fmt.Errorf("启动 shell 失败: %w", err)
	}
	sid := cmd.Process.Pid
	waitc := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waitc) }()

	done := make(chan string, 3)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, rerr := f.Read(buf)
			if n > 0 {
				if out.send(websocket.BinaryMessage, buf[:n]) != nil {
					done <- "ws"
					return
				}
			}
			if rerr != nil {
				done <- "exit"
				return
			}
		}
	}()
	idle := time.NewTimer(termIdleTimeout)
	defer idle.Stop()
	go func() {
		for {
			mt, data, rerr := ws.ReadMessage()
			if rerr != nil {
				done <- "ws"
				return
			}
			switch mt {
			case websocket.BinaryMessage:
				idle.Reset(termIdleTimeout)
				if _, werr := f.Write(data); werr != nil {
					done <- "exit"
					return
				}
			case websocket.TextMessage:
				var c termCtl
				if json.Unmarshal(data, &c) == nil && c.T == "resize" && c.Cols > 1 && c.Rows > 1 && c.Cols <= 1000 && c.Rows <= 1000 {
					_ = pty.Setsize(f, &pty.Winsize{Cols: uint16(c.Cols), Rows: uint16(c.Rows)})
				}
			}
		}
	}()
	why := ""
	select {
	case why = <-done:
	case <-idle.C:
		why = "idle"
	}
	killSession(sid, mark, cg)
	_ = f.Close()
	select {
	case <-waitc:
	case <-time.After(3 * time.Second):
	}
	switch why {
	case "idle":
		out.closeWith(termCtl{T: "idle"})
	case "exit":
		out.closeWith(termCtl{T: "exit"})
	default:
		_ = ws.Close()
	}
	return nil
}

// ---- 主面板 → 子机 ----

// dialAgentWS 经钉住证书的 mTLS 向子机发起 WebSocket。
func (s *serverStore) dialAgentWS(ctx context.Context, e serverEntry, p string, q url.Values) (*websocket.Conn, *http.Response, error) {
	cert, err := s.clientCert()
	if err != nil {
		return nil, nil, fmt.Errorf("主面板证书不可用: %w", err)
	}
	d := websocket.Dialer{
		Proxy:            nil,
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  agentTLSConfig(e, cert),
		NetDialContext:   (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ReadBufferSize:   32 << 10,
		WriteBufferSize:  8 << 10,
	}
	u := url.URL{Scheme: "wss", Host: e.addr(), Path: p, RawQuery: q.Encode()}
	return d.DialContext(ctx, u.String(), nil)
}

// relayTerm 浏览器 ⇄ 子机原样转发帧，任一端断开就两端都关。
func (s *serverStore) relayTerm(browser *websocket.Conn, e serverEntry, cols, rows uint16, ip string) error {
	bw := &wsWriter{c: browser}
	q := url.Values{"cols": {strconv.Itoa(int(cols))}, "rows": {strconv.Itoa(int(rows))}, "src": {ip}}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	aws, resp, err := s.dialAgentWS(ctx, e, "/api/agent/term", q)
	cancel()
	if err != nil {
		msg := describeAgentErr(err)
		if resp != nil {
			var d struct {
				Error string `json:"error"`
			}
			if json.NewDecoder(resp.Body).Decode(&d) == nil && d.Error != "" {
				msg = d.Error
			} else if resp.StatusCode == http.StatusUnauthorized {
				msg = "子机拒绝访问"
			} else if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
				msg = "子机不支持终端"
			}
		}
		bw.closeWith(termCtl{T: "error", Msg: e.Name + "：" + msg})
		return errors.New(msg)
	}
	aws.SetReadLimit(4 << 20)
	aw := &wsWriter{c: aws}
	done := make(chan struct{}, 2)
	// 子机 → 浏览器
	go func() {
		for {
			mt, data, rerr := aws.ReadMessage()
			if rerr != nil {
				break
			}
			if bw.send(mt, data) != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	// 浏览器 → 子机（主面板这边也按输入计空闲）
	idle := time.NewTimer(termIdleTimeout)
	defer idle.Stop()
	go func() {
		for {
			mt, data, rerr := browser.ReadMessage()
			if rerr != nil {
				break
			}
			if mt == websocket.BinaryMessage {
				idle.Reset(termIdleTimeout)
			}
			if aw.send(mt, data) != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-idle.C:
		_ = bw.send(websocket.TextMessage, ctlJSON(termCtl{T: "idle"}))
	}
	aw.mu.Lock()
	_ = aws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	aw.mu.Unlock()
	_ = aws.Close()
	bw.mu.Lock()
	_ = browser.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	bw.mu.Unlock()
	_ = browser.Close()
	return nil
}

// ---- 子机侧 ----

var (
	agentTermMu     sync.Mutex
	agentTermActive int
)

// handleTerm 子机的终端入口：只有已配对的主面板（mTLS）能到这里；开关关着就拒绝。
func (a *agentServer) handleTerm(w http.ResponseWriter, r *http.Request) {
	st, err := a.state()
	if err != nil || !st.terminalOn() {
		agentLogDenied("终端已关闭，拒绝打开")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "终端已关闭"})
		return
	}
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "需要 WebSocket"})
		return
	}
	agentTermMu.Lock()
	if agentTermActive >= termMaxPerVPS {
		agentTermMu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("已有 %d 个终端", termMaxPerVPS)})
		return
	}
	agentTermActive++
	agentTermMu.Unlock()
	defer func() {
		agentTermMu.Lock()
		agentTermActive--
		agentTermMu.Unlock()
	}()
	src := r.URL.Query().Get("src")
	if net.ParseIP(src) == nil {
		src = "?"
	}
	cols, rows := termSize(r.URL.Query())
	ws, err := termUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	_ = ws.NetConn().SetDeadline(time.Time{})
	ws.SetReadLimit(termMaxMsg)
	log.Printf("agent: 终端打开（主面板 %s，来源 %s）", remoteHost(r), src)
	start := time.Now()
	_ = servePTY(ws, cols, rows)
	log.Printf("agent: 终端关闭（来源 %s，%v）", src, time.Since(start).Round(time.Second))
}
