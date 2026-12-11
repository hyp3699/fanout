package main

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// agentInfo 心跳信息：主面板每 ~10 秒取一次，本机也走同一个接口。
type agentInfo struct {
	Hostname       string  `json:"hostname"`
	Version        string  `json:"version"`
	SingboxVersion string  `json:"singbox_version"`
	SingboxRunning bool    `json:"singbox_running"`
	CPU            float64 `json:"cpu"`
	Mem            float64 `json:"mem"`
	Uptime         int64   `json:"uptime"`
	Mode           string  `json:"mode"`
	// Terminal 网页终端开关（v1.7.0 起；老版本没有这个字段）
	Terminal *bool `json:"terminal,omitempty"`
}

func collectAgentInfo() agentInfo {
	in := agentInfo{Version: version, Mode: agentModeName}
	term := termEnabledHere()
	in.Terminal = &term
	in.Hostname, _ = os.Hostname()
	if out, err := adminExec(panelPaths().Bin, "version"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "sing-box version") {
				in.SingboxVersion = strings.TrimSpace(strings.TrimPrefix(line, "sing-box version"))
				break
			}
		}
	}
	in.SingboxRunning = probeService(singbox.Service, "sing-box").Active
	in.CPU = cpuPercent(300 * time.Millisecond)
	in.Mem = memPercent()
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				in.Uptime = int64(v)
			}
		}
	}
	return in
}

func handleAgentInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, collectAgentInfo())
}

func readCPUStat() (idle, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	for i, s := range f[1:] {
		v, _ := strconv.ParseUint(s, 10, 64)
		total += v
		if i == 3 || i == 4 { // idle + iowait
			idle += v
		}
	}
	return idle, total, true
}

func cpuPercent(d time.Duration) float64 {
	i1, t1, ok := readCPUStat()
	if !ok {
		return 0
	}
	time.Sleep(d)
	i2, t2, ok := readCPUStat()
	if !ok || t2 <= t1 {
		return 0
	}
	busy := float64((t2-t1)-(i2-i1)) / float64(t2-t1) * 100
	return float64(int(busy*10)) / 10
}

func memPercent() float64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var total, avail float64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(f[1], 64)
		switch f[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		}
	}
	if total == 0 {
		return 0
	}
	p := (total - avail) / total * 100
	return float64(int(p*10)) / 10
}
