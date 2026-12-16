package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// v1.7.42：偷自己要按 SNI 分流共用 443，但 nginx 缺 stream 模块时
// 自动装上（Debian/Ubuntu libnginx-mod-stream、RHEL 系 nginx-mod-stream、
// Alpine nginx-mod-stream），确保加载、nginx -t、重启 nginx
// （reload 不一定能装上新动态模块），任一步失败回滚到装之前。
// nginx.org 官方包本身带 --with-stream，检测直接通过，走不到这里。

// 我们为加载模块写进主配置的 load_module 行带这个标记。
// 跟 selfStealStreamMarker 不同：撤分流时不删它，模块装了就一直加载。
const nginxStreamModuleMarker = "fanout-stream-module"

var nginxStreamInstallMu sync.Mutex

type nginxPkgMgr struct {
	Name    string   // apt / dnf / yum / apk
	Pkg     string   // 包名
	Install []string // 安装命令
	Remove  []string // 回滚卸载命令
	Query   []string // 判断包已装
}

func nginxStreamPkgMgr() (nginxPkgMgr, error) {
	id, like := "", ""
	if blob, err := os.ReadFile(osReleasePath); err == nil {
		id = parseOsReleaseID(string(blob))
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ID_LIKE=") {
				like = strings.Trim(strings.TrimPrefix(line, "ID_LIKE="), `"'`)
			}
		}
	}
	fam := " " + strings.ToLower(id+" "+like) + " "
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(fam, " "+w+" ") {
				return true
			}
		}
		return false
	}
	apt := nginxPkgMgr{Name: "apt", Pkg: "libnginx-mod-stream",
		Install: []string{"apt-get", "install", "-y", "--no-remove", "libnginx-mod-stream"},
		Remove:  []string{"apt-get", "remove", "-y", "libnginx-mod-stream"},
		Query:   []string{"dpkg-query", "-W", "-f=${Status}", "libnginx-mod-stream"}}
	rpm := func(tool string) nginxPkgMgr {
		return nginxPkgMgr{Name: tool, Pkg: "nginx-mod-stream",
			Install: []string{tool, "install", "-y", "nginx-mod-stream"},
			Remove:  []string{tool, "remove", "-y", "nginx-mod-stream"},
			Query:   []string{"rpm", "-q", "nginx-mod-stream"}}
	}
	apk := nginxPkgMgr{Name: "apk", Pkg: "nginx-mod-stream",
		Install: []string{"apk", "add", "nginx-mod-stream"},
		Remove:  []string{"apk", "del", "nginx-mod-stream"},
		Query:   []string{"apk", "info", "-e", "nginx-mod-stream"}}
	switch {
	case has("debian", "ubuntu") && haveCmd("apt-get"):
		return apt, nil
	case has("alpine") && haveCmd("apk"):
		return apk, nil
	case has("rhel", "centos", "fedora", "rocky", "almalinux", "ol", "amzn"):
		if haveCmd("dnf") {
			return rpm("dnf"), nil
		}
		if haveCmd("yum") {
			return rpm("yum"), nil
		}
	}
	// os-release 认不出来就按包管理器猜。
	switch {
	case haveCmd("apt-get"):
		return apt, nil
	case haveCmd("dnf"):
		return rpm("dnf"), nil
	case haveCmd("yum"):
		return rpm("yum"), nil
	case haveCmd("apk"):
		return apk, nil
	}
	return nginxPkgMgr{}, fmt.Errorf("不支持的系统")
}

func nginxPkgInstalled(m nginxPkgMgr) bool {
	out, err := adminExec(m.Query[0], m.Query[1:]...)
	if err != nil {
		return false
	}
	if m.Name == "apt" {
		return strings.Contains(out, "install ok installed")
	}
	return true
}

var nginxPkgEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}

func nginxPkgRun(argv []string) (string, error) {
	return adminExecEnv(nginxPkgEnv, argv[0], argv[1:]...)
}

// nginxRestart 重启 nginx 让新动态模块生效。
func nginxRestart() error {
	var out string
	var err error
	switch detectService("nginx") {
	case "systemd":
		out, err = adminExec("systemctl", "restart", "nginx")
	case "openrc":
		out, err = adminExec("rc-service", "nginx", "restart")
	default:
		out, err = adminExec("nginx", "-s", "reload")
	}
	if err != nil {
		return fmt.Errorf("nginx 重启失败：%s", trimOut(out))
	}
	return nil
}

// stripNginxStreamModuleLines 删掉我们为加载模块加的 load_module 行。
func stripNginxStreamModuleLines(content string) string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if strings.Contains(line, nginxStreamModuleMarker) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// installNginxStreamModuleFn 装并加载 stream 模块；做成变量方便单测替换。
var installNginxStreamModuleFn = installNginxStreamModule

func installNginxStreamModule() error {
	nginxStreamInstallMu.Lock()
	defer nginxStreamInstallMu.Unlock()

	mainPath := canonicalNginxPath(nginxMainConfFile())
	mainBlob, err := os.ReadFile(mainPath)
	if err != nil {
		return fmt.Errorf("读不到 %s", mainPath)
	}
	// 并发的另一次建节点可能刚装好。
	if detectNginxStreamSupport(string(mainBlob)).Available {
		return nil
	}
	m, err := nginxStreamPkgMgr()
	if err != nil {
		return err
	}
	had := nginxPkgInstalled(m)
	out, err := nginxPkgRun(m.Install)
	if err != nil && m.Name == "apt" {
		// 包索引旧/没拉过：update 一次再装。
		_, _ = nginxPkgRun([]string{"apt-get", "update"})
		out, err = nginxPkgRun(m.Install)
	}
	if err != nil {
		return fmt.Errorf("%s 装不上：%s", m.Pkg, lastLine(out, err))
	}

	mainMode := os.FileMode(0644)
	if fi, err := os.Stat(mainPath); err == nil {
		mainMode = fi.Mode().Perm()
	}
	mainChanged := false
	rollback := func() {
		if mainChanged {
			_ = writeFileAtomic(mainPath, mainBlob, mainMode)
		}
		if !had {
			_, _ = nginxPkgRun(m.Remove)
		}
		_ = nginxRestart()
	}

	// 包一般自带启用（modules-enabled / modules/*.conf）；没加载就自己补 load_module。
	sup := detectNginxStreamSupport(string(mainBlob))
	if !sup.Available {
		rollback()
		return fmt.Errorf("装了 %s 仍没有 stream 模块", m.Pkg)
	}
	if len(sup.LoadModules) > 0 {
		var head strings.Builder
		for _, so := range sup.LoadModules {
			fmt.Fprintf(&head, "load_module %s; # %s\n", so, nginxStreamModuleMarker)
		}
		next := head.String() + stripNginxStreamModuleLines(string(mainBlob))
		if err := writeFileAtomic(mainPath, []byte(next), mainMode); err != nil {
			rollback()
			return fmt.Errorf("写 %s 失败", mainPath)
		}
		mainChanged = true
	}
	if out, err := adminExec("nginx", "-t"); err != nil {
		rollback()
		return fmt.Errorf("nginx -t 未通过：%s", lastLine(out, err))
	}
	if err := nginxRestart(); err != nil {
		rollback()
		return err
	}
	return nil
}

// lastLine 取命令输出最后一行非空内容当简短原因。
func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			if len([]rune(l)) > 160 {
				l = string([]rune(l)[:160]) + "…"
			}
			return l
		}
	}
	if err != nil {
		return err.Error()
	}
	return "未知错误"
}

// nginxIncludedModuleConfs 找主配置主上下文 include 的文件（RHEL 的
// /usr/share/nginx/modules/*.conf、Alpine 的 /etc/nginx/modules/*.conf 之类），
// 用来认 load_module。只看 include 行本身，不递归。
func nginxIncludedModuleConfs(mainContent string) []string {
	base := filepath.Dir(canonicalNginxPath(nginxMainConfFile()))
	var files []string
	seen := map[string]bool{}
	for _, line := range strings.Split(mainContent, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "include") {
			continue
		}
		t = strings.TrimSpace(strings.TrimPrefix(t, "include"))
		i := strings.Index(t, ";")
		if i < 0 {
			continue
		}
		pat := strings.Trim(strings.TrimSpace(t[:i]), `"'`)
		if !strings.Contains(pat, "module") {
			continue
		}
		if !filepath.IsAbs(pat) {
			pat = filepath.Join(base, pat)
		}
		matches, _ := filepath.Glob(pat)
		for _, f := range matches {
			if !seen[f] {
				seen[f] = true
				files = append(files, f)
			}
		}
	}
	return files
}
