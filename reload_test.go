package main

import (
	"strings"
	"testing"
)

// 开启加密之类改配置后，服务模式的面板只加载（SIGHUP）不重启正在跑的 sing-box。
// 这几个测试盯住这一点：任何分支里都不许出现 restart。
//
// 注意：detectService 刻意不走可替换的 adminExec（它要读真实的服务状态，
// 否则 TestServiceStatesAndLogs 这类单测会被假 systemd 带偏），所以这里
// 直接测 reloadSingboxService，不经过 applySingboxReload 的服务探测。

func TestReloadSingboxServiceSystemdReloadOnly(t *testing.T) {
	_, fake := setupPanel(t)
	if err := reloadSingboxService("sing-box", "systemd"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("systemctl reload sing-box") {
		t.Fatalf("没走 systemctl reload，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestReloadSingboxServiceFallsBackToSIGHUP(t *testing.T) {
	_, fake := setupPanel(t)
	// reload 失败（旧版 unit 没有 ExecReload），MainPID 在跑。
	fake.fail = []string{"systemctl reload"}
	fake.out = map[string]string{"systemctl show": "1234\n"}
	if err := reloadSingboxService("sing-box", "systemd"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("kill -HUP 1234") {
		t.Fatalf("没给主进程发 SIGHUP，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") || strings.Contains(c, "systemctl start") {
			t.Fatalf("不该重启/新起 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestReloadSingboxServiceStartsWhenStopped(t *testing.T) {
	_, fake := setupPanel(t)
	// reload 失败，且本机没有 sing-box 进程：只能 start，不许 restart。
	fake.fail = []string{"systemctl reload", "systemctl show", "pidof", "systemctl is-active"}
	if err := reloadSingboxService("sing-box", "systemd"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("systemctl start sing-box") {
		t.Fatalf("没起服务，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestReloadSingboxServiceOpenRCFallsBackToSIGHUP(t *testing.T) {
	_, fake := setupPanel(t)
	fake.fail = []string{"rc-service sing-box reload", "systemctl show"}
	fake.out = map[string]string{"pidof": "5678\n"}
	if err := reloadSingboxService("sing-box", "openrc"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("kill -HUP 5678") {
		t.Fatalf("没给主进程发 SIGHUP，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestApplySingboxReloadNoServiceDoesNotRestart(t *testing.T) {
	// 本机没有 sing-box 服务时（单测环境就是这样），直接返回成功，不碰服务。
	_, fake := setupPanel(t)
	if err := applySingboxReload(); err != nil {
		t.Fatalf("applySingboxReload: %v", err)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}
