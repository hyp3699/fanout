package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v1.7.14：网页终端脚本内联在主页里，主页必须 no-store，手机刷新才拿得到新的 term.js；
// 并且拼进页面的是新版 Ctrl + 软键盘去重逻辑。
func TestV1714IndexNoStoreAndTermIME(t *testing.T) {
	rec := httptest.NewRecorder()
	handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("主页应 200，实际 %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("主页 Cache-Control 应为 no-store，实际 %q", cc)
	}
	body := rec.Body.String()
	for _, want := range []string{"function termEatArm", "TERM_EAT_MS = 300", "'compositionend'", "function termImeCompEnd"} {
		if !strings.Contains(body, want) {
			t.Fatalf("主页里的 term.js 缺少 %q", want)
		}
	}
	if strings.Contains(body, "TERM_SWALLOW_MS") {
		t.Fatal("旧的 1.5 秒丢一次逻辑应已去掉")
	}
}
