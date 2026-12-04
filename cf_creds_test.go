package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- 多凭证：增删改名与校验 ----

func TestNamedCredCRUD(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp

	// 正常新增 token 凭证
	p1, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatalf("新增 token 凭证失败: %v", err)
	}
	if p1.ID == "" || p1.Name != "主站" || p1.Kind != "token" {
		t.Errorf("新增返回的凭证不对: %+v", p1)
	}
	// public() 只给掩码，不能含完整凭证值
	if strings.Contains(p1.Hint, "named-token-1234567890abcdef") {
		t.Errorf("掩码里出现了完整凭证值: %q", p1.Hint)
	}
	if p1.Hint == "" {
		t.Error("掩码不应为空")
	}

	// 正常新增 global 凭证
	p2, err := addNamedCred(&namedCred{Name: "博客", Kind: "global", Email: "a@example.com", Key: "global-key-1234567890abcdef"})
	if err != nil {
		t.Fatalf("新增 global 凭证失败: %v", err)
	}
	if p2.Kind != "global" {
		t.Errorf("global 凭证 kind 不对: %+v", p2)
	}

	// 名字去重
	if _, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "other-token-1234567890abcdef"}); err == nil {
		t.Error("同名凭证应该被拒绝")
	}
	// 名字为空
	if _, err := addNamedCred(&namedCred{Name: "  ", Kind: "token", Token: "other-token-1234567890abcdef"}); err == nil {
		t.Error("空名字应该被拒绝")
	}
	// Token 太短
	if _, err := addNamedCred(&namedCred{Name: "短", Kind: "token", Token: "short"}); err == nil {
		t.Error("不足 20 位的 Token 应该被拒绝")
	}
	// Global Key 太短 / 邮箱不对
	if _, err := addNamedCred(&namedCred{Name: "坏key", Kind: "global", Email: "a@example.com", Key: "short"}); err == nil {
		t.Error("不足 20 位的 Global Key 应该被拒绝")
	}
	if _, err := addNamedCred(&namedCred{Name: "坏邮箱", Kind: "global", Email: "not-an-email", Key: "global-key-1234567890abcdef"}); err == nil {
		t.Error("非法邮箱应该被拒绝")
	}
	// kind 非法
	if _, err := addNamedCred(&namedCred{Name: "坏kind", Kind: "weird", Token: "other-token-1234567890abcdef"}); err == nil {
		t.Error("非法 kind 应该被拒绝")
	}

	// 改名
	if err := renameNamedCred(p1.ID, "主站新"); err != nil {
		t.Fatalf("改名失败: %v", err)
	}
	if c := namedCredByID(p1.ID); c == nil || c.Name != "主站新" {
		t.Errorf("改名后名字不对: %+v", c)
	}
	// 改名撞名
	if err := renameNamedCred(p1.ID, "博客"); err == nil {
		t.Error("改名撞已有名字应该被拒绝")
	}
	// 改名空名字
	if err := renameNamedCred(p1.ID, ""); err == nil {
		t.Error("改名空名字应该被拒绝")
	}

	// 删掉不存在的
	if err := deleteNamedCred("deadbeefdeadbeef"); err == nil {
		t.Error("删除不存在的凭证应该报错")
	}
	// 正常删除
	if err := deleteNamedCred(p2.ID); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if c := namedCredByID(p2.ID); c != nil {
		t.Error("删除后按 id 应该找不到")
	}
	if got := loadCredStore(); len(got.Creds) != 1 {
		t.Errorf("删除后应剩 1 条，实际 %d 条", len(got.Creds))
	}

	// 落盘文件 0600
	st, err := os.Stat(lp.CFCredsFile)
	if err != nil {
		t.Fatalf("凭证文件不存在: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("凭证文件权限应为 0600，实际 %o", st.Mode().Perm())
	}
}

// ---- 解析优先级：显式 > 域名默认 > 全局 ----

func TestResolveRenewCredsPriority(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	const (
		globalTok = "global-token-1234567890abcdef"
		namedTok  = "named-token-1234567890abcdef"
		otherTok  = "other-token-1234567890abcdef"
	)

	// 什么都没有 → 报错
	if _, _, _, err := resolveRenewCreds("a.example.com", ""); err == nil {
		t.Error("没有任何凭证时应该报错")
	}

	// 只有全局 → 用全局
	if err := saveCFCreds(&cfCreds{Kind: "token", Token: globalTok}); err != nil {
		t.Fatal(err)
	}
	creds, name, id, err := resolveRenewCreds("a.example.com", "")
	if err != nil || creds == nil || creds.Token != globalTok || name != "全局凭证" || id != "" {
		t.Errorf("只有全局时应回落全局，实际 creds=%+v name=%q id=%q err=%v", creds, name, id, err)
	}

	// 加两个命名凭证
	p1, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: namedTok})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := addNamedCred(&namedCred{Name: "博客", Kind: "token", Token: otherTok})
	if err != nil {
		t.Fatal(err)
	}

	// 显式指定 → 用显式的（哪怕域名默认是另一个）
	if err := setDefaultCred("a.example.com", p1.ID); err != nil {
		t.Fatal(err)
	}
	creds, name, id, err = resolveRenewCreds("a.example.com", p2.ID)
	if err != nil || creds.Token != otherTok || name != "博客" || id != p2.ID {
		t.Errorf("显式指定应优先，实际 creds=%+v name=%q id=%q err=%v", creds, name, id, err)
	}
	// 不指定 → 用域名默认
	creds, name, id, err = resolveRenewCreds("a.example.com", "")
	if err != nil || creds.Token != namedTok || name != "主站" || id != p1.ID {
		t.Errorf("不指定时应用域名默认，实际 creds=%+v name=%q id=%q err=%v", creds, name, id, err)
	}
	// 没默认的域名 → 回落全局
	creds, name, id, err = resolveRenewCreds("b.example.com", "")
	if err != nil || creds.Token != globalTok || name != "全局凭证" {
		t.Errorf("没默认的域名应回落全局，实际 creds=%+v name=%q err=%v", creds, name, err)
	}
	// 显式指定不存在的 id → 报错
	if _, _, _, err := resolveRenewCreds("a.example.com", "deadbeefdeadbeef"); err == nil {
		t.Error("显式指定不存在的凭证应该报错")
	}
}

// ---- 删凭证清空指向它的域名默认 ----

func TestDeleteCredClearsDefault(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred("a.example.com", p.ID); err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred("b.example.com", p.ID); err != nil {
		t.Fatal(err)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Fatalf("默认没记上: %q", got)
	}
	if err := deleteNamedCred(p.ID); err != nil {
		t.Fatal(err)
	}
	if got := defaultCredID("a.example.com"); got != "" {
		t.Errorf("删凭证后 a.example.com 的默认应清空，实际 %q", got)
	}
	if got := defaultCredID("b.example.com"); got != "" {
		t.Errorf("删凭证后 b.example.com 的默认应清空，实际 %q", got)
	}
}

// ---- 续期用指定凭证（真走 acme.sh），并记为域名默认 ----

func TestRenewUsesNamedCredAndRemembersDefault(t *testing.T) {
	lp, _ := setupPanel(t)
	const (
		globalTok = "global-token-1234567890abcdef"
		namedTok  = "named-token-1234567890abcdef"
	)
	domain := "acme.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	if err := saveCFCreds(&cfCreds{Kind: "token", Token: globalTok}); err != nil {
		t.Fatal(err)
	}
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: namedTok})
	if err != nil {
		t.Fatal(err)
	}

	// 显式用命名凭证续期
	item, logs, credName, err := renewCert(domain, p.ID)
	if err != nil {
		t.Fatalf("续期失败: %v 日志: %s", err, logs)
	}
	if item == nil || item.Domain != domain {
		t.Errorf("续期后证书信息不对: %+v", item)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是新签发的那张")
	}
	// 续期日志写清凭证名字（只写名字）
	if !strings.Contains(logs, "使用凭证「主站」续期") {
		t.Errorf("续期日志应写清凭证名字，实际: %s", logs)
	}
	if strings.Contains(logs, namedTok) || strings.Contains(logs, globalTok) {
		t.Errorf("续期日志里出现了完整凭证值: %s", logs)
	}
	if credName != "主站" {
		t.Errorf("返回的凭证名应为「主站」，实际 %q", credName)
	}
	// 假 acme.sh 收到的环境变量应是命名凭证的 token，不是全局的
	envBlob, err := os.ReadFile(filepath.Join(home, "acme-env.log"))
	if err != nil {
		t.Fatalf("读不到 acme-env.log: %v", err)
	}
	if !strings.Contains(string(envBlob), "CF_Token="+namedTok) {
		t.Errorf("acme.sh 应收到命名凭证的 token，实际环境日志: %s", envBlob)
	}
	if strings.Contains(string(envBlob), globalTok) {
		t.Errorf("acme.sh 不应收到全局 token，实际环境日志: %s", envBlob)
	}
	// 续期成功后记为该域名默认
	if got := defaultCredID(domain); got != p.ID {
		t.Errorf("续期后域名默认应记为命名凭证，实际 %q", got)
	}
	// 下次不指定也走它
	creds, _, id, err := resolveRenewCreds(domain, "")
	if err != nil || creds.Token != namedTok || id != p.ID {
		t.Errorf("下次不指定时应用域名默认，实际 creds=%+v id=%q err=%v", creds, id, err)
	}
}

// ---- 续期不指定时回落全局 ----

func TestRenewFallsBackToGlobal(t *testing.T) {
	lp, _ := setupPanel(t)
	const globalTok = "global-token-1234567890abcdef"
	domain := "acme.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	if err := saveCFCreds(&cfCreds{Kind: "token", Token: globalTok}); err != nil {
		t.Fatal(err)
	}

	item, logs, credName, err := renewCert(domain, "")
	if err != nil {
		t.Fatalf("续期失败: %v 日志: %s", err, logs)
	}
	if item == nil {
		t.Fatal("续期后证书为空")
	}
	if credName != "全局凭证" {
		t.Errorf("回落全局时凭证名应为「全局凭证」，实际 %q", credName)
	}
	envBlob, err := os.ReadFile(filepath.Join(home, "acme-env.log"))
	if err != nil {
		t.Fatalf("读不到 acme-env.log: %v", err)
	}
	if !strings.Contains(string(envBlob), "CF_Token="+globalTok) {
		t.Errorf("acme.sh 应收到全局 token，实际环境日志: %s", envBlob)
	}
}

// ---- 续期显式选全局：用全局凭证，并清掉域名默认（换得回去） ----

func TestRenewExplicitGlobalClearsDefault(t *testing.T) {
	lp, _ := setupPanel(t)
	const (
		globalTok = "global-token-1234567890abcdef"
		namedTok  = "named-token-1234567890abcdef"
	)
	domain := "acme.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	if err := saveCFCreds(&cfCreds{Kind: "token", Token: globalTok}); err != nil {
		t.Fatal(err)
	}
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: namedTok})
	if err != nil {
		t.Fatal(err)
	}
	// 先把域名默认记成命名凭证（模拟用户之前选过它）
	if err := setDefaultCred(domain, p.ID); err != nil {
		t.Fatal(err)
	}
	// 显式选全局：解析应用全局凭证
	creds, credName, namedID, err := resolveRenewCreds(domain, "global")
	if err != nil || creds == nil || creds.Token != globalTok || credName != "全局凭证" || namedID != "global" {
		t.Fatalf("显式选全局应走全局凭证，实际 creds=%+v name=%q id=%q err=%v", creds, credName, namedID, err)
	}
	// 走一次完整续期：应用全局 token，成功后域名默认被清掉
	if _, _, _, err := renewCert(domain, "global"); err != nil {
		t.Fatalf("显式选全局续期失败: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是新签发的那张")
	}
	envBlob, err := os.ReadFile(filepath.Join(home, "acme-env.log"))
	if err != nil {
		t.Fatalf("读不到 acme-env.log: %v", err)
	}
	if strings.Contains(string(envBlob), namedTok) {
		t.Errorf("显式选全局时 acme.sh 不应收到命名凭证的 token，实际环境日志: %s", envBlob)
	}
	if got := defaultCredID(domain); got != "" {
		t.Errorf("显式选全局续期成功后，域名默认应被清掉（以后默认走全局），实际 %q", got)
	}
	// 下次不指定也走全局，不再回到旧的命名凭证
	creds, _, id, err := resolveRenewCreds(domain, "")
	if err != nil || creds == nil || creds.Token != globalTok || id != "" {
		t.Errorf("清掉默认后不指定时应走全局，实际 creds=%+v id=%q err=%v", creds, id, err)
	}
}

// ---- 凭证值不出现在任何返回与日志里 ----

func TestCredSecretNotLeaked(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	const secret = "named-token-1234567890abcdef"
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: secret})
	if err != nil {
		t.Fatal(err)
	}
	// public() 掩码
	if strings.Contains(p.Hint, secret) {
		t.Errorf("掩码含完整凭证值: %q", p.Hint)
	}
	// scrub：把凭证值从任意文本里脱敏
	scrubbed := scrubNamedCredSecrets("renew 失败：token=" + secret + " 结束")
	if strings.Contains(scrubbed, secret) {
		t.Errorf("scrub 后仍含完整凭证值: %q", scrubbed)
	}
	// safeErrText：错误信息里也不出现
	if got := safeErrText("acme 报错：CF_Token=" + secret); strings.Contains(got, secret) {
		t.Errorf("safeErrText 后仍含完整凭证值: %q", got)
	}
	// 前端列表（loadCredStore 的 public 形态）也不含
	for _, c := range loadCredStore().Creds {
		if strings.Contains(c.public().Hint, secret) {
			t.Errorf("列表掩码含完整凭证值: %q", c.public().Hint)
		}
	}
	// 但落盘文件里当然有完整值（0600 存着才能用）——这里只确认能读回来
	if c := namedCredByID(p.ID); c == nil || c.Token != secret {
		t.Errorf("按 id 取回的凭证值不对: %+v", c)
	}
}

// ---- 统一列表里的全局凭证行：改名 / 删除 / 设为全局 ----

func TestGlobalCredRow(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	// 没有全局凭证 → 没有全局行
	if row := globalCredRow(); row != nil {
		t.Errorf("没有全局凭证时不应有全局行，实际 %+v", row)
	}
	// 存一套全局凭证 → 有全局行，id 固定 global，名字默认“全局凭证”，掩码不含完整值
	const globalTok = "global-token-1234567890abcdef"
	if err := saveCFCreds(&cfCreds{Kind: "token", Token: globalTok}); err != nil {
		t.Fatal(err)
	}
	row := globalCredRow()
	if row == nil {
		t.Fatal("有全局凭证时应有全局行")
	}
	if row.ID != "global" || row.Name != "全局凭证" || row.Kind != "token" || !row.Global {
		t.Errorf("全局行不对: %+v", row)
	}
	if strings.Contains(row.Hint, globalTok) {
		t.Errorf("全局行掩码含完整凭证值: %q", row.Hint)
	}
	if row.Hint == "" {
		t.Error("全局行掩码不应为空")
	}
	// 改显示名 → 行里跟着变
	if err := setGlobalCredName("主号"); err != nil {
		t.Fatalf("改全局显示名失败: %v", err)
	}
	if row := globalCredRow(); row == nil || row.Name != "主号" {
		t.Errorf("改名后全局行名字不对: %+v", row)
	}
	// 删全局 → 行消失，token 文件也没了，续期再也取不到全局
	if err := deleteGlobalCred(); err != nil {
		t.Fatalf("删全局凭证失败: %v", err)
	}
	if row := globalCredRow(); row != nil {
		t.Errorf("删全局后不应有全局行，实际 %+v", row)
	}
	if pathExists(lp.CFTokenFile) {
		t.Error("删全局后 token 文件应该被清掉")
	}
	if _, _, _, err := resolveRenewCreds("a.example.com", ""); err == nil {
		t.Error("删全局且无命名凭证时续期应该报错")
	}
	// 删后显示名重置回默认
	if got := loadCredStore().globalDisplayName(); got != "全局凭证" {
		t.Errorf("删全局后显示名应重置回默认，实际 %q", got)
	}
}

func TestSaveGlobalCred(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	// 存进全局槽位 + 显示名
	if err := saveGlobalCred(&cfCreds{Kind: "token", Token: "global-token-1234567890abcdef"}, "主号"); err != nil {
		t.Fatalf("存全局凭证失败: %v", err)
	}
	if c := loadCFCreds(); c == nil || c.Token != "global-token-1234567890abcdef" {
		t.Errorf("全局槽位里读回的凭证不对: %+v", c)
	}
	if row := globalCredRow(); row == nil || row.Name != "主号" {
		t.Errorf("存全局后行名字不对: %+v", row)
	}
	// 名字撞已有命名凭证 → 拒绝
	if _, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	if err := saveGlobalCred(&cfCreds{Kind: "token", Token: "other-token-1234567890abcdef"}, "主站"); err == nil {
		t.Error("全局显示名撞已有命名凭证应该被拒绝")
	}
	// 反过来：新增命名凭证撞全局显示名 → 拒绝
	if _, err := addNamedCred(&namedCred{Name: "主号", Kind: "token", Token: "third-token-1234567890abcdef"}); err == nil {
		t.Error("命名凭证撞全局显示名应该被拒绝")
	}
	// 改名撞全局显示名 → 拒绝
	if err := renameNamedCred(loadCredStore().Creds[0].ID, "主号"); err == nil {
		t.Error("命名凭证改名撞全局显示名应该被拒绝")
	}
	// 改全局显示名撞命名凭证 → 拒绝
	if err := setGlobalCredName("主站"); err == nil {
		t.Error("全局显示名撞命名凭证应该被拒绝")
	}
	// 全局凭证文件 0600
	st, err := os.Stat(lp.CFTokenFile)
	if err != nil {
		t.Fatalf("全局 token 文件不存在: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("全局 token 文件权限应为 0600，实际 %o", st.Mode().Perm())
	}
}
