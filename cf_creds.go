package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
)

// 多凭证管理：凭证设置里可以添加多个 Cloudflare 凭证，每个自定义名字；
// 点某张证书的“续期”时弹出窗口选一个，选后记为该域名的默认凭证，以后该域名
// 续期默认就用它。全局凭证（/etc/sing-box/token 或 cf-global.json）保留不动，
// 作为兜底；命名凭证列表为空且全局凭证存在时，续期/申请仍用全局那套。
//
// 落盘文件 /etc/sing-box/cf-creds.json（0600，属主 root），结构：
//   {"creds": [{"id","name","kind","token"/"email"+"key"}], "defaults": {"域名": "凭证id"}}
// 前端只拿得到 id、名字、kind 与掩码，完整凭证值绝不回传。

var credStoreMu sync.Mutex

// namedCred 是一条已存的命名凭证。Token/Key 不打到 JSON 返回里（见 public()）。
type namedCred struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"` // token / global
	Token string `json:"token,omitempty"`
	Email string `json:"email,omitempty"`
	Key   string `json:"key,omitempty"`
}

// namedCredPublic 是给前端看的凭证条目：只有 id、名字、kind 与掩码，没有凭证值。
// Global 为 true 时是全局凭证行（id 固定为 "global"，凭证值存在 token / cf-global.json 里）。
type namedCredPublic struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Hint   string `json:"hint"`
	Global bool   `json:"global,omitempty"`
}

type credStore struct {
	Creds      []namedCred       `json:"creds"`
	Defaults   map[string]string `json:"defaults"`              // 域名 -> 凭证 id
	GlobalName string            `json:"global_name,omitempty"` // 全局凭证的显示名字，空时默认“全局凭证”
}

// globalDisplayName 取全局凭证的显示名字。
func (s *credStore) globalDisplayName() string {
	if s == nil || strings.TrimSpace(s.GlobalName) == "" {
		return "全局凭证"
	}
	return strings.TrimSpace(s.GlobalName)
}

// public 只返回掩码，不含凭证值。
func (c *namedCred) public() namedCredPublic {
	return namedCredPublic{ID: c.ID, Name: c.Name, Kind: c.Kind, Hint: c.toCF().masked()}
}

// toCF 转成 cfCreds（建环境变量 / 调 Cloudflare API 用）。
func (c *namedCred) toCF() *cfCreds {
	if c == nil {
		return nil
	}
	return &cfCreds{Kind: c.Kind, Token: c.Token, Email: c.Email, Key: c.Key}
}

// loadCredStore 读出凭证列表；文件不存在或损坏返回空表（不报错，调用方按“没有”处理）。
func loadCredStore() *credStore {
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	return loadCredStoreLocked()
}

func loadCredStoreLocked() *credStore {
	s := &credStore{Defaults: map[string]string{}}
	lp := panelPaths()
	if lp.CFCredsFile == "" {
		return s
	}
	blob, err := os.ReadFile(lp.CFCredsFile)
	if err != nil {
		return s
	}
	var raw struct {
		Creds      []namedCred       `json:"creds"`
		Defaults   map[string]string `json:"defaults"`
		GlobalName string            `json:"global_name,omitempty"`
	}
	if json.Unmarshal(blob, &raw) != nil {
		return s
	}
	s.Creds = raw.Creds
	s.GlobalName = raw.GlobalName
	if raw.Defaults != nil {
		s.Defaults = raw.Defaults
	}
	return s
}

func saveCredStore(s *credStore) error {
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	return saveCredStoreLocked(s)
}

func saveCredStoreLocked(s *credStore) error {
	lp := panelPaths()
	if lp.CFCredsFile == "" {
		return fmt.Errorf("凭证文件路径未配置")
	}
	if s.Defaults == nil {
		s.Defaults = map[string]string{}
	}
	blob, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(lp.CFCredsFile, append(blob, '\n'), 0600)
}

// newCredID 生成一个随机凭证 id（16 位 hex），不可改。
func newCredID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("c%d", os.Getpid())
	}
	return hex.EncodeToString(b[:])
}

// validateNamedCred 校验一条命名凭证：名字非空、kind 合法、凭证值格式与现有校验一致。
func validateNamedCred(c *namedCred) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return fmt.Errorf("凭证名字不能为空")
	}
	switch c.Kind {
	case "token":
		if len(strings.TrimSpace(c.Token)) < 20 {
			return fmt.Errorf("Token 太短，看着不像 Cloudflare API Token")
		}
	case "global":
		if !strings.Contains(strings.TrimSpace(c.Email), "@") || len(strings.TrimSpace(c.Key)) < 20 {
			return fmt.Errorf("邮箱或 Global API Key 格式不对")
		}
	default:
		return fmt.Errorf("未知的凭证类型")
	}
	return nil
}

// namedCredByID 按 id 取一条命名凭证；不存在返回 nil。
func namedCredByID(id string) *namedCred {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	for _, c := range loadCredStore().Creds {
		if c.ID == id {
			cp := c
			return &cp
		}
	}
	return nil
}

// addNamedCred 新增一条命名凭证（名字去重）。返回新凭证的公开信息。
func addNamedCred(c *namedCred) (*namedCredPublic, error) {
	if err := validateNamedCred(c); err != nil {
		return nil, err
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	for _, e := range s.Creds {
		if e.Name == c.Name {
			return nil, fmt.Errorf("已经有一个同名凭证：%s", c.Name)
		}
	}
	if c.Name == s.globalDisplayName() {
		return nil, fmt.Errorf("已经有一个同名凭证：%s", c.Name)
	}
	c.ID = newCredID()
	s.Creds = append(s.Creds, *c)
	if err := saveCredStoreLocked(s); err != nil {
		return nil, err
	}
	p := c.public()
	return &p, nil
}

// renameNamedCred 只改名字（不碰凭证值）。名字去重、非空。
func renameNamedCred(id, newName string) error {
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return fmt.Errorf("凭证名字不能为空")
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	var target *namedCred
	for i := range s.Creds {
		if s.Creds[i].ID == id {
			target = &s.Creds[i]
		} else if s.Creds[i].Name == newName {
			return fmt.Errorf("已经有一个同名凭证：%s", newName)
		}
	}
	if newName == s.globalDisplayName() {
		return fmt.Errorf("已经有一个同名凭证：%s", newName)
	}
	if target == nil {
		return fmt.Errorf("凭证不存在（可能已被删除）")
	}
	target.Name = newName
	return saveCredStoreLocked(s)
}

// deleteNamedCred 删除一条命名凭证；有域名默认指向它时，把这些默认清空（改回用全局兜底）。
func deleteNamedCred(id string) error {
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	kept := s.Creds[:0]
	found := false
	for _, c := range s.Creds {
		if c.ID == id {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return fmt.Errorf("凭证不存在（可能已被删除）")
	}
	s.Creds = kept
	for domain, did := range s.Defaults {
		if did == id {
			delete(s.Defaults, domain)
		}
	}
	return saveCredStoreLocked(s)
}

// globalCredRow 把全局凭证（token / cf-global.json 那套）包成列表里的一行。
// 没有全局凭证时返回 nil。id 固定为 "global"，名字是显示名（默认“全局凭证”）。
func globalCredRow() *namedCredPublic {
	g := loadCFCreds()
	if g == nil {
		return nil
	}
	return &namedCredPublic{
		ID:     "global",
		Name:   loadCredStore().globalDisplayName(),
		Kind:   g.Kind,
		Hint:   g.masked(),
		Global: true,
	}
}

// setGlobalCredName 只改全局凭证的显示名字（不碰凭证值）。名字不可为空、
// 不可与已有命名凭证重名。
func setGlobalCredName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("凭证名字不能为空")
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	for _, c := range s.Creds {
		if c.Name == name {
			return fmt.Errorf("已经有一个同名凭证：%s", name)
		}
	}
	s.GlobalName = name
	return saveCredStoreLocked(s)
}

// deleteGlobalCred 删除全局凭证（token 与 cf-global.json 两个文件都清掉）
// 并把显示名字重置回默认。域名默认里 "" 本来就是“用全局”的隐含值，
// 删全局后这些域名续期时会直接报“先填好 Cloudflare 凭证”，不用特意清空。
func deleteGlobalCred() error {
	clearCFCreds()
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	s.GlobalName = ""
	return saveCredStoreLocked(s)
}

// saveGlobalCred 把一套凭证存进全局槽位（token / cf-global.json，脚本共用），
// 并记下显示名字。名字为空时用默认“全局凭证”。
func saveGlobalCred(c *cfCreds, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "全局凭证"
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	for _, e := range s.Creds {
		if e.Name == name {
			return fmt.Errorf("已经有一个同名凭证：%s", name)
		}
	}
	if err := saveCFCreds(c); err != nil {
		return err
	}
	s.GlobalName = name
	return saveCredStoreLocked(s)
}

// defaultCredID 取某域名的默认凭证 id；没有返回 ""。
func defaultCredID(domain string) string {
	return loadCredStore().Defaults[strings.TrimSpace(domain)]
}

// setDefaultCred 把某域名的默认凭证记成 id（空表示清除，改回用全局兜底）。
func setDefaultCred(domain, id string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("域名为空")
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	if id != "" {
		found := false
		for _, c := range s.Creds {
			if c.ID == id {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("凭证不存在（可能已被删除）")
		}
	}
	if s.Defaults == nil {
		s.Defaults = map[string]string{}
	}
	if id == "" {
		delete(s.Defaults, domain)
	} else {
		s.Defaults[domain] = id
	}
	return saveCredStoreLocked(s)
}

// resolveRenewCreds 决定续期/申请时用哪套凭证，优先级：
// 显式指定的 credID > 该域名的默认凭证 > 全局凭证；都没有返回错误。
// credID == "global" 表示调用方显式选了全局凭证（续期弹窗里全局选项的 value）：
// 用全局凭证，并返回 namedID "global"，调用方凭此清掉该域名的默认凭证，
// 否则下次不指定时又会回到旧的域名默认，等于换不回去。
// 返回可用的 *cfCreds、用于日志的凭证名字、以及命名凭证的 id（全局凭证时为 ""，
// 显式选全局时为 "global"）。
func resolveRenewCreds(domain, credID string) (*cfCreds, string, string, error) {
	domain = strings.TrimSpace(domain)
	credID = strings.TrimSpace(credID)
	if credID == "global" {
		if c := loadCFCreds(); c != nil {
			return c, "全局凭证", "global", nil
		}
		return nil, "", "", fmt.Errorf("先填好 Cloudflare 凭证")
	}
	if credID != "" {
		if c := namedCredByID(credID); c != nil {
			return c.toCF(), c.Name, c.ID, nil
		}
		return nil, "", "", fmt.Errorf("凭证不存在（可能已被删除）")
	}
	if did := defaultCredID(domain); did != "" {
		if c := namedCredByID(did); c != nil {
			return c.toCF(), c.Name, c.ID, nil
		}
		// 默认指向的凭证没了（理论上删凭证时会清空默认），回落到全局
	}
	if c := loadCFCreds(); c != nil {
		return c, "全局凭证", "", nil
	}
	return nil, "", "", fmt.Errorf("先填好 Cloudflare 凭证")
}

// withNamedCred 在 fn 执行期间临时使用指定的已存凭证（不删 acme.sh 的保存，
// 因为是持久凭证，与一次性凭证的 scrub 行为不同）。
func withNamedCred(creds *cfCreds, fn func() error) error {
	if creds == nil {
		return fn()
	}
	cfTempMu.Lock()
	defer cfTempMu.Unlock()
	cfTempRW.Lock()
	cfTemp = creds
	cfTempRW.Unlock()
	defer func() {
		cfTempRW.Lock()
		cfTemp = nil
		cfTempRW.Unlock()
	}()
	return fn()
}

// scrubNamedCredSecrets 把所有已存命名凭证的凭证值从字符串里替换成 ***（防进日志/返回）。
func scrubNamedCredSecrets(s string) string {
	if s == "" {
		return s
	}
	for _, c := range loadCredStore().Creds {
		if c.Token != "" {
			s = strings.ReplaceAll(s, c.Token, "***")
		}
		if c.Key != "" {
			s = strings.ReplaceAll(s, c.Key, "***")
		}
	}
	return s
}
