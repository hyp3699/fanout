package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// 证书管理：与 sing-box-08.sh 同一套目录（/root/cert/<域名>/fullchain.pem + privkey.pem），
// 申请走 acme.sh --dns dns_cf（Cloudflare DNS-01，不用占 80 端口），
// 也可以直接调 Cloudflare 申请 15 年 Origin CA 证书。

// certItem 是界面上的一个证书。
type certItem struct {
	Domain    string   `json:"domain"`
	Dir       string   `json:"dir"`
	CertPath  string   `json:"cert_path"`
	KeyPath   string   `json:"key_path"`
	NotAfter  string   `json:"not_after"` // yyyy-mm-dd hh:mm
	Days      int      `json:"days"`      // 还剩多少天
	SelfSign  bool     `json:"self_signed"`
	DNSNames  []string `json:"dns_names"`
	Issuer    string   `json:"issuer"`
	IssuerOrg string   `json:"issuer_org,omitempty"` // 签发者的 Organization（如 Let's Encrypt）
	KeyEC     bool     `json:"key_ec,omitempty"`     // 叶子证书是不是 ECDSA 密钥（acme.sh 的 _ecc 配置对应它）
	UsedBy    []string `json:"used_by"`              // 哪些入站 / Nginx 站点在用
	HasKey    bool     `json:"has_key"`
	Renewable bool     `json:"renewable"`  // 能不能一键续期
	RenewTip  string   `json:"renew_tip"`  // 不能续期时的原因
	AutoRenew string   `json:"auto_renew"` // 自动续期状态："on" | "off" | "na"
}

// ensureSelfSignedCert 保证 /etc/sing-box/cert.pem 与 private.key 在。
// 脚本安装时已经生成过；没有就现造一张（10 年自签，SAN 带公网 IP），
// 免得网页建的 Hysteria2 / TUIC 因为没有证书直接失败。
// ensureSelfSignedCertForDomain 给指定域名拿一张自签证书：该域名已有
// 自签证书就直接复用，没有就新生成一张（10 年，CN/SAN 就是该域名，
// 与「申请证书」里自签模式同款校验：泛域名与已有 CA 证书的域名都会报错）。
// domain 为空时回退到共享自签证书。
func ensureSelfSignedCertForDomain(domain string) (string, string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ensureSelfSignedCert()
	}
	c, k := certPathsFor(domain)
	if info := readCertInfo(c); info != nil && info.selfSigned && pathExists(k) {
		return c, k, nil
	}
	item, _, err := issueSelfSignedCert(certIssueSpec{Domain: domain})
	if err != nil {
		return "", "", err
	}
	return item.CertPath, item.KeyPath, nil
}

func ensureSelfSignedCert() (string, string, error) {
	lp := panelPaths()
	if pathExists(lp.SelfCert) && pathExists(lp.SelfKey) {
		return lp.SelfCert, lp.SelfKey, nil
	}
	certPEM, keyPEM, err := generateSelfSignedPEM()
	if err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(lp.SelfCert, certPEM, 0644); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(lp.SelfKey, keyPEM, 0600); err != nil {
		return "", "", err
	}
	return lp.SelfCert, lp.SelfKey, nil
}

// generateSelfSignedPEM 造一张 10 年自签证书（EC P-256，SAN 带公网 IP）。
func generateSelfSignedPEM() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sing-box"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "www.bing.com"},
	}
	if ip := hostPublicIP(); ip != "" {
		if parsed := net.ParseIP(ip); parsed != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, parsed)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// listCerts 列出所有证书目录里的证书，并标出被谁用着。
// 自动续期状态在开头算一次 acme.sh 定时任务（每张证书都算一次太贵）。
func listCerts() []certItem {
	lp := panelPaths()
	cronInstalled := acmeCronInstalled()
	seen := map[string]bool{}
	var out []certItem
	for _, base := range lp.CertDirs {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			domain := e.Name()
			if !validDomain(strings.TrimPrefix(domain, "*.")) && !validDomain(domain) && net.ParseIP(domain) == nil {
				continue
			}
			dir := filepath.Join(base, domain)
			certPath := filepath.Join(dir, "fullchain.pem")
			keyPath := filepath.Join(dir, "privkey.pem")
			if !pathExists(certPath) {
				continue
			}
			item := certItem{
				Domain:   domain,
				Dir:      dir,
				CertPath: certPath,
				KeyPath:  keyPath,
				HasKey:   pathExists(keyPath),
			}
			if info := readCertInfo(certPath); info != nil {
				item.NotAfter = info.notAfter.Format("2006-01-02 15:04")
				item.Days = int(time.Until(info.notAfter).Hours() / 24)
				item.SelfSign = info.selfSigned
				item.DNSNames = info.dnsNames
				item.Issuer = info.issuer
				item.IssuerOrg = info.issuerOrg
				item.KeyEC = info.keyEC
			}
			kind, tip := certIssueKind(item)
			if kind == "unknown" {
				item.Renewable = false
				item.RenewTip = tip
			} else {
				item.Renewable = true
			}
			item.AutoRenew = certAutoRenew(kind, cronInstalled)
			item.UsedBy = certUsedBy(domain, certPath)
			key := base + "/" + domain
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

type certDetails struct {
	notAfter   time.Time
	selfSigned bool
	dnsNames   []string
	issuer     string
	issuerOrg  string
	keyEC      bool
}

// readCertInfo 解析 PEM 证书。读不出来返回 nil（界面显示读取失败）。
func readCertInfo(path string) *certDetails {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(blob)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return &certDetails{
		notAfter:   cert.NotAfter,
		selfSigned: cert.RawIssuer != nil && string(cert.RawIssuer) == string(cert.RawSubject),
		dnsNames:   cert.DNSNames,
		issuer:     cert.Issuer.CommonName,
		issuerOrg:  firstOrg(cert.Issuer.Organization),
		keyEC:      cert.PublicKeyAlgorithm == x509.ECDSA,
	}
}

// firstOrg 取 Organization 列表的第一个（没有返回 ""）。
func firstOrg(orgs []string) string {
	if len(orgs) == 0 {
		return ""
	}
	return orgs[0]
}

// certUsedBy 扫 sing-box 配置与 Nginx 配置，找出引用这个证书文件的地方。
func certUsedBy(domain, certPath string) []string {
	lp := panelPaths()
	needle := "/" + domain + "/"
	var out []string

	writeMeta := func(dir, label string, files []string) {
		for _, f := range files {
			blob, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			text := string(blob)
			if !strings.Contains(text, needle) && !strings.Contains(text, certPath) {
				continue
			}
			out = append(out, label+filepath.Base(f))
		}
	}

	if entries, err := os.ReadDir(lp.ConfDir); err == nil {
		var files []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				files = append(files, filepath.Join(lp.ConfDir, e.Name()))
			}
		}
		writeMeta(lp.ConfDir, "入站 ", files)
	}
	if entries, err := os.ReadDir(lp.NginxConfDir); err == nil {
		var files []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				files = append(files, filepath.Join(lp.NginxConfDir, e.Name()))
			}
		}
		if list, err := os.ReadDir(lp.NginxUserDir); err == nil {
			for _, e := range list {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
					files = append(files, filepath.Join(lp.NginxUserDir, e.Name()))
				}
			}
		}
		writeMeta(lp.NginxConfDir, "Nginx ", files)
	}
	return out
}

// acmeCronExtraDirs 是除 root crontab 外还要扫的 cron 目录（acme.sh 的
// --cron 任务可能装在这里）。做成变量是为了单测能指向临时目录。
var acmeCronExtraDirs = []string{"/etc/cron.d", "/var/spool/cron/crontabs"}

// acmeCronInstalled 检查系统里有没有 acme.sh 的定时续期任务：
// root 的 crontab（crontab -l）里同时出现 "acme.sh" 与 "--cron"，
// 或 /etc/cron.d/*、/var/spool/cron/crontabs/* 里有这样的行。
// crontab 命令不存在 / 没有 crontab 时返回 false。
func acmeCronInstalled() bool {
	if out, err := adminExec("crontab", "-l"); err == nil {
		if strings.Contains(out, "acme.sh") && strings.Contains(out, "--cron") {
			return true
		}
	}
	for _, dir := range acmeCronExtraDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			blob, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if strings.Contains(string(blob), "acme.sh") && strings.Contains(string(blob), "--cron") {
				return true
			}
		}
	}
	return false
}

// certAutoRenew 按签发方式与系统里有没有 acme.sh 定时任务，判定一张证书的
// 自动续期状态：acme + 有 cron → "on"；acme + 无 cron → "off"；
// 自签与 Origin CA 不适用 → "na"（绝不是已开启）；无法判断签发方式 → "off"。
func certAutoRenew(kind string, cronInstalled bool) string {
	switch kind {
	case "acme":
		if cronInstalled {
			return "on"
		}
		return "off"
	case "self", "origin_ca":
		return "na"
	default:
		return "off"
	}
}

// certByDomain 找一个证书。
func certByDomain(domain string) *certItem {
	for _, c := range listCerts() {
		if c.Domain == domain {
			item := c
			return &item
		}
	}
	return nil
}

// ---- 续期 ----

// certIssueKind 判断一张证书的签发方式：acme（Let's Encrypt）/ origin_ca / self / unknown。
// 自签：签发者 == 主题；Origin CA：签发者含 CloudFlare Origin；
// acme：acme.sh 的域名配置目录存在，或签发者是 Let's Encrypt。
func certIssueKind(item certItem) (kind, tip string) {
	if item.SelfSign {
		return "self", ""
	}
	if strings.Contains(strings.ToLower(item.Issuer), "cloudflare origin") {
		return "origin_ca", ""
	}
	if acmeKnowsDomain(item.Domain) || isLetsEncryptIssuer(item.Issuer, item.IssuerOrg) {
		return "acme", ""
	}
	return "unknown", "无法判断签发方式（不是自签、Origin CA，也不在 acme.sh 里）"
}

// acmeHomeFromPath 由 acme.sh 二进制路径推它的家目录。
// acme.sh 永远装在 <家目录>/.acme.sh/acme.sh，所以家目录就是二进制上两级；
// 路径不符合这个布局时退回 homeDir()（$HOME，空时 /root）。
func acmeHomeFromPath(acmePath string) string {
	dir := filepath.Dir(acmePath)
	if filepath.Base(dir) == ".acme.sh" {
		return filepath.Dir(dir)
	}
	return homeDir()
}

// acmeCandidates 是找 acme.sh 的候选路径（按优先级）：$HOME 下的、/root 下的、PATH 里的。
// 面板跑在 root 下，acme.sh 正常在 /root/.acme.sh；但面板进程的 $HOME 一旦指错地方，
// 只认 $HOME 就会找不到真正的 acme.sh（还会现装一个全新的、里面没有任何已签发域名），
// 所以多留 /root 这条候选兜底。
func acmeCandidates() []string {
	cands := []string{panelPaths().AcmeSh, "/root/.acme.sh/acme.sh"}
	if p, err := exec.LookPath("acme.sh"); err == nil && p != "" {
		cands = append(cands, p)
	}
	return cands
}

// findAcmeShIn 在候选里找第一个存在的 acme.sh，返回路径与家目录；都没找到返回空。
func findAcmeShIn(cands []string) (path, home string) {
	for _, p := range cands {
		if p == "" || !pathExists(p) {
			continue
		}
		return p, acmeHomeFromPath(p)
	}
	return "", ""
}

// locateAcmeSh 用默认候选找 acme.sh（只找，不安装）。
func locateAcmeSh() (path, home string) {
	return findAcmeShIn(acmeCandidates())
}

// resolveAcmeHome 返回 acme.sh 家目录：优先从找到的 acme.sh 二进制推；
// 找不到二进制时，用 panelPaths 里配的 acme.sh 路径推（生产是 $HOME，
// 单测是临时目录），不要直接用 homeDir()。
func resolveAcmeHome() string {
	if _, home := locateAcmeSh(); home != "" {
		return home
	}
	return acmeHomeFromPath(panelPaths().AcmeSh)
}

// acmeCertDir 找 acme.sh 里这个域名的配置目录。家目录 home 由调用方从实际的
// acme.sh 二进制路径推出来，不要在这里再按 $HOME 猜。
// ECC 证书的目录名带 _ecc 后缀（如 example.com_ecc），RSA 的不带；
// 任一存在即算认识，返回目录与是不是 ECC。
func acmeCertDir(home, domain string) (dir string, ecc bool, ok bool) {
	if strings.TrimSpace(home) == "" {
		home = homeDir()
	}
	base := filepath.Join(home, ".acme.sh")
	if d := filepath.Join(base, domain+"_ecc"); pathExists(d) {
		return d, true, true
	}
	if d := filepath.Join(base, domain); pathExists(d) {
		return d, false, true
	}
	return "", false, false
}

// acmeKnowsDomain 检查 acme.sh 有没有这个域名的配置目录（RSA 或 _ecc 都算）。
func acmeKnowsDomain(domain string) bool {
	_, _, ok := acmeCertDir(resolveAcmeHome(), domain)
	return ok
}

// leIntermediateRe 是 Let's Encrypt 中间证书的通用形式：R/E/YE + 数字。
// 中间证书会换代（R3、R10、E5、YE1、YE2……），不要再硬编码名单。
var leIntermediateRe = regexp.MustCompile(`^(?i)(R|E|YE)[0-9]+$`)

// isLetsEncryptIssuer 签发者是不是 Let's Encrypt。
// 判据（任一命中即算）：签发者 Organization 含 "Let's Encrypt"；
// 签发者 CN 含 "Let's Encrypt"；CN 是 LE 中间证书名（R/E/YE + 数字）。
func isLetsEncryptIssuer(cn, org string) bool {
	if strings.Contains(strings.ToLower(org), "let's encrypt") {
		return true
	}
	low := strings.ToLower(cn)
	if strings.Contains(low, "let's encrypt") {
		return true
	}
	return leIntermediateRe.MatchString(strings.TrimSpace(cn))
}

// generateSelfSignedForDomain 给指定域名造一张 10 年自签证书（EC P-256）。
func generateSelfSignedForDomain(domain string) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(domain); ip != nil {
		tpl.IPAddresses = append(tpl.IPAddresses, ip)
	} else {
		tpl.DNSNames = []string{domain}
		if strings.HasPrefix(domain, "*.") {
			tpl.DNSNames = append(tpl.DNSNames, strings.TrimPrefix(domain, "*."))
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// renewSelfSignedCert 重新生成一张自签证书写进原目录。
func renewSelfSignedCert(item *certItem) error {
	certPEM, keyPEM, err := generateSelfSignedForDomain(item.Domain)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(item.CertPath, certPEM, 0644); err != nil {
		return err
	}
	if err := writeFileAtomic(item.KeyPath, keyPEM, 0600); err != nil {
		return err
	}
	return nil
}

// renewOriginCACert 重新签发一张 Origin CA 证书。重签失败时旧文件不动。
// creds 是 renewCert 事先定好的命名凭证（显式指定或域名默认）；
// 没有凭证就报错，不读任何全局凭证。
func renewOriginCACert(item *certItem, creds *cfCreds) error {
	if creds == nil {
		return fmt.Errorf("先选一个凭证")
	}
	certPEM, keyPEM, err := cfOriginCA(creds, item.Domain)
	if err != nil {
		return fmt.Errorf("Cloudflare Origin CA 重签失败: %w", err)
	}
	if err := writeFileAtomic(item.CertPath, []byte(certPEM), 0644); err != nil {
		return err
	}
	if err := writeFileAtomic(item.KeyPath, []byte(keyPEM), 0600); err != nil {
		return err
	}
	return nil
}

// renewAcmeCert 用 acme.sh 立即续期（--renew --force），再 --installcert 装回原目录。
// creds/credName 是 renewCert 事先定好的凭证（显式指定 > 域名默认），
// 日志里写清用的凭证名字（只写名字，不写凭证值）。
func renewAcmeCert(item *certItem, log *strings.Builder, creds *cfCreds, credName string) error {
	var env []string
	isIP := net.ParseIP(item.Domain) != nil
	if !isIP {
		if creds == nil {
			return fmt.Errorf("先选一个凭证")
		}
		log.WriteString("使用凭证「" + credName + "」续期\n")
		if creds.Kind == "token" {
			env = append(env, "CF_Token="+creds.Token)
		} else {
			env = append(env, "CF_Email="+creds.Email, "CF_Key="+creds.Key)
		}
	}
	acmeScrubMu.Lock()
	defer acmeScrubMu.Unlock()
	acme, err := ensureAcmeSh(log)
	if err != nil {
		return err
	}
	// 家目录从实际的 acme.sh 二进制路径推出来，不要再只依赖 $HOME：
	// 面板进程的 $HOME 一旦指错地方，_ecc 目录就找不到了，--ecc 漏带，
	// acme.sh 就会去 <域名>/（RSA 目录）找配置、报 "is not an issued domain"。
	acmeHome := acmeHomeFromPath(acme)
	// ECC 证书在 acme.sh 里的配置目录是 <域名>_ecc，--renew/--installcert 都要加 --ecc
	// 才会去那个目录找配置；不加会去 <域名>/（RSA 目录）找，找不到就失败。
	// 以 acme.sh 配置目录的后缀为准；没有配置目录时以证书密钥类型为准。
	_, ecc, ok := acmeCertDir(acmeHome, item.Domain)
	if !ok {
		ecc = item.KeyEC
	}
	args := []string{"--renew", "-d", item.Domain, "--force"}
	if ecc {
		args = append(args, "--ecc")
	}
	if !isIP {
		args = append(args, "--dns", "dns_cf")
	}
	// 给 acme.sh 显式传 HOME：它按 $HOME 找自己的配置目录，面板进程的 $HOME
	// 指错时不传就还是错。runWithTimeout 里后面的同名环境变量会覆盖前面的。
	acmeEnv := append(append([]string{}, env...), "HOME="+acmeHome)
	// 把实际跑的命令记进日志（只含域名与参数，凭证在环境变量里、不进日志），
	// 以后续期失败能一眼看出 --ecc 带没带、--dns 带没带。
	log.WriteString("acme.sh " + scrubNamedCredSecrets(acme+" "+strings.Join(args, " ")) + "\n")
	out, err := runWithTimeout(acmeEnv, 300*time.Second, acme, args...)
	log.WriteString(trimOut(out))
	if err != nil {
		return fmt.Errorf("acme.sh 续期失败: %s", tailLines(trimOut(out), 5))
	}
	installArgs := []string{"--installcert", "-d", item.Domain}
	if ecc {
		installArgs = append(installArgs, "--ecc")
	}
	installArgs = append(installArgs,
		"--key-file", item.KeyPath,
		"--fullchain-file", item.CertPath,
		"--reloadcmd", "systemctl reload nginx >/dev/null 2>&1 || rc-service nginx reload >/dev/null 2>&1; systemctl reload sing-box >/dev/null 2>&1 || rc-service sing-box reload >/dev/null 2>&1; true")
	log.WriteString("acme.sh " + scrubNamedCredSecrets(acme+" "+strings.Join(installArgs, " ")) + "\n")
	out, err = runWithTimeout(acmeEnv, 120*time.Second, acme, installArgs...)
	log.WriteString(trimOut(out))
	if err != nil {
		return fmt.Errorf("证书安装失败")
	}
	return nil
}

// reloadCertServices 重载 nginx 与 sing-box，让新证书生效。两个都试，返回合并的错误。
func reloadCertServices() error {
	var errs []string
	if err := nginxApply(); err != nil {
		errs = append(errs, "nginx: "+err.Error())
	}
	if initSys := detectService(singbox.Service); initSys != "" {
		if err := reloadSingboxService(singbox.Service, initSys); err != nil {
			errs = append(errs, "sing-box: "+err.Error())
		}
	} else {
		log.Printf("本机没有 sing-box 服务；证书已更新，重启 fanout 后生效")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "；"))
	}
	return nil
}

// renewCert 立即续期一张证书。acme.sh 的走 --renew --force 再 --installcert；
// Origin CA 重新签发；自签重新生成。成功后重载 nginx 与 sing-box。
// 重载失败只记在日志里警告，不算续期失败（证书文件已经更新）。
// credID 是调用方选中的命名凭证 id（可空）：显式指定 > 该域名默认。
// 用命名凭证续期成功后，把它记为该域名的默认凭证。
// 返回值里 credName 是本次续期用的凭证名字（自签时为空），供 handler 记 oplog。
func renewCert(domain, credID string) (*certItem, string, string, error) {
	return renewCertWith(domain, credID, nil)
}

// renewCertWith 同 renewCert；once 非空时用它（主面板操作子机时按请求带来的
// 凭证），不记默认、用完删掉 acme.sh 的保存，子机上不留凭证。
func renewCertWith(domain, credID string, once *cfCreds) (*certItem, string, string, error) {
	item := certByDomain(domain)
	if item == nil {
		return nil, "", "", fmt.Errorf("没有找到 %s 的证书", domain)
	}
	kind, tip := certIssueKind(*item)
	if kind == "unknown" {
		return nil, "", "", fmt.Errorf("无法续期：%s", tip)
	}
	var log strings.Builder
	// 自签不需要凭证；acme 与 Origin CA 先把凭证定下来
	var creds *cfCreds
	var credName, namedID string
	if (kind == "acme" || kind == "origin_ca") && once != nil {
		creds, credName = once, "主面板凭证"
		if kind == "acme" {
			defer func() {
				acmeScrubMu.Lock()
				scrubAcmeSavedCF()
				acmeScrubMu.Unlock()
			}()
		}
	} else if kind == "acme" || kind == "origin_ca" {
		var err error
		creds, credName, namedID, err = resolveRenewCreds(domain, credID)
		if err != nil {
			return nil, log.String(), "", err
		}
	}
	run := func() error {
		switch kind {
		case "self":
			if err := renewSelfSignedCert(item); err != nil {
				return err
			}
			log.WriteString("已重新生成自签证书（10 年）\n")
		case "origin_ca":
			if err := renewOriginCACert(item, creds); err != nil {
				return err
			}
			log.WriteString("已重新签发 Cloudflare Origin CA 证书（15 年）\n")
		case "acme":
			if err := renewAcmeCert(item, &log, creds, credName); err != nil {
				return err
			}
		}
		return nil
	}
	if err := run(); err != nil {
		return nil, log.String(), "", err
	}
	// 续期成功：把本次用的命名凭证记为该域名的默认。
	if namedID != "" {
		_ = setDefaultCred(domain, namedID)
	}
	if err := reloadCertServices(); err != nil {
		log.WriteString("注意：重载服务失败（" + err.Error() + "），证书已更新，请手动重载 nginx 与 sing-box\n")
	}
	newItem := certByDomain(domain)
	if newItem == nil {
		return nil, log.String(), credName, fmt.Errorf("续期后读不到证书文件")
	}
	// v1.5.23：续期后证书文件变了（自签每次都是全新密钥对，指纹必变），
	// 用到这张证书的入站链接里还带着旧指纹，必须重建链接与订阅，
	// 否则 hy2 / tuic / anytls 客户端按旧指纹校验会全掉线。
	// acme / Origin CA 同款处理（指纹没变时重建结果与原来相同）。
	if nodes, err := listNodes(); err == nil {
		for _, n := range nodes {
			if n.CertPath != "" && n.CertPath == newItem.CertPath {
				if _, err := finishNodeCertChange(n, n.File); err != nil {
					log.WriteString("注意：" + n.File + " 链接重建失败（" + err.Error() + "），请手动点该入站的“添加证书”重建\n")
				}
			}
		}
	}
	return newItem, log.String(), credName, nil
}

// deleteCert 删证书。被入站/Nginx 用着的拒绝删（脚本同样的保护），
// 删除是挪进回收目录而不是 rm -rf。
func deleteCert(domain string, deleteDNS bool) (string, error) {
	return deleteCertWith(domain, deleteDNS, nil)
}

// deleteCertWith 同 deleteCert；cr 非空时删 DNS 用它（主面板带来的凭证）。
func deleteCertWith(domain string, deleteDNS bool, cr *cfCreds) (string, error) {
	if !validDomain(strings.TrimPrefix(domain, "*.")) {
		return "", fmt.Errorf("域名格式无效")
	}
	lp := panelPaths()
	var moved []string
	found := false
	for _, base := range lp.CertDirs {
		dir := filepath.Join(base, domain)
		if !pathExists(filepath.Join(dir, "fullchain.pem")) {
			continue
		}
		if used := certUsedBy(domain, filepath.Join(dir, "fullchain.pem")); len(used) > 0 {
			return "", fmt.Errorf("证书 %s 正被使用（%s），先删掉或改掉相关入站/站点再删", domain, strings.Join(used, "、"))
		}
		dst, err := moveToTrash(lp.CertTrash, dir)
		if err != nil {
			return "", err
		}
		moved = append(moved, dst)
		found = true
	}
	if !found {
		return "", fmt.Errorf("没有找到 %s 的证书", domain)
	}
	// 取消 acme.sh 的续签任务
	if pathExists(lp.AcmeSh) {
		_, _ = adminExec(lp.AcmeSh, "--remove", "-d", domain)
	}
	dnsNote := ""
	if deleteDNS {
		if cr == nil {
			cr = firstNamedCred()
		}
		if err := cfDeleteCDN(cr, domain); err != nil {
			dnsNote = "；但 Cloudflare DNS 没删掉：" + err.Error()
		} else {
			dnsNote = "；Cloudflare DNS 已删除"
		}
	}
	return "证书已移到回收目录：\n" + strings.Join(moved, "\n") + dnsNote, nil
}

// certIssueSpec 是「申请证书」的表单。
type certIssueSpec struct {
	Zone     string `json:"zone"`     // Cloudflare 上的根域名
	Mode     string `json:"mode"`     // root / sub / wildcard / origin_ca / self / ip
	Prefix   string `json:"prefix"`   // sub 模式的前缀
	Wildcard bool   `json:"wildcard"` // Origin CA 也可以带通配
	IP       string `json:"ip"`       // ip 模式：要签的 IP（留空用本机公网 IP）
	Domain   string `json:"domain"`   // self 模式：自签证书的域名（或 IP）
	cfOnce
}

// certDomainFor 算出要签发的域名。
func certDomainFor(spec certIssueSpec) (string, error) {
	if spec.Mode == "ip" {
		ip := strings.TrimSpace(spec.IP)
		if ip == "" {
			ip = hostPublicIP()
		}
		if net.ParseIP(ip) == nil {
			return "", fmt.Errorf("IP 无效：%s", ip)
		}
		return ip, nil
	}
	zone := strings.TrimSpace(spec.Zone)
	if !validDomain(zone) {
		return "", fmt.Errorf("请选择一个 Cloudflare 域名")
	}
	switch spec.Mode {
	case "", "root":
		return zone, nil
	case "sub":
		prefix := strings.Trim(strings.TrimSpace(spec.Prefix), ".")
		if prefix == "" || strings.Contains(prefix, ".") {
			return "", fmt.Errorf("前缀只能是单段，不能带点")
		}
		for _, c := range prefix {
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return "", fmt.Errorf("前缀只能用字母、数字和 -")
			}
		}
		d := prefix + "." + zone
		if !validDomain(d) {
			return "", fmt.Errorf("拼出来的域名不合法：%s", d)
		}
		return d, nil
	case "wildcard":
		return "*." + zone, nil
	case "origin_ca":
		if spec.Wildcard {
			return "*." + zone, nil
		}
		if p := strings.Trim(strings.TrimSpace(spec.Prefix), "."); p != "" {
			d := p + "." + zone
			if !validDomain(d) {
				return "", fmt.Errorf("域名不合法：%s", d)
			}
			return d, nil
		}
		return zone, nil
	}
	return "", fmt.Errorf("未知的证书模式")
}

// runWithTimeout 跑一个可能很久的外部命令（acme.sh）。
// 在母机 netns 里执行（M2③：acme.sh 内含 curl 出站与 :80 监听，
// 落在隧道 netns 里会签发失败）；WaitDelay 避免子进程占着输出管道
// 时超时形同虚设（L1-9，与 runAdminCmd 同款）。
func runWithTimeout(env []string, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(), env...)
	var out []byte
	var runErr error
	if err := inMainNetns(func() error {
		out, runErr = cmd.CombinedOutput()
		return nil
	}); err != nil {
		return "", err
	}
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("执行超时：%s %s", name, strings.Join(args, " "))
	}
	return string(out), runErr
}

// issueCert 申请证书。acme.sh + DNS-01，或者 Cloudflare Origin CA。
func issueCert(cr *cfCreds, spec certIssueSpec) (*certItem, string, error) {
	if spec.Mode == "ip" {
		return issueIPCert(spec)
	}
	if spec.Mode == "self" {
		return issueSelfSignedCert(spec)
	}
	lp := panelPaths()
	// 申请要用的凭证：调用方明确指定的（CredID 指定的命名凭证或
	// 一次性字段）；都没指定就报错，不回落第一条命名凭证。
	if strings.TrimSpace(spec.CredID) == "" && spec.CFToken == "" && spec.CFKey == "" {
		return nil, "", fmt.Errorf("先选一个凭证")
	}
	creds := cr
	if creds == nil {
		return nil, "", fmt.Errorf("先选一个凭证")
	}
	domain, err := certDomainFor(spec)
	if err != nil {
		return nil, "", err
	}
	zone, err := cfFindZone(cr, strings.TrimPrefix(domain, "*."))
	if err != nil {
		return nil, "", err
	}
	saveDir := filepath.Join(lp.CertDirs[0], domain)
	if err := os.MkdirAll(saveDir, 0755); err != nil {
		return nil, "", err
	}
	var log strings.Builder

	if spec.Mode == "origin_ca" {
		certPEM, keyPEM, err := cfOriginCA(cr, domain)
		if err != nil {
			return nil, "", fmt.Errorf("Cloudflare Origin CA 申请失败: %w", err)
		}
		if err := writeFileAtomic(filepath.Join(saveDir, "fullchain.pem"), []byte(certPEM), 0644); err != nil {
			return nil, "", err
		}
		if err := writeFileAtomic(filepath.Join(saveDir, "privkey.pem"), []byte(keyPEM), 0600); err != nil {
			return nil, "", err
		}
		log.WriteString("已签发 Cloudflare Origin CA 证书（15 年）\n")
	} else {
		acmeScrubMu.Lock()
		defer acmeScrubMu.Unlock()
		acme, err := ensureAcmeSh(&log)
		if err != nil {
			return nil, log.String(), err
		}
		env := []string{}
		if creds.Kind == "token" {
			env = append(env, "CF_Token="+creds.Token)
		} else {
			env = append(env, "CF_Email="+creds.Email, "CF_Key="+creds.Key)
		}
		acmeHome := acmeHomeFromPath(acme)
		// 给 acme.sh 显式传 HOME（见 renewAcmeCert：面板进程的 $HOME 指错时，
		// acme.sh 会去错的地方找配置；后面的同名环境变量会覆盖前面的）。
		acmeEnv := append(append([]string{}, env...), "HOME="+acmeHome)
		_, _ = runWithTimeout(acmeEnv, 60*time.Second, acme, "--set-default-ca", "--server", "letsencrypt")
		issueArgs := []string{"--issue", "--dns", "dns_cf", "-d", domain, "--keylength", "ec-256", "--force"}
		log.WriteString("acme.sh " + scrubNamedCredSecrets(acme+" "+strings.Join(issueArgs, " ")) + "\n")
		out, err := runWithTimeout(acmeEnv, 300*time.Second, acme, issueArgs...)
		log.WriteString(trimOut(out))
		if err != nil {
			return nil, log.String(), fmt.Errorf("acme.sh 申请失败（检查 Token 是否有 DNS 编辑权限）")
		}
		installArgs := []string{"--installcert", "-d", domain, "--ecc",
			"--key-file", filepath.Join(saveDir, "privkey.pem"),
			"--fullchain-file", filepath.Join(saveDir, "fullchain.pem"),
			"--reloadcmd", "systemctl reload nginx >/dev/null 2>&1 || rc-service nginx reload >/dev/null 2>&1; systemctl reload sing-box >/dev/null 2>&1 || rc-service sing-box reload >/dev/null 2>&1; true"}
		log.WriteString("acme.sh " + scrubNamedCredSecrets(acme+" "+strings.Join(installArgs, " ")) + "\n")
		out, err = runWithTimeout(acmeEnv, 120*time.Second, acme, installArgs...)
		log.WriteString(trimOut(out))
		if err != nil {
			return nil, log.String(), fmt.Errorf("证书安装失败")
		}
		_, _ = runWithTimeout(acmeEnv, 60*time.Second, acme, "--upgrade", "--auto-upgrade")
	}
	if !pathExists(filepath.Join(saveDir, "fullchain.pem")) || !pathExists(filepath.Join(saveDir, "privkey.pem")) {
		return nil, log.String(), fmt.Errorf("证书文件没有生成")
	}
	_ = os.Chmod(filepath.Join(saveDir, "privkey.pem"), 0600)

	// 该域名没有任何 DNS 记录时补一条 A 记录（脚本同样的克制：不覆盖已有解析）
	if !strings.HasPrefix(domain, "*.") {
		if ip := hostPublicIP(); ip != "" {
			recs, err := cfDNSRecords(cr, zone.ID, domain)
			if err == nil && len(recs) == 0 {
				_ = cfUpsertDNS(cr, zone.ID, domain, ip, true)
				log.WriteString("\n已添加 DNS A 记录 → " + ip)
			}
		}
	}
	item := certByDomain(domain)
	if item == nil {
		item = &certItem{Domain: domain, Dir: saveDir,
			CertPath: filepath.Join(saveDir, "fullchain.pem"),
			KeyPath:  filepath.Join(saveDir, "privkey.pem"), HasKey: true}
	}
	// v1.5.24：申请时明确用了命名凭证，把它记为该域名的默认（用户规则的
	// 第二条路：申请证书时输入或选择了凭证，才能成为该域名的默认）；
	// 一次性临时凭证（CredID 为空）不记。
	recordIssueDefaultCred(spec.cfOnce.CredID, domain)
	return item, log.String(), nil
}

// recordIssueDefaultCred 把申请证书时明确用的命名凭证记为该域名的默认；
// 一次性临时凭证（credID 为空）不记。setDefaultCred 找不到凭证时只返回错误，
// 这里忽略——申请本身已成功，不能因为记默认失败就报错。
func recordIssueDefaultCred(credID, domain string) {
	if id := strings.TrimSpace(credID); id != "" {
		_ = setDefaultCred(domain, id)
	}
}

// acmeInstallerSHA256 是 https://get.acme.sh 安装脚本的固定 SHA256（M2⑤）：
// 以前只检查下载到的文件里含不含 "acme.sh" 子串——
// 中间人随便塞一段含这个子串的恶意脚本就能通过，等于没验。
// 现在按哈希比对，对不上直接拒绝安装。
// 注意：上游改了安装脚本就要重新核对、更新这个值，
// 否则 acme.sh 装不上（fail-closed，故意的）。
// 2026-12-08 核对：1032 字节。
const acmeInstallerSHA256 = "8681df828f7765a351a4fc708a46fc3f7f383c0155fe4b19002d20e5c4ee5431"

// verifyAcmeInstaller 校验下载到的 acme.sh 安装脚本（M2⑤）：
// 哈希必须等于钉死的值，否则拒绝执行。
func verifyAcmeInstaller(path string) error {
	got, err := sha256File(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, acmeInstallerSHA256) {
		return fmt.Errorf("下载到的 acme.sh 安装脚本校验和不匹配（可能是中间人篡改或上游已更新脚本），拒绝安装")
	}
	return nil
}

// ensureAcmeSh 保证 acme.sh 可用，返回路径。
// 先找现成的（$HOME 下的、/root 下的、PATH 里的，见 locateAcmeSh）：
// 只认 $HOME 时，一旦面板进程的 $HOME 指错，就会现装一个全新的 acme.sh，
// 里面没有任何已签发域名，续期必报 "is not an issued domain"。
func ensureAcmeSh(log *strings.Builder) (string, error) {
	if p, _ := locateAcmeSh(); p != "" {
		return p, nil
	}
	lp := panelPaths()
	if pathExists(lp.AcmeSh) {
		return lp.AcmeSh, nil
	}
	if !haveCmd("curl") {
		return "", fmt.Errorf("本机没有 curl，装不了 acme.sh")
	}
	// M2⑤：安装脚本不落固定 /tmp 路径——固定路径可被别的进程预置/替换。
	// 用 mktemp 目录 + 0600 文件，用完删掉。
	dir, err := os.MkdirTemp("", "acme-install-")
	if err != nil {
		return "", fmt.Errorf("建临时目录失败: %w", err)
	}
	defer os.RemoveAll(dir)
	tmp := filepath.Join(dir, "acme_install.sh")
	if out, err := adminExec("curl", "-fsSL", "--max-time", "120", "-o", tmp, "https://get.acme.sh"); err != nil {
		return "", fmt.Errorf("下载 acme.sh 失败：%s", trimOut(out))
	}
	// 0600：执行前不让别的用户读/改这份要执行的脚本。
	if err := os.Chmod(tmp, 0600); err != nil {
		return "", fmt.Errorf("改安装脚本权限失败: %w", err)
	}
	// 按固定哈希校验（M2⑤）：对不上就不执行。
	if err := verifyAcmeInstaller(tmp); err != nil {
		return "", err
	}
	if out, err := adminExec("bash", tmp); err != nil {
		return "", fmt.Errorf("安装 acme.sh 失败：%s", trimOut(out))
	}
	if !pathExists(lp.AcmeSh) {
		return "", fmt.Errorf("acme.sh 安装后找不到 %s", lp.AcmeSh)
	}
	if log != nil {
		log.WriteString("已安装 acme.sh\n")
	}
	return lp.AcmeSh, nil
}

// certPathsFor 返回某个域名证书在磁盘上的位置（按 CertDirs 顺序找第一个存在的）。
func certPathsFor(domain string) (string, string) {
	lp := panelPaths()
	for _, base := range lp.CertDirs {
		c := filepath.Join(base, domain, "fullchain.pem")
		k := filepath.Join(base, domain, "privkey.pem")
		if pathExists(c) && pathExists(k) {
			return c, k
		}
	}
	base := lp.CertDirs[0]
	return filepath.Join(base, domain, "fullchain.pem"), filepath.Join(base, domain, "privkey.pem")
}

// selfSignedCertPath 是网页建 TLS 入站时的默认证书。
func selfSignedCertPath() (string, string, error) { return ensureSelfSignedCert() }

// 与 sing-box-08.sh「申请 IP 证书」同一套做法：Let's Encrypt shortlived（6 天）+ 80 端口 standalone，
// 申请前临时停掉占 80 的服务、结束后拉起；acme.sh 每天检查，剩 3 天就自动续。
const release80Script = `#!/bin/bash
if command -v ss >/dev/null 2>&1; then
    occupant=$(ss -tulpn 'sport = :80' 2>/dev/null | grep -o 'users:(("[^"]*"' | cut -d'"' -f2 | head -n1)
    if [[ -n "$occupant" ]] && systemctl is-active --quiet "$occupant" 2>/dev/null; then
        systemctl stop "$occupant" >/dev/null 2>&1
        echo "$occupant" > /root/last_80_occupant.txt
        sleep 1
    fi
    for pid in $(ss -tulpn 'sport = :80' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d'=' -f2 | sort -u); do
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" >/dev/null 2>&1
    done
    sleep 1
fi
if command -v fuser >/dev/null 2>&1; then
    fuser -k -9 80/tcp >/dev/null 2>&1
    sleep 1
fi
`

const restore80Script = `#!/bin/bash
if [[ -f /root/last_80_occupant.txt ]]; then
    occupant=$(cat /root/last_80_occupant.txt)
    [[ -n "$occupant" ]] && systemctl start "$occupant" >/dev/null 2>&1
    rm -f /root/last_80_occupant.txt
fi
for svc in nginx sing-box; do
    systemctl is-enabled --quiet "$svc" 2>/dev/null && ! systemctl is-active --quiet "$svc" 2>/dev/null && systemctl start "$svc" >/dev/null 2>&1
done
exit 0
`

// issueSelfSignedCert 给指定域名造一张 10 年自签证书，存进 /root/cert/<域名>/。
// 只给 hysteria2 / TUIC / AnyTLS 用（链接走 insecure + 指纹校验），
// 不用 Cloudflare 凭证、不写 DNS 记录、不经过 acme.sh。
func issueSelfSignedCert(spec certIssueSpec) (*certItem, string, error) {
	domain := strings.TrimSpace(spec.Domain)
	if domain == "" {
		domain = strings.TrimSpace(spec.Zone)
	}
	if strings.HasPrefix(domain, "*.") {
		return nil, "", fmt.Errorf("自签证书不支持泛域名")
	}
	if ip := net.ParseIP(domain); ip == nil && !validDomain(domain) {
		return nil, "", fmt.Errorf("域名格式无效：%s", domain)
	}
	lp := panelPaths()
	saveDir := filepath.Join(lp.CertDirs[0], domain)
	certFile := filepath.Join(saveDir, "fullchain.pem")
	keyFile := filepath.Join(saveDir, "privkey.pem")
	// 该域名已有 CA 证书时不许覆盖：自签证书会让原来走公开信任的入站全断。
	if info := readCertInfo(certFile); info != nil && !info.selfSigned {
		return nil, "", fmt.Errorf("%s 已有 CA 签发的证书，先删掉它再生成自签证书", domain)
	}
	if err := os.MkdirAll(saveDir, 0755); err != nil {
		return nil, "", err
	}
	certPEM, keyPEM, err := generateSelfSignedForDomain(domain)
	if err != nil {
		return nil, "", err
	}
	if err := writeFileAtomic(certFile, certPEM, 0644); err != nil {
		return nil, "", err
	}
	if err := writeFileAtomic(keyFile, keyPEM, 0600); err != nil {
		return nil, "", err
	}
	_ = os.Chmod(keyFile, 0600)
	log := fmt.Sprintf("已生成自签证书：%s（10 年，有效期至 %s）\n只给 hysteria2 / TUIC / AnyTLS 用，入站「更换证书」里选它即可。",
		domain, time.Now().AddDate(10, 0, 0).Format("2006-01-02"))
	item := certByDomain(domain)
	if item == nil {
		item = &certItem{Domain: domain, Dir: saveDir,
			CertPath: certFile, KeyPath: keyFile, HasKey: true}
	}
	return item, log, nil
}

func issueIPCert(spec certIssueSpec) (*certItem, string, error) {
	lp := panelPaths()
	ip, err := certDomainFor(spec)
	if err != nil {
		return nil, "", err
	}
	var log strings.Builder
	acme, err := ensureAcmeSh(&log)
	if err != nil {
		return nil, log.String(), err
	}
	acmeHome := acmeHomeFromPath(acme)
	// 给 acme.sh 显式传 HOME（见 renewAcmeCert：面板进程的 $HOME 指错时，
	// acme.sh 会去错的地方找配置；后面的同名环境变量会覆盖前面的）。
	acmeEnv := []string{"HOME=" + acmeHome}
	rel, res := "/root/release_80.sh", "/root/restore_80.sh"
	if err := writeFileAtomic(rel, []byte(release80Script), 0755); err != nil {
		return nil, log.String(), err
	}
	if err := writeFileAtomic(res, []byte(restore80Script), 0755); err != nil {
		return nil, log.String(), err
	}
	saveDir := filepath.Join(lp.CertDirs[0], ip)
	if err := os.MkdirAll(saveDir, 0755); err != nil {
		return nil, log.String(), err
	}
	_, _ = runWithTimeout(acmeEnv, 60*time.Second, acme, "--set-default-ca", "--server", "letsencrypt")
	issueArgs := []string{"--issue", "-d", ip, "--standalone", "--httpport", "80", "-k", "ec-256",
		"--server", "letsencrypt", "--cert-profile", "shortlived", "--days", "3", "--force",
		"--pre-hook", rel, "--post-hook", res}
	log.WriteString("acme.sh " + scrubNamedCredSecrets(acme+" "+strings.Join(issueArgs, " ")) + "\n")
	out, err := runWithTimeout(acmeEnv, 300*time.Second, acme, issueArgs...)
	log.WriteString(trimOut(out))
	if err != nil {
		_, _ = adminExec("bash", res)
		return nil, log.String(), fmt.Errorf("IP 证书申请失败（80 端口要能从外网访问）")
	}
	installArgs := []string{"--installcert", "-d", ip, "--ecc",
		"--key-file", filepath.Join(saveDir, "privkey.pem"),
		"--fullchain-file", filepath.Join(saveDir, "fullchain.pem"),
		"--reloadcmd", "systemctl reload nginx >/dev/null 2>&1; systemctl reload sing-box >/dev/null 2>&1; true"}
	log.WriteString("acme.sh " + scrubNamedCredSecrets(acme+" "+strings.Join(installArgs, " ")) + "\n")
	out, err = runWithTimeout(acmeEnv, 120*time.Second, acme, installArgs...)
	log.WriteString(trimOut(out))
	if err != nil {
		return nil, log.String(), fmt.Errorf("证书安装失败")
	}
	_, _ = runWithTimeout(acmeEnv, 60*time.Second, acme, "--upgrade", "--auto-upgrade")
	if !pathExists(filepath.Join(saveDir, "fullchain.pem")) {
		return nil, log.String(), fmt.Errorf("证书文件没有生成")
	}
	_ = os.Chmod(filepath.Join(saveDir, "privkey.pem"), 0600)
	item := certByDomain(ip)
	if item == nil {
		item = &certItem{Domain: ip, Dir: saveDir,
			CertPath: filepath.Join(saveDir, "fullchain.pem"),
			KeyPath:  filepath.Join(saveDir, "privkey.pem"), HasKey: true}
	}
	return item, log.String(), nil
}
