package phoneprivacy

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

type Audit struct {
	Package, Summary                               string
	Permissions, Endpoints, SignerSHA256, Warnings []string
	Partial                                        bool
	APKHashes                                      map[string]string
}

// Audit is static and read-only. It does not visit endpoints, run the application,
// grant permissions or change phone state. It examines every dex across every
// reported installed split, with explicit byte and result limits.
func (m *Manager) Audit(ctx context.Context, old Snapshot, name string) (Audit, error) {
	a := Audit{Package: name, APKHashes: map[string]string{}}
	if !packageName.MatchString(name) {
		return a, errors.New("包名格式无效")
	}
	previous, ok := findPackage(old, name)
	if !ok {
		return a, errors.New("请先选择已扫描的应用")
	}
	fresh, err := m.Scan(ctx, old.Serial)
	if err != nil {
		return a, err
	}
	p, ok := findPackage(fresh, name)
	if !ok || fresh.User != old.User || fresh.Fingerprint != old.Fingerprint || !sameState(previous, p) {
		return a, errors.New("应用或手机用户已变化，请重新扫描")
	}
	if !p.IdentityComplete {
		return a, errors.New("包身份不完整，不能读取 APK")
	}
	a.Permissions = append([]string(nil), p.DeclaredPermissions...)
	sort.Strings(a.Permissions)
	endpoints := map[string]bool{}
	signers := map[string]bool{}
	var readBytes int64
	_, err = m.withAPKs(ctx, fresh.Serial, fresh.User, p, func(remote, local string) error {
		certs, certErr := apkSigners(local)
		if certErr != nil {
			a.Warnings = append(a.Warnings, "部分 APK 未能解析 v2/v3 签名证据；此应用不能据此处置")
		} else {
			for _, cert := range certs {
				signers[cert] = true
			}
		}
		file, err := os.Open(local)
		if err != nil {
			return err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, io.NewSectionReader(file, 0, info.Size())); err != nil {
			return err
		}
		a.APKHashes[remote] = strings.ToUpper(hex.EncodeToString(hash.Sum(nil)))
		zr, err := zip.NewReader(file, info.Size())
		if err != nil {
			return err
		}
		if len(zr.File) > 20000 {
			a.Partial = true
			a.Warnings = append(a.Warnings, "APK 条目超过 20000，已停止该文件分析")
			return nil
		}
		for _, entry := range zr.File {
			if !strings.HasSuffix(strings.ToLower(entry.Name), ".dex") {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			const maxDexTotal = 128 << 20
			if entry.UncompressedSize64 > 32<<20 || readBytes+int64(entry.UncompressedSize64) > maxDexTotal {
				a.Partial = true
				continue
			}
			r, err := entry.Open()
			if err != nil {
				a.Partial = true
				continue
			}
			data, err := io.ReadAll(io.LimitReader(r, 32<<20+1))
			closeErr := r.Close()
			readBytes += int64(len(data))
			if err != nil || closeErr != nil || len(data) > 32<<20 {
				a.Partial = true
				continue
			}
			found, truncated := dexEndpoints(data, 500-len(endpoints))
			a.Partial = a.Partial || truncated
			for _, endpoint := range found {
				endpoints[endpoint] = true
			}
		}
		return nil
	})
	if err != nil {
		return a, err
	}
	after, afterErr := m.Scan(ctx, fresh.Serial)
	afterPackage, stillPresent := findPackage(after, name)
	if afterErr != nil || after.User != fresh.User || after.Fingerprint != fresh.Fingerprint || !stillPresent || !sameState(p, afterPackage) {
		return Audit{}, errors.New("审计期间应用或设备用户已变化，请重新扫描")
	}
	for endpoint := range endpoints {
		a.Endpoints = append(a.Endpoints, endpoint)
	}
	sort.Strings(a.Endpoints)
	for signer := range signers {
		a.SignerSHA256 = append(a.SignerSHA256, signer)
	}
	sort.Strings(a.SignerSHA256)
	a.Summary = "静态 APK 线索，不代表发生过数据回传。权限仅说明包中声明/系统记录的能力，不等于已授予或正在使用。端点仅显示主机和显式端口，隐藏路径、查询参数和账号信息。"
	if a.Partial {
		a.Warnings = append(a.Warnings, "达到读取或端点数量上限，结果不完整。未命中不代表没有网络行为。")
	}
	a.Warnings = append(a.Warnings, "只分析可见 DEX 中的 HTTP(S) 字符串；动态拼接、加密内容和原生库端点可能未发现。")
	return a, nil
}

func dexEndpoints(data []byte, limit int) ([]string, bool) {
	seen := map[string]bool{}
	partial := false
	for i := 0; i < len(data); i++ {
		if i+7 > len(data) {
			break
		}
		if string(data[i:i+7]) != "http://" && (i+8 > len(data) || string(data[i:i+8]) != "https://") {
			continue
		}
		end := i
		for end < len(data) && end-i < 4096 && data[end] >= 33 && data[end] <= 126 && data[end] != '"' && data[end] != '\'' && data[end] != '<' && data[end] != '>' {
			end++
		}
		if end-i >= 4096 {
			partial = true
			i = end
			continue
		}
		u, err := url.Parse(string(data[i:end]))
		i = end
		if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if strings.ContainsAny(host, " \t\r\n\\%") || len(host) > 253 {
			continue
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if u.Port() != "" {
			host += ":" + u.Port()
		}
		endpoint := u.Scheme + "://" + host
		if !seen[endpoint] {
			if len(seen) >= limit {
				partial = true
				continue
			}
			seen[endpoint] = true
		}
	}
	var result []string
	for endpoint := range seen {
		result = append(result, endpoint)
	}
	sort.Strings(result)
	return result, partial
}
