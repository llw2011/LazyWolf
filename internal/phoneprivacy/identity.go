package phoneprivacy

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxAPKBytes int64 = 128 << 20
const maxAPKs = 64
const maxAPKTotal int64 = 384 << 20

// Only extracts the signing certificates; it does not pretend to verify APK
// signatures. PackageManager has installed this APK. The full content digest
// plus certificate digests bind our later action to these exact installed bytes.
func apkSigners(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 46 || info.Size() > maxAPKBytes {
		return nil, errors.New("APK 大小不受支持")
	}
	if _, err := zip.NewReader(f, info.Size()); err != nil {
		return nil, errors.New("APK ZIP 格式无效")
	}
	n := int64(65557)
	if n > info.Size() {
		n = info.Size()
	}
	tail := make([]byte, n)
	if _, err := f.ReadAt(tail, info.Size()-n); err != nil {
		return nil, err
	}
	eocd := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) == 0x06054b50 && i+22+int(binary.LittleEndian.Uint16(tail[i+20:i+22])) == len(tail) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, errors.New("APK 缺少 ZIP 目录")
	}
	central := int64(binary.LittleEndian.Uint32(tail[eocd+16 : eocd+20]))
	if central < 32 || central > info.Size()-22 {
		return nil, errors.New("APK 签名目录无效")
	}
	footer := make([]byte, 24)
	if _, err := f.ReadAt(footer, central-24); err != nil {
		return nil, err
	}
	if string(footer[8:]) != "APK Sig Block 42" {
		return nil, errors.New("未能读取 APK v2/v3 签名证据，禁止变更")
	}
	size := binary.LittleEndian.Uint64(footer[:8])
	if size < 24 || size > 16<<20 || size+8 > uint64(central) {
		return nil, errors.New("APK 签名块长度无效")
	}
	block := make([]byte, size+8)
	if _, err := f.ReadAt(block, central-int64(size)-8); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint64(block[:8]) != size {
		return nil, errors.New("APK 签名块边界不一致")
	}
	pairs := block[8 : len(block)-24]
	var signers []string
	for len(pairs) > 0 {
		if len(pairs) < 8 {
			return nil, errors.New("APK 签名项截断")
		}
		n := binary.LittleEndian.Uint64(pairs[:8])
		pairs = pairs[8:]
		if n < 4 || n > uint64(len(pairs)) {
			return nil, errors.New("APK 签名项长度无效")
		}
		pair := pairs[:n]
		pairs = pairs[n:]
		id := binary.LittleEndian.Uint32(pair[:4])
		if id != 0x7109871a && id != 0xf05368c0 && id != 0x1b93ad61 {
			continue
		}
		found, err := schemeCertificates(pair[4:])
		if err != nil {
			return nil, err
		}
		signers = append(signers, found...)
	}
	if len(signers) == 0 {
		return nil, errors.New("APK 缺少可核对的签名证书")
	}
	sort.Strings(signers)
	unique := signers[:0]
	for _, s := range signers {
		if len(unique) == 0 || unique[len(unique)-1] != s {
			unique = append(unique, s)
		}
	}
	return unique, nil
}

func takeLength(data []byte) ([]byte, []byte, error) {
	if len(data) < 4 {
		return nil, nil, errors.New("APK 签名结构截断")
	}
	n := uint64(binary.LittleEndian.Uint32(data[:4]))
	data = data[4:]
	if n > uint64(len(data)) {
		return nil, nil, errors.New("APK 签名字段越界")
	}
	return data[:n], data[n:], nil
}
func schemeCertificates(data []byte) ([]string, error) {
	signers, rest, err := takeLength(data)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("APK 签名序列无效")
	}
	var result []string
	for len(signers) > 0 {
		var signer []byte
		signer, signers, err = takeLength(signers)
		if err != nil {
			return nil, err
		}
		signed, _, err := takeLength(signer)
		if err != nil {
			return nil, err
		}
		_, signed, err = takeLength(signed)
		if err != nil {
			return nil, err
		} // digest sequence
		certs, _, err := takeLength(signed)
		if err != nil {
			return nil, err
		}
		cert, _, err := takeLength(certs)
		if err != nil || len(cert) == 0 {
			return nil, errors.New("APK 签名证书缺失")
		}
		if _, err := x509.ParseCertificate(cert); err != nil {
			return nil, errors.New("APK 签名证书无法解析")
		}
		hash := sha256.Sum256(cert)
		result = append(result, strings.ToUpper(hex.EncodeToString(hash[:])))
	}
	return result, nil
}

func (m *Manager) apkPaths(ctx context.Context, serial string, user int, p Package) ([]string, error) {
	if !p.Installed && p.hasRestorableSystemAPK() && len(p.APKPaths) > 0 {
		paths := append([]string(nil), p.APKPaths...)
		for _, path := range paths {
			if !systemAPKPath(path) || !strings.HasSuffix(path, ".apk") || !(path == p.CodePath || strings.HasPrefix(path, strings.TrimSuffix(p.CodePath, "/")+"/")) {
				return nil, errors.New("记录中的预装 APK 路径无效")
			}
		}
		if len(paths) > maxAPKs {
			return nil, errors.New("记录中的 APK 数量异常")
		}
		sort.Strings(paths)
		return paths, nil
	}
	out, err := m.shell(ctx, serial, "pm", "path", "--user", strconv.Itoa(user), p.Name)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "package:") {
			return nil, errors.New("APK 路径输出无法核对")
		}
		path := strings.TrimPrefix(line, "package:")
		if !safeAPKPath(path) || !strings.HasSuffix(path, ".apk") || !(path == p.CodePath || strings.HasPrefix(path, strings.TrimSuffix(p.CodePath, "/")+"/")) {
			return nil, errors.New("APK 路径与包身份不符")
		}
		if p.System && systemAPKPath(p.CodePath) && !systemAPKPath(path) {
			return nil, errors.New("预装 APK 恢复路径无效")
		}
		paths = append(paths, path)
	}
	if len(paths) == 0 || len(paths) > maxAPKs {
		return nil, errors.New("APK 路径缺失或数量超过安全上限")
	}
	sort.Strings(paths)
	return paths, nil
}

func (m *Manager) withAPKs(ctx context.Context, serial string, user int, p Package, visit func(string, string) error) (remote []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	remote, err = m.apkPaths(ctx, serial, user, p)
	if err != nil {
		return nil, err
	}
	id, err := nonce()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(m.stateDir, ".apk-"+id)
	if err := noLinks(m.stateDir); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	var files []string
	defer func() {
		var cleanupErr error
		for _, file := range files {
			if e := m.removeFile(file); e != nil && !os.IsNotExist(e) {
				cleanupErr = e
			}
		}
		if e := m.removeFile(dir); e != nil && !os.IsNotExist(e) {
			cleanupErr = e
		}
		if cleanupErr != nil {
			err = errors.Join(err, errors.New("临时 APK 文件清理未完成，本次不继续操作；请检查本机手机管理记录目录"))
		}
	}()
	var total int64
	for i, path := range remote {
		sizeText, err := m.shell(ctx, serial, "stat", "-c", "%s", path)
		if err != nil {
			return nil, errors.New("无法确认 APK 大小，未读取")
		}
		size, err := strconv.ParseInt(strings.TrimSpace(sizeText), 10, 64)
		total += size
		if err != nil || size <= 0 || size > maxAPKBytes || total > maxAPKTotal {
			return nil, errors.New("APK 超过单文件或总量安全上限，未继续读取")
		}
		local := filepath.Join(dir, strconv.Itoa(i)+".apk")
		files = append(files, local)
		if _, err := m.runner.Run(ctx, "-s", serial, "pull", path, local); err != nil {
			return nil, err
		}
		info, err := os.Lstat(local)
		if err != nil || !info.Mode().IsRegular() || info.Size() != size {
			return nil, errors.New("拉取的 APK 不完整或状态已变化")
		}
		if err := visit(path, local); err != nil {
			return nil, err
		}
	}
	return remote, nil
}

func (m *Manager) identity(ctx context.Context, serial string, user int, p Package) (IdentityProof, []string, error) {
	proof := IdentityProof{APKHashes: map[string]string{}}
	paths, err := m.withAPKs(ctx, serial, user, p, func(remote, local string) error {
		signers, err := apkSigners(local)
		if err != nil {
			return err
		}
		if proof.SignerSHA256 == nil {
			proof.SignerSHA256 = signers
		} else if !reflect.DeepEqual(proof.SignerSHA256, signers) {
			return errors.New("Split APK 签名证据不一致，禁止变更")
		}
		file, err := os.Open(local)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, io.LimitReader(file, maxAPKBytes+1))
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		proof.APKHashes[remote] = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
		return nil
	})
	return proof, paths, err
}
