package hostsetup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"
)

type Phase uint8

const (
	Downloading Phase = iota
	Verifying
	Confirming
	Installing
)

type Progress func(phase Phase, percent int)

var (
	ErrDownload = errors.New("未能下载安装包，请检查网络后重试")
	ErrVerify   = errors.New("安装包不完整或版本不符，已停止安装")
	ErrFile     = errors.New("无法准备安装文件，请检查磁盘空间和权限")
	ErrChanged  = errors.New("本机状态已变化，请重新确认")
	ErrInstall  = errors.New("安装未完成，请重试或使用官网安装包")
)

func download(ctx context.Context, dst io.Writer, notify Progress) error {
	if !CanDownload() {
		return ErrDownload
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: 12 * time.Second, ResponseHeaderTimeout: 20 * time.Second}
	return fetch(ctx, transport, officialURL, dst, imageSize, notify)
}

// Only download calls fetch in production. No invitation, cookie jar, custom
// trust store, referral, server-selected URL or redirect participates.
func fetch(ctx context.Context, transport http.RoundTripper, source string, dst io.Writer, size int64, notify Progress) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil {
		return ErrDownload
	}
	notify(Downloading, 0)
	res, err := transport.RoundTrip(req)
	if err != nil {
		return ErrDownload
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "" {
		return ErrDownload
	}
	if res.ContentLength >= 0 && res.ContentLength != size {
		return ErrVerify
	}
	return transfer(ctx, res.Body, dst, size, notify)
}

func transfer(ctx context.Context, src io.Reader, dst io.Writer, size int64, notify Progress) error {
	b := make([]byte, 64*1024)
	r := io.LimitReader(src, size+1)
	var total, last int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := r.Read(b)
		if n > 0 {
			total += int64(n)
			if total > size {
				return ErrVerify
			}
			if wrote, e := dst.Write(b[:n]); e != nil || wrote != n {
				return ErrFile
			}
			if percent := total * 100 / size; percent > last && percent < 100 {
				last = percent
				notify(Downloading, int(percent))
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrDownload
		}
	}
	if total != size {
		return ErrVerify
	}
	notify(Downloading, 100)
	return nil
}

// Compare the complete file, including Authenticode, with the reviewed release.
// Check the *locked on-disk bytes*, never just the incoming HTTP stream.
func matches(r io.Reader, size int64, digest string) bool {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, size+1))
	return err == nil && n == size && hex.EncodeToString(h.Sum(nil)) == digest
}
