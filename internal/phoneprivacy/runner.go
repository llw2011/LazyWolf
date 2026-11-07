package phoneprivacy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const outputLimit = 16 << 20

type adbRunner struct{ path string }

type adbExitStatus int

func (adbExitStatus) Error() string {
	return "ADB 命令未成功，请检查 USB 授权和设备状态"
}

type limitedOutput struct {
	sync.Mutex
	data     bytes.Buffer
	exceeded bool
}

func (b *limitedOutput) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	remaining := outputLimit - b.data.Len()
	if len(p) > remaining {
		b.exceeded = true
		if remaining > 0 {
			_, _ = b.data.Write(p[:remaining])
		}
		return len(p), nil
	}
	return b.data.Write(p)
}

func (r adbRunner) Run(parent context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.path, args...)
	hideCommand(cmd)
	var out limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", errors.New("ADB 操作超时或已取消，请重新扫描核对设备状态")
	}
	if out.exceeded {
		return "", errors.New("ADB 输出超出安全上限，未使用不完整结果")
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out.data.String(), adbExitStatus(exit.ExitCode())
		}
		return "", errors.New("ADB 命令未成功，请检查 USB 授权和设备状态")
	}
	return out.data.String(), nil
}

func validateADB(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("请选择已安装 ADB 的绝对路径")
	}
	if strings.HasPrefix(path, `\\`) {
		return "", errors.New("ADB 必须位于本机磁盘")
	}
	path = filepath.Clean(path)
	f, err := os.Stat(path)
	if err != nil || !f.Mode().IsRegular() {
		return "", errors.New("没有找到可用的 ADB 程序")
	}
	base := strings.ToLower(filepath.Base(path))
	if base != "adb.exe" && base != "adb" {
		return "", errors.New("请选择 adb.exe")
	}
	return path, nil
}

func DiscoverADB() (string, error) {
	var candidates []string
	for _, env := range []string{"ANDROID_SDK_ROOT", "ANDROID_HOME"} {
		if p := os.Getenv(env); p != "" {
			candidates = append(candidates, filepath.Join(p, "platform-tools", "adb.exe"), filepath.Join(p, "platform-tools", "adb"))
		}
	}
	if p := os.Getenv("LOCALAPPDATA"); p != "" {
		candidates = append(candidates, filepath.Join(p, "Android", "Sdk", "platform-tools", "adb.exe"))
	}
	if p, err := exec.LookPath("adb"); err == nil {
		candidates = append(candidates, p)
	}
	for _, p := range candidates {
		if good, err := validateADB(p); err == nil {
			return good, nil
		}
	}
	return "", errors.New("未找到已安装的 ADB，请选择 Android SDK 中的 adb.exe；懒狼不会自动下载安装")
}

func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

// Ensure compiler checks this writer even on platforms with different process APIs.
var _ io.Writer = (*limitedOutput)(nil)
