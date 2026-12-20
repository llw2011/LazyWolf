package console

import (
	"strings"
	"testing"
)

// Device cards and the invite flow use one vocabulary: a device is managed
// (not "set"), the invite dialog says what happens next, and grant switches
// explain whether they save immediately or wait for the device.
func TestDeviceAndInviteStaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()

	for _, fragment := range []string{
		`id="inviteIntro"`,
		`起个名字、勾选能用的应用，下一步出示邀请。`,
		`id="grantHint"`,
		`打开或关闭开关后立即生效，不需要再保存。`,
		`点设备卡片可管理应用权限、出示邀请或改名。`,
		`alt="邀请二维码"`,
		`id="deviceRename"`,
		`>重命名</button>`,
	} {
		if !strings.Contains(page, fragment) {
			t.Errorf("index.html missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		`isRevoked ? "查看" : "管理"`,
		`$("inviteIntro").hidden = false`,
		`$("inviteIntro").hidden = true`,
		`打开开关后立即保存，设备接受邀请后即可使用。`,
		`打开或关闭开关后立即生效，不需要再保存。`,
	} {
		if !strings.Contains(js, fragment) {
			t.Errorf("app.js missing %q", fragment)
		}
	}
}
