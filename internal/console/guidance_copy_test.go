package console

import (
	"strings"
	"testing"
)

func TestGuidanceCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()
	assets := page + js
	for _, s := range []string{
		"先添加家里的网页或远程桌面，再选谁能用。",
		"只允许这台设备访问勾选的应用。",
		"先邀请设备，稍后再分配应用。",
		"可以添加家里的应用了",
		"lazywolf.hint.addApp.seen",
		"用容易认出的名字。",
		"常用端口会按类型自动填好。",
		"提供应用的电脑",
		"电脑名称或地址",
		"允许访问的设备",
		"远程电脑的登录用户名。",
		`id="addAppHint"`,
	} {
		if !strings.Contains(assets, s) {
			t.Errorf("missing guidance copy %q", s)
		}
	}
	if !strings.Contains(css, "next-step-hint") {
		t.Error("missing next-step-hint style")
	}
	if !strings.Contains(css, "@media(max-width:430px)") || !strings.Contains(css, "overflow-y:auto") {
		t.Error("missing narrow-viewport dialog or layout rules")
	}
	for _, s := range []string{
		"从这里开始",
		"emptyStart",
		"去添加家里的应用",
		"请先走管家这条路",
		"用容易认出来的名字，比如小明的手机。",
		"起好名字，勾选能用的家里的应用，然后出示邀请。打开懒狼扫一下就行。",
		"先给设备起个名字并出示邀请。家里的应用可以稍后再添加。",
		"给这个应用起个家人能看懂的名字。",
		"填写那台电脑在家里的名称或地址。",
		"填写远程电脑上的登录用户名。",
	} {
		if strings.Contains(assets, s) {
			t.Errorf("wordy helper copy still present: %q", s)
		}
	}
	if !strings.Contains(js, "localStorage.getItem(addAppHintKey)") {
		t.Error("add-app hint must read localStorage")
	}
	if !strings.Contains(js, "localStorage.setItem(addAppHintKey") {
		t.Error("add-app hint must persist dismiss in localStorage")
	}
	if !strings.Contains(js, `device.status === "active"`) {
		t.Error("add-app hint must require an active device")
	}
}
