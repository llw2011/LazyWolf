//go:build windows

package desktopui

import (
	"fmt"
	"strings"
	"unsafe"

	"lazywolf/internal/devicecatalog"
)

var sharePorts = []int{3389, 22, 80, 443, 8080, 8443, 5900, 5985, 5986}

func shareLabel(port int) string {
	switch port {
	case 3389:
		return "远程桌面"
	case 22:
		return "远程终端"
	case 5900:
		return "屏幕共享 · VNC"
	case 5985, 5986:
		return fmt.Sprintf("远程管理 · WinRM %d", port)
	case 443, 8443:
		return fmt.Sprintf("网页 · HTTPS %d", port)
	case 80, 8080:
		return fmt.Sprintf("网页 · HTTP %d", port)
	}
	return "文件夹"
}

func (v *publishView) paused(item devicecatalog.ShareItem) bool {
	if item.Status != "active" {
		return false
	}
	if !v.state.Online {
		return true
	}
	// Folder grants are independent of office/home and relay settings.
	return item.Kind != "folder" && (!v.state.CanOffice || v.state.Purpose == devicecatalog.PurposeHome || v.local[item.Port] == 0)
}

func (v *publishView) status(item devicecatalog.ShareItem) string {
	switch item.Status {
	case "active":
		if item.Kind == "folder" {
			if v.paused(item) {
				return "离线 · 已保留授权"
			}
			return "已共享 · 仅限 AI 助手"
		}
		if item.Recipients == 0 {
			return "尚未分配设备"
		}
		if v.paused(item) {
			return fmt.Sprintf("已暂停 · 保留 %d 台授权", item.Recipients)
		}
		return fmt.Sprintf("已共享给 %d 台设备", item.Recipients)
	case "pending":
		return "等待管理员批准"
	case "cancelled":
		return "已撤回"
	case "expired":
		return "申请已过期"
	case "rejected":
		return "申请未通过"
	case "stopped":
		return "已停止共享"
	}
	if item.Kind == "folder" {
		return "选择文件夹"
	}
	return "可申请"
}

func (v *publishView) explanation(item devicecatalog.ShareItem) string {
	if item.Kind == "folder" {
		if item.Root != "" {
			return item.Root
		}
		return "仅供已获授权的 AI 助手访问"
	}
	desc := shareLabel(item.Port)
	if local := v.local[item.Port]; local != 0 {
		if item.Kind == "rdp" || item.Kind == "ssh" || item.Port == 5900 {
			desc += fmt.Sprintf(" · 本机端口 %d", local)
		}
		if item.ID == "" {
			return fmt.Sprintf("检测到本机端口 %d 正在使用", local)
		}
	} else if item.Status == "active" {
		desc += " · 本机未检测到应用"
	}
	return desc
}

func (v *publishView) hint() string {
	switch {
	case v.issue != "":
		return v.issue
	case v.state.Purpose == "":
		return ""
	case !v.state.CanOffice:
		return "请联系管理员，在「设置」开启增强模式。"
	case v.state.PurposePending:
		return "用途变更正在审批，请等审批结束后再分享。"
	case v.state.Purpose != devicecatalog.PurposeOffice:
		return "分享本机应用前，请先切换用途。"
	case !v.state.CanShare:
		return "这台电脑还没连上。连接后可申请共享。"
	case len(v.local) == 0:
		return "可分享文件夹。没看到想分享的应用？启动后点「重新检测」。"
	}
	return "选择这台电脑上的应用，管理员批准后才能共享。"
}

// Keep approved and pending items visible even if local programs stop or
// the host pauses new requests. A fresh request never reuses a remote path.
func publishRows(s devicecatalog.ShareState, ports map[int]uint16) []devicecatalog.ShareItem {
	var rows, history []devicecatalog.ShareItem
	used := make(map[int]bool)
	for _, item := range s.Items {
		if item.Status == "pending" || item.Status == "active" {
			used[item.Port] = true
			rows = append(rows, item)
		} else {
			history = append(history, item)
		}
	}
	if s.CanShare {
		for _, port := range sharePorts {
			if !used[port] && ports[port] != 0 {
				rows = append(rows, devicecatalog.ShareItem{Kind: devicecatalog.ShareKind(port), Port: port, Name: shareLabel(port)})
			}
		}
		rows = append(rows, devicecatalog.ShareItem{Kind: "folder", Name: "文件夹"})
	}
	return append(rows, history...)
}

func (a *application) setPublishItems(s devicecatalog.ShareState, change devicecatalog.ShareChange) {
	v := &a.publish
	old := v.current()
	v.state, v.rows, v.selected = s, publishRows(s, v.local), -1
	list := a.controls[idPublishList]
	sendMessage.Call(list, 0x184, 0, 0)
	best := 0
	for i, item := range v.rows {
		label := item.Name + " · " + v.status(item)
		sendMessage.Call(list, 0x180, 0, uintptr(unsafe.Pointer(utf(label))))
		score := 1
		switch {
		case change.Kind != "" && item.Status == "pending" && item.Port == change.Port && item.Root == change.Root && item.Name == change.Name:
			score = 5
		case item.ID != "" && item.ID == old.ID:
			score = 4
		case old.Status == "pending" && item.Status == "active" && item.Name == old.Name && item.Port == old.Port && item.Root == old.Root:
			score = 3
		case old.ID == "" && item.Status == "" && old.Kind == item.Kind && old.Port == item.Port:
			score = 2
		}
		if score > best {
			v.selected, best = i, score
		}
	}
	if v.selected >= 0 {
		sendMessage.Call(list, 0x186, uintptr(v.selected), 0)
	}
	if d := v.draft; d != nil && (!s.CanShare || v.current().Status != "" || v.current().Port != d.Port || v.current().Kind != d.Kind) {
		a.discardDraft()
		a.setNotice("可分享的应用已变更，请重新选择。")
	}
}

// The minimum window size is capped by the current monitor's work area.
// At high scaling keep the confirmation and its explanation on screen.
func (a *application) publishNameBox(x, w int32) (int32, int32, int32) {
	if a.height < 386 {
		return x + 76, 135, w - 76
	}
	return x, 194, w
}

func (a *application) layoutPublish(x, w int32) {
	a.position(idPublishRead, x+w-104, 28, 104, 32)
	a.position(idPublishPurpose, x+w-128, 107, 128, 34)
	y := min(a.height-93, 164+62*int32(len(a.publish.rows)))
	a.position(idPublishList, x, 152, w, max(48, y-164))
	sendMessage.Call(a.controls[idPublishList], 0x1a0, 0, signed(a.s(62)))
	nx, ny, nw := a.publishNameBox(x, w)
	a.position(idPublishName, nx+10, ny+8, nw-20, 22)
	if a.publish.draft != nil {
		y = min(ny+106, a.height-93)
	}
	a.position(idPublishAction, x, y, 142, 40)
}

func (a *application) renderPublish(busy bool) {
	v := &a.publish
	show := func(id int, visibleNow, usable bool) {
		h := a.controls[id]
		visibleNow = visibleNow && a.page == "publish"
		visible(h, visibleNow)
		enabled(h, visibleNow && !busy && usable)
	}
	show(idPublishList, v.draft == nil && len(v.rows) > 0, true)
	show(idPublishName, v.draft != nil, true)
	if v.state.CanOffice && !v.state.CanShare {
		label := "连接用途"
		if v.state.PurposePending {
			label = "查看用途申请"
		} else if v.state.Purpose != devicecatalog.PurposeOffice {
			label = requestAccessAndShare
		} else {
			label = "返回连接"
		}
		setText(a.controls[idPublishPurpose], label)
	}
	show(idPublishPurpose, v.state.CanOffice && !v.state.CanShare, true)
	show(idPublishRead, v.draft == nil, true)
	item := v.current()
	label := ""
	if v.draft != nil {
		label = "提交申请"
	} else if item.Status == "active" {
		label = "停止共享"
	} else if item.Status == "pending" {
		label = "撤回申请"
	} else if item.Name != "" && item.Status == "" {
		label = "下一步"
		if item.Kind == "folder" {
			label = "选择文件夹"
		}
	}
	if label != "" {
		setText(a.controls[idPublishAction], label)
	}
	show(idPublishAction, label != "", v.draft == nil || strings.TrimSpace(textOf(a.controls[idPublishName], 64)) != "")
}

func (a *application) paintPublish(dc uintptr, x, w int32, frame func(int32, int32, int32, int32, int)) {
	v := &a.publish
	line := func(text string, y, width, h int32, font, ink uintptr, flags uintptr) {
		paintText(dc, text, rect{a.s(x), a.s(y), a.s(x + width), a.s(y + h)}, font, ink, flags)
	}
	line("分享本机应用", 68, w, 34, a.titleFont, a.kumo.textStrong, 0x24)
	if d := v.draft; d != nil {
		title, detail := shareLabel(d.Port), "管理员批准时会选择允许访问的设备。"
		if d.Kind == "folder" {
			title, detail = d.Root, "批准后，仅获准的 AI 助手可按权限查看、修改或删除文件。"
		} else if d.Kind == "rdp" || d.Kind == "ssh" || d.Port == 5900 {
			title += fmt.Sprintf(" · 本机端口 %d", v.local[d.Port])
		}
		nx, ny, nw := a.publishNameBox(x, w)
		line(title, min(112, ny-32), w, 28, a.strongFont, a.kumo.textStrong, 0x24|0x4000)
		if nx == x {
			line("显示名称", 161, w, 24, a.font, a.kumo.textDefault, 0x24)
		} else {
			line("显示名称", ny, 72, 38, a.font, a.kumo.textDefault, 0x24)
		}
		frame(nx, ny, nw, 38, idPublishName)
		if strings.TrimSpace(textOf(a.controls[idPublishName], 64)) == "" {
			detail = "请填写显示名称。"
		}
		line(detail, ny+45, w, 44, a.smallFont, a.kumo.textSubtle, 0x10|0x8000)
		return
	}
	if v.state.CanOffice && !v.state.CanShare {
		w -= 142
	}
	ink := a.kumo.textSubtle
	if v.issue != "" {
		ink = a.kumo.textWarning
	}
	line(v.hint(), 106, w, 42, a.font, ink, 0x10|0x8000)
}

func (a *application) drawPublishItem(d *drawItem) {
	if int(d.itemID) >= len(a.publish.rows) {
		return
	}
	item := a.publish.rows[d.itemID]
	r := d.bounds
	r.top += a.s(3)
	r.bottom -= a.s(3)
	ring, fill := a.kumo.line, a.kumo.base
	if d.state&1 != 0 {
		ring, fill = a.kumo.brand, a.kumo.brandTint
	}
	ringedBox(d.dc, r, ring, fill, a.s(9))
	r.left += a.s(12)
	r.right -= a.s(12)
	title, status, hint := r, r, r
	title.right -= a.s(152)
	title.top += a.s(6)
	title.bottom = title.top + a.s(22)
	status.left = title.right + a.s(8)
	status.top, status.bottom = title.top, title.bottom
	hint.top = title.bottom
	hint.bottom -= a.s(5)
	ink := a.kumo.textSubtle
	if a.publish.paused(item) {
		ink = a.kumo.textWarning
	} else if item.Status == "active" && (item.Kind == "folder" || item.Recipients > 0) {
		ink = a.kumo.textSuccess
	} else if item.Status == "pending" {
		ink = a.kumo.textWarning
	} else if item.Status == "" {
		ink = a.kumo.textLink
	}
	paintText(d.dc, item.Name, title, a.strongFont, a.kumo.textStrong, 0x24|0x8000)
	paintText(d.dc, a.publish.status(item), status, a.smallFont, ink, 0x26|0x8000)
	paintText(d.dc, a.publish.explanation(item), hint, a.smallFont, a.kumo.textSubtle, 0x24|0x4000)
	if d.state&0x10 != 0 {
		drawFocusRect.Call(d.dc, uintptr(unsafe.Pointer(&d.bounds)))
	}
}
