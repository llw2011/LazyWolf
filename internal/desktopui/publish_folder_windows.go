//go:build windows

package desktopui

import (
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/folderfs"
)

var (
	browsePublishFolder = shell.NewProc("SHBrowseForFolderW")
	publishFolderPath   = shell.NewProc("SHGetPathFromIDListEx")
	errPublishFolder    = errors.New("请选择普通的本机文件夹，避开磁盘根目录、系统目录和私人配置。")
)

// The native dialog returns an absolute selection. A directory received from
// the server is for display only and never becomes a new sharing request.
func pickPublishFolder(hwnd uintptr) (string, error) {
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != syscall.Errno(1) {
		return "", errors.New("无法打开文件夹选择器，请重试。")
	}
	defer windows.CoUninitialize()
	var display [windows.MAX_PATH]uint16
	info := struct {
		owner, root    uintptr
		display, title *uint16
		flags          uint32
		callback, data uintptr
		image          int32
	}{
		owner: hwnd, display: &display[0], title: utf("请选择要共享的本机文件夹"),
		flags: 0x0001 | 0x0010 | 0x0040 | 0x0200, // filesystem directories, edit box, new UI, no creation
	}
	pidl, _, _ := browsePublishFolder.Call(uintptr(unsafe.Pointer(&info)))
	if pidl == 0 {
		return "", nil
	}
	defer windows.CoTaskMemFree(nativeMemory(pidl))
	var path [32768]uint16
	ok, _, _ := publishFolderPath.Call(pidl, uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), 0)
	if ok == 0 {
		return "", errPublishFolder
	}
	root := windows.UTF16ToString(path[:])
	if !publishFolderOK(root, "") {
		return "", errPublishFolder
	}
	return root, nil
}

func publishFolderOK(root, dataDir string) bool {
	if len(root) > 4096 || len(filepath.VolumeName(root)) != 2 || !filepath.IsAbs(root) ||
		filepath.Dir(root) == root || filepath.Clean(root) != root || strings.TrimSpace(root) != root {
		return false
	}
	fs := folderfs.FS{Root: root, Forbidden: updateFolders(dataDir)}
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Windows, windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramData, windows.FOLDERID_LocalAppData, windows.FOLDERID_RoamingAppData} {
		path, err := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY)
		if err != nil {
			return false
		}
		fs.Forbidden = append(fs.Forbidden, path)
	}
	return fs.Check() == nil
}
