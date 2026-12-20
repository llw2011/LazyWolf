package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFolderAppCreateAndReload(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "电脑", true)
	root := t.TempDir()
	sv, err := s.AddFolderApp("家庭文档", d.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	if !sv.IsFolder() || sv.FolderDeviceID != d.ID || sv.Port != 0 || sv.TargetHost != "" {
		t.Fatalf("folder service: %+v", sv)
	}
	if err := s.AddGrant(d.ID, sv.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("grant folder: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"version": 12`)) || !bytes.Contains(data, []byte(`"kind": "folder"`)) {
		t.Fatal("state missing v9 folder fields")
	}
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, err := s2.Service(sv.ID)
	if err != nil || !got.IsFolder() || got.FolderRoot != filepath.Clean(root) {
		t.Fatalf("reload: %+v %v", got, err)
	}
}

func TestFolderAppRejectsPendingDeviceAndDataDir(t *testing.T) {
	s, dir := open(t)
	pending := mustDevice(t, s, "未激活", false)
	if _, err := s.AddFolderApp("早了", pending.ID, t.TempDir()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("pending: %v", err)
	}
	if _, err := s.AddFolderApp("相对", mustDevice(t, s, "电脑", true).ID, "docs"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("relative: %v", err)
	}
	if _, err := s.AddFolderApp("数据目录", mustDevice(t, s, "二号", true).ID, dir); !errors.Is(err, ErrInvalid) {
		t.Fatalf("data dir: %v", err)
	}
}

func TestFolderAppRejectsDataDirParentAndChild(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "电脑", true)
	inside := filepath.Join(dir, "notes")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(dir)
	sibling := t.TempDir()
	if _, err := s.AddFolderApp("正是数据目录", d.ID, dir); !errors.Is(err, ErrInvalid) {
		t.Fatalf("exact data dir: %v", err)
	}
	if _, err := s.AddFolderApp("数据目录内", d.ID, inside); !errors.Is(err, ErrInvalid) {
		t.Fatalf("inside data dir: %v", err)
	}
	if _, err := s.AddFolderApp("数据目录的上一级", d.ID, parent); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parent of data dir: %v", err)
	}
	sv, err := s.AddFolderApp("旁边的目录", d.ID, sibling)
	if err != nil || !sv.IsFolder() {
		t.Fatalf("sibling should be allowed: %+v %v", sv, err)
	}
}

func TestFolderProposalConfirmAndReject(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "电脑", true)
	root := t.TempDir()
	tok, _, err := s.CreateAgentToken("助手", []string{ScopeFilesWrite}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.ProposeFolderApp("建议文档", d.ID, root, tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == "" || !strings.HasPrefix(p.ID, "fpr_") || len(s.Services()) != 0 {
		t.Fatalf("proposal created a service: %+v %#v", p, s.Services())
	}
	if err := s.RejectFolderProposal("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing reject: %v", err)
	}
	p2, err := s.ProposeFolderApp("确认文档", d.ID, root, tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := s.ConfirmFolderProposal(p2.ID)
	if err != nil || !sv.IsFolder() || sv.Name != "确认文档" {
		t.Fatalf("confirm: %+v %v", sv, err)
	}
	if len(s.FolderProposals()) != 1 {
		t.Fatalf("left proposals: %+v", s.FolderProposals())
	}
	if err := s.RejectFolderProposal(p.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(s.FolderProposals()); n != 0 {
		t.Fatalf("still pending: %d", n)
	}
}

func TestMigrateV7ToV8FolderApps(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "电脑", true)
	mustService(t, s, "SSH", 22)
	s.Close()
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	v7 := withoutRelaySettings(bytes.Replace(data, []byte(`"version": 12,`), []byte(`"version": 7,`), 1))
	if err := os.WriteFile(filepath.Join(dir, FileName), v7, 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(s2.Warnings(), "\n")
	s2.Close()
	if !strings.Contains(w, "v7 to v12") || !strings.Contains(w, "authorized folder apps") {
		t.Fatalf("warnings: %s", w)
	}
	got, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte(`"version": 12,`)) {
		t.Fatal("not rewritten as v12")
	}
}

func TestV7WithFolderFieldsRefused(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "电脑", true)
	mustService(t, s, "SSH", 22)
	s.Close()
	live, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	v7kind := withoutRelaySettings(bytes.Replace(live, []byte(`"version": 12,`), []byte(`"version": 7,`), 1))
	v7kind = bytes.Replace(v7kind, []byte(`"name": "SSH"`), []byte(`"kind": "folder", "name": "SSH"`), 1)
	if err := os.WriteFile(filepath.Join(dir, FileName), v7kind, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("v7 with kind: %v", err)
	}
	// Restore a clean v7 and inject proposals.
	v7prop := withoutRelaySettings(bytes.Replace(live, []byte(`"version": 12,`), []byte(`"version": 7,`), 1))
	v7prop = bytes.Replace(v7prop, []byte(`"folder_proposals": []`), []byte(`"folder_proposals": [{"id":"fpr_x","name":"文档","device_id":"dev_x","root":"C:\\x","created_at":"2026-11-29T00:00:00Z"}]`), 1)
	if !bytes.Contains(v7prop, []byte(`"folder_proposals": [`)) {
		t.Fatal("test fixture could not inject proposals")
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), v7prop, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("v7 with proposals: %v", err)
	}
}
