package phoneprivacy

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var roleName = regexp.MustCompile(`^android\.app\.role\.[A-Z0-9_]+$`)

func (m *Manager) roleHolders(ctx context.Context, serial string, user int) (map[string]bool, error) {
	holders := map[string]bool{}
	for _, role := range []string{"android.app.role.DIALER", "android.app.role.SMS", "android.app.role.EMERGENCY"} {
		out, err := m.shell(ctx, serial, "cmd", "role", "get-role-holders", "--user", strconv.Itoa(user), role)
		if err != nil {
			return m.dumpRoleHolders(ctx, serial, user)
		}
		for _, line := range strings.Split(out, "\n") {
			s := strings.TrimSpace(line)
			if s == "" {
				continue
			}
			if !packageName.MatchString(s) {
				return m.dumpRoleHolders(ctx, serial, user)
			}
			holders[s] = true
		}
	}
	return holders, nil
}

func (m *Manager) dumpRoleHolders(ctx context.Context, serial string, user int) (map[string]bool, error) {
	out, err := m.shell(ctx, serial, "dumpsys", "role")
	if err != nil {
		return nil, errors.New("无法读取默认应用角色，已锁定处置操作")
	}
	return parseRoleDump(out, user)
}

// Parses the platform's structured dumpsys role text. Unknown/incomplete layouts
// fail closed. Empty holders are distinct from a missing role or missing user.
// AOSP RoleUserState.dump emits one holders field per member, so a complete role
// block with no holders is a valid empty role, not a missing status field:
// https://android.googlesource.com/platform/frameworks/base/+/a5d44e888dd8/services/core/java/com/android/server/role/RoleUserState.java
func parseRoleDump(text string, wantUser int) (map[string]bool, error) {
	fail := func() (map[string]bool, error) {
		return nil, errors.New("默认应用角色状态无法完整确认，已锁定处置操作")
	}
	depth, userDepth, rolesDepth, roleDepth := 0, -1, -1, -1
	currentUser := -1
	currentRole := ""
	var currentHolders []string
	foundUsers := 0
	roles := map[string]bool{}
	result := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if line == "}" || line == "]" || line == "}," || line == "]," {
			if depth <= 0 {
				return fail()
			}
			if depth == roleDepth {
				if currentRole == "" {
					return fail()
				}
				if currentUser == wantUser {
					if roles[currentRole] {
						return fail()
					}
					roles[currentRole] = true
					for _, pkg := range currentHolders {
						result[pkg] = true
					}
				}
				roleDepth = -1
				currentRole = ""
				currentHolders = nil
			}
			if depth == rolesDepth {
				rolesDepth = -1
			}
			if depth == userDepth {
				currentUser = -1
				userDepth = -1
			}
			depth--
			continue
		}
		if strings.HasPrefix(line, "user_id=") {
			if userDepth >= 0 || roleDepth >= 0 || depth == 0 {
				return fail()
			}
			u, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "user_id=")))
			if err != nil || u < 0 {
				return fail()
			}
			currentUser = u
			userDepth = depth
			if u == wantUser {
				foundUsers++
			}
			continue
		}
		if line == "roles=[" {
			if userDepth < 0 || depth != userDepth || rolesDepth >= 0 {
				return fail()
			}
			depth++
			rolesDepth = depth
			continue
		}
		if strings.HasSuffix(line, "{") || strings.HasSuffix(line, "[") {
			depth++
			if rolesDepth >= 0 && depth == rolesDepth+1 {
				if line != "{" || roleDepth >= 0 {
					return fail()
				}
				roleDepth = depth
			}
			continue
		}
		if roleDepth >= 0 {
			switch {
			case strings.HasPrefix(line, "name="):
				if currentRole != "" {
					return fail()
				}
				currentRole = strings.TrimSpace(strings.TrimPrefix(line, "name="))
				if !roleName.MatchString(currentRole) {
					return fail()
				}
			case strings.HasPrefix(line, "holders="):
				value := strings.TrimSpace(strings.TrimPrefix(line, "holders="))
				if strings.HasPrefix(value, "[") {
					if !strings.HasSuffix(value, "]") {
						return fail()
					}
					value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
				}
				if value != "" {
					for _, item := range strings.Split(value, ",") {
						pkg := strings.TrimSpace(item)
						if !packageName.MatchString(pkg) {
							return fail()
						}
						currentHolders = append(currentHolders, pkg)
					}
				}
			default:
				return fail()
			}
		}
	}
	if depth != 0 || foundUsers != 1 || userDepth >= 0 || roleDepth >= 0 {
		return fail()
	}
	for _, required := range []string{"android.app.role.DIALER", "android.app.role.SMS", "android.app.role.EMERGENCY"} {
		if !roles[required] {
			return fail()
		}
	}
	return result, nil
}
