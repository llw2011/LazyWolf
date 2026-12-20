package console

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"lazywolf/internal/homebrowser/browserhost"
	"lazywolf/internal/store"
)

// Only the console administrator can request a check. A standalone check
// accepts a stored browser ID and revision, never a URL or request headers.
func (s *Server) checkBrowserSite(w http.ResponseWriter, r *http.Request) {
	var review struct {
		ApprovalKey string `json:"approval_key"`
	}
	if !decode(w, r, &review, 512) {
		return
	}
	sv, err := s.st.Service(r.PathValue("id"))
	if err != nil {
		s.storeErr(w, "check browser site", err)
		return
	}
	if !sv.IsBrowser() {
		s.storeErr(w, "check browser site", store.ErrInvalid)
		return
	}
	if review.ApprovalKey == "" || review.ApprovalKey != sv.ApprovalKey() {
		s.storeErr(w, "check browser site", store.ErrBrowserSiteChanged)
		return
	}
	wasHTTP := !sv.BrowserHTTPS
	if !s.validateWebsite(w, r, &sv, review.ApprovalKey) {
		return
	}
	if wasHTTP && sv.BrowserHTTPS {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "browser_https": true, "target_port": sv.TargetPort})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) updateBrowserSite(w http.ResponseWriter, r *http.Request) {
	var change store.BrowserSiteChange
	if !decode(w, r, &change, maxBody) {
		return
	}
	id := r.PathValue("id")
	candidate, err := s.st.ReviewBrowserSite(id, change)
	if err != nil {
		s.storeErr(w, "review browser site", err)
		return
	}
	if !s.validateWebsite(w, r, &candidate, change.ApprovalKey) {
		return
	}
	change.BrowserHTTPS, change.TargetPort = candidate.BrowserHTTPS, candidate.TargetPort
	updated, err := s.st.UpdateBrowserSite(id, change)
	if err != nil {
		auditStoreError(r, err, "", id, "")
		s.storeErr(w, "update browser site", err)
		return
	}
	auditCommitted(r, "", id, "")
	writeJSON(w, http.StatusOK, s.view(updated))
}

// One bounded chain on explicit save/check, never on input or status refresh.
// Do not turn a generic TCP publication (or a provider device) into an HTTP probe.
func (s *Server) validateWebsite(w http.ResponseWriter, r *http.Request, sv *store.Service, reviewed string) bool {
	select {
	case s.checkSlots <- struct{}{}:
		defer func() { <-s.checkSlots }()
	default:
		writeErr(w, http.StatusTooManyRequests, "browser_site_busy", "正在检查其他网页，请稍后重试。")
		return false
	}
	set := s.st.Settings()
	var err error
	if sv.IsBrowser() {
		start, invalid := sv.BrowserURL(set)
		if invalid != nil {
			s.storeErr(w, "check browser site", invalid)
			return false
		}
		var final string
		final, err = browserhost.InspectWindow(r.Context(), start, sv.BrowserCertSHA256, sv.BrowserAllowExpired)
		// Never persist a query or redirected path. Only switch the draft
		// to the secure root if that exact root was successfully loaded.
		if err == nil && !sv.BrowserHTTPS {
			if u, e := url.Parse(final); e == nil && u.Scheme == "https" && u.Hostname() == sv.TargetHost &&
				u.RequestURI() == "/" && u.Fragment == "" {
				port := uint64(443)
				if u.Port() != "" {
					port, e = strconv.ParseUint(u.Port(), 10, 16)
				}
				if e == nil && port > 0 {
					sv.BrowserHTTPS, sv.TargetPort = true, uint16(port)
				}
			}
		}
	} else {
		if sv.Kind != "" || sv.Proto != store.TCP || (sv.Port != 80 && sv.Port != 443) || sv.TargetPort == 0 {
			s.storeErr(w, "check website", store.ErrInvalid)
			return false
		}
		ip, parseErr := netip.ParseAddr(sv.TargetHost)
		if parseErr != nil || !ip.Is4() || !(ip.IsPrivate() || ip.IsLoopback()) ||
			set.DeviceCIDR.Contains(ip) || set.ServiceCIDR.Contains(ip) {
			writeErr(w, http.StatusUnprocessableEntity, "web_check_unsupported", "家庭主机无法代查这个地址，请先手动确认。")
			return false
		}
		err = browserhost.CheckWeb(r.Context(), netip.AddrPortFrom(ip, sv.TargetPort), sv.Port == 443)
	}
	if r.Context().Err() != nil {
		return false
	}
	if !s.authed(r) {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return false
	}
	if reviewed != "" {
		if latest, readErr := s.st.Service(sv.ID); readErr != nil || latest.ApprovalKey() != reviewed {
			s.storeErr(w, "check browser site", store.ErrBrowserSiteChanged)
			return false
		}
	}
	if err == nil {
		return true
	}
	var cert *browserhost.CertificateError
	if sv.IsBrowser() && errors.As(err, &cert) {
		kind, message := "browser_cert_required", "请先核对这台设备的证书。"
		if cert.Changed {
			kind, message = "browser_cert_changed", "设备证书已更换，请重新核对。"
		}
		writeJSON(w, http.StatusUnprocessableEntity, struct {
			apiError
			Certificate *browserhost.CertificateError `json:"certificate"`
		}{apiError{Error: kind, Message: message}, cert})
		return false
	}
	code, hint := "browser_site_unreachable", "家庭主机无法连接，请核对地址、端口和网站是否已启动。"
	switch {
	case errors.Is(err, browserhost.ErrPageTLS):
		code, hint = "web_site_tls", "家庭主机无法验证网站证书，请检查证书和网址。"
	case errors.Is(err, browserhost.ErrPageHTTPS):
		code, hint = "web_site_https", "网页会跳到 HTTPS，请直接填写 HTTPS 首页。"
	case errors.Is(err, browserhost.ErrPageRedirect):
		code, hint = "browser_site_redirect", "网页跳转过多或超出这台设备的范围。请填写最终首页地址。"
		if !sv.IsBrowser() {
			code, hint = "web_check_unsupported", "网页会跳转，请先手动确认最终页面。"
		}
	case errors.Is(err, browserhost.ErrPageLogin):
		code, hint = "browser_site_login", "网站要求身份验证或拒绝访问，请检查网站权限。"
	case errors.Is(err, browserhost.ErrPageHTTP):
		code, hint = "browser_site_http", "网站返回了错误，请确认首页能正常打开。"
	case errors.Is(err, browserhost.ErrPageContent):
		code, hint = "browser_site_content", "首页内容无法显示，请检查是否为可打开的 HTML 网页。"
	}
	writeErr(w, http.StatusUnprocessableEntity, code, hint)
	return false
}
