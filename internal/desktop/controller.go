// Package desktop supplies the local desktop client without starting an HTTP
// server, changing system routes or touching server administration settings.
package desktop

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/lock"
	"lazywolf/internal/store"
)

const (
	StateIdle         = "idle"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateReconnecting = "reconnecting"
	StateOffline      = "offline"
	StateStopping     = "stopping"
	StateError        = "error"
	StateRevoked      = "revoked"
)

// Errors intentionally contain no pasted connection code, configuration,
// filesystem path, endpoint, key or raw network response.
var (
	ErrClosed          = errors.New("客户端已关闭")
	ErrBusy            = errors.New("请先断开当前连接，或等待操作完成")
	ErrProfile         = errors.New("连接配置无效，请重新导入")
	ErrNoProfile       = errors.New("请先接受邀请或导入配置")
	ErrNotConnected    = errors.New("请先连接，再刷新应用列表")
	ErrDataDir         = errors.New("无法读取本机连接目录")
	ErrImport          = errors.New("无法导入配置，请检查文件内容和本机保存权限")
	ErrClaim           = errors.New("接受邀请失败，请检查网络或获取新的邀请")
	ErrCodeUsed        = errors.New("邀请已使用、已过期或无效，请获取新的邀请")
	ErrClaimUncertain  = errors.New("接受邀请的结果未确认，请联系管理员核对设备后重新发送邀请")
	ErrClaimThrottled  = errors.New("请求过于频繁，请稍后再试")
	ErrOldServer       = errors.New("服务端版本过旧，请更新服务端或导入配置文件")
	ErrCode            = errors.New("请输入包含证书指纹的完整邀请")
	ErrInUse           = errors.New("此连接正在使用，请先停止其他客户端")
	ErrManagedConnect  = errors.New("已启用开机连接，请点「托盘菜单」查看或连接")
	ErrManagedEdit     = errors.New("请先关闭「开机连接」，再修改或删除此连接")
	ErrSave            = errors.New("无法保存连接设置")
	ErrRemove          = errors.New("无法删除连接，请确认其他客户端已停止")
	ErrConnect         = errors.New("无法启动连接，请检查配置和本机端口")
	ErrSecrets         = errors.New("无法读取密钥，请使用原 Windows 账户或重新接受邀请")
	ErrNoEndpoint      = errors.New("配置缺少服务器地址，请重新导入完整配置")
	ErrManualNeeded    = errors.New("此配置没有应用目录，请在「连接设置」里添加手动转发")
	ErrCatalog         = errors.New("无法获取应用列表，请检查网络后重新连接")
	ErrRevoked         = errors.New("设备授权无效，请联系管理员")
	ErrTooManyServices = errors.New("应用数量超过客户端上限，请联系管理员精简授权")
)

// ProfileSummary is deliberately smaller than client.Profile. It contains no
// key, certificate pin, device credential or console origin.
type ProfileSummary struct {
	Name    string
	InUse   bool // An external lock is held or unverifiable. Not a tunnel state.
	Invalid bool
}

// Service is a launch action. ID survives reconnects;
// LocalAddress is ephemeral and must never be persisted into a profile.
// Only http/https have a URL. A browser window has no local address at all.
type Service struct {
	ID           string
	Name         string
	Kind         string
	Protocol     string
	LocalAddress string
	URL          string
}

// Snapshot is an immutable UI value. The controller never gives the UI a
// mutable profile, a secret, a remote target address or a connection code.
type Snapshot struct {
	Revision uint64
	Profiles []ProfileSummary
	Selected string
	Active   string
	State    string
	Busy     bool
	Message  string
	Services []Service
}

// Controller owns at most one tunnel. All IO methods can block and should be
// called outside the native UI thread. notify is called in order by one worker;
// it should only enqueue a native UI update and return promptly. Slow observers
// receive the latest snapshot, with intermediate snapshots coalesced.
type Controller struct {
	dataDir       string
	opMu          sync.Mutex
	mu            sync.Mutex
	state         Snapshot
	closed        bool
	stopVersion   uint64             // explicit stop wins over an in-flight reconnect
	accessVersion uint64             // latest selection, edit, start or foreground check
	editCancel    context.CancelFunc // current claim; guarded by mu
	session       *session
	events        chan Snapshot
	done          chan struct{}
	// Dependency injection stays private: tests never need a real VPN peer.
	start   func(context.Context, *client.Profile, *client.Secrets, string, client.RunOptions) (runningTunnel, error)
	fetch   func(context.Context, *client.Profile, *client.Secrets) (devicecatalog.Reply, error)
	managed func(data, name string) bool
}

type runningTunnel interface {
	Close() error
	Snapshot() client.LiveStatus
}

type session struct {
	identity    accessIdentity
	ctx         context.Context
	cancel      context.CancelFunc
	tunnel      runningTunnel
	lock        *lock.Lock
	stopContext func() bool
	ready       bool      // guarded by Controller.mu
	stopping    bool      // guarded by Controller.mu
	revoked     bool      // an explicit refusal belongs to this session only
	lastStatus  time.Time // guarded by Controller.mu
}

// New only reads local profile metadata. It does not create a data directory,
// load a key, connect to a server, bind a port or start a tunnel.
func New(dataDir string, notify func(Snapshot)) (*Controller, error) {
	if dataDir == "" || !filepath.IsAbs(dataDir) {
		return nil, ErrDataDir
	}
	c := &Controller{
		dataDir: filepath.Clean(dataDir), state: Snapshot{State: StateIdle},
		events: make(chan Snapshot, 1), done: make(chan struct{}),
		managed: clientserviceid.Managed,
		start: func(ctx context.Context, p *client.Profile, s *client.Secrets, dir string, opt client.RunOptions) (runningTunnel, error) {
			return client.StartTunnel(ctx, p, s, dir, opt)
		},
		fetch: nil, // set below; method value needs the constructed receiver
	}
	c.fetch = c.fetchAndRememberPrefix
	if err := c.refreshLocked(""); err != nil {
		return nil, err
	}
	go c.dispatch(notify)
	return c, nil
}

// fetchAndRememberPrefix reads the catalog and, when a well-known public
// API prefix is discovered (or already stored), writes it back to the
// profile so later connects skip a root-path 404. Save failures are
// ignored: the catalog already succeeded and the tunnel can start.
func (c *Controller) fetchAndRememberPrefix(ctx context.Context, p *client.Profile, s *client.Secrets) (devicecatalog.Reply, error) {
	r, used, err := client.FetchDesktopCatalog(ctx, p, s)
	if err != nil {
		return r, err
	}
	rememberAPIPrefix(c.dataDir, p, used)
	return r, nil
}

func rememberAPIPrefix(dataDir string, p *client.Profile, used string) {
	if p == nil || dataDir == "" {
		return
	}
	prefix, err := devicecatalog.CanonicalAPIPrefix(used)
	// Persist only a discovered public mount. A successful root-path
	// read (used == "") must not wipe a prefix already on disk.
	if err != nil || prefix == "" || prefix == p.APIPrefix {
		return
	}
	// Use the authenticated mount for this connection even on read-only
	// storage. Otherwise the catalog watch and window dial use the wrong URL.
	p.APIPrefix = prefix
	_ = client.Save(dataDir, p)
}

func (c *Controller) dispatch(notify func(Snapshot)) {
	for {
		select {
		case <-c.done:
			return
		case s := <-c.events:
			select {
			case <-c.done:
				return
			default:
			}
			if notify != nil {
				notify(s)
			}
		}
	}
}

func cloneSnapshot(s Snapshot) Snapshot {
	s.Profiles = slices.Clone(s.Profiles)
	s.Services = slices.Clone(s.Services)
	return s
}

func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneSnapshot(c.state)
}

// publishLocked never waits for a UI callback and does not spawn a goroutine
// per event. Holding mu makes revision order and channel replacement atomic.
func (c *Controller) publishLocked() {
	c.state.Revision++
	if c.closed {
		return
	}
	s := cloneSnapshot(c.state)
	select {
	case c.events <- s:
	default:
		select {
		case <-c.events:
		default:
		}
		c.events <- s
	}
}

func (c *Controller) idleLocked() error {
	if c.closed {
		return ErrClosed
	}
	if c.state.Busy || c.session != nil {
		return ErrBusy
	}
	return nil
}

// refreshLocked holds opMu after construction. It never holds mu during IO.
func (c *Controller) refreshLocked(selectName string) error {
	names, err := client.List(c.dataDir)
	if err != nil {
		return ErrDataDir
	}
	profiles := make([]ProfileSummary, 0, len(names))
	for _, name := range names {
		_, err := client.Load(c.dataDir, name)
		s := ProfileSummary{Name: name, Invalid: err != nil}
		dir, _ := client.Dir(c.dataDir, name)
		running, err := client.Running(dir)
		s.InUse = running || err != nil
		profiles = append(profiles, s)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	c.state.Profiles = profiles
	if selectName != "" {
		c.state.Selected = selectName
	}
	if !slices.ContainsFunc(profiles, func(p ProfileSummary) bool { return p.Name == c.state.Selected }) {
		c.state.Selected = ""
		if len(profiles) > 0 {
			c.state.Selected = profiles[0].Name
		}
	}
	c.publishLocked()
	return nil
}

func (c *Controller) Select(name string) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.idleLocked(); err != nil {
		return err
	}
	if !slices.ContainsFunc(c.state.Profiles, func(p ProfileSummary) bool { return p.Name == name }) {
		return ErrNoProfile
	}
	c.state.Selected = name
	c.accessVersion++
	c.state.State, c.state.Message = StateIdle, ""
	c.state.Services = nil
	c.publishLocked()
	return nil
}

func (c *Controller) beginEdit() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.idleLocked(); err != nil {
		return err
	}
	c.state.Busy, c.state.Message = true, ""
	c.accessVersion++
	c.publishLocked()
	return nil
}

func (c *Controller) finishEdit(name string, err error) error {
	if err == nil {
		if refreshErr := c.refreshLocked(name); refreshErr != nil {
			err = refreshErr
		}
	}
	c.mu.Lock()
	c.state.Busy = false
	c.state.State, c.state.Message = StateIdle, ""
	if err != nil && !errors.Is(err, context.Canceled) {
		c.state.State, c.state.Message = StateError, err.Error()
	}
	c.publishLocked()
	c.mu.Unlock()
	return err
}

func (c *Controller) nextName() (string, error) {
	for n := 1; n <= 10000; n++ {
		name := client.DefaultName
		if n > 1 {
			name += "-" + strconv.Itoa(n)
		}
		dir, _ := client.Dir(c.dataDir, name)
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			return name, nil
		} else if err != nil {
			return "", ErrDataDir
		}
	}
	return "", ErrSave
}

// Claim accepts the complete pinned connection code, never a naked untrusted
// URL. It uses the existing client-generated key and DPAPI claim path.
func (c *Controller) Claim(ctx context.Context, code string) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if err := c.beginEdit(); err != nil {
		return err
	}
	claimCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.editCancel = cancel
	if c.closed {
		cancel()
	}
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		c.editCancel = nil
		c.mu.Unlock()
	}()
	if claimCtx.Err() != nil {
		return c.finishEdit("", context.Canceled)
	}
	link, pin, err := client.ResolveClaimInput(code, "")
	if err != nil {
		return c.finishEdit("", ErrCode)
	}
	name, err := c.nextName()
	if err != nil {
		return c.finishEdit("", err)
	}
	if _, err = client.Claim(claimCtx, c.dataDir, name, link, pin, client.ClaimOptions{}); err != nil {
		if claimCtx.Err() != nil {
			return c.finishEdit("", context.Canceled)
		}
		return c.finishEdit("", claimError(err))
	}
	return c.finishEdit(name, nil)
}

func claimError(err error) error {
	switch claimclient.FailureOf(err) {
	case claimclient.FailureGone:
		return ErrCodeUsed
	case claimclient.FailureUncertain, claimclient.FailureReply:
		return ErrClaimUncertain
	case claimclient.FailureThrottled:
		return ErrClaimThrottled
	case claimclient.FailureOldServer:
		return ErrOldServer
	default:
		return ErrClaim
	}
}

// Import owns and wipes a copy; the caller must also wipe its original input.
func (c *Controller) Import(conf []byte) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if err := c.beginEdit(); err != nil {
		return err
	}
	if len(conf) == 0 || len(conf) > 1<<20 {
		return c.finishEdit("", ErrImport)
	}
	b := slices.Clone(conf)
	defer clear(b)
	name, err := c.nextName()
	if err != nil {
		return c.finishEdit("", err)
	}
	if _, err = client.Import(c.dataDir, name, b); err != nil {
		return c.finishEdit("", ErrImport)
	}
	return c.finishEdit(name, nil)
}

func (c *Controller) Remove(name string) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if err := c.beginEdit(); err != nil {
		return err
	}
	if client.ValidName(name) != nil {
		return c.finishEdit("", ErrProfile)
	}
	if err := client.Remove(c.dataDir, name); errors.Is(err, client.ErrServiceManaged) {
		return c.finishEdit("", ErrManagedEdit)
	} else if err != nil {
		return c.finishEdit("", ErrRemove)
	}
	return c.finishEdit("", nil)
}

// ManualForwards is the advanced compatibility path for imported and older
// profiles. The returned slice is owned by the caller and contains no key.
func (c *Controller) ManualForwards(name string) ([]client.Forward, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	p, err := client.Load(c.dataDir, name)
	if err != nil {
		return nil, ErrProfile
	}
	return slices.Clone(p.Forwards), nil
}

func (c *Controller) SaveManualForwards(name string, forwards []client.Forward) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if err := c.beginEdit(); err != nil {
		return err
	}
	p, err := client.Load(c.dataDir, name)
	if err != nil {
		return c.finishEdit("", ErrProfile)
	}
	dir, _ := client.Dir(c.dataDir, name)
	l, err := lock.Acquire(filepath.Join(dir, client.LockFile))
	if err != nil {
		return c.finishEdit("", ErrInUse)
	}
	defer l.Release()
	if c.managed(c.dataDir, name) {
		return c.finishEdit("", ErrManagedEdit)
	}
	// Re-read after locking, so a CLI edit between the first read and lock
	// acquisition is preserved rather than silently overwritten.
	p, err = client.Load(c.dataDir, name)
	if err != nil {
		return c.finishEdit("", ErrProfile)
	}
	p.Forwards = slices.Clone(forwards)
	if err := p.Validate(); err != nil {
		return c.finishEdit("", ErrProfile)
	}
	if err := client.Save(c.dataDir, p); err != nil {
		return c.finishEdit("", ErrSave)
	}
	// Release before refresh, so this short edit lock is not shown as a run.
	_ = l.Release()
	return c.finishEdit("", nil)
}

// Connect starts the selected profile. ctx must live for the desired session
// lifetime, e.g. the native window's context, rather than one UI event handler.
// Cancel, Disconnect and Close all close listeners and release the CLI lock.
func (c *Controller) Connect(ctx context.Context) error {
	c.mu.Lock()
	stopVersion := c.stopVersion
	c.mu.Unlock()
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.connectLocked(ctx, stopVersion)
}

// RefreshServices is an explicit UI action, not a timer. Rebuilding the local
// listeners closes existing service connections and fetches current grants.
// Revoked devices stay disconnected; no cached catalog is used on failure.
func (c *Controller) RefreshServices(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	s := c.session
	if s == nil {
		c.mu.Unlock()
		return ErrNotConnected
	}
	if s.stopping || s.ctx.Err() != nil {
		c.mu.Unlock()
		return context.Canceled
	}
	stopVersion := c.stopVersion
	s.stopping = true
	c.state.State, c.state.Busy = StateStopping, true
	c.publishLocked()
	c.mu.Unlock()
	c.finishSession(s, nil)
	return c.connectLocked(ctx, stopVersion)
}

func (c *Controller) connectLocked(ctx context.Context, stopVersion uint64) error {
	c.mu.Lock()
	if stopVersion != c.stopVersion {
		c.mu.Unlock()
		return context.Canceled
	}
	if err := c.idleLocked(); err != nil {
		c.mu.Unlock()
		return err
	}
	name := c.state.Selected
	if name == "" {
		c.mu.Unlock()
		return ErrNoProfile
	}
	runCtx, cancel := context.WithCancel(ctx)
	s := &session{ctx: runCtx, cancel: cancel}
	c.session = s
	c.accessVersion++
	c.state.Active, c.state.State, c.state.Busy = name, StateConnecting, true
	c.state.Message, c.state.Services = "", nil
	c.publishLocked()
	c.mu.Unlock()
	if err := c.startSession(s, name); err != nil {
		c.finishSession(s, err)
		return err
	}
	c.mu.Lock()
	s.ready = true
	stopping := s.stopping || s.ctx.Err() != nil || c.closed
	c.mu.Unlock()
	if stopping {
		c.finishSession(s, nil)
		return context.Canceled
	}
	c.onStatus(s, s.tunnel.Snapshot())
	s.stopContext = context.AfterFunc(s.ctx, func() { _ = c.stopSession(s) })
	return nil
}

func (c *Controller) startSession(s *session, name string) error {
	if s.ctx.Err() != nil {
		return context.Canceled
	}
	p, err := client.Load(c.dataDir, name)
	if err != nil {
		return ErrProfile
	}
	dir, _ := client.Dir(c.dataDir, name)
	s.lock, err = lock.Acquire(filepath.Join(dir, client.LockFile))
	if err != nil {
		return ErrInUse
	}
	if c.managed(c.dataDir, name) {
		return ErrManagedConnect
	}
	p, err = client.Load(c.dataDir, name)
	if err != nil {
		return ErrProfile
	}
	if len(p.Endpoints) == 0 {
		return ErrNoEndpoint
	}
	s.identity = identityOf(p)
	secrets, err := client.LoadSecrets(dir)
	if err != nil {
		return ErrSecrets
	}
	defer secrets.Zero()
	var catalogReply devicecatalog.Reply
	if p.CatalogVersion != 0 {
		reply, err := c.fetch(s.ctx, p, &secrets)
		if err != nil {
			if errors.Is(err, devicecatalog.ErrDeviceUnauthorized) {
				return ErrRevoked
			}
			if s.ctx.Err() != nil {
				return context.Canceled
			}
			return ErrCatalog
		}
		if reply.Validate() != nil {
			return ErrCatalog
		}
		catalogReply = reply
		// The catalog is the authorization source for catalog-aware profiles.
		// Keep compatible fixed listeners only for services still listed;
		// historical forwards remain on disk for old clients but are inactive.
		runtimeProfile := *p
		runtimeProfile.Forwards, err = authorizedForwards(p, reply.Services)
		if err != nil {
			return err
		}
		p = &runtimeProfile
	} else if len(p.Forwards) == 0 {
		return ErrManualNeeded
	}
	if s.ctx.Err() != nil {
		return context.Canceled
	}
	runOpt := client.RunOptions{
		HTTPServices:         httpServiceTargets(p.Forwards),
		BindAddr:             endpointBindAddr(p.Endpoints),
		OnStatus:             func(st client.LiveStatus) { c.onStatus(s, st) },
		OnDeviceUnauthorized: func() { c.denySession(s) },
	}
	// One live launcher owns the ephemeral listeners in either connection
	// mode. Never merge an earlier service list back into a revoked snapshot.
	runOpt.EnableCatalogServices(catalogReply)
	// Follow the console connect_path from the catalog fetch above.
	if store.NormConnectPath(catalogReply.ConnectPath) == store.ConnectPathEnhanced {
		runOpt.Enhanced = true
		if cidr, err := netip.ParsePrefix(catalogReply.DeviceCIDR); err == nil {
			p.AllowedIPs = client.WithDeviceRoutes(p.AllowedIPs, cidr.Masked())
		}
		if dial, err := client.LoadRelayDial(dir, p); err == nil {
			runOpt.Relay = dial
			defer clear(runOpt.Relay.Secret)
		}
	}
	s.tunnel, err = c.start(s.ctx, p, &secrets, dir, runOpt)
	if err != nil {
		if s.ctx.Err() != nil {
			return context.Canceled
		}
		return ErrConnect
	}
	return nil
}

// endpointBindAddr narrows the UDP bind only when every already validated
// endpoint is an IPv4 loopback literal. A mixed list or any hostname retains
// the normal bind so endpoint failover can still reach remote servers. This
// does no DNS lookup and never rewrites the endpoint list or system routes.
func endpointBindAddr(endpoints []string) netip.Addr {
	if len(endpoints) == 0 {
		return netip.Addr{}
	}
	for _, endpoint := range endpoints {
		address, err := netip.ParseAddrPort(endpoint)
		if err != nil || !address.Addr().Is4() || !address.Addr().IsLoopback() || address.Port() == 0 {
			return netip.Addr{}
		}
	}
	return netip.MustParseAddr("127.0.0.1")
}

// Check the running tunnel, not just a cached UI notification. A catalog
// push may have withdrawn an app since the last coalesced status update.
func (c *Controller) CanLaunch(want Service) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canLaunchLocked(want)
}

func (c *Controller) canLaunchLocked(want Service) bool {
	s := c.session
	if c.closed || s == nil || !s.ready || s.stopping || s.ctx.Err() != nil || !slices.Contains(c.state.Services, want) {
		return false
	}
	live := s.tunnel.Snapshot()
	if !live.Connected || live.NoNetwork {
		return false
	}
	return slices.Contains(serviceList(live), want)
}

func (c *Controller) onStatus(s *session, st client.LiveStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.session != s || s.stopping || !s.ready || s.ctx.Err() != nil {
		return
	}
	if !st.Updated.IsZero() && st.Updated.Before(s.lastStatus) {
		return
	}
	if !st.Updated.IsZero() {
		s.lastStatus = st.Updated
	}
	c.state.Busy, c.state.Message = false, ""
	c.state.Services = nil
	switch {
	case st.NoNetwork:
		c.state.State = StateOffline
	case st.Connected:
		c.state.State = StateConnected
		c.state.Services = serviceList(st)
	case !st.LastHandshake.IsZero() || st.GaveUp || st.HandshakeRetries > 0:
		c.state.State = StateReconnecting
	default:
		c.state.State = StateConnecting
	}
	c.publishLocked()
}

// Disconnect cancels an in-flight catalog fetch before waiting for its cleanup.
// A late callback is discarded by session identity and the stopping marker.
func (c *Controller) Disconnect() error {
	c.mu.Lock()
	c.stopVersion++
	s := c.session
	closed := c.closed
	if s != nil {
		s.stopping = true
	}
	c.mu.Unlock()
	if s == nil {
		if closed {
			return ErrClosed
		}
		return nil
	}
	return c.stopSession(s)
}

func (c *Controller) stopSession(s *session) error {
	c.mu.Lock()
	if c.session != s {
		c.mu.Unlock()
		return nil
	}
	s.stopping = true
	c.state.State, c.state.Busy = StateStopping, true
	if s.revoked {
		c.state.State, c.state.Services = StateRevoked, nil
	}
	c.publishLocked()
	c.mu.Unlock()
	s.cancel()
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	current := c.session == s
	c.mu.Unlock()
	if current {
		c.finishSession(s, nil)
	}
	return nil
}

// finishSession runs with opMu held. It invalidates the session before closing
// resources, because tunnel shutdown may itself produce status notifications.
func (c *Controller) finishSession(s *session, err error) {
	c.mu.Lock()
	if c.session != s {
		c.mu.Unlock()
		return
	}
	active := c.state.Active
	c.session = nil
	c.state.Busy = true
	c.mu.Unlock()
	s.cancel()
	if s.stopContext != nil {
		s.stopContext()
	}
	if s.tunnel != nil {
		_ = s.tunnel.Close()
	}
	if s.lock != nil {
		_ = s.lock.Release()
	}
	// A failed acquisition must not make an external CLI holder disappear
	// from the UI. Check the actual lock again after our own release.
	running := false
	if dir, err := client.Dir(c.dataDir, active); err == nil {
		held, err := client.Running(dir)
		running = held || err != nil
	}
	c.mu.Lock()
	c.state.Active, c.state.State, c.state.Busy = "", StateIdle, false
	c.state.Services, c.state.Message = nil, ""
	if err != nil && !errors.Is(err, context.Canceled) {
		c.state.State, c.state.Message = StateError, err.Error()
	}
	if s.revoked || errors.Is(err, ErrRevoked) {
		c.state.State, c.state.Message = StateRevoked, ""
	}
	for i := range c.state.Profiles {
		if c.state.Profiles[i].Name == active {
			c.state.Profiles[i].InUse = running
		}
	}
	c.publishLocked()
	c.mu.Unlock()
}

// Close stops the current tunnel and event delivery. It does not revoke the
// device, remove a profile or change any other process, network or device.
func (c *Controller) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	if c.editCancel != nil {
		c.editCancel()
	}
	s := c.session
	if s != nil {
		s.stopping = true
		s.cancel()
	}
	c.mu.Unlock()
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if s != nil {
		c.finishSession(s, nil)
	}
	return nil
}
