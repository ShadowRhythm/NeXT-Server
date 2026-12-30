package nextserver

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/common/abuse"
	"github.com/The-NeXT-Project/NeXT-Server/common/limit"
	"github.com/The-NeXT-Project/NeXT-Server/constant"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

var errIPLimitCooldown = E.New("ip limit cooldown")

// userState is the accounting for one panel user. Connections hold on to the
// state they started with, so traffic is never counted against a fresh object.
type userState struct {
	id int
	// ctx is canceled when the panel stops serving the user, which closes
	// their open connections.
	ctx    context.Context
	cancel context.CancelFunc
	// scope ends the user's open connections when canceled: with ctx, or
	// when they are banned, after which a fresh scope takes the new ones.
	scope atomic.Pointer[connectionScope]
	abuse abuse.Tracker

	upload   atomic.Int64
	download atomic.Int64
	// Pre-built single-element counter slices reused on every connection.
	uploadCounters   []*atomic.Int64
	downloadCounters []*atomic.Int64
	// limiter is nil when neither the user nor the node has a speed limit.
	limiter         atomic.Pointer[limit.Limiter]
	speedLimit      atomic.Uint64
	dialer          atomic.Pointer[userDialer]
	ipv6Eligible    atomic.Bool
	ipv6IdleReset   time.Duration
	ipv6Epoch       int  // Owned by userTable.update.
	ipv6DialerDirty bool // Owned by userTable.update.

	access           sync.Mutex
	ipLimit          int
	ips              map[netip.Addr]*ipActivity
	cooldowns        map[netip.Addr]time.Time
	seq              uint64
	active           int
	connectedSince   time.Time
	connectedTotal   time.Duration
	lastDisconnected time.Time
}

type userDialer struct {
	dialer N.Dialer
}

type connectionScope struct {
	ctx    context.Context
	cancel context.CancelFunc
}

type ipActivity struct {
	active    int
	firstSeen time.Time
	lastSeen  time.Time
	seq       uint64
	scope     *connectionScope
}

func newUserState(ctx context.Context, id int) *userState {
	state := &userState{id: id}
	state.uploadCounters = []*atomic.Int64{&state.upload}
	state.downloadCounters = []*atomic.Int64{&state.download}
	state.ctx, state.cancel = context.WithCancel(ctx)
	state.closeConnections()
	return state
}

// connectionContext is canceled when the user's open connections must close.
func (u *userState) connectionContext() context.Context {
	return u.scope.Load().ctx
}

// closeConnections closes the user's open connections and keeps serving them.
func (u *userState) closeConnections() {
	ctx, cancel := context.WithCancel(u.ctx)
	if previous := u.scope.Swap(&connectionScope{ctx: ctx, cancel: cancel}); previous != nil {
		previous.cancel()
	}
}

func (u *userState) getDialer() N.Dialer {
	if holder := u.dialer.Load(); holder != nil {
		return holder.dialer
	}
	return nil
}

func (u *userState) setDialer(d N.Dialer) {
	if d == nil {
		u.dialer.Store(nil)
		return
	}
	u.dialer.Store(&userDialer{dialer: d})
}

func (u *userState) setSpeedLimit(bytesPerSecond uint64) {
	if u.speedLimit.Load() == bytesPerSecond {
		return
	}
	u.speedLimit.Store(bytesPerSecond)
	current := u.limiter.Load()
	switch {
	case bytesPerSecond == 0:
		u.limiter.Store(nil)
	case current == nil:
		u.limiter.Store(limit.New(bytesPerSecond))
	default:
		current.SetLimit(bytesPerSecond)
	}
}

// maxTrackedIPs bounds how many distinct source addresses one user accumulates
// between online reports when ipLimit == 0 (e.g. against IPv6 /64 source-address rotation).
const maxTrackedIPs = 512

func (u *userState) setIPLimit(limit int) {
	if limit < 0 {
		limit = 0
	}
	u.access.Lock()
	u.ipLimit = limit
	if limit > 0 {
		u.evictToCapacityLocked(limit, time.Now(), constant.DefaultIPLimitCooldown, netip.Addr{})
	}
	u.access.Unlock()
}

func newIPActivity(parent context.Context, now time.Time, seq uint64) *ipActivity {
	ctx, cancel := context.WithCancel(parent)
	return &ipActivity{
		firstSeen: now,
		lastSeen:  now,
		seq:       seq,
		scope:     &connectionScope{ctx: ctx, cancel: cancel},
	}
}

func isMoreEvictable(candidate, current *ipActivity) bool {
	if (candidate.active == 0) != (current.active == 0) {
		return candidate.active == 0
	}
	if candidate.active == 0 {
		if !candidate.lastSeen.Equal(current.lastSeen) {
			return candidate.lastSeen.Before(current.lastSeen)
		}
		return candidate.seq < current.seq
	}
	if !candidate.firstSeen.Equal(current.firstSeen) {
		return candidate.firstSeen.Before(current.firstSeen)
	}
	if !candidate.lastSeen.Equal(current.lastSeen) {
		return candidate.lastSeen.Before(current.lastSeen)
	}
	return candidate.seq < current.seq
}

func (u *userState) evictToCapacityLocked(maxExisting int, now time.Time, cooldown time.Duration, exclude netip.Addr) {
	for len(u.ips) > maxExisting {
		var victimAddr netip.Addr
		var victim *ipActivity
		for addr, activity := range u.ips {
			if exclude.IsValid() && addr == exclude {
				continue
			}
			if victim == nil || isMoreEvictable(activity, victim) {
				victimAddr = addr
				victim = activity
			}
		}
		if victim == nil {
			break
		}
		delete(u.ips, victimAddr)
		if victim.scope != nil {
			victim.scope.cancel()
		}
		if victim.active > 0 && cooldown > 0 {
			if u.cooldowns == nil {
				u.cooldowns = make(map[netip.Addr]time.Time, 1)
			}
			u.cooldowns[victimAddr] = now.Add(cooldown)
		}
	}
}

func (u *userState) markConnectedLocked(now time.Time) {
	if u.active == 1 {
		if u.ipv6IdleReset > 0 && !u.lastDisconnected.IsZero() && now.Sub(u.lastDisconnected) >= u.ipv6IdleReset {
			u.connectedTotal = 0
			u.ipv6Eligible.Store(false)
		}
		u.connectedSince = now
	}
}

func (u *userState) markDisconnectedLocked(now time.Time) {
	if u.active == 0 && !u.connectedSince.IsZero() {
		if now.After(u.connectedSince) {
			u.connectedTotal += now.Sub(u.connectedSince)
		}
		u.connectedSince = time.Time{}
		u.lastDisconnected = now
	}
}

func (u *userState) connectedDuration(now time.Time) time.Duration {
	u.access.Lock()
	total := u.connectedTotal
	if u.active > 0 && !u.connectedSince.IsZero() && now.After(u.connectedSince) {
		total += now.Sub(u.connectedSince)
	}
	u.access.Unlock()
	return total
}

func (u *userState) hasUserIPv6DelayElapsed(delay time.Duration, now time.Time) bool {
	if delay <= 0 {
		return true
	}
	if u.ipv6Eligible.Load() {
		return true
	}
	u.access.Lock()
	defer u.access.Unlock()
	if u.ipv6Eligible.Load() {
		return true
	}
	total := u.connectedTotal
	if u.active > 0 && !u.connectedSince.IsZero() && now.After(u.connectedSince) {
		total += now.Sub(u.connectedSince)
	}
	if total >= delay {
		u.ipv6Eligible.Store(true)
		return true
	}
	return false
}

// open records a connection from address, enforces single-node IP limits by
// evicting the oldest IP when needed, and returns the IP scope context and
// completion callback.
func (u *userState) open(address netip.Addr) (context.Context, func(), error) {
	return u.openAt(address, time.Now())
}

func (u *userState) openAt(address netip.Addr, now time.Time) (context.Context, func(), error) {
	address = address.Unmap()
	if !address.IsValid() {
		u.access.Lock()
		u.active++
		u.markConnectedLocked(now)
		u.access.Unlock()
		var closed atomic.Bool
		return u.ctx, func() {
			if closed.Swap(true) {
				return
			}
			u.access.Lock()
			u.active--
			u.markDisconnectedLocked(time.Now())
			u.access.Unlock()
		}, nil
	}

	u.access.Lock()
	if until, blocked := u.cooldowns[address]; blocked {
		if now.Before(until) {
			u.access.Unlock()
			return nil, nil, errIPLimitCooldown
		}
		delete(u.cooldowns, address)
	}

	activity := u.ips[address]
	limit := u.ipLimit
	if activity == nil {
		if limit > 0 {
			u.evictToCapacityLocked(limit-1, now, constant.DefaultIPLimitCooldown, address)
		} else if len(u.ips) >= maxTrackedIPs {
			u.active++
			u.markConnectedLocked(now)
			u.access.Unlock()
			var closed atomic.Bool
			return u.ctx, func() {
				if closed.Swap(true) {
					return
				}
				u.access.Lock()
				u.active--
				u.markDisconnectedLocked(time.Now())
				u.access.Unlock()
			}, nil
		}
		u.seq++
		activity = newIPActivity(u.ctx, now, u.seq)
		if u.ips == nil {
			u.ips = make(map[netip.Addr]*ipActivity, 1)
		}
		u.ips[address] = activity
	} else if limit > 0 {
		u.evictToCapacityLocked(limit, now, constant.DefaultIPLimitCooldown, address)
	}

	activity.active++
	activity.lastSeen = now
	u.active++
	u.markConnectedLocked(now)
	ipCtx := activity.scope.ctx
	u.access.Unlock()

	var closed atomic.Bool
	return ipCtx, func() {
		if closed.Swap(true) {
			return
		}
		now := time.Now()
		u.access.Lock()
		activity.active--
		activity.lastSeen = now
		u.active--
		u.markDisconnectedLocked(now)
		u.access.Unlock()
	}, nil
}

// kickIP closes active connections for address and blocks reconnects for cooldown.
func (u *userState) kickIP(address netip.Addr, cooldown time.Duration) {
	u.kickIPAt(address, time.Now(), cooldown)
}

func (u *userState) kickIPAt(address netip.Addr, now time.Time, cooldown time.Duration) {
	address = address.Unmap()
	if !address.IsValid() {
		return
	}
	u.access.Lock()
	if activity := u.ips[address]; activity != nil {
		delete(u.ips, address)
		if activity.scope != nil {
			activity.scope.cancel()
		}
	}
	if cooldown > 0 {
		if u.cooldowns == nil {
			u.cooldowns = make(map[netip.Addr]time.Time, 1)
		}
		u.cooldowns[address] = now.Add(cooldown)
	}
	u.access.Unlock()
}

// onlineIPs returns the addresses connected now or since `since`, and forgets
// the others.
func (u *userState) onlineIPs(since time.Time) []netip.Addr {
	now := time.Now()
	u.access.Lock()
	defer u.access.Unlock()
	for addr, until := range u.cooldowns {
		if !now.Before(until) {
			delete(u.cooldowns, addr)
		}
	}
	if len(u.ips) == 0 {
		return nil
	}
	var addresses []netip.Addr
	for address, activity := range u.ips {
		if activity.active > 0 || !activity.lastSeen.Before(since) {
			addresses = append(addresses, address)
		} else {
			if activity.scope != nil {
				activity.scope.cancel()
			}
			delete(u.ips, address)
		}
	}
	return addresses
}

func (u *userState) activeConnections() int {
	u.access.Lock()
	defer u.access.Unlock()
	return u.active
}

// userTable maps panel user IDs to their state. Lookups are lock-free; updates
// come only from the pull loop.
type userTable struct {
	ctx           context.Context
	logger        logger.Logger
	current       atomic.Pointer[map[int]*userState]
	makeDialer    func(userID, epoch int) N.Dialer
	ipv6IdleReset time.Duration
	dialerDirty   atomic.Bool

	access sync.Mutex
	// retired users are no longer served but may still have unreported
	// traffic from connections that were closing.
	retired []*userState
}

const maxRetiredUsers = defaultMaxReportItems

func newUserTable(ctx context.Context) *userTable {
	table := &userTable{ctx: ctx}
	empty := make(map[int]*userState)
	table.current.Store(&empty)
	return table
}

func (t *userTable) get(id int) *userState {
	return (*t.current.Load())[id]
}

func (t *userTable) all() map[int]*userState {
	return *t.current.Load()
}

func (t *userTable) needsDialerRetry() bool {
	return t.dialerDirty.Load()
}

// update applies a new user list. Users that stay keep their counters, and
// users that leave have their connections closed.
func (t *userTable) update(users []adapter.User, nodeSpeedLimit uint64) {
	previous := *t.current.Load()
	next := make(map[int]*userState, len(users))
	hasDirtyDialer := false
	for _, user := range users {
		state := previous[user.ID]
		if state == nil {
			state = newUserState(t.ctx, user.ID)
			state.ipv6IdleReset = t.ipv6IdleReset
			if t.makeDialer != nil {
				if d := t.makeDialer(user.ID, user.IPv6Epoch); d != nil {
					state.ipv6Epoch = user.IPv6Epoch
					state.ipv6DialerDirty = false
					state.setDialer(d)
				} else {
					state.ipv6DialerDirty = true
					hasDirtyDialer = true
				}
			} else {
				state.ipv6Epoch = user.IPv6Epoch
			}
		} else if t.makeDialer != nil && (state.ipv6DialerDirty || state.ipv6Epoch != user.IPv6Epoch) {
			if d := t.makeDialer(user.ID, user.IPv6Epoch); d != nil {
				state.ipv6Epoch = user.IPv6Epoch
				state.ipv6DialerDirty = false
				state.setDialer(d)
			} else {
				state.ipv6DialerDirty = true
				hasDirtyDialer = true
			}
		}
		state.setSpeedLimit(effectiveLimit(nodeSpeedLimit, user.SpeedLimit))
		state.setIPLimit(user.IPLimit)
		next[user.ID] = state
	}
	t.dialerDirty.Store(hasDirtyDialer)
	t.current.Store(&next)
	t.access.Lock()
	for id, state := range previous {
		if _, kept := next[id]; !kept {
			state.cancel()
			t.retired = append(t.retired, state)
		}
	}
	t.pruneRetiredLocked()
	t.access.Unlock()
}

func (t *userTable) pruneRetiredLocked() {
	if len(t.retired) == 0 {
		return
	}
	retired := t.retired[:0]
	for _, state := range t.retired {
		if state.upload.Load() != 0 || state.download.Load() != 0 || state.activeConnections() > 0 {
			retired = append(retired, state)
		}
	}
	clear(t.retired[len(retired):])
	t.retired = retired
}

// collectTraffic resets and returns every user's counters, then drops
// retired users that have nothing left to report.
func (t *userTable) collectTraffic() []adapter.UserTraffic {
	var items []adapter.UserTraffic
	collect := func(state *userState) bool {
		upload, download := state.upload.Swap(0), state.download.Swap(0)
		if upload == 0 && download == 0 {
			return false
		}
		items = append(items, adapter.UserTraffic{UserID: state.id, Upload: upload, Download: download})
		return true
	}
	for _, state := range t.all() {
		collect(state)
	}
	t.access.Lock()
	retired := t.retired[:0]
	for _, state := range t.retired {
		if collect(state) || state.activeConnections() > 0 {
			retired = append(retired, state)
		}
	}
	clear(t.retired[len(retired):])
	t.retired = retired
	t.access.Unlock()
	return items
}

// restoreTraffic puts back counts the panel refused, so they are reported in
// a later batch. Only a refused batch comes back: one that failed without an
// answer may have been recorded, and is sent again as it is (reportOutbox).
func (t *userTable) restoreTraffic(items []adapter.UserTraffic) {
	if len(items) == 0 {
		return
	}
	t.access.Lock()
	defer t.access.Unlock()
	current := t.all()
	var retiredByID map[int]*userState
	retiredIndexed := false
	for _, item := range items {
		state := current[item.UserID]
		if state == nil {
			if !retiredIndexed {
				retiredIndexed = true
				if len(t.retired) > 0 {
					retiredByID = make(map[int]*userState, len(t.retired))
					for _, retired := range t.retired {
						if _, exists := retiredByID[retired.id]; !exists {
							retiredByID[retired.id] = retired
						}
					}
				}
			}
			if retiredByID != nil {
				state = retiredByID[item.UserID]
			}
			if state == nil {
				if len(t.retired) >= maxRetiredUsers {
					if t.logger != nil {
						t.logger.Warn("retired user list reached limit ", maxRetiredUsers, ", dropping restored traffic for user ", item.UserID)
					}
					continue
				}
				// Already dropped from the retired list; keep it reportable.
				state = newUserState(t.ctx, item.UserID)
				state.cancel()
				t.retired = append(t.retired, state)
				if retiredByID == nil {
					retiredByID = make(map[int]*userState)
				}
				retiredByID[item.UserID] = state
			}
		}
		state.upload.Add(item.Upload)
		state.download.Add(item.Download)
	}
}

// effectiveLimit applies the stricter of two limits, where 0 means unlimited.
func effectiveLimit(a, b uint64) uint64 {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}
