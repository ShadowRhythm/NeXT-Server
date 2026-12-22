package nextserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"

	boxAdapter "github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.Router = (*Server)(nil)

// RouteConnectionEx is where every proxied TCP connection lands once a node
// server has authenticated it.
func (s *Server) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	onClose = onceClose(onClose)
	user, err := s.connectionUser(ctx)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	err = s.abuse.admit(ctx, user, N.NetworkTCP, metadata.Destination)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logRefusal(ctx, user, err)
		return
	}
	stopUser := context.AfterFunc(user.connectionContext(), func() { conn.Close() })
	if s.auditor.enabled() || s.abuse.inspectsPayload() {
		conn, err = s.inspectStream(ctx, conn, &metadata, user)
		if err != nil {
			stopUser()
			N.CloseOnHandshakeFailure(conn, onClose, err)
			s.logRefusal(ctx, user, err)
			return
		}
	}
	err = s.resolve(ctx, &metadata)
	if err != nil {
		stopUser()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, err)
		return
	}
	err = s.checkDestination(&metadata)
	if err != nil {
		stopUser()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
		return
	}
	ipCtx, done, err := user.open(metadata.Source.Addr)
	if err != nil {
		stopUser()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
		return
	}
	if limiter := user.limiter.Load(); limiter != nil {
		conn = limiter.Conn(user.ctx, conn)
	}
	conn = bufio.NewInt64CounterConn(conn, user.uploadCounters, user.downloadCounters)
	stopUser()
	stopUser = context.AfterFunc(user.connectionContext(), func() { conn.Close() })
	stopIP := context.AfterFunc(ipCtx, func() { conn.Close() })
	dialer := s.dialerForUser(user)
	var watch *dialWatch
	if s.abuse.watchesDials() {
		watch = s.abuse.watchDial(dialer)
		dialer = watch
	}
	destination := metadata.Destination
	s.connections.NewConnection(ctx, dialer, conn, metadata, func(err error) {
		if watch != nil && err != nil && !watch.connected.Load() {
			s.abuse.dialFailed(ctx, user, watch, destination, err)
		}
		stopIP()
		stopUser()
		done()
		onClose(err)
	})
}

func (s *Server) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	onClose = onceClose(onClose)
	user, err := s.connectionUser(ctx)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	err = s.abuse.admit(ctx, user, N.NetworkUDP, metadata.Destination)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logRefusal(ctx, user, err)
		return
	}
	stopUser := context.AfterFunc(user.connectionContext(), func() { conn.Close() })
	if s.auditor.enabled() || s.abuse.inspectsPacketPayload() {
		conn, err = s.inspectPacket(ctx, conn, &metadata, user)
		if err != nil {
			stopUser()
			N.CloseOnHandshakeFailure(conn, onClose, err)
			if !E.IsClosedOrCanceled(err) {
				s.logRefusal(ctx, user, err)
			}
			return
		}
	}
	err = s.resolve(ctx, &metadata)
	if err != nil {
		stopUser()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, err)
		return
	}
	err = s.checkDestination(&metadata)
	if err != nil {
		stopUser()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
		return
	}
	ipCtx, done, err := user.open(metadata.Source.Addr)
	if err != nil {
		stopUser()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
		return
	}
	// Innermost, so that dropped packets use up neither the speed limit nor
	// the user's traffic.
	conn = s.abuse.filterPackets(ctx, user, conn)
	if limiter := user.limiter.Load(); limiter != nil {
		conn = limiter.PacketConn(user.ctx, conn)
	}
	conn = bufio.NewInt64CounterPacketConn(conn, user.uploadCounters, nil, user.downloadCounters, nil)
	stopUser()
	stopUser = context.AfterFunc(user.connectionContext(), func() { conn.Close() })
	stopIP := context.AfterFunc(ipCtx, func() { conn.Close() })
	s.connections.NewPacketConnection(ctx, s.dialerForUser(user), conn, metadata, func(err error) {
		stopIP()
		stopUser()
		done()
		onClose(err)
	})
}

// RouteConnection serves handlers that still use the blocking interface,
// such as Shadowsocks and UoT. It returns once the connection is done.
func (s *Server) RouteConnection(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext) error {
	done := make(chan error, 1)
	s.RouteConnectionEx(ctx, conn, metadata, func(err error) { done <- err })
	return <-done
}

func (s *Server) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata boxAdapter.InboundContext) error {
	done := make(chan error, 1)
	s.RoutePacketConnectionEx(ctx, conn, metadata, func(err error) { done <- err })
	return <-done
}

// onceClose makes onClose safe to call more than once, and to call at all:
// node servers pass nil for connections nobody waits on.
func onceClose(onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	if onClose == nil {
		return func(error) {}
	}
	return N.OnceClose(onClose)
}

// logRefusal logs a refused connection. Detect rule hits are logged each
// time, as before; the abuse guard logs its own refusals, rate limited, so
// here they only go to debug.
func (s *Server) logRefusal(ctx context.Context, user *userState, err error) {
	if errors.As(err, new(abuseRefusal)) {
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
	} else {
		s.logger.InfoContext(ctx, "[", user.id, "] ", err)
	}
}

func (s *Server) dialerForUser(user *userState) N.Dialer {
	if user != nil && !s.userIPv6Monitor.inFallback() {
		if d := user.getDialer(); d != nil {
			return d
		}
	}
	return s.dialer
}

func (s *Server) connectionUser(ctx context.Context) (*userState, error) {
	userID, loaded := auth.UserFromContext[int](ctx)
	if !loaded {
		return nil, E.New("connection without user")
	}
	user := s.users.get(userID)
	if user == nil {
		// Removed between authentication and routing.
		return nil, E.New("user ", userID, " is no longer served")
	}
	return user, nil
}

var streamSniffers = []sniff.StreamSniffer{
	sniff.TLSClientHello,
	sniff.HTTPHost,
	sniff.StreamDomainNameQuery,
	sniff.BitTorrent,
}

var streamP2PSniffers = []sniff.StreamSniffer{
	sniff.BitTorrent,
}

var packetSniffers = []sniff.PacketSniffer{
	sniff.QUICClientHello,
	sniffUTP,
	sniff.UDPTracker,
	sniff.DomainNameQuery,
}

var packetP2PSniffers = []sniff.PacketSniffer{
	sniffUTP,
	sniff.UDPTracker,
}

// sniffUTP validates the full uTP extension chain before delegating to
// sing-box's sniff.UTP. sing-box v1.14.10 does not verify that extension 2
// (extension bits) carries exactly 8 bytes as required by libutp, does not
// check the initial extension ID, and bytes.Reader.Seek does not reject
// lengths extending past the end of the packet. Remove once upstream sing-box
// enforces extension length and bounds checks.
func sniffUTP(ctx context.Context, metadata *boxAdapter.InboundContext, packet []byte) error {
	if len(packet) < 20 {
		return os.ErrInvalid
	}
	version := packet[0] & 0x0F
	packetType := packet[0] >> 4
	if version != 1 || packetType > 4 {
		return os.ErrInvalid
	}
	extension := packet[1]
	offset := 20
	for extension != 0 {
		if extension > 0x04 || offset+2 > len(packet) {
			return os.ErrInvalid
		}
		nextExtension := packet[offset]
		length := int(packet[offset+1])
		offset += 2
		if nextExtension > 0x04 {
			return os.ErrInvalid
		}
		if extension == 2 && length != 8 {
			return os.ErrInvalid
		}
		if offset+length > len(packet) {
			return os.ErrInvalid
		}
		offset += length
		extension = nextExtension
	}
	return sniff.UTP(ctx, metadata, packet)
}

// inspectStream peeks at the first payload and refuses the connection when a
// detect rule matches or the abuse guard finds BitTorrent.
func (s *Server) inspectStream(ctx context.Context, conn net.Conn, metadata *boxAdapter.InboundContext, user *userState) (net.Conn, error) {
	auditEnabled := s.auditor.enabled()
	if sniff.Skip(metadata) {
		if auditEnabled {
			if rule, hit := s.auditor.match(destinationHost(metadata.Destination), metadata.Domain, nil); hit {
				s.auditor.record(user.id, rule.ID)
				return conn, E.New("blocked by detect rule ", rule.ID, ": ", metadata.Destination)
			}
		}
		return conn, nil
	}
	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = deadline.NewConn(conn)
	}
	var sniffers []sniff.StreamSniffer
	switch {
	case auditEnabled:
		sniffers = streamSniffers
	case s.abuse.p2p:
		sniffers = streamP2PSniffers
	}
	buffer := buf.NewPacket()
	// A server-first protocol sends nothing until the timeout; that is fine.
	_ = sniff.PeekStream(ctx, metadata, conn, nil, buffer, 0, sniffers...)
	var err error
	if auditEnabled {
		if rule, hit := s.auditor.match(destinationHost(metadata.Destination), metadata.Domain, buffer.Bytes()); hit {
			s.auditor.record(user.id, rule.ID)
			err = E.New("blocked by detect rule ", rule.ID, ": ", metadata.Destination)
		}
	}
	if err == nil {
		err = s.abuse.checkStream(ctx, user, metadata, buffer.Bytes())
	}
	if buffer.IsEmpty() {
		buffer.Release()
	} else {
		conn = bufio.NewCachedConn(conn, buffer)
	}
	return conn, err
}

func (s *Server) inspectPacket(ctx context.Context, conn N.PacketConn, metadata *boxAdapter.InboundContext, user *userState) (N.PacketConn, error) {
	buffer := buf.NewPacket()
	destination, err := conn.ReadPacket(buffer)
	if err != nil {
		buffer.Release()
		return conn, err
	}
	if !metadata.Destination.IsValid() || metadata.Destination.Addr.IsUnspecified() {
		metadata.Destination = destination
	}
	auditEnabled := s.auditor.enabled()
	sniffers := packetP2PSniffers
	if auditEnabled {
		sniffers = packetSniffers
	}
	_ = sniff.PeekPacket(ctx, metadata, buffer.Bytes(), sniffers...)
	if auditEnabled {
		if rule, hit := s.auditor.match(destinationHost(destination), metadata.Domain, buffer.Bytes()); hit {
			s.auditor.record(user.id, rule.ID)
			err = E.New("blocked by detect rule ", rule.ID, ": ", destination)
		}
	}
	if err == nil {
		err = s.abuse.checkPacket(ctx, user, metadata, buffer.Bytes())
	}
	conn = bufio.NewCachedPacketConn(conn, buffer, destination)
	return conn, err
}

func destinationHost(destination M.Socksaddr) string {
	if destination.IsFqdn() {
		return destination.Fqdn
	}
	if destination.Addr.IsValid() {
		return destination.Addr.String()
	}
	return ""
}

// resolve looks up a domain destination, unless a front proxy should get it
// unresolved. sing-box's dialer only accepts addresses.
func (s *Server) resolve(ctx context.Context, metadata *boxAdapter.InboundContext) error {
	if !s.resolveDomain || !metadata.Destination.IsFqdn() || len(metadata.DestinationAddresses) > 0 {
		return nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", metadata.Destination.Fqdn)
	if err != nil {
		return E.Cause(err, "lookup ", metadata.Destination.Fqdn)
	}
	metadata.DestinationAddresses = common.Map(addresses, netip.Addr.Unmap)
	return nil
}
