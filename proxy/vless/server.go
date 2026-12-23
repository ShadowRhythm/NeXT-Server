package vless

import (
	"context"
	"net"
	"os"
	"slices"
	"sync/atomic"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/proxy/inbound"

	"github.com/gofrs/uuid/v5"
	boxAdapter "github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing-vmess/packetaddr"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.NodeServer = (*Server)(nil)

// Server implements a VLESS inbound node server, supporting TLS, Reality, and xtls-rprx-vision.
type Server struct {
	logger    logger.ContextLogger
	router    boxAdapter.ConnectionRouterEx
	listener  *inbound.Listener
	flow      string
	service   atomic.Pointer[vless.Service[int]]
	userIDs   []int
	userUUIDs []string
	tlsConfig tls.ServerConfig
	transport boxAdapter.V2RayServerTransport
}

// New creates a new VLESS node server from the resolved panel and local options.
func New(options inbound.NodeOptions) (*Server, error) {
	flow := options.Config.VLESS.Flow
	if flow != "" && flow != vless.FlowVision {
		return nil, E.New("vless: unsupported flow: ", flow)
	}
	if flow == vless.FlowVision {
		if options.Config.TLS == nil {
			return nil, E.New("vless: ", vless.FlowVision, " requires TLS or Reality")
		}
		if options.Config.Transport != nil {
			return nil, E.New("vless: ", vless.FlowVision, " cannot be used with transport ", options.Config.Transport.Type)
		}
	}

	server := &Server{
		logger: options.Logger,
		flow:   flow,
	}
	var err error
	succeeded := false
	defer func() {
		if !succeeded {
			_ = common.Close(server.transport, server.tlsConfig)
		}
	}()
	server.router, err = options.StreamRouter()
	if err != nil {
		return nil, err
	}
	err = server.UpdateUsers(nil)
	if err != nil {
		return nil, err
	}
	if options.Config.TLS != nil {
		server.tlsConfig, err = options.NewTLSServer()
		if err != nil {
			return nil, err
		}
	}
	if options.Config.Transport != nil {
		server.transport, err = v2ray.NewServerTransport(options.Context, options.Logger, *options.Config.Transport, server.tlsConfig, (*transportHandler)(server))
		if err != nil {
			return nil, E.Cause(err, "create server transport: ", options.Config.Transport.Type)
		}
	}
	server.listener, err = options.NewListener(nil, nil, false)
	if err != nil {
		return nil, err
	}
	succeeded = true
	return server, nil
}

func (s *Server) Start() error {
	return inbound.StartStream(s.listener, s.logger, s.tlsConfig, s.transport, s.newConnection)
}

func (s *Server) Close() error {
	return E.Errors(s.listener.CloseStream(s.transport), common.Close(s.tlsConfig))
}

// UpdateUsers atomically replaces the active VLESS user table.
func (s *Server) UpdateUsers(users []adapter.User) error {
	ids := make([]int, 0, len(users))
	uuids := make([]string, 0, len(users))
	flows := make([]string, 0, len(users))
	for _, user := range users {
		if _, err := uuid.FromString(user.UUID); err != nil {
			s.logger.Warn("skip user ", user.ID, ": invalid uuid")
			continue
		}
		ids = append(ids, user.ID)
		uuids = append(uuids, user.UUID)
		flows = append(flows, s.flow)
	}
	if s.service.Load() != nil && slices.Equal(ids, s.userIDs) && slices.Equal(uuids, s.userUUIDs) {
		return nil
	}
	service := vless.NewService[int](s.logger, boxAdapter.NewUpstreamContextHandler(s.newConnectionEx, s.newPacketConnectionEx))
	service.UpdateUsers(ids, uuids, flows)
	s.userIDs = ids
	s.userUUIDs = uuids
	s.service.Store(service)
	return nil
}

func (s *Server) newConnection(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	inbound.SetHandshakeDeadline(conn)
	err := s.service.Load().NewConnection(boxAdapter.WithContext(ctx, &metadata), conn, metadata.Source, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		s.logger.DebugContext(ctx, E.Cause(err, "process connection from ", metadata.Source))
	}
}

func (s *Server) newConnectionEx(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	inbound.ClearHandshakeDeadline(conn)
	userID, loaded := auth.UserFromContext[int](ctx)
	if !loaded {
		N.CloseOnHandshakeFailure(conn, onClose, os.ErrInvalid)
		return
	}
	metadata.Inbound = C.TypeVLESS
	metadata.InboundType = C.TypeVLESS
	ctx = inbound.UserContext(ctx, &metadata, userID)
	s.logger.DebugContext(ctx, "[", userID, "] inbound connection to ", metadata.Destination)
	s.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (s *Server) newPacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	inbound.ClearHandshakeDeadline(conn)
	userID, loaded := auth.UserFromContext[int](ctx)
	if !loaded {
		N.CloseOnHandshakeFailure(conn, onClose, os.ErrInvalid)
		return
	}
	metadata.Inbound = C.TypeVLESS
	metadata.InboundType = C.TypeVLESS
	ctx = inbound.UserContext(ctx, &metadata, userID)
	if metadata.Destination.Fqdn == packetaddr.SeqPacketMagicAddress {
		metadata.Destination = M.Socksaddr{}
		conn = packetaddr.NewConn(bufio.NewNetPacketConn(conn), metadata.Destination)
		s.logger.DebugContext(ctx, "[", userID, "] inbound packet addr connection")
	} else {
		s.logger.DebugContext(ctx, "[", userID, "] inbound packet connection to ", metadata.Destination)
	}
	s.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

type transportHandler Server

func (s *transportHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata boxAdapter.InboundContext
	metadata.Source = source
	metadata.Destination = destination
	s.logger.DebugContext(ctx, "inbound connection from ", metadata.Source)
	(*Server)(s).newConnection(ctx, conn, metadata, onClose)
}
