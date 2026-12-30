package mtproto

import (
	"context"
	"time"

	"github.com/9seconds/mtg/v2/antireplay"
	"github.com/9seconds/mtg/v2/essentials"
	"github.com/9seconds/mtg/v2/events"
	"github.com/9seconds/mtg/v2/ipblocklist"
	"github.com/9seconds/mtg/v2/mtglib"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func New(ctx context.Context, config *Config) (*Handler, error) {
	h := new(Handler)
	return h, h.init(config, runtime.MustFromContext(ctx).Dispatcher)
}

// Handler implements proxy.Inbound for the MTProto protocol using mtglib.
type Handler struct {
	proxy   *mtglib.Proxy
	xrayNet *xrayNetwork
}

func (h *Handler) init(config *Config, dispatcher routing.Dispatcher) error {
	secret, err := mtglib.ParseSecret(config.Secret)
	if err != nil {
		return errors.New("failed to parse secret").Base(err)
	}

	h.xrayNet = &xrayNetwork{dispatcher: dispatcher}

	var antiReplayCache mtglib.AntiReplayCache
	if config.AntiReplay {
		antiReplayCache = antireplay.NewStableBloomFilter(
			antireplay.DefaultStableBloomFilterMaxSize,
			antireplay.DefaultStableBloomFilterErrorRate,
		)
	} else {
		antiReplayCache = antireplay.NewNoop()
	}

	tolerateSkew := time.Duration(config.TolerateTimeSkewnessSeconds) * time.Second
	if tolerateSkew == 0 {
		tolerateSkew = mtglib.DefaultTolerateTimeSkewness
	}

	concurrency := uint(config.Concurrency)
	if concurrency == 0 {
		concurrency = mtglib.DefaultConcurrency
	}

	domainFrontingPort := uint(config.DomainFrontingPort)
	if domainFrontingPort == 0 {
		domainFrontingPort = mtglib.DefaultDomainFrontingPort
	}

	preferIP := config.PreferIp
	if preferIP == "" {
		preferIP = mtglib.DefaultPreferIP
	}

	proxy, err := mtglib.NewProxy(mtglib.ProxyOpts{
		Secret:                   secret,
		Network:                  h.xrayNet,
		AntiReplayCache:          antiReplayCache,
		IPBlocklist:              ipblocklist.NewNoop(),
		IPAllowlist:              ipblocklist.NewNoop(),
		EventStream:              events.NewNoopStream(),
		Logger:                   newLogger(),
		Concurrency:              concurrency,
		TolerateTimeSkewness:     tolerateSkew,
		DomainFrontingPort:       domainFrontingPort,
		PreferIP:                 preferIP,
		AllowFallbackOnUnknownDC: config.AllowFallbackOnUnknownDc,
		AutoUpdate:               config.AutoUpdate,
	})
	if err != nil {
		return errors.New("failed to create proxy").Base(err)
	}

	h.proxy = proxy
	return nil
}

// Network implements proxy.Inbound.
func (h *Handler) Network() []net.Network {
	return []net.Network{net.Network_TCP}
}

// Process implements proxy.Inbound.
func (h *Handler) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	if ib := session.InboundFromContext(ctx); ib != nil {
		ib.Name = "mtproto"
		ib.CanSpliceCopy = 3
	}

	errors.LogInfo(ctx, "received connection from ", conn.RemoteAddr())

	h.xrayNet.setContext(ctx)
	defer h.xrayNet.clearContext()

	h.proxy.ServeConn(essentials.WrapNetConn(conn))
	return nil
}
