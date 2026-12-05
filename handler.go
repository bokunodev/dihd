package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bokunodev/dihd/blocklist"

	"github.com/coocood/freecache"
	"github.com/miekg/dns"
)

type Handler struct {
	ctx       context.Context
	cache     *freecache.Cache
	client    *http.Client
	upstreams upstreams
	blocklist *blocklist.BlockList

	maxTTL int
	minTTL int
	negTTL int

	msgPool *sync.Pool
}

type upstreams struct {
	idx  atomic.Uint32
	urls []string
}

func (u *upstreams) next() string {
	if len(u.urls) == 0 {
		return ""
	}

	i := u.idx.Add(1) - 1
	return u.urls[i%uint32(len(u.urls))]
}

func (handler *Handler) ServeDNS(w dns.ResponseWriter, reqMsg *dns.Msg) {
	if len(reqMsg.Question) == 0 {
		_ = w.WriteMsg(reqMsg.SetReply(reqMsg).SetRcodeFormatError(reqMsg))
		return
	}

	if len(reqMsg.Question) > 1 {
		_ = w.WriteMsg(reqMsg.SetReply(reqMsg).SetRcode(reqMsg, dns.RcodeNotImplemented))
		return
	}

	reply := handler.msgPool.Get().(*dns.Msg)
	defer handler.msgPool.Put(reply)

	domain := dns.CanonicalName(reqMsg.Question[0].Name)
	if handler.blocklist.Lookup(domain) {
		reply = reply.SetReply(reqMsg).SetRcode(reqMsg, dns.RcodeSuccess)
		question := reqMsg.Question[0]

		switch question.Qtype {
		case dns.TypeA:
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				A: net.IPv4zero,
			})
		case dns.TypeAAAA:
			reply.Answer = append(reply.Answer, &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				AAAA: net.IPv6zero,
			})
		default:
			reply = reply.SetRcode(reqMsg, dns.RcodeNameError)
		}

		reply.Authoritative = true
		_ = w.WriteMsg(reply)
		return
	}

	key := fmt.Appendf(nil, "%s|%d|%d", domain, reqMsg.Question[0].Qtype, reqMsg.Question[0].Qclass)
	val, err := handler.cache.Get(key)
	if err == nil {
		slog.Debug("cache hit", "key", key)
		err = reply.Unpack(val)
		reply = reply.SetReply(reqMsg)
		if err != nil {
			slog.Error("unable to unpack reply from cache", "reason", err)
			replyWithServerFailure(w, reqMsg)
			return
		}

		err = w.WriteMsg(reply)
		if err != nil {
			slog.Error("unable to write dns response", "reason", err)
		}

		return
	}

	// treat cache error as cache miss
	if !errors.Is(err, freecache.ErrNotFound) {
		slog.Error("unable to get cache value", "reason", err)
	}

	slog.Debug("cache miss", "key", key)
	payloadBuf, err := reqMsg.Pack()
	if err != nil {
		slog.Error("unable to pack dns message", "reason", err)
		replyWithServerFailure(w, reqMsg)
		return
	}

	var responseBuf []byte
	var lastErr error
	var upstream string
	// retry 5 times
	for attempt := range 5 {
		upstream = handler.upstreams.next()
		responseBuf, err = doRequest(handler.ctx, handler.client, upstream, payloadBuf)
		if err == nil {
			lastErr = nil
			break
		}

		slog.Warn("DOH query failed", "reason", err, "attempt", attempt, "upstream", upstream)
		lastErr = err
	}

	if lastErr != nil {
		slog.Error("failed to resolve query", "reason", lastErr, "upstream", upstream)
		replyWithServerFailure(w, reqMsg)
		return
	}

	err = reply.Unpack(responseBuf)
	reply = reply.SetReply(reqMsg)
	if err != nil {
		slog.Error("unable to unpack dns response from upstream", "reason", err)
		replyWithServerFailure(w, reqMsg)
		return
	}

	replyBuf, err := reply.Pack()
	if err != nil {
		slog.Error("unable to pack dns reply", "reason", err)
		replyWithServerFailure(w, reqMsg)
		return
	}

	ttl := calcTTL(reply, handler.minTTL, handler.maxTTL, handler.negTTL)
	err = handler.cache.Set(key, replyBuf, ttl)
	// keep serving the client at cost of performance
	if err != nil {
		slog.Error("unable to store cache", "reason", err)
	}

	_, err = w.Write(replyBuf)
	if err != nil {
		slog.Error("unable to write dns response", "reason", err)
		return
	}
}

func calcTTL(msg *dns.Msg, minTTL, maxTTL, negTTL int) int {
	if msg == nil {
		return 0
	}

	if msg.Rcode == dns.RcodeServerFailure ||
		msg.Rcode == dns.RcodeFormatError ||
		msg.Rcode == dns.RcodeRefused {
		return 0
	}

	// Negative or empty answer -> short TTL
	if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) == 0 {
		if negTTL <= 0 {
			return 0
		}

		return negTTL
	}

	ttl := maxTTL
	for _, rr := range msg.Answer {
		if rr == nil {
			continue
		}
		rrTTL := int(rr.Header().Ttl)
		if rrTTL > 0 && rrTTL < ttl {
			ttl = rrTTL
		}
	}

	if ttl < minTTL {
		ttl = minTTL
	}

	if ttl > maxTTL {
		ttl = maxTTL
	}

	return ttl
}

func replyWithServerFailure(w dns.ResponseWriter, msg *dns.Msg) {
	_ = w.WriteMsg(msg.SetReply(msg).SetRcode(msg, dns.RcodeServerFailure))
}

func newDoHClient(bootstrap map[string][]string, timeout time.Duration) *http.Client {
	baseDialer := &net.Dialer{
		Timeout:   1 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return baseDialer.DialContext(ctx, network, addr)
			}

			ips, ok := bootstrap[host]
			if !ok || len(ips) == 0 {
				return baseDialer.DialContext(ctx, network, addr)
			}

			var lastErr error
			for _, ip := range ips {
				target := net.JoinHostPort(ip, port)
				conn, err := baseDialer.DialContext(ctx, network, target)
				if err == nil {
					return conn, nil
				}

				lastErr = err
			}

			return nil, fmt.Errorf("all bootstrap IPs failed for %s: %w", host, lastErr)
		},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}

func doRequest(ctx context.Context, client *http.Client, url string, payload []byte) ([]byte, error) {
	method := http.MethodPost

	slog.Debug("request", "method", method, "url", url)

	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
	if err != nil {
		slog.Error("unable to construct http request", "reason", err)
		return nil, err
	}

	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")

	response, err := client.Do(request)
	if err != nil {
		slog.Error("unable to perform http request", "reason", err)
		return nil, err
	}

	if mtype, _, _ := mime.ParseMediaType(response.Header.Get("content-type")); mtype != "application/dns-message" {
		slog.Error("unsuported media type from upstream response", "mtype", mtype)
		return nil, fmt.Errorf("unsuported media type from upstream response: %s", mtype)
	}

	defer func() {
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
	}()

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		slog.Warn("upstream error status code", "code", response.StatusCode)
		return nil, fmt.Errorf("status code error: %d", response.StatusCode)
	}

	responseBuf, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		slog.Error("error reading http response body", "reason", err)
		return nil, err
	}

	return responseBuf, nil
}
