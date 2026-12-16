package smtpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/store"
)

const (
	TLSNone = "none"

	TLSOpportunistic = "opportunistic"

	TLSRequired = "starttls"

	TLSImplicit = "tls"
)

type Option func(*dialOptions)

type dialOptions struct {
	publicOnly bool
	verify     func(host string, cs tls.ConnectionState) error
	roots      *x509.CertPool
}

func Roots(pool *x509.CertPool) Option {
	return func(o *dialOptions) { o.roots = pool }
}

func PublicOnly(enabled bool) Option {
	return func(o *dialOptions) { o.publicOnly = enabled }
}

func VerifyWith(f func(host string, cs tls.ConnectionState) error) Option {
	return func(o *dialOptions) { o.verify = f }
}

func Dial(ctx context.Context, d *store.Domain, helloName string, opts ...Option) (*smtp.Client, error) {
	var o dialOptions
	for _, opt := range opts {
		opt(&o)
	}

	hosts := d.Hosts()
	if len(hosts) == 0 {
		return nil, errors.New("no primary host configured")
	}
	var errs []error
	for i, host := range hosts {
		port := d.PrimaryPort
		if i > 0 {
			host, port = SplitFallback(host, d.PrimaryPort)
		}
		client, err := dialHost(ctx, d, host, port, helloName, o)
		if err == nil {
			return client, nil
		}
		if len(hosts) > 1 {
			err = &hostError{host: host, err: err}
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 1 {
		return nil, errs[0]
	}
	return nil, joined(errs)
}

type hostError struct {
	host string
	err  error
}

func (e *hostError) Error() string { return e.host + ": " + e.err.Error() }
func (e *hostError) Unwrap() error { return e.err }

type joinedError []error

func joined(errs []error) error { return joinedError(errs) }

func (j joinedError) Error() string {
	parts := make([]string, len(j))
	for i, err := range j {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (j joinedError) Unwrap() []error { return j }

func SplitFallback(entry string, defaultPort int) (string, int) {
	if host, port, err := net.SplitHostPort(entry); err == nil {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			return host, n
		}
	}
	return strings.Trim(entry, "[]"), defaultPort
}

func dialHost(ctx context.Context, d *store.Domain, host string, port int, helloName string, o dialOptions) (*smtp.Client, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	netDialer := &net.Dialer{}
	if o.publicOnly {
		netDialer.Control = rejectNonPublic
	}

	tlsConfig := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	if o.roots != nil {
		tlsConfig.RootCAs = o.roots
	}
	if o.verify != nil {
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error { return o.verify(host, cs) }
	}

	dial := func(implicitTLS bool) (net.Conn, error) {
		var (
			conn net.Conn
			err  error
		)
		if implicitTLS {
			conn, err = (&tls.Dialer{NetDialer: netDialer, Config: tlsConfig}).DialContext(ctx, "tcp", addr)
		} else {
			conn, err = netDialer.DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			return nil, fmt.Errorf("connect %s: %w", addr, err)
		}

		if deadline, ok := ctx.Deadline(); ok {
			conn.SetDeadline(deadline)
		}
		context.AfterFunc(ctx, func() { conn.Close() })
		return conn, nil
	}

	mode := d.PrimaryTLS
	if mode == "" {
		mode = TLSOpportunistic
	}

	conn, err := dial(mode == TLSImplicit)
	if err != nil {
		return nil, err
	}

	var client *smtp.Client
	switch mode {
	case TLSRequired, TLSOpportunistic:
		if mode == TLSOpportunistic && o.verify == nil {
			tlsConfig.InsecureSkipVerify = true
		}
		client, err = startTLS(conn, tlsConfig, helloName)
		if err == nil {
			return client, nil
		}
		if mode == TLSRequired || ctx.Err() != nil {
			return nil, stageError(ctx, "STARTTLS", err)
		}

		conn, err = dial(false)
		if err != nil {
			return nil, err
		}
		client = smtp.NewClient(conn)
	default:
		client = smtp.NewClient(conn)
	}

	if err := client.Hello(helloName); err != nil {
		client.Close()
		return nil, stageError(ctx, "EHLO", err)
	}
	return client, nil
}

func startTLS(conn net.Conn, tlsConfig *tls.Config, helloName string) (*smtp.Client, error) {
	client, err := smtp.NewClientStartTLS(conn, tlsConfig)
	if err != nil {
		return nil, err
	}
	if err := client.Hello(helloName); err != nil {
		client.Close()
		return nil, err
	}
	return client, nil
}

func stageError(ctx context.Context, stage string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%s: %w", stage, ctxErr)
	}
	return fmt.Errorf("%s: %w", stage, err)
}

func ValidTLSMode(mode string) bool {
	switch mode {
	case TLSNone, TLSOpportunistic, TLSRequired, TLSImplicit:
		return true
	}
	return false
}

func HelloName(d *store.Domain) string { return "xeronmx." + d.Name }
