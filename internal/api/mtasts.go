package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/mtasts"
	"github.com/xeron-be/xeron-mx/internal/smtpclient"
	"github.com/xeron-be/xeron-mx/internal/store"
)

func (s *Server) SetMTASTSFetcher(f *mtasts.Fetcher) { s.stsFetcher = f }

func (s *Server) mxNameFor(d *store.Domain) string {
	if d.MXHostname != "" {
		return d.MXHostname
	}
	if s.smtp.Hostname != "" {
		return strings.ToLower(s.smtp.Hostname)
	}
	return "mx2." + d.Name
}

func primaryNames(d *store.Domain) []string {
	names := []string{strings.ToLower(strings.TrimSuffix(d.PrimaryHost, "."))}
	for _, h := range d.FallbackHosts {
		host, _ := smtpclient.SplitFallback(h, d.PrimaryPort)
		names = append(names, strings.ToLower(strings.TrimSuffix(host, ".")))
	}
	return names
}

func (s *Server) handleCheckMTASTS(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	f := s.stsFetcher
	if f == nil {
		f = mtasts.NewFetcher()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	ours := s.mxNameFor(d)
	out := map[string]any{"domain": d.Name, "mx_hostname": ours}

	record := map[string]any{"found": false}
	rec, err := f.Record(ctx, d.Name)
	switch {
	case err == nil:
		record["found"], record["id"], record["raw"] = true, rec.ID, rec.Raw
	case !errors.Is(err, mtasts.ErrNoRecord):
		record["error"] = err.Error()
	}
	out["record"] = record

	policy := map[string]any{"found": false}
	var pol *mtasts.Policy
	if rec != nil {
		pol, err = f.Policy(ctx, d.Name)
		if err != nil {
			policy["error"] = err.Error()
		} else {
			policy["found"], policy["mode"], policy["mx"], policy["max_age"] = true, pol.Mode, pol.MX, pol.MaxAge
		}
	}
	out["policy"] = policy

	var problems []string
	if pol != nil && pol.Mode != mtasts.ModeNone {
		covered := pol.Matches(ours)
		out["covers_xeronmx"] = covered
		if !covered {
			msg := ours + " is not in the policy: senders that enforce it will not fall back to XeronMX"
			if pol.Mode == mtasts.ModeTesting {
				msg = ours + " is not in the policy: once it moves to enforce, senders will not fall back to XeronMX"
			}
			problems = append(problems, msg)
		}
		if s.tlsConfig == nil && s.smtp.TLSCert == "" {
			problems = append(problems, "this node has no certificate for STARTTLS on port 25, which an enforced policy requires")
		}
		for _, p := range primaryNames(d) {
			if !pol.Matches(p) {
				problems = append(problems, p+" (a primary) is not in the policy")
			}
		}
	}

	rpt := map[string]any{"found": false}
	if got, err := f.TLSRPT(ctx, d.Name); err != nil {
		rpt["error"] = err.Error()
	} else if got != nil {
		rpt["found"], rpt["rua"], rpt["raw"] = true, got.RUA, got.Raw
	}
	out["tls_rpt"] = rpt

	mode := mtasts.ModeTesting
	if pol != nil && pol.Mode == mtasts.ModeEnforce {
		mode = mtasts.ModeEnforce
	}
	mx := append(primaryNames(d), ours)
	if pol != nil {
		for _, p := range pol.MX {
			if !contains(mx, p) {
				mx = append(mx, p)
			}
		}
	}
	suggested := &mtasts.Policy{Mode: mode, MX: dedupe(mx), MaxAge: 604800}
	out["suggested_policy"] = suggested.String()
	out["suggested_records"] = []map[string]string{
		{"type": "TXT", "name": "_mta-sts." + d.Name + ".", "value": "v=STSv1; id=" + time.Now().UTC().Format("20060102T150405"),
			"note": "Change the id whenever the policy changes, or senders keep the old one until max_age."},
		{"type": "HTTPS", "name": "https://mta-sts." + d.Name + "/.well-known/mta-sts.txt", "value": suggested.String(),
			"note": "Served as text/plain over HTTPS with a valid certificate for mta-sts." + d.Name + "."},
		{"type": "TXT", "name": "_smtp._tls." + d.Name + ".", "value": "v=TLSRPTv1; rua=mailto:tls-reports@" + d.Name,
			"note": "Optional: where senders report TLS failures (TLS-RPT, RFC 8460)."},
	}
	if problems == nil {
		problems = []string{}
	}
	out["problems"] = problems
	s.ok(w, http.StatusOK, out)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func dedupe(list []string) []string {
	var out []string
	for _, v := range list {
		if v != "" && !contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
