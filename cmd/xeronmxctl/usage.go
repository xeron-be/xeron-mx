package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
)

type usageTotals struct {
	Received      int64 `json:"received"`
	ReceivedBytes int64 `json:"received_bytes"`
	Delivered     int64 `json:"delivered"`
	Failed        int64 `json:"failed"`
	Expired       int64 `json:"expired"`
	Sent          int64 `json:"sent"`
	PeakHeld      int64 `json:"peak_held"`
	OutageSeconds int64 `json:"outage_seconds"`
}

func cmdUsage(ctx context.Context, c *Client, args []string) error {
	fs := flag.NewFlagSet("usage", flag.ContinueOnError)
	days := fs.Int("days", 30, "number of days up to today")
	month := fs.String("month", "", "a calendar month instead, as YYYY-MM")
	csv := fs.Bool("csv", false, "print one CSV row per domain and day")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if *month != "" {
		q.Set("month", *month)
	} else {
		q.Set("days", strconv.Itoa(*days))
	}
	if *csv {
		q.Set("format", "csv")
		var raw []byte
		if err := c.get(ctx, "/api/v1/usage?"+q.Encode(), &raw); err != nil {
			return err
		}
		_, err := os.Stdout.Write(raw)
		return err
	}
	var body struct {
		From    string `json:"from"`
		To      string `json:"to"`
		Domains []struct {
			Name   string      `json:"name"`
			Totals usageTotals `json:"totals"`
		} `json:"domains"`
	}
	if err := c.get(ctx, "/api/v1/usage?"+q.Encode(), &body); err != nil {
		return err
	}
	if jsonOut {
		return emit(body)
	}
	note("From %s to %s.", body.From, body.To)
	t := newTable("DOMAIN", "RECEIVED", "SIZE", "DELIVERED", "FAILED", "EXPIRED", "SENT", "PEAK HELD", "OUTAGE")
	for _, d := range body.Domains {
		u := d.Totals
		t.row(d.Name, i64(u.Received), humanBytes(u.ReceivedBytes), i64(u.Delivered), i64(u.Failed),
			i64(u.Expired), i64(u.Sent), i64(u.PeakHeld), humanSeconds(u.OutageSeconds))
	}
	t.flush()
	return nil
}

func i64(n int64) string { return strconv.FormatInt(n, 10) }

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func humanSeconds(s int64) string {
	if s == 0 {
		return "-"
	}
	h, m := s/3600, (s%3600)/60
	if h > 0 {
		return fmt.Sprintf("%dh%02dm", h, m)
	}
	return fmt.Sprintf("%dm%02ds", m, s%60)
}

func cmdFlush(ctx context.Context, c *Client, rest []string) error {
	if len(rest) != 1 {
		return errors.New("usage: xeronmxctl domains flush <id>")
	}
	var out struct {
		Domain        string `json:"domain"`
		PrimaryUp     bool   `json:"primary_up"`
		PulledForward int64  `json:"pulled_forward"`
		Pending       int64  `json:"pending"`
		LastError     string `json:"last_error"`
	}
	if err := c.post(ctx, "/api/v1/domains/"+rest[0]+"/flush", nil, &out); err != nil {
		return err
	}
	if jsonOut {
		return emit(out)
	}
	if !out.PrimaryUp {
		warn("The primary of %s still does not answer, so its %d message(s) stay queued: %s",
			out.Domain, out.Pending, out.LastError)
		return nil
	}
	note("The primary of %s is up: %d message(s) sent for delivery now, %d still queued.",
		out.Domain, out.PulledForward, out.Pending)
	return nil
}

func cmdFlushURL(ctx context.Context, c *Client, rest []string) error {
	fs := flag.NewFlagSet("domains flush-url", flag.ContinueOnError)
	create := fs.Bool("new", false, "create a URL, replacing any previous one")
	remove := fs.Bool("rm", false, "remove the URL")
	args, err := parseMixed(fs, rest)
	if err != nil {
		return err
	}
	if len(args) != 1 || (*create && *remove) {
		return errors.New("usage: xeronmxctl domains flush-url <id> [--new | --rm]")
	}
	path := "/api/v1/domains/" + args[0] + "/flush-token"
	var out struct {
		Configured bool   `json:"configured"`
		Prefix     string `json:"prefix"`
		URL        string `json:"url"`
		LastUsedAt string `json:"last_used_at"`
	}
	switch {
	case *create:
		err = c.post(ctx, path, nil, &out)
	case *remove:
		err = c.delete(ctx, path, &out)
	default:
		err = c.get(ctx, path, &out)
	}
	if err != nil {
		return err
	}
	if jsonOut {
		return emit(out)
	}
	switch {
	case out.URL != "":
		note("Flush URL (shown once, keep it secret):")
		fmt.Println(out.URL)
		note("Have the primary call it when it comes back, for example: curl -fsS -X POST <url>")
	case out.Configured:
		note("A flush URL exists (%s…). Create a new one with --new to see it again.", out.Prefix)
	default:
		note("No flush URL. Create one with: xeronmxctl domains flush-url %s --new", args[0])
	}
	return nil
}
