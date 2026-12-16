package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type panelUser struct {
	ID             int64      `json:"id"`
	Email          string     `json:"email"`
	Role           string     `json:"role"`
	AllowedDomains []string   `json:"allowed_domains"`
	TOTPEnabled    bool       `json:"totp_enabled"`
	SecurityKeys   int        `json:"security_keys"`
	IsSSO          bool       `json:"is_sso"`
	LastLoginAt    *time.Time `json:"last_login_at"`
}

func listUsers(ctx context.Context, c *Client) ([]panelUser, error) {
	var body struct {
		Users []panelUser `json:"users"`
	}
	if err := c.get(ctx, "/api/v1/users", &body); err != nil {
		return nil, err
	}
	return body.Users, nil
}

func cmdUsers(ctx context.Context, c *Client, args []string) error {
	sub, rest := split(args, "list")
	switch sub {
	case "list":
		users, err := listUsers(ctx, c)
		if err != nil {
			return err
		}
		if jsonOut {
			return emit(users)
		}
		t := newTable("ID", "EMAIL", "ROLE", "DOMAINS", "2FA", "LAST LOGIN")
		for _, u := range users {
			factor := "-"
			switch {
			case u.IsSSO:
				factor = "sso"
			case u.TOTPEnabled && u.SecurityKeys > 0:
				factor = fmt.Sprintf("totp + %d key(s)", u.SecurityKeys)
			case u.TOTPEnabled:
				factor = "totp"
			case u.SecurityKeys > 0:
				factor = fmt.Sprintf("%d key(s)", u.SecurityKeys)
			}
			domains := "all"
			if len(u.AllowedDomains) > 0 {
				domains = strings.Join(u.AllowedDomains, ",")
			}
			t.row(strconv.FormatInt(u.ID, 10), u.Email, u.Role, truncate(domains, 30), factor, ago(u.LastLoginAt))
		}
		t.flush()
		return nil

	case "reset-totp":
		fs := flag.NewFlagSet("users reset-totp", flag.ContinueOnError)
		args, err := parseMixed(fs, rest)
		if err != nil {
			return err
		}
		if len(args) != 1 {
			return errors.New("usage: xeronmxctl users reset-totp <id|email>")
		}
		id := args[0]
		if _, err := strconv.ParseInt(id, 10, 64); err != nil {
			users, err := listUsers(ctx, c)
			if err != nil {
				return err
			}
			id = ""
			for _, u := range users {
				if strings.EqualFold(u.Email, args[0]) {
					id = strconv.FormatInt(u.ID, 10)
				}
			}
			if id == "" {
				return fmt.Errorf("no account %q", args[0])
			}
		}
		var u panelUser
		if err := c.patch(ctx, "/api/v1/users/"+id, map[string]any{"reset_totp": true}, &u); err != nil {
			return err
		}
		if jsonOut {
			return emit(u)
		}
		note("Second factor of %s reset: TOTP and security keys removed.", u.Email)
		note("They sign in with their password alone and set a new one up under Settings.")
		return nil

	default:
		return fmt.Errorf("unknown subcommand %q (try list, reset-totp)", sub)
	}
}

func cmdARC(ctx context.Context, c *Client, args []string) error {
	sub, rest := split(args, "show")
	var body struct {
		Domain  string `json:"domain"`
		Enabled bool   `json:"enabled"`
		Key     *struct {
			Selector  string `json:"selector"`
			Algorithm string `json:"algorithm"`
			Active    bool   `json:"active"`
			Record    struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"record"`
		} `json:"key"`
	}
	var err error
	switch sub {
	case "show":
		err = c.get(ctx, "/api/v1/arc", &body)
	case "create":
		fs := flag.NewFlagSet("arc create", flag.ContinueOnError)
		algorithm := fs.String("algorithm", "rsa", "rsa | ed25519")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		err = c.post(ctx, "/api/v1/arc", map[string]any{"algorithm": *algorithm}, &body)
	case "activate", "deactivate":
		fs := flag.NewFlagSet("arc "+sub, flag.ContinueOnError)
		force := fs.Bool("force", false, "activate without checking that the record is published")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		err = c.patch(ctx, "/api/v1/arc", map[string]any{"enabled": sub == "activate", "force": *force}, &body)
	case "rm":
		err = c.delete(ctx, "/api/v1/arc", &body)
	default:
		return fmt.Errorf("unknown subcommand %q (try show, create, activate, deactivate, rm)", sub)
	}
	if err != nil {
		return err
	}
	if jsonOut {
		return emit(body)
	}
	if !body.Enabled {
		note("No node ARC key: set arc.domain in the configuration to seal mail for domains without a DKIM key.")
		return nil
	}
	if body.Key == nil {
		note("arc.domain is %s, but no key exists yet: xeronmxctl arc create", body.Domain)
		return nil
	}
	state := "waiting for its record (xeronmxctl arc activate)"
	if body.Key.Active {
		state = "sealing"
	}
	note("ARC key %s (%s) for d=%s: %s", body.Key.Selector, body.Key.Algorithm, body.Domain, state)
	note("  %s TXT %s", body.Key.Record.Name, body.Key.Record.Value)
	return nil
}
