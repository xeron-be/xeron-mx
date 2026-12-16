package recipsync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/blob"
	"github.com/xeron-be/xeron-mx/internal/store"
)

const (
	maxBody        = 20 << 20
	maxAddresses   = 100000
	stalwartPage   = 500
	posteioPage    = 100
	maxPages       = 1000
	requestTimeout = 30 * time.Second
)

type Source struct {
	Provider string
	URL      string
	Username string
	Secret   string
}

type Result struct {
	Addresses []string
	CatchAll  bool
}

var ErrEmpty = errors.New("the source returned no address in this domain, so the list was left as it was")

type Fetcher struct {
	HTTP *http.Client
}

func NewFetcher() *Fetcher {
	return &Fetcher{HTTP: &http.Client{Timeout: requestTimeout}}
}

func (f *Fetcher) Fetch(ctx context.Context, src Source, domain string) (*Result, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	var (
		addrs    []string
		catchAll bool
		err      error
	)
	switch src.Provider {
	case store.SourceMailcow:
		addrs, catchAll, err = f.mailcow(ctx, src, domain)
	case store.SourcePosteio:
		addrs, err = f.posteio(ctx, src)
	case store.SourceStalwart:
		addrs, err = f.stalwart(ctx, src)
	case store.SourceURL:
		addrs, err = f.plain(ctx, src)
	default:
		return nil, fmt.Errorf("unknown provider %q", src.Provider)
	}
	if err != nil {
		return nil, err
	}
	res := &Result{CatchAll: catchAll}
	for _, a := range addrs {
		a = store.NormalizeRecipient(a)
		at := strings.LastIndex(a, "@")
		if at <= 0 || a[at+1:] != domain {
			continue
		}
		res.Addresses = append(res.Addresses, a)
	}
	slices.Sort(res.Addresses)
	res.Addresses = slices.Compact(res.Addresses)
	if len(res.Addresses) > maxAddresses {
		return nil, fmt.Errorf("the source lists more than %d addresses for %s", maxAddresses, domain)
	}
	if catchAll {
		res.Addresses = nil
		return res, nil
	}
	if len(res.Addresses) == 0 {
		return nil, ErrEmpty
	}
	return res, nil
}

func (f *Fetcher) get(ctx context.Context, src Source, rawURL string, auth func(*http.Request)) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("User-Agent", "XeronMX recipient sync")
	if auth != nil {
		auth(req)
	}
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", redact(rawURL), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", redact(rawURL), err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("GET %s: the answer is larger than 20 MiB", redact(rawURL))
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("GET %s: the credentials were refused (%d)", redact(rawURL), resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GET %s: answered %d", redact(rawURL), resp.StatusCode)
	}
	return body, nil
}

func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "the source"
	}
	u.User = nil
	u.RawQuery = ""
	return u.String()
}

func endpoint(base, path string) string {
	return strings.TrimRight(base, "/") + path
}

func basic(src Source) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(src.Username, src.Secret) }
}

func (f *Fetcher) mailcow(ctx context.Context, src Source, domain string) ([]string, bool, error) {
	key := func(r *http.Request) { r.Header.Set("X-API-Key", src.Secret) }
	body, err := f.get(ctx, src, endpoint(src.URL, "/api/v1/get/mailbox/all"), key)
	if err != nil {
		return nil, false, err
	}
	var boxes []struct {
		Username string `json:"username"`
		Active   any    `json:"active"`
	}
	if err := json.Unmarshal(body, &boxes); err != nil {
		return nil, false, fmt.Errorf("mailcow: the mailbox list is not what the API returns: %w", err)
	}
	var out []string
	for _, b := range boxes {
		if active(b.Active) {
			out = append(out, b.Username)
		}
	}

	body, err = f.get(ctx, src, endpoint(src.URL, "/api/v1/get/alias/all"), key)
	if err != nil {
		return nil, false, err
	}
	var aliases []struct {
		Address string `json:"address"`
		Active  any    `json:"active"`
	}
	if err := json.Unmarshal(body, &aliases); err != nil {
		return nil, false, fmt.Errorf("mailcow: the alias list is not what the API returns: %w", err)
	}
	catchAll := false
	for _, a := range aliases {
		if !active(a.Active) {
			continue
		}
		if strings.EqualFold(a.Address, "@"+domain) {
			catchAll = true
			continue
		}
		out = append(out, a.Address)
	}
	return out, catchAll, nil
}

func active(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != "0" && !strings.EqualFold(x, "false")
	}
	return true
}

func (f *Fetcher) posteio(ctx context.Context, src Source) ([]string, error) {
	var out []string
	for page := 1; page <= maxPages; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "paging": {strconv.Itoa(posteioPage)}}
		body, err := f.get(ctx, src, endpoint(src.URL, "/admin/api/v1/boxes?"+q.Encode()), basic(src))
		if err != nil {
			return nil, err
		}
		var resp struct {
			Page     int `json:"page"`
			LastPage int `json:"last_page"`
			Results  []struct {
				Address string `json:"address"`
			} `json:"results"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("poste.io: the mailbox list is not what the API returns: %w", err)
		}
		for _, r := range resp.Results {
			out = append(out, r.Address)
		}
		if len(resp.Results) == 0 || (resp.LastPage > 0 && page >= resp.LastPage) || len(resp.Results) < posteioPage {
			return out, nil
		}
	}
	return out, nil
}

func stalwartAuth(src Source) func(*http.Request) {
	if src.Username == "" {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+src.Secret) }
	}
	return basic(src)
}

func (f *Fetcher) stalwart(ctx context.Context, src Source) ([]string, error) {
	addrs, err := f.stalwartJMAP(ctx, src)
	if errors.Is(err, errNoStalwartJMAP) {
		return f.stalwartLegacy(ctx, src)
	}
	return addrs, err
}

var errNoStalwartJMAP = errors.New("stalwart: no JMAP management API")

const stalwartBatch = 500

type jmapResponse struct {
	MethodResponses [][]json.RawMessage `json:"methodResponses"`
}

func (f *Fetcher) jmapCall(ctx context.Context, src Source, method string, args map[string]any, out any) error {
	body, err := json.Marshal(map[string]any{
		"using":       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		"methodCalls": []any{[]any{method, args, "c1"}},
	})
	if err != nil {
		return err
	}
	rawURL := endpoint(src.URL, "/jmap/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "XeronMX recipient sync")
	stalwartAuth(src)(req)
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", redact(rawURL), err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("POST %s: %w", redact(rawURL), err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNoStalwartJMAP
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("POST %s: the credentials were refused (%d)", redact(rawURL), resp.StatusCode)
	case resp.StatusCode == http.StatusBadRequest && bytes.Contains(raw, []byte("unknownCapability")):
		return errNoStalwartJMAP
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("POST %s: answered %d", redact(rawURL), resp.StatusCode)
	}
	var r jmapResponse
	if err := json.Unmarshal(raw, &r); err != nil || len(r.MethodResponses) == 0 || len(r.MethodResponses[0]) < 2 {
		return fmt.Errorf("stalwart: %s did not answer like a JMAP server", method)
	}
	var name string
	json.Unmarshal(r.MethodResponses[0][0], &name)
	if name == "error" {
		var e struct {
			Type        string `json:"type"`
			Description string `json:"description"`
		}
		json.Unmarshal(r.MethodResponses[0][1], &e)
		if e.Type == "unknownMethod" {
			return errNoStalwartJMAP
		}
		if e.Type == "forbidden" {
			object := strings.TrimPrefix(strings.Split(method, "/")[0], "x:")
			return fmt.Errorf("stalwart: %s is forbidden to this account; it needs the sys%sGet and sys%sQuery permissions",
				method, object, object)
		}
		return fmt.Errorf("stalwart: %s failed: %s %s", method, e.Type, e.Description)
	}
	return json.Unmarshal(r.MethodResponses[0][1], out)
}

type stalwartAlias struct {
	Enable   *bool  `json:"enable"`
	Name     string `json:"name"`
	DomainID string `json:"domainId"`
}

type stalwartObject struct {
	ID           string                   `json:"id"`
	Name         string                   `json:"name"`
	EmailAddress string                   `json:"emailAddress"`
	Aliases      map[string]stalwartAlias `json:"aliases"`
}

func (f *Fetcher) stalwartAll(ctx context.Context, src Source, object string, props []string) ([]stalwartObject, error) {
	var ids []string
	for position := 0; position < maxAddresses; position += stalwartBatch {
		var q struct {
			IDs   []string `json:"ids"`
			Total *int     `json:"total"`
		}
		if err := f.jmapCall(ctx, src, "x:"+object+"/query", map[string]any{
			"filter": map[string]any{}, "position": position, "limit": stalwartBatch, "calculateTotal": true,
		}, &q); err != nil {
			return nil, err
		}
		ids = append(ids, q.IDs...)
		if len(q.IDs) < stalwartBatch || (q.Total != nil && len(ids) >= *q.Total) {
			break
		}
	}
	var out []stalwartObject
	for start := 0; start < len(ids); start += stalwartBatch {
		end := min(start+stalwartBatch, len(ids))
		var g struct {
			List []stalwartObject `json:"list"`
		}
		if err := f.jmapCall(ctx, src, "x:"+object+"/get", map[string]any{
			"ids": ids[start:end], "properties": props,
		}, &g); err != nil {
			return nil, err
		}
		out = append(out, g.List...)
	}
	return out, nil
}

func (f *Fetcher) stalwartJMAP(ctx context.Context, src Source) ([]string, error) {
	domains, err := f.stalwartAll(ctx, src, "Domain", []string{"name"})
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(domains))
	for _, d := range domains {
		names[d.ID] = d.Name
	}
	var out []string
	for _, object := range []string{"Account", "MailingList"} {
		list, err := f.stalwartAll(ctx, src, object, []string{"emailAddress", "aliases"})
		if err != nil {
			return nil, err
		}
		for _, o := range list {
			if o.EmailAddress != "" {
				out = append(out, o.EmailAddress)
			}
			for _, a := range o.Aliases {
				if (a.Enable == nil || *a.Enable) && a.Name != "" && names[a.DomainID] != "" {
					out = append(out, a.Name+"@"+names[a.DomainID])
				}
			}
		}
	}
	return out, nil
}

func (f *Fetcher) stalwartLegacy(ctx context.Context, src Source) ([]string, error) {
	auth := stalwartAuth(src)
	var out []string
	seen := 0
	for page := 1; page <= maxPages; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(stalwartPage)},
			"types": {"individual,group,list"}}
		body, err := f.get(ctx, src, endpoint(src.URL, "/api/principal?"+q.Encode()), auth)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Data struct {
				Items []struct {
					Emails json.RawMessage `json:"emails"`
				} `json:"items"`
				Total int `json:"total"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("stalwart: the principal list is not what the API returns: %w", err)
		}
		for _, it := range resp.Data.Items {
			out = append(out, emails(it.Emails)...)
		}
		seen += len(resp.Data.Items)
		if len(resp.Data.Items) == 0 || seen >= resp.Data.Total {
			return out, nil
		}
	}
	return out, nil
}

func emails(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	return nil
}

func (f *Fetcher) plain(ctx context.Context, src Source) ([]string, error) {
	var auth func(*http.Request)
	switch {
	case src.Username != "":
		auth = basic(src)
	case src.Secret != "":
		auth = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+src.Secret) }
	}
	body, err := f.get(ctx, src, src.URL, auth)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '[' || trimmed[0] == '{') {
		var list []string
		if json.Unmarshal(trimmed, &list) == nil {
			return list, nil
		}
		var obj struct {
			Recipients []string `json:"recipients"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, errors.New("the answer is JSON but neither a list of addresses nor {\"recipients\": [...]}")
		}
		return obj.Recipients, nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

type Notifier interface {
	Notify(event string, payload map[string]any)
}

type Syncer struct {
	db       *store.DB
	blobs    *blob.Store
	log      *slog.Logger
	notify   Notifier
	fetcher  *Fetcher
	interval time.Duration
	now      func() time.Time
	kick     chan struct{}
}

func NewSyncer(db *store.DB, blobs *blob.Store, log *slog.Logger, notify Notifier, interval time.Duration) *Syncer {
	if interval <= 0 {
		interval = time.Hour
	}
	return &Syncer{db: db, blobs: blobs, log: log, notify: notify, fetcher: NewFetcher(),
		interval: interval, now: time.Now, kick: make(chan struct{}, 1)}
}

func (s *Syncer) SetFetcher(f *Fetcher) { s.fetcher = f }

func (s *Syncer) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	s.Pass(ctx, false)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Pass(ctx, false)
		case <-s.kick:
			s.Pass(ctx, false)
		}
	}
}

func (s *Syncer) Pass(ctx context.Context, force bool) {
	sources, err := s.db.ListRecipientSources(ctx)
	if err != nil {
		s.log.Error("recipient sync: list sources failed", "error", err)
		return
	}
	now := s.now()
	for _, src := range sources {
		if !force && src.LastSyncAt != nil && now.Sub(*src.LastSyncAt) < s.interval {
			continue
		}
		s.SyncOne(ctx, src)
	}
}

type Outcome struct {
	Count    int    `json:"count"`
	Added    int    `json:"added"`
	Removed  int    `json:"removed"`
	CatchAll bool   `json:"catch_all"`
	Error    string `json:"error,omitempty"`
}

func (s *Syncer) SyncOne(ctx context.Context, src *store.RecipientSource) Outcome {
	d, err := s.db.DomainByID(ctx, src.DomainID)
	if err != nil {
		return Outcome{Error: "domain not found"}
	}
	secret := ""
	if len(src.Secret) > 0 {
		plain, err := s.blobs.Unseal(src.Secret)
		if err != nil {
			return s.failed(ctx, d, src, "the stored secret does not unseal: "+err.Error())
		}
		secret = string(plain)
	}
	res, err := s.fetcher.Fetch(ctx, Source{Provider: src.Provider, URL: src.URL, Username: src.Username, Secret: secret}, d.Name)
	if err != nil {
		return s.failed(ctx, d, src, err.Error())
	}
	current, err := s.db.DomainRecipients(ctx, d.ID)
	if err != nil {
		return s.failed(ctx, d, src, "could not read the current list")
	}
	out := Outcome{Count: len(res.Addresses), CatchAll: res.CatchAll}
	out.Added, out.Removed = diff(current, res.Addresses)
	if out.Added > 0 || out.Removed > 0 {
		if err := s.db.SetDomainRecipients(ctx, d.ID, res.Addresses); err != nil {
			return s.failed(ctx, d, src, "could not store the list")
		}
		domainID := d.ID
		data := map[string]any{"domain": d.Name, "provider": src.Provider, "count": out.Count,
			"added": out.Added, "removed": out.Removed, "catch_all": res.CatchAll}
		if err := s.db.RecordEvent(ctx, &store.Event{Type: store.EventRecipientsSynced, DomainID: &domainID, Data: data}); err != nil {
			s.log.Warn("recipient sync event not recorded", "error", err)
		}
		if s.notify != nil {
			s.notify.Notify(store.EventRecipientsSynced, data)
		}
		s.log.Info("known recipients synced", "domain", d.Name, "count", out.Count, "added", out.Added, "removed", out.Removed)
	}
	if err := s.db.RecordRecipientSync(ctx, d.ID, s.now().UTC(), out.Count, ""); err != nil {
		s.log.Warn("recipient sync state not stored", "error", err)
	}
	return out
}

func (s *Syncer) failed(ctx context.Context, d *store.Domain, src *store.RecipientSource, msg string) Outcome {
	s.log.Warn("recipient sync failed", "domain", d.Name, "provider", src.Provider, "error", msg)
	if src.LastError == "" {
		domainID := d.ID
		data := map[string]any{"domain": d.Name, "provider": src.Provider, "error": msg}
		if err := s.db.RecordEvent(ctx, &store.Event{Type: store.EventRecipientsSyncFailed, DomainID: &domainID, Data: data}); err != nil {
			s.log.Warn("recipient sync event not recorded", "error", err)
		}
		if s.notify != nil {
			s.notify.Notify(store.EventRecipientsSyncFailed, data)
		}
	}
	if err := s.db.RecordRecipientSync(ctx, d.ID, s.now().UTC(), 0, msg); err != nil {
		s.log.Warn("recipient sync state not stored", "error", err)
	}
	return Outcome{Error: msg}
}

func (s *Syncer) Trigger() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func diff(old, fresh []string) (added, removed int) {
	have := make(map[string]bool, len(old))
	for _, a := range old {
		have[a] = true
	}
	want := make(map[string]bool, len(fresh))
	for _, a := range fresh {
		want[a] = true
		if !have[a] {
			added++
		}
	}
	for _, a := range old {
		if !want[a] {
			removed++
		}
	}
	return added, removed
}
