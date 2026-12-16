package mailview

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"golang.org/x/text/encoding/htmlindex"
)

const (
	maxTextBytes = 1 << 20
	maxParts     = 200
	maxDepth     = 10
)

var ErrNoSuchPart = errors.New("mailview: no such attachment")

type Attachment struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	Size  int64  `json:"size"`
}

type View struct {
	From        string       `json:"from"`
	To          string       `json:"to"`
	Cc          string       `json:"cc"`
	Date        time.Time    `json:"date"`
	Subject     string       `json:"subject"`
	Text        string       `json:"text"`
	FromHTML    bool         `json:"from_html"`
	Truncated   bool         `json:"truncated"`
	Attachments []Attachment `json:"attachments"`
}

var wordDecoder = &mime.WordDecoder{CharsetReader: charsetReader}

func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	enc, err := htmlindex.Get(charset)
	if err != nil {
		return nil, err
	}
	return enc.NewDecoder().Reader(input), nil
}

func decodeHeader(v string) string {
	out, err := wordDecoder.DecodeHeader(v)
	if err != nil {
		return v
	}
	return out
}

type walker struct {
	view    *View
	plain   string
	html    string
	count   int
	want    int
	found   []byte
	foundAt *Attachment
}

func Parse(r io.Reader) (*View, error) {
	msg, err := mail.ReadMessage(bufio.NewReader(r))
	if err != nil {
		return nil, fmt.Errorf("mailview: read message: %w", err)
	}
	v := &View{
		From:        decodeHeader(msg.Header.Get("From")),
		To:          decodeHeader(msg.Header.Get("To")),
		Cc:          decodeHeader(msg.Header.Get("Cc")),
		Subject:     decodeHeader(msg.Header.Get("Subject")),
		Attachments: []Attachment{},
	}
	if d, err := msg.Header.Date(); err == nil {
		v.Date = d
	}
	w := &walker{view: v, want: -1}
	if err := w.part(mailHeader(msg.Header), msg.Body, 0); err != nil {
		return nil, err
	}
	switch {
	case w.plain != "":
		v.Text = w.plain
	case w.html != "":
		v.Text, v.FromHTML = htmlToText(w.html), true
	}
	if len(v.Text) > maxTextBytes {
		v.Text, v.Truncated = v.Text[:maxTextBytes], true
	}
	return v, nil
}

func Part(r io.Reader, index int) (*Attachment, []byte, error) {
	msg, err := mail.ReadMessage(bufio.NewReader(r))
	if err != nil {
		return nil, nil, fmt.Errorf("mailview: read message: %w", err)
	}
	w := &walker{view: &View{}, want: index}
	if err := w.part(mailHeader(msg.Header), msg.Body, 0); err != nil {
		return nil, nil, err
	}
	if w.foundAt == nil {
		return nil, nil, ErrNoSuchPart
	}
	return w.foundAt, w.found, nil
}

type header interface {
	Get(string) string
}

type mailHeader mail.Header

func (h mailHeader) Get(k string) string { return mail.Header(h).Get(k) }

func (w *walker) part(h header, body io.Reader, depth int) error {
	if depth > maxDepth || w.count > maxParts {
		return nil
	}
	w.count++
	mediaType, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mediaType == "" {
		mediaType, params = "text/plain", map[string]string{"charset": "us-ascii"}
	}
	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return nil
			}
			if err := w.part(p.Header, p, depth+1); err != nil {
				return err
			}
		}
	}

	disposition, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := decodeHeader(dparams["filename"])
	if name == "" {
		name = decodeHeader(params["name"])
	}
	inline := disposition != "attachment" && name == ""
	if inline && (mediaType == "text/plain" || mediaType == "text/html") {
		text, err := readText(decode(body, h.Get("Content-Transfer-Encoding")), params["charset"])
		if err != nil {
			return nil
		}
		if mediaType == "text/plain" && w.plain == "" {
			w.plain = text
		} else if mediaType == "text/html" && w.html == "" {
			w.html = text
		}
		return nil
	}
	if mediaType == "message/rfc822" && inline {
		name = "message.eml"
	}

	att := Attachment{Index: len(w.view.Attachments), Name: name, Type: mediaType}
	if att.Name == "" {
		att.Name = fmt.Sprintf("part-%d", att.Index+1)
	}
	if w.want == att.Index {
		data, err := io.ReadAll(decode(body, h.Get("Content-Transfer-Encoding")))
		if err != nil {
			return fmt.Errorf("mailview: read attachment: %w", err)
		}
		att.Size = int64(len(data))
		w.found, w.foundAt = data, &att
	} else {
		n, _ := io.Copy(io.Discard, decode(body, h.Get("Content-Transfer-Encoding")))
		att.Size = n
	}
	w.view.Attachments = append(w.view.Attachments, att)
	return nil
}

func decode(r io.Reader, encoding string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &skipSpace{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

type skipSpace struct{ r io.Reader }

func (s *skipSpace) Read(p []byte) (int, error) {
	for {
		n, err := s.r.Read(p)
		k := 0
		for _, b := range p[:n] {
			if b != '\r' && b != '\n' && b != ' ' && b != '\t' {
				p[k] = b
				k++
			}
		}
		if k > 0 || err != nil {
			return k, err
		}
	}
}

func readText(r io.Reader, charset string) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxTextBytes+1))
	if err != nil {
		return "", err
	}
	cs := strings.ToLower(strings.TrimSpace(charset))
	if cs != "" && cs != "utf-8" && cs != "us-ascii" {
		if enc, err := htmlindex.Get(cs); err == nil {
			if out, err := enc.NewDecoder().Bytes(raw); err == nil {
				raw = out
			}
		}
	}
	return strings.ToValidUTF8(string(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))), "�"), nil
}

var (
	dropBlocks = regexp.MustCompile(`(?is)<(script|style|head|title)\b.*?</(script|style|head|title)>`)
	lineBreaks = regexp.MustCompile(`(?i)<\s*(br|/p|/div|/tr|/h[1-6]|/li|/table)\b[^>]*>`)
	listItems  = regexp.MustCompile(`(?i)<\s*li\b[^>]*>`)
	tags       = regexp.MustCompile(`(?s)<[^>]*>`)
	spaces     = regexp.MustCompile(`[ \t\x{00A0}]+`)
	blankLines = regexp.MustCompile(`\n\s*\n\s*\n+`)
)

func htmlToText(s string) string {
	s = dropBlocks.ReplaceAllString(s, "")
	s = lineBreaks.ReplaceAllString(s, "\n")
	s = listItems.ReplaceAllString(s, "\n• ")
	s = tags.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = spaces.ReplaceAllString(s, " ")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	s = strings.Join(lines, "\n")
	s = blankLines.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}
