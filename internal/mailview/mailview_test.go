package mailview

import (
	"strings"
	"testing"
)

const multipartMail = "From: =?UTF-8?Q?Andr=C3=A9?= <andre@far.example>\r\n" +
	"To: ceo@sos.test\r\n" +
	"Subject: =?ISO-8859-1?Q?R=E9union?=\r\n" +
	"Date: Wed, 16 Dec 2026 10:00:00 +0100\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"outer\"\r\n" +
	"\r\n" +
	"--outer\r\n" +
	"Content-Type: multipart/alternative; boundary=\"inner\"\r\n" +
	"\r\n" +
	"--inner\r\n" +
	"Content-Type: text/plain; charset=iso-8859-1\r\n" +
	"Content-Transfer-Encoding: quoted-printable\r\n" +
	"\r\n" +
	"Bonjour, la r=E9union est d=E9plac=E9e.\r\n" +
	"--inner\r\n" +
	"Content-Type: text/html; charset=utf-8\r\n" +
	"\r\n" +
	"<p>Bonjour</p>\r\n" +
	"--inner--\r\n" +
	"--outer\r\n" +
	"Content-Type: application/pdf; name=\"ordre.pdf\"\r\n" +
	"Content-Disposition: attachment; filename=\"ordre.pdf\"\r\n" +
	"Content-Transfer-Encoding: base64\r\n" +
	"\r\n" +
	"JVBERi0x\r\nLjQK\r\n" +
	"--outer--\r\n"

func TestParsePrefersPlainTextAndListsAttachments(t *testing.T) {
	v, err := Parse(strings.NewReader(multipartMail))
	if err != nil {
		t.Fatal(err)
	}
	if v.From != "André <andre@far.example>" || v.Subject != "Réunion" {
		t.Fatalf("headers = %q / %q", v.From, v.Subject)
	}
	if v.Text != "Bonjour, la réunion est déplacée." || v.FromHTML {
		t.Fatalf("text = %q (html %v)", v.Text, v.FromHTML)
	}
	if len(v.Attachments) != 1 || v.Attachments[0].Name != "ordre.pdf" || v.Attachments[0].Size != 9 {
		t.Fatalf("attachments = %+v", v.Attachments)
	}
	if v.Date.IsZero() {
		t.Fatal("date not parsed")
	}

	att, data, err := Part(strings.NewReader(multipartMail), 0)
	if err != nil {
		t.Fatal(err)
	}
	if att.Type != "application/pdf" || string(data) != "%PDF-1.4\n" {
		t.Fatalf("attachment = %+v %q", att, data)
	}
	if _, _, err := Part(strings.NewReader(multipartMail), 1); err != ErrNoSuchPart {
		t.Fatalf("a missing part: %v", err)
	}
}

func TestHTMLOnlyMailIsShownAsText(t *testing.T) {
	raw := "From: a@b.example\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		"<html><head><style>p{color:red}</style><script>alert(1)</script></head>" +
		"<body><p>Hello&nbsp;<b>there</b></p><ul><li>one</li><li>two &amp; three</li></ul></body></html>"
	v, err := Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !v.FromHTML || strings.Contains(v.Text, "alert") || strings.Contains(v.Text, "color") ||
		strings.Contains(v.Text, "<") {
		t.Fatalf("text = %q", v.Text)
	}
	if !strings.Contains(v.Text, "Hello there") || !strings.Contains(v.Text, "• two & three") {
		t.Fatalf("text = %q", v.Text)
	}
}

func TestPlainMailWithoutMIMEHeaders(t *testing.T) {
	v, err := Parse(strings.NewReader("From: a@b.example\r\nSubject: hi\r\n\r\nline one\r\nline two\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Text != "line one\nline two\n" || len(v.Attachments) != 0 {
		t.Fatalf("view = %+v", v)
	}
}

func TestGarbageIsAnError(t *testing.T) {
	if _, err := Parse(strings.NewReader("")); err == nil {
		t.Fatal("an empty message parsed")
	}
}
