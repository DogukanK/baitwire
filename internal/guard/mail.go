package guard

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// mailer sends a message through an SMTP server, for an operator who reads
// mail and no chat.
type mailer struct {
	addr, host string
	onTLS      bool // smtps: TLS from the first byte, as port 465 has it
	user, pass string
	from       string
	to         []string
}

// mailerOf reads smtp://USER:PASSWORD@HOST:PORT/?from=ADDRESS&to=ADDRESS,
// where to may be given more than once. Its errors never quote the URL,
// which holds the password.
func mailerOf(u *url.URL) (*mailer, error) {
	m := &mailer{host: u.Hostname(), onTLS: u.Scheme == "smtps", user: u.User.Username()}
	m.pass, _ = u.User.Password()
	port := u.Port()
	if port == "" {
		port = map[bool]string{false: "587", true: "465"}[m.onTLS]
	}
	if m.host == "" {
		return nil, errors.New("the smtp URL names no host")
	}
	m.addr = net.JoinHostPort(m.host, port)
	q := u.Query()
	from, err := mail.ParseAddress(q.Get("from"))
	if err != nil {
		return nil, errors.New("the smtp URL needs the sender's address: ?from=ADDRESS")
	}
	m.from = from.Address
	for _, v := range q["to"] {
		list, err := mail.ParseAddressList(v)
		if err != nil {
			return nil, errors.New("the smtp URL's to= is not an email address")
		}
		for _, a := range list {
			m.to = append(m.to, a.Address)
		}
	}
	if len(m.to) == 0 {
		return nil, errors.New("the smtp URL needs who to write to: &to=ADDRESS")
	}
	return m, nil
}

// send hands the server one message. Over smtp:// the connection turns to
// TLS where the server offers it, and a password is only sent over TLS, or
// to this machine. The subject and the body are baitwire's own words and
// what shown has encoded, so neither holds a line break.
func (m *mailer) send(subject, body string) error {
	d := &net.Dialer{Timeout: webhookTimeout}
	var conn net.Conn
	var err error
	if m.onTLS {
		conn, err = tls.DialWithDialer(d, "tcp", m.addr, &tls.Config{ServerName: m.host})
	} else {
		conn, err = d.Dial("tcp", m.addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(4 * webhookTimeout))
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok && !m.onTLS {
		if err := c.StartTLS(&tls.Config{ServerName: m.host}); err != nil {
			return err
		}
	}
	if m.user != "" {
		if err := c.Auth(smtp.PlainAuth("", m.user, m.pass, m.host)); err != nil {
			return err
		}
	}
	if err := c.Mail(m.from); err != nil {
		return err
	}
	for _, to := range m.to {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	id := make([]byte, 12)
	rand.Read(id)
	_, domain, _ := strings.Cut(m.from, "@")
	head := []string{
		"From: baitwire <" + m.from + ">",
		"To: " + strings.Join(m.to, ", "),
		"Subject: " + subject,
		"Date: " + time.Now().Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">",
		"Auto-Submitted: auto-generated",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
	}
	if _, err := fmt.Fprintf(w, "%s\r\n\r\n%s\r\n", strings.Join(head, "\r\n"), body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	c.Quit() // the server has the message: a goodbye that fails is no reason to send it again
	return nil
}
