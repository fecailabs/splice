package raw

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	timeout  time.Duration
	insecure bool
}

func New(timeout time.Duration, insecure bool) *Client {
	return &Client{timeout: timeout, insecure: insecure}
}

func (c *Client) Send(target string, request []byte) (string, bool) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	host := parsed.Hostname()
	port := parsed.Port()
	secure := parsed.Scheme != "http"
	if port == "" {
		if secure {
			port = "443"
		} else {
			port = "80"
		}
	}

	dialer := net.Dialer{Timeout: c.timeout}
	connection, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return "", false
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(c.timeout))

	var stream net.Conn = connection
	if secure {
		tlsConnection := tls.Client(connection, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: c.insecure,
			NextProtos:         []string{"http/1.1"},
		})
		if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
			return "", false
		}
		stream = tlsConnection
	}

	if _, writeErr := stream.Write(request); writeErr != nil {
		return "", false
	}

	reader := bufio.NewReader(stream)
	var builder strings.Builder
	for {
		line, readErr := reader.ReadString('\n')
		builder.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
		if readErr != nil {
			break
		}
		if builder.Len() > 65536 {
			break
		}
	}
	return builder.String(), true
}

func Host(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return parsed.Host
}

func RequestPath(target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.EscapedPath() == "" {
		return "/"
	}
	path := parsed.EscapedPath()
	if parsed.RawQuery != "" {
		path += "?" + parsed.RawQuery
	}
	return path
}
