package splice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"time"
)

const setupTimeout = 10 * time.Second

type Endpoint struct {
	Address string `json:"address"`
	Pin     string `json:"pin"`
}

type Invitation struct {
	Version int      `json:"version"`
	Relay   Endpoint `json:"relay"`
	Session string   `json:"session"`
	HostPin string   `json:"host_pin"`
	Secret  string   `json:"secret"`
	Expires int64    `json:"expires"`
}

func token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func NewIdentity() (tls.Certificate, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	t := &x509.Certificate{
		SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, pub, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	h := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, hex.EncodeToString(h[:]), nil
}

func ServerTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

func validPin(pin string) bool {
	b, err := hex.DecodeString(pin)
	return err == nil && len(b) == sha256.Size
}

func pinnedTLS(pin string) (*tls.Config, error) {
	if !validPin(pin) {
		return nil, errors.New("expected a 64-character SHA-256 key fingerprint")
	}
	expected, _ := hex.DecodeString(pin)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("missing peer certificate")
			}
			cert := cs.PeerCertificates[0]
			h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(h[:], expected) != 1 {
				return errors.New("peer identity does not match invitation")
			}
			if time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
				return errors.New("peer certificate expired or not yet valid")
			}
			return nil
		},
	}, nil
}

func dial(ctx context.Context, e Endpoint) (net.Conn, error) {
	config, err := pinnedTLS(e.Pin)
	if err != nil {
		return nil, err
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: setupTimeout}, Config: config}
	c, err := d.DialContext(ctx, "tcp", e.Address)
	if err == nil {
		err = c.SetDeadline(time.Now().Add(setupTimeout))
		if err != nil {
			c.Close()
		}
	}
	return c, err
}

func (i Invitation) Encode() string {
	b, _ := json.Marshal(i)
	return "splice1." + base64.RawURLEncoding.EncodeToString(b)
}

func ParseInvitation(s string) (Invitation, error) {
	var i Invitation
	if len(s) > 8192 || !strings.HasPrefix(s, "splice1.") {
		return i, errors.New("invalid invitation")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "splice1."))
	if err != nil {
		return i, errors.New("invalid invitation encoding")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&i); err != nil {
		return i, errors.New("invalid invitation data")
	}
	if d.Decode(new(any)) != io.EOF {
		return i, errors.New("trailing invitation data")
	}
	if err := i.validate(); err != nil {
		return i, err
	}
	return i, nil
}

func (i Invitation) validate() error {
	_, _, err := net.SplitHostPort(i.Relay.Address)
	validToken := func(s string) bool {
		b, err := base64.RawURLEncoding.DecodeString(s)
		return err == nil && len(b) == 32
	}
	if err != nil || i.Version != 1 || !validPin(i.Relay.Pin) || !validPin(i.HostPin) || !validToken(i.Session) || !validToken(i.Secret) {
		return errors.New("invalid invitation fields")
	}
	if i.Expires <= time.Now().UnixMilli() {
		return errors.New("invitation expired")
	}
	return nil
}

func LoopbackAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("use localhost or a loopback IP address")
	}
	return net.JoinHostPort(host, port), nil
}
