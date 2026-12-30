package telemetry

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type authority struct {
	CA, Server     []byte
	Key, ServerKey ed25519.PrivateKey
	Origin         string
}
type Invitation struct {
	Origin, Code string
	CA           []byte
}
type Identity struct {
	ID, Origin     string
	CA, Cert       []byte
	Key            ed25519.PrivateKey
	Peers, Fixture bool
}
type claim struct {
	Code    string
	Public  ed25519.PublicKey
	Rotate  string
	Fixture bool
}

func serial() *big.Int {
	var b [16]byte
	rand.Read(b[:])
	return new(big.Int).SetBytes(b[:])
}
func writePrivate(path string, v any, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".winlock-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(encode(v))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if !replace {
		return os.Link(f.Name(), path)
	}
	return os.Rename(f.Name(), path)
}
func Init(dir, addr string) error {
	ip, err := netip.ParseAddrPort(addr)
	if err != nil || ip.Port() == 0 || ip.Addr().Zone() != "" || (!ip.Addr().IsPrivate() && !ip.Addr().IsLoopback()) {
		return errors.New("specify a private or loopback IP:port")
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err = os.Chmod(dir, 0700); err != nil {
		return err
	}
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	root := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "WinLock pilot CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(3, 0, 0)}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		return err
	}
	sp, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{SerialNumber: serial(), IPAddresses: []net.IP{ip.Addr().AsSlice()}, NotBefore: root.NotBefore, NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	server, err := x509.CreateCertificate(rand.Reader, leaf, root, sp, key)
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(dir, "authority.json"), authority{ca, server, key, sk, "https://" + addr}, false)
}
func pool(der []byte) (*x509.CertPool, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots, nil
}
func client(id Identity) (*http.Client, error) {
	roots, err := pool(id.CA)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if id.Cert != nil {
		if len(id.Key) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid device key")
		}
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{id.Cert}, PrivateKey: id.Key}}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
func privateOrigin(origin string) bool {
	addr, err := netip.ParseAddrPort(strings.TrimPrefix(origin, "https://"))
	return err == nil && addr.Port() != 0 && addr.Addr().Zone() == "" && origin == "https://"+addr.String() && (addr.Addr().IsPrivate() || addr.Addr().IsLoopback())
}
func ReadIdentity(path string) (Identity, error) {
	var id Identity
	b, err := os.ReadFile(path)
	if err != nil {
		return id, err
	}
	if json.Unmarshal(b, &id) != nil || !privateOrigin(id.Origin) || id.ID == "" || id.Cert == nil || len(id.Key) != ed25519.PrivateKeySize {
		return Identity{}, errors.New("invalid device identity")
	}
	return id, nil
}
func Enroll(ctx context.Context, invitePath, identityPath string, rotate, fixture bool) error {
	b, err := os.ReadFile(invitePath)
	if err != nil {
		return err
	}
	var inv Invitation
	if json.Unmarshal(b, &inv) != nil || len(inv.Code) < 26 {
		return errors.New("invalid invitation")
	}
	if !privateOrigin(inv.Origin) {
		return errors.New("invalid receiver origin")
	}
	existing, err := ReadIdentity(identityPath)
	if rotate {
		if err != nil || existing.Origin != inv.Origin || sha256.Sum256(existing.CA) != sha256.Sum256(inv.CA) {
			return errors.New("rotation requires the existing authority")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("identity already exists or inaccessible")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c, err := client(Identity{CA: inv.CA})
	if err != nil {
		return err
	}
	var id Identity
	err = post(ctx, c, inv.Origin+"/v1/enroll", claim{inv.Code, pub, existing.ID, fixture}, &id)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(id.Cert)
	if err != nil || !pub.Equal(cert.PublicKey) || cert.Subject.CommonName != id.ID || id.Fixture != fixture || (rotate && existing.ID != id.ID) {
		return errors.New("unexpected device certificate or enrollment type")
	}
	roots, err := pool(inv.CA)
	if err != nil {
		return err
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return err
	}
	id.CA = inv.CA
	id.Origin = inv.Origin
	id.Key = key
	return writePrivate(identityPath, id, rotate)
}
