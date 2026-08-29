package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/malivvan/server/autocert"
	"github.com/malivvan/tls"
)

// tlsConfig returns the TLS configuration for a protocol (NextProtos).
// When Server.TLS is set it is cloned and its NextProtos replaced.
// Otherwise, when Server.ACME is set, certificates are provisioned via
// autocert (e.g. Let's Encrypt); else ephemeral self-signed certificates are
// generated per SNI host.
func (srv *Server) tlsConfig(protos ...string) *tls.Config {
	if srv.TLS != nil {
		cfg := srv.TLS.Clone()
		cfg.NextProtos = protos
		return cfg
	}

	var tlsConfig tls.Config
	tlsConfig.NextProtos = protos
	if srv.ACME != nil {
		// The CA validates tls-alpn-01 challenges by connecting with the
		// "acme-tls/1" ALPN protocol; offer it so issuance can complete.
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, autocert.ALPNProto)
	}
	tlsConfig.GetCertificate = func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if srv.ACME != nil {
			return acmeCertificate(srv.ACME, info)
		}

		host := info.ServerName
		if host == "" {
			host = "localhost"
		}
		crt, key, err := SelfSigned(host)
		if err != nil {
			log.Printf("Error generating self-signed certificate for %s: %v", host, err)
			return nil, err
		}
		tlsCert, err := tls.X509KeyPair(crt, key)
		if err != nil {
			log.Printf("Error creating TLS certificate for %s: %v", host, err)
			return nil, err
		}
		return &tlsCert, nil
	}
	return &tlsConfig
}

// acmeCertificate resolves a certificate for the client hello through the
// autocert manager, adapting between the standard crypto/tls types used by
// autocert and the github.com/malivvan/tls fork used by the server.
func acmeCertificate(m *autocert.Manager, info *tls.ClientHelloInfo) (*tls.Certificate, error) {
	hello := &tls.ClientHelloInfo{
		CipherSuites:      info.CipherSuites,
		ServerName:        info.ServerName,
		SupportedCurves:   tlsCurveIDs(info.SupportedCurves),
		SignatureSchemes:  tlsSignatureSchemes(info.SignatureSchemes),
		SupportedProtos:   info.SupportedProtos,
		SupportedVersions: info.SupportedVersions,
	}
	cert, err := m.GetCertificate(hello)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate:                 cert.Certificate,
		PrivateKey:                  cert.PrivateKey,
		OCSPStaple:                  cert.OCSPStaple,
		SignedCertificateTimestamps: cert.SignedCertificateTimestamps,
		Leaf:                        cert.Leaf,
	}, nil
}

// stdCurveIDs converts the fork's CurveID slice to standard crypto/tls
// CurveIDs.
func tlsCurveIDs(curves []tls.CurveID) []tls.CurveID {
	if curves == nil {
		return nil
	}
	out := make([]tls.CurveID, len(curves))
	for i, c := range curves {
		out[i] = tls.CurveID(c)
	}
	return out
}

// stdSignatureSchemes converts the fork's SignatureScheme slice to standard
// crypto/tls SignatureSchemes.
func tlsSignatureSchemes(schemes []tls.SignatureScheme) []tls.SignatureScheme {
	if schemes == nil {
		return nil
	}
	out := make([]tls.SignatureScheme, len(schemes))
	for i, s := range schemes {
		out[i] = tls.SignatureScheme(s)
	}
	return out
}

var selfSignedCache_ sync.RWMutex
var selfSignedCache = make(map[string][2][]byte)

// SelfSigned generates (or returns from cache) a self-signed certificate for
// the given host, covering both DNS names and IP addresses.
func SelfSigned(host string) ([]byte, []byte, error) {

	selfSignedCache_.RLock()
	if entry, ok := selfSignedCache[host]; ok {
		selfSignedCache_.RUnlock()
		return entry[0], entry[1], nil
	}
	selfSignedCache_.RUnlock()

	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Ephemeral"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = append(template.IPAddresses, ip)
	} else {
		template.DNSNames = append(template.DNSNames, host)
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &pk.PublicKey, pk)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	privBytes, err := x509.MarshalPKCS8PrivateKey(pk)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})

	selfSignedCache_.Lock()
	defer selfSignedCache_.Unlock()

	// in case of two routines racing for the cert
	if entry, exist := selfSignedCache[host]; exist {
		return entry[0], entry[1], nil
	}
	selfSignedCache[host] = [2][]byte{certPEM, keyPEM}
	return certPEM, keyPEM, nil
}
