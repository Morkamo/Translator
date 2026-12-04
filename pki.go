package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const alpn = "translator-ssh/1"

var hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !hostnamePattern.MatchString(label) {
			return false
		}
	}
	return true
}

func createPKI(dir, host string) error {
	if !validHost(host) {
		return fmt.Errorf("host must be a DNS name or IP without a port")
	}

	now := time.Now()
	caCert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Translator private CA"},
		NotBefore: now.Add(-10 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	caPEM, caKey, err := issue(caCert, nil, nil)
	if err != nil {
		return err
	}

	serverCert := &x509.Certificate{
		Subject: pkix.Name{CommonName: host}, NotBefore: caCert.NotBefore, NotAfter: caCert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		serverCert.IPAddresses = []net.IP{ip}
	} else {
		serverCert.DNSNames = []string{host}
	}
	serverPEM, serverKey, err := issue(serverCert, caCert, caKey)
	if err != nil {
		return err
	}
	clientCert := &x509.Certificate{
		Subject: pkix.Name{CommonName: "Translator client"}, NotBefore: caCert.NotBefore, NotAfter: caCert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientPEM, clientKey, err := issue(clientCert, caCert, caKey)
	if err != nil {
		return err
	}

	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("create new PKI directory: %w", err)
	}
	for _, role := range []struct {
		name string
		cert []byte
		key  ed25519.PrivateKey
	}{
		{"client", clientPEM, clientKey},
		{"server", serverPEM, serverKey},
	} {
		roleDir := filepath.Join(dir, role.name)
		if err := os.Mkdir(roleDir, 0700); err != nil {
			return err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(role.key)
		if err != nil {
			return err
		}
		for _, file := range []struct {
			name string
			data []byte
		}{
			{"ca.pem", caPEM},
			{"cert.pem", role.cert},
			{"key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
		} {
			if err := os.WriteFile(filepath.Join(roleDir, file.name), file.data, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

func issue(cert, issuer *x509.Certificate, signer ed25519.PrivateKey) ([]byte, ed25519.PrivateKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cert.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	cert.SerialNumber.Add(cert.SerialNumber, big.NewInt(1))
	if issuer == nil {
		issuer, signer = cert, privateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, issuer, publicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), privateKey, nil
}

func loadTLS(dir, serverName string) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no valid certificate in %s", filepath.Join(dir, "ca.pem"))
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{pair}, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13,
	}
	if serverName == "" {
		config.ClientCAs = pool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		config.RootCAs = pool
		config.ServerName = serverName
	}
	return config, nil
}
