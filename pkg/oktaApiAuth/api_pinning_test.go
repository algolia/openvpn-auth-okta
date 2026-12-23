// SPDX-FileCopyrightText: 2023-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2023-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package oktaApiAuth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pinnedServerCert struct {
	tlsCert tls.Certificate
	pin     string
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "openvpn-auth-okta test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

func newPinnedServerCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64) pinnedServerCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	require.NoError(t, err)

	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	digest := sha256.Sum256(pubKeyDER)

	return pinnedServerCert{
		tlsCert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pin:     base64.StdEncoding.EncodeToString(digest[:]),
	}
}

// startPinTestServer starts a local TLS HTTP server that presents certs in
// order for successive handshakes, repeating the last one once exhausted.
func startPinTestServer(t *testing.T, handler http.Handler, certs ...tls.Certificate) string {
	t.Helper()
	require.NotEmpty(t, certs)
	if handler == nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
		})
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var handshakes atomic.Int64
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			idx := int(handshakes.Add(1) - 1)
			if idx >= len(certs) {
				idx = len(certs) - 1
			}
			return &certs[idx], nil
		},
	}
	srv := &http.Server{
		Handler:      handler,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, tlsCfg)) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return "https://" + ln.Addr().String()
}

func newTrustedCAEndEntityCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, chain ...[]byte) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	require.NoError(t, err)

	certs := append([][]byte{der}, chain...)
	return tls.Certificate{Certificate: certs, PrivateKey: key}
}

func TestTransportPinningRejectsCATrueLeafWithPinnedExtraCert(t *testing.T) {
	caCert, caKey := newTestCA(t)
	pinned := newPinnedServerCert(t, caCert, caKey, 7)
	attackerCert := newTrustedCAEndEntityCert(t, caCert, caKey, 8, pinned.tlsCert.Certificate[0])

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	url := startPinTestServer(t, nil, attackerCert)
	a := New()
	a.ApiConfig.Url = url
	a.ApiConfig.AssertPin = []string{pinned.pin}
	a.UserConfig = &OktaUserConfig{}
	a.rootCAs = roots

	err := a.InitPool()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "server pubkey does not match pinned keys")
	}
}

func TestTransportPinning(t *testing.T) {
	caCert, caKey := newTestCA(t)
	pinned := newPinnedServerCert(t, caCert, caKey, 2)
	unpinned := newPinnedServerCert(t, caCert, caKey, 3)

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	tests := []struct {
		name        string
		serverCerts []tls.Certificate
		wantErr     string
	}{
		{
			name:        "matching pinned key succeeds",
			serverCerts: []tls.Certificate{pinned.tlsCert},
		},
		{
			name:        "unpinned trusted key on API connection is rejected",
			serverCerts: []tls.Certificate{pinned.tlsCert, unpinned.tlsCert},
			wantErr:     "server pubkey does not match pinned keys",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			url := startPinTestServer(t, nil, test.serverCerts...)
			a := New()
			a.ApiConfig.Url = url
			a.ApiConfig.AssertPin = []string{pinned.pin}
			a.UserConfig = &OktaUserConfig{}
			a.rootCAs = roots

			require.NoError(t, a.InitPool())
			code, _, err := a.oktaReq(http.MethodPost, "/authn",
				map[string]string{"username": username, "password": password})
			if test.wantErr == "" {
				assert.NoError(t, err)
				assert.Equal(t, http.StatusOK, code)
				return
			}
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), test.wantErr)
			}
		})
	}
}

func TestInitPoolRejectsRedirects(t *testing.T) {
	caCert, caKey := newTestCA(t)
	pinned := newPinnedServerCert(t, caCert, caKey, 2)

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	var targetHit atomic.Bool
	target := startPinTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}), pinned.tlsCert)
	redirector := startPinTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}), pinned.tlsCert)

	a := New()
	a.ApiConfig.Url = redirector
	a.ApiConfig.AssertPin = []string{pinned.pin}
	a.UserConfig = &OktaUserConfig{}
	a.rootCAs = roots

	require.NoError(t, a.InitPool())
	code, _, err := a.oktaReq(http.MethodPost, "/authn",
		map[string]string{"username": username, "password": password})
	assert.Equal(t, 0, code)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), errRedirectNotAllowed.Error())
	}
	assert.False(t, targetHit.Load())
}
