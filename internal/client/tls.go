package client

import (
	"crypto/tls"
	"crypto/x509"
	"os"

	"github.com/oekit/pkg/errors"
)

func buildTLSConfig(caCert, clientCert, clientKey string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caCert != "" {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			return nil, errors.Wrap(err, "read agent ca cert")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("failed to parse agent ca cert pem")
		}
		cfg.RootCAs = pool
	}
	if clientCert != "" && clientKey != "" {
		cert, err := tls.LoadX509KeyPair(clientCert, clientKey)
		if err != nil {
			return nil, errors.Wrap(err, "load agent client keypair")
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
