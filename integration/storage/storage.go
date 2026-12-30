// Package storage plays the storage host that GitHub redirects to for the download of an SBOM.
package storage

import (
	"crypto/rand"
	"net"
	"net/http"
	"time"
)

// lifetime is how long a signed address works.
const lifetime = 5 * time.Minute

// Serve makes a file available at a signed address for a while, on a port of its own of this machine. The proxy of the
// harness is not before it: the host is not GitHub's API, and a client has to come without its credential.
func Serve(file []byte, path string) (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	signature := rand.Text()
	server := &http.Server{ReadHeaderTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "": // Azure refuses a signed address with a credential beside it
			http.Error(w, "InvalidAuthenticationInfo", http.StatusBadRequest)
		case r.URL.Path != path || r.URL.Query().Get("sig") != signature:
			http.Error(w, "AuthenticationFailed", http.StatusForbidden)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(file)
		}
	})}
	time.AfterFunc(lifetime, func() { _ = server.Close() })
	go func() { _ = server.Serve(l) }()
	return "http://" + l.Addr().String() + path + "?sig=" + signature, nil
}
