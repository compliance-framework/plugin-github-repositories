package handlers

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path"
	"sync"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// reports makes the SBOM reports. GitHub gives a report in three steps: a call that asks for it, a call that says 202
// until it is ready and then redirects, and a download from a storage host, whose address is signed.
type reports struct {
	mu      sync.Mutex
	pending map[string]bool   // by id: asked for, and not fetched since
	files   map[string][]byte // by the signature of the download
	address string            // of the storage host, once it runs
}

func newReports() *reports {
	return &reports{pending: map[string]bool{}, files: map[string][]byte{}}
}

// reportID is the end of the address that a client asks for the report.
func reportID(sbom kit.Object) string { return path.Base(fmt.Sprint(sbom["sbom_url"])) }

func (s *reports) generate(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	sbom, ok := r.Store.Get("sbom", key+"/main")
	if !ok {
		return nil, kit.NotFound()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[reportID(sbom)] = true
	return kit.JSON(http.StatusCreated, r.Store.Public("sbom", sbom)), nil
}

func (s *reports) fetch(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	sbom, ok := r.Store.Get("sbom", key+"/main")
	id := r.Path["sbom_uuid"]
	if !ok || id != reportID(sbom) {
		return nil, kit.NotFound()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[id] {
		delete(s.pending, id)
		return &kit.Response{Status: http.StatusAccepted, Header: http.Header{}}, nil
	}
	file, err := json.Marshal(sbom["sbom"])
	if err != nil {
		return nil, err
	}
	if err := s.start(); err != nil {
		return nil, err
	}
	signature := rand.Text()
	s.files[signature] = file
	return &kit.Response{Status: http.StatusFound, Header: http.Header{"Location": {s.address + "/sbom-reports/" + id + ".json?sig=" + signature}}}, nil
}

// start runs the storage host, on a port of its own of this machine. The proxy of the harness is not before it: the host
// is not GitHub's API, and a client has to come without its credential.
func (s *reports) start() error {
	if s.address != "" {
		return nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.address = "http://" + l.Addr().String()
	server := &http.Server{Handler: http.HandlerFunc(s.download), ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = server.Serve(l) }() // until the emulator ends
	return nil
}

func (s *reports) download(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	file, ok := s.files[r.URL.Query().Get("sig")]
	s.mu.Unlock()
	switch {
	case r.Header.Get("Authorization") != "": // Azure refuses a signed address with a credential beside it
		http.Error(w, "InvalidAuthenticationInfo", http.StatusBadRequest)
	case !ok:
		http.Error(w, "AuthenticationFailed", http.StatusForbidden)
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(file)
	}
}
