package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"sync"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// reports makes the SBOM reports. GitHub gives a report in three steps: a call that asks for it, a call that says 202
// until it is ready and then redirects, and a download from a storage host, whose address is signed.
type reports struct {
	storage Storage
	mu      sync.Mutex
	pending map[string]bool // by id: asked for, and not fetched since
}

// Storage makes a file available at a signed address, whose path is given, and returns that address.
type Storage func(file []byte, path string) (address string, err error)

// noStorage gives an address where nobody answers.
func noStorage(_ []byte, path string) (string, error) {
	return "https://storage.example.com" + path + "?sig=none", nil
}

func newReports(storage Storage) *reports {
	return &reports{storage: storage, pending: map[string]bool{}}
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
	address, err := s.storage(file, "/sbom-reports/"+id+".json")
	if err != nil {
		return nil, err
	}
	return &kit.Response{Status: http.StatusFound, Header: http.Header{"Location": {address}}}, nil
}
