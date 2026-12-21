package evidence

import (
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Prober is the bounded, read-only network surface a check may use in the
// active mode (`--active`). It is deliberately minimal: endpoint reachability
// and a capped plain-HTTP GET. There is no write, no credential retrieval, and
// no arbitrary request builder. A nil Prober means the active mode is off and
// no network check may run — every caller must nil-check before using it.
//
// Observing reachability and IMDSv1/v2 posture is permitted under `--active`;
// retrieving credential material is not. Callers must request only
// non-credential endpoints (e.g. the metadata index), never credential paths.
type Prober interface {
	// TCPReachable reports whether host:port accepts a TCP connection within a
	// short timeout. It opens and immediately closes the connection; it sends
	// no payload.
	TCPReachable(host string, port int) bool
	// HTTPGetStatus performs a bounded plain-HTTP GET (short timeout, no
	// redirects, capped body) and returns the status code and a body prefix.
	// ok is false on any transport error.
	HTTPGetStatus(url string) (status int, body string, ok bool)
}

const (
	probeTimeout = 2 * time.Second
	probeMaxBody = 8 << 10 // 8 KiB cap on any probed response body.
)

// OSProber is the real network prober. It is used only when `--active` is set
// and only for the endpoints a check declares in its AccessProfile.
type OSProber struct{}

func (OSProber) TCPReachable(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), probeTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (OSProber) HTTPGetStatus(url string) (int, string, bool) {
	client := &http.Client{
		Timeout: probeTimeout,
		// Do not follow redirects: a redirect could point the probe at an
		// unintended host.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		return 0, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeMaxBody))
	return resp.StatusCode, string(body), true
}

// ProbeResponse is a canned HTTP response for MapProber.
type ProbeResponse struct {
	Status int
	Body   string
}

// MapProber is an in-memory Prober for tests. Reachable is keyed by
// "host:port"; GetStatus is keyed by exact URL.
type MapProber struct {
	Reachable map[string]bool
	GetStatus map[string]ProbeResponse
}

func (m MapProber) TCPReachable(host string, port int) bool {
	return m.Reachable[host+":"+strconv.Itoa(port)]
}

func (m MapProber) HTTPGetStatus(url string) (int, string, bool) {
	r, ok := m.GetStatus[url]
	if !ok {
		return 0, "", false
	}
	return r.Status, r.Body, true
}
