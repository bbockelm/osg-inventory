package observe

import (
	"context"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/security"
	htcondor "github.com/htcondor/golang-htcondor"
	htconfig "github.com/htcondor/golang-htcondor/config"
)

// HTCondorCollector queries collectors with golang-htcondor, anonymously.
type HTCondorCollector struct {
	// cfg is an empty HTCondor configuration: the host's condor_config (and whatever
	// credentials it points at) is never read.
	cfg *htconfig.Config
}

// NewHTCondorCollector returns a Collector that queries without credentials.
func NewHTCondorCollector() *HTCondorCollector {
	return &HTCondorCollector{cfg: htconfig.NewEmpty()}
}

// anonymous is the client security of every query: no authentication methods and
// authentication NEVER, so no credential is presented even if one is on disk; encryption and
// integrity as the collector prefers.
func anonymous() *security.SecurityConfig {
	return &security.SecurityConfig{
		Authentication: security.SecurityNever,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
	}
}

// Query streams the ads of adType from the collector at address, projected to projection.
func (h *HTCondorCollector) Query(ctx context.Context, address, adType string, projection []string, each func(*classad.ClassAd) error) error {
	ctx, cancel := context.WithCancel(htcondor.WithSecurityConfig(ctx, anonymous()))
	defer cancel()
	c := htcondor.NewCollector(address).WithConfig(h.cfg)
	ch, err := c.QueryAdsStream(ctx, adType, "", projection, -1, &htcondor.StreamOptions{BufferSize: 1000, WriteTimeout: time.Minute})
	if err != nil {
		return err
	}
	var first error
	for r := range ch {
		if first != nil {
			continue // drain until the query goroutine closes the channel
		}
		if r.Err != nil {
			first = r.Err
			cancel()
			continue
		}
		if err := each(r.Ad); err != nil {
			first = err
			cancel()
		}
	}
	return first
}
