package server

import (
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/whois/src/config"
	runtimeinfo "github.com/apimgr/whois/src/runtime"
	"golang.org/x/net/publicsuffix"
)

type urlObservation struct {
	seen   time.Time
	scheme string
}

type urlLearningState struct {
	mu         sync.RWMutex
	options    config.URLDetectionConfig
	candidates map[string][]urlObservation
	learned    map[string]string
	origins    map[string]string
}

func newURLLearningState(options config.URLDetectionConfig) *urlLearningState {
	return &urlLearningState{
		options:    options,
		candidates: make(map[string][]urlObservation),
		learned:    make(map[string]string),
		origins:    make(map[string]string),
	}
}

func (s *urlLearningState) updateOptions(options config.URLDetectionConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.options == options {
		return
	}
	s.options = options
	if !options.Learning || !options.LiveReload {
		s.candidates = make(map[string][]urlObservation)
		s.learned = make(map[string]string)
		s.origins = make(map[string]string)
	}
}

func (s *urlLearningState) observe(host, port, scheme string, domains []string, now time.Time) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !validURLHostname(host) || len(domains) >= 2 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.options.Learning || !s.options.LiveReload {
		return false
	}
	if len(domains) == 1 {
		base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domains[0]), "."))
		if host == base || !strings.HasSuffix(host, "."+base) {
			return false
		}
	}
	window, err := time.ParseDuration(s.options.SampleWindow)
	if err != nil || window <= 0 {
		window = 5 * time.Minute
	}
	prior := s.candidates[host]
	kept := prior[:0]
	for _, sample := range prior {
		if now.Sub(sample.seen) <= window && !sample.seen.After(now) {
			kept = append(kept, sample)
		}
	}
	kept = append(kept, urlObservation{seen: now, scheme: scheme})
	s.candidates[host] = kept
	minimum := s.options.MinSamples
	if minimum < 1 {
		minimum = 3
	}
	if len(kept) < minimum {
		return false
	}
	old, existed := s.learned[host]
	s.learned[host] = scheme
	origin := scheme + "://" + host
	if port != "" && !(scheme == "http" && port == "80") && !(scheme == "https" && port == "443") {
		origin += ":" + port
	}
	oldOrigin := s.origins[host]
	s.origins[host] = origin
	return !existed || old != scheme || oldOrigin != origin
}

func (s *urlLearningState) learnedHost(host string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	scheme, ok := s.learned[strings.ToLower(strings.TrimSuffix(host, "."))]
	return scheme, ok
}

func (s *urlLearningState) shouldLogChanges() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.options.LogChanges
}

func (s *urlLearningState) learnedHosts() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]string, len(s.learned))
	for host, scheme := range s.learned {
		result[host] = scheme
	}
	return result
}

func (s *urlLearningState) learnedOrigins() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	origins := make([]string, 0, len(s.origins))
	for _, origin := range s.origins {
		origins = append(origins, origin)
	}
	sort.Strings(origins)
	return origins
}

func (s *Server) LearnedURLHosts() map[string]string {
	if s.urlLearning == nil {
		return map[string]string{}
	}
	return s.urlLearning.learnedHosts()
}

func (s *Server) LearnedURLOrigins() []string {
	if s.urlLearning == nil {
		return nil
	}
	return s.urlLearning.learnedOrigins()
}

func (s *Server) CSPConnectOrigins() []string {
	origins := make([]string, 0)
	for _, host := range runtimeinfo.GetAllDomains() {
		if validURLHostname(host) {
			origins = append(origins, "https://"+host)
		}
	}
	origins = append(origins, s.LearnedURLOrigins()...)
	sort.Strings(origins)
	return origins
}

func (s *Server) GetWildcardDomain() string {
	if s.urlLearning == nil {
		return commonDomainWildcard(runtimeinfo.GetAllDomains())
	}
	return s.urlLearning.wildcard(runtimeinfo.GetAllDomains())
}

func (s *Server) GetBaseDomain() string {
	domains := runtimeinfo.GetAllDomains()
	if len(domains) > 0 {
		return commonDomainBase(domains[:1])
	}
	if s.urlLearning == nil {
		return ""
	}
	return s.urlLearning.baseDomain()
}

func (s *urlLearningState) baseDomain() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	counts := make(map[string]int, len(s.learned))
	for host := range s.learned {
		if strings.HasPrefix(host, "www.") {
			continue
		}
		counts[host] = len(s.candidates[host])
	}
	bestHost, bestCount := "", -1
	for host, count := range counts {
		if count > bestCount || count == bestCount && host < bestHost {
			bestHost, bestCount = host, count
		}
	}
	if base, err := publicsuffix.EffectiveTLDPlusOne(bestHost); err == nil {
		return base
	}
	return ""
}

func commonDomainWildcard(domains []string) string {
	base := commonDomainBase(domains)
	if base == "" {
		return ""
	}
	return "*." + base
}

func (s *urlLearningState) wildcard(domains []string) string {
	if len(domains) >= 2 {
		base := commonDomainBase(domains)
		if base != "" {
			return "*." + base
		}
		return ""
	}
	hosts := s.learnedHosts()
	if len(domains) == 1 {
		base := strings.ToLower(strings.TrimSuffix(domains[0], "."))
		hasSubdomain := false
		for host := range hosts {
			if host != base && strings.HasSuffix(host, "."+base) {
				hasSubdomain = true
			}
		}
		if !hasSubdomain {
			return ""
		}
		hosts[base] = ""
	}
	bases := make(map[string]struct{})
	for host := range hosts {
		if base, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			bases[base] = struct{}{}
		}
	}
	if len(bases) != 1 {
		return ""
	}
	for base := range bases {
		matches := 0
		for host := range hosts {
			if host == base || strings.HasSuffix(host, "."+base) {
				matches++
			} else {
				return ""
			}
		}
		if matches < 2 {
			return ""
		}
		return "*." + base
	}
	return ""
}

func commonDomainBase(domains []string) string {
	var bases []string
	for _, domain := range domains {
		base, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")))
		if err != nil {
			return ""
		}
		bases = append(bases, base)
	}
	if len(bases) == 0 {
		return ""
	}
	sort.Strings(bases)
	for _, base := range bases[1:] {
		if base != bases[0] {
			return ""
		}
	}
	return bases[0]
}

func (s *Server) observeProxyURL(host, port, scheme string, domains []string) {
	if s.urlLearning == nil {
		return
	}
	if s.urlLearning.observe(host, port, scheme, domains, time.Now()) && s.urlLearning.shouldLogChanges() {
		log.Printf("INFO: trusted proxy URL host learned or updated: %s (%s)", host, scheme)
	}
}
