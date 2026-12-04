package blocklist

import "time"

func (m *Manager) SetAutoUpdate(enabled bool) {
	m.updateMu.Lock()
	m.autoUpdate = enabled
	m.updateMu.Unlock()
}

func (m *Manager) IDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.sources))
	for id := range m.sources {
		ids = append(ids, id)
	}
	return ids
}

func (m *Manager) HealthStatus(id string, now time.Time) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	source := m.sources[id]
	if source == nil || len(source.items) == 0 || source.last.IsZero() || source.err != "" || now.Sub(source.last) > 72*time.Hour {
		return "degraded"
	}
	return "ok"
}
