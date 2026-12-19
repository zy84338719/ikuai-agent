package collector

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/oekit/pkg/errors"
	"github.com/zy84338719/ikuai-api/service"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
)

// RouterAPI is the minimal ikuai-api surface needed by the collector (easy to mock in tests).
type RouterAPI interface {
	Monitoring() *service.MonitoringService
	Log() *service.LogService
}

// Collector gathers telemetry snapshots from a local iKuai v4 router via ikuai-api.
type Collector struct {
	api RouterAPI
}

// New creates a Collector backed by an ikuai-api APIClient.
func New(api *service.APIClient) *Collector {
	return &Collector{api: api}
}

// NewWithAPI creates a Collector using the RouterAPI interface (for tests).
func NewWithAPI(api RouterAPI) *Collector {
	return &Collector{api: api}
}

// Collect performs a single non-fatal telemetry pass against the local router.
// Individual sub-endpoint errors are tolerated so partial firmware quirks never
// abort the entire snapshot; only total failure (e.g. system unreachable) returns error.
func (c *Collector) Collect(ctx context.Context) (snap *agent.TelemetrySnapshot, routerVersion string, latencyMs int64, err error) {
	start := time.Now()
	mon := c.api.Monitoring()

	sysRaw, err := mon.GetMonitoringSystem(ctx)
	latencyMs = time.Since(start).Milliseconds()
	if err != nil {
		return nil, "", latencyMs, errors.Wrap(err, "collect monitoring system")
	}

	routerVersion = extractVersion(sysRaw)
	resRaw, _ := collectResources(ctx, mon)
	ifacesRaw, _ := mon.GetMonitoringInterfacesTraffic(ctx)
	clientsRaw, _ := mon.GetMonitoringClientsOnline(ctx)
	protosRaw, _ := mon.GetMonitoringProtocols(ctx)
	noticesRaw, _ := c.api.Log().ListLogNotice(ctx, &service.LogNoticeListOptions{Page: 1, PageSize: 5})

	clientsSummary, topClients := summarizeClients(clientsRaw)

	snap = &agent.TelemetrySnapshot{
		CollectedAtUnix:   time.Now().Unix(),
		RouterVersion:     routerVersion,
		SystemJson:         rawOrEmpty(sysRaw),
		ResourcesJson:     rawOrEmpty(resRaw),
		InterfacesJson:     rawOrEmpty(ifacesRaw),
		ClientsSummaryJson: clientsSummary,
		TopClientsJson:     topClients,
		ProtocolsJson:     rawOrEmpty(protosRaw),
		NoticesJson:       rawOrEmpty(noticesRaw),
	}
	return snap, routerVersion, latencyMs, nil
}

func collectResources(ctx context.Context, mon *service.MonitoringService) (json.RawMessage, error) {
	// Try combined cpu/memory/temp load endpoints over the last hour.
	end := time.Now().Unix()
	start := end - 3600
	cpuRaw, _ := mon.LoadCpu(ctx, &service.MonitoringCpuLoadOptions{
		DataType: "hour", StartTime: start, EndTime: end, Math: "avg",
	})
	memRaw, _ := mon.LoadMemory(ctx, &service.MonitoringMemoryLoadOptions{
		DataType: "hour", StartTime: start, EndTime: end, Math: "avg",
	})
	tempRaw, _ := mon.LoadCputemp(ctx, &service.MonitoringCputempLoadOptions{
		DataType: "hour", StartTime: start, EndTime: end, Math: "avg",
	})
	payload := map[string]json.RawMessage{
		"cpu":    rawOrEmptyJSON(cpuRaw),
		"memory": rawOrEmptyJSON(memRaw),
		"temp":   rawOrEmptyJSON(tempRaw),
	}
	out, err := json.Marshal(payload)
	return out, err
}

func extractVersion(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	for _, k := range []string{"verinfo", "version", "system_version", "firmware", "app_version"} {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func rawOrEmpty(r json.RawMessage) string {
	if len(r) == 0 {
		return "{}"
	}
	return string(r)
}

func rawOrEmptyJSON(r json.RawMessage) json.RawMessage {
	if len(r) == 0 {
		return json.RawMessage(`{}`)
	}
	return r
}

type clientRow struct {
	IP      string `json:"ip"`
	IPAddr  string `json:"ip_addr"`
	MAC     string `json:"mac"`
	Comment string `json:"comment"`
	Term    string `json:"termname"`
	Host    string `json:"hostname"`
	Down    any    `json:"download"`
	Up      any    `json:"upload"`
	UpRate  any    `json:"upload_rate"`
	DnRate  any    `json:"download_rate"`
}

func summarizeClients(raw json.RawMessage) (summaryJSON string, topJSON string) {
	var clients []map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &clients)
	}
	wired, wireless := 0, 0
	type ranked struct {
		Name string         `json:"name"`
		IP   string         `json:"ip"`
		MAC  string         `json:"mac"`
		Data map[string]any `json:"raw"`
		Rate float64
	}
	list := make([]ranked, 0, len(clients))
	for _, c := range clients {
		if iface, _ := c["interface"].(string); iface == "wireless" || iface == "wifi" {
			wireless++
		} else {
			wired++
		}
		name := firstNonEmpty(
			strVal(c["comment"]),
			strVal(c["termname"]),
			strVal(c["hostname"]),
			strVal(c["ip_addr"]),
			strVal(c["ip"]),
		)
		ip := firstNonEmpty(strVal(c["ip_addr"]), strVal(c["ip"]))
		mac := strVal(c["mac"])
		r := numVal(c["upload_rate"]) + numVal(c["download_rate"]) + numVal(c["upload"]) + numVal(c["download"])
		list = append(list, ranked{Name: name, IP: ip, MAC: mac, Data: c, Rate: r})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Rate > list[j].Rate })
	if len(list) > 10 {
		list = list[:10]
	}
	topRaw, _ := json.Marshal(list)
	sumRaw, _ := json.Marshal(map[string]int{
		"total":    len(clients),
		"wired":    wired,
		"wireless": wireless,
	})
	return string(sumRaw), string(topRaw)
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

func numVal(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int64:
		return float64(n)
	case int:
		return float64(n)
	default:
		return 0
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
