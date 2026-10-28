package hostmetrics

import (
	"errors"
	"math"
	"testing"
	"time"
)

type memoryReader map[string]string

func (m memoryReader) ReadFile(path string) ([]byte, error) {
	value, ok := m[path]
	if !ok {
		return nil, errors.New("missing " + path)
	}
	return []byte(value), nil
}

func fixture() memoryReader {
	return memoryReader{
		"/proc/stat":      "cpu  100 0 50 850 0 0 0 0 0 0\n",
		"/proc/meminfo":   "MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\n",
		"/proc/net/route": "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0\ndocker0 00000000 00000000 0001 0 0 500 00000000 0 0 0\n",
		"/sys/class/net/eth0/statistics/rx_bytes":   "1000\n",
		"/sys/class/net/eth0/statistics/tx_bytes":   "2000\n",
		"/sys/class/net/eth0/statistics/rx_dropped": "4\n",
		"/sys/class/net/eth0/statistics/tx_dropped": "2\n",
		"/sys/class/net/eth0/statistics/rx_errors":  "1\n",
		"/sys/class/net/eth0/statistics/tx_errors":  "0\n",
		"/proc/loadavg":                              "2.00 1.50 1.00 1/100 123\n",
		"/proc/cpuinfo":                              "processor: 0\nmodel name: Test EPYC 9004\nprocessor: 1\n",
		"/etc/os-release":                            "NAME=Ubuntu\nVERSION_ID=24.04\n",
		"/proc/sys/kernel/osrelease":                 "6.8.0-test\n",
		"/proc/net/if_inet6":                         "20010db8000000000000000000000001 02 40 00 00 eth0\nfe800000000000000000000000000001 02 40 20 80 eth0\n",
		"/proc/uptime":                               "12345.50 100.00\n",
		"/proc/pressure/cpu":                         "some avg10=42.50 avg60=30.00 avg300=20.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
		"/proc/net/snmp":                             "Tcp: RtoAlgorithm RetransSegs InErrs\nTcp: 1 100 5\n",
		"/proc/net/netstat":                          "TcpExt: ListenOverflows ListenDrops TCPBacklogDrop\nTcpExt: 2 3 4\n",
		"/proc/net/softnet_stat":                     "00000001 00000002 00000003 00000000\n00000001 00000004 00000005 00000000\n",
		"/proc/sys/net/netfilter/nf_conntrack_count": "50\n",
		"/proc/sys/net/netfilter/nf_conntrack_max":   "100\n",
	}
}

func TestSamplerCalculatesHostUsageAndDefaultRouteRates(t *testing.T) {
	reader := fixture()
	s := NewWithReader(reader, time.Second)
	now := time.Date(2026, 10, 7, 9, 30, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	first := s.Sample()
	if first.CPUPercent != nil || first.Network.RXBytesPerSecond != nil {
		t.Fatal("first sample unexpectedly contains rates")
	}
	if first.MemoryUsedBytes == nil || *first.MemoryUsedBytes != 3*1024*1024*1024 {
		t.Fatalf("unexpected used memory: %+v", first.MemoryUsedBytes)
	}
	if first.Network.Interface != "eth0" || *first.Network.RXBytesTotal != 1000 {
		t.Fatalf("unexpected network selection: %+v", first.Network)
	}
	if first.Hardware.CPUModel != "Test EPYC 9004" || first.Hardware.OSName != "Ubuntu" || first.Hardware.OSVersion != "24.04" || first.Hardware.Kernel != "6.8.0-test" || first.Hardware.PublicIPv6 != "2001:0db8:0000:0000:0000:0000:0000:0001" {
		t.Fatalf("unexpected cached hardware facts: %+v", first.Hardware)
	}
	if first.UptimeSeconds == nil || *first.UptimeSeconds != 12345.5 {
		t.Fatalf("unexpected uptime: %+v", first.UptimeSeconds)
	}

	reader["/proc/stat"] = "cpu  180 0 60 960 0 0 0 0 0 0\n"
	reader["/sys/class/net/eth0/statistics/rx_bytes"] = "3048\n"
	reader["/sys/class/net/eth0/statistics/tx_bytes"] = "3024\n"
	now = now.Add(2 * time.Second)
	second := s.Sample()
	if second.SampleIntervalMS != 2000 || second.CPUPercent == nil || math.Abs(*second.CPUPercent-45) > .001 {
		t.Fatalf("unexpected CPU sample: %+v", second)
	}
	if second.Network.RXBytesPerSecond == nil || *second.Network.RXBytesPerSecond != 1024 || *second.Network.TXBytesPerSecond != 512 {
		t.Fatalf("unexpected network rates: %+v", second.Network)
	}
}

func TestSamplerReportsKernelPressureAndCounterRates(t *testing.T) {
	reader := fixture()
	s := NewWithReader(reader, time.Second)
	now := time.Date(2026, 10, 9, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	first := s.Sample()
	if first.Pressure == nil || first.Pressure.CPU.SomeAvg10 != 42.5 {
		t.Fatalf("missing CPU pressure: %+v", first.Pressure)
	}
	if first.Conntrack.Percent == nil || *first.Conntrack.Percent != 50 {
		t.Fatalf("unexpected conntrack sample: %+v", first.Conntrack)
	}
	reader["/proc/net/snmp"] = "Tcp: RtoAlgorithm RetransSegs InErrs\nTcp: 1 120 7\n"
	reader["/proc/net/netstat"] = "TcpExt: ListenOverflows ListenDrops TCPBacklogDrop\nTcpExt: 4 7 10\n"
	reader["/proc/net/softnet_stat"] = "00000001 00000008 0000000d 00000000\n"
	reader["/sys/class/net/eth0/statistics/rx_dropped"] = "10\n"
	now = now.Add(2 * time.Second)
	second := s.Sample()
	if second.TCP.RetransmitsPerSecond == nil || *second.TCP.RetransmitsPerSecond != 10 {
		t.Fatalf("unexpected retransmit rate: %+v", second.TCP)
	}
	if second.Softnet.DroppedPerSecond == nil || *second.Softnet.DroppedPerSecond != 1 {
		t.Fatalf("unexpected softnet drop rate: %+v", second.Softnet)
	}
	if second.Network.RXDroppedPerSecond == nil || *second.Network.RXDroppedPerSecond != 3 {
		t.Fatalf("unexpected NIC drop rate: %+v", second.Network)
	}
}

func TestSamplerFallsBackWithoutMemAvailable(t *testing.T) {
	reader := fixture()
	reader["/proc/meminfo"] = "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 200 kB\nSReclaimable: 25 kB\nShmem: 75 kB\n"
	s := NewWithReader(reader, time.Second)
	snapshot := s.Sample()
	if snapshot.MemoryUsedBytes == nil || *snapshot.MemoryUsedBytes != 700*1024 {
		t.Fatalf("unexpected fallback memory: %+v", snapshot.MemoryUsedBytes)
	}
}

func TestSamplerDoesNotReportNegativeRatesAfterCounterReset(t *testing.T) {
	reader := fixture()
	s := NewWithReader(reader, time.Second)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Sample()
	reader["/sys/class/net/eth0/statistics/rx_bytes"] = "1\n"
	reader["/sys/class/net/eth0/statistics/tx_bytes"] = "2\n"
	now = now.Add(time.Second)
	snapshot := s.Sample()
	if snapshot.Network.RXBytesPerSecond != nil || snapshot.Network.TXBytesPerSecond != nil {
		t.Fatalf("counter reset produced rates: %+v", snapshot.Network)
	}
}

func TestSamplerDoesNotCarryRatesAcrossInterfaceChange(t *testing.T) {
	reader := fixture()
	s := NewWithReader(reader, time.Second)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Sample()
	reader["/proc/net/route"] = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nens3 00000000 0100000A 0003 0 0 10 00000000 0 0 0\n"
	reader["/sys/class/net/ens3/statistics/rx_bytes"] = "9000\n"
	reader["/sys/class/net/ens3/statistics/tx_bytes"] = "8000\n"
	now = now.Add(time.Second)
	snapshot := s.Sample()
	if snapshot.Network.Interface != "ens3" || snapshot.Network.RXBytesPerSecond != nil {
		t.Fatalf("interface change produced a rate: %+v", snapshot.Network)
	}
}

func TestSamplerUsesElapsedTimeSinceLastValidNetworkSample(t *testing.T) {
	reader := fixture()
	s := NewWithReader(reader, time.Second)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Sample()
	delete(reader, "/sys/class/net/eth0/statistics/rx_bytes")
	now = now.Add(time.Second)
	s.Sample()
	reader["/sys/class/net/eth0/statistics/rx_bytes"] = "3048\n"
	reader["/sys/class/net/eth0/statistics/tx_bytes"] = "4048\n"
	now = now.Add(time.Second)
	snapshot := s.Sample()
	if snapshot.Network.RXBytesPerSecond == nil || *snapshot.Network.RXBytesPerSecond != 1024 || *snapshot.Network.TXBytesPerSecond != 1024 {
		t.Fatalf("invalid sample distorted network rate: %+v", snapshot.Network)
	}
}
