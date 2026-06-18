package netpol_test

import (
	"bufio"
	"bytes"
	. "github.com/cloudnativelabs/kube-router/pkg/controllers/netpol"
	"strings"
	"testing"
)

func TestNFTablesSimpleIngress(t *testing.T) {
	pod1 := NewPodInfo("test-pod-1", "application-ns", "192.168.2.1")
	pod2 := NewPodInfo("test-pod-2", "application-ns", "192.168.2.2")
	inRule1 := NewIngressRule([]PodInfo{}, IpBlocks("192.168.4.2/24", "192.168.5.2/24"),
		Ports(NewTCPPort(80),
			NewTCPPort(8080)))

	eRule1 := NewEgressRule([]PodInfo{*pod2}, IpBlocks("192.168.4.2/24", "192.168.5.2/24"),
		Ports(NewTCPPort(443)))

	blocks := IpBlocks("192.168.8.0/24")
	blocks[0].Except = []string{"192.168.8.15/31", "192.168.8.50/31", "192.168.8.150/32"}
	eRule2 := NewEgressRule([]PodInfo{*pod1}, blocks, Ports(NewProtocolAndPort("UDP", nil)))

	np1 := NewNetworkPolicyInfo("test-policy1", "application-ns", "both", &[]IngressRule{inRule1}, &[]EgressRule{eRule1}, *pod1)
	np2 := NewNetworkPolicyInfo("test-policy2", "application-ns", "both", &[]IngressRule{}, &[]EgressRule{eRule2}, *pod2)

	iPods := make(map[string]PodInfo, 0)
	ePods := make(map[string]PodInfo, 0)
	iPods[pod1.IP] = *pod1
	ePods[pod2.IP] = *pod2

	nft, err := NewNFTablesHandler("192.168.7.0/23", false)
	if err != nil {
		t.Error(err.Error())
	}

	var buffer bytes.Buffer
	var writer = bufio.NewWriter(&buffer)
	if err := nft.Generate(writer, &NFTablesInfo{
		TableName:   "kube-router-test",
		EgressPods:  ePods,
		IngressPods: iPods,
		LocalIp4:    []string{"192.168.10.9"},
		LocalIp6:    []string{},
		Policies:    []NetworkPolicyInfo{*np1, *np2},
	}); err != nil {
		t.Error(err.Error())
	}
	writer.Flush()

	output := buffer.String()
	t.Log(output)

	if contains := strings.Contains(output, "ip daddr { 192.168.2.1, } ip saddr { 192.168.4.2/24,192.168.5.2/24 } tcp dport 80 accept"); !contains {
		t.Fail()
	}
	if contains := strings.Contains(output, "ip daddr { 192.168.2.1, } ip saddr { 192.168.4.2/24,192.168.5.2/24 } tcp dport 8080 accept"); !contains {
		t.Fail()
	}
	if contains := strings.Contains(output, "ip saddr { 192.168.2.1, } ip daddr { 192.168.2.2,192.168.4.2/24,192.168.5.2/24 } tcp dport 443 accept"); !contains {
		t.Fail()
	}
	if contains := strings.Contains(output, "ip saddr { 192.168.2.2, } ip daddr { 192.168.2.1,192.168.8.0/24 } ip daddr != { 192.168.8.15/31,192.168.8.50/31,192.168.8.150/32 } ip protocol udp accept"); !contains {
		t.Fail()
	}
	if contains := strings.Contains(output, "ip saddr { 192.168.10.9, } accept"); !contains {
		t.Fail()
	}
}

func generate(t *testing.T, policies ...NetworkPolicyInfo) string {
	nft, err := NewNFTablesHandler("192.168.7.0/23", false)
	if err != nil {
		t.Fatal(err.Error())
	}
	var buffer bytes.Buffer
	writer := bufio.NewWriter(&buffer)
	if err := nft.Generate(writer, &NFTablesInfo{
		TableName:   "kube-router-test",
		EgressPods:  map[string]PodInfo{},
		IngressPods: map[string]PodInfo{},
		LocalIp4:    []string{},
		LocalIp6:    []string{},
		Policies:    policies,
	}); err != nil {
		t.Fatal(err.Error())
	}
	writer.Flush()
	output := buffer.String()
	t.Log(output)
	return output
}

// A mixed-family ipBlock keeps the IPv4 peer and drops the IPv6 one; the
// IPv4-only table never receives the IPv6 literal that would fail "nft -f".
func TestNFTablesDropsIPv6FromMixedIPBlock(t *testing.T) {
	pod := NewPodInfo("test-pod", "ns", "192.168.2.1")
	rule := NewIngressRule([]PodInfo{}, IpBlocks("192.168.4.0/24", "2001:db8::/32"), Ports(NewTCPPort(80)))
	np := NewNetworkPolicyInfo("p", "ns", "ingress", &[]IngressRule{rule}, &[]EgressRule{}, *pod)

	output := generate(t, *np)

	if strings.Contains(output, "2001:db8") {
		t.Error("IPv6 CIDR leaked into IPv4 table")
	}
	if !strings.Contains(output, "ip saddr { 192.168.4.0/24 } tcp dport 80 accept") {
		t.Error("surviving IPv4 source was not rendered")
	}
}

// A rule whose only peer is IPv6 must be dropped entirely, never emitted
// without a source match (which would silently widen it to allow-all).
func TestNFTablesIPv6OnlyRuleFailsClosed(t *testing.T) {
	pod := NewPodInfo("test-pod", "ns", "192.168.2.1")
	rule := NewEgressRule([]PodInfo{}, IpBlocks("2001:db8::/32"), Ports(NewTCPPort(443)))
	np := NewNetworkPolicyInfo("p", "ns", "egress", &[]IngressRule{}, &[]EgressRule{rule}, *pod)

	output := generate(t, *np)

	if strings.Contains(output, "2001:db8") {
		t.Error("IPv6 CIDR leaked into IPv4 table")
	}
	if strings.Contains(output, "dport 443") {
		t.Error("IPv6-only rule was emitted (and widened to allow-all) instead of dropped")
	}
}

// An IPv6 entry in ipBlock.except is dropped while the IPv4 except is kept.
func TestNFTablesDropsIPv6Except(t *testing.T) {
	pod := NewPodInfo("test-pod", "ns", "192.168.2.1")
	blocks := IpBlocks("192.168.8.0/24")
	blocks[0].Except = []string{"192.168.8.15/32", "2001:db8::1/128"}
	rule := NewEgressRule([]PodInfo{}, blocks, Ports(NewTCPPort(443)))
	np := NewNetworkPolicyInfo("p", "ns", "egress", &[]IngressRule{}, &[]EgressRule{rule}, *pod)

	output := generate(t, *np)

	if strings.Contains(output, "2001:db8") {
		t.Error("IPv6 except leaked into IPv4 table")
	}
	if !strings.Contains(output, "ip daddr != { 192.168.8.15/32 }") {
		t.Error("surviving IPv4 except was not rendered")
	}
}
