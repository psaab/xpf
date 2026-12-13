package main

import (
	"testing"
)

func TestRemoteShowServicesGeoIP19584(t *testing.T) {
	fake := &testRoutingRecorder12077{}
	c := &ctl{client: fake}

	if err := c.handleShowServices([]string{"geoip", "status"}); err != nil {
		t.Fatalf("handleShowServices(geoip status): %v", err)
	}
	if err := c.handleShowServices([]string{"geoip", "lookup", "1.1.1.1"}); err != nil {
		t.Fatalf("handleShowServices(geoip lookup 1.1.1.1): %v", err)
	}
	if len(fake.topics) != 2 ||
		fake.topics[0] != "services-geoip-status" ||
		fake.topics[1] != "services-geoip-lookup:1.1.1.1" {
		t.Fatalf("topics = %v, want [services-geoip-status services-geoip-lookup:1.1.1.1]", fake.topics)
	}
	if err := c.handleShowServices([]string{"geoip", "lookup"}); err == nil {
		t.Fatal("handleShowServices(geoip lookup) without IP succeeded, want error")
	}
	if err := c.handleShowServices([]string{"geoip", "lookup", "1.1.1.1", "extra"}); err == nil {
		t.Fatal("handleShowServices(geoip lookup 1.1.1.1 extra) with trailing arg succeeded, want error")
	}
	if err := c.handleShowServices([]string{"geoip", "bogus"}); err == nil {
		t.Fatal("handleShowServices(geoip bogus) succeeded, want error")
	}
}
