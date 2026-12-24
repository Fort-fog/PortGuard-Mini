package main

import (
	"strings"
	"testing"
	"time"
)

func TestTrustedSSHAddresses(t *testing.T) {
	got := trustedSSHAddresses("# administrator\n198.51.100.10 # trusted\nnot-an-ip\n\n")
	if len(got) != 1 || !got["198.51.100.10"] {
		t.Fatalf("unexpected trusted IPs: %#v", got)
	}
}
func TestParseSSHLogins(t *testing.T) {
	log := "Accepted publickey for root from 198.51.100.10 port 4000 ssh2\nAccepted publickey for root from 203.0.113.8 port 5000 ssh2\nFailed password for invalid user pi from 198.51.100.3 port 20 ssh2\n"
	found := parseSSHLogins(log, map[string]bool{"198.51.100.10": true})
	if len(found) != 2 || !strings.Contains(found[0], "TRUSTED") || !strings.Contains(found[1], "UNRECOGNIZED") {
		t.Fatalf("unexpected: %#v", found)
	}
}
func TestParseSSHLoginsNoTrustedList(t *testing.T) {
	found := parseSSHLogins("Accepted publickey for root from 198.51.100.10 port 20 ssh2\n", nil)
	if len(found) != 1 || !strings.Contains(found[0], "OBSERVED") {
		t.Fatalf("unexpected: %#v", found)
	}
}

func TestSSHReviewWindow(t *testing.T) {
	now := time.Unix(1800000000, 0)
	if !sshReviewStart(now, time.Time{}).Equal(now.Add(-6 * time.Minute)) {
		t.Fatal("unexpected initial review window")
	}
	if !sshReviewStart(now, now.Add(-11*time.Minute)).Equal(now.Add(-12 * time.Minute)) {
		t.Fatal("gap after delayed audit")
	}
}

func TestSSHAdditionalMethods(t *testing.T) {
	log := "Accepted hostbased for root from 2001:db8::1 port 22 ssh2\nAccepted gssapi-with-mic for root from 192.0.2.4 port 23 ssh2\nInvalid user Accepted password for root from 192.0.2.5 port 24"
	if len(parseSSHLogins(log, nil)) != 2 || len(parseRootLogins(log)) != 2 {
		t.Fatal("unexpected accepted login classification")
	}
}
