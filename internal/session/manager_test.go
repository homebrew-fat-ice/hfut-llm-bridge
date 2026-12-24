package session

import "testing"

func TestParseTicketInputFormats(t *testing.T) {
	want := "0123456789abcdef"
	inputs := []string{
		"0123456789abcdef",
		"  0123456789abcdef  ",
		"wengine_vpn_ticketwebvpn_hfut_edu_cn=0123456789abcdef",
		"show_vpn=1; wengine_vpn_ticketwebvpn_hfut_edu_cn=0123456789abcdef; refresh=1",
		"Cookie: wengine_vpn_ticketwebvpn_hfut_edu_cn=0123456789abcdef; heartbeat=1",
	}

	for _, in := range inputs {
		got, err := ParseTicketInput(in)
		if err != nil {
			t.Fatalf("ParseTicketInput(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseTicketInput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseTicketInputRejectsInvalid(t *testing.T) {
	bad := []string{
		"",
		"short",
		"other_cookie=1234567890",
		"0123456789abcdef\r\nInjected: header",
	}
	for _, in := range bad {
		if _, err := ParseTicketInput(in); err == nil {
			t.Fatalf("expected error for invalid input %q, got nil", in)
		}
	}
}
