package main

import (
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestFormatRemoteSessionApplicationLine20368 verifies that remote session
// rendering uses the server-provided ApplicationCategory / AppId instead of
// calling appid.CategoryForApp(nil, name, 0), preventing false built-in L7
// categories for L4 applications named ssh/dns/http and preserving custom L7
// categories (#20368).
func TestFormatRemoteSessionApplicationLine20368(t *testing.T) {
	cases := []struct {
		name string
		se   *pb.SessionEntry
		want string
	}{
		{
			name: "l4_ssh_with_l4_appid_no_category",
			se:   &pb.SessionEntry{Application: "ssh", AppId: 12},
			want: "  Application: ssh\n",
		},
		{
			name: "l4_http_with_zero_appid_no_category",
			se:   &pb.SessionEntry{Application: "http", AppId: 0},
			want: "  Application: http\n",
		},
		{
			name: "builtin_l7_ssh_server_category",
			se:   &pb.SessionEntry{Application: "junos:SSH", AppId: 60006, ApplicationCategory: "remote-access"},
			want: "  Application: junos:SSH (Category: remote-access)\n",
		},
		{
			name: "builtin_l7_mixed_version_appid_only_fallback",
			se:   &pb.SessionEntry{Application: "junos:SSH", AppId: 60006},
			want: "  Application: junos:SSH (Category: remote-access)\n",
		},
		{
			name: "custom_l7_preserves_server_category",
			se:   &pb.SessionEntry{Application: "corp-rpc", AppId: 61000, ApplicationCategory: "internal-rpc"},
			want: "  Application: corp-rpc (Category: internal-rpc)\n",
		},
		{
			name: "out_of_range_uint32_appid_does_not_truncate_into_l7_range",
			se:   &pb.SessionEntry{Application: "ssh", AppId: (1 << 16) + 60006},
			want: "  Application: ssh\n",
		},
		{
			name: "sanitizes_control_bytes_in_app_and_category",
			se:   &pb.SessionEntry{Application: "corp\x1b[31m", AppId: 61000, ApplicationCategory: "cat\nforged"},
			want: "  Application: corp\\x1b[31m (Category: cat\\x0aforged)\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatRemoteSessionApplicationLine(tc.se); got != tc.want {
				t.Errorf("formatRemoteSessionApplicationLine(%+v) = %q, want %q", tc.se, got, tc.want)
			}
		})
	}
}
