// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

// uciManaged are the 25 managed openclash.config keys (config_path is the
// 25th, written separately) and their v3 values; txn writes them, the
// adoption preview diffs them (v1.6.0 PR C moved the table here).
var uciManaged = [][2]string{
	{"proxy_mode", "rule"}, {"operation_mode", "fake-ip"}, {"ipv6_enable", "0"}, {"ipv6_dns", "0"},
	{"enable_custom_dns", "0"}, {"enable_respect_rules", "1"}, {"append_wan_dns", "0"}, {"append_default_dns", "0"},
	{"custom_fallback_filter", "0"}, {"custom_name_policy", "0"}, {"custom_proxy_server_policy", "0"},
	{"custom_fakeip_filter", "0"}, {"custom_host", "0"}, {"enable_custom_clash_rules", "0"}, {"store_fakeip", "0"},
	{"enable_redirect_dns", "2"}, {"disable_udp_quic", "1"}, {"auto_update", "0"}, {"geo_auto_update", "0"},
	{"geoip_auto_update", "0"}, {"geosite_auto_update", "0"}, {"geoasn_auto_update", "0"}, {"lgbm_auto_update", "0"},
	{"auto_restart", "0"},
}

// UCIManaged returns a copy of the managed key table.
func UCIManaged() [][2]string { return append([][2]string{}, uciManaged...) }
