package inbound

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
)

// ParseInterfaceDump collects router_addrs from `ubus call
// network.interface dump`: every interface's ipv4-address[].address,
// ipv6-address[].address and ipv6-prefix-assignment[].local-address.address,
// deduplicated and normalized to /32 or /128.
//
// Field basis (read-only check of the official openwrt/netifd source, the
// commit each release pins in package/network/config/netifd/Makefile
// PKG_SOURCE_VERSION; file ubus.c):
//
//	21.02  8f82742ca4f47f459284f3a07323d04da72ea5f6
//	22.03  76d2d41b7355e02f95fbfa79affbd232fb090595
//	23.05  c18cc79d50002ab8529c21184aceb016c61ac61c
//	24.10  7901e66c5f273bceee8981bc8a0c8b0e60945f60
//
// In all four, netifd_handle_dump emits {"interface":[{"interface":<name>,
// ...netifd_dump_status...}]}; netifd_dump_status writes, for an interface
// in IFS_UP, "ipv4-address" / "ipv6-address" (interface_ip_dump_address_list:
// "address" = inet_ntop literal, "mask") and "ipv6-prefix-assignment"
// (interface_ip_dump_prefix_assignment_list: "local-address" table that
// carries "address" only when assign->enabled, else empty). The arrays are
// absent for interfaces that are not up and "inactive" is never read.
//
// Any failure (not JSON, no interface array, a malformed address, or no
// address at all) is an error: callers must fail closed.
func ParseInterfaceDump(b []byte) ([]netip.Prefix, error) {
	var d struct {
		Interface []struct {
			V4     []addr `json:"ipv4-address"`
			V6     []addr `json:"ipv6-address"`
			Assign []struct {
				Local *addr `json:"local-address"`
			} `json:"ipv6-prefix-assignment"`
		} `json:"interface"`
	}
	if err := json.Unmarshal(b, &d); err != nil || d.Interface == nil {
		return nil, ErrRouterAddrs
	}
	seen := map[netip.Prefix]bool{}
	add := func(s string, optional bool) error {
		if s == "" && optional {
			return nil
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return ErrRouterAddrs
		}
		a = a.Unmap()
		seen[netip.PrefixFrom(a, a.BitLen())] = true
		return nil
	}
	var err error
	for _, it := range d.Interface {
		for _, x := range append(append([]addr{}, it.V4...), it.V6...) {
			err = errors.Join(err, add(x.Address, false))
		}
		for _, x := range it.Assign {
			if x.Local != nil {
				err = errors.Join(err, add(x.Local.Address, true))
			}
		}
	}
	if err != nil || len(seen) == 0 {
		return nil, ErrRouterAddrs
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out, nil
}

type addr struct {
	Address string `json:"address"`
}
