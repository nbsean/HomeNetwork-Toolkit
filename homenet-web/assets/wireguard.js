/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Local import of a standard single-peer client profile. No network or storage. */
(function (g) {
  'use strict';
  function check(ok) { if (!ok) throw new Error('Invalid profile'); }
  function key(s) {
    check(s && atob(s).length === 32 && btoa(atob(s)) === s && /[^A=]/.test(s));
    return s;
  }
  function ip(value) {
    if (value.includes(':')) {
      check(/^[a-f0-9:]+$/i.test(value));
      return new URL('http://[' + value + ']').hostname.slice(1, -1);
    }
    check(value.split('.').length === 4 && value.split('.').every(x => String(+x) === x && /^\d+$/.test(x) && +x <= 255));
    return value;
  }
  function number(value, min, max) {
    check(/^\d+$/.test(value) && +value >= min && +value <= max);
    return +value;
  }
  g.wgClient = (text, servers, managed) => {
    const sections = { Interface: ['PrivateKey', 'Address', 'DNS', 'MTU'], Peer: ['Endpoint', 'PublicKey', 'PresharedKey', 'AllowedIPs', 'PersistentKeepalive'] };
    const fields = Object.create(null);
    let part;
    for (let line of text.split('\n')) {
      line = line.split('#')[0].trim();
      if (!line) continue;
      if (line === '[Interface]') { check(!part); part = 'Interface'; continue; }
      if (line === '[Peer]') { check(part === 'Interface'); part = 'Peer'; continue; }
      const pos = line.indexOf('='), name = line.slice(0, pos).trim();
      check(pos > 0 && sections[part].includes(name) && !(name in fields));
      fields[name] = line.slice(pos + 1).trim();
      check(fields[name]);
    }
    const { PrivateKey, Address, DNS, MTU, PublicKey, PresharedKey, AllowedIPs, PersistentKeepalive, Endpoint } = fields;
    check(servers.includes(key(PublicKey)) && PrivateKey !== PublicKey);
    const [, host, port] = Endpoint.match(/^(\[[a-f\d:]+\]|[a-z\d.-]+):(\d+)$/i);
    const allowed = AllowedIPs.split(/\s*,\s*/);
    check(allowed.includes('0.0.0.0/0') && allowed.every(x => x === '0.0.0.0/0' || x === '::/0'));
    const node = { name: 'HomeNet-WG', type: 'wireguard', server: host.startsWith('[') ? ip(host.slice(1,-1)) : host,
      port: number(port, 1, 65535), 'private-key': key(PrivateKey), 'public-key': PublicKey, 'allowed-ips': allowed, udp: true };
    for (const row of Address.split(/\s*,\s*/)) {
      const [addr, mask, ...extra] = row.split('/'), v6 = addr.includes(':'), k = v6 ? 'ipv6' : 'ip';
      check(!node[k] && !extra.length);
      if (mask !== undefined) number(mask, 0, v6 ? 128 : 32);
      node[k] = ip(addr);
    }
    check(node.ip && (!allowed.includes('::/0') || node.ipv6));
    if (PresharedKey) node['pre-shared-key'] = key(PresharedKey);
    if (MTU) node.mtu = number(MTU, 576, 65535);
    if (PersistentKeepalive) node['persistent-keepalive'] = number(PersistentKeepalive, 0, 65535);
    const policy = managed && managed[PublicKey];
    if (policy) {
      const [client, legacy] = policy.split('/');
      let gateway = legacy;
      if (policy.startsWith('{')) {
        const profile = JSON.parse(policy);
        gateway = profile.gateway;
        const ranges = profile.clients[node.ip];
        check(Array.isArray(ranges) && ranges.every(x => /^([0-9.]+)\/\d+$/.test(x)));
        // UI metadata only. Never serialize one peer's grants in another node.
        Object.defineProperty(node, 'lan', {value: ranges});
      } else check(node.ip === client);
      check(!node.ipv6 && !gateway.includes(':'));
      // The first UDP exchange can race a cold WG handshake. Both
      // transports resolve through the same guarded home resolver.
      node.dns = [ip(gateway), 'tcp://' + gateway + ':53'];
    } else if (DNS) {
      node.dns = DNS.split(/\s*,\s*/).map(ip);
    }
    if (node.dns) {
      node['remote-dns-resolve'] = true;
    }
    return node;
  };
})(window);
