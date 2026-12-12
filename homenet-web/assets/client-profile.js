/* SPDX-License-Identifier: GPL-3.0-or-later */
(function (g) {
  'use strict';
  // Only client credentials from inbound_export may enter this file.
  // Mode and selection are scoped to this dialog, never to the router draft.
  function portable(b, mode, fallback, ids, lan) {
    const rules = [], home = fallback ? 'HomeNet' : b.name;
    for (const net of lan) rules.push((net.includes(':') ? 'IP-CIDR6,' : 'IP-CIDR,') + net + ',' + b.name + ',no-resolve');
    if (mode === 'smart') rules.push('DOMAIN-SUFFIX,cn,DIRECT', 'GEOIP,CN,DIRECT');
    if (mode === 'pick') {
      if (!ids.size && !lan.length) return '';
      for (const id of ids) rules.push('GEOSITE,' + id + ',' + home);
      if (ids.has('telegram')) rules.push('GEOIP,telegram,' + home + ',no-resolve');
    }
    rules.push('MATCH,' + (mode === 'pick' ? 'DIRECT' : home));
    const group = { name: home, type: 'fallback', proxies: [b.name, 'DIRECT'], url: b.probe,
      interval: 30, timeout: 5000, lazy: false };
    return 'mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: warning\nipv6: true\ngeodata-mode: true\ngeodata-loader: memconservative\n' +
      (fallback ? 'proxy-groups: ' + JSON.stringify([group]) + '\n' : '') +
      'rules:\n' + rules.map(r => '  - ' + JSON.stringify(r)).join('\n') + '\n' + b.node;
  }

  g.portableProfile = portable;
})(window);
