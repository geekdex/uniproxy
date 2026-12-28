let IP_REDIRECTS_DIRTY = false;
let TP_POLICY_DIRTY = false;

function updateIrDirtyUI() {
  const warn = document.getElementById('ir-dirty-warn');
  const btn = document.getElementById('btn-save-ir');
  if (warn) warn.style.display = IP_REDIRECTS_DIRTY ? 'flex' : 'none';
  if (btn) btn.textContent = IP_REDIRECTS_DIRTY ? '💾 保存转发规则 *' : '💾 保存转发规则';
}

function renderIpRedirects(s) {
  const badge = document.getElementById('ir-count-badge');
  const box = document.getElementById('ir-list');
  const rules = Array.isArray(s.ip_redirects) ? s.ip_redirects : [];
  if (badge) badge.textContent = rules.length;
  updateIrDirtyUI();
  if (!box) return;
  if (!rules.length) {
    box.innerHTML = '<div class="muted">当前暂无显式 IP 转发规则（默认关闭，不影响任何流量）。</div>';
    return;
  }
  box.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th style="width:52px;">启用</th>
            <th>源 IPv4</th>
            <th>目标 IPv4</th>
            <th style="width:96px;">TCP 端口</th>
            <th>备注</th>
            <th style="width:72px;">操作</th>
          </tr>
        </thead>
        <tbody>
          ${rules.map((r, i) => `
            <tr>
              <td><input type="checkbox" ${r.enabled !== false ? 'checked' : ''} onchange="updateIpRedirectField(${i}, 'enabled', this.checked)"></td>
              <td><input type="text" value="${esc(r.source_ip)}" placeholder="198.51.100.10" oninput="updateIpRedirectField(${i}, 'source_ip', this.value)" style="min-width:130px;"></td>
              <td><input type="text" value="${esc(r.target_ip)}" placeholder="198.51.100.11" oninput="updateIpRedirectField(${i}, 'target_ip', this.value)" style="min-width:130px;"></td>
              <td><input type="number" min="1" max="65535" value="${esc(r.port || 443)}" oninput="updateIpRedirectField(${i}, 'port', Number(this.value) || 0)" style="width:84px;"></td>
              <td><input type="text" value="${esc(r.note || '')}" placeholder="可选备注" maxlength="64" oninput="updateIpRedirectField(${i}, 'note', this.value)" style="min-width:120px;"></td>
              <td><button class="sec sm" onclick="removeIpRedirectRow(${i})">删除</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function addIpRedirectRow() {
  STATE.ip_redirects = Array.isArray(STATE.ip_redirects) ? STATE.ip_redirects : [];
  STATE.ip_redirects.push({ source_ip: '', target_ip: '', port: 443, enabled: true, note: '' });
  IP_REDIRECTS_DIRTY = true;
  renderIpRedirects(STATE);
}

function updateIpRedirectField(idx, field, val) {
  if (!Array.isArray(STATE.ip_redirects) || !STATE.ip_redirects[idx]) return;
  STATE.ip_redirects[idx][field] = val;
  IP_REDIRECTS_DIRTY = true;
  updateIrDirtyUI();
}

function removeIpRedirectRow(idx) {
  if (!Array.isArray(STATE.ip_redirects) || !STATE.ip_redirects[idx]) return;
  STATE.ip_redirects.splice(idx, 1);
  IP_REDIRECTS_DIRTY = true;
  renderIpRedirects(STATE);
}

async function saveIpRedirects() {
  try {
    const res = await api('/api/ip-redirects', {
      method: 'POST',
      body: JSON.stringify({ ip_redirects: STATE.ip_redirects || [] })
    });
    if (res && Array.isArray(res.ip_redirects)) {
      STATE.ip_redirects = res.ip_redirects;
    }
    IP_REDIRECTS_DIRTY = false;
    toast('IP 转发规则已保存并生效');
    renderIpRedirects(STATE);
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

function updateTpPolicyDirtyUI() {
  const w = document.getElementById('tp-dirty-warn');
  if (w) w.style.display = TP_POLICY_DIRTY ? '' : 'none';
}

function markTproxyPolicyDirty() {
  TP_POLICY_DIRTY = true;
  updateTpPolicyDirtyUI();
}

function onTproxyWhitelistToggle() {
  const cb = document.getElementById('tp-wl-enabled');
  if (!cb || cb.disabled) return;
  const wrap = document.getElementById('tp-wl-wrap');
  if (wrap) wrap.style.display = cb.checked ? '' : 'none';
  markTproxyPolicyDirty();
}

function renderTproxyPolicy(s) {
  const badge = document.getElementById('tp-policy-badge');
  const blockCb = document.getElementById('tp-block-ipv6-dns');
  const wlLabel = document.getElementById('tp-wl-label');
  const wlUnavailBadge = document.getElementById('tp-wl-unavail-badge');
  const wlModeHint = document.getElementById('tp-wl-mode-hint');
  const wlCb = document.getElementById('tp-wl-enabled');
  const wlWrap = document.getElementById('tp-wl-wrap');
  const wlIps = document.getElementById('tp-wl-ips');
  const warnBox = document.getElementById('tp-status-warn');

  const blockV6 = s.block_ipv6_dns !== false;
  const wlEnabled = Boolean(s.tproxy_whitelist_enabled);
  const ips = Array.isArray(s.tproxy_whitelist) ? s.tproxy_whitelist : [];
  const isGateway = s.is_gateway_mode !== false;
  if (blockCb) blockCb.checked = blockV6;
  if (wlLabel) {
    wlLabel.style.opacity = isGateway ? '' : '0.6';
    wlLabel.style.cursor = isGateway ? 'pointer' : 'not-allowed';
    wlLabel.setAttribute('aria-disabled', isGateway ? 'false' : 'true');
  }
  if (wlUnavailBadge) {
    wlUnavailBadge.style.display = isGateway ? 'none' : 'inline-flex';
  }
  if (wlModeHint) {
    if (isGateway) {
      wlModeHint.style.display = 'none';
    } else {
      wlModeHint.textContent = 'ℹ️ 当前为「本机 OUTPUT 模式」（仅代理本机流量），无需也不支持按局域网源 IP 过滤；仅在路由器/软路由等网关模式（PREROUTING，或通过 --lan-if 指定 LAN 口）下可用。';
      wlModeHint.style.display = '';
    }
  }
  if (wlCb) {
    wlCb.checked = isGateway && wlEnabled;
    wlCb.disabled = !isGateway;
  }
  if (wlWrap) wlWrap.style.display = isGateway && wlEnabled ? '' : 'none';
  if (wlIps) {
    wlIps.value = ips.join('\n');
    wlIps.disabled = !isGateway;
  }
  const scanBtn = document.getElementById('btn-scan-lan');
  if (scanBtn) {
    scanBtn.disabled = !isGateway;
    scanBtn.style.display = isGateway ? '' : 'none';
    scanBtn.title = isGateway ? '' : '仅网关透明代理模式可用';
  }
  if (badge) {
    if (!isGateway) {
      badge.textContent = '本机 OUTPUT 模式';
    } else if (wlEnabled) {
      badge.textContent = `白名单 (${ips.length})`;
    } else {
      badge.textContent = '默认全屋';
    }
  }
  const st = s.tproxy_apply_status;
  if (warnBox) {
    if (!isGateway && wlEnabled) {
      warnBox.textContent = '⚠️ 当前为本机 OUTPUT 模式，设备白名单仅在网关透明代理模式生效，已自动忽略。';
      warnBox.style.display = '';
    } else if (s.tproxy_enabled && st && st.warning) {
      warnBox.textContent = '⚠️ ' + st.warning;
      warnBox.style.display = '';
    } else {
      warnBox.style.display = 'none';
    }
  }
  updateTpPolicyDirtyUI();
}

async function probeFirewallCaps() {
  const box = document.getElementById('tp-caps-info');
  if (!box) return;
  box.style.display = '';
  box.textContent = '正在按需检测防火墙命令与内核模块（使用未挂载临时链，不影响网络）...';
  try {
    const res = await api('/api/tproxy-policy?probe=1');
    const c = (res && res.capabilities) || {};
    const fmt = v => (v === true ? '✅ 支持' : v === false ? '❌ 缺失' : '—');
    const parts = [
      `模式：${res && res.is_gateway_mode ? '网关 PREROUTING' : '本机 OUTPUT'}`,
      `iptables：${fmt(c.has_iptables)}`,
      `ip6tables：${fmt(c.has_ip6tables)}`,
      `nft：${fmt(c.has_nft)}`,
    ];
    if (c.has_ip6tables) {
      parts.push(`IPv6 UDP REJECT：${fmt(c.ip6_reject_supported)}`);
      parts.push(`IPv6 TCP tcp-reset：${fmt(c.ip6_tcp_reset_supported)}`);
      parts.push(`IPv6 MAC 匹配：${fmt(c.ip6_mac_match_supported)}`);
    } else {
      parts.push('提示：当前宿主缺少 ip6tables，网关模式 IPv6 DNS 拦截将自动降级并提示');
    }
    box.textContent = parts.join(' · ');
  } catch (e) {
    box.textContent = '检测失败：' + e.message;
  }
}

function parseWhitelistTextarea() {
  const el = document.getElementById('tp-wl-ips');
  if (!el) return [];
  return el.value
    .split(/[\n,;]+/)
    .map(x => x.trim())
    .filter(Boolean);
}

function addLanClientToWhitelist(ip) {
  const el = document.getElementById('tp-wl-ips');
  if (!el || !ip) return;
  const list = parseWhitelistTextarea();
  if (!list.includes(ip)) {
    list.push(ip);
    el.value = list.join('\n');
    const cb = document.getElementById('tp-wl-enabled');
    const wrap = document.getElementById('tp-wl-wrap');
    if (cb && !cb.checked) cb.checked = true;
    if (wrap) wrap.style.display = '';
    markTproxyPolicyDirty();
  }
}

async function loadLanClientsForWhitelist() {
  const box = document.getElementById('tp-lan-clients');
  if (!box) return;
  box.innerHTML = '<span class="muted">正在扫描 ARP 在线设备...</span>';
  try {
    const res = await api('/api/tproxy-policy');
    const clients = res && Array.isArray(res.lan_clients) ? res.lan_clients : [];
    if (!clients.length) {
      box.innerHTML = '<span class="muted">未在 ARP 表中检测到在线 IPv4 设备。</span>';
      return;
    }
    const wrap = document.getElementById('tp-wl-wrap');
    if (wrap) wrap.style.display = '';
    box.innerHTML = '<span class="muted">点击添加在线设备：</span> ' + clients.map(c =>
      `<button type="button" class="sec sm" style="margin:2px 4px 2px 0;" onclick="addLanClientToWhitelist('${esc(c.ip)}')" title="MAC: ${esc(c.mac)}">+ ${esc(c.ip)}</button>`
    ).join('');
  } catch (e) {
    box.innerHTML = `<span class="muted" style="color:var(--err-text,#dc2626);">扫描失败：${esc(e.message)}</span>`;
  }
}

async function saveTproxyPolicy() {
  const blockCb = document.getElementById('tp-block-ipv6-dns');
  const wlCb = document.getElementById('tp-wl-enabled');
  const isGateway = STATE.is_gateway_mode !== false;
  try {
    const res = await api('/api/tproxy-policy', {
      method: 'POST',
      body: JSON.stringify({
        block_ipv6_dns: Boolean(blockCb && blockCb.checked),
        tproxy_whitelist_enabled: isGateway
          ? Boolean(wlCb && wlCb.checked)
          : Boolean(STATE.tproxy_whitelist_enabled),
        tproxy_whitelist: parseWhitelistTextarea()
      })
    });
    if (res) {
      STATE.block_ipv6_dns = res.block_ipv6_dns;
      STATE.tproxy_whitelist_enabled = res.tproxy_whitelist_enabled;
      STATE.tproxy_whitelist = res.tproxy_whitelist || [];
      STATE.tproxy_apply_status = res.tproxy_apply_status || {};
    }
    TP_POLICY_DIRTY = false;
    toast('透明代理策略已保存' + (STATE.tproxy_enabled ? '并刷新防火墙规则' : ''));
    renderTproxyPolicy(STATE);
    refreshStatus();
  } catch (e) { toast(e.message, 'err'); }
}

window.addEventListener('beforeunload', e => {
  if (IP_REDIRECTS_DIRTY || TP_POLICY_DIRTY) {
    e.preventDefault();
    e.returnValue = '';
  }
});

bootPage(
  s => {
    const irBox = document.getElementById('ir-list');
    if (!IP_REDIRECTS_DIRTY && !isInteractingInside(irBox)) {
      renderIpRedirects(s);
    }
    const tpBox = document.getElementById('tp-wl-wrap');
    if (!TP_POLICY_DIRTY && !isInteractingInside(tpBox)) {
      renderTproxyPolicy(s);
    }
  },
  () => !IP_REDIRECTS_DIRTY && !TP_POLICY_DIRTY
);
