(function () {
  'use strict';

  var decoder = new TextDecoder('utf-8');

  var state = {
    accounts: [],
    accountMap: new Map(),
    staleIds: [],
    alerts: [],
    activeCooldownCount: 0,
    automation: null,
    savedPolicy: null,
    draftIds: new Set(),
    draftEmptyBehavior: 'delegate',
    draftFallbackBehavior: 'filter',
    stats: null,
    recentDecisions: [],
    search: '',
    loading: false,
    saving: false,
    clearingCooldown: false,
    probingIds: new Set(),
    probingAll: false,
    os: 'unix',
  };

  var OS_PRESETS = {
    unix: {
      configPath: '~/.codex/config.toml',
      scriptPath: '/Users/you/.codex/mcp/cpr-video-mcp.py',
      videoRoot: '/Users/you/Videos/cpr',
    },
    windows: {
      configPath: '~/.codex/config.toml',
      scriptPath: 'C:/Users/you/.codex/mcp/cpr-video-mcp.py',
      videoRoot: 'C:/Users/you/Videos/cpr',
    },
  };

  var DECISION_META = {
    filtered_to_video: { label: '过滤至视频号', cls: 'badge-ok' },
    failover_to_healthy_video: { label: '熔断切换至健康号', cls: 'badge-info' },
    all_video_delegated: { label: '候选均支持视频', cls: 'badge-ok' },
    follow_only_pick: { label: '覆盖 FollowOnly', cls: 'badge-info' },
    pinned_delegate: { label: 'Pinned 归属放行', cls: 'badge-neutral' },
    filtered_no_video_candidate: { label: '无视频候选（已过滤）', cls: 'badge-err' },
    no_video_candidate_delegated: { label: '无视频候选（已放行）', cls: 'badge-warn' },
    empty_allowlist_delegated: { label: '空配置默认放行', cls: 'badge-warn' },
    host_pre_schedule: { label: '选号前宿主拦截', cls: 'badge-warn' },
    rejected: { label: '策略拒绝', cls: 'badge-err' },
  };

  var OUTCOME_META = {
    pending: { label: '进行中', cls: 'badge-info' },
    succeeded: { label: '成功', cls: 'badge-ok' },
    failed: { label: '失败', cls: 'badge-err' },
    rejected: { label: '已拒绝', cls: 'badge-err' },
    cancelled: { label: '已取消', cls: 'badge-neutral' },
    incomplete: { label: '未完成', cls: 'badge-warn' },
  };

  function el(id) {
    return document.getElementById(id);
  }

  function bridge() {
    if (!window.codexProxyPlugin) {
      throw new Error('未检测到 CPRS 插件宿主桥（window.codexProxyPlugin）');
    }
    return window.codexProxyPlugin;
  }

  async function apiRequest(method, path, bodyObj) {
    var input = { method: method, path: path };
    if (bodyObj !== undefined) {
      input.contentType = 'application/json';
      input.body = JSON.stringify(bodyObj);
    }
    var reply = await bridge().request(input);
    var text = decoder.decode(reply.body);
    var parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch (_err) {
        parsed = null;
      }
    }
    if (reply.status < 200 || reply.status >= 300) {
      var msg =
        parsed && typeof parsed.error === 'string'
          ? parsed.error
          : '请求失败（HTTP ' + reply.status + '）';
      throw new Error(msg);
    }
    return parsed;
  }

  var toastTimer = 0;
  function showToast(message) {
    var box = el('toast');
    box.textContent = message;
    box.hidden = false;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () {
      box.hidden = true;
    }, 3500);
  }

  function showError(message) {
    var box = el('error-banner');
    if (!message) {
      box.hidden = true;
      box.textContent = '';
      return;
    }
    box.textContent = message;
    box.hidden = false;
  }

  async function copyText(text, successMsg) {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        showToast(successMsg);
        return;
      }
    } catch (_err) {
      // 沙箱内回退到 textarea 复制
    }
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', 'readonly');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(area);
    if (ok) {
      showToast(successMsg);
    } else {
      showError('自动复制被浏览器限制，请手动选中代码块复制。');
    }
  }

  function setEquals(setA, arrB) {
    if (setA.size !== arrB.length) return false;
    for (var i = 0; i < arrB.length; i += 1) {
      if (!setA.has(arrB[i])) return false;
    }
    return true;
  }

  function isDirty() {
    if (!state.savedPolicy) return false;
    return (
      !setEquals(state.draftIds, state.savedPolicy.videoAccountIds) ||
      state.draftEmptyBehavior !== state.savedPolicy.emptyAllowlistBehavior ||
      state.draftFallbackBehavior !== state.savedPolicy.fallbackWhenNoVideoCandidate
    );
  }

  function applyServerState(payload, preserveDraft) {
    state.accounts = Array.isArray(payload.accounts) ? payload.accounts : [];
    state.accountMap = new Map();
    for (var idx = 0; idx < state.accounts.length; idx += 1) {
      state.accountMap.set(state.accounts[idx].accountId, state.accounts[idx]);
    }
    state.staleIds = Array.isArray(payload.staleVideoAccountIds) ? payload.staleVideoAccountIds : [];
    state.alerts = Array.isArray(payload.alerts) ? payload.alerts : [];
    state.activeCooldownCount =
      typeof payload.activeCooldownCount === 'number' ? payload.activeCooldownCount : 0;
    state.automation = payload.automation || null;
    state.savedPolicy = payload.policy;
    state.stats = payload.stats;
    state.recentDecisions = Array.isArray(payload.recentDecisions) ? payload.recentDecisions : [];

    var validOauth = new Set();
    for (var i = 0; i < state.accounts.length; i += 1) {
      if (state.accounts[i].isOauth) {
        validOauth.add(state.accounts[i].accountId);
      }
    }

    if (!preserveDraft) {
      state.draftIds = new Set(
        (payload.policy.videoAccountIds || []).filter(function (id) {
          return validOauth.has(id);
        })
      );
      state.draftEmptyBehavior = payload.policy.emptyAllowlistBehavior || 'delegate';
      state.draftFallbackBehavior = payload.policy.fallbackWhenNoVideoCandidate || 'filter';
      el('select-empty-behavior').value = state.draftEmptyBehavior;
      el('select-fallback-behavior').value = state.draftFallbackBehavior;
    } else {
      state.draftIds = new Set(
        Array.from(state.draftIds).filter(function (id) {
          return validOauth.has(id);
        })
      );
    }

    renderAll();
  }

  function renderHealthAlerts() {
    var wrap = el('health-alerts');
    wrap.innerHTML = '';
    if (!state.alerts.length) {
      wrap.hidden = true;
      return;
    }
    state.alerts.forEach(function (item) {
      var div = document.createElement('div');
      div.className = 'banner ' + (item.severity === 'error' ? 'banner-error' : 'banner-warn');
      div.setAttribute('role', 'alert');
      div.textContent = item.message;
      wrap.appendChild(div);
    });
    wrap.hidden = false;
  }

  function renderSummary() {
    var oauthCount = 0;
    for (var i = 0; i < state.accounts.length; i += 1) {
      if (state.accounts[i].isOauth) oauthCount += 1;
    }
    el('stat-selected').textContent = String(state.draftIds.size);
    el('stat-oauth-total').textContent = ' / ' + oauthCount + ' 个 OAuth 账号';

    var sourceText = '尚未保存（当前沿用默认配置）';
    if (state.savedPolicy && state.savedPolicy.source === 'state') {
      sourceText = '已持久化生效（版本 v' + state.savedPolicy.stateVersion + '）';
    }
    el('stat-policy-source').textContent = sourceText;

    var s = state.stats || {};
    el('stat-video-routed').textContent = String(s.videoRouted || 0);
    el('stat-pinned').textContent = String(s.videoPinnedDelegated || 0);
    el('stat-follow-override').textContent = String(s.videoFollowOnlyOverridden || 0);
    el('stat-failover').textContent = String(s.videoFailoverRouted || 0);
    el('stat-non-video').textContent = String(s.nonVideoDelegated || 0);
    el('stat-filtered').textContent = String(
      (s.videoFilteredNoCandidate || 0) + (s.videoRejected || 0)
    );
    el('stat-empty-delegate').textContent = String(s.videoEmptyDelegated || 0);
    el('stat-cooldowns').textContent = String(state.activeCooldownCount || 0);
  }

  function renderStaleBanner() {
    var box = el('stale-banner');
    box.innerHTML = '';
    if (!state.staleIds.length) {
      box.hidden = true;
      return;
    }
    var text = document.createElement('span');
    text.textContent =
      '白名单中有 ' +
      state.staleIds.length +
      ' 个已删除或失效的账号 ID（' +
      state.staleIds.join(', ') +
      '），点击“保存视频路由策略”即可自动清理。';
    box.appendChild(text);
    box.hidden = false;
  }

  function makeBadge(label, cls, titleText) {
    var span = document.createElement('span');
    span.className = 'badge ' + cls;
    span.textContent = label;
    if (titleText) {
      span.title = titleText;
    }
    return span;
  }

  function formatShortTime(ms) {
    if (!ms) return '';
    var d = new Date(ms);
    return d.toLocaleTimeString([], { hour12: false });
  }

  function formatAccountLabel(accountId) {
    var acct = state.accountMap.get(accountId);
    if (acct && acct.name) {
      return acct.name + ' (' + accountId.slice(0, 12) + '…)';
    }
    return accountId;
  }

  function renderQuotaBlock(container, acct) {
    if (!acct.isOauth) return;
    var q = acct.quota;
    if (!q || (!q.limitReached && (!q.windows || !q.windows.length))) {
      var none = document.createElement('div');
      none.className = 'quota-sub';
      none.textContent = '额度未观测';
      container.appendChild(none);
      return;
    }
    if (q.limitReached) {
      var topBadges = container.querySelector('.badge-group');
      if (topBadges) {
        topBadges.appendChild(makeBadge('额度触顶', 'badge-err'));
      }
    }
    if (q.windows && q.windows.length) {
      var qRow = document.createElement('div');
      qRow.className = 'quota-sub';
      q.windows.forEach(function (w) {
        var pct =
          typeof w.usedPercent === 'number'
            ? '已用 ' + Math.round(w.usedPercent) + '%'
            : '未知';
        var item = document.createElement('span');
        item.textContent = w.label + ' ' + pct;
        if (w.limitReached) {
          item.style.color = 'var(--vr-err)';
          item.style.fontWeight = '600';
        }
        qRow.appendChild(item);
      });
      container.appendChild(qRow);
    }
  }

  function renderCooldownBadge(statusBadges, acct) {
    if (!acct.cooldown) return;
    var remainingMs = Math.max(0, (acct.cooldown.untilMs || 0) - Date.now());
    var mins = Math.max(1, Math.ceil(remainingMs / 60000));
    statusBadges.appendChild(
      makeBadge('视频熔断 ' + mins + 'm', 'badge-err', acct.cooldown.reason || '视频请求失败冷却中')
    );
    var clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'btn btn-ghost btn-sm';
    clearBtn.textContent = '解除';
    clearBtn.disabled = state.clearingCooldown;
    clearBtn.title = '立即解除该账号的视频熔断冷却';
    clearBtn.addEventListener('click', function () {
      clearCooldowns(acct.accountId);
    });
    statusBadges.appendChild(clearBtn);
  }

  function renderProbeCell(acct) {
    var td = document.createElement('td');
    if (!acct.isOauth) {
      td.appendChild(makeBadge('不适用', 'badge-neutral'));
      return td;
    }

    var wrap = document.createElement('div');
    wrap.className = 'probe-cell';

    var row = document.createElement('div');
    row.className = 'probe-row';

    var isProbing = state.probingIds.has(acct.accountId);
    if (isProbing) {
      row.appendChild(makeBadge('探测中…', 'badge-info'));
    } else if (!acct.probe) {
      row.appendChild(makeBadge('未探测', 'badge-neutral'));
    } else if (acct.probe.status === 'supported') {
      row.appendChild(
        makeBadge('支持视频', 'badge-ok', acct.probe.message || '包含完整视频理解工具')
      );
    } else if (acct.probe.status === 'unsupported') {
      row.appendChild(
        makeBadge('不支持', 'badge-neutral', acct.probe.message || '无视频工具权限')
      );
    } else {
      row.appendChild(
        makeBadge('探测异常', 'badge-warn', acct.probe.message || '探测未完成')
      );
    }

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-ghost btn-sm';
    btn.textContent = acct.probe ? '重测' : '探测';
    btn.disabled = isProbing || state.probingAll || !acct.enabled;
    btn.title = acct.enabled
      ? '经该账号绑定的代理检测上游视频 MCP 工具列表'
      : '停用的账号无法发起探测';
    btn.addEventListener('click', function () {
      probeAccounts([acct.accountId]);
    });
    row.appendChild(btn);
    wrap.appendChild(row);

    if (acct.probe && !isProbing) {
      var meta = document.createElement('div');
      meta.className = 'probe-meta';
      var timeStr = formatShortTime(acct.probe.checkedAtMs);
      meta.textContent =
        (acct.probe.status === 'error' && acct.probe.message
          ? acct.probe.message + ' · '
          : '') + timeStr;
      wrap.appendChild(meta);
    }

    td.appendChild(wrap);
    return td;
  }

  function renderAccounts() {
    el('account-list-loading').hidden = !state.loading;
    var hasAccounts = state.accounts.length > 0;
    el('account-list-empty').hidden = state.loading || hasAccounts;
    el('account-table-wrap').hidden = state.loading || !hasAccounts;

    var clearCdBtn = el('btn-clear-cooldowns');
    clearCdBtn.hidden = state.activeCooldownCount === 0;
    clearCdBtn.disabled = state.clearingCooldown || state.loading;
    clearCdBtn.textContent =
      '解除全部熔断 (' + state.activeCooldownCount + ')';

    var enabledOauthIds = state.accounts
      .filter(function (a) {
        return a.isOauth && a.enabled;
      })
      .map(function (a) {
        return a.accountId;
      });
    var probeAllBtn = el('btn-probe-all');
    probeAllBtn.disabled = state.loading || state.probingAll || !enabledOauthIds.length;
    probeAllBtn.textContent = state.probingAll
      ? '并发探测中 (' + enabledOauthIds.length + ')…'
      : '并发探测全部 OAuth';

    var supportedCount = state.accounts.filter(function (a) {
      return a.isOauth && a.probe && a.probe.status === 'supported';
    }).length;
    var selectSupBtn = el('btn-select-supported');
    selectSupBtn.disabled = state.loading || supportedCount === 0;
    selectSupBtn.textContent =
      supportedCount > 0 ? '勾选已测支持 (' + supportedCount + ')' : '勾选已测支持';

    var tbody = el('account-tbody');
    tbody.innerHTML = '';
    if (!hasAccounts) return;

    var kw = state.search.trim().toLowerCase();
    var filtered = state.accounts.filter(function (acct) {
      if (!kw) return true;
      return (
        acct.name.toLowerCase().includes(kw) ||
        acct.accountId.toLowerCase().includes(kw) ||
        (acct.email && acct.email.toLowerCase().includes(kw))
      );
    });

    if (!filtered.length) {
      var trEmpty = document.createElement('tr');
      var tdEmpty = document.createElement('td');
      tdEmpty.colSpan = 6;
      tdEmpty.className = 'muted';
      tdEmpty.style.textAlign = 'center';
      tdEmpty.style.padding = '20px';
      tdEmpty.textContent = '没有匹配筛选条件的账号。';
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    filtered.forEach(function (acct) {
      var tr = document.createElement('tr');
      if (!acct.isOauth || !acct.enabled) {
        tr.className = 'row-disabled';
      }

      var tdCheck = document.createElement('td');
      tdCheck.className = 'col-check';
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'video-checkbox';
      cb.checked = state.draftIds.has(acct.accountId);
      cb.disabled = !acct.isOauth;
      cb.title = acct.isOauth
        ? '勾选表示该账号支持 OpenAI 视频理解'
        : 'CPRS 视频接口仅支持 OpenAI OAuth 账号';
      cb.addEventListener('change', function () {
        if (cb.checked) {
          state.draftIds.add(acct.accountId);
        } else {
          state.draftIds.delete(acct.accountId);
        }
        renderSummary();
        renderFooter();
      });
      tdCheck.appendChild(cb);

      var tdName = document.createElement('td');
      var nameDiv = document.createElement('div');
      nameDiv.className = 'account-name';
      nameDiv.textContent = acct.name || '(未命名账号)';
      tdName.appendChild(nameDiv);
      if (acct.email) {
        var emailDiv = document.createElement('div');
        emailDiv.className = 'account-email';
        emailDiv.textContent = acct.email;
        tdName.appendChild(emailDiv);
      }

      var tdAuth = document.createElement('td');
      var authBadges = document.createElement('div');
      authBadges.className = 'badge-group';
      authBadges.appendChild(
        acct.isOauth
          ? makeBadge('OAuth', 'badge-ok')
          : makeBadge(acct.authenticationKind + '（不支持视频）', 'badge-neutral')
      );
      if (acct.planType) {
        authBadges.appendChild(makeBadge(acct.planType, 'badge-neutral'));
      }
      tdAuth.appendChild(authBadges);

      var tdStatus = document.createElement('td');
      var statusBadges = document.createElement('div');
      statusBadges.className = 'badge-group';
      statusBadges.appendChild(
        acct.enabled ? makeBadge('已启用', 'badge-ok') : makeBadge('已停用', 'badge-warn')
      );
      if (
        acct.credentialState &&
        acct.credentialState !== 'ready' &&
        acct.credentialState !== 'normal' &&
        acct.credentialState !== 'valid'
      ) {
        statusBadges.appendChild(makeBadge(acct.credentialState, 'badge-warn'));
      }
      renderCooldownBadge(statusBadges, acct);
      tdStatus.appendChild(statusBadges);
      renderQuotaBlock(tdStatus, acct);

      var tdProbe = renderProbeCell(acct);

      var tdId = document.createElement('td');
      var idWrap = document.createElement('div');
      idWrap.className = 'id-cell';
      var codeEl = document.createElement('span');
      codeEl.className = 'id-code';
      codeEl.textContent = acct.accountId;
      var copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-ghost btn-sm';
      copyBtn.textContent = '复制';
      copyBtn.addEventListener('click', function () {
        copyText(acct.accountId, '已复制账号 ID：' + acct.accountId);
      });
      idWrap.appendChild(codeEl);
      idWrap.appendChild(copyBtn);
      tdId.appendChild(idWrap);

      tr.appendChild(tdCheck);
      tr.appendChild(tdName);
      tr.appendChild(tdAuth);
      tr.appendChild(tdStatus);
      tr.appendChild(tdProbe);
      tr.appendChild(tdId);
      tbody.appendChild(tr);
    });
  }

  function renderOutcomeCell(entry) {
    var td = document.createElement('td');
    var wrap = document.createElement('div');
    wrap.className = 'outcome-cell';

    var outcomeKey = entry.outcome || 'pending';
    var meta = OUTCOME_META[outcomeKey] || {
      label: outcomeKey,
      cls: 'badge-neutral',
    };
    var hint =
      outcomeKey === 'pending'
        ? '请求执行中，或尚未在 CPRS 绑定本插件的 observer (request_completed)'
        : entry.errorCode || '';
    wrap.appendChild(makeBadge(meta.label, meta.cls, hint));

    var details = [];
    if (typeof entry.statusCode === 'number') {
      details.push('HTTP ' + entry.statusCode);
    } else if (entry.errorCode) {
      details.push(entry.errorCode);
    }
    if (typeof entry.latencyMs === 'number') {
      details.push(entry.latencyMs + 'ms');
    }

    if (details.length) {
      var detailSpan = document.createElement('span');
      detailSpan.className = 'outcome-detail';
      detailSpan.textContent = details.join(' · ');
      wrap.appendChild(detailSpan);
    }

    td.appendChild(wrap);
    return td;
  }

  function renderDecisions() {
    var list = state.recentDecisions;
    el('decisions-empty').hidden = list.length > 0;
    el('decisions-table-wrap').hidden = list.length === 0;

    var tbody = el('decisions-tbody');
    tbody.innerHTML = '';
    list.forEach(function (entry) {
      var tr = document.createElement('tr');

      var tdTime = document.createElement('td');
      tdTime.textContent = formatShortTime(entry.timestampMs);

      var tdEp = document.createElement('td');
      var epCode = document.createElement('code');
      epCode.textContent = entry.endpoint;
      tdEp.appendChild(epCode);

      var tdModel = document.createElement('td');
      tdModel.textContent = entry.model || '—';

      var tdDec = document.createElement('td');
      var meta = DECISION_META[entry.decision] || {
        label: entry.decision,
        cls: 'badge-neutral',
      };
      tdDec.appendChild(makeBadge(meta.label, meta.cls));

      var tdOutcome = renderOutcomeCell(entry);

      var tdTarget = document.createElement('td');
      var summaryParts = ['总候选 ' + entry.totalCandidates];
      if (entry.selectedAccountId) {
        summaryParts.push('目标 ' + formatAccountLabel(entry.selectedAccountId));
      } else if (entry.videoCandidateIds && entry.videoCandidateIds.length) {
        summaryParts.push(
          '视频池 ' + entry.videoCandidateIds.map(formatAccountLabel).join('、')
        );
      }
      if (
        entry.videoCandidateIds &&
        entry.videoCandidateIds.length > 0 &&
        entry.availableVideoCount === 0
      ) {
        summaryParts.push('（繁忙排队）');
      }
      tdTarget.textContent = summaryParts.join(' · ');

      tr.appendChild(tdTime);
      tr.appendChild(tdEp);
      tr.appendChild(tdModel);
      tr.appendChild(tdDec);
      tr.appendChild(tdOutcome);
      tr.appendChild(tdTarget);
      tbody.appendChild(tr);
    });
  }

  function renderFooter() {
    var dirty = isDirty() || state.staleIds.length > 0;
    el('dirty-indicator').hidden = !dirty;
    el('btn-save-policy').disabled = state.saving || state.loading;
    el('btn-save-policy').textContent = state.saving ? '正在保存…' : '保存视频路由策略';

    var updated = el('policy-updated-at');
    if (state.savedPolicy && state.savedPolicy.updatedAtMs) {
      var date = new Date(state.savedPolicy.updatedAtMs);
      updated.textContent = '上次保存：' + date.toLocaleString();
    } else {
      updated.textContent = '勾选支持视频的 OAuth 账号后点击保存即可秒生效';
    }

    var autoEl = el('automation-summary');
    if (state.automation) {
      var parts = [];
      parts.push(
        state.automation.circuitBreakerMinutes > 0
          ? '视频熔断 ' + state.automation.circuitBreakerMinutes + 'm'
          : '视频熔断已关闭'
      );
      if (state.automation.autoProbeNewAccounts) {
        parts.push(
          state.automation.autoEnableProbedAccounts
            ? '新号自动探测+入池已开启'
            : '新号自动探测已开启'
        );
      }
      autoEl.textContent = '· ' + parts.join(' · ');
    } else {
      autoEl.textContent = '';
    }
  }

  function escapeTomlString(str) {
    return str.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  function shellQuote(str, isWindows) {
    if (isWindows) {
      return '"' + str.replace(/"/g, '\\"') + '"';
    }
    return "'" + str.replace(/'/g, "'\\''") + "'";
  }

  function renderCodexConfig() {
    var clientKind = el('cfg-client-kind').value;
    var authMode = el('cfg-auth-mode').value;
    var configPath = el('cfg-config-path').value.trim() || OS_PRESETS[state.os].configPath;
    var scriptPath = el('cfg-script-path').value.trim() || OS_PRESETS[state.os].scriptPath;
    var rawVideoRoot = el('cfg-video-root').value.trim();
    var videoRoot = rawVideoRoot || OS_PRESETS[state.os].videoRoot;
    var model = el('cfg-model').value.trim();
    var includeMuxsense = el('cfg-include-muxsense').checked;
    var isWin = state.os === 'windows';
    var isSense = clientKind === 'cpr-sense';

    el('cfg-config-path-field').hidden = authMode !== 'config';
    el('cfg-script-path-field').hidden = isSense;
    el('cfg-muxsense-field').hidden = isSense;
    el('cfg-video-root-label').textContent = isSense
      ? '可选：限定目录（--root，留空默认不限制目录）'
      : '视频隔离目录（--root，官方脚本必填）';
    el('cfg-video-root').placeholder = isSense
      ? '留空表示原生允许读取任意本机音视频'
      : OS_PRESETS[state.os].videoRoot;

    var tomlLines = [];
    var checkCmd = '';

    if (isSense) {
      var senseArgs = ['-y', 'cpr-sense-mcp@latest'];
      if (authMode === 'config') {
        senseArgs.push('--config', configPath);
      }
      if (rawVideoRoot) {
        senseArgs.push('--root', rawVideoRoot);
      }
      if (model) {
        senseArgs.push('--model', model);
      }

      tomlLines.push(
        '# 单 Key 音视频一体化接入：默认原生直读任意本机音视频（audio_read / video_get_metadata / video_view），免目录限制、免弹窗'
      );
      tomlLines.push('[mcp_servers.cpr_sense]');
      tomlLines.push('command = "npx"');
      tomlLines.push('args = [');
      senseArgs.forEach(function (a) {
        tomlLines.push('  "' + escapeTomlString(a) + '",');
      });
      tomlLines.push(']');
      if (authMode === 'env') {
        tomlLines.push('env_vars = ["CPR_BASE_URL", "CPR_API_KEY", "CPR_MODEL"]');
      }
      tomlLines.push('startup_timeout_sec = 120');
      tomlLines.push('tool_timeout_sec = 600');

      var senseCheckParts = ['npx'].concat(senseArgs).concat(['--check']);
      checkCmd = senseCheckParts
        .map(function (part, idx) {
          if (idx <= 2 && !/\s/.test(part)) return part;
          if (part.startsWith('--')) return part;
          return shellQuote(part, isWin);
        })
        .join(' ');
    } else {
      var pyArgs = ['run', '--script', scriptPath, '--root', videoRoot];
      if (authMode === 'config') {
        pyArgs.push('--config', configPath);
      }
      if (model) {
        pyArgs.push('--model', model);
      }

      tomlLines.push(
        '# 单 Key 接入：配合 CPRS「视频账号路由」插件，主对话与视频理解共用同一把 Key'
      );
      tomlLines.push('[mcp_servers.cpr_video]');
      tomlLines.push('command = "uv"');
      tomlLines.push('args = [');
      pyArgs.forEach(function (a) {
        tomlLines.push('  "' + escapeTomlString(a) + '",');
      });
      tomlLines.push(']');
      if (authMode === 'env') {
        tomlLines.push('env_vars = ["CPR_BASE_URL", "CPR_API_KEY", "CPR_MODEL"]');
      }
      tomlLines.push('startup_timeout_sec = 120');
      tomlLines.push('tool_timeout_sec = 600');

      if (includeMuxsense) {
        tomlLines.push('');
        tomlLines.push('# 可选：纯本地音频直读（不配网关环境变量，仅使用 audio_read）');
        tomlLines.push('[mcp_servers.cpr_sense_audio]');
        tomlLines.push('command = "npx"');
        tomlLines.push('args = ["-y", "cpr-sense-mcp@latest"]');
      }

      var pyCheckParts = ['uv'].concat(pyArgs).concat(['--check']);
      checkCmd = pyCheckParts
        .map(function (part, idx) {
          if (idx <= 2 && !/\s/.test(part)) return part;
          if (part.startsWith('--')) return part;
          return shellQuote(part, isWin);
        })
        .join(' ');
    }

    el('code-toml').textContent = tomlLines.join('\n');
    el('code-check').textContent = checkCmd;
  }

  function renderAll() {
    renderHealthAlerts();
    renderSummary();
    renderStaleBanner();
    renderAccounts();
    renderDecisions();
    renderFooter();
    renderCodexConfig();
  }

  async function loadState(preserveDraft) {
    state.loading = !preserveDraft;
    showError('');
    renderAccounts();
    renderFooter();
    try {
      var data = await apiRequest('GET', 'api/state');
      state.loading = false;
      applyServerState(data, Boolean(preserveDraft));
    } catch (err) {
      state.loading = false;
      renderAccounts();
      renderFooter();
      showError(err && err.message ? err.message : '加载状态失败');
    }
  }

  async function probeAccounts(accountIds) {
    if (!accountIds || !accountIds.length) return;
    showError('');
    var isBatch = accountIds.length > 1;
    if (isBatch) {
      state.probingAll = true;
    }
    accountIds.forEach(function (id) {
      state.probingIds.add(id);
    });
    renderAccounts();

    try {
      var resp = await apiRequest('POST', 'api/probe', { accountIds: accountIds });
      state.probingAll = false;
      accountIds.forEach(function (id) {
        state.probingIds.delete(id);
      });
      applyServerState(resp.state, true);

      var results = resp.results || {};
      var sup = 0;
      var unsup = 0;
      var errCount = 0;
      Object.keys(results).forEach(function (id) {
        var st = results[id].status;
        if (st === 'supported') sup += 1;
        else if (st === 'unsupported') unsup += 1;
        else errCount += 1;
      });
      showToast(
        '并发探测完成：支持视频 ' +
          sup +
          ' 个 · 不支持 ' +
          unsup +
          ' 个' +
          (errCount ? ' · 异常 ' + errCount + ' 个' : '')
      );
    } catch (err) {
      state.probingAll = false;
      accountIds.forEach(function (id) {
        state.probingIds.delete(id);
      });
      renderAccounts();
      showError(err && err.message ? err.message : '视频权限探测失败');
    }
  }

  async function clearCooldowns(accountId) {
    if (state.clearingCooldown) return;
    state.clearingCooldown = true;
    showError('');
    renderAccounts();
    try {
      var payload = accountId ? { accountId: accountId } : {};
      var data = await apiRequest('POST', 'api/cooldowns/clear', payload);
      state.clearingCooldown = false;
      applyServerState(data, true);
      showToast(accountId ? '已解除该账号的视频熔断冷却' : '已解除全部视频熔断冷却');
    } catch (err) {
      state.clearingCooldown = false;
      renderAccounts();
      showError(err && err.message ? err.message : '解除熔断失败');
    }
  }

  async function savePolicy() {
    if (state.saving) return;
    state.saving = true;
    showError('');
    renderFooter();
    try {
      var payload = {
        videoAccountIds: Array.from(state.draftIds).sort(),
        emptyAllowlistBehavior: state.draftEmptyBehavior,
        fallbackWhenNoVideoCandidate: state.draftFallbackBehavior,
        expectedVersion: state.savedPolicy ? state.savedPolicy.stateVersion : null,
      };
      var data = await apiRequest('POST', 'api/policy', payload);
      state.saving = false;
      applyServerState(data, false);
      showToast('已保存视频路由策略，线上调度立即生效（已选 ' + state.draftIds.size + ' 个账号）');
    } catch (err) {
      state.saving = false;
      renderFooter();
      showError(err && err.message ? err.message : '保存策略失败');
    }
  }

  async function resetStats() {
    showError('');
    try {
      var data = await apiRequest('POST', 'api/stats/reset', {});
      state.stats = data.stats;
      state.recentDecisions = Array.isArray(data.recentDecisions) ? data.recentDecisions : [];
      renderSummary();
      renderDecisions();
      showToast('已清空会话统计与路由决策记录');
    } catch (err) {
      showError(err && err.message ? err.message : '清零统计失败');
    }
  }

  function setOsPreset(os) {
    state.os = os;
    var preset = OS_PRESETS[os];
    el('cfg-config-path').value = preset.configPath;
    el('cfg-script-path').value = preset.scriptPath;
    el('cfg-video-root').value = '';
    document.querySelectorAll('.seg-btn').forEach(function (btn) {
      btn.classList.toggle('active', btn.dataset.os === os);
    });
    renderCodexConfig();
  }

  function bindEvents() {
    el('account-search').addEventListener('input', function (e) {
      state.search = e.target.value;
      renderAccounts();
    });

    el('select-empty-behavior').addEventListener('change', function (e) {
      state.draftEmptyBehavior = e.target.value;
      renderFooter();
    });

    el('select-fallback-behavior').addEventListener('change', function (e) {
      state.draftFallbackBehavior = e.target.value;
      renderFooter();
    });

    el('btn-clear-cooldowns').addEventListener('click', function () {
      clearCooldowns(null);
    });

    el('btn-probe-all').addEventListener('click', function () {
      var ids = state.accounts
        .filter(function (a) {
          return a.isOauth && a.enabled;
        })
        .map(function (a) {
          return a.accountId;
        });
      probeAccounts(ids);
    });

    el('btn-select-supported').addEventListener('click', function () {
      var next = new Set();
      state.accounts.forEach(function (a) {
        if (a.isOauth && a.probe && a.probe.status === 'supported') {
          next.add(a.accountId);
        }
      });
      state.draftIds = next;
      renderAll();
      showToast('已勾选 ' + next.size + ' 个探测支持视频的账号，请点击“保存视频路由策略”生效');
    });

    el('btn-refresh').addEventListener('click', function () {
      loadState(false);
    });
    el('btn-refresh-logs').addEventListener('click', function () {
      loadState(true);
    });
    el('btn-reset-stats').addEventListener('click', resetStats);
    el('btn-save-policy').addEventListener('click', savePolicy);

    el('btn-clear-selection').addEventListener('click', function () {
      state.draftIds.clear();
      renderAll();
    });

    document.querySelectorAll('.seg-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        setOsPreset(btn.dataset.os);
      });
    });

    [
      'cfg-client-kind',
      'cfg-auth-mode',
      'cfg-config-path',
      'cfg-script-path',
      'cfg-video-root',
      'cfg-model',
      'cfg-include-muxsense',
    ].forEach(function (id) {
      el(id).addEventListener('input', renderCodexConfig);
      el(id).addEventListener('change', renderCodexConfig);
    });

    el('btn-copy-toml').addEventListener('click', function () {
      copyText(el('code-toml').textContent, '已复制 Codex config.toml 片段');
    });

    el('btn-copy-check').addEventListener('click', function () {
      copyText(el('code-check').textContent, '已复制自检命令');
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    setOsPreset('unix');
    bindEvents();
    loadState(false);
  });
})();
