/**
 * NELO Dashboard Engine (Zero-dependency Vanilla JS)
 * Handles instant matrix filtering, sorting, inline status mutations,
 * M:N Patch Matrix inspector drawer, SVG trend charts, audit feed, and CSV export.
 */
(function () {
    'use strict';

    const CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';

    function getBootstrapData() {
        const el = document.getElementById('nelo-bootstrap');
        if (!el) return null;
        try {
            return JSON.parse(el.textContent || '{}');
        } catch (_err) {
            return null;
        }
    }

    function createEl(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function csvSafeCell(val) {
        let s = String(val ?? '').replace(/[\r\n]+/g, ' ');
        if (/^[=+\-@\t]/.test(s)) {
            s = "'" + s;
        }
        return '"' + s.replace(/"/g, '""') + '"';
    }

    async function postJson(actionName, payload) {
        const resp = await fetch('action.php?do=' + encodeURIComponent(actionName), {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json',
                'X-CSRF-Token': CSRF
            },
            body: JSON.stringify(payload)
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
            throw new Error(data.error || 'Request failed');
        }
        return data;
    }

    function showToast(message, variant) {
        let stack = document.getElementById('nelo-toast-stack');
        if (!stack) {
            stack = createEl('div', 'nelo-toast-stack');
            stack.id = 'nelo-toast-stack';
            stack.setAttribute('aria-live', 'polite');
            document.body.appendChild(stack);
        }
        const toast = createEl('div', 'nelo-toast ' + (variant === 'error' ? 'nelo-toast-error' : 'nelo-toast-success'), message);
        stack.appendChild(toast);
        setTimeout(function () {
            if (toast.parentNode) toast.parentNode.removeChild(toast);
        }, 3200);
    }

    function formatUtcShort(ts) {
        if (!ts) return '-';
        return String(ts).slice(0, 16);
    }

    function sevScoreClass(score) {
        const n = Number(score);
        if (n >= 9.0) return 'sev-Critical';
        if (n >= 7.0) return 'sev-High';
        if (n >= 4.0) return 'sev-Medium';
        if (n > 0.0)  return 'sev-Low';
        return 'sev-None';
    }

    function initDashboard() {
        const boot = getBootstrapData();
        if (!boot || !Array.isArray(boot.vulns)) return;

        let vulns = boot.vulns.slice();
        const playbooksCatalog = Array.isArray(boot.playbooks) ? boot.playbooks : [];
        let activeVulnId = null;

        const state = {
            q: '',
            severity: 'ALL',
            status: 'ALL',
            sla: 'ALL',
            targetId: 'ALL',
            sortKey: 'cvss_score',
            sortDir: 'desc'
        };

        const tbody = document.getElementById('matrix-tbody');
        const visibleCountEl = document.getElementById('matrix-visible-count');
        const searchInput = document.getElementById('filter-search');
        const statusFilter = document.getElementById('filter-status');
        const slaFilter = document.getElementById('filter-sla');
        const targetFilter = document.getElementById('filter-target');
        const resetBtn = document.getElementById('filter-reset');
        const sevGroup = document.getElementById('filter-severity-pills');
        const exportClientBtn = document.getElementById('btn-export-filtered-csv');
        const printBtn = document.getElementById('btn-print-report');
        const auditFeedEl = document.getElementById('audit-feed');
        const refreshAuditBtn = document.getElementById('btn-refresh-audit');
        const drawerBackdrop = document.getElementById('matrix-drawer-backdrop');
        const drawerCloseBtn = document.getElementById('drawer-close-btn');

        function renderKpisAndCharts() {
            const total = vulns.length;
            let critCount = 0;
            let openCount = 0;
            let breachCount = 0;
            let atRiskCount = 0;
            let verifiedLinks = 0;
            let totalLinks = 0;

            const sevCounts = { Critical: 0, High: 0, Medium: 0, Low: 0, None: 0 };

            vulns.forEach(function (v) {
                if (sevCounts[v.severity] !== undefined) sevCounts[v.severity] += 1;
                if (v.severity === 'Critical' && v.status !== 'Closed' && v.status !== 'Mitigated') critCount += 1;
                if (v.status === 'Open' || v.status === 'In Progress') openCount += 1;
                if (v.sla_state === 'BREACHED') breachCount += 1;
                if (v.sla_state === 'AT_RISK') atRiskCount += 1;
                totalLinks += Number(v.playbook_count || 0);
                verifiedLinks += Number(v.verified_playbook_count || 0);
            });

            const setText = function (id, val) {
                const el = document.getElementById(id);
                if (el) el.textContent = String(val);
            };
            setText('kpi-total', total);
            setText('kpi-critical', critCount);
            setText('kpi-open', openCount);
            setText('kpi-breached', breachCount);
            setText('kpi-at-risk-sub', atRiskCount + ' due <24h');
            const pct = totalLinks > 0 ? Math.round((verifiedLinks / totalLinks) * 100) : 0;
            setText('kpi-verified', verifiedLinks + '/' + totalLinks);
            setText('kpi-verified-pct', pct + '% patch verified');

            // Severity distribution segmented bar & counters
            const sevBar = document.getElementById('sev-bar');
            if (sevBar) {
                sevBar.textContent = '';
                ['Critical', 'High', 'Medium', 'Low', 'None'].forEach(function (sev) {
                    const c = sevCounts[sev];
                    if (c > 0 && total > 0) {
                        const seg = createEl('div', 'sev-seg sev-seg-' + sev);
                        seg.style.width = ((c / total) * 100).toFixed(2) + '%';
                        seg.title = sev + ': ' + c;
                        sevBar.appendChild(seg);
                    }
                    const countEl = document.getElementById('dist-count-' + sev);
                    if (countEl) countEl.textContent = String(c);
                });
            }

            // SLA meter bars
            const activeSlaCount = vulns.filter(function (v) {
                return v.status === 'Open' || v.status === 'In Progress';
            }).length;
            const onTrackCount = Math.max(0, activeSlaCount - breachCount - atRiskCount);
            const setMeter = function (fillId, labelId, count, denom) {
                const fill = document.getElementById(fillId);
                const lbl = document.getElementById(labelId);
                const p = denom > 0 ? Math.round((count / denom) * 100) : 0;
                if (fill) fill.style.width = p + '%';
                if (lbl) lbl.textContent = count + ' (' + p + '%)';
            };
            setMeter('meter-breach', 'meter-breach-lbl', breachCount, activeSlaCount);
            setMeter('meter-risk', 'meter-risk-lbl', atRiskCount, activeSlaCount);
            setMeter('meter-ontrack', 'meter-ontrack-lbl', onTrackCount, activeSlaCount);
            setMeter('meter-patch', 'meter-patch-lbl', verifiedLinks, totalLinks);

            renderTrendChart();
        }

        function renderTrendChart() {
            const svg = document.getElementById('trend-svg');
            if (!svg) return;
            while (svg.firstChild) svg.removeChild(svg.firstChild);

            const ns = 'http://www.w3.org/2000/svg';
            const buckets = [];
            const now = new Date();
            for (let d = 13; d >= 0; d--) {
                const dt = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - d));
                const iso = dt.toISOString().slice(0, 10);
                buckets.push({ date: iso, label: iso.slice(5), discovered: 0, resolved: 0 });
            }

            const byDate = {};
            buckets.forEach(function (b) { byDate[b.date] = b; });

            vulns.forEach(function (v) {
                const dDate = v.discovered_at ? String(v.discovered_at).slice(0, 10) : '';
                if (byDate[dDate]) byDate[dDate].discovered += 1;
                const rDate = v.resolved_at ? String(v.resolved_at).slice(0, 10) : '';
                if (byDate[rDate]) byDate[rDate].resolved += 1;
            });

            const maxVal = Math.max(2, ...buckets.map(function (b) {
                return Math.max(b.discovered, b.resolved);
            }));

            const W = 460;
            const H = 116;
            const padL = 22;
            const padR = 8;
            const padT = 10;
            const padB = 20;
            const plotW = W - padL - padR;
            const plotH = H - padT - padB;

            for (let g = 0; g <= 2; g++) {
                const y = padT + (plotH * g) / 2;
                const line = document.createElementNS(ns, 'line');
                line.setAttribute('x1', String(padL));
                line.setAttribute('x2', String(W - padR));
                line.setAttribute('y1', String(y));
                line.setAttribute('y2', String(y));
                line.setAttribute('class', g === 2 ? 'chart-axis' : 'chart-grid-line');
                svg.appendChild(line);

                const txt = document.createElementNS(ns, 'text');
                txt.setAttribute('x', '2');
                txt.setAttribute('y', String(y + 3));
                txt.setAttribute('class', 'chart-label');
                txt.textContent = String(Math.round(maxVal - (maxVal * g) / 2));
                svg.appendChild(txt);
            }

            const step = plotW / buckets.length;
            const barW = Math.max(5, Math.floor((step - 6) / 2));

            buckets.forEach(function (b, idx) {
                const x0 = padL + idx * step + 3;
                const hDisc = (b.discovered / maxVal) * plotH;
                const hRes = (b.resolved / maxVal) * plotH;

                const r1 = document.createElementNS(ns, 'rect');
                r1.setAttribute('x', String(x0));
                r1.setAttribute('y', String(padT + plotH - hDisc));
                r1.setAttribute('width', String(barW));
                r1.setAttribute('height', String(Math.max(1, hDisc)));
                r1.setAttribute('class', 'chart-bar-disc');
                const t1 = document.createElementNS(ns, 'title');
                t1.textContent = b.date + ' Discovered: ' + b.discovered;
                r1.appendChild(t1);
                svg.appendChild(r1);

                const r2 = document.createElementNS(ns, 'rect');
                r2.setAttribute('x', String(x0 + barW + 2));
                r2.setAttribute('y', String(padT + plotH - hRes));
                r2.setAttribute('width', String(barW));
                r2.setAttribute('height', String(Math.max(1, hRes)));
                r2.setAttribute('class', 'chart-bar-res');
                const t2 = document.createElementNS(ns, 'title');
                t2.textContent = b.date + ' Resolved: ' + b.resolved;
                r2.appendChild(t2);
                svg.appendChild(r2);

                if (idx % 3 === 0 || idx === buckets.length - 1) {
                    const lbl = document.createElementNS(ns, 'text');
                    lbl.setAttribute('x', String(x0));
                    lbl.setAttribute('y', String(H - 5));
                    lbl.setAttribute('class', 'chart-label');
                    lbl.textContent = b.label;
                    svg.appendChild(lbl);
                }
            });
        }

        function getFilteredVulns() {
            const qLower = state.q.trim().toLowerCase();
            const filtered = vulns.filter(function (v) {
                if (state.severity !== 'ALL' && v.severity !== state.severity) return false;
                if (state.status !== 'ALL' && v.status !== state.status) return false;
                if (state.sla !== 'ALL' && v.sla_state !== state.sla) return false;
                if (state.targetId !== 'ALL' && String(v.target_id) !== state.targetId) return false;

                if (qLower !== '') {
                    const haystack = [
                        '#' + v.id,
                        v.cve_id || '',
                        v.title || '',
                        v.target_name || '',
                        v.host_addr || '',
                        (v.playbooks || []).map(function (p) { return p.code_name; }).join(' ')
                    ].join(' ').toLowerCase();
                    if (!haystack.includes(qLower)) return false;
                }
                return true;
            });

            const sevRank = { Critical: 4, High: 3, Medium: 2, Low: 1, None: 0 };
            filtered.sort(function (a, b) {
                let cmp = 0;
                if (state.sortKey === 'cvss_score') {
                    cmp = Number(a.cvss_score) - Number(b.cvss_score);
                } else if (state.sortKey === 'severity') {
                    cmp = (sevRank[a.severity] || 0) - (sevRank[b.severity] || 0);
                } else if (state.sortKey === 'id') {
                    cmp = Number(a.id) - Number(b.id);
                } else if (state.sortKey === 'discovered_at') {
                    cmp = String(a.discovered_at).localeCompare(String(b.discovered_at));
                } else if (state.sortKey === 'sla') {
                    const aHrs = a.sla_hours_remaining === null ? 999999 : Number(a.sla_hours_remaining);
                    const bHrs = b.sla_hours_remaining === null ? 999999 : Number(b.sla_hours_remaining);
                    cmp = aHrs - bHrs;
                }
                return state.sortDir === 'asc' ? cmp : -cmp;
            });

            return filtered;
        }

        function renderTable() {
            if (!tbody) return;
            const rows = getFilteredVulns();
            tbody.textContent = '';

            if (visibleCountEl) {
                visibleCountEl.textContent = rows.length + ' / ' + vulns.length + ' ROWS';
            }

            if (rows.length === 0) {
                const tr = createEl('tr');
                const td = createEl('td', 'empty-state', 'No matching vulnerabilities in matrix for current filters.');
                td.colSpan = 8;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            rows.forEach(function (v) {
                const tr = createEl('tr');
                tr.setAttribute('data-vuln-id', String(v.id));

                // 1. ID + Discovered
                const tdId = createEl('td', 'mono col-id-disc');
                tdId.appendChild(createEl('span', 'cell-id-num', '#' + v.id));
                tdId.appendChild(createEl('span', 'cell-sub', formatUtcShort(v.discovered_at)));
                tr.appendChild(tdId);

                // 2. Target Asset
                const tdTarget = createEl('td');
                tdTarget.appendChild(createEl('span', 'cell-title-main', v.target_name));
                const hostRow = createEl('div', 'host-meta-row');
                hostRow.appendChild(createEl('span', 'cell-sub mono', v.host_addr));
                hostRow.appendChild(createEl('span', 'badge tier-' + v.risk_tier, v.risk_tier));
                tdTarget.appendChild(hostRow);
                tr.appendChild(tdTarget);

                // 3. Vulnerability & CVE
                const tdTitle = createEl('td');
                const titleMain = createEl('span', 'cell-title-main');
                if (v.cve_id) {
                    titleMain.appendChild(createEl('span', 'cell-cve mono', v.cve_id));
                }
                titleMain.appendChild(document.createTextNode(v.title));
                tdTitle.appendChild(titleMain);
                if (v.cvss_vector) {
                    tdTitle.appendChild(createEl('span', 'cell-sub mono', v.cvss_vector));
                }
                tr.appendChild(tdTitle);

                // 4. CVSS & Severity
                const tdCvss = createEl('td');
                const cvssWrap = createEl('div', 'cvss-stack');
                cvssWrap.appendChild(createEl('span', 'cvss-chip ' + sevScoreClass(v.cvss_score), Number(v.cvss_score).toFixed(1)));
                cvssWrap.appendChild(createEl('span', 'badge sev-' + v.severity, v.severity));
                tdCvss.appendChild(cvssWrap);
                tr.appendChild(tdCvss);

                // 5. SLA Indicator
                const tdSla = createEl('td');
                tdSla.appendChild(createEl('span', 'badge ' + (v.sla_css_class || 'sla-neutral'), v.sla_label || v.sla_state));
                tr.appendChild(tdSla);

                // 6. Status (inline switcher)
                const tdStatus = createEl('td');
                const sel = createEl('select', 'inline-status-select');
                sel.setAttribute('aria-label', 'Update status for vulnerability #' + v.id);
                ['Open', 'In Progress', 'Mitigated', 'Closed'].forEach(function (optVal) {
                    const opt = createEl('option', '', optVal);
                    opt.value = optVal;
                    if (optVal === v.status) opt.selected = true;
                    sel.appendChild(opt);
                });
                sel.addEventListener('change', async function () {
                    const prev = v.status;
                    sel.disabled = true;
                    try {
                        const res = await postJson('vuln_update_status', { id: v.id, status: sel.value });
                        v.status = res.vulnerability.status;
                        v.resolved_at = res.vulnerability.resolved_at;
                        v.sla_state = res.sla.state;
                        v.sla_label = res.sla.label;
                        v.sla_hours_remaining = res.sla.hours_remaining;
                        v.sla_css_class = res.sla.css_class;
                        renderKpisAndCharts();
                        renderTable();
                        await refreshAuditFeed();
                        showToast('#' + v.id + ' status -> ' + v.status, 'success');
                    } catch (err) {
                        sel.value = prev;
                        showToast(err.message, 'error');
                    } finally {
                        sel.disabled = false;
                    }
                });
                tdStatus.appendChild(sel);
                tr.appendChild(tdStatus);

                // 7. Playbooks (M:N chips)
                const tdPb = createEl('td');
                const chipList = createEl('div', 'playbook-chip-list');
                const pbs = Array.isArray(v.playbooks) ? v.playbooks : [];
                if (pbs.length === 0) {
                    const assignBtn = createEl('button', 'pb-chip', '+ LINK PLAYBOOK');
                    assignBtn.type = 'button';
                    assignBtn.addEventListener('click', function () { openDrawer(v.id); });
                    chipList.appendChild(assignBtn);
                } else {
                    pbs.forEach(function (pb) {
                        const chip = createEl('button', 'pb-chip vp-' + pb.status, pb.code_name + ' [' + pb.status + ']');
                        chip.type = 'button';
                        chip.title = pb.action_title;
                        chip.addEventListener('click', function () { openDrawer(v.id); });
                        chipList.appendChild(chip);
                    });
                }
                tdPb.appendChild(chipList);
                tr.appendChild(tdPb);

                // 8. Actions
                const tdAct = createEl('td');
                const actWrap = createEl('div', 'row-actions');
                const inspectBtn = createEl('button', 'btn btn-sm', 'Matrix');
                inspectBtn.type = 'button';
                inspectBtn.addEventListener('click', function () { openDrawer(v.id); });

                const delBtn = createEl('button', 'btn btn-sm btn-danger', 'Del');
                delBtn.type = 'button';
                let armed = false;
                delBtn.addEventListener('click', async function () {
                    if (!armed) {
                        armed = true;
                        delBtn.textContent = 'Confirm?';
                        setTimeout(function () {
                            armed = false;
                            if (delBtn.isConnected) delBtn.textContent = 'Del';
                        }, 3500);
                        return;
                    }
                    delBtn.disabled = true;
                    try {
                        await postJson('vuln_delete', { id: v.id });
                        vulns = vulns.filter(function (item) { return item.id !== v.id; });
                        if (activeVulnId === v.id) closeDrawer();
                        renderKpisAndCharts();
                        renderTable();
                        await refreshAuditFeed();
                        showToast('Deleted vulnerability #' + v.id, 'success');
                    } catch (err) {
                        delBtn.disabled = false;
                        showToast(err.message, 'error');
                    }
                });

                actWrap.appendChild(inspectBtn);
                actWrap.appendChild(delBtn);
                tdAct.appendChild(actWrap);
                tr.appendChild(tdAct);

                tbody.appendChild(tr);
            });
        }

        function openDrawer(vulnId) {
            const v = vulns.find(function (item) { return item.id === vulnId; });
            if (!v || !drawerBackdrop) return;
            activeVulnId = vulnId;

            const setText = function (id, txt) {
                const el = document.getElementById(id);
                if (el) el.textContent = txt;
            };
            setText('drawer-title', '#' + v.id + ' ' + v.title);
            setText('drawer-subtitle', v.target_name + ' (' + v.host_addr + ') • ' + (v.cve_id || 'NO CVE'));
            setText('drawer-desc', v.description || '');
            setText('drawer-cvss', Number(v.cvss_score).toFixed(1) + ' (' + v.severity + ')');
            setText('drawer-vector', v.cvss_vector || 'Manual Score');
            setText('drawer-sla', v.sla_label || v.sla_state);
            setText('drawer-discovered', v.discovered_at);

            const sevSelect = document.getElementById('drawer-risk-severity');
            const scoreInput = document.getElementById('drawer-risk-score');
            if (sevSelect) sevSelect.value = v.severity;
            if (scoreInput) scoreInput.value = Number(v.cvss_score).toFixed(1);

            renderDrawerPlaybooks(v);
            drawerBackdrop.classList.remove('hidden');
        }

        function renderDrawerPlaybooks(v) {
            const listEl = document.getElementById('drawer-playbook-list');
            if (!listEl) return;
            listEl.textContent = '';

            const pbs = Array.isArray(v.playbooks) ? v.playbooks : [];
            if (pbs.length === 0) {
                listEl.appendChild(createEl('div', 'empty-state', 'No playbooks assigned yet. Link one below.'));
            } else {
                pbs.forEach(function (pb) {
                    const card = createEl('div', 'pb-map-card');
                    const head = createEl('div', 'pb-map-head');

                    const left = createEl('div');
                    left.appendChild(createEl('span', 'mono', pb.code_name + ' '));
                    left.appendChild(createEl('span', 'badge', pb.owner_team));
                    left.appendChild(createEl('div', 'cell-title-main', pb.action_title));

                    const controls = createEl('div', 'row-actions');
                    const sel = createEl('select', 'inline-status-select');
                    ['Assigned', 'Executing', 'Verified'].forEach(function (st) {
                        const o = createEl('option', '', st);
                        o.value = st;
                        if (st === pb.status) o.selected = true;
                        sel.appendChild(o);
                    });
                    sel.addEventListener('change', async function () {
                        sel.disabled = true;
                        try {
                            const res = await postJson('playbook_matrix_update', {
                                mode: 'update_status',
                                vulnerability_id: v.id,
                                playbook_id: pb.playbook_id,
                                status: sel.value
                            });
                            syncVulnPlaybooks(v, res.playbooks);
                            showToast(pb.code_name + ' -> ' + sel.value, 'success');
                        } catch (err) {
                            showToast(err.message, 'error');
                        } finally {
                            sel.disabled = false;
                        }
                    });

                    const detachBtn = createEl('button', 'btn btn-sm btn-danger', 'Unlink');
                    detachBtn.type = 'button';
                    detachBtn.addEventListener('click', async function () {
                        detachBtn.disabled = true;
                        try {
                            const res = await postJson('playbook_matrix_update', {
                                mode: 'detach',
                                vulnerability_id: v.id,
                                playbook_id: pb.playbook_id
                            });
                            syncVulnPlaybooks(v, res.playbooks);
                            showToast('Unlinked ' + pb.code_name, 'success');
                        } catch (err) {
                            showToast(err.message, 'error');
                            detachBtn.disabled = false;
                        }
                    });

                    controls.appendChild(sel);
                    controls.appendChild(detachBtn);
                    head.appendChild(left);
                    head.appendChild(controls);
                    card.appendChild(head);
                    if (pb.steps) {
                        card.appendChild(createEl('pre', 'pb-steps-pre', pb.steps));
                    }
                    listEl.appendChild(card);
                });
            }

            const assignSelect = document.getElementById('drawer-assign-playbook');
            const assignBtn = document.getElementById('drawer-assign-btn');
            if (assignSelect) {
                assignSelect.textContent = '';
                const linkedIds = new Set(pbs.map(function (p) { return Number(p.playbook_id); }));
                let availableCount = 0;
                playbooksCatalog.forEach(function (cat) {
                    if (!linkedIds.has(Number(cat.id))) {
                        const opt = createEl('option', '', cat.code_name + ' — ' + cat.action_title);
                        opt.value = String(cat.id);
                        assignSelect.appendChild(opt);
                        availableCount += 1;
                    }
                });
                if (availableCount === 0) {
                    const emptyOpt = createEl('option', '', 'All catalog playbooks already linked');
                    emptyOpt.value = '';
                    assignSelect.appendChild(emptyOpt);
                    assignSelect.disabled = true;
                    if (assignBtn) assignBtn.disabled = true;
                } else {
                    assignSelect.disabled = false;
                    if (assignBtn) assignBtn.disabled = false;
                }
            }
        }

        async function syncVulnPlaybooks(v, newLinks) {
            v.playbooks = newLinks;
            v.playbook_count = newLinks.length;
            v.verified_playbook_count = newLinks.filter(function (p) { return p.status === 'Verified'; }).length;
            renderDrawerPlaybooks(v);
            renderKpisAndCharts();
            renderTable();
            await refreshAuditFeed();
        }

        function closeDrawer() {
            activeVulnId = null;
            if (drawerBackdrop) drawerBackdrop.classList.add('hidden');
        }

        async function refreshAuditFeed() {
            if (!auditFeedEl) return;
            try {
                const resp = await fetch('action.php?do=get_audit_logs&limit=25', {
                    headers: { 'Accept': 'application/json' }
                });
                const data = await resp.json();
                if (!resp.ok || !data.ok) return;
                renderAuditItems(data.logs || []);
            } catch (_e) {
                // Keep existing logs silently on transient network error
            }
        }

        function renderAuditItems(logs) {
            if (!auditFeedEl) return;
            auditFeedEl.textContent = '';
            if (logs.length === 0) {
                auditFeedEl.appendChild(createEl('div', 'empty-state', 'No audit events recorded.'));
                return;
            }
            logs.forEach(function (item) {
                const row = createEl('div', 'audit-item');
                const top = createEl('div', 'audit-top');
                let actCls = 'audit-action';
                if (item.user_action.includes('DELETED')) actCls += ' is-danger';
                else if (item.user_action.includes('RISK')) actCls += ' is-warn';
                else if (item.user_action.includes('VERIFIED')) actCls += ' is-ok';

                top.appendChild(createEl('span', actCls, item.user_action));
                top.appendChild(createEl('span', 'audit-time', formatUtcShort(item.timestamp)));
                row.appendChild(top);
                row.appendChild(createEl('div', 'audit-desc', item.description));
                row.appendChild(createEl('div', 'audit-meta', (item.actor_label || 'system') + ' @ ' + (item.ip_address || '127.0.0.1')));
                auditFeedEl.appendChild(row);
            });
        }

        // Wire Drawer Controls
        if (drawerCloseBtn) {
            drawerCloseBtn.addEventListener('click', closeDrawer);
        }
        if (drawerBackdrop) {
            drawerBackdrop.addEventListener('click', function (ev) {
                if (ev.target === drawerBackdrop) closeDrawer();
            });
        }
        document.addEventListener('keydown', function (ev) {
            if (ev.key === 'Escape' && activeVulnId !== null) {
                closeDrawer();
            }
        });

        const drawerAssignBtn = document.getElementById('drawer-assign-btn');
        if (drawerAssignBtn) {
            drawerAssignBtn.addEventListener('click', async function () {
                const v = vulns.find(function (item) { return item.id === activeVulnId; });
                const sel = document.getElementById('drawer-assign-playbook');
                if (!v || !sel || !sel.value) return;
                drawerAssignBtn.disabled = true;
                try {
                    const res = await postJson('playbook_matrix_update', {
                        mode: 'assign',
                        vulnerability_id: v.id,
                        playbook_id: Number(sel.value),
                        status: 'Assigned'
                    });
                    await syncVulnPlaybooks(v, res.playbooks);
                    showToast('Linked playbook to #' + v.id, 'success');
                } catch (err) {
                    showToast(err.message, 'error');
                } finally {
                    if (sel && sel.value) drawerAssignBtn.disabled = false;
                }
            });
        }

        const drawerRiskBtn = document.getElementById('drawer-risk-save-btn');
        if (drawerRiskBtn) {
            drawerRiskBtn.addEventListener('click', async function () {
                const v = vulns.find(function (item) { return item.id === activeVulnId; });
                const sevEl = document.getElementById('drawer-risk-severity');
                const scoreEl = document.getElementById('drawer-risk-score');
                if (!v || !sevEl || !scoreEl) return;
                drawerRiskBtn.disabled = true;
                try {
                    const res = await postJson('vuln_update_status', {
                        id: v.id,
                        status: v.status,
                        severity: sevEl.value,
                        cvss_score: scoreEl.value
                    });
                    v.severity = res.vulnerability.severity;
                    v.cvss_score = res.vulnerability.cvss_score;
                    v.sla_state = res.sla.state;
                    v.sla_label = res.sla.label;
                    v.sla_hours_remaining = res.sla.hours_remaining;
                    v.sla_css_class = res.sla.css_class;
                    openDrawer(v.id);
                    renderKpisAndCharts();
                    renderTable();
                    await refreshAuditFeed();
                    showToast('Risk updated for #' + v.id, 'success');
                } catch (err) {
                    showToast(err.message, 'error');
                } finally {
                    drawerRiskBtn.disabled = false;
                }
            });
        }

        // Wire Filter Controls
        if (searchInput) {
            searchInput.addEventListener('input', function () {
                state.q = searchInput.value;
                renderTable();
            });
        }
        if (statusFilter) {
            statusFilter.addEventListener('change', function () {
                state.status = statusFilter.value;
                renderTable();
            });
        }
        if (slaFilter) {
            slaFilter.addEventListener('change', function () {
                state.sla = slaFilter.value;
                renderTable();
            });
        }
        if (targetFilter) {
            targetFilter.addEventListener('change', function () {
                state.targetId = targetFilter.value;
                renderTable();
            });
        }
        if (sevGroup) {
            sevGroup.addEventListener('click', function (ev) {
                const btn = ev.target.closest('.pill-btn[data-sev]');
                if (!btn) return;
                state.severity = btn.getAttribute('data-sev') || 'ALL';
                sevGroup.querySelectorAll('.pill-btn').forEach(function (b) {
                    b.classList.toggle('is-active', b === btn);
                });
                renderTable();
            });
        }
        if (resetBtn) {
            resetBtn.addEventListener('click', function () {
                state.q = '';
                state.severity = 'ALL';
                state.status = 'ALL';
                state.sla = 'ALL';
                state.targetId = 'ALL';
                if (searchInput) searchInput.value = '';
                if (statusFilter) statusFilter.value = 'ALL';
                if (slaFilter) slaFilter.value = 'ALL';
                if (targetFilter) targetFilter.value = 'ALL';
                if (sevGroup) {
                    sevGroup.querySelectorAll('.pill-btn').forEach(function (b) {
                        b.classList.toggle('is-active', b.getAttribute('data-sev') === 'ALL');
                    });
                }
                renderTable();
            });
        }

        document.querySelectorAll('.matrix-table th.is-sortable').forEach(function (th) {
            th.addEventListener('click', function () {
                const key = th.getAttribute('data-sort');
                if (!key) return;
                if (state.sortKey === key) {
                    state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
                } else {
                    state.sortKey = key;
                    state.sortDir = 'desc';
                }
                renderTable();
            });
        });

        if (exportClientBtn) {
            exportClientBtn.addEventListener('click', function () {
                const rows = getFilteredVulns();
                const headers = ['ID', 'Target', 'Host', 'Risk Tier', 'CVE', 'Title', 'CVSS', 'Vector', 'Severity', 'Status', 'SLA', 'Playbooks', 'Discovered UTC'];
                const lines = [headers.map(csvSafeCell).join(',')];
                rows.forEach(function (v) {
                    const pbs = (v.playbooks || []).map(function (p) { return p.code_name + ':' + p.status; }).join(' | ');
                    lines.push([
                        v.id, v.target_name, v.host_addr, v.risk_tier, v.cve_id || '', v.title,
                        v.cvss_score, v.cvss_vector || '', v.severity, v.status, v.sla_label || v.sla_state, pbs, v.discovered_at
                    ].map(csvSafeCell).join(','));
                });
                const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = 'nelo-filtered-matrix-' + new Date().toISOString().slice(0, 10) + '.csv';
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
            });
        }

        if (printBtn) {
            printBtn.addEventListener('click', function () {
                window.print();
            });
        }

        if (refreshAuditBtn) {
            refreshAuditBtn.addEventListener('click', refreshAuditFeed);
        }

        renderKpisAndCharts();
        renderTable();
        if (Array.isArray(boot.auditLogs)) {
            renderAuditItems(boot.auditLogs);
        }
    }

    // Also handle quick delete arming on Targets / Playbooks forms (CSP-safe)
    function initConfirmForms() {
        document.querySelectorAll('form[data-confirm-arm="true"]').forEach(function (form) {
            const btn = form.querySelector('button[type="submit"]');
            if (!btn) return;
            let armed = false;
            form.addEventListener('submit', function (ev) {
                if (!armed) {
                    ev.preventDefault();
                    armed = true;
                    const orig = btn.textContent;
                    btn.textContent = 'Confirm?';
                    setTimeout(function () {
                        armed = false;
                        btn.textContent = orig;
                    }, 3500);
                }
            });
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initDashboard();
        initConfirmForms();
    });
})();
