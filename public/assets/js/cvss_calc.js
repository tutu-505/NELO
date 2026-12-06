/**
 * NELO Autonomous CVSS v3.1 Base Score Calculator
 * Implements official FIRST.org CVSS v3.1 mathematical specification.
 */
(function () {
    'use strict';

    const WEIGHTS = {
        AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.20 },
        AC: { L: 0.77, H: 0.44 },
        PR_U: { N: 0.85, L: 0.62, H: 0.27 },
        PR_C: { N: 0.85, L: 0.68, H: 0.50 },
        UI: { N: 0.85, R: 0.62 },
        CIA: { N: 0.00, L: 0.22, H: 0.56 }
    };

    const VECTOR_RE = /^CVSS:3\.1\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([NLH])\/I:([NLH])\/A:([NLH])$/;

    function roundUp1(val) {
        const intVal = Math.round(val * 100000);
        if (intVal % 10000 === 0) {
            return intVal / 100000;
        }
        return (Math.floor(intVal / 10000) + 1) / 10;
    }

    function severityFromScore(score) {
        if (score <= 0) return 'None';
        if (score <= 3.9) return 'Low';
        if (score <= 6.9) return 'Medium';
        if (score <= 8.9) return 'High';
        return 'Critical';
    }

    function slaWindowLabel(severity) {
        switch (severity) {
            case 'Critical': return 'SLA < 48 HOURS';
            case 'High':     return 'SLA < 7 DAYS';
            case 'Medium':   return 'SLA < 30 DAYS';
            case 'Low':      return 'SLA < 90 DAYS';
            default:         return 'NO SLA WINDOW';
        }
    }

    function computeCvss31(metrics) {
        const av = WEIGHTS.AV[metrics.AV];
        const ac = WEIGHTS.AC[metrics.AC];
        const pr = (metrics.S === 'C' ? WEIGHTS.PR_C : WEIGHTS.PR_U)[metrics.PR];
        const ui = WEIGHTS.UI[metrics.UI];
        const c = WEIGHTS.CIA[metrics.C];
        const i = WEIGHTS.CIA[metrics.I];
        const a = WEIGHTS.CIA[metrics.A];

        const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
        const impact = metrics.S === 'U'
            ? 6.42 * iss
            : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

        const exploitability = 8.22 * av * ac * pr * ui;

        let baseScore = 0.0;
        if (impact > 0) {
            const raw = metrics.S === 'U'
                ? Math.min(impact + exploitability, 10)
                : Math.min(1.08 * (impact + exploitability), 10);
            baseScore = roundUp1(raw);
        }

        const vector = `CVSS:3.1/AV:${metrics.AV}/AC:${metrics.AC}/PR:${metrics.PR}/UI:${metrics.UI}/S:${metrics.S}/C:${metrics.C}/I:${metrics.I}/A:${metrics.A}`;
        const severity = severityFromScore(baseScore);

        return {
            vector,
            score: Number(baseScore.toFixed(1)),
            severity,
            impact: Number(Math.max(0, impact).toFixed(1)),
            exploitability: Number(exploitability.toFixed(1))
        };
    }

    function initCalculator() {
        const root = document.getElementById('cvss-calculator');
        if (!root) return;

        const vectorInput = document.getElementById('cvss_vector');
        const scoreInput = document.getElementById('cvss_score');
        const severitySelect = document.getElementById('severity');
        const scoreDisplay = document.getElementById('cvss-live-score');
        const severityBadge = document.getElementById('cvss-live-severity');
        const impactEl = document.getElementById('cvss-sub-impact');
        const exploitEl = document.getElementById('cvss-sub-exploit');
        const slaPreviewEl = document.getElementById('cvss-sla-preview');

        const state = {
            AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N'
        };

        function syncButtons() {
            const buttons = root.querySelectorAll('.metric-btn[data-metric][data-val]');
            buttons.forEach(function (btn) {
                const m = btn.getAttribute('data-metric');
                const v = btn.getAttribute('data-val');
                btn.classList.toggle('is-selected', state[m] === v);
            });
        }

        function render(syncSeverity) {
            const res = computeCvss31(state);
            if (vectorInput) vectorInput.value = res.vector;
            if (scoreInput) scoreInput.value = res.score.toFixed(1);
            if (scoreDisplay) scoreDisplay.textContent = res.score.toFixed(1);
            if (impactEl) impactEl.textContent = res.impact.toFixed(1);
            if (exploitEl) exploitEl.textContent = res.exploitability.toFixed(1);
            if (slaPreviewEl) slaPreviewEl.textContent = slaWindowLabel(res.severity);

            if (severityBadge) {
                severityBadge.textContent = res.severity.toUpperCase();
                severityBadge.className = 'badge sev-' + res.severity;
            }
            if (syncSeverity && severitySelect) {
                severitySelect.value = res.severity;
            }
            syncButtons();
        }

        root.addEventListener('click', function (ev) {
            const btn = ev.target.closest('.metric-btn[data-metric][data-val]');
            if (!btn) return;
            const metric = btn.getAttribute('data-metric');
            const val = btn.getAttribute('data-val');
            if (metric && val && Object.prototype.hasOwnProperty.call(state, metric)) {
                state[metric] = val;
                render(true);
            }
        });

        if (vectorInput) {
            vectorInput.addEventListener('input', function () {
                const match = vectorInput.value.trim().toUpperCase().match(VECTOR_RE);
                if (!match) return;
                state.AV = match[1];
                state.AC = match[2];
                state.PR = match[3];
                state.UI = match[4];
                state.S  = match[5];
                state.C  = match[6];
                state.I  = match[7];
                state.A  = match[8];
                render(true);
            });
        }

        if (scoreInput) {
            scoreInput.addEventListener('change', function () {
                let val = parseFloat(scoreInput.value);
                if (Number.isNaN(val)) val = 0;
                val = Math.min(10, Math.max(0, Math.round(val * 10) / 10));
                scoreInput.value = val.toFixed(1);
                const sev = severityFromScore(val);
                if (scoreDisplay) scoreDisplay.textContent = val.toFixed(1);
                if (severityBadge) {
                    severityBadge.textContent = sev.toUpperCase();
                    severityBadge.className = 'badge sev-' + sev;
                }
                if (severitySelect) severitySelect.value = sev;
                if (slaPreviewEl) slaPreviewEl.textContent = slaWindowLabel(sev);
            });
        }

        render(true);
    }

    document.addEventListener('DOMContentLoaded', initCalculator);
})();
