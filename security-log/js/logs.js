/**
 * ============================================
 *  LOGS PAGE — JavaScript
 *  Renderiza, filtra, exporta e simula ataques
 *  para a página dedicada de logs
 * ============================================
 */

(function () {
    'use strict';

    // ---- Elementos do DOM ----
    const logsTableBody = document.getElementById('logsTableBody');
    const emptyState = document.getElementById('emptyState');
    const statTotal = document.getElementById('statTotal');
    const statThreats = document.getElementById('statThreats');
    const statCritical = document.getElementById('statCritical');
    const statSafe = document.getElementById('statSafe');
    const owaspGrid = document.getElementById('owaspGrid');
    const logSearch = document.getElementById('logSearch');
    const btnClear = document.getElementById('btnClear');
    const btnExport = document.getElementById('btnExport');
    const btnTestAttacks = document.getElementById('btnTestAttacks');
    const modalOverlay = document.getElementById('modalOverlay');
    const modalClose = document.getElementById('modalClose');
    const modalTitle = document.getElementById('modalTitle');
    const modalBody = document.getElementById('modalBody');
    const toggleOwasp = document.getElementById('toggleOwasp');
    const owaspToggleIcon = document.getElementById('owaspToggleIcon');

    let currentFilter = 'all';
    let searchQuery = '';

    // ---- Init ----
    init();

    function init() {
        renderOWASPCategories();
        renderLogs();
        updateStats();
        bindEvents();
    }

    // ============================================
    //  RENDER OWASP CATEGORIES
    // ============================================
    function renderOWASPCategories() {
        if (!owaspGrid || typeof OWASPDetector === 'undefined') return;

        const categories = OWASPDetector.getCategories();
        owaspGrid.innerHTML = categories.map(cat => `
      <div class="owasp-card">
        <div class="owasp-card-header">
          <span class="owasp-card-title">${DOMPurify.sanitize(cat.name)}</span>
          <span class="owasp-badge ${cat.severity}">${cat.severity.toUpperCase()}</span>
        </div>
        <div class="owasp-card-meta">
          <span>${cat.owasp}</span>
          <span>${cat.cwe}</span>
          <span>${cat.patternCount} padrões</span>
        </div>
        <div class="owasp-card-desc">${DOMPurify.sanitize(cat.description)}</div>
      </div>
    `).join('');
    }

    // ============================================
    //  RENDER LOGS TABLE
    // ============================================
    function renderLogs() {
        const logs = Sanitizer.getLogs();
        const filtered = filterLogs(logs);

        if (filtered.length === 0) {
            logsTableBody.innerHTML = '';
            emptyState.style.display = 'block';
            return;
        }

        emptyState.style.display = 'none';

        logsTableBody.innerHTML = filtered.map(log => {
            const time = formatTime(log.timestamp);
            const severityClass = getSeverityClass(log);
            const owaspRef = log.threat && log.threat.owasp ? log.threat.owasp : '—';
            const hasDetails = !!(log.threat && log.threat.id);

            return `
        <tr>
          <td class="col-severity" style="text-align:center;">
            <span class="severity-dot ${severityClass}"></span>
          </td>
          <td class="time-cell">${time}</td>
          <td>
            <span class="type-badge ${log.type}">${getTypeLabel(log.type)}</span>
          </td>
          <td class="message-cell" title="${DOMPurify.sanitize(log.message)}">${DOMPurify.sanitize(log.message)}</td>
          <td class="owasp-cell">${owaspRef}</td>
          <td class="col-details" style="text-align:center;">
            ${hasDetails ? `<button class="btn-details" data-id="${log.id}" title="Ver detalhes"><i class="fas fa-eye"></i></button>` : '—'}
          </td>
        </tr>
      `;
        }).join('');

        // Bind detail buttons
        logsTableBody.querySelectorAll('.btn-details').forEach(btn => {
            btn.addEventListener('click', () => openDetail(btn.dataset.id));
        });
    }

    function filterLogs(logs) {
        let filtered = logs;

        if (currentFilter !== 'all') {
            filtered = filtered.filter(l => l.type === currentFilter);
        }

        if (searchQuery) {
            const q = searchQuery.toLowerCase();
            filtered = filtered.filter(l =>
                l.message.toLowerCase().includes(q) ||
                (l.threat && l.threat.name && l.threat.name.toLowerCase().includes(q)) ||
                (l.threat && l.threat.owasp && l.threat.owasp.toLowerCase().includes(q)) ||
                (l.threat && l.threat.cwe && l.threat.cwe.toLowerCase().includes(q))
            );
        }

        return filtered;
    }

    function getSeverityClass(log) {
        if (log.threat && log.threat.severity) return log.threat.severity;
        return log.type;
    }

    function getTypeLabel(type) {
        const labels = {
            info: 'Info',
            success: 'OK',
            warning: 'Alerta',
            danger: 'Perigo',
            critical: 'Crítico',
        };
        return labels[type] || type;
    }

    function formatTime(isoString) {
        try {
            const d = new Date(isoString);
            return d.toLocaleString('pt-BR', {
                day: '2-digit', month: '2-digit',
                hour: '2-digit', minute: '2-digit', second: '2-digit'
            });
        } catch {
            return isoString;
        }
    }

    // ============================================
    //  STATS
    // ============================================
    function updateStats() {
        const stats = Sanitizer.getStats();
        animateNumber(statTotal, stats.total);
        animateNumber(statThreats, stats.threats);
        animateNumber(statCritical, stats.bySeverity.critical || 0);
        animateNumber(statSafe, stats.byType.success || 0);
    }

    function animateNumber(el, target) {
        if (!el) return;
        const current = parseInt(el.textContent) || 0;
        if (current === target) { el.textContent = target; return; }

        const duration = 400;
        const start = performance.now();

        function tick(now) {
            const progress = Math.min((now - start) / duration, 1);
            el.textContent = Math.round(current + (target - current) * progress);
            if (progress < 1) requestAnimationFrame(tick);
        }

        requestAnimationFrame(tick);
    }

    // ============================================
    //  DETAIL MODAL
    // ============================================
    function openDetail(logId) {
        const logs = Sanitizer.getLogs();
        const entry = logs.find(l => l.id === logId);
        if (!entry) return;

        const threat = entry.threat || {};
        const sevInfo = typeof OWASPDetector !== 'undefined' && threat.severity
            ? OWASPDetector.getSeverityInfo(threat.severity)
            : { icon: 'fa-info-circle', color: '#74b9ff', label: 'INFO', bg: 'rgba(116,185,255,0.15)' };

        modalTitle.innerHTML = `<i class="fas ${sevInfo.icon}" style="color:${sevInfo.color}"></i> ${threat.name || 'Detalhes do Log'}`;

        modalBody.innerHTML = `
      <div class="detail-row">
        <span class="detail-label">Timestamp</span>
        <span class="detail-value mono">${entry.timestamp}</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Mensagem</span>
        <span class="detail-value">${DOMPurify.sanitize(entry.message)}</span>
      </div>
      ${threat.severity ? `
      <div class="detail-row">
        <span class="detail-label">Severidade</span>
        <span class="detail-severity-badge" style="background:${sevInfo.bg}; color:${sevInfo.color};">
          <i class="fas ${sevInfo.icon}"></i> ${sevInfo.label}
        </span>
      </div>` : ''}
      ${threat.owasp ? `
      <div class="detail-row">
        <span class="detail-label">OWASP Ref.</span>
        <span class="detail-value">${threat.owasp}</span>
      </div>` : ''}
      ${threat.cwe ? `
      <div class="detail-row">
        <span class="detail-label">CWE</span>
        <span class="detail-value">${threat.cwe}</span>
      </div>` : ''}
      ${threat.description ? `
      <div class="detail-row">
        <span class="detail-label">Descrição</span>
        <span class="detail-value">${DOMPurify.sanitize(threat.description)}</span>
      </div>` : ''}
      ${threat.field ? `
      <div class="detail-row">
        <span class="detail-label">Campo</span>
        <span class="detail-value">${DOMPurify.sanitize(threat.field)}</span>
      </div>` : ''}
      ${threat.matchedPattern ? `
      <div class="detail-row">
        <span class="detail-label">Padrão</span>
        <span class="detail-value mono">${DOMPurify.sanitize(threat.matchedPattern)}</span>
      </div>` : ''}
      ${threat.input ? `
      <div class="detail-row">
        <span class="detail-label">Input Original</span>
        <span class="detail-value mono">${DOMPurify.sanitize(threat.input)}</span>
      </div>` : ''}
      <div class="detail-row">
        <span class="detail-label">Página</span>
        <span class="detail-value">${entry.page}</span>
      </div>
    `;

        modalOverlay.classList.add('visible');
    }

    function closeModal() {
        modalOverlay.classList.remove('visible');
    }

    // ============================================
    //  SIMULAÇÃO DE ATAQUES
    // ============================================
    function simulateAttacks() {
        const testPayloads = [
            { field: 'email', value: "admin' OR '1'='1' --" },
            { field: 'email', value: '<script>alert("XSS")</script>' },
            { field: 'senha', value: "'; DROP TABLE users; --" },
            { field: 'email', value: '<img src=x onerror=alert(1)>' },
            { field: 'senha', value: '{{7*7}}{{config}}' },
            { field: 'email', value: '| cat /etc/passwd' },
            { field: 'email', value: '../../etc/shadow' },
            { field: 'senha', value: '{"$gt": ""}' },
            { field: 'email', value: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' },
            { field: 'senha', value: '__proto__[isAdmin]=true' },
            { field: 'email', value: 'admin%00@test.com\r\nSet-Cookie: hacked=true' },
            { field: 'email', value: "*)(&(objectClass=*)" },
            { field: 'senha', value: "//evil.com?redirect=true" },
            { field: 'email', value: '%3Cscript%3Ealert(1)%3C%2Fscript%3E' },
            { field: 'senha', value: "O:8:\"stdClass\":0:{}" },
        ];

        Sanitizer.log('🧪 ═══ SIMULAÇÃO DE ATAQUES INICIADA ═══', 'info');
        Sanitizer.log(`🧪 Testando ${testPayloads.length} payloads conhecidos (OWASP Top 10)...`, 'info');

        let detected = 0;

        testPayloads.forEach((payload, i) => {
            Sanitizer.log(`── Teste #${i + 1}: Campo "${payload.field}" ──`, 'info');

            const result = Sanitizer.analyzeThreats(payload.value, payload.field);

            if (!result.isSafe) {
                detected += result.totalThreats;
            } else {
                Sanitizer.log(`   ✓ Nenhuma ameaça detectada para este payload`, 'success');
            }
        });

        Sanitizer.log(`🧪 ═══ SIMULAÇÃO CONCLUÍDA ═══`, 'info');
        Sanitizer.log(`🧪 Resultado: ${detected} ameaça(s) detectada(s) em ${testPayloads.length} testes`, detected > 0 ? 'success' : 'warning');

        renderLogs();
        updateStats();
    }

    // ============================================
    //  EXPORTAR LOGS
    // ============================================
    function exportLogs() {
        const logs = Sanitizer.getLogs();
        if (logs.length === 0) return;

        const exportData = {
            exportedAt: new Date().toISOString(),
            application: 'Data Shield — Higienização de Dados',
            totalEntries: logs.length,
            stats: Sanitizer.getStats(),
            logs: logs,
        };

        const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `datashield-logs-${new Date().toISOString().slice(0, 10)}.json`;
        a.click();
        URL.revokeObjectURL(url);
    }

    // ============================================
    //  EVENTOS
    // ============================================
    function bindEvents() {
        // Filtros
        document.querySelectorAll('.chip[data-filter]').forEach(chip => {
            chip.addEventListener('click', () => {
                document.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
                chip.classList.add('active');
                currentFilter = chip.dataset.filter;
                renderLogs();
            });
        });

        // Search
        let searchTimeout;
        logSearch.addEventListener('input', () => {
            clearTimeout(searchTimeout);
            searchTimeout = setTimeout(() => {
                searchQuery = logSearch.value;
                renderLogs();
            }, 300);
        });

        // Limpar logs
        btnClear.addEventListener('click', () => {
            if (confirm('Tem certeza que deseja limpar todos os logs?')) {
                Sanitizer.clearLogs();
                renderLogs();
                updateStats();
            }
        });

        // Exportar
        btnExport.addEventListener('click', exportLogs);

        // Simular ataques
        btnTestAttacks.addEventListener('click', simulateAttacks);

        // Modal
        modalClose.addEventListener('click', closeModal);
        modalOverlay.addEventListener('click', (e) => {
            if (e.target === modalOverlay) closeModal();
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') closeModal();
        });

        // Toggle OWASP
        toggleOwasp.addEventListener('click', () => {
            owaspGrid.classList.toggle('expanded');
            owaspToggleIcon.classList.toggle('rotated');
        });

        // Ouvir novos logs em tempo real
        window.addEventListener('datashield:log', () => {
            renderLogs();
            updateStats();
        });

        window.addEventListener('datashield:logs-cleared', () => {
            renderLogs();
            updateStats();
        });
    }
})();
