/**
 * ============================================
 *  MÓDULO DE HIGIENIZAÇÃO / SANITIZAÇÃO
 *  Usa: DOMPurify + validator.js + OWASPDetector
 *  Logs persistidos em localStorage
 * ============================================
 */

const Sanitizer = (() => {
    'use strict';

    const LOG_KEY = 'datashield_logs';
    const MAX_LOGS = 500;

    // ============================================
    //  SISTEMA DE LOGS PERSISTENTES
    // ============================================

    /**
     * Salva uma entrada de log no localStorage
     * @param {string} message
     * @param {'info'|'success'|'warning'|'danger'|'critical'} type
     * @param {object|null} threatData - Dados do OWASP Detector (opcional)
     */
    function log(message, type = 'info', threatData = null) {
        const entry = {
            id: generateId(),
            message,
            type,
            timestamp: new Date().toISOString(),
            page: window.location.pathname.split('/').pop() || 'index.html',
            threat: threatData || null,
        };

        // Persiste no localStorage
        const logs = getLogs();
        logs.unshift(entry);
        if (logs.length > MAX_LOGS) logs.length = MAX_LOGS;

        try {
            localStorage.setItem(LOG_KEY, JSON.stringify(logs));
        } catch (e) {
            logs.length = Math.floor(logs.length / 2);
            localStorage.setItem(LOG_KEY, JSON.stringify(logs));
        }

        // Dispara evento customizado para páginas ouvindo
        window.dispatchEvent(new CustomEvent('datashield:log', { detail: entry }));

        return entry;
    }

    /**
     * Recupera todos os logs do localStorage
     */
    function getLogs() {
        try {
            return JSON.parse(localStorage.getItem(LOG_KEY)) || [];
        } catch {
            return [];
        }
    }

    /**
     * Limpa todos os logs
     */
    function clearLogs() {
        localStorage.removeItem(LOG_KEY);
        window.dispatchEvent(new CustomEvent('datashield:logs-cleared'));
    }

    /**
     * Retorna estatísticas dos logs
     */
    function getStats() {
        const logs = getLogs();
        const stats = {
            total: logs.length,
            byType: { info: 0, success: 0, warning: 0, danger: 0, critical: 0 },
            threats: 0,
            bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
            byCategory: {},
        };

        logs.forEach(l => {
            stats.byType[l.type] = (stats.byType[l.type] || 0) + 1;
            if (l.threat && l.threat.severity) {
                stats.threats++;
                const sev = l.threat.severity;
                stats.bySeverity[sev] = (stats.bySeverity[sev] || 0) + 1;
                const cat = l.threat.name || 'Desconhecido';
                stats.byCategory[cat] = (stats.byCategory[cat] || 0) + 1;
            }
        });

        return stats;
    }

    function generateId() {
        return Date.now().toString(36) + Math.random().toString(36).substring(2, 8);
    }

    // ============================================
    //  ANÁLISE OWASP INTEGRADA
    // ============================================

    function analyzeThreats(input, fieldName) {
        if (typeof OWASPDetector === 'undefined') return { threats: [], isSafe: true, totalThreats: 0 };

        const result = OWASPDetector.analyze(input, fieldName);

        if (!result.isSafe) {
            result.threats.forEach(threat => {
                const sevInfo = OWASPDetector.getSeverityInfo(threat.severity);
                const logType = threat.severity === 'critical' ? 'critical' : 'danger';

                log(
                    `🚨 [${sevInfo.label}] ${threat.name} detectado no campo "${fieldName}" — ${threat.owasp} / ${threat.cwe}`,
                    logType,
                    threat
                );
                log(
                    `   ↳ Padrão encontrado: "${threat.matchedPattern}"`,
                    'warning',
                    { parentThreat: threat.id }
                );
            });

            log(
                `⚠️ Total: ${result.totalThreats} tipo(s) de ataque detectado(s) | Severidade máxima: ${result.highestSeverity.toUpperCase()}`,
                'danger'
            );
        }

        return result;
    }

    // ============================================
    //  SANITIZAÇÃO DE E-MAIL
    // ============================================

    function sanitizeEmail(rawEmail) {
        const changes = [];
        let email = rawEmail;

        // Análise OWASP
        const owaspResult = analyzeThreats(rawEmail, 'email');
        if (!owaspResult.isSafe) {
            changes.push(`🚨 ${owaspResult.totalThreats} tipo(s) de ataque detectado(s)`);
        }

        // 1. Remove espaços
        const trimmed = email.trim();
        if (trimmed !== email) {
            changes.push('Espaços em branco removidos das extremidades');
            email = trimmed;
        }

        // 2. Minúsculas
        const lowered = email.toLowerCase();
        if (lowered !== email) {
            changes.push('Convertido para minúsculas');
            email = lowered;
        }

        // 3. DOMPurify
        const purified = DOMPurify.sanitize(email, { ALLOWED_TAGS: [] });
        if (purified !== email) {
            changes.push('Tags HTML/scripts removidas (XSS prevenido)');
            email = purified;
        }

        // 4. Normaliza e-mail
        if (typeof validator !== 'undefined' && validator.isEmail(email)) {
            const normalized = validator.normalizeEmail(email) || email;
            if (normalized !== email) {
                changes.push(`E-mail normalizado: ${email} → ${normalized}`);
                email = normalized;
            }
        }

        // 5. Escape
        email = validator.escape(email);
        email = email.replace(/&amp;/g, '&').replace(/&#x27;/g, "'");

        const emailForValidation = rawEmail.trim().toLowerCase();
        const isValid = typeof validator !== 'undefined'
            ? validator.isEmail(emailForValidation)
            : /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailForValidation);

        // Log
        if (changes.length === 0) {
            log('📧 E-mail: nenhuma alteração necessária — entrada segura', 'success');
        } else {
            changes.forEach(c => log(`📧 E-mail: ${c}`, c.includes('🚨') ? 'danger' : 'warning'));
        }

        return { sanitized: emailForValidation, isValid, changes, owaspResult };
    }

    // ============================================
    //  SANITIZAÇÃO DE SENHA
    // ============================================

    function sanitizePassword(rawPassword) {
        const changes = [];
        let password = rawPassword;

        // Análise OWASP
        const owaspResult = analyzeThreats(rawPassword, 'senha');
        if (!owaspResult.isSafe) {
            changes.push(`🚨 ${owaspResult.totalThreats} tipo(s) de ataque detectado(s)`);
        }

        // 1. DOMPurify
        const purified = DOMPurify.sanitize(password, { ALLOWED_TAGS: [] });
        if (purified !== password) {
            changes.push('Conteúdo HTML/script detectado e removido');
            password = purified;
        }

        // 2. Comprimento
        if (password.length < 6) {
            changes.push('Senha muito curta (mínimo 6 caracteres)');
        }

        // 3. Força
        const strength = evaluatePasswordStrength(password);
        const isValid = password.length >= 6;

        // Log
        if (changes.length === 0) {
            log(`🔒 Senha: nenhuma ameaça detectada | Força: ${strength}`, 'success');
        } else {
            changes.forEach(c => log(`🔒 Senha: ${c}`, c.includes('🚨') ? 'danger' : 'warning'));
        }
        log(
            `🔒 Força da senha: ${strength}`,
            strength === 'Forte' ? 'success' : strength === 'Média' ? 'warning' : 'danger'
        );

        return { sanitized: password, isValid, strength, changes, owaspResult };
    }

    function evaluatePasswordStrength(password) {
        let score = 0;
        if (password.length >= 8) score++;
        if (password.length >= 12) score++;
        if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
        if (/\d/.test(password)) score++;
        if (/[^a-zA-Z0-9]/.test(password)) score++;

        if (score <= 2) return 'Fraca';
        if (score <= 3) return 'Média';
        return 'Forte';
    }

    // ============================================
    //  SANITIZAÇÃO GENÉRICA
    // ============================================

    function sanitizeText(rawText) {
        let text = rawText.trim();
        text = DOMPurify.sanitize(text, { ALLOWED_TAGS: [] });
        text = validator.escape(text);
        return text;
    }

    // ============================================
    //  API PÚBLICA
    // ============================================
    return {
        log,
        getLogs,
        clearLogs,
        getStats,
        sanitizeEmail,
        sanitizePassword,
        sanitizeText,
        analyzeThreats,
        evaluatePasswordStrength,
    };
})();
