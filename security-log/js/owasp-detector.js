/**
 * ============================================================
 *  OWASP ATTACK DETECTOR
 *  Detecta tentativas de ataques baseado no OWASP Top 10
 *  e padrões conhecidos até fevereiro/2026
 *
 *  Referências:
 *  - OWASP Top 10 (2021/2025)
 *  - OWASP Testing Guide v4
 *  - OWASP Cheat Sheet Series
 *  - CWE (Common Weakness Enumeration)
 * ============================================================
 */

const OWASPDetector = (() => {
    'use strict';

    // ============================================================
    //  CATEGORIAS DE ATAQUE (OWASP Top 10 + extras)
    // ============================================================

    const ATTACK_CATEGORIES = {
        // ── A03:2021 – Injection ──────────────────────────
        SQL_INJECTION: {
            id: 'SQL_INJECTION',
            name: 'SQL Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-89',
            severity: 'critical',
            description: 'Tentativa de injetar comandos SQL para manipular banco de dados',
            patterns: [
                // Clássicos
                /(\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|REPLACE|MERGE)\b\s)/gi,
                /(\bUNION\b\s+(ALL\s+)?SELECT\b)/gi,
                /(\bOR\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+)/gi,
                /(\bAND\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+)/gi,
                /('\s*(OR|AND)\s+'[^']*'\s*=\s*')/gi,
                // Comentários SQL
                /(--|#|\/\*[\s\S]*?\*\/)/g,
                // Funções perigosas
                /(\b(EXEC|EXECUTE|xp_|sp_|BENCHMARK|SLEEP|WAITFOR|LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b)/gi,
                // Blind SQL Injection
                /(\bIF\s*\(.*,.*,.*\))/gi,
                /(\bCASE\s+WHEN\b)/gi,
                // Stacked queries
                /(;\s*(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b)/gi,
                // Operadores de comparação com escape
                /(('\s*OR\s*')|("\s*OR\s*"))/gi,
                // HAVING / GROUP BY injection
                /(\b(HAVING|GROUP\s+BY)\b\s+\d)/gi,
                // ORDER BY injection
                /(\bORDER\s+BY\s+\d+\s*(--|#))/gi,
                // Information schema
                /(\bINFORMATION_SCHEMA\b)/gi,
                // Concatenação de strings SQL
                /(\bCONCAT\s*\()/gi,
                /(\bCHAR\s*\(\d+)/gi,
                // Tautologia
                /('\s*=\s*')/g,
                /(1\s*=\s*1)/g,
                /('\s*OR\s*''=')/gi,
            ]
        },

        // ── A03:2021 – NoSQL Injection ────────────────────
        NOSQL_INJECTION: {
            id: 'NOSQL_INJECTION',
            name: 'NoSQL Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-943',
            severity: 'critical',
            description: 'Tentativa de injetar operadores NoSQL (MongoDB, etc.)',
            patterns: [
                /(\$gt|\$lt|\$gte|\$lte|\$ne|\$eq|\$in|\$nin|\$or|\$and|\$not|\$nor|\$exists|\$regex|\$where|\$elemMatch)/g,
                /(\{\s*['"]\$(gt|lt|ne|eq|regex|where|exists)['"]\s*:)/g,
                /(this\s*\.\s*\w+\s*==)/g,
                /(db\.\w+\.(find|update|remove|drop|insert)\s*\()/gi,
            ]
        },

        // ── A03:2021 – XSS (Cross-Site Scripting) ────────
        XSS: {
            id: 'XSS',
            name: 'Cross-Site Scripting (XSS)',
            owasp: 'A03:2021',
            cwe: 'CWE-79',
            severity: 'high',
            description: 'Tentativa de injetar scripts maliciosos no navegador',
            patterns: [
                // Tags de script
                /(<\s*script[\s>])/gi,
                /(<\s*\/\s*script\s*>)/gi,
                // Event handlers
                /(\bon\w+\s*=\s*["'])/gi,
                /(onerror|onload|onmouseover|onfocus|onblur|onclick|onsubmit|onkeyup|onkeydown|onchange|onmouseout|onmouseenter|ondblclick)\s*=/gi,
                // javascript: protocol
                /(javascript\s*:)/gi,
                /(vbscript\s*:)/gi,
                /(livescript\s*:)/gi,
                // Tags perigosas
                /(<\s*(iframe|object|embed|applet|form|input|button|textarea|select|meta|link|base|svg|math|video|audio|source|img)\b[^>]*>)/gi,
                // SVG com script
                /(<\s*svg[^>]*on\w+\s*=)/gi,
                /(<\s*svg[^>]*>[\s\S]*<\s*script)/gi,
                // Data URIs com script
                /(data\s*:\s*(text\/html|application\/javascript|text\/javascript))/gi,
                // Expression / eval
                /(expression\s*\()/gi,
                /(eval\s*\()/gi,
                /(alert\s*\()/gi,
                /(prompt\s*\()/gi,
                /(confirm\s*\()/gi,
                /(document\s*\.\s*(cookie|write|domain|location|referrer))/gi,
                /(window\s*\.\s*(location|open|eval|execScript))/gi,
                // innerHTML / outerHTML
                /(\.\s*(innerHTML|outerHTML|insertAdjacentHTML)\s*=)/gi,
                // Constructor tricks
                /(constructor\s*\[|\]\s*\()/g,
                // Template literals injection
                /(\$\{.*\})/g,
                // Encoded XSS
                /(&#x?[0-9a-f]+;)/gi,
                /(%3C\s*script|%3E|%22|%27|%3C|%3E)/gi,
                // DOM clobbering
                /(document\s*\.\s*getElementById|document\s*\.\s*forms)/gi,
            ]
        },

        // ── A03:2021 – Command Injection ─────────────────
        COMMAND_INJECTION: {
            id: 'COMMAND_INJECTION',
            name: 'OS Command Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-78',
            severity: 'critical',
            description: 'Tentativa de executar comandos do sistema operacional',
            patterns: [
                /(;\s*(ls|cat|rm|mv|cp|chmod|chown|wget|curl|nc|netcat|bash|sh|cmd|powershell|ping|nslookup|whoami|id|uname)\b)/gi,
                /(\|\s*(ls|cat|rm|bash|sh|cmd|powershell|whoami|id)\b)/gi,
                /(`[^`]*`)/g,
                /(\$\(\s*(ls|cat|rm|whoami|id|uname))/gi,
                /(\b(system|exec|popen|passthru|shell_exec|proc_open)\s*\()/gi,
                /(&&\s*(ls|cat|rm|whoami|id|wget|curl)\b)/gi,
                /(\|\|\s*(ls|cat|rm|whoami|id)\b)/gi,
                // Reverse shell patterns
                /(\/dev\/(tcp|udp)\/)/gi,
                /(mkfifo|nc\s+-[elp])/gi,
                /(bash\s+-i\s+>&)/gi,
            ]
        },

        // ── A03:2021 – LDAP Injection ────────────────────
        LDAP_INJECTION: {
            id: 'LDAP_INJECTION',
            name: 'LDAP Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-90',
            severity: 'high',
            description: 'Tentativa de injetar consultas LDAP',
            patterns: [
                /(\)\s*\(\|)/g,
                /(\)\s*\(&)/g,
                /(\*\)\s*\()/g,
                /(\badmin\s*\)\s*\()/gi,
                /(\)\s*%00)/g,
                /([\(\)&\|!=<>~\*]+.*[\(\)&\|!=<>~\*]+)/g,
            ]
        },

        // ── A03:2021 – XPath Injection ───────────────────
        XPATH_INJECTION: {
            id: 'XPATH_INJECTION',
            name: 'XPath Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-643',
            severity: 'high',
            description: 'Tentativa de injetar expressões XPath',
            patterns: [
                /('\s*or\s+'.*'\s*=\s*')/gi,
                /(\/\/\*\[contains\()/gi,
                /(\[\s*@\w+\s*=)/g,
                /(\/child::|\/descendant::|\/parent::)/gi,
                /(string-length\s*\(|substring\s*\(|normalize-space\s*\()/gi,
            ]
        },

        // ── A03:2021 – Server-Side Template Injection ────
        SSTI: {
            id: 'SSTI',
            name: 'Server-Side Template Injection (SSTI)',
            owasp: 'A03:2021',
            cwe: 'CWE-1336',
            severity: 'critical',
            description: 'Tentativa de injetar templates server-side (Jinja2, Twig, etc.)',
            patterns: [
                /(\{\{.*\}\})/g,
                /(\{%.*%\})/g,
                /(\$\{.*\})/g,
                /(#\{.*\})/g,
                /(\{\{config\}\}|\{\{self\}\})/gi,
                /(__class__|__mro__|__subclasses__|__builtins__|__import__)/g,
                /(''.__class__|"".__class__)/g,
            ]
        },

        // ── A07:2021 – Cross-Site Request Forgery ────────
        CSRF_INDICATORS: {
            id: 'CSRF_INDICATORS',
            name: 'CSRF Indicators',
            owasp: 'A07:2021',
            cwe: 'CWE-352',
            severity: 'medium',
            description: 'Padrões que podem indicar tentativa de CSRF',
            patterns: [
                /(<\s*form[^>]*action\s*=\s*["']https?:\/\/)/gi,
                /(<\s*img[^>]*src\s*=\s*["']https?:\/\/[^"']*\?)/gi,
            ]
        },

        // ── A08:2021 – Insecure Deserialization ──────────
        DESERIALIZATION: {
            id: 'DESERIALIZATION',
            name: 'Insecure Deserialization',
            owasp: 'A08:2021',
            cwe: 'CWE-502',
            severity: 'critical',
            description: 'Tentativa de explorar deserialização insegura',
            patterns: [
                /(O:\d+:"[^"]*":\d+:\{)/g, // PHP serialize
                /(rO0ABX|aced0005)/gi,       // Java serialize (base64/hex)
                /(__reduce__|__setstate__|pickle|cPickle)/g, // Python pickle
                /(yaml\.load|!!python)/gi,
            ]
        },

        // ── A01:2021 – Broken Access Control: Path Traversal ──
        PATH_TRAVERSAL: {
            id: 'PATH_TRAVERSAL',
            name: 'Path Traversal / Directory Traversal',
            owasp: 'A01:2021',
            cwe: 'CWE-22',
            severity: 'high',
            description: 'Tentativa de acessar arquivos fora do diretório permitido',
            patterns: [
                /(\.\.\/|\.\.\\)/g,
                /(%2e%2e%2f|%2e%2e\/|\.%2e%2f|%2e\.%2f)/gi,
                /(%2e%2e%5c|%2e%2e\\|\.%2e%5c|%2e\.%5c)/gi,
                /(\/etc\/(passwd|shadow|hosts|group|issue))/gi,
                /(\/proc\/self\/)/gi,
                /(C:\\Windows|C:\\boot\.ini)/gi,
                /(\/(var|tmp|dev|proc|sys)\/)/gi,
            ]
        },

        // ── Log Injection / CRLF Injection ───────────────
        LOG_INJECTION: {
            id: 'LOG_INJECTION',
            name: 'Log Injection / CRLF Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-117',
            severity: 'medium',
            description: 'Tentativa de injetar dados em logs ou cabeçalhos HTTP',
            patterns: [
                /(%0d|%0a|%0d%0a|\r\n|\r|\n)/gi,
                /(Set-Cookie:|Location:|Content-Type:)/gi,
                /(HTTP\/\d\.\d\s+\d{3})/gi,
            ]
        },

        // ── XML External Entity (XXE) ────────────────────
        XXE: {
            id: 'XXE',
            name: 'XML External Entity (XXE)',
            owasp: 'A05:2021',
            cwe: 'CWE-611',
            severity: 'critical',
            description: 'Tentativa de explorar processamento de XML externo',
            patterns: [
                /(<!DOCTYPE[^>]*\[)/gi,
                /(<!ENTITY\s)/gi,
                /(SYSTEM\s+["']file:\/\/)/gi,
                /(SYSTEM\s+["']https?:\/\/)/gi,
                /(PUBLIC\s+["'][^"']*["']\s+["']https?:\/\/)/gi,
                /(<\?xml[^>]*\?>)/gi,
            ]
        },

        // ── Header Injection ─────────────────────────────
        HEADER_INJECTION: {
            id: 'HEADER_INJECTION',
            name: 'HTTP Header Injection',
            owasp: 'A03:2021',
            cwe: 'CWE-113',
            severity: 'medium',
            description: 'Tentativa de injetar cabeçalhos HTTP',
            patterns: [
                /(\r\n|\n|\r)([\w-]+:\s*)/g,
                /(Host:\s*)/gi,
                /(X-Forwarded-For:\s*)/gi,
            ]
        },

        // ── Prototype Pollution (JS-specific) ────────────
        PROTOTYPE_POLLUTION: {
            id: 'PROTOTYPE_POLLUTION',
            name: 'Prototype Pollution',
            owasp: 'A03:2021',
            cwe: 'CWE-1321',
            severity: 'high',
            description: 'Tentativa de manipular o prototype de objetos JavaScript',
            patterns: [
                /(__proto__)/g,
                /(constructor\s*\.\s*prototype)/g,
                /(Object\s*\.\s*(assign|defineProperty|setPrototypeOf)\s*\()/g,
                /(\["__proto__"\]|\['__proto__'\])/g,
                /(\["constructor"\]\s*\[\s*"prototype"\])/g,
            ]
        },

        // ── Open Redirect ────────────────────────────────
        OPEN_REDIRECT: {
            id: 'OPEN_REDIRECT',
            name: 'Open Redirect',
            owasp: 'A01:2021',
            cwe: 'CWE-601',
            severity: 'medium',
            description: 'Tentativa de redirecionar para URL externa maliciosa',
            patterns: [
                /(\/\/[a-zA-Z0-9.-]+\.[a-z]{2,})/g,
                /(url=https?:\/\/)/gi,
                /(redirect=https?:\/\/)/gi,
                /(next=https?:\/\/)/gi,
                /(return_to=https?:\/\/)/gi,
            ]
        },

        // ── Unicode / Encoding Attacks ───────────────────
        ENCODING_ATTACK: {
            id: 'ENCODING_ATTACK',
            name: 'Encoding / Unicode Attack',
            owasp: 'A03:2021',
            cwe: 'CWE-838',
            severity: 'medium',
            description: 'Tentativa de bypass usando codificação (URL, Unicode, Hex, Base64)',
            patterns: [
                /(%00|%u0000|\x00)/g, // Null byte
                /(\\u00[0-9a-f]{2}){3,}/gi, // Unicode escapes
                /(%[0-9a-f]{2}){4,}/gi, // Heavy URL encoding
                /(\\x[0-9a-f]{2}){3,}/gi, // Hex escapes
                /(&#\d{2,5};){3,}/g, // HTML entities (numeric)
                /(&#x[0-9a-f]{2,4};){3,}/gi, // HTML entities (hex)
            ]
        },
    };

    // ============================================================
    //  MOTOR DE DETECÇÃO
    // ============================================================

    /**
     * Analisa uma string de entrada contra todos os padrões OWASP
     * @param {string} input - Texto a ser analisado
     * @param {string} fieldName - Nome do campo (ex: 'email', 'senha')
     * @returns {{ threats: Array, totalThreats: number, highestSeverity: string, isSafe: boolean }}
     */
    function analyze(input, fieldName = 'input') {
        if (!input || typeof input !== 'string') {
            return { threats: [], totalThreats: 0, highestSeverity: 'none', isSafe: true };
        }

        const threats = [];
        const severityOrder = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
        let highestSeverity = 'none';

        for (const [key, category] of Object.entries(ATTACK_CATEGORIES)) {
            for (const pattern of category.patterns) {
                // Reset lastIndex para regexes com flag 'g'
                pattern.lastIndex = 0;
                const match = pattern.exec(input);

                if (match) {
                    const threat = {
                        id: category.id,
                        name: category.name,
                        owasp: category.owasp,
                        cwe: category.cwe,
                        severity: category.severity,
                        description: category.description,
                        field: fieldName,
                        matchedPattern: match[0].substring(0, 100), // Limita para log
                        timestamp: new Date().toISOString(),
                        input: input.substring(0, 200), // Limita para log
                    };

                    // Evita duplicar mesma categoria
                    if (!threats.some(t => t.id === category.id)) {
                        threats.push(threat);
                    }

                    if (severityOrder[category.severity] > severityOrder[highestSeverity]) {
                        highestSeverity = category.severity;
                    }

                    break; // Pula para próxima categoria após encontrar um match
                }
            }
        }

        return {
            threats,
            totalThreats: threats.length,
            highestSeverity,
            isSafe: threats.length === 0,
        };
    }

    /**
     * Retorna a lista de todas as categorias de ataque disponíveis
     */
    function getCategories() {
        return Object.values(ATTACK_CATEGORIES).map(cat => ({
            id: cat.id,
            name: cat.name,
            owasp: cat.owasp,
            cwe: cat.cwe,
            severity: cat.severity,
            description: cat.description,
            patternCount: cat.patterns.length,
        }));
    }

    /**
     * Retorna o ícone e cor por severidade
     */
    function getSeverityInfo(severity) {
        const map = {
            critical: { icon: 'fa-skull-crossbones', color: '#e74c3c', label: 'CRÍTICO', bg: 'rgba(231,76,60,0.15)' },
            high: { icon: 'fa-exclamation-triangle', color: '#e67e22', label: 'ALTO', bg: 'rgba(230,126,34,0.15)' },
            medium: { icon: 'fa-exclamation-circle', color: '#f1c40f', label: 'MÉDIO', bg: 'rgba(241,196,15,0.15)' },
            low: { icon: 'fa-info-circle', color: '#74b9ff', label: 'BAIXO', bg: 'rgba(116,185,255,0.15)' },
            none: { icon: 'fa-check-circle', color: '#00b894', label: 'SEGURO', bg: 'rgba(0,184,148,0.15)' },
        };
        return map[severity] || map.none;
    }

    // ============================================================
    //  API PÚBLICA
    // ============================================================
    return {
        analyze,
        getCategories,
        getSeverityInfo,
        ATTACK_CATEGORIES,
    };
})();
