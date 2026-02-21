/**
 * ============================================
 *  MÓDULO DE AUTENTICAÇÃO (LOGIN)
 *  Gerencia o formulário, validação em tempo
 *  real e interação com o Sanitizer + OWASP
 * ============================================
 */

(function () {
    'use strict';

    // ---- Elementos do DOM ----
    const form = document.getElementById('loginForm');
    const emailInput = document.getElementById('email');
    const passwordInput = document.getElementById('password');
    const emailGroup = document.getElementById('emailGroup');
    const passwordGroup = document.getElementById('passwordGroup');
    const emailFeedback = document.getElementById('emailFeedback');
    const passwordFeedback = document.getElementById('passwordFeedback');
    const emailSanitizeInfo = document.getElementById('emailSanitizeInfo');
    const passwordSanitizeInfo = document.getElementById('passwordSanitizeInfo');
    const togglePasswordBtn = document.getElementById('togglePassword');
    const btnLogin = document.getElementById('btnLogin');
    const logBadge = document.getElementById('logBadge');

    // ---- Inicialização ----
    init();

    function init() {
        createParticles();
        createToastContainer();
        bindEvents();
        updateLogBadge();

        // Garante que o usuário padrão exista no banco local
        if (typeof Database !== 'undefined') {
            Database.seed().then(() => {
                updateLogBadge();
            });
        }

        Sanitizer.log('Sistema de higienização iniciado', 'info');
        Sanitizer.log('DOMPurify v' + (DOMPurify.version || '3.x') + ' carregado', 'success');
        Sanitizer.log('validator.js carregado', 'success');
        Sanitizer.log('OWASP Detector carregado — ' + OWASPDetector.getCategories().length + ' categorias de ataque monitoradas', 'success');

        if (typeof Database !== 'undefined') {
            Sanitizer.log('Banco de dados local ativo — ' + Database.getUserCount() + ' usuário(s) cadastrado(s)', 'success');
        }

        updateLogBadge();
    }

    // ============================================
    //  LOG BADGE — mostra contagem no botão
    // ============================================
    function updateLogBadge() {
        if (!logBadge) return;
        const stats = Sanitizer.getStats();
        const threats = stats.threats;
        if (threats > 0) {
            logBadge.textContent = threats;
            logBadge.style.display = 'inline-flex';
        } else {
            logBadge.style.display = 'none';
        }
    }

    // Ouve novos logs para atualizar badge
    window.addEventListener('datashield:log', () => updateLogBadge());

    // ============================================
    //  PARTÍCULAS ANIMADAS DE FUNDO
    // ============================================
    function createParticles() {
        const container = document.getElementById('particles');
        if (!container) return;

        const count = window.innerWidth < 768 ? 15 : 30;

        for (let i = 0; i < count; i++) {
            const particle = document.createElement('div');
            particle.className = 'particle';
            particle.style.left = Math.random() * 100 + '%';
            particle.style.animationDelay = Math.random() * 6 + 's';
            particle.style.animationDuration = (4 + Math.random() * 4) + 's';
            particle.style.width = particle.style.height = (2 + Math.random() * 4) + 'px';
            container.appendChild(particle);
        }
    }

    // ============================================
    //  TOAST CONTAINER
    // ============================================
    function createToastContainer() {
        if (document.querySelector('.toast-container')) return;
        const container = document.createElement('div');
        container.className = 'toast-container';
        document.body.appendChild(container);
    }

    function showToast(message, type = 'success') {
        const container = document.querySelector('.toast-container');
        if (!container) return;

        const icons = {
            success: 'fa-check-circle',
            error: 'fa-times-circle',
            warning: 'fa-exclamation-triangle',
        };

        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        toast.innerHTML = `<i class="fas ${icons[type]}"></i> <span>${DOMPurify.sanitize(message)}</span>`;
        container.appendChild(toast);

        setTimeout(() => {
            toast.classList.add('toast-removing');
            toast.addEventListener('animationend', () => toast.remove());
        }, 3500);
    }

    // ============================================
    //  EVENTOS
    // ============================================
    function bindEvents() {
        let emailTimeout;
        emailInput.addEventListener('input', () => {
            clearTimeout(emailTimeout);
            emailTimeout = setTimeout(() => validateEmailField(), 400);
        });

        let passwordTimeout;
        passwordInput.addEventListener('input', () => {
            clearTimeout(passwordTimeout);
            passwordTimeout = setTimeout(() => validatePasswordField(), 400);
        });

        togglePasswordBtn.addEventListener('click', () => {
            const isPassword = passwordInput.type === 'password';
            passwordInput.type = isPassword ? 'text' : 'password';
            togglePasswordBtn.querySelector('i').className =
                isPassword ? 'fas fa-eye-slash' : 'fas fa-eye';
        });

        form.addEventListener('submit', handleSubmit);
    }

    // ============================================
    //  VALIDAÇÃO DE CAMPOS
    // ============================================
    function validateEmailField() {
        const raw = emailInput.value;

        if (!raw) {
            resetFieldState(emailGroup, emailFeedback, emailSanitizeInfo);
            return false;
        }

        const result = Sanitizer.sanitizeEmail(raw);

        if (result.isValid) {
            setFieldState(emailGroup, 'valid', emailFeedback, 'E-mail válido ✓', 'success');
        } else {
            setFieldState(emailGroup, 'invalid', emailFeedback, 'Formato de e-mail inválido', 'error');
        }

        // Mostra alertas OWASP
        if (result.owaspResult && !result.owaspResult.isSafe) {
            emailGroup.classList.add('sanitized');
            emailSanitizeInfo.innerHTML = `<i class="fas fa-skull-crossbones"></i> ${result.owaspResult.totalThreats} ataque(s) detectado(s) — <a href="logs.html" style="color:var(--warning);">Ver logs</a>`;
        } else if (result.changes.length > 0) {
            emailGroup.classList.add('sanitized');
            emailSanitizeInfo.textContent = `🧹 ${result.changes.length} higienização(ões) aplicada(s)`;
        } else {
            emailSanitizeInfo.textContent = '';
        }

        return result.isValid;
    }

    function validatePasswordField() {
        const raw = passwordInput.value;

        if (!raw) {
            resetFieldState(passwordGroup, passwordFeedback, passwordSanitizeInfo);
            return false;
        }

        const result = Sanitizer.sanitizePassword(raw);

        const strengthColors = { Fraca: 'error', Média: '', Forte: 'success' };

        if (result.isValid) {
            const msg = `Senha válida — Força: ${result.strength}`;
            setFieldState(passwordGroup, 'valid', passwordFeedback, msg, strengthColors[result.strength] || 'success');
        } else {
            setFieldState(passwordGroup, 'invalid', passwordFeedback, 'Senha deve ter pelo menos 6 caracteres', 'error');
        }

        if (result.owaspResult && !result.owaspResult.isSafe) {
            passwordGroup.classList.add('sanitized');
            passwordSanitizeInfo.innerHTML = `<i class="fas fa-skull-crossbones"></i> ${result.owaspResult.totalThreats} ataque(s) detectado(s) — <a href="logs.html" style="color:var(--warning);">Ver logs</a>`;
        } else if (result.changes.length > 0) {
            passwordGroup.classList.add('sanitized');
            passwordSanitizeInfo.textContent = `🧹 ${result.changes.length} verificação(ões) realizada(s)`;
        } else {
            passwordSanitizeInfo.textContent = '';
        }

        return result.isValid;
    }

    // ============================================
    //  HELPERS DE ESTADO
    // ============================================
    function setFieldState(group, state, feedbackEl, message, feedbackClass) {
        group.classList.remove('valid', 'invalid', 'sanitized');
        group.classList.add(state);
        feedbackEl.textContent = message;
        feedbackEl.className = `input-feedback ${feedbackClass}`;
    }

    function resetFieldState(group, feedbackEl, sanitizeInfoEl) {
        group.classList.remove('valid', 'invalid', 'sanitized');
        feedbackEl.textContent = '';
        feedbackEl.className = 'input-feedback';
        sanitizeInfoEl.textContent = '';
    }

    // ============================================
    //  ENVIO DO FORMULÁRIO
    // ============================================
    async function handleSubmit(e) {
        e.preventDefault();

        Sanitizer.log('▶ Iniciando processo de higienização no submit...', 'info');

        const emailValid = validateEmailField();
        const passwordValid = validatePasswordField();

        if (!emailValid || !passwordValid) {
            Sanitizer.log('✖ Validação falhou — corrija os campos', 'danger');
            showToast('Corrija os campos destacados', 'error');
            shakeButton();
            return;
        }

        setLoading(true);
        Sanitizer.log('📡 Enviando dados higienizados ao servidor...', 'info');

        await sleep(1500);

        const emailResult = Sanitizer.sanitizeEmail(emailInput.value);

        // Autenticação via banco de dados local
        if (typeof Database !== 'undefined') {
            const authResult = await Database.authenticate(emailResult.sanitized, passwordInput.value);

            if (authResult.success) {
                Sanitizer.log(`✔ Login realizado com sucesso! Bem-vindo, ${authResult.user.name}`, 'success');
                showSuccessSplash(() => showLoginSuccessOverlay(authResult.user));
            } else {
                Sanitizer.log('✖ Credenciais inválidas', 'danger');
                showToast(authResult.message, 'error');
            }
        } else {
            // Fallback: credenciais hardcoded
            const testEmail = 'admin@datashield.com';
            const testPassword = '123456';

            if (emailResult.sanitized === testEmail && passwordInput.value === testPassword) {
                Sanitizer.log('✔ Login realizado com sucesso!', 'success');
                showSuccessSplash(() => showLoginSuccessOverlay({ name: 'Administrador', email: testEmail }));
            } else {
                Sanitizer.log('✖ Credenciais inválidas', 'danger');
                showToast('E-mail ou senha incorretos', 'error');
            }
        }

        setLoading(false);
    }

    function setLoading(loading) {
        const text = btnLogin.querySelector('.btn-text');
        const loader = btnLogin.querySelector('.btn-loader');
        btnLogin.disabled = loading;
        text.style.display = loading ? 'none' : 'inline';
        loader.style.display = loading ? 'inline' : 'none';
    }

    // ============================================
    //  SPLASH ANIMADO "SUCCESS"
    // ============================================
    function showSuccessSplash(callback) {
        const splash = document.createElement('div');
        splash.className = 'success-splash';
        splash.innerHTML = `
            <div class="splash-glow"></div>
            <div class="splash-ring"></div>
            <div class="splash-ring splash-ring-2"></div>
            <div class="splash-content">
                <div class="splash-icon"><i class="fas fa-check"></i></div>
                <div class="splash-text">SUCCESS</div>
                <div class="splash-particles">
                    ${Array.from({ length: 12 }, (_, i) => `<span class="splash-particle" style="--i:${i}"></span>`).join('')}
                </div>
            </div>
        `;
        document.body.appendChild(splash);

        // Após a animação, remove o splash e chama o callback (overlay)
        setTimeout(() => {
            splash.classList.add('splash-exit');
            setTimeout(() => {
                splash.remove();
                if (callback) callback();
            }, 500);
        }, 2000);
    }

    // ============================================
    //  OVERLAY DE SUCESSO DO LOGIN
    // ============================================
    function showLoginSuccessOverlay(user) {
        const overlay = document.createElement('div');
        overlay.className = 'login-success-overlay';
        overlay.innerHTML = `
            <div class="login-success-card">
                <div class="success-checkmark">
                    <div class="check-icon">
                        <span class="icon-line line-tip"></span>
                        <span class="icon-line line-long"></span>
                        <div class="icon-circle"></div>
                        <div class="icon-fix"></div>
                    </div>
                </div>
                <h3>Login realizado!</h3>
                <p>Bem-vindo de volta, <strong>${DOMPurify.sanitize(user.name)}</strong>!</p>
                <div class="user-info-badge">
                    <i class="fas fa-envelope"></i> ${DOMPurify.sanitize(user.email)}
                </div>
                <div class="success-actions">
                  
                    <button class="btn-success-action btn-secondary-action" onclick="this.closest('.login-success-overlay').remove()">
                        <i class="fas fa-times"></i> Fechar
                    </button>
                </div>
            </div>
        `;
        document.body.appendChild(overlay);
    }

    function shakeButton() {
        btnLogin.style.animation = 'shake 0.5s ease';
        btnLogin.addEventListener('animationend', () => {
            btnLogin.style.animation = '';
        }, { once: true });
    }

    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    // Adiciona keyframe de shake dinamicamente
    const style = document.createElement('style');
    style.textContent = `
    @keyframes shake {
      0%, 100% { transform: translateX(0); }
      20% { transform: translateX(-8px); }
      40% { transform: translateX(8px); }
      60% { transform: translateX(-4px); }
      80% { transform: translateX(4px); }
    }
  `;
    document.head.appendChild(style);
})();
