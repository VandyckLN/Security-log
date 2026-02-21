/**
 * ============================================
 *  MÓDULO DE CADASTRO / REGISTRO
 *  Gerencia o formulário de registro com
 *  higienização + OWASP + banco local
 * ============================================
 */

(function () {
    'use strict';

    // ---- Elementos do DOM ----
    const form = document.getElementById('registerForm');
    const nameInput = document.getElementById('name');
    const emailInput = document.getElementById('email');
    const passwordInput = document.getElementById('password');
    const confirmPasswordInput = document.getElementById('confirmPassword');

    const nameGroup = document.getElementById('nameGroup');
    const emailGroup = document.getElementById('emailGroup');
    const passwordGroup = document.getElementById('passwordGroup');
    const confirmPasswordGroup = document.getElementById('confirmPasswordGroup');

    const nameFeedback = document.getElementById('nameFeedback');
    const emailFeedback = document.getElementById('emailFeedback');
    const passwordFeedback = document.getElementById('passwordFeedback');
    const confirmPasswordFeedback = document.getElementById('confirmPasswordFeedback');

    const nameSanitizeInfo = document.getElementById('nameSanitizeInfo');
    const emailSanitizeInfo = document.getElementById('emailSanitizeInfo');
    const passwordSanitizeInfo = document.getElementById('passwordSanitizeInfo');

    const togglePasswordBtn = document.getElementById('togglePassword');
    const toggleConfirmPasswordBtn = document.getElementById('toggleConfirmPassword');
    const btnRegister = document.getElementById('btnRegister');
    const logBadge = document.getElementById('logBadge');

    const passwordStrengthEl = document.getElementById('passwordStrength');
    const strengthFill = document.getElementById('strengthFill');
    const strengthLabel = document.getElementById('strengthLabel');

    // ---- Inicialização ----
    init();

    function init() {
        createParticles();
        createToastContainer();
        bindEvents();
        updateLogBadge();

        Sanitizer.log('📝 Página de cadastro carregada', 'info');
        Sanitizer.log('OWASP Detector monitorando campos de registro', 'info');
        updateLogBadge();
    }

    // ============================================
    //  LOG BADGE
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

    window.addEventListener('datashield:log', () => updateLogBadge());

    // ============================================
    //  PARTÍCULAS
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
    //  TOAST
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
        let nameTimeout, emailTimeout, passwordTimeout, confirmTimeout;

        nameInput.addEventListener('input', () => {
            clearTimeout(nameTimeout);
            nameTimeout = setTimeout(() => validateNameField(), 400);
        });

        emailInput.addEventListener('input', () => {
            clearTimeout(emailTimeout);
            emailTimeout = setTimeout(() => validateEmailField(), 400);
        });

        passwordInput.addEventListener('input', () => {
            clearTimeout(passwordTimeout);
            passwordTimeout = setTimeout(() => {
                validatePasswordField();
                // Revalida confirmação se já digitou
                if (confirmPasswordInput.value) validateConfirmPasswordField();
            }, 400);
        });

        confirmPasswordInput.addEventListener('input', () => {
            clearTimeout(confirmTimeout);
            confirmTimeout = setTimeout(() => validateConfirmPasswordField(), 400);
        });

        togglePasswordBtn.addEventListener('click', () => {
            const isPassword = passwordInput.type === 'password';
            passwordInput.type = isPassword ? 'text' : 'password';
            togglePasswordBtn.querySelector('i').className =
                isPassword ? 'fas fa-eye-slash' : 'fas fa-eye';
        });

        toggleConfirmPasswordBtn.addEventListener('click', () => {
            const isPassword = confirmPasswordInput.type === 'password';
            confirmPasswordInput.type = isPassword ? 'text' : 'password';
            toggleConfirmPasswordBtn.querySelector('i').className =
                isPassword ? 'fas fa-eye-slash' : 'fas fa-eye';
        });

        form.addEventListener('submit', handleSubmit);
    }

    // ============================================
    //  VALIDAÇÃO DE CAMPOS
    // ============================================

    function validateNameField() {
        const raw = nameInput.value;

        if (!raw) {
            resetFieldState(nameGroup, nameFeedback, nameSanitizeInfo);
            return false;
        }

        // Análise OWASP
        const owaspResult = Sanitizer.analyzeThreats(raw, 'nome');

        // Sanitiza
        const sanitized = Sanitizer.sanitizeText(raw);
        const changes = [];

        if (sanitized !== raw.trim()) {
            changes.push('Caracteres potencialmente perigosos removidos');
        }

        // Regras de nome
        const trimmed = raw.trim();
        if (trimmed.length < 3) {
            setFieldState(nameGroup, 'invalid', nameFeedback, 'Nome deve ter pelo menos 3 caracteres', 'error');
            Sanitizer.log(`📝 Nome: muito curto (${trimmed.length} chars)`, 'warning');
            return false;
        }

        if (!/^[a-zA-ZÀ-ÿ\s]+$/.test(trimmed)) {
            setFieldState(nameGroup, 'invalid', nameFeedback, 'Nome deve conter apenas letras e espaços', 'error');
            Sanitizer.log('📝 Nome: caracteres inválidos detectados', 'warning');
        } else {
            setFieldState(nameGroup, 'valid', nameFeedback, 'Nome válido ✓', 'success');
            Sanitizer.log(`📝 Nome: "${trimmed}" — entrada válida`, 'success');
        }

        // Mostra alertas OWASP
        if (owaspResult && !owaspResult.isSafe) {
            nameGroup.classList.add('sanitized');
            nameSanitizeInfo.innerHTML = `<i class="fas fa-skull-crossbones"></i> ${owaspResult.totalThreats} ataque(s) detectado(s) — <a href="logs.html" style="color:var(--warning);">Ver logs</a>`;
        } else if (changes.length > 0) {
            nameGroup.classList.add('sanitized');
            nameSanitizeInfo.textContent = `🧹 ${changes.length} higienização(ões) aplicada(s)`;
        } else {
            nameSanitizeInfo.textContent = '';
        }

        return /^[a-zA-ZÀ-ÿ\s]+$/.test(trimmed) && trimmed.length >= 3;
    }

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
            passwordStrengthEl.classList.remove('visible');
            return false;
        }

        const result = Sanitizer.sanitizePassword(raw);

        // Atualiza barra de força
        updateStrengthBar(result.strength);

        if (result.isValid) {
            const msg = `Senha válida — Força: ${result.strength}`;
            const cls = result.strength === 'Fraca' ? 'error' : result.strength === 'Média' ? 'warning' : 'success';
            setFieldState(passwordGroup, 'valid', passwordFeedback, msg, cls);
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

    function validateConfirmPasswordField() {
        const raw = confirmPasswordInput.value;

        if (!raw) {
            resetFieldState(confirmPasswordGroup, confirmPasswordFeedback, null);
            return false;
        }

        if (raw !== passwordInput.value) {
            setFieldState(confirmPasswordGroup, 'invalid', confirmPasswordFeedback, 'As senhas não conferem', 'error');
            Sanitizer.log('🔒 Confirmação de senha: não confere com a senha', 'warning');
            return false;
        }

        setFieldState(confirmPasswordGroup, 'valid', confirmPasswordFeedback, 'Senhas conferem ✓', 'success');
        return true;
    }

    // ============================================
    //  BARRA DE FORÇA DA SENHA
    // ============================================
    function updateStrengthBar(strength) {
        passwordStrengthEl.classList.add('visible');

        const map = {
            'Fraca': { cls: 'weak', label: 'Fraca' },
            'Média': { cls: 'medium', label: 'Média' },
            'Forte': { cls: 'strong', label: 'Forte' },
        };

        const info = map[strength] || map['Fraca'];

        strengthFill.className = `strength-fill ${info.cls}`;
        strengthLabel.className = `strength-label ${info.cls}`;
        strengthLabel.textContent = info.label;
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
        if (sanitizeInfoEl) sanitizeInfoEl.textContent = '';
    }

    // ============================================
    //  ENVIO DO FORMULÁRIO
    // ============================================
    async function handleSubmit(e) {
        e.preventDefault();

        Sanitizer.log('▶ Iniciando higienização do formulário de cadastro...', 'info');

        const nameValid = validateNameField();
        const emailValid = validateEmailField();
        const passwordValid = validatePasswordField();
        const confirmValid = validateConfirmPasswordField();

        if (!nameValid || !emailValid || !passwordValid || !confirmValid) {
            Sanitizer.log('✖ Validação do cadastro falhou — corrija os campos', 'danger');
            showToast('Corrija os campos destacados', 'error');
            shakeButton();
            return;
        }

        setLoading(true);
        Sanitizer.log('📡 Processando cadastro...', 'info');

        // Sanitiza dados finais
        const name = nameInput.value.trim();
        const emailResult = Sanitizer.sanitizeEmail(emailInput.value);
        const password = passwordInput.value;

        // Log detalhado da higienização do cadastro
        Sanitizer.log('━━━ LOG DE HIGIENIZAÇÃO DO CADASTRO ━━━', 'info');
        Sanitizer.log(`📝 Nome (original): "${nameInput.value}"`, 'info');
        Sanitizer.log(`📝 Nome (sanitizado): "${Sanitizer.sanitizeText(name)}"`, 'info');
        Sanitizer.log(`📧 E-mail (original): "${emailInput.value}"`, 'info');
        Sanitizer.log(`📧 E-mail (sanitizado): "${emailResult.sanitized}"`, 'info');
        Sanitizer.log(`🔒 Senha: ${password.length} caracteres | Força: ${Sanitizer.evaluatePasswordStrength(password)}`, 'info');

        if (emailResult.changes.length > 0) {
            emailResult.changes.forEach(c => {
                Sanitizer.log(`   ↳ E-mail: ${c}`, 'warning');
            });
        }

        // Tenta criar no banco local
        const result = await Database.createUser({
            name: name,
            email: emailResult.sanitized,
            password: password,
        });

        await sleep(1000);

        if (result.success) {
            Sanitizer.log(`✔ ${result.message} — ${result.user.email}`, 'success');
            Sanitizer.log(`👥 Total de usuários no banco: ${Database.getUserCount()}`, 'info');
            Sanitizer.log('━━━ FIM DO LOG DE CADASTRO ━━━', 'info');
            showToast(result.message, 'success');
            showSuccessOverlay(result.user);
        } else {
            Sanitizer.log(`✖ Falha no cadastro: ${result.message}`, 'danger');
            Sanitizer.log('━━━ FIM DO LOG DE CADASTRO ━━━', 'info');
            showToast(result.message, 'error');
        }

        setLoading(false);
    }

    // ============================================
    //  OVERLAY DE SUCESSO
    // ============================================
    function showSuccessOverlay(user) {
        const overlay = document.createElement('div');
        overlay.className = 'register-success-overlay';
        overlay.innerHTML = `
            <div class="register-success-card">
                <div class="success-checkmark">
                    <div class="check-icon">
                        <span class="icon-line line-tip"></span>
                        <span class="icon-line line-long"></span>
                        <div class="icon-circle"></div>
                        <div class="icon-fix"></div>
                    </div>
                </div>
                <h3>Conta criada com sucesso!</h3>
                <p>Bem-vindo, <strong>${DOMPurify.sanitize(user.name)}</strong>!<br>
                Sua conta foi registrada. Agora faça login para acessar a plataforma.</p>
                <a href="index.html" class="btn-go-login">
                    <i class="fas fa-sign-in-alt"></i> Ir para o Login
                </a>
            </div>
        `;
        document.body.appendChild(overlay);
    }

    // ============================================
    //  HELPERS
    // ============================================
    function setLoading(loading) {
        const text = btnRegister.querySelector('.btn-text');
        const loader = btnRegister.querySelector('.btn-loader');
        btnRegister.disabled = loading;
        text.style.display = loading ? 'none' : 'inline';
        loader.style.display = loading ? 'inline' : 'none';
    }

    function shakeButton() {
        btnRegister.style.animation = 'shake 0.5s ease';
        btnRegister.addEventListener('animationend', () => {
            btnRegister.style.animation = '';
        }, { once: true });
    }

    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    // Shake keyframe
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
