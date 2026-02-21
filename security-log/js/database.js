/**
 * ============================================
 *  MÓDULO DE BANCO DE DADOS LOCAL
 *  Armazena contas de usuários no localStorage
 *  com senhas hasheadas (SHA-256)
 * ============================================
 */

const Database = (() => {
    'use strict';

    const DB_KEY = 'datashield_users';

    // ============================================
    //  HASH DE SENHA (SHA-256 via Web Crypto API)
    // ============================================

    async function hashPassword(password) {
        const encoder = new TextEncoder();
        const data = encoder.encode(password + '_datashield_salt_2024');
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }

    // ============================================
    //  CRUD DE USUÁRIOS
    // ============================================

    function getUsers() {
        try {
            return JSON.parse(localStorage.getItem(DB_KEY)) || [];
        } catch {
            return [];
        }
    }

    function saveUsers(users) {
        localStorage.setItem(DB_KEY, JSON.stringify(users));
    }

    /**
     * Registra um novo usuário
     * @param {object} userData - { name, email, password }
     * @returns {Promise<{success: boolean, message: string, user?: object}>}
     */
    async function createUser(userData) {
        const users = getUsers();

        // Verifica se o e-mail já existe
        const exists = users.find(u => u.email === userData.email.toLowerCase().trim());
        if (exists) {
            return {
                success: false,
                message: 'Este e-mail já está cadastrado.',
            };
        }

        const hashedPassword = await hashPassword(userData.password);

        const newUser = {
            id: generateId(),
            name: DOMPurify.sanitize(userData.name.trim(), { ALLOWED_TAGS: [] }),
            email: userData.email.toLowerCase().trim(),
            passwordHash: hashedPassword,
            createdAt: new Date().toISOString(),
            lastLogin: null,
            loginCount: 0,
        };

        users.push(newUser);
        saveUsers(users);

        // Log no Sanitizer
        if (typeof Sanitizer !== 'undefined') {
            Sanitizer.log(`👤 Novo usuário cadastrado: ${newUser.email}`, 'success');
        }

        // Retorna sem a hash
        const { passwordHash, ...safeUser } = newUser;
        return {
            success: true,
            message: 'Conta criada com sucesso!',
            user: safeUser,
        };
    }

    /**
     * Autentica um usuário
     * @param {string} email
     * @param {string} password
     * @returns {Promise<{success: boolean, message: string, user?: object}>}
     */
    async function authenticate(email, password) {
        const users = getUsers();
        const user = users.find(u => u.email === email.toLowerCase().trim());

        if (!user) {
            return {
                success: false,
                message: 'E-mail ou senha incorretos.',
            };
        }

        const hashedPassword = await hashPassword(password);

        if (user.passwordHash !== hashedPassword) {
            return {
                success: false,
                message: 'E-mail ou senha incorretos.',
            };
        }

        // Atualiza último login
        user.lastLogin = new Date().toISOString();
        user.loginCount = (user.loginCount || 0) + 1;
        saveUsers(users);

        if (typeof Sanitizer !== 'undefined') {
            Sanitizer.log(`🔓 Login bem-sucedido: ${user.email} (${user.loginCount}º acesso)`, 'success');
        }

        const { passwordHash, ...safeUser } = user;
        return {
            success: true,
            message: 'Login realizado com sucesso!',
            user: safeUser,
        };
    }

    /**
     * Verifica se existe algum usuário cadastrado
     */
    function hasUsers() {
        return getUsers().length > 0;
    }

    /**
     * Retorna contagem de usuários
     */
    function getUserCount() {
        return getUsers().length;
    }

    /**
     * Retorna lista de usuários (sem senhas)
     */
    function listUsers() {
        return getUsers().map(({ passwordHash, ...u }) => u);
    }

    /**
     * Remove um usuário por ID
     */
    function deleteUser(id) {
        const users = getUsers();
        const filtered = users.filter(u => u.id !== id);
        if (filtered.length === users.length) return false;
        saveUsers(filtered);
        return true;
    }

    /**
     * Limpa todo o banco de dados
     */
    function clearDatabase() {
        localStorage.removeItem(DB_KEY);
        if (typeof Sanitizer !== 'undefined') {
            Sanitizer.log('🗑️ Banco de dados local limpo', 'warning');
        }
    }

    function generateId() {
        return 'usr_' + Date.now().toString(36) + Math.random().toString(36).substring(2, 8);
    }

    // ============================================
    //  SEED — Cria usuário padrão se não houver
    // ============================================
    async function seed() {
        if (!hasUsers()) {
            await createUser({
                name: 'Administrador',
                email: 'admin@datashield.com',
                password: '123456',
            });
            if (typeof Sanitizer !== 'undefined') {
                Sanitizer.log('🌱 Usuário padrão criado (admin@datashield.com / 123456)', 'info');
            }
        }
    }

    // ============================================
    //  API PÚBLICA
    // ============================================
    return {
        hashPassword,
        createUser,
        authenticate,
        hasUsers,
        getUserCount,
        listUsers,
        deleteUser,
        clearDatabase,
        seed,
    };
})();
