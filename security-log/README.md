# 🛡️ Data Shield — Higienização e Sanitização de Dados

> Projeto educacional de **segurança de entrada de dados** em aplicações web, implementando validação, sanitização e detecção de ataques seguindo as diretrizes da **OWASP (Open Web Application Security Project)**.

---

## 📋 Índice

- [Sobre o Projeto](#-sobre-o-projeto)
- [Tecnologias Utilizadas](#-tecnologias-utilizadas)
- [Estrutura do Projeto](#-estrutura-do-projeto)
- [Como Executar](#-como-executar)
- [Módulos do Sistema](#-módulos-do-sistema)
  - [Sanitizer — Higienização de Dados](#1-sanitizer--higienização-de-dados)
  - [OWASP Detector — Detecção de Ataques](#2-owasp-detector--detecção-de-ataques)
  - [Database — Banco de Dados Local](#3-database--banco-de-dados-local)
  - [Auth — Autenticação](#4-auth--autenticação)
  - [Register — Cadastro de Usuários](#5-register--cadastro-de-usuários)
  - [Logs — Painel de Monitoramento](#6-logs--painel-de-monitoramento)
- [Fluxo de Segurança](#-fluxo-de-segurança)
- [Categorias de Ataques Detectados (OWASP)](#-categorias-de-ataques-detectados-owasp)
- [Boas Práticas Implementadas](#-boas-práticas-implementadas)
- [Exemplos de Payloads Detectados](#-exemplos-de-payloads-detectados)
- [Credenciais de Teste](#-credenciais-de-teste)
- [Referências](#-referências)

---

## 🎯 Sobre o Projeto

O **Data Shield** é uma plataforma de estudo que demonstra na prática como proteger formulários web contra entradas maliciosas. O sistema aplica **três camadas de defesa** em cada campo de entrada:

1. **Validação** — Verifica se o dado está no formato esperado
2. **Sanitização** — Remove ou neutraliza conteúdo perigoso
3. **Detecção de Ataques** — Identifica padrões de ataque conhecidos (OWASP Top 10)

Tudo é registrado em um **painel de logs em tempo real**, permitindo acompanhar cada etapa do processo de higienização.

---

## 🛠 Tecnologias Utilizadas

| Tecnologia                | Versão  | Função                                                  |
| ------------------------- | ------- | ------------------------------------------------------- |
| **DOMPurify**             | 3.0.8   | Sanitização de HTML — prevenção de XSS                  |
| **validator.js**          | 13.11.0 | Validação e normalização de strings (e-mails, escaping) |
| **Web Crypto API**        | Nativa  | Hash SHA-256 para senhas                                |
| **localStorage**          | Nativa  | Persistência de logs e banco de dados de usuários       |
| **Font Awesome**          | 6.5.1   | Ícones da interface                                     |
| **Google Fonts (Inter)**  | —       | Tipografia                                              |
| **CSS Custom Properties** | —       | Sistema de design/temas                                 |

> **Sem frameworks.** Todo o código é JavaScript vanilla para fins didáticos.

---

## 📁 Estrutura do Projeto

```
Higienização de dados/
├── index.html              # Página de login
├── register.html           # Página de cadastro
├── logs.html               # Painel de logs de segurança
├── README.md               # Este arquivo
├── css/
│   ├── style.css           # Estilos principais (login, componentes, animações)
│   ├── register.css        # Estilos do cadastro (barra de força, overlay)
│   └── logs.css            # Estilos do painel de logs (tabela, filtros, modal)
└── js/
    ├── owasp-detector.js   # Motor de detecção de ataques OWASP
    ├── sanitizer.js        # Módulo de higienização + logs persistentes
    ├── database.js         # Banco de dados local (localStorage + SHA-256)
    ├── auth.js             # Lógica de autenticação (login)
    ├── register.js         # Lógica de cadastro de conta
    └── logs.js             # Lógica do painel de logs (filtros, exportação)
```

---

## 🚀 Como Executar

1. Clone ou baixe o projeto
2. Abra o arquivo `index.html` diretamente no navegador **ou** use um servidor local:

   ```bash
   # Com a extensão Live Server do VS Code:
   # Clique com botão direito no index.html → "Open with Live Server"

   # Ou com Python:
   python -m http.server 5500

   # Ou com Node.js:
   npx serve .
   ```

3. Acesse `http://localhost:5500` no navegador

> ⚠️ **Importante:** A Web Crypto API (usada para hash de senhas) requer contexto seguro (`https://` ou `localhost`). Abrir o arquivo diretamente (`file://`) pode causar erros em alguns navegadores.

---

## 🧩 Módulos do Sistema

### 1. Sanitizer — Higienização de Dados

**Arquivo:** `js/sanitizer.js`

Módulo central responsável por sanitizar todas as entradas do sistema. Cada campo passa por múltiplas etapas:

#### Sanitização de E-mail (`sanitizeEmail`)

```
Entrada bruta → Análise OWASP → Trim → Lowercase → DOMPurify → Normalização → Escape
```

| Etapa             | O que faz                                                                | Ataque prevenido           |
| ----------------- | ------------------------------------------------------------------------ | -------------------------- |
| **Análise OWASP** | Escaneia contra 15+ categorias de ataque                                 | SQL Injection, XSS, etc.   |
| **Trim**          | Remove espaços das extremidades                                          | Bypass por espaço          |
| **Lowercase**     | Converte para minúsculas                                                 | Inconsistência de dados    |
| **DOMPurify**     | Remove tags HTML/scripts                                                 | XSS (Cross-Site Scripting) |
| **Normalização**  | `validator.normalizeEmail()` — remove dots desnecessários em Gmail, etc. | Contas duplicadas          |
| **Escape**        | `validator.escape()` — converte `<>'"&` em entidades HTML                | XSS persistente            |

#### Sanitização de Senha (`sanitizePassword`)

```
Entrada bruta → Análise OWASP → DOMPurify → Validação de comprimento → Avaliação de força
```

| Critério de Força           | Pontos |
| --------------------------- | ------ |
| ≥ 8 caracteres              | +1     |
| ≥ 12 caracteres             | +1     |
| Maiúsculas + minúsculas     | +1     |
| Contém dígitos              | +1     |
| Contém caracteres especiais | +1     |

- **0-2 pontos:** Fraca 🔴
- **3 pontos:** Média 🟡
- **4-5 pontos:** Forte 🟢

#### Sanitização de Texto Genérico (`sanitizeText`)

```
Entrada bruta → Trim → DOMPurify (ALLOWED_TAGS: []) → validator.escape()
```

#### Sistema de Logs Persistentes

- Armazenamento: `localStorage` (chave `datashield_logs`)
- Capacidade: **500 entradas** (FIFO — remove os mais antigos)
- Evento customizado: `datashield:log` — notifica todas as páginas em tempo real
- Tipos: `info`, `success`, `warning`, `danger`, `critical`

---

### 2. OWASP Detector — Detecção de Ataques

**Arquivo:** `js/owasp-detector.js`

Motor de detecção baseado em **regex patterns** que analisa entradas contra **15 categorias de ataque** mapeadas para o OWASP Top 10 e CWE.

#### Como funciona

```
Input → Para cada categoria de ataque:
          Para cada padrão regex:
            Testa input contra padrão
            Se match → registra ameaça (categoria, severidade, CWE, padrão encontrado)
            → Pula para próxima categoria (evita duplicatas)
       → Retorna { threats[], totalThreats, highestSeverity, isSafe }
```

#### Níveis de Severidade

| Severidade     | Cor      | Exemplos                                                                          |
| -------------- | -------- | --------------------------------------------------------------------------------- |
| 🔴 **CRÍTICO** | Vermelho | SQL Injection, Command Injection, XXE, SSTI, Deserialization                      |
| 🟠 **ALTO**    | Laranja  | XSS, LDAP Injection, XPath Injection, Path Traversal, Prototype Pollution         |
| 🟡 **MÉDIO**   | Amarelo  | CSRF Indicators, Log Injection, Header Injection, Open Redirect, Encoding Attacks |

---

### 3. Database — Banco de Dados Local

**Arquivo:** `js/database.js`

Simula um banco de dados usando `localStorage` com segurança de senha via **SHA-256**.

#### Segurança implementada:

- **Hash SHA-256** via Web Crypto API (nativa do navegador)
- **Salt fixo** (`_datashield_salt_2024`) adicionado antes do hash
- **Senhas nunca armazenadas em texto plano**
- **Dados sensíveis removidos** das respostas (spread operator para excluir `passwordHash`)
- **Sanitização do nome** com DOMPurify antes de salvar
- **Verificação de e-mail duplicado** no cadastro

#### API:

| Método                                | Descrição                       |
| ------------------------------------- | ------------------------------- |
| `createUser({name, email, password})` | Registra novo usuário com hash  |
| `authenticate(email, password)`       | Valida credenciais contra hash  |
| `listUsers()`                         | Lista usuários (sem senhas)     |
| `deleteUser(id)`                      | Remove por ID                   |
| `seed()`                              | Cria usuário padrão se DB vazio |

---

### 4. Auth — Autenticação

**Arquivo:** `js/auth.js`

Gerencia o formulário de login com:

- **Validação em tempo real** (debounce de 400ms)
- **Feedback visual** por campo (válido ✅, inválido ❌, sanitizado ⚠️)
- **Análise OWASP** em cada campo ao digitar
- **Splash animado "SUCCESS"** — banner verde translúcido centralizado
- **Overlay de sucesso** — card animado com checkmark, nome do usuário e ações
- **Toast notifications** — avisos flutuantes de sucesso/erro
- **Loading state** — spinner no botão durante autenticação
- **Animação shake** — botão treme se validação falhar

---

### 5. Register — Cadastro de Usuários

**Arquivo:** `js/register.js`

Formulário de criação de conta com 4 campos sanitizados:

| Campo               | Validações                            | Sanitização                   |
| ------------------- | ------------------------------------- | ----------------------------- |
| **Nome**            | Mín. 3 chars, apenas letras e espaços | OWASP scan, `sanitizeText()`  |
| **E-mail**          | Formato válido (validator.js)         | OWASP scan, `sanitizeEmail()` |
| **Senha**           | Mín. 6 chars, avaliação de força      | OWASP scan, DOMPurify         |
| **Confirmar Senha** | Deve ser idêntica à senha             | Comparação direta             |

**Log detalhado do cadastro:**

```
━━━ LOG DE HIGIENIZAÇÃO DO CADASTRO ━━━
📝 Nome (original): "João Silva"
📝 Nome (sanitizado): "João Silva"
📧 E-mail (original): "joao@email.com"
📧 E-mail (sanitizado): "joao@email.com"
🔒 Senha: 10 caracteres | Força: Média
✔ Conta criada com sucesso! — joao@email.com
👥 Total de usuários no banco: 2
━━━ FIM DO LOG DE CADASTRO ━━━
```

---

### 6. Logs — Painel de Monitoramento

**Arquivo:** `js/logs.js` | **Página:** `logs.html`

Dashboard completo para acompanhar toda a atividade de segurança:

- **Estatísticas em tempo real** — Total de eventos, ameaças, críticos, sanitizações
- **Referência OWASP** — Grid com as 15 categorias de ataque monitoradas
- **Tabela de logs** — Timestamp, tipo, severidade, mensagem, dados de ameaça
- **Filtros por severidade** — Chips: Todos, Crítico, Perigo, Alerta, Sucesso, Info
- **Busca textual** — Pesquisa em tempo real por mensagem
- **Exportação** — Download dos logs em JSON
- **Limpeza** — Botão para limpar todos os logs
- **Simulação de ataques** — 15 payloads de teste para demonstração
- **Modal de detalhes** — Clique em um log para ver todos os dados da ameaça

---

## 🔄 Fluxo de Segurança

### Login

```
┌─────────────────────────────────────────────────────────┐
│  Usuário digita e-mail e senha                          │
│                    ↓                                     │
│  Validação em tempo real (debounce 400ms)               │
│  ├─ sanitizeEmail() → trim + lowercase + DOMPurify      │
│  ├─ sanitizePassword() → DOMPurify + força              │
│  └─ analyzeThreats() → OWASP scan (15 categorias)      │
│                    ↓                                     │
│  Se ameaça detectada → Log registrado + alerta visual   │
│                    ↓                                     │
│  Submit do formulário                                    │
│  ├─ Re-valida todos os campos                           │
│  ├─ Sanitiza dados finais                               │
│  └─ Database.authenticate(email, passwordHash)          │
│       ├─ Hash SHA-256 da senha                           │
│       ├─ Compara com hash armazenado                     │
│       ├─ ✅ Sucesso → Splash SUCCESS + Overlay animado  │
│       └─ ❌ Falha → Toast de erro                       │
│                    ↓                                     │
│  Tudo registrado no Painel de Logs                       │
└─────────────────────────────────────────────────────────┘
```

### Cadastro

```
┌─────────────────────────────────────────────────────────┐
│  Usuário preenche: nome, e-mail, senha, confirmação     │
│                    ↓                                     │
│  Validação em tempo real por campo                      │
│  ├─ Nome: min 3 chars, só letras, OWASP scan           │
│  ├─ E-mail: formato válido, OWASP scan                 │
│  ├─ Senha: min 6 chars, força, OWASP scan              │
│  └─ Confirmação: deve coincidir                         │
│                    ↓                                     │
│  Submit → Sanitização final de todos os campos          │
│                    ↓                                     │
│  Database.createUser()                                   │
│  ├─ Verifica e-mail duplicado                           │
│  ├─ Hash SHA-256 da senha (com salt)                     │
│  ├─ Sanitiza nome com DOMPurify                         │
│  └─ Salva no localStorage                               │
│                    ↓                                     │
│  Log detalhado (original vs sanitizado)                 │
│  ├─ ✅ Sucesso → Overlay com checkmark animado          │
│  └─ ❌ Erro → Toast (ex: "e-mail já cadastrado")        │
└─────────────────────────────────────────────────────────┘
```

---

## 🚨 Categorias de Ataques Detectados (OWASP)

O sistema monitora **15 categorias** de ataques, alinhadas ao OWASP Top 10:

| #   | Categoria                                 | OWASP ID | CWE      | Severidade | Patterns   |
| --- | ----------------------------------------- | -------- | -------- | ---------- | ---------- |
| 1   | **SQL Injection**                         | A03:2021 | CWE-89   | 🔴 Crítico | 19 padrões |
| 2   | **NoSQL Injection**                       | A03:2021 | CWE-943  | 🔴 Crítico | 4 padrões  |
| 3   | **Cross-Site Scripting (XSS)**            | A03:2021 | CWE-79   | 🟠 Alto    | 24 padrões |
| 4   | **OS Command Injection**                  | A03:2021 | CWE-78   | 🔴 Crítico | 10 padrões |
| 5   | **LDAP Injection**                        | A03:2021 | CWE-90   | 🟠 Alto    | 6 padrões  |
| 6   | **XPath Injection**                       | A03:2021 | CWE-643  | 🟠 Alto    | 5 padrões  |
| 7   | **SSTI (Server-Side Template Injection)** | A03:2021 | CWE-1336 | 🔴 Crítico | 7 padrões  |
| 8   | **CSRF Indicators**                       | A07:2021 | CWE-352  | 🟡 Médio   | 2 padrões  |
| 9   | **Insecure Deserialization**              | A08:2021 | CWE-502  | 🔴 Crítico | 4 padrões  |
| 10  | **Path Traversal**                        | A01:2021 | CWE-22   | 🟠 Alto    | 7 padrões  |
| 11  | **Log / CRLF Injection**                  | A03:2021 | CWE-117  | 🟡 Médio   | 3 padrões  |
| 12  | **XML External Entity (XXE)**             | A05:2021 | CWE-611  | 🔴 Crítico | 6 padrões  |
| 13  | **HTTP Header Injection**                 | A03:2021 | CWE-113  | 🟡 Médio   | 3 padrões  |
| 14  | **Prototype Pollution**                   | A03:2021 | CWE-1321 | 🟠 Alto    | 5 padrões  |
| 15  | **Open Redirect**                         | A01:2021 | CWE-601  | 🟡 Médio   | 5 padrões  |
| 16  | **Encoding / Unicode Attack**             | A03:2021 | CWE-838  | 🟡 Médio   | 6 padrões  |

**Total: 116+ padrões regex** monitorados em tempo real.

---

## ✅ Boas Práticas Implementadas

### Validação de Entrada

- ✅ Validação **tanto no client-side** (demonstração) — em produção, sempre validar no server-side também
- ✅ **Whitelist** para campos de nome (apenas letras e espaços)
- ✅ **Formato de e-mail** validado via `validator.isEmail()`
- ✅ **Comprimento mínimo** de senha (6 caracteres)
- ✅ **Avaliação de força** de senha (complexidade)
- ✅ **Confirmação de senha** obrigatória no cadastro
- ✅ **Feedback em tempo real** para o usuário

### Sanitização de Dados

- ✅ **DOMPurify** remove todo HTML/script (política de `ALLOWED_TAGS: []`)
- ✅ **validator.escape()** converte caracteres especiais em entidades HTML
- ✅ **Normalização de e-mail** (remove dots em Gmail, converte aliases)
- ✅ **Trim** em todas as entradas
- ✅ **Lowercase** para e-mails (consistência)

### Prevenção de Ataques (OWASP Top 10)

- ✅ **A01:2021 — Broken Access Control:** Detecção de Path Traversal e Open Redirect
- ✅ **A03:2021 — Injection:** Detecção de SQL, NoSQL, Command, LDAP, XPath, SSTI, Header, Log, Prototype Pollution
- ✅ **A05:2021 — Security Misconfiguration:** Detecção de XXE
- ✅ **A07:2021 — Identification and Authentication Failures:** Hash SHA-256 com salt, não armazena senhas em texto plano
- ✅ **A08:2021 — Software and Data Integrity Failures:** Detecção de Insecure Deserialization

### Armazenamento Seguro

- ✅ Senhas **nunca em texto plano** — sempre SHA-256
- ✅ **Salt** adicionado ao hash (previne rainbow tables)
- ✅ Dados sensíveis (`passwordHash`) **removidos das respostas** da API
- ✅ **Logs limitados** a 500 entradas (previne storage overflow)
- ✅ Tratamento de erro no `localStorage` (quota exceeded)

### UX de Segurança

- ✅ **Feedback visual imediato** — cores de borda por estado (verde/vermelho/amarelo)
- ✅ **Alertas de ataque** — link direto para o painel de logs
- ✅ **Barra de força de senha** — visual progressivo
- ✅ **Toggle de visibilidade** de senha
- ✅ **Loading state** durante autenticação
- ✅ **Animações de sucesso** — splash + overlay informativo

---

## 💉 Exemplos de Payloads Detectados

Você pode testar estes payloads nos campos de e-mail ou senha para ver a detecção em ação:

| Payload                                                      | Tipo de Ataque      | Severidade |
| ------------------------------------------------------------ | ------------------- | ---------- |
| `' OR '1'='1`                                                | SQL Injection       | 🔴 Crítico |
| `admin' UNION SELECT * FROM users--`                         | SQL Injection       | 🔴 Crítico |
| `<script>alert('XSS')</script>`                              | XSS                 | 🟠 Alto    |
| `<img onerror="alert(1)" src=x>`                             | XSS                 | 🟠 Alto    |
| `; cat /etc/passwd`                                          | Command Injection   | 🔴 Crítico |
| `{{7*7}}`                                                    | SSTI                | 🔴 Crítico |
| `../../etc/passwd`                                           | Path Traversal      | 🟠 Alto    |
| `{"$gt": ""}`                                                | NoSQL Injection     | 🔴 Crítico |
| `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` | XXE                 | 🔴 Crítico |
| `__proto__`                                                  | Prototype Pollution | 🟠 Alto    |

> 💡 **Dica:** Na página de logs (`logs.html`), clique em **"Simular Ataques"** para testar automaticamente 15 payloads diferentes.

---

## 🔑 Credenciais de Teste

Na primeira execução, o sistema cria automaticamente um usuário padrão:

| Campo      | Valor                  |
| ---------- | ---------------------- |
| **E-mail** | `admin@datashield.com` |
| **Senha**  | `123456`               |

Você também pode criar novas contas pela página de cadastro (`register.html`).

---

## 📚 Referências

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Testing Guide v4](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [CWE — Common Weakness Enumeration](https://cwe.mitre.org/)
- [DOMPurify](https://github.com/cure53/DOMPurify) — Sanitização HTML confiável
- [validator.js](https://github.com/validatorjs/validator.js) — Validadores de string
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) — Criptografia nativa do navegador

---

## ⚠️ Aviso

Este é um **projeto educacional**. Em aplicações de produção:

- **Sempre valide no servidor** — validação client-side pode ser contornada
- Use **bcrypt/argon2** para hash de senhas (SHA-256 não é ideal para senhas)
- Implemente **rate limiting** para prevenir brute force
- Use **HTTPS** obrigatoriamente
- Implemente **tokens CSRF** no servidor
- Use **Content Security Policy (CSP)** headers
- Armazene dados em um **banco de dados real** (não localStorage)
- Implemente **autenticação multifator (MFA)**

---

<p align="center">
  Feito com 🛡️ para fins de estudo em <strong>Segurança de Aplicações Web</strong>
</p>
