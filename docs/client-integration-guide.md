# Guia de Integração para Aplicações Clientes — Auth API (OAuth 2.0 / OIDC)

Este documento descreve como integrar aplicações frontend (**SPA / Blazor / Mobile**), APIs satélites (**ex.: `Fin-API`**) e serviços **Machine-to-Machine (M2M)** ao serviço central de identidade (**Auth IdP**).

---

## 1. Padrão Recomendado — OAuth 2.0 / OpenID Connect 1.0

O Auth IdP opera sobre **OpenIddict** e publica automaticamente seus metadados e chaves públicas nos endpoints padrão:

- **OIDC Discovery:** `GET {AUTH_URL}/.well-known/openid-configuration` *(CORS público `GET/HEAD/OPTIONS`)*
- **JWKS (Chaves Públicas):** `GET {AUTH_URL}/.well-known/jwks` *(CORS público `GET/HEAD/OPTIONS`)*
- **Authorization:** `GET/POST {AUTH_URL}/connect/authorize` (Authorization Code + PKCE `S256` obrigatório)
- **Token:** `POST {AUTH_URL}/connect/token` (`authorization_code`, `refresh_token`, `client_credentials`)
- **UserInfo:** `GET {AUTH_URL}/connect/userinfo` *(retorna `sub`, `name`, `preferred_username`, `email`, `email_verified`, `role[]` quando scope `roles` é concedido e `permission[]` isoladas pelo recurso)*
- **Revocation:** `POST {AUTH_URL}/connect/revoke`
- **Introspection:** `POST {AUTH_URL}/connect/introspect` (apenas clientes confidenciais autorizados)
- **End Session (Logout SSO):** `GET/POST {AUTH_URL}/connect/endsession`

> **Isolamento de Roles e Permissões:** Ao solicitar um scope de sistema (ex.: `grafana.api` → resource `GRAFANA`), o Identix autoriza o usuário se ele possuir **ao menos uma Role vinculada ao sistema `GRAFANA` ou ao menos uma claim `permission` com prefixo `GRAFANA:`**. Apenas as `role` e `permission` pertencentes aos recursos solicitados são emitidas nos tokens e no `/connect/userinfo`.

---

### 1.1.1 Exemplo de Integração — Grafana (Generic OAuth)

1. No Identix (`/sistemas`), crie o sistema **`GRAFANA`** (gera automaticamente o scope `grafana.api`) e os perfis (`GRAFANA:ADMIN`, `GRAFANA:EDITOR`, `GRAFANA:VIEWER`). Vincule os usuários desejados.
2. No Identix (`/oauth-clients`), crie o cliente **`grafana`** (`confidential`, `authorization_code` + `refresh_token`, PKCE obrigatório, `RedirectUri`: `https://<SEU_GRAFANA>/login/generic_oauth`, `Scopes`: `openid`, `profile`, `email`, `roles`, `offline_access`, `grafana.api`).
3. No Grafana (**Generic OAuth**):
   - **OpenID Connect Discovery URL:** `{AUTH_URL}/.well-known/openid-configuration`
   - **URL do JWK Set:** `{AUTH_URL}/.well-known/jwks`
   - **Scopes:** `openid profile email roles offline_access grafana.api`
   - **Permitir inscrição:** Ativado *(provisiona automaticamente apenas usuários autorizados pelo Identix)*
   - **Usar PKCE:** Ativado (obrigatório)
   - **Validar token de ID:** Ativado
   - **Permitir atribuição de administrador do Grafana:** Ativado *(se usar `GrafanaAdmin`)*
   - **Caminho do atributo de nome:** `name`
   - **Caminho do atributo de login:** `preferred_username || email`
   - **Caminho do atributo de e-mail:** `email`
   - **Caminho do atributo de função (JMESPath):**
     ```jmespath
     contains(role || `[]`, 'GRAFANA:ADMIN') && 'GrafanaAdmin' || contains(role || `[]`, 'GRAFANA:EDITOR') && 'Editor' || contains(role || `[]`, 'GRAFANA:VIEWER') && 'Viewer'
     ```

---

### 1.1 Pré-requisitos no Painel Admin (`Identix.Client`)

1. **Cadastrar o Sistema (API Resource) em `/sistemas`:**
   - Crie o sistema (ex.: `FIN`). O Auth cria automaticamente o scope OAuth2 `fin.api` associado ao resource/audience `FIN`.
   - Cadastre as Roles e Claims `"permission"` no formato `SISTEMA:ACAO` (ex.: `FIN:LER`, `FIN:TRN_CRIAR`).
   - Se o sistema aceitar auto-registro público, habilite **"Permitir auto-registro público"** na Role correspondente.
2. **Cadastrar a Aplicação Cliente em `/oauth-clients`:**
   - **Frontend SPA / Mobile:** Tipo `public`, Grant Types `authorization_code` + `refresh_token`, PKCE obrigatório, informar `RedirectUris` e `PostLogoutRedirectUris` exatas e scopes (`openid`, `profile`, `email`, `offline_access`, `fin.api`).
   - **Serviço M2M / Backend Confidencial:** Tipo `confidential`, Grant Type `client_credentials` (e opcionalmente **Token Introspection**), copiar o `ClientSecret` exibido uma única vez.
3. **CORS:** Adicionar a origem do frontend em `FrontEndSettings:AllowedApps`.

---

### 1.2 Fluxo Frontend (SPA / Blazor / Mobile — Authorization Code + PKCE)

```mermaid
sequenceDiagram
    participant App as Frontend (SPA / Blazor / Mobile)
    participant IdP as Auth IdP (/connect/* & /Account/Login)
    participant API as API Satélite (ex: Fin-API)

    App->>IdP: GET /connect/authorize (client_id, response_type=code, scope=openid profile email offline_access fin.api, code_challenge=S256)
    IdP-->>App: Redirect -> /Account/Login (se sem sessão) -> Redirect -> redirect_uri?code=...
    App->>IdP: POST /connect/token (grant_type=authorization_code, code, code_verifier)
    IdP-->>App: 200 OK { access_token (JWS 15m), id_token, refresh_token (7d), token_type: "Bearer" }
    App->>API: Authorization: Bearer <access_token>
    API->>IdP: GET /.well-known/openid-configuration & /.well-known/jwks.json (em cache)
    API-->>App: 200 OK
```

#### Exemplo em Blazor WebAssembly (`Program.cs`)
```csharp
builder.Services.AddOidcAuthentication(options =>
{
    options.ProviderOptions.Authority = "https://auth.seudominio.com";
    options.ProviderOptions.ClientId = "fin-web";
    options.ProviderOptions.ResponseType = "code";
    options.ProviderOptions.DefaultScopes.Add("openid");
    options.ProviderOptions.DefaultScopes.Add("profile");
    options.ProviderOptions.DefaultScopes.Add("email");
    options.ProviderOptions.DefaultScopes.Add("offline_access");
    options.ProviderOptions.DefaultScopes.Add("fin.api");
});
```

---

### 1.3 Protegendo APIs Satélites (.NET — Validação Padrão via Discovery)

Qualquer API satélite .NET pode validar o `access_token` diretamente com o middleware oficial `Microsoft.AspNetCore.Authentication.JwtBearer`, sem dependência de pacotes proprietários:

```csharp
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["Auth:Authority"]; // ex.: https://auth.seudominio.com
        options.Audience = "FIN"; // deve corresponder ao resource do scope fin.api
        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
        options.TokenValidationParameters.ValidateIssuer = true;
        options.TokenValidationParameters.ValidateAudience = true;
    });
```

> **Isolamento de Claims:** O `access_token` emitido para `fin.api` contém `iss`, `sub`, `aud: "FIN"`, `jti`, `scope` e **apenas** as claims `"permission"` com prefixo `FIN:`.

---

### 1.4 Comunicação Machine-to-Machine (`client_credentials`)

```http
POST https://auth.seudominio.com/connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=fin-worker&client_secret=<SECRET>&scope=fin.api
```

---

### 1.5 Validação de Revogação em Tempo Real (`POST /connect/introspect`)

Para operações críticas que não podem aguardar a expiração natural de 15 minutos do `access_token`, clientes confidenciais com **Token Introspection** habilitado podem consultar:

```http
POST https://auth.seudominio.com/connect/introspect
Content-Type: application/x-www-form-urlencoded

token=<ACCESS_OR_REFRESH_TOKEN>&client_id=fin-api&client_secret=<SECRET>
```

Retorno: `{ "active": true, "sub": "...", "scope": "fin.api", "exp": 1765980000 }` ou `{ "active": false }`.

---

## 2. Endpoints de Gestão de Conta (`v1` — Ativos)

- `POST /api/v1/auth/registrar` — Auto-registro público (restrito a roles com `AllowSelfRegistration = true`; bloqueado para o sistema `AUTH`).
- `POST /api/v1/auth/forgot-password` — Dispara e-mail de redefinição via RabbitMQ.
- `POST /api/v1/auth/reset-pass` — Aplica nova senha com token de redefinição.

---

## 3. Fluxo Legado `v1` (Depreciado — Apenas Transição)

Os endpoints abaixo permanecem ativos temporariamente para compatibilidade com sistemas ainda não migrados (como versões anteriores da `Fin-API`), emitindo o header HTTP `Deprecation: true`:

- `POST /api/v1/auth/login` (alias `/api/auth/login`) — **Depreciado** (migrar para `/connect/authorize` + `/connect/token`).
- `POST /api/v1/auth/refresh-token` (alias `/api/auth/refresh-token`) — **Depreciado** (migrar para `POST /connect/token` com `grant_type=refresh_token`).
- `GET /jwks` — **Depreciado** (migrar para `/.well-known/openid-configuration` / `/.well-known/jwks.json`).

---

## 4. Checklist de Descomissionamento da `v1` e `NetDevPack.Security.Jwt`

Execute somente após confirmar que **todas** as APIs satélites (ex.: `Fin-API`) já migraram para OIDC Discovery (`/.well-known/openid-configuration`):

- [ ] Remover `POST /api/v1/auth/login` e `POST /api/v1/auth/refresh-token` do `AuthController` e seus métodos em `AuthService`.
- [ ] Remover `AddJovanneJwksFull` e `UseJwksDiscovery()` do `Program.cs`.
- [ ] Remover os pacotes `Jovanne.Jwks` (`Identix.API.csproj`) e `NetDevPack.Security.Jwt.Store.EntityFrameworkCore` (`Identix.Infra.csproj`).
- [ ] Remover `ISecurityKeyContext`, `DbSet<KeyMaterial> SecurityKeys` e `DbSet<RefreshToken> RefreshTokens` do `ApplicationDbContext` e gerar migration de limpeza.
- [ ] Manter apenas o atributo/política de autorização de claims `"permission"` localmente em `Identix.API` (sem dependência externa de `Jovanne.Jwks`).
