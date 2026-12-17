# CONTEXT.md — Auth Ecosystem (.NET 10)

> **Propósito:** Fonte única de verdade para agentes de IA e desenvolvedores entenderem rapidamente a arquitetura, fluxos, convenções, armadilhas conhecidas e regras de contribuição deste repositório.

---

## 1. Visão Geral

Serviço central de **Identidade e Autenticação (OAuth 2.0 / OIDC IdP)** para um ecossistema distribuído (ex.: `Fin-API`), composto por uma API em **.NET 10** (**OpenIddict 7.x** + ASP.NET Core Identity) e um painel administrativo em **Blazor WebAssembly**.

- **Protocolo OAuth 2.0 / OIDC:** OpenIddict (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/revoke`, `/connect/introspect`, `/connect/endsession`) com **Authorization Code + PKCE (`S256`)**, **Refresh Token** (rotação + reuse detection) e **Client Credentials**.
- **Versionamento de APIs:** `Asp.Versioning.Mvc` (`v1` com alias legado `/api/auth` e `/api/sistema`; `v2` em `/api/v2/oauth/*`).
- **Permissões granulares:** Claims do tipo `"permission"` no formato `SISTEMA:ACAO` (ex.: `AUTH:LER`, `AUTH:ESCREVER`, `AUTH:EXCLUIR`, `FIN:TRN_CRIAR`), isoladas por recurso/scope no `access_token` (`JWS / RFC 9068`).
- **Persistência:** PostgreSQL via **EF Core** (Identity, OpenIddict, `SystemEntity`, legado JWKS/RefreshToken) e **Dapper** (consultas de leitura complexas).
- **Mensageria:** RabbitMQ via `Jovane.MessageBus` (Request/Response no registro de usuário; Pub/Sub na recuperação de senha).
- **Frontend:** Blazor WebAssembly + MudBlazor (`Identix.Client`), autenticado via **Authorization Code + PKCE** (`AddOidcAuthentication`, sem `localStorage`), servido estaticamente pela `Identix.API` em produção (`Dockerfile`).

---

## 2. Estrutura da Solution (`Identix.sln`)

| Projeto | Responsabilidade | Observações |
| :--- | :--- | :--- |
| `Src/Identix.API` | Entry point, OpenIddict Server/Validation, `ConnectController`, `/Account/Login` (Razor Page), Controllers `v1`/`v2`, Swagger, Host Blazor | `net10.0`. Requer `DefaultConnection`, `FrontEndSettings:AllowedApps`, `JwtSettings:Issuer` e (em Prod) `OAuthSettings` (X.509). |
| `Src/Identix.Application` | Regras de negócio (`Services`), `OidcClaimsHelper`, leitura (`Queries` com Dapper), DTOs e Extensions | Usa `INotificador` (Notification Pattern) via `BaseService` / `BaseQueryService`. |
| `Src/Identix.Domain` | Entidades, `OAuthSettings`, `AppTokenSettings`, ViewModels (`OAuthClientViewModels`, etc.) e Exceptions | `Interfaces/**` é excluído no `.csproj`. |
| `Src/Identix.Infra` | `ApplicationDbContext` (Identity + OpenIddict), `ApplicationUser`, `ApplicationRole` (`AllowSelfRegistration`), Repositórios, `Notificador`, Migrations | Contém `IOAuthScopeSyncService` para sincronizar `SystemEntity` ↔ scopes OpenIddict. |
| `Src/Identix.Client` | UI administrativa em Blazor WASM + MudBlazor (`Users`, `Systems`, `OAuthClients`, `Authentication`) | Usa `AddOidcAuthentication` (PKCE) + `AuthorizationMessageHandler`. Em Dev aponta para `http://localhost:5071`. |
| `Tests/Identix.UnitTests` | Projeto de testes unitários (`xUnit` + `Moq`) | Cobre `AuthService`, `SystemService`, `OidcClaimsHelper` e extensões de domínio (60 testes). |

---

## 3. Arquivos Essenciais para Leitura (Antes de Alterar Código)

1. **Bootstrap, OpenIddict & Segurança HTTP:**
   - `Src/Identix.API/Program.cs` — Pipeline HTTP, `ForwardedHeaders`, HSTS/HTTPS, Swagger multi-versão (`v1`/`v2`).
   - `Src/Identix.API/Configuration/OpenIddictConfig.cs` — Endpoints `/connect/*`, fluxos, TTLs, certificados X.509 e validação padrão.
   - `Src/Identix.API/Configuration/OpenIddictSeedHostedService.cs` — Seed idempotente do client `auth-client` e scopes `<sistema>.api`.
   - `Src/Identix.API/Configuration/ApiVersioningConfig.cs` — Versionamento URL Path + Swagger.
2. **Endpoints OIDC & APIs `v1`/`v2`:**
   - `Src/Identix.API/Controllers/ConnectController.cs` — `/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/endsession`.
   - `Src/Identix.API/Pages/Account/Login.cshtml*` — Login centralizado no IdP (Cookie Identity).
   - `Src/Identix.API/Controllers/V2/OAuthClientsController.cs` & `Services/OAuthManagementService.cs` — CRUD de Clients e Scopes OAuth2.
   - `Src/Identix.API/Controllers/AuthController.cs` & `SistemaController.cs` — API `v1` com permissões granulares (`AUTH:LER`, `AUTH:ESCREVER`, `AUTH:EXCLUIR`) e depreciação de `login`/`refresh-token`.
3. **Regras de Negócio & Consultas:**
   - `Src/Identix.Application/Services/OidcClaimsHelper.cs`, `AuthService.cs`, `SystemService.cs`.
   - `Src/Identix.Application/Queries/AuthQueryService.cs` e `SystemQueryService.cs`.

---

## 4. Mapa Resumido dos Fluxos Principais

> Detalhamento completo com diagramas em [docs/flows.md](docs/flows.md) e guia de integração em [docs/client-integration-guide.md](docs/client-integration-guide.md).

- **Login OAuth 2.0 / OIDC (Padrão):** `/connect/authorize` (PKCE `S256`) → `/Account/Login` (Cookie Identity) → `/connect/token` → emite `access_token` (JWS, 15 min, `aud` + `permission` filtradas por scope), `id_token` (15 min) e `refresh_token` (7 dias, rotação + reuse detection).
- **Logout & Revogação:** `/connect/endsession` (encerra Cookie Identity) e `/connect/revoke` / `/connect/introspect`.
- **Registro de Usuário:** `POST /api/v1/auth/registrar` (público, bloqueado para `AUTH` e roles com `AllowSelfRegistration == false`) e `POST /api/v1/auth/admin/registrar` (`AUTH:ESCREVER`).
- **Gestão de Sistemas & OAuth2:** Criar/excluir `SystemEntity` em `/api/v1/sistema` sincroniza automaticamente o scope `<sistema>.api` no OpenIddict; Clients e Scopes são gerenciados em `/api/v2/oauth/*` e na tela `/oauth-clients`.
- **Legado `v1` (Depreciado):** `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh-token` e `GET /jwks` mantidos para transição da `Fin-API` com header `Deprecation: true`.

---

## 5. Convenções e Armadilhas Conhecidas

- **Notification Pattern:** Serviços notificam via `_notificador.Handle(...)` sem lançar exceções de negócio para o controller.
- **Hard-fail no Startup:** Sem `ConnectionStrings:DefaultConnection`, `FrontEndSettings:AllowedApps`, `JwtSettings:Issuer` e (fora de Development) `OAuthSettings:SigningCertificateBase64` + `EncryptionCertificateBase64`, a API falha intencionalmente ao iniciar. Ver [docs/oauth2-certificates-guide.md](docs/oauth2-certificates-guide.md).

---

## 6. Comandos Úteis

```powershell
# Restaurar, compilar e rodar testes unitários
dotnet build Identix.sln
dotnet test Tests/Identix.UnitTests/Identix.UnitTests.csproj

# Executar a API (Swagger v1/v2 em /swagger no ambiente Development)
dotnet run --project Src/Identix.API/Identix.API.csproj

# Executar o Client Blazor WASM (autentica via PKCE contra http://localhost:5071)
dotnet run --project Src/Identix.Client/Identix.Client.csproj

# Aplicar migrations no PostgreSQL
dotnet ef database update --project Src/Identix.Infra --startup-project Src/Identix.API
```

---

## 7. Fluxo Git, Commits e PRs

Este projeto adota **branchs intermediárias** (`preview` → `main`), **Conventional Commits** e **Commits Atômicos**. Consulte [docs/git-workflow.md](docs/git-workflow.md).
