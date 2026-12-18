# Guia do Portão de Segurança (GitHub Actions Security Gate)

Este documento descreve os controles automatizados que rodam antes de merges para `main` e `preview`, e como ativar o bloqueio obrigatório no GitHub.

## 1. Camadas do Portão (`Security Gate`)

| Workflow | Job / Ferramenta | O que bloqueia |
|----------|------------------|----------------|
| `security-gate.yml` | **Secrets Scan (Gitleaks)** | Qualquer segredo, connection string com senha, chave PEM ou certificado X.509 no histórico do PR (`.gitleaks.toml`). |
| `security-gate.yml` | **SAST (Semgrep)** | Regras `p/owasp-top-ten`, `p/cwe-top-25`, `p/csharp`, `p/dockerfile` + regras customizadas do projeto (`.semgrep/rules.yml`). |
| `security-gate.yml` | **SCA & Supply Chain** | `dotnet list package --vulnerable --include-transitive`, GitHub Dependency Review, Trivy FS (`CRITICAL/HIGH`) + geração de SBOM CycloneDX. |
| `security-gate.yml` | **Container Security** | Hadolint, Trivy Config (ex.: bloqueia `USER root`) e Trivy Image (`CRITICAL/HIGH` com fix disponível). |
| `security-gate.yml` | **Build & Security Tests** | `dotnet build -c Release` (com `NuGetAudit` bloqueando `NU1903/NU1904`) + `dotnet test` (incluindo `SecurityRegressionTests`). |
| `codeql.yml` | **Analyze (csharp)** | Taint analysis profunda do GitHub CodeQL (`security-extended`, `security-and-quality`). |
| `security-scheduled.yml` | **Weekly CVE & Image Scan** | Re-escaneamento semanal automático (segundas às 08h UTC) para detectar novas CVEs sem depender de PR. |
| `dast-owasp-zap.yml` | **OWASP ZAP Baseline** | Scan dinâmico OWASP Top 10 contra o ambiente de desenvolvimento/staging (via `DAST_TARGET_URL`). |

## 2. Como ativar o bloqueio obrigatório de merge na `main` (GitHub Rulesets)

No GitHub, acesse **Settings → Rules → Rulesets → New ruleset → New branch ruleset**:

1. **Ruleset Name:** `Protect main - Security Gate`
2. **Enforcement status:** `Active`
3. **Target branches:** adicione `Default branch` (`main`) — opcionalmente crie outra regra igual para `preview`.
4. **Branch rules:**
   - [x] **Restrict deletions**
   - [x] **Block force pushes**
   - [x] **Require a pull request before merging** (com *Dismiss stale pull request approvals* + *Require review from Code Owners* se trabalhar em time).
   - [x] **Require status checks to pass** (marque *Require branches to be up to date before merging*) e adicione os 2 checks obrigatórios:
     - `Security Gate`
     - `Analyze (csharp)`

## 3. Ativar proteções nativas de segurança do GitHub (Grátis em repo público)

Em **Settings → Code security**:
- [x] **Dependabot alerts**
- [x] **Dependabot security updates**
- [x] **Secret scanning**
- [x] **Push protection** (bloqueia `git push` contendo segredos conhecidos antes mesmo de chegar ao GitHub)

## 4. Ativar o DAST semanal (OWASP ZAP) contra sua VPS de Dev/Staging

Em **Settings → Secrets and variables → Actions → Variables → New repository variable**:
- **Name:** `DAST_TARGET_URL`
- **Value:** `https://seu-dominio-dev.com`

Você também pode disparar manualmente em **Actions → DAST (OWASP ZAP Baseline) → Run workflow**.

## 5. Proteção local antes do commit (opcional, recomendado)

```bash
pip install pre-commit
pre-commit install
```
A partir daí, o Gitleaks roda automaticamente a cada `git commit` local.
