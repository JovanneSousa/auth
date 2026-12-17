# Guia de Certificados X.509 para Produção (OpenIddict)

Em ambiente `Development`, a `Identix.API` utiliza certificados efêmeros gerados automaticamente pelo OpenIddict. Em **Produção**, é obrigatório configurar dois certificados X.509 (`.pfx`) — um de **assinatura** (Signing) e outro de **criptografia** (Encryption) — via variáveis de ambiente em Base64.

## 1. Gerar os Certificados (PowerShell)

Execute os comandos abaixo em uma máquina segura (não commite arquivos `.pfx` no repositório):

```powershell
$signingPassword = "TROQUE_POR_SENHA_FORTE_SIGNING"
$encryptionPassword = "TROQUE_POR_SENHA_FORTE_ENCRYPTION"

# Certificado de Assinatura (Signing — 2 anos)
$signingCert = New-SelfSignedCertificate `
  -Subject "CN=Auth IdP Signing" `
  -KeyAlgorithm RSA `
  -KeyLength 2048 `
  -HashAlgorithm SHA256 `
  -KeyUsage DigitalSignature `
  -NotAfter (Get-Date).AddYears(2) `
  -CertStoreLocation "Cert:\CurrentUser\My"

$signingBytes = $signingCert.Export(
  [System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12,
  $signingPassword)
$signingBase64 = [Convert]::ToBase64String($signingBytes)

# Certificado de Criptografia (Encryption — 2 anos)
$encryptionCert = New-SelfSignedCertificate `
  -Subject "CN=Auth IdP Encryption" `
  -KeyAlgorithm RSA `
  -KeyLength 2048 `
  -HashAlgorithm SHA256 `
  -KeyUsage KeyEncipherment `
  -NotAfter (Get-Date).AddYears(2) `
  -CertStoreLocation "Cert:\CurrentUser\My"

$encryptionBytes = $encryptionCert.Export(
  [System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12,
  $encryptionPassword)
$encryptionBase64 = [Convert]::ToBase64String($encryptionBytes)

Write-Host "OAuthSettings__SigningCertificateBase64=$signingBase64"
Write-Host "OAuthSettings__EncryptionCertificateBase64=$encryptionBase64"
```

## 2. Variáveis de Ambiente em Produção

Configure no Docker / plataforma de deploy:

```env
JwtSettings__Issuer=https://auth.seudominio.com
OAuthSettings__SigningCertificateBase64=<base64-gerado>
OAuthSettings__SigningCertificatePassword=<senha-signing>
OAuthSettings__EncryptionCertificateBase64=<base64-gerado>
OAuthSettings__EncryptionCertificatePassword=<senha-encryption>
```

> **Rotação sem downtime:** Antes do vencimento do certificado, basta adicionar o novo certificado mantendo o anterior registrado durante a janela de validade dos tokens ativos.
