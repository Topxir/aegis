# Decrypts the launch key from builds/server/server-key.dpapi (DPAPI, current
# Windows user) into deploy/.env. The key is never printed. Copy deploy/.env to
# the VPS over scp/ssh, or pass AEGIS_SERVER_KEY to deploy/install.sh there.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dpapi = Join-Path $root 'builds\server\server-key.dpapi'
$envFile = Join-Path $PSScriptRoot '.env'

if (-not (Test-Path $dpapi)) {
    throw "not found: $dpapi"
}

Add-Type -AssemblyName System.Security
$hex = (Get-Content $dpapi -Raw).Trim()
$bytes = [byte[]]::new($hex.Length / 2)
for ($i = 0; $i -lt $bytes.Length; $i++) {
    $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
}
$key = [Text.Encoding]::Unicode.GetString(
    [Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, 'CurrentUser')
)

$owner = '9b714d3e9f6b7d248a15c7302d3b1ff391ca416c98ccc935bb4349f00eec5884'
$content = "AEGIS_SERVER_KEY=$key`nAEGIS_OWNER_ED_PK=$owner`n"
[IO.File]::WriteAllText($envFile, $content, [Text.UTF8Encoding]::new($false))

# Only the current account may read the file.
$acl = Get-Acl $envFile
$acl.SetAccessRuleProtection($true, $false)
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    [Security.Principal.WindowsIdentity]::GetCurrent().Name,
    'FullControl', 'Allow')
$acl.SetAccessRule($rule)
Set-Acl -Path $envFile -AclObject $acl

Write-Output "wrote $envFile (secret, ignored by git)"
