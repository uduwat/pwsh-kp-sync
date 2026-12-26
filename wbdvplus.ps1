#!/usr/bin/env pwsh

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("download", "upload")]
    [string]$Action,

    [Parameter(Mandatory = $true)]
    [string]$Database,

    [Parameter(Mandatory = $true)]
    [string]$DavUrl,

    [Parameter(Mandatory = $true)]
    [string]$DavUser,

    [string]$CredentialDirectory = (
        Join-Path $HOME ".config/webdav"
    ),

    [switch]$ResetCredential
)

$ErrorActionPreference = "Stop"
$ExitCode = 0
$TranscriptStarted = $false

# ============================================================
# LOGGING
# ============================================================

try {
    $DocumentsDirectory = [Environment]::GetFolderPath("MyDocuments")

    if (-not $DocumentsDirectory -or
        -not (Test-Path -LiteralPath $DocumentsDirectory -PathType Container)) {

        $DocumentsDirectory = Join-Path $HOME "Documents"
    }

    if (-not (Test-Path -LiteralPath $DocumentsDirectory)) {
        New-Item `
            -ItemType Directory `
            -Path $DocumentsDirectory `
            -Force | Out-Null
    }

    $LogFile = Join-Path $DocumentsDirectory "webdav-debug.log"

    Start-Transcript `
        -Path $LogFile `
        -Force | Out-Null

    $TranscriptStarted = $true

    Write-Host "=== DEBUG WEBDAV ==="
    Write-Host "Data: $(Get-Date)"
    Write-Host "PowerShell: $($PSVersionTable.PSVersion)"
    Write-Host "HOME: $HOME"
    Write-Host "Action: [$Action]"
    Write-Host "Database: [$Database]"
    Write-Host "DavUrl: [$DavUrl]"
    Write-Host "DavUser: [$DavUser]"
    Write-Host "CredentialDirectory: [$CredentialDirectory]"
    Write-Host "ResetCredential: [$ResetCredential]"
    Write-Host "===================="

    # ============================================================
    # VALIDAZIONE
    # ============================================================

    if ($PSVersionTable.PSVersion.Major -lt 7) {
        throw "Richiesto PowerShell 7 o superiore"
    }

    if (-not ($IsWindows -or $IsLinux)) {
        throw "Sistema operativo non supportato"
    }

    $Uri = $null

    if (-not [uri]::TryCreate(
        $DavUrl,
        [System.UriKind]::Absolute,
        [ref]$Uri
    )) {
        throw "URL WebDAV non valido"
    }

    if ($Uri.Scheme -ne "https") {
        throw "HTTPS obbligatorio"
    }

    if ([string]::IsNullOrWhiteSpace($DavUser)) {
        throw "Username WebDAV obbligatorio"
    }

    # ============================================================
    # NORMALIZZAZIONE DATABASE
    # ============================================================

    # KeePassXC può passare il percorso tra parentesi graffe.
    # Le rimuoviamo soltanto se racchiudono tutto il percorso.

    $Database = $Database.Trim()

    if ($Database.StartsWith("{") -and $Database.EndsWith("}")) {
        $Database = $Database.Substring(1, $Database.Length - 2)
    }

    if ([string]::IsNullOrWhiteSpace($Database)) {
        throw "Percorso database vuoto"
    }

    $DatabasePath = [System.IO.Path]::GetFullPath($Database)

    Write-Host "Database normalizzato: [$DatabasePath]"

    # ============================================================
    # CONFIGURAZIONE CREDENZIALI
    # ============================================================

    $CredentialDirectory = [System.IO.Path]::GetFullPath(
        $CredentialDirectory
    )

    $KeyFile = Join-Path $CredentialDirectory "key.bin"
    $PasswordFile = Join-Path $CredentialDirectory "password.sec"

    if (-not (Test-Path -LiteralPath $CredentialDirectory -PathType Container)) {

        New-Item `
            -ItemType Directory `
            -Path $CredentialDirectory `
            -Force | Out-Null
    }

    # ============================================================
    # PERMESSI LINUX
    # ============================================================

    if ($IsLinux) {

        & chmod 700 -- $CredentialDirectory

        if ($LASTEXITCODE -ne 0) {
            throw "Impossibile proteggere la directory credenziali"
        }
    }

    # ============================================================
    # RESET PASSWORD
    # ============================================================

    if ($ResetCredential) {

        Write-Host "Reset credenziali WebDAV..."

        if (Test-Path -LiteralPath $PasswordFile -PathType Leaf) {
            Remove-Item -LiteralPath $PasswordFile -Force
        }
    }

    # ============================================================
    # CONTROLLO FILE CREDENZIALI
    # ============================================================

    $KeyExists = Test-Path -LiteralPath $KeyFile -PathType Leaf
    $PasswordExists = Test-Path -LiteralPath $PasswordFile -PathType Leaf

    if ($PasswordExists -and -not $KeyExists) {
        throw "Password presente ma chiave AES mancante"
    }

    # ============================================================
    # CHIAVE AES-256
    # ============================================================

    if ($KeyExists) {

        Write-Host "Caricamento chiave AES..."

        $Key = [System.IO.File]::ReadAllBytes($KeyFile)

        if ($Key.Length -ne 32) {
            throw "Chiave AES non valida: attesi 32 byte"
        }
    }
    else {

        Write-Host "Generazione chiave AES-256..."

        $Key = [byte[]]::new(32)

        [System.Security.Cryptography.RandomNumberGenerator]::Fill($Key)

        [System.IO.File]::WriteAllBytes(
            $KeyFile,
            $Key
        )
    }

    # ============================================================
    # CARICAMENTO O CREAZIONE PASSWORD
    # ============================================================

    if ($PasswordExists) {

        Write-Host "Caricamento password cifrata..."

        $EncryptedPassword = (
            Get-Content -LiteralPath $PasswordFile -Raw
        ).Trim()

        if ([string]::IsNullOrWhiteSpace($EncryptedPassword)) {
            throw "File password cifrata vuoto"
        }

        $SecurePassword = ConvertTo-SecureString `
            -String $EncryptedPassword `
            -Key $Key
    }
    else {

        # KeePassXC utilizza -NonInteractive.
        # In questa modalità non possiamo richiedere la password.

        if (-not [Environment]::UserInteractive -or
            [Environment]::GetCommandLineArgs() -contains "-NonInteractive") {

            throw "Credenziali assenti. Eseguire prima lo script manualmente senza -NonInteractive."
        }

        Write-Host "Prima configurazione credenziali WebDAV..."

        $SecurePassword = Read-Host `
            -Prompt "Password WebDAV" `
            -AsSecureString

        if ($SecurePassword.Length -eq 0) {
            throw "Password vuota non consentita"
        }

        $EncryptedPassword = ConvertFrom-SecureString `
            -SecureString $SecurePassword `
            -Key $Key

        [System.IO.File]::WriteAllText(
            $PasswordFile,
            $EncryptedPassword
        )

        Write-Host "Password cifrata salvata"
    }

    # ============================================================
    # PROTEZIONE FILE LINUX
    # ============================================================

    if ($IsLinux) {

        & chmod 600 -- $KeyFile $PasswordFile

        if ($LASTEXITCODE -ne 0) {
            throw "Impossibile proteggere i file delle credenziali"
        }
    }

    # ============================================================
    # CREAZIONE CREDENZIALI
    # ============================================================

    $Credential = [PSCredential]::new(
        $DavUser,
        $SecurePassword
    )

    # ============================================================
    # DOWNLOAD
    # ============================================================

    if ($Action -eq "download") {

        Write-Host "Download database WebDAV..."

        $DatabaseDirectory = Split-Path -Parent $DatabasePath

        if (-not (Test-Path -LiteralPath $DatabaseDirectory -PathType Container)) {
            throw "Directory database inesistente: $DatabaseDirectory"
        }

        $TemporaryFile = Join-Path `
            $DatabaseDirectory `
            ([System.IO.Path]::GetRandomFileName())

        try {

            Invoke-WebRequest `
                -Uri $DavUrl `
                -Method Get `
                -Authentication Basic `
                -Credential $Credential `
                -OutFile $TemporaryFile `
                -ErrorAction Stop | Out-Null

            Move-Item `
                -LiteralPath $TemporaryFile `
                -Destination $DatabasePath `
                -Force `
                -ErrorAction Stop

            Write-Host "Download completato: $DatabasePath"
        }
        finally {

            if (Test-Path -LiteralPath $TemporaryFile -PathType Leaf) {
                Remove-Item -LiteralPath $TemporaryFile -Force
            }
        }
    }

    # ============================================================
    # UPLOAD
    # ============================================================

    if ($Action -eq "upload") {

        if (-not (Test-Path -LiteralPath $DatabasePath -PathType Leaf)) {
            throw "Database non trovato: $DatabasePath"
        }

        Write-Host "Upload database WebDAV..."

        Invoke-WebRequest `
            -Uri $DavUrl `
            -Method Put `
            -Authentication Basic `
            -Credential $Credential `
            -InFile $DatabasePath `
            -ContentType "application/octet-stream" `
            -ErrorAction Stop | Out-Null

        Write-Host "Upload completato"
    }

    Write-Host "Operazione WebDAV completata"
}
catch {

    $ExitCode = 1

    Write-Host "ERRORE WEBDAV: $($_.Exception.Message)" -ForegroundColor Red

    Write-Error $_ -ErrorAction Continue
}
finally {

    if ($TranscriptStarted) {
        Stop-Transcript | Out-Null
    }
}

exit $ExitCode
