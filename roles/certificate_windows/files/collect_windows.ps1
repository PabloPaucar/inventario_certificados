param(
    [bool]$CollectIis = $true,
    [bool]$CollectHttpSys = $true,
    [int]$MaxCertificates = 5000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Certificates = [System.Collections.Generic.List[object]]::new()
$Bindings = [System.Collections.Generic.List[object]]::new()
$Findings = [System.Collections.Generic.List[object]]::new()
$CollectorErrors = [System.Collections.Generic.List[object]]::new()
$CertificateLimitReached = $false

function Add-CollectorError {
    param([string]$Collector, [string]$Message)

    $CollectorErrors.Add([pscustomobject]@{
        collector = $Collector
        message   = $Message
    })
}

function Normalize-Thumbprint {
    param([AllowNull()][string]$Thumbprint)

    if ([string]::IsNullOrWhiteSpace($Thumbprint)) {
        return $null
    }

    return ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

function Convert-ByteArrayToHex {
    param([AllowNull()][byte[]]$Bytes)

    if ($null -eq $Bytes -or $Bytes.Count -eq 0) {
        return $null
    }

    return ([System.BitConverter]::ToString($Bytes) -replace '-', '').ToUpperInvariant()
}

function Add-CertificateMetadata {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$StoreName
    )

    if ($Certificates.Count -ge $MaxCertificates) {
        $script:CertificateLimitReached = $true
        return
    }

    $DnsNames = @()
    try {
        $San = $Certificate.Extensions |
            Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
            Select-Object -First 1

        if ($San) {
            $DnsNames = @(
                [regex]::Matches(
                    $San.Format($false),
                    '(?i)(?:DNS Name|DNS):\s*([^,\r\n]+)'
                ) |
                ForEach-Object { $_.Groups[1].Value.Trim() } |
                Sort-Object -Unique
            )
        }
    }
    catch {
        $DnsNames = @()
    }

    $PublicKeySize = $null
    try {
        $PublicKeySize = $Certificate.PublicKey.Key.KeySize
    }
    catch {
        $PublicKeySize = $null
    }

    $Certificates.Add([pscustomobject]@{
        source_type          = 'WINDOWS_CERTIFICATE_STORE'
        store_location       = 'LocalMachine'
        store_name           = $StoreName
        thumbprint_sha1      = Normalize-Thumbprint $Certificate.Thumbprint
        serial_number        = $Certificate.SerialNumber
        subject              = $Certificate.Subject
        common_name          = $Certificate.GetNameInfo(
            [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
            $false
        )
        issuer               = $Certificate.Issuer
        issuer_common_name   = $Certificate.GetNameInfo(
            [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
            $true
        )
        dns_names            = $DnsNames
        valid_from           = $Certificate.NotBefore.ToUniversalTime().ToString('o')
        valid_until          = $Certificate.NotAfter.ToUniversalTime().ToString('o')
        expired              = $Certificate.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow
        not_yet_valid        = $Certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow
        days_remaining       = [math]::Floor(
            ($Certificate.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays
        )
        has_private_key      = $Certificate.HasPrivateKey
        signature_algorithm  = $Certificate.SignatureAlgorithm.FriendlyName
        public_key_algorithm = $Certificate.PublicKey.Oid.FriendlyName
        public_key_size      = $PublicKeySize
    })
}

function Add-HttpSysBinding {
    param(
        [AllowNull()][string]$Endpoint,
        [AllowNull()][string]$CertificateHash,
        [AllowNull()][string]$ApplicationId,
        [AllowNull()][string]$CertificateStore
    )

    if (
        [string]::IsNullOrWhiteSpace($Endpoint) -or
        [string]::IsNullOrWhiteSpace($CertificateHash)
    ) {
        return
    }

    $Port = $null
    if ($Endpoint -match ':(\d+)$') {
        $Port = [int]$Matches[1]
    }

    $Bindings.Add([pscustomobject]@{
        product                     = 'HTTP_SYS'
        binding_type                = 'SSL_CERT'
        endpoint                    = $Endpoint
        port                        = $Port
        application_id              = $ApplicationId
        certificate_thumbprint_sha1 = Normalize-Thumbprint $CertificateHash
        certificate_store           = $CertificateStore
        status                      = 'CONFIGURED'
    })
}

# 1. Almacenes de certificados LocalMachine
# FIX: try/catch granular por certificado para evitar que un cert corrupto
#      detenga toda la recoleccion en el servidor.
try {
    Get-ChildItem -Path 'Cert:\LocalMachine' -Recurse -ErrorAction SilentlyContinue |
        Where-Object {
            $_ -is [System.Security.Cryptography.X509Certificates.X509Certificate2]
        } |
        ForEach-Object {
            try {
                Add-CertificateMetadata `
                    -Certificate $_ `
                    -StoreName (Split-Path -Path $_.PSParentPath -Leaf)
            }
            catch {
                Add-CollectorError `
                    -Collector 'WINDOWS_CERTIFICATE_STORE' `
                    -Message ("Error procesando cert {0}: {1}" -f $_.PSPath, $_.Exception.Message)
            }
        }
}
catch {
    Add-CollectorError `
        -Collector 'WINDOWS_CERTIFICATE_STORE' `
        -Message $_.Exception.Message
}

if ($CertificateLimitReached) {
    $Findings.Add([pscustomobject]@{
        severity = 'WARNING'
        code     = 'CERTIFICATE_LIMIT_REACHED'
        limit    = $MaxCertificates
    })
}

# 2. Bindings HTTPS de IIS
if ($CollectIis) {
    try {
        Import-Module WebAdministration -ErrorAction Stop

        Get-Website -ErrorAction SilentlyContinue |
            ForEach-Object {
                $Website = $_

                Get-WebBinding `
                    -Name $Website.Name `
                    -Protocol 'https' `
                    -ErrorAction SilentlyContinue |
                    ForEach-Object {
                        $Binding = $_
                        $Parts = @($Binding.bindingInformation -split ':')
                        $IpAddress = $null
                        $Port = $null

                        if ($Parts.Count -ge 2) {
                            $IpAddress = $Parts[0]
                            if ($Parts[1] -match '^\d+$') {
                                $Port = [int]$Parts[1]
                            }
                        }

                        $Bindings.Add([pscustomobject]@{
                            product                     = 'IIS'
                            binding_type                = 'HTTPS'
                            site_name                   = $Website.Name
                            website_state               = [string]$Website.State
                            endpoint                    = $Binding.bindingInformation
                            ip_address                  = $IpAddress
                            port                        = $Port
                            host_header                 = $Binding.HostHeader
                            ssl_flags                   = $Binding.sslFlags
                            certificate_thumbprint_sha1 = Convert-ByteArrayToHex $Binding.certificateHash
                            certificate_store           = $Binding.certificateStoreName
                            status                      = 'CONFIGURED'
                        })
                    }
            }
    }
    catch {
        Add-CollectorError -Collector 'IIS' -Message $_.Exception.Message
    }
}

# 3. Bindings SSL de HTTP.sys. Se aceptan etiquetas de netsh en ingles y espanol.
if ($CollectHttpSys) {
    try {
        $NetshOutput = & netsh.exe http show sslcert 2>&1 | Out-String

        $CurrentEndpoint = $null
        $CurrentHash = $null
        $CurrentApplicationId = $null
        $CurrentStore = $null

        foreach ($Line in ($NetshOutput -split "`r?`n")) {
            if (
                $Line -match '^\s*(?:IP:port|Hostname:port|IP:puerto|Nombre de host:puerto)\s*:\s*(.+)$'
            ) {
                Add-HttpSysBinding `
                    -Endpoint $CurrentEndpoint `
                    -CertificateHash $CurrentHash `
                    -ApplicationId $CurrentApplicationId `
                    -CertificateStore $CurrentStore

                $CurrentEndpoint = $Matches[1].Trim()
                $CurrentHash = $null
                $CurrentApplicationId = $null
                $CurrentStore = $null
                continue
            }

            if ($Line -match '^\s*(?:Certificate Hash|Hash del certificado)\s*:\s*(\S+)') {
                $CurrentHash = $Matches[1].Trim()
                continue
            }

            if ($Line -match '^\s*(?:Application ID|Id\. de aplicacion|Id\. de aplicación)\s*:\s*(.+)$') {
                $CurrentApplicationId = $Matches[1].Trim()
                continue
            }

            if (
                $Line -match '^\s*(?:Certificate Store Name|Nombre del almacen de certificados|Nombre del almacén de certificados)\s*:\s*(.+)$'
            ) {
                $CurrentStore = $Matches[1].Trim()
            }
        }

        Add-HttpSysBinding `
            -Endpoint $CurrentEndpoint `
            -CertificateHash $CurrentHash `
            -ApplicationId $CurrentApplicationId `
            -CertificateStore $CurrentStore
    }
    catch {
        Add-CollectorError -Collector 'HTTP_SYS' -Message $_.Exception.Message
    }
}

# 4. Correlacionar bindings con certificados por thumbprint
$CertificateIndex = @{}
foreach ($Certificate in $Certificates) {
    if (-not [string]::IsNullOrWhiteSpace($Certificate.thumbprint_sha1)) {
        $CertificateIndex[$Certificate.thumbprint_sha1] = $Certificate
    }
}

foreach ($Binding in $Bindings) {
    $Thumbprint = Normalize-Thumbprint $Binding.certificate_thumbprint_sha1

    if ([string]::IsNullOrWhiteSpace($Thumbprint)) {
        $Findings.Add([pscustomobject]@{
            severity = 'WARNING'
            code     = 'BINDING_WITHOUT_THUMBPRINT'
            product  = $Binding.product
            endpoint = $Binding.endpoint
        })
        continue
    }

    if (-not $CertificateIndex.ContainsKey($Thumbprint)) {
        $Findings.Add([pscustomobject]@{
            severity   = 'WARNING'
            code       = 'BINDING_CERTIFICATE_NOT_FOUND'
            product    = $Binding.product
            endpoint   = $Binding.endpoint
            thumbprint = $Thumbprint
        })
        continue
    }

    $ResolvedCertificate = $CertificateIndex[$Thumbprint]

    Add-Member -InputObject $Binding `
        -NotePropertyName certificate_resolved `
        -NotePropertyValue $true -Force

    Add-Member -InputObject $Binding `
        -NotePropertyName certificate_subject `
        -NotePropertyValue $ResolvedCertificate.subject -Force

    Add-Member -InputObject $Binding `
        -NotePropertyName certificate_valid_until `
        -NotePropertyValue $ResolvedCertificate.valid_until -Force

    Add-Member -InputObject $Binding `
        -NotePropertyName certificate_expired `
        -NotePropertyValue $ResolvedCertificate.expired -Force
}

# 5. Emitir un unico documento JSON por stdout
# FIX: usar FQDN en lugar de NetBIOS ($env:COMPUTERNAME esta limitado a 15 chars)
$Hostname = $env:COMPUTERNAME
try {
    $Fqdn = [System.Net.Dns]::GetHostEntry('').HostName
    if (-not [string]::IsNullOrWhiteSpace($Fqdn)) {
        $Hostname = $Fqdn
    }
}
catch {
    # fallback a COMPUTERNAME si DNS no resuelve
}

$Collectors = [System.Collections.Generic.List[string]]::new()
$Collectors.Add('WINDOWS_CERTIFICATE_STORE')
if ($CollectIis) { $Collectors.Add('IIS') }
if ($CollectHttpSys) { $Collectors.Add('HTTP_SYS') }

$Result = [ordered]@{
    schema_version = '1.2'
    collected_at   = [DateTime]::UtcNow.ToString('o')
    hostname       = $Hostname
    os             = 'Windows'
    collectors     = @($Collectors)
    metrics        = [ordered]@{
        certificates_found = $Certificates.Count
        bindings_found     = $Bindings.Count
        findings_found     = $Findings.Count
        errors_found       = $CollectorErrors.Count
    }
    certificates = @($Certificates)
    bindings     = @($Bindings)
    keystores    = @()
    findings     = @($Findings)
    errors       = @($CollectorErrors)
}

# FIX: emitir marcador explicito para que Ansible extraiga el JSON de forma
#      segura aunque el servidor imprima logs/warnings previos por WinRM.
Write-Output '###CERT_RESULT_BEGIN###'
$Result | ConvertTo-Json -Depth 12 -Compress
Write-Output '###CERT_RESULT_END###'
