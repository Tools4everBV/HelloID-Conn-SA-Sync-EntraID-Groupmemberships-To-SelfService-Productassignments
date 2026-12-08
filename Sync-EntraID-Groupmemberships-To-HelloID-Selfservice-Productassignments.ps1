#####################################################
# HelloID-Conn-SA-Sync-EntraID-Groupmemberships-To-SelfService-Productassignments
#
# Version: 2.3.0
#
# Synchronizes the members of Entra ID groups to HelloID Self service Productassignments.
# Products are linked to an Entra ID group via the product SKU: [productSkuPrefix + id of the Entra ID group].
#
# Requirements: App registration with certificate and the application permissions Group.Read.All and GroupMember.Read.All.
#####################################################
$VerbosePreference = "SilentlyContinue"
$informationPreference = "Continue"
$WarningPreference = "Continue"

# Set TLS to accept TLS, TLS 1.1 and TLS 1.2
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls12

######################################################################################
# Connection Configuration - Set up connection credentials
######################################################################################
# HelloID API connection (required)
$helloIDPortalBaseUrl = $portalBaseUrl # When running from HelloID, set from default Global Variable
$helloIDPortalApiKey = $portalApiKey # When running from HelloID, set from default Global Variable
$helloIDPortalApiSecret = $portalApiSecret # When running from HelloID, set from default Global Variable

# Entra ID (required)
$msGraphBaseUri = "https://graph.microsoft.com/" # Fixed value
# $EntraIdTenantId = "" # Set from Global Variable
# $EntraIdAppId = "" # Set from Global Variable
# $EntraIdCertificateBase64String = "" # Set from Global Variable
# $EntraIdCertificatePassword = "" # Set from Global Variable
######################################################################################

######################################################################################
# Script Behavior - Change only when testing/troubleshooting
######################################################################################
$dryRun = $true # If $true, shows what would happen without making changes. Set to $false to actually perform actions
$verboseLogging = $false # If $true, logs every action (generates lots of log data)

# Test run settings - Limit the run to a few products (useful for testing). Only these products are queried, granted and revoked.
$testRun = $false # If $true, the scope is limited with the settings below and every planned change is logged
$testRunProducts = @() # Optional, product SKUs or product names to test. Example: @("Application Foo"). When empty, the first $testRunMaxProducts products are used
$testRunMaxProducts = 1 # Maximum number of products in a test run when $testRunProducts is empty (minimum 1)
######################################################################################

######################################################################################
# Safety thresholds
######################################################################################
# The run is blocked (nothing is changed) when the number of planned changes is at or above the threshold ( $null = no limit, 0 = always blocked )
# With $dryRun = $true a warning is logged instead of blocking, so the effect can be checked
$grantThreshold = 1000 # Number of productassignments to grant
$revokeThreshold = 500 # Number of productassignments to revoke
######################################################################################

######################################################################################
# Source Data Selection - Which products and groups to sync
######################################################################################
# HelloID Self service Product Configuration
$productSkuPrefix = "ENTRAGRP" # The product SKU is [prefix + id of the Entra ID group]. Only products with this prefix are in scope ($null or empty = no prefix)
$powerShellActionName = "Add-EntraIDUserToEntraIDGroup" # Name of the grant action of the products (only used when $checkProductActions = $true)
$commentRequired = $false # Set to $true if comment is configured as required

# $true: only enabled products are in scope (productassignments of disabled products are not synchronized, so they are neither granted nor revoked)
# $false: enabled and disabled products are in scope
$onlyEnabledProducts = $true

# $true: the actions of every product are queried (one API call per product) and only products with the action [$powerShellActionName] are in scope
# $false: every product with the SKU prefix is in scope without querying its actions (faster, there is no check that the grant action exists)
$checkProductActions = $true

# Entra ID Configuration
# Optional: additional $filter expression to limit which groups are synced, combined with 'and' to the base group filter.
# Set to $null to query all manageable groups.
# Example: "startswith(displayName,'department_')"
# Reference: https://learn.microsoft.com/en-us/graph/filter-query-parameter
$entraIDGroupsSearchFilter = "startswith(displayName,'department_')"

# Correlation Configuration
# NOTE: Currently not used by this script (the product SKU contains the group), kept for compatibility with the Entra ID Groups to Products Sync
$powerShellActionVariableCorrelationProperty = "GroupId"
# The name of the property of Entra ID groups to match to the group in the product SKU
$entraIDGroupCorrelationProperty = "id"
# The name of the property of Entra ID users to match to HelloID users
$entraIDUserCorrelationProperty = "userPrincipalName" # note when using the AD sync use "userPrincipalName" in combination with $helloIDUserCorrelationProperty = "userName"
# The name of the property of HelloID users to match to Entra ID users
# if using userAttributes, make sure to use it like this : userAttributes_<attributename> (userAttributes. will not work!)
$helloIDUserCorrelationProperty = "userName" # Note, only works for Entra ID synced users. Example for local AD synced users: "userName"
######################################################################################

switch ($verboseLogging) {
    $true { $VerbosePreference = "Continue" }
    $false { $VerbosePreference = "SilentlyContinue" }
}

#region functions
function Write-StatusMessage {
    <#
    .SYNOPSIS
    Writes a status message to the appropriate logging system.

    .DESCRIPTION
    When running locally: Uses native PowerShell cmdlets (Write-Information, Write-Warning, Write-Error)
    When running in HelloID: Uses HelloID's native Hid-Write-Status function
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Message,

        [Parameter(Mandatory = $true)]
        [String]
        $Event
    )

    if ($null -eq $portalBaseUrl) {
        # Running locally - use native PowerShell cmdlets
        switch ($Event) {
            "Information" { Write-Information ($Message) -InformationAction Continue }
            "Warning" { Write-Warning ($Message) -WarningAction Continue }
            "Success" { Write-Information ($Message) -InformationAction Continue }
            "Error" { Write-Error ($Message) -ErrorAction Continue }
            "Critical" { Write-Error ($Message) -ErrorAction Continue }
            "Failed" { Write-Error ($Message) -ErrorAction Continue }
        }
    }
    else {
        # Running in HelloID - use native HelloID function
        Hid-Write-Status -Message $Message -Event $Event
    }
}

function Write-SummaryMessage {
    <#
    .SYNOPSIS
    Writes a summary message to the appropriate logging system.

    .DESCRIPTION
    When running locally: Uses native PowerShell cmdlets (Write-Information, Write-Warning, Write-Error)
    When running in HelloID: Uses HelloID's native Hid-Write-Summary function
    #>
    [cmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Message,

        [Parameter(Mandatory = $true)]
        [String]
        $Event
    )

    if ($null -eq $portalBaseUrl) {
        # Running locally - use native PowerShell cmdlets
        switch ($Event) {
            "Information" { Write-Information ($Message) -InformationAction Continue }
            "Warning" { Write-Warning ($Message) -WarningAction Continue }
            "Success" { Write-Information ($Message) -InformationAction Continue }
            "Error" { Write-Error ($Message) -ErrorAction Continue }
            "Critical" { Write-Error ($Message) -ErrorAction Continue }
            "Failed" { Write-Error ($Message) -ErrorAction Continue }
        }
    }
    else {
        # Running in HelloID - use native HelloID function
        Hid-Write-Summary -Message $Message -Event $Event
    }
}

function Resolve-HelloIDError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq "System.Net.WebException") {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            $errorDetailsObject = ($httpErrorObj.ErrorDetails | ConvertFrom-Json)
            # error message can be either in [resultMsg] or [message] or [textResult] or [error] (Microsoft Graph: [error].[message])
            if ([bool]($errorDetailsObject.PSobject.Properties.name -eq "resultMsg")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.resultMsg
            }
            elseif ([bool]($errorDetailsObject.PSobject.Properties.name -eq "message")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.message
            }
            elseif ([bool]($errorDetailsObject.PSobject.Properties.name -eq "textResult")) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.textResult
            }
            elseif ([bool]($errorDetailsObject.PSobject.Properties.name -eq "error")) {
                if (-not [string]::IsNullOrEmpty($errorDetailsObject.error.message)) {
                    $httpErrorObj.FriendlyMessage = $errorDetailsObject.error.message
                }
                else {
                    $httpErrorObj.FriendlyMessage = $errorDetailsObject.error
                }
            }
            else {
                $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails # Temporarily assignment
            }
        }
        catch {
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
        }
        Write-Output $httpErrorObj
    }
}

function Invoke-HelloIDRestMethod {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Method,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Uri,

        [object]
        $Body,

        [string]
        $ContentType = "application/json",

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]
        $Headers,

        [Parameter()]
        [Boolean]
        $UsePaging = $false,

        [Parameter()]
        [Int]
        $Skip = 0,

        [Parameter()]
        [Int]
        $Take = 1000
    )

    process {
        try {
            $splatParams = @{
                Uri             = $Uri
                Headers         = $Headers
                Method          = $Method
                ContentType     = $ContentType
                UseBasicParsing = $true
                Verbose         = $false
                ErrorAction     = "Stop"
            }

            if ($Body) {
                $splatParams["Body"] = ([System.Text.Encoding]::UTF8.GetBytes($Body))
            }

            if ($UsePaging -eq $true) {
                $result = [System.Collections.ArrayList]@()
                $startUri = $splatParams.Uri
                do {
                    # Determine separator based on whether URI already contains query parameters
                    $separator = if ($startUri -match '\?') { '&' } else { '?' }
                    $splatParams["Uri"] = $startUri + "$($separator)take=$($take)&skip=$($skip)"
                    $response = (Invoke-RestMethod @splatParams)
                    if ([bool]($response.PSobject.Properties.name -eq "data")) {
                        $response = $response.data
                    }
                    if ([bool]($response.PSobject.Properties.name -eq "pageData")) {
                        $response = $response.pageData
                    }
                    if ($response -is [array]) {
                        [void]$result.AddRange($response)
                    }
                    else {
                        [void]$result.Add($response)
                    }

                    $skip += $take
                } while (($response | Measure-Object).Count -eq $take)
            }
            else {
                $result = Invoke-RestMethod @splatParams
            }

            Write-Output $result
        }
        catch {
            throw $_
        }
    }
}

function Resolve-ErrorMessage {
    <#
    .SYNOPSIS
    Translates an error into a warning message (technical details) and an error message (for the summary).
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject,

        [Parameter(Mandatory)]
        [string]
        $ActionMessage
    )
    process {
        if ($($ErrorObject.Exception.GetType().FullName -eq "Microsoft.PowerShell.Commands.HttpResponseException") -or
            $($ErrorObject.Exception.GetType().FullName -eq "System.Net.WebException")) {
            $errorObj = Resolve-HelloIDError -ErrorObject $ErrorObject
            $warningMessage = "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
            $errorMessage = "Error $($ActionMessage). Error: $($errorObj.FriendlyMessage)"
        }
        else {
            $warningMessage = "Error at Line '$($ErrorObject.InvocationInfo.ScriptLineNumber)': $($ErrorObject.InvocationInfo.Line). Error: $($ErrorObject.Exception.Message)"
            $errorMessage = "Error $($ActionMessage). Error: $($ErrorObject.Exception.Message)"
        }

        Write-Output ([PSCustomObject]@{
                WarningMessage = $warningMessage
                ErrorMessage   = $errorMessage
            })
    }
}

function Get-MSEntraAccessToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        $Certificate,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $AppId,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $TenantId
    )
    try {
        # Get the DER encoded bytes of the certificate
        $derBytes = $Certificate.RawData

        # Compute the SHA-256 hash of the DER encoded bytes
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha256.ComputeHash($derBytes)
        $base64Thumbprint = [System.Convert]::ToBase64String($hashBytes).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Create a JWT (JSON Web Token) header
        $header = @{
            'alg'      = 'RS256'
            'typ'      = 'JWT'
            'x5t#S256' = $base64Thumbprint
        } | ConvertTo-Json
        $base64Header = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($header))

        # Calculate the Unix timestamp (seconds since 1970-01-01T00:00:00Z) for 'exp', 'nbf' and 'iat'
        $currentUnixTimestamp = [math]::Round(((Get-Date).ToUniversalTime() - ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime()).TotalSeconds)

        # Create a JWT payload
        $payload = [Ordered]@{
            'iss' = "$($AppId)"
            'sub' = "$($AppId)"
            'aud' = "https://login.microsoftonline.com/$($TenantId)/oauth2/token"
            'exp' = ($currentUnixTimestamp + 3600) # Expires in 1 hour
            'nbf' = ($currentUnixTimestamp - 300) # Not before 5 minutes ago
            'iat' = $currentUnixTimestamp
            'jti' = [Guid]::NewGuid().ToString()
        } | ConvertTo-Json
        $base64Payload = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($payload)).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Extract the private key from the certificate
        $rsaPrivate = $Certificate.PrivateKey
        $rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new()
        $rsa.ImportParameters($rsaPrivate.ExportParameters($true))

        # Sign the JWT
        $signatureInput = "$base64Header.$base64Payload"
        $signature = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($signatureInput), 'SHA256')
        $base64Signature = [System.Convert]::ToBase64String($signature).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Create the JWT token
        $jwtToken = "$($base64Header).$($base64Payload).$($base64Signature)"

        $createEntraAccessTokenBody = @{
            grant_type            = 'client_credentials'
            client_id             = $AppId
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion      = $jwtToken
            resource              = 'https://graph.microsoft.com'
        }

        $createEntraAccessTokenSplatParams = @{
            Uri         = "https://login.microsoftonline.com/$($TenantId)/oauth2/token"
            Body        = $createEntraAccessTokenBody
            Method      = 'POST'
            ContentType = 'application/x-www-form-urlencoded'
            Verbose     = $false
            ErrorAction = 'Stop'
        }

        $createEntraAccessTokenResponse = Invoke-RestMethod @createEntraAccessTokenSplatParams
        Write-Output $createEntraAccessTokenResponse.access_token
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Get-MSEntraCertificate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $CertificateBase64String,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $CertificatePassword
    )
    try {
        $rawCertificate = [system.convert]::FromBase64String($CertificateBase64String)
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rawCertificate, $CertificatePassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
        Write-Output $certificate
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Invoke-MSGraphPagedRequest {
    <#
    .SYNOPSIS
    Queries a Microsoft Graph collection and follows @odata.nextLink until all pages are retrieved.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Uri,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]
        $Headers
    )
    process {
        $result = [System.Collections.Generic.List[object]]::New()
        $nextUri = $Uri
        while (-not [string]::IsNullOrEmpty($nextUri)) {
            $response = Invoke-RestMethod -Uri $nextUri -Headers $Headers -Method "GET" -Verbose:$false -ErrorAction "Stop"
            if ($null -ne $response.value) {
                $result.AddRange([object[]]@($response.value))
            }
            $nextUri = $response.'@odata.nextLink'
        }

        Write-Output $result -NoEnumerate
    }
}

#endregion functions

#region script
try {
    #region Initialize and validate
    $actionMessage = "validating configuration"

    Write-StatusMessage -Event Information -Message "Starting synchronization of Entra ID groupmemberships to HelloID Self service Productassignments"

    if ($dryRun -eq $true) {
        Write-StatusMessage -Event Warning -Message "DryRun is enabled: no changes will be made"
    }

    if ([string]::IsNullOrEmpty($helloIDPortalBaseUrl) -or [string]::IsNullOrEmpty($helloIDPortalApiKey) -or [string]::IsNullOrEmpty($helloIDPortalApiSecret)) {
        throw "The HelloID API connection is not configured. Make sure the HelloID portal base url, API key and API secret are set"
    }

    if ([string]::IsNullOrEmpty($EntraIdTenantId) -or [string]::IsNullOrEmpty($EntraIdAppId) -or [string]::IsNullOrEmpty($EntraIdCertificateBase64String) -or [string]::IsNullOrEmpty($EntraIdCertificatePassword)) {
        throw "The Entra ID connection is not configured. Make sure EntraIdTenantId, EntraIdAppId, EntraIdCertificateBase64String and EntraIdCertificatePassword are set"
    }

    if ([string]::IsNullOrEmpty($powerShellActionName)) {
        throw "powerShellActionName must be configured"
    }

    if ([string]::IsNullOrEmpty($helloIDUserCorrelationProperty) -or [string]::IsNullOrEmpty($entraIDUserCorrelationProperty) -or [string]::IsNullOrEmpty($entraIDGroupCorrelationProperty)) {
        throw "helloIDUserCorrelationProperty, entraIDUserCorrelationProperty and entraIDGroupCorrelationProperty must be configured"
    }

    if ($testRun -eq $true) {
        Write-StatusMessage -Event Warning -Message "Test run is enabled: the scope is limited to the configured products"

        if (($testRunProducts | Measure-Object).Count -eq 0 -and ($testRunMaxProducts -isnot [int] -or $testRunMaxProducts -lt 1)) {
            throw "testRunMaxProducts must be a number of 1 or higher when testRunProducts is empty"
        }
    }

    $helloIDPortalBaseUrl = "$helloIDPortalBaseUrl".TrimEnd("/")

    # Create authorization headers with HelloID API key
    $actionMessage = "creating authorization headers with HelloID API key"

    $pair = "$($helloIDPortalApiKey):$($helloIDPortalApiSecret)"
    $base64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pair))
    $helloIDHeaders = @{ "authorization" = "Basic $base64" }

    Write-Verbose "Created authorization headers with HelloID API key"
    #endregion Initialize and validate

    #region Get HelloID data
    Write-StatusMessage -Event Information -Message "------[HelloID]------"

    # Get HelloID Self service products
    $actionMessage = "querying Self service products from HelloID"

    $getHelloIDProductsSplatParams = @{
        Uri     = "$($helloIDPortalBaseUrl)/api/v1/selfservice/products"
        Method  = "GET"
        Headers = $helloIDHeaders
    }
    $helloIDSelfServiceProducts = Invoke-HelloIDRestMethod @getHelloIDProductsSplatParams

    Write-StatusMessage -Event Success -Message "Successfully queried Self service products from HelloID. Result count: $(($helloIDSelfServiceProducts | Measure-Object).Count)"

    # Filter for products with specified SKU prefix
    $actionMessage = "filtering products with specified SKU prefix [$productSkuPrefix]"

    $helloIDSelfServiceProductsInScope = @($helloIDSelfServiceProducts | Where-Object { $_.code -like "$productSkuPrefix*" -and ($onlyEnabledProducts -ne $true -or $_.isEnabled -eq $true) })

    if ($testRun -eq $true -and ($testRunProducts | Measure-Object).Count -ge 1) {
        $helloIDSelfServiceProductsInScope = @($helloIDSelfServiceProductsInScope | Where-Object { $_.code -in $testRunProducts -or $_.name -in $testRunProducts })
    }

    Write-StatusMessage -Event Success -Message "Successfully filtered Self service products with SKU prefix [$productSkuPrefix] (only enabled products: $onlyEnabledProducts). Result count: $(($helloIDSelfServiceProductsInScope | Measure-Object).Count)"

    # Get HelloID users
    $actionMessage = "querying users from HelloID"

    $getHelloIDUsersSplatParams = @{
        Uri       = "$($helloIDPortalBaseUrl)/api/v1/users"
        Method    = "GET"
        Headers   = $helloIDHeaders
        UsePaging = $true
    }
    $helloIDUsers = Invoke-HelloIDRestMethod @getHelloIDUsersSplatParams

    $helloIDUsers = @($helloIDUsers | Where-Object { $_.isDeleted -ne $true })

    # Transform userAttributes and add to the user object directly
    foreach ($helloIDUser in $helloIDUsers) {
        if ($null -ne $helloIDUser.userAttributes) {
            foreach ($userAttribute in $helloIDUser.userAttributes) {
                if (-not [string]::IsNullOrEmpty($userAttribute)) {
                    foreach ($property in $userAttribute.PSObject.Properties) {
                        # Add a property for each field in object
                        $helloIDUser | Add-Member -MemberType NoteProperty -Name ("userAttributes_" + $property.Name) -Value $property.Value -Force
                    }
                }
            }

            # Remove unneccesary fields from object (to avoid unneccesary large objects)
            $helloIDUser.PSObject.Properties.Remove("userAttributes")
        }
    }

    # Create indexed hashtable for fast user lookups (hashtable keys are case-insensitive, the first user wins when a value is not unique)
    $helloIDUsersGrouped = @{}
    foreach ($helloIDUser in $helloIDUsers) {
        $helloIDUserCorrelationValue = "$($helloIDUser.$helloIDUserCorrelationProperty)"
        if ([string]::IsNullOrEmpty($helloIDUserCorrelationValue)) {
            continue
        }

        if ($helloIDUsersGrouped.ContainsKey($helloIDUserCorrelationValue)) {
            Write-Verbose "Multiple HelloID users found with $helloIDUserCorrelationProperty [$helloIDUserCorrelationValue]. Only the first one is used"
        }
        else {
            $helloIDUsersGrouped[$helloIDUserCorrelationValue] = $helloIDUser
        }
    }

    Write-StatusMessage -Event Success -Message "Successfully queried users from HelloID (after filtering out deleted users and users without a value for [$helloIDUserCorrelationProperty]). Result count: $($helloIDUsersGrouped.Keys.Count)"

    # Get actions of the products, only products with the specified grant action are in scope
    $actionMessage = "querying actions of the Self service products from HelloID"

    $productsInScope = [System.Collections.Generic.List[object]]::New()
    foreach ($helloIDSelfServiceProductInScope in $helloIDSelfServiceProductsInScope) {
        $productHasAction = $true
        if ($checkProductActions -eq $true) {
            $actionMessage = "querying actions of Self service product [$($helloIDSelfServiceProductInScope.name)] with GUID [$($helloIDSelfServiceProductInScope.selfServiceProductGUID)] from HelloID"

            $getHelloIDProductSplatParams = @{
                Uri     = "$($helloIDPortalBaseUrl)/api/v1/products/$($helloIDSelfServiceProductInScope.selfServiceProductGUID)"
                Method  = "GET"
                Headers = $helloIDHeaders
            }
            $helloIDSelfServiceProduct = Invoke-HelloIDRestMethod @getHelloIDProductSplatParams

            # Check the actions of all "grant" states
            $helloIDSelfServiceProductActions = @($helloIDSelfServiceProduct.onRequest) + @($helloIDSelfServiceProduct.onApprove)
            $productHasAction = $powerShellActionName -in $helloIDSelfServiceProductActions.name
        }

        if ($productHasAction -eq $true) {
            [void]$productsInScope.Add([PSCustomObject]@{
                    productId = "$($helloIDSelfServiceProductInScope.selfServiceProductGUID)"
                    name      = $helloIDSelfServiceProductInScope.name
                    code      = $helloIDSelfServiceProductInScope.code
                })
        }
        else {
            Write-Verbose "Self service product [$($helloIDSelfServiceProductInScope.name)] has no action with name [$powerShellActionName] and is out of scope"
        }

        if ($testRun -eq $true -and ($testRunProducts | Measure-Object).Count -eq 0 -and $productsInScope.Count -ge $testRunMaxProducts) {
            break
        }
    }

    if ($testRun -eq $true) {
        Write-StatusMessage -Event Warning -Message "Test run: limited to [$($productsInScope.Count)] product(s): $(($productsInScope.name) -join ', ')"
    }

    Write-StatusMessage -Event Success -Message "Successfully queried actions of Self service products from HelloID (products with action [$powerShellActionName], action check enabled: $checkProductActions). Result count: $($productsInScope.Count)"

    if ($productsInScope.Count -eq 0) {
        Write-SummaryMessage -Event "Warning" -Message "No Self service products in scope have been found. No productassignments have been changed"
        exit
    }

    # Get HelloID productassignments
    $actionMessage = "querying productassignments from HelloID"

    $getHelloIDProductassignmentsSplatParams = @{
        Uri       = "$($helloIDPortalBaseUrl)/api/v1/product-assignment"
        Method    = "GET"
        Headers   = $helloIDHeaders
        UsePaging = $true
    }
    $helloIDSelfServiceProductassignments = Invoke-HelloIDRestMethod @getHelloIDProductassignmentsSplatParams

    # Filter for productassignments of the products in scope and create indexed hashtable for fast lookups per product
    $actionMessage = "filtering productassignments of the products in scope"

    $productIdsInScope = @{}
    foreach ($productInScope in $productsInScope) {
        $productIdsInScope[$productInScope.productId] = $true
    }

    $helloIDSelfServiceProductassignmentsInScopeGrouped = @{}
    $helloIDSelfServiceProductassignmentsInScopeCount = 0
    foreach ($helloIDSelfServiceProductassignment in $helloIDSelfServiceProductassignments) {
        if (-not [string]::IsNullOrEmpty($helloIDSelfServiceProductassignment.returnDate)) {
            continue
        }

        $productAssignmentProductId = "$($helloIDSelfServiceProductassignment.productGuid)"
        if (-not $productIdsInScope.ContainsKey($productAssignmentProductId)) {
            continue
        }

        if (-not $helloIDSelfServiceProductassignmentsInScopeGrouped.ContainsKey($productAssignmentProductId)) {
            $helloIDSelfServiceProductassignmentsInScopeGrouped[$productAssignmentProductId] = [System.Collections.Generic.List[object]]::New()
        }
        [void]$helloIDSelfServiceProductassignmentsInScopeGrouped[$productAssignmentProductId].Add($helloIDSelfServiceProductassignment)
        $helloIDSelfServiceProductassignmentsInScopeCount++
    }

    Write-StatusMessage -Event Success -Message "Successfully queried productassignments from HelloID (after filtering for active productassignments of the products in scope). Result count: $helloIDSelfServiceProductassignmentsInScopeCount"
    #endregion Get HelloID data

    #region Get Entra ID data
    Write-StatusMessage -Event Information -Message "------[Entra ID]-----------"

    # Convert base64 certificate string to certificate object
    $actionMessage = "converting base64 certificate string to certificate object"
    $certificate = Get-MSEntraCertificate -CertificateBase64String $EntraIdCertificateBase64String -CertificatePassword $EntraIdCertificatePassword
    Write-Verbose "Converted base64 certificate string to certificate object"

    # Create access token
    $actionMessage = "creating Entra ID access token"
    $entraToken = Get-MSEntraAccessToken -Certificate $certificate -AppId $EntraIdAppId -TenantId $EntraIdTenantId
    Write-Verbose "Created access token"

    # Create headers
    $entraHeaders = @{
        "Authorization"    = "Bearer $($entraToken)"
        "Accept"           = "application/json"
        "Content-Type"     = "application/json"
        "ConsistencyLevel" = "eventual" # Needed to filter on specific attributes (https://docs.microsoft.com/en-us/graph/aad-advanced-queries)
    }

    # Get Entra ID groups
    # Docs: https://learn.microsoft.com/en-us/graph/api/group-list
    $actionMessage = "querying Entra ID groups that match filter [$entraIDGroupsSearchFilter]"

    $entraIDGroupProperties = @($entraIDGroupCorrelationProperty, "displayName", "description", "onPremisesSyncEnabled", "groupTypes")
    $entraIDGroupSelect = "`$select=$($entraIDGroupProperties -join ",")"

    $m365GroupFilter = "groupTypes/any(c:c+eq+'Unified')"
    $securityGroupFilter = "NOT(groupTypes/any(c:c+eq+'DynamicMembership')) and onPremisesSyncEnabled eq null and mailEnabled eq false and securityEnabled eq true"
    $managableGroupsFilter = "($m365GroupFilter or $securityGroupFilter)"
    if (-not [string]::IsNullOrEmpty($entraIDGroupsSearchFilter)) {
        $managableGroupsFilter = "$managableGroupsFilter and $entraIDGroupsSearchFilter"
    }

    $entraIDGroups = Invoke-MSGraphPagedRequest -Uri "$($msGraphBaseUri)/v1.0/groups?`$filter=$managableGroupsFilter&$entraIDGroupSelect&`$top=999&`$count=true" -Headers $entraHeaders

    if (($entraIDGroups | Measure-Object).Count -eq 0) {
        throw "No Entra ID Groups have been found"
    }

    # Create indexed hashtable for fast group lookups (hashtable keys are case-insensitive)
    $entraIDGroupsGrouped = @{}
    $entraIDGroupValuesNotUnique = @{}
    foreach ($entraIDGroup in $entraIDGroups) {
        $entraIDGroupCorrelationValue = "$($entraIDGroup.$entraIDGroupCorrelationProperty)"
        if ([string]::IsNullOrEmpty($entraIDGroupCorrelationValue)) {
            continue
        }

        if ($entraIDGroupsGrouped.ContainsKey($entraIDGroupCorrelationValue)) {
            $entraIDGroupValuesNotUnique[$entraIDGroupCorrelationValue] = $true
        }
        else {
            $entraIDGroupsGrouped[$entraIDGroupCorrelationValue] = $entraIDGroup
        }
    }

    Write-StatusMessage -Event Success -Message "Successfully queried Entra ID groups. Result count: $(($entraIDGroups | Measure-Object).Count)"

    # Resolve the Entra ID group of each product (via the group in the product SKU)
    # NOTE: This is done before querying the members, so only the members of the groups that are needed are queried
    $actionMessage = "resolving Entra ID groups of the products"

    $productEntraIDGroups = @{}
    $productsSkipped = [System.Collections.Generic.List[object]]::New()
    foreach ($productInScope in $productsInScope) {
        $entraIDGroupGuid = [Guid]::Empty
        if ([string]::IsNullOrEmpty($productInScope.code) -or -not [Guid]::TryParse($productInScope.code.Substring("$productSkuPrefix".Length), [ref]$entraIDGroupGuid)) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: No valid Entra ID group $entraIDGroupCorrelationProperty found in SKU [$($productInScope.code)]"
            [void]$productsSkipped.Add($productInScope)
            continue
        }

        if ($entraIDGroupValuesNotUnique.ContainsKey("$($entraIDGroupGuid)")) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: Multiple Entra ID groups found with $entraIDGroupCorrelationProperty [$($entraIDGroupGuid)]. Please correct this so the $entraIDGroupCorrelationProperty of the Entra ID group is unique. No productassignments are changed for this product"
            [void]$productsSkipped.Add($productInScope)
            continue
        }

        if (-not $entraIDGroupsGrouped.ContainsKey("$($entraIDGroupGuid)")) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: No Entra ID group found with $entraIDGroupCorrelationProperty [$($entraIDGroupGuid)]. No productassignments are changed for this product"
            [void]$productsSkipped.Add($productInScope)
            continue
        }

        $productEntraIDGroups[$productInScope.productId] = $entraIDGroupsGrouped["$($entraIDGroupGuid)"]
    }

    # Get the members of the groups that are needed (one query per group, each group only once)
    # Docs: https://learn.microsoft.com/en-us/graph/api/group-list-members
    # Only members that exist in HelloID are kept. Groups of which the members could not be queried are skipped, to prevent wrongly revoking productassignments
    $actionMessage = "querying members of the Entra ID groups"

    $entraIDGroupMemberProperties = @($entraIDUserCorrelationProperty, "displayName")
    $entraIDGroupMemberSelect = "`$select=$($entraIDGroupMemberProperties -join ",")"

    $entraIDGroupMembersGrouped = @{} # Group correlation value -> correlation values of the members that exist in HelloID
    $entraIDGroupsWithMembersQueryError = @{}
    $totalEntraIDGroupMembers = 0
    foreach ($entraIDGroup in $productEntraIDGroups.Values) {
        $entraIDGroupCorrelationValue = "$($entraIDGroup.$entraIDGroupCorrelationProperty)"
        if ($entraIDGroupMembersGrouped.ContainsKey($entraIDGroupCorrelationValue) -or $entraIDGroupsWithMembersQueryError.ContainsKey($entraIDGroupCorrelationValue)) {
            continue # Already queried for another product
        }

        $actionMessage = "querying members of Entra ID group [$($entraIDGroup.displayName) ($entraIDGroupCorrelationValue)]"

        try {
            $entraIDGroupMembers = Invoke-MSGraphPagedRequest -Uri "$($msGraphBaseUri)/v1.0/groups/$($entraIDGroup.id)/members?&$entraIDGroupMemberSelect&`$top=999&`$count=true" -Headers $entraHeaders

            # Filter for users that exist in HelloID (hashtable keys are case-insensitive and unique)
            $entraIDGroupMemberValues = @{}
            foreach ($entraIDGroupMember in $entraIDGroupMembers) {
                $entraIDUserCorrelationValue = "$($entraIDGroupMember.$entraIDUserCorrelationProperty)"
                if (-not [string]::IsNullOrEmpty($entraIDUserCorrelationValue) -and $helloIDUsersGrouped.ContainsKey($entraIDUserCorrelationValue)) {
                    $entraIDGroupMemberValues[$entraIDUserCorrelationValue] = $true
                }
            }

            $entraIDGroupMembersGrouped[$entraIDGroupCorrelationValue] = @($entraIDGroupMemberValues.Keys)
            $totalEntraIDGroupMembers += $entraIDGroupMemberValues.Count

            Write-Verbose "Successfully queried members of Entra ID group [$($entraIDGroup.displayName) ($entraIDGroupCorrelationValue)]. Result count: $($entraIDGroupMemberValues.Count)"
        }
        catch {
            $entraIDGroupsWithMembersQueryError[$entraIDGroupCorrelationValue] = $true
            $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage
            Write-Verbose $errorMessages.WarningMessage
            Write-StatusMessage -Event Error -Message "$($errorMessages.ErrorMessage). The group will be skipped, no productassignments will be changed for the product(s) of this group"
        }
    }

    Write-StatusMessage -Event Success -Message "Successfully queried members of [$($entraIDGroupMembersGrouped.Keys.Count)] Entra ID groups (after filtering for users that exist in HelloID). Result count: $totalEntraIDGroupMembers"
    #endregion Get Entra ID data

    #region Calculate productassignments
    Write-StatusMessage -Event Information -Message "------[Calculations of combined data]------"

    $newProductAssignmentObjects = [System.Collections.Generic.List[object]]::New()
    $obsoleteProductAssignmentObjects = [System.Collections.Generic.List[object]]::New()
    $existingProductAssignmentCount = 0
    $productsCalculatedCount = 0
    $productsMembersQueryErrorCount = 0
    foreach ($productInScope in $productsInScope) {
        $actionMessage = "calculating productassignments of Product [$($productInScope.name)]"

        # Products without resolved groups are skipped (reason is logged above), so no productassignments are revoked by mistake
        if (-not $productEntraIDGroups.ContainsKey($productInScope.productId)) {
            continue
        }

        $entraIDGroupCorrelationValue = "$($productEntraIDGroups[$productInScope.productId].$entraIDGroupCorrelationProperty)"

        # Skip groups of which the members could not be queried
        if ($entraIDGroupsWithMembersQueryError.ContainsKey($entraIDGroupCorrelationValue)) {
            Write-StatusMessage -Event Error -Message "Skipped Product [$($productInScope.name)]: the members of Entra ID group [$($productEntraIDGroups[$productInScope.productId].displayName) ($entraIDGroupCorrelationValue)] could not be queried. No productassignments are changed for this product"
            [void]$productsSkipped.Add($productInScope)
            $productsMembersQueryErrorCount++
            continue
        }

        # Get HelloID users that are member of the group of the product
        $productUsersInScope = @{}
        foreach ($entraIDUserCorrelationValue in $entraIDGroupMembersGrouped[$entraIDGroupCorrelationValue]) {
            $helloIDUser = $helloIDUsersGrouped[$entraIDUserCorrelationValue]
            if ($null -eq $helloIDUser) {
                continue
            }

            $productUsersInScope["$($helloIDUser.userGuid)"] = $helloIDUser
        }

        # Get current productassignments
        $currentProductassignments = @{}
        foreach ($currentProductassignment in $helloIDSelfServiceProductassignmentsInScopeGrouped[$productInScope.productId]) {
            $currentProductassignments["$($currentProductassignment.userGuid)"] = $currentProductassignment
        }

        # Define productassignments to grant
        foreach ($userGuid in $productUsersInScope.Keys) {
            if (-not $currentProductassignments.ContainsKey($userGuid)) {
                [void]$newProductAssignmentObjects.Add([PSCustomObject]@{
                        productGuid            = "$($productInScope.productId)"
                        productName            = "$($productInScope.name)"
                        userGuid               = "$($userGuid)"
                        userName               = "$($productUsersInScope[$userGuid].userName)"
                        source                 = "SyncEntraIDGroupMemberShipsToProductAssignments"
                        executeApprovalActions = $false
                    })
            }
            else {
                $existingProductAssignmentCount++
            }
        }

        # Define productassignments to revoke
        foreach ($userGuid in $currentProductassignments.Keys) {
            if (-not $productUsersInScope.ContainsKey($userGuid)) {
                [void]$obsoleteProductAssignmentObjects.Add([PSCustomObject]@{
                        productGuid            = "$($productInScope.productId)"
                        productName            = "$($productInScope.name)"
                        userGuid               = "$($userGuid)"
                        userName               = "$($currentProductassignments[$userGuid].userName)"
                        source                 = "SyncEntraIDGroupMemberShipsToProductAssignments"
                        executeApprovalActions = $false
                    })
            }
        }

        $productsCalculatedCount++
    }

    Write-StatusMessage -Event Success -Message "Successfully calculated productassignments of [$productsCalculatedCount] Self service products"
    #endregion Calculate productassignments

    #region Log plan and check safety thresholds
    Write-StatusMessage -Event Information -Message "------[Summary]------"

    Write-StatusMessage -Event Information -Message "Total HelloID Self service Product(s) in scope [$($productsInScope.Count)], skipped [$($productsSkipped.Count)]"
    Write-StatusMessage -Event Information -Message "Total HelloID Self service Productassignment(s) already exist (and won't be changed) [$existingProductAssignmentCount]"
    Write-StatusMessage -Event Information -Message "Total HelloID Self service Productassignment(s) to grant [$($newProductAssignmentObjects.Count)]"
    Write-StatusMessage -Event Information -Message "Total HelloID Self service Productassignment(s) to revoke [$($obsoleteProductAssignmentObjects.Count)]"

    $actionMessage = "checking safety thresholds"

    foreach ($threshold in @(
            @{ Name = "grant"; Count = $newProductAssignmentObjects.Count; Limit = $grantThreshold }
            @{ Name = "revoke"; Count = $obsoleteProductAssignmentObjects.Count; Limit = $revokeThreshold }
        )) {
        if ($null -ne $threshold.Limit -and $threshold.Count -ge $threshold.Limit) {
            $thresholdMessage = "Number of productassignments to $($threshold.Name) [$($threshold.Count)] is at or above the threshold [$($threshold.Limit)]"
            if ($dryRun -eq $true) {
                Write-StatusMessage -Event Warning -Message "DryRun: The run would be blocked. $thresholdMessage"
            }
            else {
                Write-StatusMessage -Event Error -Message "$thresholdMessage. No changes have been made"
                Write-SummaryMessage -Event "Failed" -Message "Blocked: $thresholdMessage. No changes have been made"
                exit
            }
        }
    }
    #endregion Log plan and check safety thresholds

    #region Process productassignments
    Write-StatusMessage -Event Information -Message "------[Processing]------------------"

    # Grant productassignments
    $productAssignmentGrantsSuccess = 0
    $productAssignmentGrantsError = 0
    foreach ($newProductAssignmentObject in $newProductAssignmentObjects) {
        $actionMessage = "granting productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"

        try {
            $grantBodyObject = @{
                userGuid               = $newProductAssignmentObject.userGuid
                source                 = $newProductAssignmentObject.source
                executeApprovalActions = $newProductAssignmentObject.executeApprovalActions
            }

            if ($commentRequired -eq $true) {
                $grantBodyObject["comment"] = "Granted by synchronization of Entra ID group memberships to HelloID Self service Productassignments"
            }

            $grantProductassignmentSplatParams = @{
                Uri     = "$($helloIDPortalBaseUrl)/api/v1/product-assignment/$($newProductAssignmentObject.productGuid)"
                Method  = "POST"
                Headers = $helloIDHeaders
                Body    = ($grantBodyObject | ConvertTo-Json)
            }

            if ($dryRun -eq $false) {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: $actionMessage"
                }

                $null = Invoke-HelloIDRestMethod @grantProductassignmentSplatParams
                $productAssignmentGrantsSuccess++

                Write-Verbose "Successfully granted productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"
            }
            else {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: DryRun: Would grant productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"
                }

                Write-Verbose "DryRun: Would grant productassignment for HelloID user [$($newProductAssignmentObject.userName)] to HelloID Self service Product [$($newProductAssignmentObject.productName)]"
            }
        }
        catch {
            $productAssignmentGrantsError++
            $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage
            Write-Verbose $errorMessages.WarningMessage
            Write-StatusMessage -Event Error -Message $errorMessages.ErrorMessage
        }
    }

    # Revoke productassignments
    $productAssignmentRevokesSuccess = 0
    $productAssignmentRevokesError = 0
    foreach ($obsoleteProductAssignmentObject in $obsoleteProductAssignmentObjects) {
        $actionMessage = "revoking productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"

        try {
            $revokeBody = @{
                productGuid            = $obsoleteProductAssignmentObject.productGuid
                userGuid               = $obsoleteProductAssignmentObject.userGuid
                executeApprovalActions = $obsoleteProductAssignmentObject.executeApprovalActions
            } | ConvertTo-Json

            $revokeProductassignmentSplatParams = @{
                Uri     = "$($helloIDPortalBaseUrl)/api/v1/product-assignment/unassign/by-product"
                Method  = "POST"
                Headers = $helloIDHeaders
                Body    = $revokeBody
            }

            if ($dryRun -eq $false) {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: $actionMessage"
                }

                $null = Invoke-HelloIDRestMethod @revokeProductassignmentSplatParams
                $productAssignmentRevokesSuccess++

                Write-Verbose "Successfully revoked productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"
            }
            else {
                if ($testRun -eq $true) {
                    Write-StatusMessage -Event Information -Message "Test run: DryRun: Would revoke productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"
                }

                Write-Verbose "DryRun: Would revoke productassignment for HelloID user [$($obsoleteProductAssignmentObject.userName)] from HelloID Self service Product [$($obsoleteProductAssignmentObject.productName)]"
            }
        }
        catch {
            $productAssignmentRevokesError++
            $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage
            Write-Verbose $errorMessages.WarningMessage
            Write-StatusMessage -Event Error -Message $errorMessages.ErrorMessage
        }
    }
    #endregion Process productassignments

    #region Log result
    $actionMessage = "logging the result"

    $totalProductAssignments = $existingProductAssignmentCount + $newProductAssignmentObjects.Count
    if ($dryRun -eq $true) {
        $resultMessage = "DryRun: Would synchronize Entra ID groupmemberships to [$totalProductAssignments] HelloID Self service Productassignments for [$productsCalculatedCount] HelloID Self service Products. Would grant [$($newProductAssignmentObjects.Count)] and revoke [$($obsoleteProductAssignmentObjects.Count)] productassignments. Skipped [$($productsSkipped.Count)] products"
        Write-StatusMessage -Event Warning -Message $resultMessage
        Write-SummaryMessage -Event "Warning" -Message $resultMessage
    }
    else {
        $resultMessage = "Synchronized Entra ID groupmemberships to HelloID Self service Productassignments for [$productsCalculatedCount] HelloID Self service Products. Granted: success [$productAssignmentGrantsSuccess], error [$productAssignmentGrantsError]. Revoked: success [$productAssignmentRevokesSuccess], error [$productAssignmentRevokesError]. Already existing: [$existingProductAssignmentCount]. Skipped [$($productsSkipped.Count)] products"
        if ($productAssignmentGrantsError -ge 1 -or $productAssignmentRevokesError -ge 1 -or $productsMembersQueryErrorCount -ge 1) {
            # Members query errors are reported as failed (the products were skipped, all other products are processed)
            Write-StatusMessage -Event Error -Message $resultMessage
            Write-SummaryMessage -Event "Failed" -Message $resultMessage
        }
        elseif ($productsSkipped.Count -ge 1) {
            Write-StatusMessage -Event Warning -Message $resultMessage
            Write-SummaryMessage -Event "Warning" -Message $resultMessage
        }
        else {
            Write-StatusMessage -Event Success -Message $resultMessage
            Write-SummaryMessage -Event "Success" -Message $resultMessage
        }
    }
    #endregion Log result
}
catch {
    $errorMessages = Resolve-ErrorMessage -ErrorObject $PSItem -ActionMessage $actionMessage

    Write-StatusMessage -Event "Error" -Message $errorMessages.WarningMessage
    Write-SummaryMessage -Event "Failed" -Message $errorMessages.ErrorMessage
    exit
}
#endregion script
