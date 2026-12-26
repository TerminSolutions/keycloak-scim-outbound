param([switch]$SkipBuild, [switch]$WithLdap,
    [ValidatePattern('^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$')][string]$Subnet,
    [string]$UpgradeFromJar)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$id = [guid]::NewGuid().ToString('N').Substring(0, 12)
$prefix = "scim-review-$id"
$work = Join-Path $root "target/integration-$id"
$network = "$prefix-net"
$pg = "$prefix-pg"
$kc = "$prefix-kc"
$mock = "$prefix-mock"
$ldap = "$prefix-ldap"
$ldapImage = $null
$realm = 'scim-review'
$adminPassword = [guid]::NewGuid().ToString('N')
$dbPassword = [guid]::NewGuid().ToString('N')
$ldapPassword = [guid]::NewGuid().ToString('N')
function Invoke-Docker {
    $Arguments = $args
    $output = & docker @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Docker failed: $($Arguments[0]): $output" }
    return $output
}
function Wait-Until([scriptblock]$Check, [string]$Label, [int]$Seconds = 120, [string]$RunningContainer = '') {
    $end = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        if ($RunningContainer -and (Invoke-Docker inspect $RunningContainer --format '{{.State.Running}}').ToString().Trim() -ne 'true') { throw "Container stopped while waiting for $Label" }
        try { if (& $Check) { return } } catch { }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $end)
    throw "Timeout: $Label"
}
function Assert([bool]$Condition, [string]$Label) { if (-not $Condition) { throw "Assertion failed: $Label" } }
function Refresh-AdminToken([switch]$Force) {
    if (-not $Force -and $script:headers -and [DateTime]::UtcNow -lt $script:adminTokenExpiresAt.AddSeconds(-10)) { return }
    $response = Invoke-RestMethod -Method Post "$base/realms/master/protocol/openid-connect/token" -Body @{ grant_type = 'password'; client_id = 'admin-cli'; username = 'review-admin'; password = $adminPassword }
    $script:headers = @{ Authorization = "Bearer $($response.access_token)" }
    $script:adminTokenExpiresAt = [DateTime]::UtcNow.AddSeconds([int]$response.expires_in)
}
function Admin([string]$Method, [string]$Path, $Body = $null) {
    Refresh-AdminToken
    $params = @{ Method = $Method; Uri = "$base/admin/realms/$realm/$Path"; Headers = $headers }
    if ($null -ne $Body) { $params.ContentType = 'application/json'; $params.Body = ConvertTo-Json -Depth 30 -InputObject $Body -Compress }
    Invoke-RestMethod @params
}
function State { Invoke-RestMethod "$scim/_state" }
function Users([string]$Provider) { @((State).databases.$Provider.Users.PSObject.Properties.Value) }
function Groups([string]$Provider) { @((State).databases.$Provider.Groups.PSObject.Properties.Value) }
function Add-User([string]$Name, [string]$Email) {
    Admin POST 'users' @{ username = $Name; email = $Email; firstName = 'Alice'; lastName = 'Test'; enabled = $true } | Out-Null
    return (Admin GET "users?username=$Name&exact=true")[0].id
}
function New-Target([string]$Provider, [bool]$GroupSync, [string]$Filter = '') {
    $realmId = (Admin GET '').id
    Admin POST 'components' @{ name = "target-$Provider"; providerId = 'keycloak-scim-outbound'; providerType = 'org.keycloak.storage.UserStorageProvider';
        parentId = $realmId; config = @{ baseUrl = @("http://127.0.0.1:8090/$Provider"); token = @('test-token'); profile = @($Provider);
            allowLoopbackHttp = @('true'); discoverSchema = @('true'); userNameStrategy = @('email');
            syncGroups = @($GroupSync.ToString().ToLowerInvariant()); filterGroup = @($Filter) } } | Out-Null
    return (Admin GET 'components').Where({ $_.name -eq "target-$Provider" })[0].id
}
try {
    Push-Location $root
    if (-not $SkipBuild) { & mvn -q clean package; if ($LASTEXITCODE -ne 0) { throw 'Build failed' } }
    $pom = [xml](Get-Content -LiteralPath (Join-Path $root 'pom.xml') -Raw)
    $keycloakVersion = $pom.project.properties.'keycloak.version'
    $keycloakImage = "quay.io/keycloak/keycloak:$keycloakVersion"
    $postgresImage = 'postgres:18.7-trixie'
    $scimImage = 'node:26.15.1-alpine3.25'
    $jar = Join-Path $root "target/$($pom.project.artifactId)-$($pom.project.version).jar"
    if (-not (Test-Path -LiteralPath $jar)) { throw 'The exact project-version JAR has not been built' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($jar)
    try {
        $reader = [IO.StreamReader]::new($archive.GetEntry('META-INF/MANIFEST.MF').Open())
        try { $manifest = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($manifest -notmatch "(?m)^Keycloak-Version: $([regex]::Escape($keycloakVersion))\r?$" -or
            $manifest -notmatch "(?m)^Implementation-Version: $([regex]::Escape($pom.project.version))\r?$") {
            throw 'JAR metadata does not match the requested project/Keycloak version; rebuild first'
        }
    } finally { $archive.Dispose() }
    New-Item -ItemType Directory -Path $work | Out-Null
    Copy-Item -LiteralPath $jar -Destination (Join-Path $work 'scim.jar')
    $jar = Join-Path $work 'scim.jar'
    [IO.File]::WriteAllText((Join-Path $work 'admin'), $adminPassword)
    [IO.File]::WriteAllText((Join-Path $work 'database'), $dbPassword)
    $start = 'set -e; export KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat /run/secrets/admin)"; export KC_DB_PASSWORD="$(cat /run/secrets/database)"; /opt/keycloak/bin/kc.sh build --db=postgres; exec /opt/keycloak/bin/kc.sh start --optimized --http-enabled=true --hostname-strict=false --db-url=jdbc:postgresql://' + $pg + ':5432/keycloak --db-username=keycloak --bootstrap-admin-username=review-admin --spi-events-listener--keycloak-scim-outbound--background-retries=true --spi-events-listener--keycloak-scim-outbound--background-interval-seconds=10'
    if ($Subnet) { Invoke-Docker network create --subnet $Subnet $network | Out-Null }
    else { Invoke-Docker network create $network | Out-Null }
    if ($WithLdap) {
        $ldapImage = "$prefix-openldap:alpine3.25"
        Invoke-Docker build --pull -t $ldapImage (Join-Path $PSScriptRoot 'ldap') | Out-Null
        [IO.File]::WriteAllText((Join-Path $work 'ldap'), $ldapPassword)
        Invoke-Docker run -d --name $ldap --network $network --mount "type=bind,src=$work/ldap,dst=/run/secrets/ldap,readonly" $ldapImage | Out-Null
        Wait-Until { & docker exec $ldap ldapsearch -x -H ldap://127.0.0.1 -b 'dc=example,dc=test' -s base '(objectClass=*)' dn 2>&1 | Out-Null; $LASTEXITCODE -eq 0 } 'OpenLDAP ready' 90 $ldap
    }
    Invoke-Docker run -d --pull always --name $pg --network $network --tmpfs /var/lib/postgresql --mount "type=bind,src=$work/database,dst=/run/secrets/database,readonly" --env POSTGRES_USER=keycloak --env POSTGRES_DB=keycloak --env POSTGRES_PASSWORD_FILE=/run/secrets/database $postgresImage | Out-Null
    Wait-Until { & docker exec $pg pg_isready -U keycloak -d keycloak 2>&1 | Out-Null; $LASTEXITCODE -eq 0 } 'PostgreSQL ready'
    # Keep the network namespace and port mappings stable when Keycloak restarts.
    Invoke-Docker run -d --pull always --name $mock --network $network -p '127.0.0.1::8080' -p '127.0.0.1::8090' --mount "type=bind,src=$PSScriptRoot/scim-server.mjs,dst=/app/scim-server.mjs,readonly" $scimImage node /app/scim-server.mjs | Out-Null
    $port = (Invoke-Docker port $mock 8080/tcp).ToString().Split(':')[-1]
    $scimPort = (Invoke-Docker port $mock 8090/tcp).ToString().Split(':')[-1]
    $base = "http://127.0.0.1:$port"; $scim = "http://127.0.0.1:$scimPort"
    function Start-Server([string]$Plugin) {
        Invoke-Docker run -d --pull always --name $kc --network "container:$mock" --mount "type=bind,src=$Plugin,dst=/opt/keycloak/providers/scim.jar,readonly" --mount "type=bind,src=$work/admin,dst=/run/secrets/admin,readonly" --mount "type=bind,src=$work/database,dst=/run/secrets/database,readonly" --entrypoint /bin/bash $keycloakImage -c $start | Out-Null
        Wait-Until { (Invoke-WebRequest "$base/realms/master" -SkipHttpErrorCheck).StatusCode -eq 200 } 'Keycloak ready' 240 $kc
        Refresh-AdminToken -Force
    }
    if ($UpgradeFromJar) {
        if ($WithLdap) { throw 'Run migration and LDAP in separate fixtures' }
        Start-Server (Resolve-Path -LiteralPath $UpgradeFromJar).Path
        Invoke-RestMethod -Method Post "$base/admin/realms" -Headers $headers -ContentType 'application/json' -Body '{"realm":"scim-review","enabled":true,"eventsListeners":["keycloak-scim-outbound"]}' | Out-Null
        $realmId = (Admin GET '').id
        Admin POST 'components' @{ name = 'previous'; providerId = 'keycloak-scim-outbound'; providerType = 'org.keycloak.storage.UserStorageProvider';
            parentId = $realmId; config = @{ baseUrl = @('http://127.0.0.1:8090/generic'); token = @('test-token'); userNameStrategy = @('email') } } | Out-Null
        $previous = (Admin GET 'components').Where({ $_.name -eq 'previous' })[0].id
        $source = Add-User 'previous' 'previous@example.com'
        Wait-Until { (Users 'generic').Where({ $_.externalId -eq $source }).Count -eq 1 } 'old plugin creates user'
        $original = (Users 'generic')[0].id
        Invoke-Docker stop $kc | Out-Null
        Invoke-Docker rm -v $kc | Out-Null
        Start-Server $jar
        $config = Admin GET "components/$previous"
        $config.config | Add-Member -NotePropertyName allowLoopbackHttp -NotePropertyValue @('true') -Force
        Admin PUT "components/$previous" $config | Out-Null
        Admin POST "user-storage/$previous/sync?action=triggerFullSync" | Out-Null
        Wait-Until { (Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where target_id='$previous' and source_id='$source' and remote_id='$original' and not pending").ToString().Trim() -eq '1' } 'existing identity bound on migration'
        Admin DELETE "users/$source" | Out-Null
        Wait-Until { (Users 'generic').Where({ $_.id -eq $original -and !$_.active }).Count -eq 1 } 'migrated identity deactivation'
        Assert (@((State).operations.Where({ $_.method -eq 'POST' })).Count -eq 1) 'no duplicate POST after migration'
        Write-Output 'PASS: existing realm, component, PostgreSQL and remote identity preserved across plugin upgrade.'
        return
    }
    Start-Server $jar
    Invoke-RestMethod -Method Post "$base/admin/realms" -Headers $headers -ContentType 'application/json' -Body '{"realm":"scim-review","enabled":true,"eventsListeners":["keycloak-scim-outbound"],"adminEventsEnabled":true,"adminEventsDetailsEnabled":false}' | Out-Null
    $target = New-Target 'passbolt' $false
    $user = Add-User 'alice' 'alice@example.com'
    Wait-Until { (Users 'passbolt').Count -eq 1 } 'Passbolt-profile creation'
    $remote = (Users 'passbolt')[0].id
    Assert ((Users 'passbolt')[0].externalId -eq $user) 'externalId matches source'
    Admin PUT "users/$user" @{ email = 'new@example.com'; firstName = 'Alice'; lastName = 'Test'; enabled = $true } | Out-Null
    Wait-Until { (Users 'passbolt')[0].userName -eq 'new@example.com' } 'bound user rename'
    Assert ((Users 'passbolt').Count -eq 1 -and (Users 'passbolt')[0].id -eq $remote) 'no duplicate after email strategy change'
    Assert ((Users 'passbolt')[0].emails[0].value -eq 'alice@example.com') 'immutable Passbolt email preserved'
    Invoke-RestMethod -Method Post "$scim/_control" -ContentType 'application/json' -Body '{"provider":"passbolt","status":503}' | Out-Null
    Admin DELETE "users/$user" | Out-Null
    Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where pending=true and source_id='$user'").ToString().Trim()) -eq '1' } 'failed delete remains durable'
    Assert ((Users 'passbolt')[0].active) '503 did not report a remote deactivation'
    Invoke-Docker restart $kc | Out-Null
    Wait-Until { (Invoke-WebRequest "$base/realms/master" -SkipHttpErrorCheck).StatusCode -eq 200 } 'restart' 180 $kc
    Invoke-RestMethod -Method Post "$scim/_control" -ContentType 'application/json' -Body '{"provider":"passbolt","status":0}' | Out-Null
    Wait-Until { -not (Users 'passbolt')[0].active } 'deactivation after restart without UserModel'
    # Refresh the admin token after the restart.
    Refresh-AdminToken -Force
    Invoke-RestMethod -Method Post "$scim/_control" -ContentType 'application/json' -Body '{"provider":"passbolt","postStatus":503}' | Out-Null
    $lost = Add-User 'lost-response' 'lost-old@example.com'
    Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where pending=true and create_uncertain=true and source_id='$lost' and last_name='lost-old@example.com'").ToString().Trim()) -eq '1' } 'unknown POST retains its intended name'
    $lostRemote = (Users 'passbolt').Where({ $_.externalId -eq $lost })[0].id
    $postsBeforeRecovery = @((State).operations.Where({ $_.provider -eq 'passbolt' -and $_.type -eq 'Users' -and $_.method -eq 'POST' })).Count
    Admin PUT "users/$lost" @{ email = 'lost-new@example.com'; firstName = 'Alice'; lastName = 'Test'; enabled = $true } | Out-Null
    Invoke-RestMethod -Method Post "$scim/_control" -ContentType 'application/json' -Body '{"provider":"passbolt","status":0}' | Out-Null
    Wait-Until { (Users 'passbolt').Where({ $_.id -eq $lostRemote })[0].userName -eq 'lost-new@example.com' } 'unknown creation recovered after source rename'
    Assert ((Users 'passbolt').Where({ $_.externalId -eq $lost }).Count -eq 1) 'no duplicate after unknown POST'
    Assert (@((State).operations.Where({ $_.provider -eq 'passbolt' -and $_.type -eq 'Users' -and $_.method -eq 'POST' })).Count -eq $postsBeforeRecovery) 'no replayed POST during recovery'
    Admin POST 'groups' @{ name = 'scope' } | Out-Null
    Admin POST 'groups' @{ name = 'empty-existing' } | Out-Null
    $scope = (Admin GET 'groups').Where({ $_.name -eq 'scope' })[0].id
    $empty = (Admin GET 'groups').Where({ $_.name -eq 'empty-existing' })[0].id
    $carol = Add-User 'carol' 'carol@example.com'
    $generic = New-Target 'generic' $true '/scope'
    $bob = Add-User 'bob' 'bob@example.com'
    Admin PUT "users/$bob/groups/$scope" | Out-Null
    Wait-Until { (Users 'generic').Count -eq 1 } 'scope entry provisioning'
    $sync = Admin POST "user-storage/$generic/sync?action=triggerFullSync"
    Wait-Until { (Groups 'generic').Where({ $_.externalId -eq $empty }).Count -eq 1 } 'initial full-sync includes empty group'
    $remoteEmpty = (Groups 'generic').Where({ $_.externalId -eq $empty })[0].id
    $remoteScope = (Groups 'generic').Where({ $_.externalId -eq $scope })[0].id
    Wait-Until { (Groups 'generic').Where({ $_.externalId -eq $scope })[0].members.Count -eq 1 } 'SCIM membership'
    foreach ($parentName in @('parent-one', 'parent-two')) {
        Admin POST 'groups' @{ name = $parentName } | Out-Null
        $parentId = (Admin GET 'groups').Where({ $_.name -eq $parentName })[0].id
        Admin POST "groups/$parentId/children" @{ name = 'shared' } | Out-Null
        $childId = (Admin GET "groups/$parentId/children").Where({ $_.name -eq 'shared' })[0].id
        Wait-Until { (Groups 'generic').Where({ $_.externalId -eq $childId }).Count -eq 1 } "same-name child $parentName"
    }
    $sameNames = (Groups 'generic').Where({ $_.displayName -eq 'shared' })
    Assert ($sameNames.Count -eq 2 -and $sameNames[0].id -ne $sameNames[1].id -and $sameNames[0].externalId -ne $sameNames[1].externalId) 'same-name groups retain independent ownership'
    $outsider = Invoke-RestMethod -Method Post "$scim/generic/Users" -Headers @{ Authorization = 'Bearer test-token' } -ContentType 'application/scim+json' -Body '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"target-only","externalId":"other-system","active":true}'
    $memberPatch = @{ schemas = @('urn:ietf:params:scim:api:messages:2.0:PatchOp'); Operations = @(@{ op = 'add'; path = 'members'; value = @(@{ value = $outsider.id }) }) }
    Invoke-RestMethod -Method Patch "$scim/generic/Groups/$remoteScope" -Headers @{ Authorization = 'Bearer test-token' } -ContentType 'application/scim+json' -Body (ConvertTo-Json -Depth 20 -InputObject $memberPatch) | Out-Null
    Admin PUT "groups/$scope" @{ name = 'renamed-scope' } | Out-Null
    Wait-Until { (Groups 'generic').Where({ $_.id -eq $remoteScope })[0].displayName -eq 'renamed-scope' } 'group rename keeps remote id'
    Assert ((Users 'generic')[0].active) 'stable Filter Group id survives rename'
    Admin DELETE "users/$bob/groups/$scope" | Out-Null
    Wait-Until { -not (Users 'generic')[0].active } 'scope exit deactivation'
    Wait-Until { $members = (Groups 'generic').Where({ $_.id -eq $remoteScope })[0].members; $members.Count -eq 1 -and $members[0].value -eq $outsider.id } 'scope exit removes only owned membership'
    Admin PUT "users/$bob/groups/$scope" | Out-Null
    Wait-Until { (Users 'generic').Where({ $_.externalId -eq $bob })[0].active } 'scope reentry reactivates the bound user'
    Admin DELETE "groups/$scope" | Out-Null
    Wait-Until { -not (Users 'generic').Where({ $_.externalId -eq $bob })[0].active } 'deleted Filter Group deactivates its previously scoped user'
    Wait-Until { (Groups 'generic').Where({ $_.id -eq $remoteScope }).Count -eq 0 } 'deleted Filter Group removes its bound SCIM group'
    Admin POST 'groups' @{ name = 'scope' } | Out-Null
    $replacementScope = (Admin GET 'groups').Where({ $_.name -eq 'scope' })[0].id
    Admin PUT "users/$bob/groups/$replacementScope" | Out-Null
    Admin POST "user-storage/$generic/sync?action=triggerFullSync" | Out-Null
    Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where pending=true and target_id='$generic'").ToString().Trim()) -eq '0' } 'replacement-scope work completed'
    Assert (-not (Users 'generic').Where({ $_.externalId -eq $bob })[0].active) 'reused configured group name cannot silently rebind user scope'
    Admin DELETE "groups/$empty" | Out-Null
    Wait-Until { (Groups 'generic').Where({ $_.id -eq $remoteEmpty }).Count -eq 0 } 'deleted empty group uses durable registry'
    $config = Admin GET "components/$target"
    $config.config | Add-Member -NotePropertyName deprovisionAction -NotePropertyValue @('delete') -Force
    Admin PUT "components/$target" $config | Out-Null
    $eve = Add-User 'eve' 'eve@example.com'
    Wait-Until { (Users 'passbolt').Where({ $_.externalId -eq $eve }).Count -eq 1 } 'delete-mode creation'
    Admin DELETE "users/$eve" | Out-Null
    Wait-Until { (Users 'passbolt').Where({ $_.externalId -eq $eve }).Count -eq 0 } 'configurable delete'
    $genericConfig = Admin GET "components/$generic"
    $genericConfig.config.filterGroup = @('')
    Admin PUT "components/$generic" $genericConfig | Out-Null
    Wait-Until { (Users 'generic').Where({ $_.externalId -eq $carol }).Count -eq 1 } 'widened scope includes preexisting user without prior target history'
    $legacyBody = '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"legacy@example.com","active":true,"name":{"givenName":"Alice","familyName":"Test"},"emails":[{"value":"legacy@example.com","type":"work","primary":true}]}'
    $legacyRemote = Invoke-RestMethod -Method Post "$scim/passbolt/Users" -Headers @{ Authorization = 'Bearer test-token' } -ContentType 'application/scim+json' -Body $legacyBody
    $legacy = Add-User 'legacy' 'legacy@example.com'
    Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where pending=true and source_id='$legacy' and last_error='legacy_adoption_disabled'").ToString().Trim()) -eq '1' } 'legacy adoption blocked by default'
    Assert ((Users 'passbolt').Where({ $_.userName -eq 'legacy@example.com' }).Count -eq 1) 'no duplicate during refused legacy adoption'
    $config = Admin GET "components/$target"
    $config.config | Add-Member -NotePropertyName adoptExisting -NotePropertyValue @('true') -Force
    Admin PUT "components/$target" $config | Out-Null
    Admin POST "user-storage/$target/sync?action=triggerFullSync" | Out-Null
    Wait-Until { (Users 'passbolt').Where({ $_.id -eq $legacyRemote.id })[0].externalId -eq $legacy } 'explicit legacy adoption backfills identity and keeps remote id'
    $config = Admin GET "components/$target"
    $config.config | Add-Member -NotePropertyName filterGroup -NotePropertyValue @('/scope') -Force
    Admin PUT "components/$target" $config | Out-Null
    $unowned = Invoke-RestMethod -Method Post "$scim/passbolt/Users" -Headers @{ Authorization = 'Bearer test-token' } -ContentType 'application/scim+json' -Body ($legacyBody.Replace('legacy@example.com','unowned@example.com'))
    $outside = Add-User 'unowned' 'unowned@example.com'
    Wait-Until { (Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where target_id='$target' and source_id='$outside' and pending and remote_id is null and last_error='unverified_deprovision_identity'").ToString().Trim() -eq '1' } 'unowned deletion refused'
    Assert ((Users 'passbolt').Where({ $_.id -eq $unowned.id -and $_.active }).Count -eq 1) 'adoption cannot authorize out-of-scope deletion'
    Assert (@((State).operations.Where({ $_.id -eq $unowned.id })).Count -eq 0) 'no writes to unowned identity'
    Admin PUT "users/$outside/groups/$replacementScope" | Out-Null
    Wait-Until { (Users 'passbolt').Where({ $_.id -eq $unowned.id -and $_.externalId -eq $outside }).Count -eq 1 } 'adoption after actual scope entry'
    if ($WithLdap) { . (Join-Path $PSScriptRoot 'verify-ldap.ps1') }
    if ($WithLdap) {
        $collisions = & docker logs $kc 2>&1 | Select-String 'Duplicated user importing from LDAP'
        Assert (-not $collisions) 'no competing LDAP user imports during sync'
    }
    Write-Output ("PASS: Keycloak $keycloakVersion optimized build/start + PostgreSQL: migration, identity/retry/restart, unknown POST/source rename recovery, Passbolt profile, initial/widened full sync, same-name groups/owned memberships, scope reentry/deletion/recreation, deactivate/delete, explicit legacy adoption, core schema metadata.")
    foreach ($image in @($keycloakImage, $postgresImage, $scimImage)) { Invoke-Docker image inspect $image --format '{{index .RepoDigests 0}}' | Write-Output }
    Invoke-Docker exec $kc java -version | Write-Output
    Invoke-Docker exec $kc cat /etc/os-release | Write-Output
    if ($WithLdap) {
        Invoke-Docker image inspect $ldapImage --format '{{.Id}}' | Write-Output
        Invoke-Docker exec $ldap slapd -VV | Write-Output
        Invoke-Docker exec $ldap apk list --installed openldap openldap-back-mdb openldap-clients | Write-Output
    }
} catch {
    & docker logs $kc 2>&1 | Select-Object -Last 80 | Write-Output
    if ($WithLdap) { & docker logs $ldap 2>&1 | Select-Object -Last 30 | Write-Output }
    throw
} finally {
    foreach ($container in @($kc, $mock, $pg)) { & docker rm -f -v $container 2>&1 | Out-Null }
    if ($WithLdap) { & docker rm -f -v $ldap 2>&1 | Out-Null }
    & docker network rm $network 2>&1 | Out-Null
    if ($ldapImage) { & docker image rm $ldapImage 2>&1 | Out-Null }
    if (Test-Path -LiteralPath $work) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if (-not $resolved.StartsWith((Join-Path $root 'target') + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup path' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
    $adminPassword = $null; $dbPassword = $null; $ldapPassword = $null; $headers = $null; $adminTokenExpiresAt = $null
    Pop-Location
}
