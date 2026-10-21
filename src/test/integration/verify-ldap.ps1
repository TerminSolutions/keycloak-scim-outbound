# Dot-sourced by verify-keycloak.ps1 only, inside its isolated environment and cleanup boundary.
function Invoke-LdapChange([string]$Change) {
    $output = $Change.Replace("`r`n", "`n") | & docker.exe exec -i $ldap ldapmodify -x -H ldap://127.0.0.1 -D 'cn=admin,dc=example,dc=test' -y /run/secrets/ldap 2>&1
    if ($LASTEXITCODE -ne 0) { throw "LDAP fixture modification failed: $output" }
}
function Sync-Ldap {
    $result = Admin POST "user-storage/$ldapId/sync?action=triggerFullSync"
    Assert ($result.failed -eq 0) 'LDAP sync reports no failed imports'
}
function Ldap-User { (Users 'generic').Where({ $_.externalId -eq $lara })[0] }
function Ldap-Group { (Groups 'generic').Where({ $_.externalId -eq $ldapScope })[0] }

$realm = 'scim-ldap-review'
$newRealm = @{ realm = $realm; enabled = $true; eventsListeners = @('keycloak-scim-outbound'); adminEventsEnabled = $true; adminEventsDetailsEnabled = $false }
Refresh-AdminToken
Invoke-RestMethod -Method Post "$base/admin/realms" -Headers $headers -ContentType 'application/json' -Body (ConvertTo-Json -InputObject $newRealm -Compress) | Out-Null
Admin POST 'groups' @{ name = 'ldap-scope' } | Out-Null
$ldapScope = (Admin GET 'groups').Where({ $_.name -eq 'ldap-scope' })[0].id
$ldapTarget = New-Target 'generic' $true '/ldap-scope'
$realmId = (Admin GET '').id
Admin POST 'components' @{ name = 'review-ldap'; providerId = 'ldap'; providerType = 'org.keycloak.storage.UserStorageProvider'; parentId = $realmId;
    config = @{ enabled = @('true'); priority = @('0'); vendor = @('other'); connectionUrl = @("ldap://${ldap}:389");
        usersDn = @('ou=people,dc=example,dc=test'); bindDn = @('cn=admin,dc=example,dc=test'); bindCredential = @($ldapPassword);
        authType = @('simple'); editMode = @('READ_ONLY'); importEnabled = @('true'); syncRegistrations = @('false');
        usernameLDAPAttribute = @('uid'); rdnLDAPAttribute = @('uid'); uuidLDAPAttribute = @('entryUUID');
        userObjectClasses = @('inetOrgPerson'); searchScope = @('2'); pagination = @('true'); batchSizeForSync = @('100');
        connectionPooling = @('false'); connectionTimeout = @('1000'); readTimeout = @('1000'); cachePolicy = @('NO_CACHE');
        fullSyncPeriod = @('-1'); changedSyncPeriod = @('-1') } } | Out-Null
$ldapId = (Admin GET 'components').Where({ $_.name -eq 'review-ldap' })[0].id
$firstNameMapper = (Admin GET "components?parent=$ldapId").Where({ $_.config.'user.model.attribute' -and $_.config.'user.model.attribute'[0] -eq 'firstName' })[0]
Assert ($null -ne $firstNameMapper) 'Keycloak created the default LDAP first-name mapper'
$firstNameMapper.config.'ldap.attribute' = @('givenName')
Admin PUT "components/$($firstNameMapper.id)" $firstNameMapper | Out-Null
Admin POST 'components' @{ name = 'directory-groups'; providerId = 'group-ldap-mapper'; providerType = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'; parentId = $ldapId;
    config = @{ 'groups.dn' = @('ou=groups,dc=example,dc=test'); 'group.name.ldap.attribute' = @('cn'); 'group.object.classes' = @('groupOfNames');
        'membership.ldap.attribute' = @('member'); 'membership.attribute.type' = @('DN'); 'mode' = @('READ_ONLY');
        'user.roles.retrieve.strategy' = @('LOAD_GROUPS_BY_MEMBER_ATTRIBUTE'); 'preserve.group.inheritance' = @('false');
        'drop.non.existing.groups.during.sync' = @('false'); 'groups.path' = @('/') } } | Out-Null
Admin POST 'components' @{ name = '00-scim-notifier'; providerId = 'ldap-sync-notifier'; providerType = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'; parentId = $ldapId; config = @{} } | Out-Null
Sync-Ldap
$lara = (Admin GET 'users?username=lara&exact=true')[0].id
$leah = (Admin GET 'users?username=leah&exact=true')[0].id
Assert ($lara -and $leah) 'real directory users imported'
Wait-Until { $u = Ldap-User; $u -and $u.active -and $u.name.givenName -eq 'Lara' } 'LDAP in-scope user provisioned'
Wait-Until { (Ldap-Group).members.Where({ $_.value -eq (Ldap-User).id }).Count -eq 1 } 'LDAP-driven SCIM group membership'
Assert ((Users 'generic').Where({ $_.externalId -eq $leah }).Count -eq 0) 'out-of-scope directory user not provisioned'
$ldapRemote = (Ldap-User).id
$ldapGroupRemote = (Ldap-Group).id
Write-Output 'PASS: OpenLDAP imports and initial scoped SCIM user/group membership.'

Invoke-LdapChange @'
dn: uid=lara,ou=people,dc=example,dc=test
changetype: modify
replace: givenName
givenName: DirectoryChanged

'@
Sync-Ldap
Wait-Until { (Ldap-User).name.givenName -eq 'DirectoryChanged' } 'LDAP profile update propagated'
Invoke-LdapChange @'
dn: cn=ldap-scope,ou=groups,dc=example,dc=test
changetype: modify
delete: member
member: uid=lara,ou=people,dc=example,dc=test

'@
Sync-Ldap
Wait-Until { -not (Ldap-User).active } 'LDAP group-only scope exit deactivates user'
Wait-Until { (Ldap-Group).members.Where({ $_.value -eq $ldapRemote }).Count -eq 0 } 'LDAP scope exit removes owned membership'
Invoke-LdapChange @'
dn: cn=ldap-scope,ou=groups,dc=example,dc=test
changetype: modify
add: member
member: uid=lara,ou=people,dc=example,dc=test

'@
Sync-Ldap
Wait-Until { (Ldap-User).active -and (Ldap-Group).members.Where({ $_.value -eq $ldapRemote }).Count -eq 1 } 'LDAP group-only reentry restores user and membership'
Assert ((Ldap-User).id -eq $ldapRemote -and (Ldap-Group).id -eq $ldapGroupRemote) 'LDAP reentry retains remote identities'
Write-Output 'PASS: LDAP profile update and group-only scope exit/reentry retain remote identities.'

# Queue a real committed profile change while SCIM is down, then make LDAP unavailable too.
Invoke-RestMethod -Method Post "$scim/_control" -ContentType 'application/json' -Body '{"provider":"generic","status":503}' | Out-Null
Invoke-LdapChange @'
dn: uid=lara,ou=people,dc=example,dc=test
changetype: modify
replace: givenName
givenName: AfterRecovery

'@
Sync-Ldap
Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where target_id='$ldapTarget' and source_id='$lara' and pending=true").ToString().Trim()) -eq '1' } 'LDAP intent survives SCIM outage'
Invoke-Docker stop $ldap | Out-Null
Admin POST 'clear-user-cache' | Out-Null
$writesBeforeOutage = @((State).operations.Where({ $_.provider -eq 'generic' })).Count
Invoke-RestMethod -Method Post "$scim/_control" -ContentType 'application/json' -Body '{"provider":"generic","status":0}' | Out-Null
$sync = Admin POST "user-storage/$ldapTarget/sync?action=triggerFullSync"
Assert ($sync.failed -gt 0) 'offline directory does not report successful SCIM sync'
Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where target_id='$ldapTarget' and source_id='$lara' and pending=true and last_error in ('source_storage_unavailable','processing_failed')").ToString().Trim()) -eq '1' } 'unavailable directory user is retried without a SCIM write'
Assert ((Ldap-User).active -and (Ldap-Group).members.Where({ $_.value -eq $ldapRemote }).Count -eq 1) 'LDAP outage does not deactivate user or prune membership'
Assert (@((State).operations.Where({ $_.provider -eq 'generic' })).Count -eq $writesBeforeOutage) 'no SCIM write based on unavailable directory data'
Invoke-Docker start $ldap | Out-Null
Wait-Until { & docker exec $ldap ldapsearch -x -H ldap://127.0.0.1 -b 'dc=example,dc=test' -s base '(objectClass=*)' dn 2>&1 | Out-Null; $LASTEXITCODE -eq 0 } 'OpenLDAP recovered' 60 $ldap
Admin POST 'clear-user-cache' | Out-Null
Sync-Ldap
Admin POST "user-storage/$ldapTarget/sync?action=triggerFullSync" | Out-Null
Wait-Until { (Ldap-User).active -and (Ldap-User).name.givenName -eq 'AfterRecovery' } 'pending LDAP profile recovered'
Wait-Until { (Ldap-Group).members.Where({ $_.value -eq $ldapRemote }).Count -eq 1 } 'LDAP recovery preserves membership'
Wait-Until { ((Invoke-Docker exec $pg psql -U keycloak -d keycloak -Atc "select count(*) from SCIM_OUTBOUND_RESOURCE where target_id='$ldapTarget' and pending=true").ToString().Trim()) -eq '0' } 'all directory target intents drain after recovery'
Assert ((Ldap-User).id -eq $ldapRemote -and (Users 'generic').Where({ $_.externalId -eq $lara }).Count -eq 1) 'no duplicate after directory recovery'
Write-Output 'PASS: real OpenLDAP READ_ONLY imports, profile updates, group-only scope exit/reentry, owned memberships, combined SCIM/LDAP outage and recovery without false deactivation or duplicate users.'
