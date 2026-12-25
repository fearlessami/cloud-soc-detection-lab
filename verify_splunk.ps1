$ErrorActionPreference = 'Stop'
$docker = (Get-Command docker -ErrorAction SilentlyContinue).Source
if (-not $docker) {
    $docker = Join-Path $env:ProgramFiles 'Docker/Docker/resources/bin/docker.exe'
}
$previousPassword = $env:SPLUNK_PASSWORD
if (-not $env:SPLUNK_PASSWORD) {
    $credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'CloudSOC/splunk-password.clixml')
    $env:SPLUNK_PASSWORD = $credential.GetNetworkCredential().Password
}
$queries = [ordered]@{
    count = 'index=cloudsoc | stats count'
    A1_failures = 'index=cloudsoc eventName=ConsoleLogin status=Failure | bin _time span=5m | stats count AS failures by _time userIdentity sourceIPAddress | where failures>=10'
    A1_success = 'index=cloudsoc eventName=ConsoleLogin status=Success country!=PK | table _time userIdentity sourceIPAddress country'
    A2 = 'index=cloudsoc eventName IN (ListUsers,AttachUserPolicy,CreateAccessKey,CreateUser,StopLogging) | table _time userIdentity eventName target | sort _time'
    A3 = 'index=cloudsoc eventName=GetObject | where tonumber(bytes)>50000000 | stats count AS downloads sum(bytes) AS total_bytes by userIdentity bucket'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    $results = [ordered]@{}
    foreach ($name in $queries.Keys) {
        $job = 'curl --silent --show-error --fail --insecure --user "admin:$SPLUNK_PASSWORD" https://127.0.0.1:8089/services/search/jobs/export --data-urlencode "search=search $1" -d earliest_time=0 -d output_mode=json'
        $lines = & $docker compose --profile siem exec -T splunk sh -c $job sh $queries[$name]
        if ($LASTEXITCODE -ne 0) { throw "Splunk search failed for $name" }
        $results[$name] = @($lines | Where-Object { $_ } | ForEach-Object {
            $row = $_ | ConvertFrom-Json
            if ($row.result -and -not $row.preview) { $row.result }
        })
    }
    if ($results['count'].Count -ne 1 -or [int]$results['count'][0].count -ne 1044) { throw 'Expected 1,044 indexed events' }
    if ($results.A1_failures.Count -ne 1 -or [int]$results.A1_failures[0].failures -ne 40 -or $results.A1_success.Count -ne 1) { throw 'Unexpected A1 search results' }
    if ($results.A2.Count -ne 5) { throw 'Unexpected A2 search results' }
    if ($results.A3.Count -ne 2 -or ($results.A3 | Measure-Object downloads -Sum).Sum -ne 60 -or ($results.A3 | Measure-Object total_bytes -Sum).Sum -ne 9578569634) { throw 'Unexpected A3 search results' }
    $results | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath 'evidence/splunk-search-results.json' -Encoding utf8
    'Verified 1,044 events, 40 A1 failures and one success, five A2 events and 60 A3 downloads.'
}
finally {
    $env:SPLUNK_PASSWORD = $previousPassword
    Pop-Location
}
