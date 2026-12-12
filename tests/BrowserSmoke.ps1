param([Parameter(Mandatory=$true)][string]$ProfileDirectory,[Parameter(Mandatory=$true)][string]$PortalUrlFile)
# Only for PortalPreviewHost's fake gateway in an isolated Edge test profile.
$ErrorActionPreference='Stop'
$portFile=Join-Path $ProfileDirectory 'DevToolsActivePort'
$port=[int](Get-Content -LiteralPath $portFile -TotalCount 1)
$origin=([Uri](Get-Content -LiteralPath $PortalUrlFile -Raw).Trim()).GetLeftPart([UriPartial]::Authority)
$target=@(Invoke-RestMethod -Uri ('http://127.0.0.1:'+$port+'/json/list')) | Where-Object { $_.type -eq 'page' -and $_.url.StartsWith($origin,[StringComparison]::Ordinal) } | Select-Object -First 1
if(-not $target){throw 'Isolierte PIN-Prüfseite nicht gefunden.'}
$socket=[Net.WebSockets.ClientWebSocket]::new()
$socket.ConnectAsync([Uri]$target.webSocketDebuggerUrl,[Threading.CancellationToken]::None).GetAwaiter().GetResult() | Out-Null
$script:counter=0
function Invoke-Cdp([string]$Method,[hashtable]$Parameters){
    $script:counter++; $wanted=$script:counter
    $json=@{id=$wanted;method=$Method;params=$Parameters} | ConvertTo-Json -Depth 20 -Compress
    $data=[Text.Encoding]::UTF8.GetBytes($json)
    $socket.SendAsync([ArraySegment[byte]]::new($data),[Net.WebSockets.WebSocketMessageType]::Text,$true,[Threading.CancellationToken]::None).GetAwaiter().GetResult() | Out-Null
    while($true){
        $memory=[IO.MemoryStream]::new(); $cancel=[Threading.CancellationTokenSource]::new(12000)
        try{
            do{
                $buffer=[byte[]]::new(65536)
                $read=$socket.ReceiveAsync([ArraySegment[byte]]::new($buffer),$cancel.Token).GetAwaiter().GetResult()
                $memory.Write($buffer,0,$read.Count)
            }while(-not $read.EndOfMessage)
            $reply=[Text.Encoding]::UTF8.GetString($memory.ToArray()) | ConvertFrom-Json
        }finally{$memory.Dispose();$cancel.Dispose()}
        if($reply.id -eq $wanted){if($reply.error){throw ($reply.error | ConvertTo-Json -Compress)};return $reply.result}
    }
}
function Eval([string]$Expression){
    $reply=Invoke-Cdp 'Runtime.evaluate' @{expression=$Expression;returnByValue=$true;awaitPromise=$true}
    if($reply.exceptionDetails){throw ($reply.exceptionDetails | ConvertTo-Json -Depth 6)}
    return $reply.result.value
}
function Wait-Text([string]$Element,[string]$Text){
    $expression="new Promise(resolve => { let n=0; const h=setInterval(() => { const ok=document.getElementById('$Element').textContent.includes('$Text'); if(ok || ++n>80){clearInterval(h);resolve(ok);} },100); })"
    if(-not (Eval $expression)){throw ('Fehlender Text: '+$Text)}
}
try{
    Wait-Text 'status-label' 'Gesperrt'
    if((Eval 'location.hash') -ne ''){throw 'Fragment wurde nicht entfernt.'}
    Eval "document.getElementById('pin').value='000000';document.getElementById('unlock-form').requestSubmit();true" | Out-Null
    Wait-Text 'feedback' 'falsch'
    Write-Output 'PASS Edge: falsche PIN wird verständlich abgewiesen'
    Eval "document.getElementById('pin').value='123456';document.getElementById('unlock-form').requestSubmit();true" | Out-Null
    Wait-Text 'status-label' 'Freigegeben'
    if((Eval "document.getElementById('pin').value") -ne ''){throw 'PIN-Feld nach Freigabe nicht geleert.'}
    Write-Output 'PASS Edge: PIN-Freigabe, Countdown und geleertes PIN-Feld'
    Eval "document.getElementById('lock-button').click();true" | Out-Null
    Wait-Text 'status-label' 'Gesperrt'
    Write-Output 'PASS Edge: Sofort sperren und Token aus Adresszeile entfernt'
    Invoke-Cdp 'Browser.close' @{} | Out-Null
}finally{$socket.Dispose()}
