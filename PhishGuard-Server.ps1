# ================================================================
#  PhishGuard AI — Offline Localhost Server
#  Uses built-in Windows PowerShell. No install needed.
#  If there is ANY error, it is saved to: server-error.log
# ================================================================

$Port    = 3000
$LogFile = Join-Path $PSScriptRoot "server-error.log"

# Wipe old log
if (Test-Path $LogFile) { Remove-Item $LogFile -Force }

function Log-Error([string]$msg) {
    $msg | Out-File $LogFile -Append -Encoding UTF8
    Write-Host "  [ERROR] $msg" -ForegroundColor Red
}

try {

# ── 1. Find the HTML file ─────────────────────────────────────
$htmlPath = Join-Path $PSScriptRoot "PhishGuard-AI.html"
if (-not (Test-Path $htmlPath)) {
    Log-Error "PhishGuard-AI.html not found at: $htmlPath"
    Log-Error "Put PhishGuard-Server.ps1 in the same folder as PhishGuard-AI.html"
    Read-Host "`n  Press Enter to exit"
    exit 1
}
$HTML = [System.IO.File]::ReadAllText($htmlPath, [System.Text.Encoding]::UTF8)
Write-Host "`n  [OK] HTML loaded ($([Math]::Round($HTML.Length/1024,1)) KB)" -ForegroundColor Green

# ── 2. Start HTTP Listener ────────────────────────────────────
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:$Port/")

try {
    $listener.Start()
} catch {
    $errMsg = $_.Exception.Message
    Log-Error "Cannot bind to port $Port — $errMsg"
    Log-Error "FIX: Right-click START-LOCALHOST.bat → Run as Administrator"
    Read-Host "`n  Press Enter to exit"
    exit 1
}

Write-Host "  [OK] Listening on http://localhost:$Port/" -ForegroundColor Green

# ── 3. Open browser ───────────────────────────────────────────
Start-Sleep -Milliseconds 300
Start-Process "http://localhost:$Port/"

# ── 4. Console info ───────────────────────────────────────────
Write-Host ""
Write-Host "  =================================================" -ForegroundColor Cyan
Write-Host "   PhishGuard AI is LIVE at http://localhost:$Port  " -ForegroundColor Cyan
Write-Host "  =================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Keep this window OPEN while using the app." -ForegroundColor Yellow
Write-Host "  Press Ctrl+C or close this window to STOP." -ForegroundColor Yellow
Write-Host ""
Write-Host "  Incoming requests:" -ForegroundColor DarkGray
Write-Host "  -------------------------------------------------" -ForegroundColor DarkGray

# ── 5. In-memory history ──────────────────────────────────────
$history = New-Object System.Collections.ArrayList

# ── 6. Helpers ───────────────────────────────────────────────
function WriteResp($ctx, [string]$body, [string]$ct = "text/html; charset=utf-8", [int]$sc = 200) {
    $r = $ctx.Response
    $r.StatusCode = $sc
    $r.ContentType = $ct
    $r.Headers.Set("Access-Control-Allow-Origin", "*")
    $r.Headers.Set("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS")
    $r.Headers.Set("Access-Control-Allow-Headers", "Content-Type")
    $buf = [System.Text.Encoding]::UTF8.GetBytes($body)
    $r.ContentLength64 = $buf.Length
    $r.OutputStream.Write($buf, 0, $buf.Length)
    $r.OutputStream.Close()
}

function WriteJSON($ctx, $obj, [int]$sc = 200) {
    WriteResp $ctx ($obj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8" $sc
}

function ReadBody($ctx) {
    (New-Object System.IO.StreamReader($ctx.Request.InputStream, [System.Text.Encoding]::UTF8)).ReadToEnd()
}

# ── 7. Analysis helpers ───────────────────────────────────────
function LevenDist([string]$a,[string]$b){
    $m=$a.Length;$n=$b.Length
    $d=New-Object 'int[,]'($m+1),($n+1)
    0..$m|%{$d[$_,0]=$_};0..$n|%{$d[0,$_]=$_}
    1..$m|%{$i=$_;1..$n|%{$j=$_;$c=if($a[$i-1]-eq$b[$j-1]){0}else{1};$d[$i,$j]=[Math]::Min([Math]::Min($d[$i-1,$j]+1,$d[$i,$j-1]+1),$d[$i-1,$j-1]+$c)}}
    $d[$m,$n]
}

$BRANDS = 'paypal','amazon','google','microsoft','apple','facebook','netflix','instagram',
          'twitter','ebay','chase','wellsfargo','bankofamerica','citibank','irs','usps',
          'fedex','ups','dhl','linkedin','coinbase','binance','steam','tiktok','dropbox'

$STLDS  = '.tk','.ml','.ga','.cf','.gq','.xyz','.top','.club','.online','.site',
          '.live','.click','.work','.pw','.cc','.ws','.stream','.bid','.win','.loan'

$PKWS   = 'login','signin','account','secure','verify','update','confirm','password',
          'suspend','billing','payment','urgent','alert','credential','recover'

$SHORT  = 'bit.ly','tinyurl.com','goo.gl','t.co','ow.ly','is.gd','cutt.ly','rb.gy'

function Analyze-URL([string]$raw) {
    $fs = @()
    $s  = if ($raw -match '^https?://') { $raw } else { "http://$raw" }
    try { $u = [System.Uri]$s } catch {
        return @(@{id='bad';severity='critical';title='Invalid URL';
            description='URL could not be parsed.';evidence=$raw;weight=20})
    }
    $h = $u.Host.ToLower(); $lo = $raw.ToLower(); $pts = $h -split '\.'

    if ($u.Scheme -eq 'http')       { $fs += @{id='http';severity='medium';title='No HTTPS';description='Uses HTTP not HTTPS. Legitimate sites use HTTPS.';evidence='Protocol: http://';weight=8} }
    if ($h -match '^\d+\.\d+\.\d+\.\d+$') { $fs += @{id='ip';severity='critical';title='IP Address as Domain';description='Raw IPs used to hide identity.';evidence="Host: $h";weight=25} }

    $tld = if ($h -match '(\.[a-z]{2,})$') { $Matches[1] } else { '' }
    if ($STLDS -contains $tld)      { $fs += @{id='tld';severity='high';title="Suspicious TLD ($tld)";description="$tld is a free TLD common in phishing.";evidence="TLD: $tld";weight=15} }
    if ($pts.Count -gt 4)           { $fs += @{id='sub';severity='high';title='Excessive Subdomains';description='Deep subdomains used to fake legitimacy.';evidence="$h ($($pts.Count) levels)";weight=18} }
    if ($raw -match '@')            { $fs += @{id='at';severity='critical';title='@ Symbol Trick';description='Everything before @ is ignored. paypal.com@evil.com goes to evil.com.';evidence='@ in URL';weight=25} }
    if ($raw.Length -gt 150)       { $fs += @{id='long';severity='high';title="Long URL ($($raw.Length) chars)";description='Overly long URLs obscure the real destination.';evidence="$($raw.Length) chars";weight=12} }
    if ($h -match 'xn--')           { $fs += @{id='pny';severity='high';title='Punycode Domain';description='Lookalike Unicode chars to impersonate real domains.';evidence="Host: $h";weight=20} }

    $hyphens = ($h.ToCharArray() | Where-Object { $_ -eq '-' }).Count
    if ($hyphens -ge 3)             { $fs += @{id='hyph';severity='medium';title="Multiple Hyphens ($hyphens)";description='3+ hyphens often indicate phishing domains.';evidence="$hyphens hyphens in $h";weight=7} }

    foreach ($b in $BRANDS) {
        if ($h -match [regex]::Escape($b)) {
            $root = if ($pts.Count -ge 2) { $pts[$pts.Count-2].ToLower() } else { '' }
            if ($root -ne $b -and -not $root.StartsWith($b) -and -not $b.StartsWith($root)) {
                $fs += @{id="br-$b";severity='critical';title="Brand Impersonation: $($b.ToUpper())";
                    description="""$b"" found in subdomain but root domain is different.";
                    evidence="""$b"" in subdomain; root=[$root]";weight=25}; break
            }
        }
    }

    $dn = if ($pts.Count -ge 2) { $pts[$pts.Count-2] } else { '' }
    foreach ($b in $BRANDS) {
        if ($dn -ne $b -and $b.Length -gt 4 -and (LevenDist $dn.ToLower() $b) -le 2 -and (LevenDist $dn.ToLower() $b) -ge 1) {
            $dist = LevenDist $dn.ToLower() $b
            $fs += @{id="typo-$b";severity='critical';title="Typosquatting '$b'";
                description="""$dn"" is $dist char(s) from ""$b"" — designed to deceive.";
                evidence="""$dn"" ≈ ""$b""";weight=22}; break
        }
    }

    $kws = $PKWS | Where-Object { $lo -match [regex]::Escape($_) }
    if ($kws) {
        $kArr = @($kws)
        $fs += @{id='kw';severity=if($kArr.Count-ge3){'high'}elseif($kArr.Count-ge2){'medium'}else{'low'};
            title="Phishing Keywords ($($kArr.Count))";
            description='Credential-harvesting keywords found in URL.';
            evidence="Found: $($kArr[0..3] -join ', ')";weight=[Math]::Min($kArr.Count*5,18)}
    }

    $enc = ([regex]::Matches($raw,'%[0-9a-fA-F]{2}')).Count
    if ($enc -gt 4)    { $fs += @{id='enc';severity='medium';title="URL Encoding ($enc seqs)";description='Excessive encoding hides the true destination.';evidence="$enc encoded sequences";weight=10} }

    if ($SHORT | Where-Object { $h -eq $_ -or $h.EndsWith(".$_") }) {
        $fs += @{id='short';severity='medium';title='URL Shortener';description='Shorteners hide the true destination.';evidence="Service: $h";weight=12} }

    return ,$fs
}

$URG  = 'act now','act immediately','urgent','expires in','24 hours','48 hours',
        'action required','final notice','last chance','account suspended','respond immediately',
        'will be closed','time sensitive','immediate action','within 24','within 48'
$TREA = 'legal action','lawsuit','arrest','police','fbi','irs audit','criminal charges',
        'court order','warrant','fraud detected','unauthorized access','hacked your'
$REW  = 'you have won','you are the winner','prize','lottery','jackpot','claim your prize',
        'cash prize','million dollars','inheritance','beneficiary','lucky winner','free gift'
$SENS = 'social security','ssn','credit card number','card details','cvv','pin number',
        'bank account number','routing number','mother''s maiden','verify your identity',
        'billing information','passport number'
$MON  = 'wire transfer','western union','moneygram','gift card','google play card',
        'itunes card','cryptocurrency','bitcoin','btc','ethereum','send money'
$GREET= 'dear customer','dear user','dear account holder','dear member',
        'dear valued customer','dear beneficiary','to whom it may concern'

function Analyze-Email([string]$txt) {
    $fs = @(); $t = $txt.ToLower()

    $fu = @($URG  | Where-Object { $t -match [regex]::Escape($_) })
    if ($fu.Count) { $fs += @{id='urg';severity=if($fu.Count-ge4){'high'}elseif($fu.Count-ge2){'medium'}else{'low'};
        title="Urgency Tactics ($($fu.Count))";description='Pressure tactics to rush you into acting without thinking.';
        evidence="Found: $($fu[0..2] -join ', ')";weight=[Math]::Min(5+$fu.Count*5,22)} }

    $ft = @($TREA | Where-Object { $t -match [regex]::Escape($_) })
    if ($ft.Count) { $fs += @{id='thr';severity='high';title="Threat Language ($($ft.Count))";
        description='Threatens arrest or legal action. Governments never contact this way.';
        evidence="Found: $($ft[0..2] -join ', ')";weight=[Math]::Min(8+$ft.Count*7,28)} }

    $fr = @($REW  | Where-Object { $t -match [regex]::Escape($_) })
    if ($fr.Count) { $fs += @{id='rew';severity=if($fr.Count-ge3){'critical'}else{'high'};
        title="Reward Lure ($($fr.Count))";description='If it sounds too good to be true, it is.';
        evidence="Found: $($fr[0..2] -join ', ')";weight=[Math]::Min(10+$fr.Count*6,25)} }

    $fs2 = @($SENS | Where-Object { $t -match [regex]::Escape($_) })
    if ($fs2.Count) { $fs += @{id='sens';severity='critical';title='Sensitive Info Requested';
        description='Asks for passwords/SSN/card numbers. Legitimate orgs NEVER do this by email.';
        evidence="Requests: $($fs2[0..2] -join ', ')";weight=28} }

    $fm = @($MON  | Where-Object { $t -match [regex]::Escape($_) })
    if ($fm.Count) { $fs += @{id='mon';severity='critical';title='Untraceable Payment Requested';
        description='Gift cards/wire/crypto are irreversible. Only scammers demand this.';
        evidence="Methods: $($fm[0..2] -join ', ')";weight=30} }

    $gg = $GREET | Where-Object { $t -match [regex]::Escape($_) } | Select-Object -First 1
    if ($gg) { $fs += @{id='greet';severity='medium';title='Generic Greeting';
        description='Legit companies use your name. "Dear Customer" = mass phishing.';
        evidence="Greeting: $gg";weight=8} }

    $urls = [regex]::Matches($txt,'(?:https?://|www\.)[^\s<>"'']+')
    if ($urls.Count) {
        $sus = @($urls | Where-Object { $_.Value -match 'bit\.ly|tinyurl|\.tk|\.ml|\.xyz|\d{1,3}\.\d{1,3}|xn--' })
        if ($sus.Count) { $fs += @{id='surl';severity='critical';title='Suspicious Links';
            description='Email contains links to suspicious/shortened domains.';
            evidence="URL: $($sus[0].Value)";weight=25} }
        else { $fs += @{id='lnk';severity='low';title='Contains Links';
            description='Hover before clicking. Visit sites directly.';
            evidence="$($urls.Count) link(s)";weight=3} }
    }

    $ec = ([regex]::Matches($txt,'!')).Count
    if ($ec -gt 4) { $fs += @{id='exc';severity='low';title="Excess Exclamation Marks ($ec)";
        description='Scam emails overuse "!" for fake urgency.';evidence="$ec '!' found";weight=4} }

    return ,$fs
}

function Score-Findings($fs) {
    $mults = @{critical=1.5;high=1.2;medium=1.0;low=0.6}
    $raw = 0; foreach ($f in $fs) { if ($f.weight -gt 0) { $raw += $f.weight * $mults[$f.severity] } }
    $score = [Math]::Min(100,[Math]::Max(0,[Math]::Round(100*(1-[Math]::Exp(-0.018*$raw)))))
    $level = if($score-le25){'safe'}elseif($score-le50){'suspicious'}elseif($score-le75){'high'}else{'phishing'}
    $labels= @{safe='SAFE';suspicious='SUSPICIOUS';high='HIGH RISK';phishing='CONFIRMED PHISHING'}
    $colors= @{safe='#00ff87';suspicious='#ffd000';high='#ff8c00';phishing='#ff2d55'}
    $emojis= @{safe='🟢';suspicious='🟡';high='🟠';phishing='🔴'}
    $cnt   = @{critical=0;high=0;medium=0;low=0}
    foreach ($f in $fs) { $cnt[$f.severity]++ }
    $sorted = $fs | Sort-Object { switch($_.severity){'critical'{0}'high'{1}'medium'{2}'low'{3}default{4}} }
    return @{score=$score;level=$level;label=$labels[$level];color=$colors[$level];
        emoji=$emojis[$level];badgeClass="threat-badge-$level";
        confidence=[Math]::Min(98,70+$cnt.critical*8+$cnt.high*3);
        findingCount=$fs.Count;severityCounts=$cnt;findings=@($sorted);
        timestamp=(Get-Date -Format 'o')}
}

# ── 8. Request loop ───────────────────────────────────────────
$startTime = Get-Date

while ($listener.IsListening) {
    try {
        $ctx  = $listener.GetContext()
        $req  = $ctx.Request
        $meth = $req.HttpMethod
        $path = $req.Url.LocalPath
        Write-Host "  $(Get-Date -Format 'HH:mm:ss')  $meth $path" -ForegroundColor DarkGray

        # CORS preflight
        if ($meth -eq 'OPTIONS') {
            $ctx.Response.StatusCode = 204
            $ctx.Response.Headers.Set("Access-Control-Allow-Origin","*")
            $ctx.Response.Headers.Set("Access-Control-Allow-Methods","GET,POST,DELETE,OPTIONS")
            $ctx.Response.Headers.Set("Access-Control-Allow-Headers","Content-Type")
            $ctx.Response.OutputStream.Close(); continue
        }

        switch ("$meth $path") {

            # ── Serve main app ──────────────────────────────
            { $_ -match '^GET (/|/index\.html)$' } {
                WriteResp $ctx $HTML; break
            }

            # ── API Info ─────────────────────────────────
            'GET /api' {
                WriteJSON $ctx @{name='PhishGuard AI';status='online';port=$Port;
                    uptime=[Math]::Round(((Get-Date)-$startTime).TotalSeconds)}; break
            }

            # ── Analyze URL ───────────────────────────────
            'POST /api/analyze/url' {
                $t0  = Get-Date
                $bod = ReadBody $ctx | ConvertFrom-Json
                $inp = $bod.url
                if (-not $inp) { WriteJSON $ctx @{success=$false;error='Missing url'} 400; break }

                $findings = Analyze-URL $inp
                $result   = Score-Findings $findings

                # Server-side DNS check
                $dnsOK = $null; $dnsIPs = @()
                try {
                    $hs = if ($inp -match '^https?://') { ([System.Uri]$inp).Host } else { ([System.Uri]"http://$inp").Host }
                    if ($hs -notmatch '^\d+\.\d+\.\d+\.\d+$') {
                        $dnsIPs = @([System.Net.Dns]::GetHostAddresses($hs) | ForEach-Object { $_.ToString() })
                        $dnsOK = $true
                    }
                } catch { $dnsOK = $false }

                [void]$history.Insert(0,@{id=(Get-Date).Ticks;type='url';
                    input=$inp.Substring(0,[Math]::Min(200,$inp.Length));
                    score=$result.score;level=$result.level;label=$result.label;
                    findingCount=$result.findingCount;timestamp=$result.timestamp;
                    color=$result.color;emoji=$result.emoji})
                if ($history.Count -gt 100) { $history.RemoveAt(100) }

                $ms = [Math]::Round(((Get-Date)-$t0).TotalMilliseconds)
                WriteJSON $ctx @{success=$true;analysis=@{
                    input=$inp;type='url';score=$result.score;level=$result.level;
                    label=$result.label;emoji=$result.emoji;color=$result.color;
                    confidence=$result.confidence;findingCount=$result.findingCount;
                    severityCounts=$result.severityCounts;findings=$result.findings;
                    timestamp=$result.timestamp;elapsed_ms=$ms;
                    dns_resolved=$dnsOK;dns_ips=$dnsIPs}}
                break
            }

            # ── Analyze Email ─────────────────────────────
            'POST /api/analyze/email' {
                $t0  = Get-Date
                $bod = ReadBody $ctx | ConvertFrom-Json
                $inp = $bod.email
                if (-not $inp) { WriteJSON $ctx @{success=$false;error='Missing email'} 400; break }

                $findings = Analyze-Email $inp
                $result   = Score-Findings $findings

                [void]$history.Insert(0,@{id=(Get-Date).Ticks;type='email';
                    input=$inp.Substring(0,[Math]::Min(200,$inp.Length));
                    score=$result.score;level=$result.level;label=$result.label;
                    findingCount=$result.findingCount;timestamp=$result.timestamp;
                    color=$result.color;emoji=$result.emoji})
                if ($history.Count -gt 100) { $history.RemoveAt(100) }

                $ms = [Math]::Round(((Get-Date)-$t0).TotalMilliseconds)
                WriteJSON $ctx @{success=$true;analysis=@{
                    input_preview=$inp.Substring(0,[Math]::Min(150,$inp.Length));
                    type='email';score=$result.score;level=$result.level;
                    label=$result.label;emoji=$result.emoji;color=$result.color;
                    confidence=$result.confidence;findingCount=$result.findingCount;
                    severityCounts=$result.severityCounts;findings=$result.findings;
                    timestamp=$result.timestamp;elapsed_ms=$ms}}
                break
            }

            # ── History ───────────────────────────────────
            'GET /api/history' {
                $qs = $req.QueryString
                $lim = [Math]::Min((if ($qs['limit']) { [int]$qs['limit'] } else { 20 }), 100)
                $off = if ($qs['offset']) { [int]$qs['offset'] } else { 0 }
                $typ = $qs['type']
                $fil = if ($typ) { @($history | Where-Object { $_.type -eq $typ }) } else { @($history) }
                WriteJSON $ctx @{success=$true;total=$fil.Count;
                    history=@($fil | Select-Object -Skip $off -First $lim)}
                break
            }

            # ── Clear History ─────────────────────────────
            'DELETE /api/history' {
                $n = $history.Count; $history.Clear()
                WriteJSON $ctx @{success=$true;message="Cleared $n record(s)."}; break
            }

            # ── Stats ─────────────────────────────────────
            'GET /api/stats' {
                $byLvl = @{}
                $history | ForEach-Object { $byLvl[$_.level] = ($byLvl[$_.level] -as [int]) + 1 }
                $avg = if ($history.Count) { [Math]::Round(($history|Measure-Object -Property score -Average).Average) } else { 0 }
                WriteJSON $ctx @{success=$true;stats=@{
                    total=$history.Count;
                    url_scans=@($history|Where-Object{$_.type-eq'url'}).Count;
                    email_scans=@($history|Where-Object{$_.type-eq'email'}).Count;
                    avg_score=$avg;by_level=$byLvl;
                    server=@{engine='Windows PowerShell';port=$Port;
                        uptime_sec=[Math]::Round(((Get-Date)-$startTime).TotalSeconds);
                        ps_ver=$PSVersionTable.PSVersion.ToString()}}}
                break
            }

            # ── 404 ───────────────────────────────────────
            default {
                WriteJSON $ctx @{success=$false;error="Not found: $meth $path"} 404
                break
            }
        }

    } catch [System.Net.HttpListenerException] {
        if ($listener.IsListening) { Write-Host "  [WARN] $_" -ForegroundColor Yellow }
    } catch {
        Write-Host "  [ERR] $_" -ForegroundColor Red
        Log-Error "Request error: $_"
        try { WriteJSON $ctx @{success=$false;error=$_.ToString()} 500 } catch {}
    }
}

} catch {
    Log-Error "FATAL: $_"
    Log-Error "Stack: $($_.ScriptStackTrace)"
    Write-Host ""
    Write-Host "  A fatal error occurred. Check server-error.log for details." -ForegroundColor Red
    Write-Host "  Location: $PSScriptRoot\server-error.log" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "  Press Enter to exit"
    exit 1
}
