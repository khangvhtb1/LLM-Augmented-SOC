$ErrorActionPreference = 'Stop'
$renew = Join-Path $PSScriptRoot 'new_kb2_session.ps1'
if (!(Test-Path -LiteralPath $renew)) { throw 'Missing new_kb2_session.ps1' }
while ($true) {
    ssh.exe -tt -i "$HOME\.ssh\id_lab" -o BatchMode=yes -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=8 lab@192.0.2.20 'cd /home/lab/kb2-victim && KB2_WINDOWS_MENU=1 python3 -B replay.py --menu'
    $code = $LASTEXITCODE
    if ($code -eq 0) { break }
    if ($code -ne 42) { throw "Victim menu stopped ($code)" }
    & $renew
}
