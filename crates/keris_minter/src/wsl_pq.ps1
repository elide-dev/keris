$ErrorActionPreference = 'Stop'
$op = [Console]::ReadLine()
$id = [Console]::ReadLine()
if ($id -cnotmatch '^[a-f0-9]{32}$' -or $op -cnotin 'probe','create','open') { throw 'Bad request' }
$name = 'Keris.MLDSA87.' + $id
$provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
$k = $rsa = $seed = $check = $null
$created = $false
try {
  if ($op -ceq 'open') {
    $blob = [Convert]::FromBase64String([Console]::ReadLine())
    if ($blob.Length -ne 256) { throw 'Invalid wrapped seed' }
    $k = [Security.Cryptography.CngKey]::Open($name,$provider)
  } else {
    $p = [Security.Cryptography.CngKeyCreationParameters]::new()
    $p.Provider = $provider
    $p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $p.KeyUsage = [Security.Cryptography.CngKeyUsages]::Decryption
    $p.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes([int]2048),0))
    $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,$name,$p)
    $created = $true
  }
  if ($k.ExportPolicy -ne 0 -or ($k.KeyUsage -band [Security.Cryptography.CngKeyUsages]::Decryption) -eq 0 -or $k.KeySize -ne 2048 -or $k.Provider.Provider -cne $provider.Provider) { throw 'Wrong key policy' }
  $rsa = [Security.Cryptography.RSACng]::new($k)
  $pad = [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256
  if ($created) {
    $seed = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($seed) } finally { $rng.Dispose() }
    $blob = $rsa.Encrypt($seed,$pad)
  }
  $check = $rsa.Decrypt($blob,$pad)
  if ($check.Length -ne 32) { throw 'Unexpected length' }
  if ($created) {
    for ($i=0;$i -lt 32;$i++) { if ($seed[$i] -ne $check[$i]) {throw 'Round trip failed'} }
    if ($op -ceq 'probe') { [Console]::WriteLine('ok') }
    else { [Console]::OpenStandardOutput().Write($blob,0,256) }
  } else {
    [Console]::OpenStandardOutput().Write($check,0,32)
  }
} finally {
  if ($seed) { [Array]::Clear($seed,0,32) }
  if ($check) { [Array]::Clear($check,0,$check.Length) }
  if ($rsa) { $rsa.Dispose() }
  if ($k) {
    if ($created -and ($op -ceq 'probe' -or $Error.Count -gt 0)) { $k.Delete() }
    $k.Dispose()
  }
}
