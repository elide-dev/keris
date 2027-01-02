$ErrorActionPreference = "Stop"
$op = [Console]::ReadLine()
$id = [Console]::ReadLine()
if ($id -cnotmatch "^[0-9a-f]{32}$") { throw "Invalid handle" }
$name = "Keris.Device." + $id
$provider = [System.Security.Cryptography.CngProvider]::new("Microsoft Platform Crypto Provider")
$k = $null
$ecdsa = $null
try {
  if ($op -eq "probe" -or $op -eq "create") {
    $p = [System.Security.Cryptography.CngKeyCreationParameters]::new()
    $p.Provider = $provider
    $p.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing
    $p.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $k = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP384,$name,$p)
  } elseif ($op -eq "sign") {
    $k = [System.Security.Cryptography.CngKey]::Open($name,$provider)
  } else { throw "Invalid operation" }
  if ($k.ExportPolicy -ne 0 -or $k.KeyUsage -ne [System.Security.Cryptography.CngKeyUsages]::Signing) {
    throw "Unexpected key policy"
  }
  $pub = $k.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
  if ($pub.Length -ne 104 -or [Text.Encoding]::ASCII.GetString($pub,0,4) -cne "ECS3" -or
      [BitConverter]::ToUInt32($pub,4) -ne 48) { throw "Expected P-384" }
  $ecdsa = [System.Security.Cryptography.ECDsaCng]::new($k)
  $inputBytes = [Convert]::FromBase64String([Console]::ReadLine())
  $signature = $ecdsa.SignData($inputBytes,[System.Security.Cryptography.HashAlgorithmName]::SHA384)
  [Console]::WriteLine([Convert]::ToBase64String($pub))
  [Console]::WriteLine([Convert]::ToBase64String($signature))
} finally {
  if ($ecdsa) { $ecdsa.Dispose() }
  if ($k) {
    if ($op -eq "probe") { $k.Delete() }
    $k.Dispose()
  }
}
