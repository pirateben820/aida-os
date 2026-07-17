$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:8765/")
$listener.Start()
Write-Host "Serving on http://localhost:8765/"

while ($listener.IsListening) {
  $ctx = $listener.GetContext()
  $req = $ctx.Request
  $res = $ctx.Response

  $path = $req.Url.LocalPath.TrimStart('/')
  if ($path -eq '' -or $path -eq 'index.html') { $path = 'card.html' }

  $file = Join-Path $PSScriptRoot $path
  if (Test-Path $file) {
    $bytes = [System.IO.File]::ReadAllBytes($file)
    $ext = [System.IO.Path]::GetExtension($file).ToLower()
    $mime = switch($ext) {
      '.html' { 'text/html; charset=utf-8' }
      '.js'   { 'application/javascript' }
      '.css'  { 'text/css' }
      '.png'  { 'image/png' }
      '.jpg'  { 'image/jpeg' }
      default { 'application/octet-stream' }
    }
    $res.ContentType = $mime
    $res.ContentLength64 = $bytes.Length
    $res.OutputStream.Write($bytes, 0, $bytes.Length)
  } else {
    $res.StatusCode = 404
  }
  $res.Close()
}
