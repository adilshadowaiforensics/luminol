# PLANTED TEST FILE - NOT PART OF LUMINOL, NEVER SHIPPED, NEVER RUN.
# The PowerShell analysis workflow checks that every security rule in tools/PSScriptAnalyzerSettings.psd1 reports
# this file. If a rule name were misspelled or a rule stopped working, this check fails instead of passing silently.
function Connect-Planted([string]$Password, [string]$UserName, [string]$Credential) {
  $secure = ConvertTo-SecureString $Password -AsPlainText -Force
  Invoke-Expression 'Get-Date'
  Get-FileHash -Algorithm MD5 -Path $env:TEMP
  Invoke-WebRequest -Uri 'http://example.invalid' -AllowUnencryptedAuthentication
  Invoke-Command -ComputerName 'server01' -ScriptBlock { Get-Date }
  return $secure
}
