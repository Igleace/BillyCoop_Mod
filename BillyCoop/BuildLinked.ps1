# Set Working Directory
Split-Path $MyInvocation.MyCommand.Path | Push-Location
[Environment]::CurrentDirectory = $PWD

Remove-Item "$env:RELOADEDIIMODS/BillyCoop/*" -Force -Recurse
dotnet publish "./BillyCoop.csproj" -c Release -o "$env:RELOADEDIIMODS/BillyCoop" /p:OutputPath="./bin/Release" /p:ReloadedILLink="true"

# Restore Working Directory
Pop-Location