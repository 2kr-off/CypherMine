@echo off
setlocal
set "SRC=%~dp0..\application\cyphermine.py"
set "DEST=%LOCALAPPDATA%\CypherMine"
if not exist "%SRC%" (echo Decompressez tout le zip avant de lancer l'installateur. & pause & exit /b 1)
py -3 -c "import tkinter" >nul 2>&1
if errorlevel 1 (
  choice /m "Python est necessaire. L'installer maintenant"
  if errorlevel 2 exit /b 1
  winget install -e --id Python.Python.3.13
  echo Fermez cette fenetre puis relancez l'installateur.
  pause
  exit /b
)
if not exist "%DEST%" mkdir "%DEST%"
copy /y "%SRC%" "%DEST%\cyphermine.py" >nul
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\CypherMine.lnk'); $s.TargetPath=(Get-Command pyw).Source; $s.Arguments='-3 \"'+$env:DEST+'\cyphermine.py\"'; $s.Save()"
if errorlevel 1 (echo Le raccourci n'a pas pu etre cree.) else (echo Installe. Raccourci CypherMine sur le Bureau.)
pause
