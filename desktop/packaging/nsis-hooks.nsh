; tunlion desktop: Windows installer hooks (Tauri NSIS, per-user install).
;
; - "Send with tunlion" on a file's right-click menu. Windows does not let
;   files drop on tray icons, so a send starts here.
; - The "Add tunlion to the command line" option puts the install dir (which
;   holds the bundled tunlion.exe) on the user PATH. It is never a second
;   copy. Asked in an interactive install, or given as /PATH in a silent one.
; Both are removed on uninstall.

!include "FileFunc.nsh"

!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\*\shell\tunlion" "" "Send with tunlion"
  WriteRegStr HKCU "Software\Classes\*\shell\tunlion" "Icon" '"$INSTDIR\tunlion-desktop.exe",0'
  WriteRegStr HKCU "Software\Classes\*\shell\tunlion\command" "" '"$INSTDIR\tunlion-desktop.exe" --send "%1"'

  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/PATH" $R1
  IfErrors 0 tl_add_path
  IfSilent tl_path_done
  MessageBox MB_YESNO|MB_ICONQUESTION "Add tunlion to the command line?$\r$\n$\r$\nThis puts the tunlion that comes with the app on your PATH, so a terminal can run it." /SD IDNO IDNO tl_path_done
  tl_add_path:
    nsExec::Exec `powershell -NoProfile -NonInteractive -Command "$$d='$INSTDIR'; $$p=[Environment]::GetEnvironmentVariable('Path','User'); if (-not (($$p -split ';') -contains $$d)) { [Environment]::SetEnvironmentVariable('Path', ($$(if ($$p) { $$p + ';' } else { '' }) + $$d), 'User') }"`
    Pop $0
  tl_path_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Quit a running tray (it stops only the daemon it started).
  CreateDirectory "$LOCALAPPDATA\tunlion-desktop"
  FileOpen $0 "$LOCALAPPDATA\tunlion-desktop\quit.request" w
  FileClose $0
  Sleep 3000
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegKey HKCU "Software\Classes\*\shell\tunlion"
  nsExec::Exec `powershell -NoProfile -NonInteractive -Command "$$d='$INSTDIR'; $$p=[Environment]::GetEnvironmentVariable('Path','User'); if ($$p) { [Environment]::SetEnvironmentVariable('Path', (($$p -split ';') | Where-Object { $$_ -and $$_ -ne $$d }) -join ';', 'User') }"`
  Pop $0
!macroend
