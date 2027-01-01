; tunlion desktop: Windows installer hooks (Tauri NSIS, per-user install).
;
; - "Send with tunlion" on a file's right-click menu. Windows does not let
;   files drop on tray icons, so a send starts here.
; - "Add tunlion to the command line" puts the install dir on the user PATH.
;   The dir holds the bundled tunlion.exe and tl.cmd (the CLI release's `tl`
;   shim, packaging/windows/tl.cmd), so both names work; neither is a second
;   copy. On by default: an interactive install asks with Yes preselected, a
;   silent one (/S) adds it. /NOPATH opts out in either; an update (/UPDATE)
;   leaves PATH as it is.
;   PATH is edited only by user-path.ps1 (installed beside tunlion.exe; the
;   tray's "Add tunlion to the command line" runs it too): the folder is an
;   argument, never spliced into a command, %VAR% entries are kept, and
;   "C:\x\" and "C:\x" are one entry.
; Both are removed on uninstall.

!include "FileFunc.nsh"

!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\*\shell\tunlion" "" "Send with tunlion"
  WriteRegStr HKCU "Software\Classes\*\shell\tunlion" "Icon" '"$INSTDIR\tunlion-desktop.exe",0'
  WriteRegStr HKCU "Software\Classes\*\shell\tunlion\command" "" '"$INSTDIR\tunlion-desktop.exe" --send "%1"'

  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/NOPATH" $R1
  IfErrors 0 tl_path_done
  ; An in-app update (the Tauri updater passes /UPDATE) keeps the choice the
  ; first install made, so an opt-out is not undone on every update.
  ClearErrors
  ${GetOptions} $R0 "/UPDATE" $R1
  IfErrors 0 tl_path_done
  IfSilent tl_add_path
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON1 "Add tunlion to the command line?$\r$\n$\r$\nThis puts the tunlion that comes with the app, and its tl shortcut, on your PATH, so a terminal can run them." /SD IDYES IDNO tl_path_done
  tl_add_path:
    nsExec::Exec '"powershell" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\user-path.ps1" add "$INSTDIR"'
    Pop $0
  tl_path_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Off the user PATH, while user-path.ps1 is still installed.
  nsExec::Exec '"powershell" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\user-path.ps1" remove "$INSTDIR"'
  Pop $0
  ; Quit a running tray (it stops only the daemon it started).
  CreateDirectory "$LOCALAPPDATA\tunlion-desktop"
  FileOpen $0 "$LOCALAPPDATA\tunlion-desktop\quit.request" w
  FileClose $0
  Sleep 3000
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegKey HKCU "Software\Classes\*\shell\tunlion"
!macroend
