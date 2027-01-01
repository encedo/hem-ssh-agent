; The Windows installer, for the current user: no administrator rights (as
; Encedo Bridge's). Does what install.ps1 does, into the same place.
;
;   makensis -DVERSION=0.5.1 -DARCH=amd64|arm64 -DBIN=<directory with the programs> -DOUT=<setup.exe> installer.nsi
;
; Silent: setup.exe /S, "%LOCALAPPDATA%\Programs\hem-ssh-agent\uninstall.exe" /S.
; The configuration (%APPDATA%\hem-ssh-agent) and the log are never touched,
; not by the uninstaller either; the keys are in the HEM.
Unicode true
!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh

!define NAME "HEM SSH agent"
!define MAKER "RKV sp. z o.o."
!define APPID "com.encedo.hem-ssh-agent"
!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPID}"
!define AUMID "Software\Classes\AppUserModelId\${APPID}"
!define RUN "Software\Microsoft\Windows\CurrentVersion\Run"

Name "${NAME}"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\hem-ssh-agent"
RequestExecutionLevel user
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "${NAME}"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey FileDescription "${NAME} setup"
VIAddVersionKey CompanyName "${MAKER}"
VIAddVersionKey LegalCopyright "Copyright (c) 2026 Krzysztof Rutecki"

!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\hem-ssh-agent-gui.exe"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; $1 = 1 when the file cannot be opened for writing: the program runs.
!macro Running FILE
  ${If} ${FileExists} "$INSTDIR\${FILE}"
    ClearErrors
    FileOpen $0 "$INSTDIR\${FILE}" a
    ${If} ${Errors}
      StrCpy $1 1
    ${Else}
      FileClose $0
    ${EndIf}
  ${EndIf}
!macroend

; A running program's file cannot be replaced: the window and the agent (which
; outlives the window) are ended, after a question; a silent run does not ask.
!macro EndRunning
  StrCpy $1 0
  !insertmacro Running "hem-ssh-agent-gui.exe"
  !insertmacro Running "hem-ssh-agentw.exe"
  !insertmacro Running "hem-ssh-agent.exe"
  ${If} $1 = 1
    ${If} ${Cmd} `MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "${NAME} is running. It will be closed, and ssh cannot use its keys until it is started again." /SD IDOK IDCANCEL`
      Abort
    ${EndIf}
    nsExec::Exec 'taskkill /F /IM hem-ssh-agent-gui.exe /IM hem-ssh-agentw.exe /IM hem-ssh-agent.exe'
    Pop $0
    Sleep 1000
  ${EndIf}
!macroend

Function .onInit
  SetShellVarContext current
!if "${ARCH}" == "arm64"
  ${IfNot} ${IsNativeARM64}
    MessageBox MB_OK|MB_ICONSTOP "This installer is for Windows on ARM. This computer needs the amd64 one." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
!else
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "${NAME} needs a 64-bit Windows." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
!endif
FunctionEnd

Section
  !insertmacro EndRunning
  SetOutPath "$INSTDIR"
  File "${BIN}\hem-ssh-agent.exe"
  File "${BIN}\hem-ssh-agentw.exe"
  File "${BIN}\hem-ssh-agent-gui.exe"
  File "icon.ico"
  File "..\..\README.md"
  File "/oname=LICENSE.txt" "..\..\LICENSE"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\hem-ssh-agent-gui.exe" "" "$INSTDIR\icon.ico"

  ; Start at logon (`hem-ssh-agent install`). An entry that is there stays: it
  ; may name a configuration of its own (install.ps1 -Config).
  ReadRegStr $0 HKCU "${RUN}" "hem-ssh-agent"
  ${If} $0 == ""
    nsExec::ExecToLog '"$INSTDIR\hem-ssh-agent.exe" install'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Not set to start at logon ($0)."
    ${EndIf}
  ${EndIf}

  ; What a notification calls this program: without it, its identifier.
  WriteRegStr HKCU "${AUMID}" "DisplayName" "${NAME}"
  WriteRegStr HKCU "${AUMID}" "IconUri" "$INSTDIR\icon.ico"

  WriteRegStr HKCU "${UNINST}" "DisplayName" "${NAME}"
  WriteRegStr HKCU "${UNINST}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST}" "Publisher" "${MAKER}"
  WriteRegStr HKCU "${UNINST}" "URLInfoAbout" "https://github.com/encedo/hem-ssh-agent"
  WriteRegStr HKCU "${UNINST}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "${UNINST}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST}" "NoRepair" 1
SectionEnd

Function un.onInit
  SetShellVarContext current
FunctionEnd

Section Uninstall
  !insertmacro EndRunning
  nsExec::ExecToLog '"$INSTDIR\hem-ssh-agent.exe" uninstall'
  Pop $0
  Delete "$INSTDIR\hem-ssh-agent-gui.exe"
  Delete "$INSTDIR\hem-ssh-agentw.exe"
  Delete "$INSTDIR\hem-ssh-agent.exe"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${NAME}.lnk"
  DeleteRegKey HKCU "${AUMID}"
  DeleteRegKey HKCU "${UNINST}"
SectionEnd
