; FiSH_11 installer for mIRC
;
; Build (release.ps1 does this automatically when makensis is installed):
;   makensis /DVERSION=11.26.1 ^
;            /DSRCDIR="C:\path\to\stage\fish_11" ^
;            /DOUTFILE="C:\path\to\FiSH_11-setup.exe" installer\fish_11.nsi
;
; The installer detects the mIRC directory (uninstall registry entry, common
; paths) and copies the whole FiSH_11 package into <mIRC>\fish_11\.

Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef SRCDIR
  !error "SRCDIR must point to the staged fish_11 directory"
!endif
!ifndef OUTFILE
  !define OUTFILE "FiSH_11-setup.exe"
!endif

Name "FiSH_11 ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES32\mIRC"
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\mIRC" "InstallLocation"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "FiSH_11"
VIAddVersionKey "FileDescription" "FiSH_11 installer for mIRC"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "GPL-3.0-or-later"
VIAddVersionKey "CompanyName" "FiSH_11"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_TITLE "FiSH_11 ${VERSION} installed"
!define MUI_FINISHPAGE_TEXT "In mIRC, load the script:$\r$\n$\r$\n    /load -rs fish_11\fish_11.mrc$\r$\n$\r$\nThe DLLs are loaded automatically by the script."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetRegView 32

  ; mIRC's own uninstall entry (installed version).
  ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\mIRC" "InstallLocation"
  ${If} $0 != ""
    ${If} ${FileExists} "$0\mirc.exe"
      StrCpy $INSTDIR $0
      Return
    ${EndIf}
  ${EndIf}

  ; Per-user install.
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\mIRC" "InstallLocation"
  ${If} $0 != ""
    ${If} ${FileExists} "$0\mirc.exe"
      StrCpy $INSTDIR $0
      Return
    ${EndIf}
  ${EndIf}

  ; Older / portable layouts.
  ReadRegStr $0 HKLM "Software\mIRC" "InstallDir"
  ${If} $0 != ""
    ${If} ${FileExists} "$0\mirc.exe"
      StrCpy $INSTDIR $0
      Return
    ${EndIf}
  ${EndIf}

  ${If} ${FileExists} "$PROGRAMFILES32\mIRC\mirc.exe"
    StrCpy $INSTDIR "$PROGRAMFILES32\mIRC"
    Return
  ${EndIf}

  ${If} ${FileExists} "$LOCALAPPDATA\mIRC\mirc.exe"
    StrCpy $INSTDIR "$LOCALAPPDATA\mIRC"
    Return
  ${EndIf}
FunctionEnd

Function .onVerifyInstDir
  ${IfNot} ${FileExists} "$INSTDIR\mirc.exe"
    MessageBox MB_ICONEXCLAMATION|MB_OK "mirc.exe was not found in:$\r$\n$INSTDIR$\r$\n$\r$\nPlease select your mIRC installation folder."
  ${EndIf}
FunctionEnd

Section "FiSH_11 for mIRC" SEC_MAIN
  SetOutPath "$INSTDIR\fish_11"
  File /r "${SRCDIR}\*.*"

  WriteUninstaller "$INSTDIR\fish_11\Uninstall-FiSH_11.exe"

  ${GetSize} "$INSTDIR\fish_11" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "DisplayName" "FiSH_11 ${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "Publisher" "FiSH_11"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "InstallLocation" "$INSTDIR\fish_11"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "UninstallString" '"$INSTDIR\fish_11\Uninstall-FiSH_11.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "DisplayIcon" "$INSTDIR\mirc.exe,0"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "EstimatedSize" "$0"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 32
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\FiSH_11"

  ; Never delete keys or configuration silently.
  MessageBox MB_YESNO|MB_ICONQUESTION \
    "Also delete FiSH_11 configuration, keys and logs?$\r$\n$\r$\nChoose No to keep fish_11.ini, the keychain and blowfish.ini." \
    IDYES remove_all

  Delete "$INSTDIR\fish_11\*.dll"
  Delete "$INSTDIR\fish_11\*.exe"
  Delete "$INSTDIR\fish_11\*.mrc"
  Delete "$INSTDIR\fish_11\*.md"
  Delete "$INSTDIR\fish_11\*.txt"
  Delete "$INSTDIR\fish_11\*.example"
  Delete "$INSTDIR\fish_11\*.EXAMPLE"
  Delete "$INSTDIR\fish_11\blow.ini-EXAMPLE"
  RMDir /r "$INSTDIR\fish_11\assets"
  Delete "$INSTDIR\fish_11\Uninstall-FiSH_11.exe"
  Goto done

  remove_all:
    RMDir /r "$INSTDIR\fish_11"

  done:
SectionEnd
