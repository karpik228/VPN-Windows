!macro NSIS_HOOK_PREINSTALL
!macroend

!macro NSIS_HOOK_POSTINSTALL
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; убираем задание автозапуска, чтобы не оставалось следов после удаления
  nsExec::Exec 'schtasks /Delete /TN "BrokeSec Autostart" /F'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
!macroend
