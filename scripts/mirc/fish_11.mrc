;***********************
;* FiSH_11 mIRC Script *
;***********************
; "FiSH_11" - Secure IRC encryption script for mIRC
; Written by GuY, 2025-26. Licensed under GPL-v3.
;
; SECURITY NOTICE: The security of this script depends entirely on the
; binary DLL files (fish_11.dll, fish_11_inject.dll). This mIRC script
; only provides the user interface. Ensure the DLLs are from a trusted
; source, as vulnerabilities in them can compromise your system.

; === INITIALIZATION AND STARTUP ===
on *:START: {
  ; A fresh mIRC process has no toolbar button yet, even though variables
  ; persist across restarts.
  unset %Fish11Toolbar
  .fish11_startup
}

; Keep the DLL's notion of the current network in sync with mIRC, and let a
; bouncer connection use the real network name for key lookup.
on *:CONNECT: {
  if (%Fish11DllFile == $null) return
  var %bnc = $dll(%Fish11DllFile, FiSH11_BncDetect, $server)
  set %Fish11BncDetected $iif(%bnc == none, 0, 1)
  if (%bnc != none) echo $color(Mode text) -at *** FiSH_11: bouncer detected (%bnc) on $server
  var %net = $fish11_GetIniValue(bnc_network)
  if (%net == $null) %net = $network
  if (%net != $null) noop $dll(%Fish11DllFile, FiSH11_SetNetwork, %net)
  ; The /toolbar command requires a server connection.
  fish11_InitToolbar
}

; === DISPLAY COLORS ===
; mIRC formatting: $chr(2) bold, $chr(3)<fg>[,<bg>] color, $chr(15) reset.
; Color codes are always two digits so text starting with a digit cannot be
; mistaken for part of the code.
alias fish11_hdr { return $+($chr(2), $chr(3), 11, $1-, $chr(15)) }
alias fish11_cmd { return $+($chr(3), 08, $1-, $chr(15)) }
alias fish11_dim { return $+($chr(3), 14, $1-, $chr(15)) }
alias fish11_ok { return $+($chr(3), 03, $1-, $chr(15)) }
alias fish11_bad { return $+($chr(3), 04, $1-, $chr(15)) }

alias fish11_startup {
  echo 4 -a *** FiSH_11 SECURITY NOTiCE *** This script relies on 2 external DLL files. Only use trusted, signed versions from official sources.  ***
  echo 4 -a *** FiSH_11 SECURITY NOTiCE *** Never run this script if you suspect your system has been compromised.                                ***

  var %exe_dir = $nofile($mircexe)

  ; FiSH_11 files live in <mIRC folder>\fish_11\ (legacy flat layout is still
  ; accepted when the DLLs are directly in the mIRC folder).
  var %fish11_dir = %exe_dir $+ fish_11\
  if ((!$exists($qt(%fish11_dir $+ fish_11.dll))) && ($exists($qt(%exe_dir $+ fish_11.dll)))) {
    %fish11_dir = %exe_dir
  }
  set %Fish11Dir %fish11_dir

  ; Set paths to DLLs
  %Fish11InjectDllFile = $qt(%fish11_dir $+ fish_11_inject.dll)
  %Fish11DllFile = $qt(%fish11_dir $+ fish_11.dll)

  ; Set the mIRC directory before anything that can need the configuration:
  ; the FiSH 10 migration popup runs before the rest of the startup and may
  ; halt it, leaving MIRCDIR unset for later commands.
  if ($exists(%Fish11DllFile)) {
    noop $dll(%Fish11DllFile, FiSH11_SetMircDir, %fish11_dir)
  }

  ; A legacy fish_10.mrc (old flat install) loads fish_inject.dll; loading the
  ; new fish_11_inject.dll next to it crashes mIRC with a stack overflow.
  ; The bundled fish_10.mrc defines fish10_inert_with_fish11 and stays inert.
  ; Offer to migrate its keys instead of just aborting.
  if ($isalias(fishdebug) && !$isalias(fish10_inert_with_fish11)) {
    var %source = %blow_ini
    if (!$isfile(%source)) %source = $mircdir $+ blow.ini
    if (!$isfile(%source)) %source = %Fish11Dir $+ blow.ini
    var %dest = $mircdir $+ blowfish.ini
    var %choice = $input(FiSH 10 migration $crlf $crlf Source: $iif($isfile(%source), %source, not found) $crlf Destination: %dest $crlf $crlf Type 1 to migrate the keys and move the old script to backup, then restart mIRC (recommended) $crlf Type 2 to restart mIRC without migrating $crlf Type 3 to cancel and keep FiSH 10 (FiSH_11 will not start), eq, FiSH_11 - old fish_10.mrc detected)

    if (%choice == 1) {
      if (!$isfile(%source)) {
        echo 4 -a *** FiSH_11: no blow.ini found - nothing to migrate.
      }
      else {
        var %result = $dll(%Fish11DllFile, FiSH10_MigrateConfig, %source $+ $chr(124) $+ %dest)
        echo 4 -a *** FiSH_11 migration: %result
      }

      ; Retire the old script so the next start does not detect it again.
      var %old_script = $iif(%blow_ini != $null, $+($nofile(%blow_ini), fish_10.mrc), $+($mircdir, fish_10.mrc))
      if (!$isfile(%old_script)) %old_script = $+($mircdir, fish_10.mrc)
      if ($isfile(%old_script) && $lower($nofile(%old_script)) != $lower(%Fish11Dir)) {
        var %backup = $+(%Fish11Dir, backup\fish_10-, $replace($date, $chr(47), -), -, $replace($time, $chr(58), -))
        echo 4 -a *** FiSH_11: moving old fish_10.mrc to %backup
        ; Timers isolate errors: /unload on a script that is not loaded must not
        ; abort the startup before the halt below.
        .timer.fish11_unload_fish10 1 0 unload -rs $qt(%old_script)
        .timer.fish11_move_fish10 1 2 fish11_move_fish10 $qt(%old_script) $qt(%backup)
      }
      else {
        echo 4 -a *** FiSH_11: remove fish_10.mrc from the script list (Alt+R -> Scripts), then restart mIRC.
      }
    }
    elseif (%choice == 2) {
      echo 4 -a *** FiSH_11: remove fish_10.mrc from the script list (Alt+R -> Scripts), then restart mIRC.
    }
    else {
      echo 4 -a *** FiSH_11: cancelled - keeping FiSH 10. Unload fish_11.mrc or restart with a single injector.
    }
    halt
  }

  ; Relay bot nickname for FCEP-2 sync/backlog (set to your MLS test bot's nick)
  %Fish11RelayNick = fish11_mls_bot

  echo 4 -a DEBUG : loading DLLs...
  echo 4 -a DEBUG : Fish11_InjectDllFile = %Fish11InjectDllFile
  echo 4 -a DEBUG : Fish11_DllFile = %Fish11DllFile

  ; Check if DLLs exist
  if (!$exists(%Fish11InjectDllFile)) {
    echo 4 -a *** FiSH_11 ERROR: inject DLL not found: %Fish11InjectDllFile
    halt
  }

  if (!$exists(%Fish11DllFile)) {
    echo 4 -a *** FiSH_11 ERROR: DLL not found: %Fish11DllFile
    halt
  }

  ; Check mIRC's DLL lock
  if ($lock(dll)) {
    echo 4 -a *** FiSH_11 ERROR: mIRC DLLs are locked. Enable DLLs in mIRC settings.
    halt
  }

  ; Initialize hash table for tracking key exchanges (X25519)
  if (!$hget(fish11.dh).size) {
    hmake fish11.dh 10
  }

  ; Initialize hash table for tracking legacy DH1080 key exchanges
  if (!$hget(fish10.dh).size) {
    hmake fish10.dh 10
  }

  ; Initialize hash table for per-channel script settings
  ; (the DLL INI functions only handle the global fish_11 config keys)
  if (!$hget(fish11.chansettings).size) {
    hmake fish11.chansettings 20
  }

  ; Initialize config file path (ask the DLL, which knows %Fish11Dir)
  %fish_config_file = $dll(%Fish11DllFile, FiSH11_GetConfigPath, $null)
  if ($left(%fish_config_file, 6) == Error: || %fish_config_file == $null) {
    %fish_config_file = $+(%fish11_dir, fish_11.ini)
  }
  ; mIRC's file identifiers do not understand the \\?\ extended-length prefix.
  %fish_config_file = $remove(%fish_config_file, $+($chr(92),$chr(92),?, $chr(92)))

  ; Upgrade the historical default mark ("12$chr(183)": literal color digits
  ; without the $chr(3) control code) to a visible lock prefix.
  var %raw_mark = $remove($fish11_GetIniValue(mark_encrypted), $chr(32))
  var %old_mark = 12 $+ $chr(36) $+ chr $+ $chr(40) $+ 183 $+ $chr(41)
  if (($fish11_GetIniIntValue(mark_position 1) != 0) && (%raw_mark == %old_mark)) {
    fish11_SetIniValue mark_encrypted $+($fish11_lock_glyph(1), $chr(32))
    fish11_SetIniIntValue mark_position 2
  }

  ; Get and display inject DLL version
  var %inject_version = $dll(%Fish11InjectDllFile, FiSH11_InjectVersion, $null)
  if (%inject_version) {
    echo -ts *** %inject_version ***
  }
  else {
    echo -ts *** FiSH_11: WARNING - could not load inject DLL version ***
  }

  ; Get and display core DLL version
  var %raw_version_info = $dll(%Fish11DllFile, FiSH11_GetVersion, $null)
  
  if (%raw_version_info) {
    ; Parse the raw string: VERSION|BUILD_TYPE
    ; 124 is ASCII for |
    var %version_string = $gettok(%raw_version_info, 1, 124)
    var %build_type = $gettok(%raw_version_info, 2, 124)

    ; Display the base version info
    echo -ts $fish11_hdr(%version_string)

    ; Display context-specific warning or info message
    if (%build_type == DEBUG) {
      echo 4 -ts $chr(3)4 *** WARNING WARNING WARNING WARNING WARNING WARNING WARNING WARNING WARNING WARNING ***
      echo 4 -ts $chr(3)4 *** 
      echo 4 -ts $chr(3)4 *** SECURITY WARNiNG : you're running a DEBUG version which logs EVERYTHING (keys, private messages, etc.) ON YOUR DISK.
      echo 4 -ts $chr(3)4 *** DO NOT USE THiS VERSION IN REAL LiFE.
      echo 4 -ts $chr(3)4 *** 
      echo 4 -ts $chr(3)4 *** WARNING WARNING WARNING WARNING WARNING WARNING WARNING WARNING WARNING WARNING ***
    }
    else {
      echo 4 -ts $chr(3)3 *** w00t, you are running a RELEASE version. Sensitive data is NOT logged.
    }
  }
  else {
    echo -ts *** FiSH_11: WARNING - could not load core DLL version ***
  }

  ; Initialize default settings if not already set
  if (%autokeyx == $null) { set %autokeyx [Off] }
  if (%NickTrack == $null) { set %NickTrack [Off] }
  if (%Fish11MenuMode == $null) { set %Fish11MenuMode simple }
  ; Key exchange timeout (seconds) - keep in sync with DLL constant; can be overridden by user
  if (%KEY_EXCHANGE_TIMEOUT_SECONDS == $null) { set %KEY_EXCHANGE_TIMEOUT_SECONDS 10 }

  ; Check if master key is unlocked, if not prompt user
  .fish11_check_masterkey

  ; Initialize FCEP-2 device identity
  .fish11_fcep2_init_device
}

; Runs from a timer after the old fish_10 script has been unloaded: moves the
; script (and its blow.ini) into the FiSH_11 backup folder.
; $1 = old fish_10.mrc path, $2 = backup folder.
alias fish11_move_fish10 {
  var %script = $1
  var %backup = $2
  if (!$isfile(%script)) return

  if (!$isdir($+($Fish11Dir, backup))) mkdir $+($Fish11Dir, backup)
  if (!$isdir(%backup)) mkdir %backup

  var %name = $remove(%script, $nofile(%script))
  .rename $qt(%script) $qt($+($backup, $chr(92), %name))

  var %blow = $+($nofile(%script), blow.ini)
  if ($isfile(%blow)) .rename $qt(%blow) $qt($+($backup, $chr(92), blow.ini))

  echo 4 -a *** FiSH_11: old FiSH 10 files moved to %backup
}


;*******************************
;* FiSH_11 Key Management      *
;*******************************
; Key set/get/del/list and fingerprint operations

; === TRACK NICK CHANGES FOR KEY MANAGEMENT ===
on *:NICK:{
  if (($nick == $me) || ($upper($newnick) == $upper($nick))) { return }
  if (($query($newnick) == $null) || (%NickTrack != [On])) { return }
  
  var %old_nick_key = $dll(%Fish11DllFile, FiSH11_FileGetKey, $nick)

  ; If we have a key for the old nick
  if ($fish11_isvalidkey(%old_nick_key)) {
    var %new_nick_key = $dll(%Fish11DllFile, FiSH11_FileGetKey, $newnick)

    ; If a different key already exists for the new nick, warn user about conflict
    if ($fish11_isvalidkey(%new_nick_key) && %new_nick_key != %old_nick_key) {
      echo $color(Error) -at *** FiSH_11: nick change conflict ! You have a key for $nick, who is now $newnick. However, you ALREADY have a different key for $newnick. No keys were changed. Please resolve this manually.
      unset %old_nick_key
      unset %new_nick_key
      return
    }

    ; Store the key under the new nickname
    var %set_result = $dll(%Fish11DllFile, FiSH11_SetKey, $+($network,$chr(32),$newnick,$chr(32),%old_nick_key))
    if (%set_result && $left(%set_result, 6) != Error:) {
      echo $color(Mode text) -at *** FiSH_11: key for $nick has been moved to new nick $newnick.
      ; Remove the key from the old nickname to prevent reuse by another user
      noop $dll(%Fish11DllFile, FiSH11_FileDelKey, $+($network,$chr(32),$nick))
    }
    else {
      echo $color(Error) -at *** FiSH_11: could not move key from $nick to $newnick $+ : $iif(%set_result, %set_result, Unknown error)
    }
    unset %new_nick_key
    unset %set_result
  }
  unset %old_nick_key
}


; === KEY MANAGEMENT FUNCTIONS ===
; Shared key writer.
; - a 44-char base64 key is stored verbatim through FiSH11_SetKey
; - anything else (passphrase, UTF-8 key) is derived by FiSH11_SetKeyFromPlaintext
alias fish11_writekey {
  var %target = $fish11_ask($1, Nickname or channel:, $active)
  if (%target == $null) return
  var %key = $fish11_ask($2-, Key or passphrase:)
  if (%key == $null) return
  var %msg
  var %is_base64 = 0
  if (($len(%key) == 44) && ($regex(%key, /^[A-Za-z0-9+\/=]+$/))) { var %is_base64 = 1 }

  if ($left(%target, 1) == # || $left(%target, 1) == &) {
    ; Channel keys are not stored like user keys.
    if (%is_base64) {
      %msg = $dll(%Fish11DllFile, FiSH11_SetManualChannelKey, $+(%target, $chr(32), %key))
    }
    else {
      %msg = $dll(%Fish11DllFile, FiSH11_SetManualChannelKeyFromPassword, $+(%target, $chr(32), %key))
    }
  }
  else {
    var %input = $+($network, $chr(32), %target, $chr(32), %key)
    if (%is_base64) {
      %msg = $dll(%Fish11DllFile, FiSH11_SetKey, %input)
    }
    else {
      %msg = $dll(%Fish11DllFile, FiSH11_SetKeyFromPlaintext, %input)
    }
  }

  if (%msg && $left(%msg, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_11: key set for %target on network $network
  }
  else {
    var %error_msg = $iif(%msg, %msg, Unknown error - could not set key for %target)
    echo $color(Error) -at *** FiSH_11: error setting key for %target - %error_msg
  }
  unset %msg
}

alias fish11_setkey { fish11_writekey $1- }

alias fish11_setkey_manual {
  if ($1 == $null || $2 == $null) {
    if ($window($active).type == channel) {
      fish11_set_manual_key_dialog $active
    }
    else {
      echo 4 -a Syntax: /fish11_setkey_manual <#channel> <base64_encoded_32byte_key>
      echo 4 -a Example: /fish11_setkey_manual #secret AGN2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0
    }
    return
  }

  ; Validate channel name format
  var %channel = $1
  if (!$regex(%channel, /^[#&]/)) {
    echo 4 -a Error: Channel name must start with # or &
    return
  }

  ; 44-char base64 keys go straight to the channel key store; longer
  ; passphrases use the DLL's KDF; short keys are padded and base64-encoded.
  var %raw = $2-
  var %is_b64 = $iif(((($len(%raw) == 43) || ($len(%raw) == 44)) && ($regex(%raw, /^[A-Za-z0-9+\/=]+$/))), 1, 0)

  if (%is_b64 || ($len(%raw) < 12)) {
    var %key = $fish11_normalize_manual_key(%raw)
    if ($left(%key, 6) == Error:) {
      echo -at $fish11_bad(*** FiSH_11: could not convert the key: %key)
      return
    }
    var %input = $+(%channel, $chr(32), %key)
    var %msg = $dll(%Fish11DllFile, FiSH11_SetManualChannelKey, %input)
  }
  else {
    var %input = $+(%channel, $chr(32), %raw)
    var %msg = $dll(%Fish11DllFile, FiSH11_SetManualChannelKeyFromPassword, %input)
  }

  if (%msg && $left(%msg, 6) != Error:) {
    echo -at $+($fish11_ok(*** FiSH_11:), $chr(32), $fish11_dim(manual channel key set for), $chr(32), $fish11_cmd(%channel))
  }
  else {
    var %error_msg = $iif(%msg, %msg, Unknown error - could not set manual key for %channel)
    echo -at $fish11_bad(*** FiSH_11: error setting manual key for %channel - %error_msg)
  }
}

alias fish11_setkey_utf8 { fish11_writekey $1- }


; === KEY EXCHANGE INIT ===
; Initialize key exchange
alias fish11_X25519_INIT {
  if (($1 == /query) || ($1 == $null)) var %cur_contact = $active
  else var %cur_contact = $1

  ; If there's an existing exchange in progress, cancel it first
  if ($hget(fish11.dh, %cur_contact) == 1) {
    echo $color(Mode text) -at *** FiSH_11: restarting key exchange with %cur_contact
  }

  ; Use a hash table to track in-progress exchanges.
  hadd -m fish11.dh %cur_contact 1

  var %pub = $dll(%Fish11DllFile, FiSH11_ExchangeKey, %cur_contact)

  ; Use regex to validate the entire key format.
  if ($regex(%pub, /^X25519_(INIT|ES):[A-Za-z0-9+\/=]+$/)) {
    .notice %cur_contact X25519_INIT %pub
    echo $color(Mode text) -tm %cur_contact *** FiSH_11: sent X25519_INIT to %cur_contact $+ , waiting for reply...
    ; Start a timer to cancel the exchange if no response is received
    .timer.fish11_x25519_ $+ %cur_contact 1 %KEY_EXCHANGE_TIMEOUT_SECONDS fish11_timeout_keyexchange %cur_contact
  }
  else {
    ; Fallback: show what we got (safely)
    hdel fish11.dh %cur_contact
    echo $color(Mode text) -at *** FiSH_11: ERROR - key exchange initiation failed. DLL returned: $qt(%pub)
  }
}

; Process received public key
alias fish11_ProcessPublicKey {
  if ($1 == $null || $2 == $null) {
    echo 4 -a Syntax: /fish11_ProcessPublicKey <nickname> <public_key>
    return
  }
  
  ; Process the public key
  var %result = $dll(%Fish11DllFile, FiSH11_ProcessPublicKey, $1 $2-)
  
  ; Check if processing was successful (no error message)
  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_11: key exchange completed with $1
    echo $color(Error) -at *** FiSH_11 WARNING: key exchange complete, but the identity of $1 is NOT VERIFIED.
    echo $color(Error) -at *** FiSH_11: use /fish_fp11 $1 to see their key fingerprint and verify it with them through a secure channel (e.g., voice call).
  }
  else {
    ; Display error message from DLL
    echo $color(Mode text) -at *** FiSH_11: %result
  }
}

; Shorthand for key exchange (hybrid HKX-1 first, with X25519 fallback)
alias keyx { fish11_keyx $1 }


; === USE KEY FROM ANOTHER CHANNEL/USER ===
alias fish11_usechankey {
  if ($1 == $null || $2 == $null) {
    echo 4 -a Syntax: /fish11_usechankey <target> <source_channel>
    return
  }
  if ($server == $null) {
    echo $color(Mode text) -at *** FiSH_11: ERROR - not connected to a server.
    return
  }
  var %theKey = $dll(%Fish11DllFile, FiSH11_FileGetKey, $2)
  if (!$fish11_isvalidkey(%theKey)) {
    echo $color(Mode text) -at *** FiSH_11: no valid key for $2 found
  }
  else {
    var %result
    if ($left($1, 1) == # || $left($1, 1) == &) {
      %result = $dll(%Fish11DllFile, FiSH11_SetManualChannelKey, $+($1,$chr(32),%theKey))
    }
    else {
      %result = $dll(%Fish11DllFile, FiSH11_SetKey, $+($network,$chr(32),$1,$chr(32),%theKey))
    }
    if (%result && $left(%result, 6) != Error:) {
      echo $color(Mode text) -at *** FiSH_11: using same key as $2 for $1
    }
    else {
      echo $color(Error) -at *** FiSH_11: could not set key for $1 - $iif(%result, %result, Unknown error)
    }
    unset %theKey
    unset %result
  }
}


; === SHOW KEY ===
alias fish11_showkey {
  if ($1 == /query || $1 == $null) var %cur_contact = $active
  else var %cur_contact = $1

  var %theKey = $dll(%Fish11DllFile, FiSH11_FileGetKey, %cur_contact)
  if ($fish11_isvalidkey(%theKey)) {
    window -dCo +l @FiSH-Key -1 -1 500 120
    aline @FiSH-Key Key for %cur_contact :
    aline -p @FiSH-Key %theKey
    
    ; Show key TTL (expiration) if available
    var %ttl = $dll(%Fish11DllFile, FiSH11_GetKeyTTL, %cur_contact)
    if (%ttl == EXPIRED) {
      aline @FiSH-Key Status: EXPIRED - use /fish11_X25519_INIT %cur_contact to renew
    }
    elseif (%ttl == NO_TTL) {
      aline @FiSH-Key Status: No expiration (manually set key)
    }
    elseif (%ttl isnum) {
      var %hours = $int($calc(%ttl / 3600))
      var %mins = $int($calc((%ttl % 3600) / 60))
      aline @FiSH-Key Status: Expires in %hours hours %mins minutes
    }
    
    unset %theKey
  }
  else {
    echo $color(Mode text) -at *** FiSH_11: no valid key for %cur_contact found
  }
}


; === REMOVE KEY ===
alias fish11_removekey {
  if ($1 == /query || $1 == $null) var %cur_contact = $active
  else var %cur_contact = $1
  
  ; Get result message from DLL
  var %msg = $dll(%Fish11DllFile, FiSH11_FileDelKey, $+($network,$chr(32),%cur_contact))
  
  ; Display message from DLL (works for both success and error)
  if (%msg) {
    echo $color(Mode text) -at *** FiSH_11: %msg
  }
  else {
    echo $color(Mode text) -at *** FiSH_11: error - could not remove key for %cur_contact
  }
}


; === SAFETY FUNCTION ===
; Safety function to prevent accidental key overwrites
alias fish11_setkey_safe {
  var %target = $1
  var %existing_key = $dll(%Fish11DllFile, FiSH11_FileGetKey, %target)

  if ($fish11_isvalidkey(%existing_key)) {
    if ($?!="Key already exists for %target $+ . Overwrite? (Yes/No)") {
      fish11_setkey %target $2-
    }
  }
  else {
    fish11_setkey %target $2-
  }
}


; === KEY TTL (EXPIRATION) ===
; Show the remaining lifetime of an exchange key
; Exchange keys have a 24-hour TTL from creation time
; Usage: /fish11_keyttl <nickname>
alias fish11_keyttl {
  if ($1 == $null) {
    echo 4 -a Syntax: /fish11_keyttl <nickname>
    return
  }
  
  var %nickname = $1
  var %ttl = $dll(%Fish11DllFile, FiSH11_GetKeyTTL, %nickname)
  
  if (%ttl == EXPIRED) {
    echo $color(Error) -at *** FiSH_11: key for %nickname has EXPIRED
    echo $color(Mode text) -at *** FiSH_11: use /fish11_X25519_INIT %nickname to establish a new key
  }
  elseif (%ttl == NO_TTL) {
    echo $color(Mode text) -at *** FiSH_11: key for %nickname has no expiration (manually set key)
  }
  elseif (%ttl isnum) {
    var %hours = $int($calc(%ttl / 3600))
    var %mins = $int($calc((%ttl % 3600) / 60))
    echo $color(Mode text) -at *** FiSH_11: key for %nickname expires in %hours hours %mins minutes
  }
  else {
    echo $color(Error) -at *** FiSH_11: could not get key TTL for %nickname
  }
}

; Short alias for key TTL
alias fkeyttl { fish11_keyttl $1 }


; === LIST ALL KEYS ===
alias fish11_file_list_keys {
  ; Check the DLL exists before trying to call it
  if (!$isfile(%Fish11DllFile)) {
    echo $color(Error) -at *** FiSH ERROR - DLL not found: %Fish11DllFile
    return
  }
  ; Ensure MIRCDIR is set (should already be set at startup, but be safe)
  var %fish11_dir = $iif(%Fish11Dir != $null, %Fish11Dir, $mircdir)
  noop $dll(%Fish11DllFile, FiSH11_SetMircDir, %fish11_dir)

  ; Fetch keys one by one: FiSH11_FileListKeys writes everything in the
  ; mIRC buffer at once and can be truncated when many keys are stored.
  echo $color(Mode text) -at --- FiSH Keys ---
  var %i = 0
  while (%i < 500) {
    var %line = $dll(%Fish11DllFile, FiSH11_FileListKeysItem, %i)
    if ($left(%line, 6) == Error:) {
      echo $color(Error) -at *** FiSH ERROR: %line
      return
    }
    if (%line == === End of keys list ===) {
      if (%i == 0) echo $color(Mode text) -at No keys stored.
      else echo $color(Mode text) -at --- %i key(s) ---
      return
    }
    echo $color(Mode text) -at %line
    inc %i
  }
  echo $color(Error) -at *** FiSH: key list truncated after 500 entries.
}


; Returns $true when a value returned by the DLL is an actual key
; (and not an error/message string).
alias -l fish11_isvalidkey {
  if ($1 == $null) return 0
  if ($left($1, 6) == Error:) return 0
  if ($len($1) < 4) return 0
  return 1
}

; Detect the "KEY_EXPIRED <nick>" identifier returned by the DLL
; and warn the user. Returns $true when handled.
alias -l fish11_check_keyexpired {
  if ($left($1, 12) != KEY_EXPIRED) return 0
  var %nick = $gettok($1, 2, 32)
  echo $color(Error) -at *** FiSH_11: key for %nick has EXPIRED - use /fish11_X25519_INIT %nick to renew it
  return 1
}

; Helper function to safely display multi-line text from DLL
alias -l fish11_display_multiline_result {
  var %text = $1-
  var %line_count = 0
  var %max_lines = 100

  ; Handle different line ending formats
  %text = $replace(%text, $chr(13) $+ $chr(10), $chr(1))
  %text = $replace(%text, $chr(13), $chr(1))
  %text = $replace(%text, $chr(10), $chr(1))

  ; Display each line
  var %i = 1
  var %num_tokens = $numtok(%text, 1)
  while (%i <= %num_tokens) {
    var %line = $gettok(%text, %i, 1)

    ; Safety check: limit number of lines to prevent crashes
    inc %line_count
    if (%line_count > %max_lines) {
      echo $color(Mode text) -at *** FiSH_11: output truncated (exceeded %max_lines lines)
      break
    }

    ; Display the line with proper formatting
    if ($len(%line) > 0) {
      echo $color(Mode text) -at %line
    }

    inc %i
  }
}


; === FINGERPRINT ===
; Helper function to get and format colored fingerprint for a target
; Returns the colored fingerprint or $null if not available
; Also caches the result in the fish11.fp hash table.
alias -l fish11_GetColoredFingerprint {
  var %target = $1
  
  ; Check if there's a cached fingerprint first
  if (!$hget(fish11.fp)) hmake fish11.fp 20
  if ($hget(fish11.fp, %target) != $null) {
    return $hget(fish11.fp, %target)
  
  }
  ; Get the fingerprint from DLL
  var %fingerprint = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, %target)
  
  ; Check if the response is an error message
  if ($left(%fingerprint, 6) == Error:) {
    return $null
  }
  
  ; Extract just the fingerprint part from the response
  var %fp_only = $gettok(%fingerprint, 2-, 58)
  var %fp_only = $strip(%fp_only)
  
  ; Validate that we have a proper fingerprint
  if (%fp_only == $null || $len(%fp_only) < 10 || $pos(%fp_only, $chr(32)) == 0) {
    return $null
  }
  
  ; Validate that we have at least 4 groups
  if ($numtok(%fp_only, 32) < 4) {
    return $null
  }

  ; Color every group (a fingerprint has more than 4 groups):
  ; 04=red, 12=blue, 03=green, 07=orange
  var %colors = 04 12 03 07
  var %colored_fp = $null
  var %i = 1
  while (%i <= $numtok(%fp_only, 32)) {
    var %color = $gettok(%colors, $calc((($i - 1) % 4) + 1), 32)
    var %colored_fp = %colored_fp $+ %color $+ $gettok(%fp_only, %i, 32)
    inc %i
  }
  
  ; Cache the result
  hadd fish11.fp %target %colored_fp
  
  return %colored_fp
}

; Display key fingerprint with color for a target
alias fish11_showfingerprint {
  if ($1 == /query || $1 == $null) {
    var %target = $active
  }
  else {
    var %target = $1
  }
  
  ; Check if we have a key for this target
  var %key = $dll(%Fish11DllFile, FiSH11_FileGetKey, %target)

  if ($fish11_isvalidkey(%key)) {
    var %colored_fp = $fish11_GetColoredFingerprint(%target)
    
    if (%colored_fp != $null) {
      ; Display the colored fingerprint
      echo $color(Mode text) -at *** FiSH_11: key fingerprint for %target is: %colored_fp
    }
    else {
      echo $color(Mode text) -at *** FiSH_11: Error: could not retrieve valid fingerprint for %target
    }
  }
  else {
    echo $color(Mode text) -at *** FiSH_11: no key found for %target
  }
}


; === ALIAS SHORTCUTS FOR USER COMMANDS ===
alias fish_genkey11 { fish11_setkey_safe $1 $2- }
alias fish_setkey11 { fish11_setkey $1 $2- }
alias fish_getkey11 { fish11_showkey $1 }
alias fish_fp11 { fish11_showfingerprint $1- }
alias fish_delkey11 { fish11_removekey $1 }
alias fish_listkeys11 { fish11_file_list_keys }
alias fish_encrypt11 { return $fish11_encrypt($1, $2-) }
alias fish_decrypt11 { return $fish11_decrypt($1, $2-) }
alias fish_keyx11 { fish11_X25519_INIT $1 }
alias fish_keyp11 { fish11_ProcessPublicKey $1 $2- }
alias fish_keyttl11 { fish11_keyttl $1 }
alias fish_test11 { fish11_test_crypt $1- }
alias fish_help11 { fish11_help }
alias fish_version11 { fish11_version }
alias fish_stats11 { fish11_stats }


;*******************************
;* FiSH_11 Key Exchange         *
;*******************************
; X25519 key exchange protocol handlers

; === AUTO KEY EXCHANGE ===
on *:OPEN:?:{
  ; Don't auto-exchange if autokeyx is not enabled
  if (%autokeyx != [On]) return
  
  ; Don't auto-exchange if a legacy DH1080 exchange is in progress
  if ($hget(fish10.dh, $nick)) return
  
  ; Don't auto-exchange if a FiSH 11 exchange is in progress
  if ($hget(fish11.dh, $nick)) return

  ; Don't auto-exchange if a hybrid (HKX-1) exchange is in progress
  if ($hget(fish11.kex, $nick)) return

  var %tmp1 = $dll(%Fish11DllFile, FiSH11_FileGetKey, $nick)
  
  ; Check for error messages or empty result
  ; Only initiate exchange if truly no key exists
  if (!$fish11_isvalidkey(%tmp1)) {
    ; No FiSH 11 key found - check for legacy key
    var %has_legacy = $dll(%Fish11DllFile, FiSH10_HasKey, $nick)
    if (%has_legacy != 1) {
      ; No key at all (neither FiSH 11 nor legacy), initiate FiSH 11 exchange
      ; (hybrid HKX-1 first, with automatic X25519 fallback)
      fish11_keyx $nick
    }
    unset %has_legacy
  }
  unset %tmp1
}


; === KEY EXCHANGE PROTOCOL HANDLERS ===
on ^*:NOTICE:X25519_INIT*:?:{
  ; This event triggers when someone initiates a key exchange with us.
  ; $1 = X25519_INIT, $2- = public key token from peer
  var %their_pub = $2-

  ; Validate incoming key format using regex for robustness.
  if (!$regex(%their_pub, /^X25519_(INIT|ES):[A-Za-z0-9+\/]{43}=$/)) {
    echo $color(Mode text) -tm $nick *** FiSH_11: received invalid INIT key format from $nick
    halt
  }

  query $nick
  echo $color(Mode text) -tm $nick *** FiSH_11: received X25519 public key from $nick, responding...

  ; 1. Generate our own keypair (or get existing one). The DLL returns our public key token.
  var %our_pub = $dll(%Fish11DllFile, FiSH11_ExchangeKey, $nick)

  ; 2. Process their public key. This computes and saves the shared secret.
  var %process_result = $dll(%Fish11DllFile, FiSH11_ProcessPublicKey, $nick %their_pub)

  ; Check if processing was successful (no error message)
  if (%process_result && $left(%process_result, 6) != Error:) {
    ; 3. If successful, send our public key back to them so they can complete the exchange.
    ; Use more flexible regex to validate public key format
    if ($regex(%our_pub, /^X25519_(INIT|ES):[A-Za-z0-9+\/=]+$/)) {
      .notice $nick X25519_FINISH %our_pub
      echo $color(Mode text) -tm $nick *** FiSH_11: sent X25519_FINISH to $nick
    }
    else {
      echo $color(Mode text) -tm $nick *** FiSH_11: ERROR - could not generate our own public key to send in reply. DLL returned: $qt(%our_pub)
    }
  }
  else {
    ; Display error message from DLL
    echo $color(Mode text) -tm $nick *** FiSH_11: %process_result
  }

  halt
}

on ^*:NOTICE:X25519_FINISH*:?:{
  ; This event triggers when a peer responds to our key exchange initiation.
  ; $1 = X25519_FINISH, $2- = public key token from peer
  ; Ensure an exchange is in progress with this user by checking the hash table.
  if ($hget(fish11.dh, $nick) != 1) {
    echo -at *** FiSH_11: received a FINISH notice, but no key exchange was in progress with $nick $+ .
    halt
  }

  var %their_pub = $2-

  ; Use regex to validate the key format from the peer.
  if ($regex(%their_pub, /^X25519_(INIT|ES):[A-Za-z0-9+\/]{43}(=|==)?$/)) {
    ; Process the received public key. The DLL computes and stores the shared secret.
    var %process_result = $dll(%Fish11DllFile, FiSH11_ProcessPublicKey, $nick %their_pub)

    ; Check if processing was successful (no error message)
    if (%process_result && $left(%process_result, 6) != Error:) {
      ; Success! Clean up state variables.
      hdel fish11.dh $nick

      echo $color(Mode text) -tm $nick *** FiSH_11: key exchange complete with $nick
      echo $color(Error) -tm $nick *** FiSH_11 WARNING: key exchange complete, but the identity of $nick is NOT VERIFIED.
      echo $color(Error) -tm $nick *** FiSH_11: use /fish_fp11 $nick to see their key fingerprint and verify it with them through a secure channel.
    }
    else {
      ; Display error message from DLL
      echo $color(Mode text) -tm $nick *** FiSH_11: %process_result
    }
  }
  else {
    echo $color(Mode text) -tm $nick *** FiSH_11: received invalid FINISH key format from $nick $+ : $qt(%their_pub)
  }

  halt
}


; === KEY EXCHANGE TIMEOUT ===
; Handle key exchange timeout
alias fish11_timeout_keyexchange {
  if ($1 == $null) {
    echo $color(Mode text) -at *** FiSH_11: timeout handler called with no parameters
    return
  }
  
  var %contact = $1
  
  ; Check if key exchange is still in progress.
  if ($hget(fish11.dh, %contact) == 1) {
    ; Clean up variables.
    hdel fish11.dh %contact
    
    ; Notify user of timeout with instructions.
    echo $color(Mode text) -at *** FiSH_11: key exchange with %contact timed out after %KEY_EXCHANGE_TIMEOUT_SECONDS seconds
    echo $color(Mode text) -at *** FiSH_11: to try again, use: /fish11_X25519_INIT %contact
  }
}


; === HYBRID (HKX-1) KEY EXCHANGE ===
; Post-quantum hybrid exchange (X25519 + ML-KEM-768) with X25519 fallback.
; The DLL returns parts separated by " | ": parts starting with "/notice "
; are executed, the plain-text parts are status messages to display.

; Start a hybrid exchange. Usage: /fish11_keyx <nickname>
alias fish11_keyx {
  if ($1 == $null) {
    echo $color(Error) -at *** FiSH_11: Usage: /fish11_keyx <nickname>
    return
  }

  var %contact = $1

  ; Track the exchange so the timeout can fall back to X25519.
  if (!$hget(fish11.kex).size) {
    hmake fish11.kex 10
  }
  hadd fish11.kex %contact 1

  var %result = $dll(%Fish11DllFile, FiSH11_HybridInit, %contact)

  ; Check for errors (DLL returns "Error: ..." for errors)
  if ($left(%result, 6) == Error:) {
    hdel fish11.kex %contact
    echo $color(Error) -at *** FiSH_11: %result
    return
  }

  ; Parse result: parts are separated by ~ (never |, which mIRC treats as a
  ; command separator) and the last item is a status message
  var %num_parts = $numtok(%result, 126)
  var %i = 1
  while (%i <= %num_parts) {
    var %part = $gettok(%result, %i, 126)
    if ($left(%part, 1) == /) {
      ; Security: never execute arbitrary text from the DLL. Only a
      ; /notice carrying an HKX-1 wire line is forwarded.
      if ($left(%part, 7) == /notice) {
        var %wire = $mid(%part, $calc($pos(%part, :) + 1))
        if ($left(%wire, 11) == FiSH11-KEX1) .raw NOTICE %contact : $+ %wire
      }
      else {
        echo $color(Error) -at *** FiSH_11: SECURITY WARNING - unexpected command from DLL: %part
      }
    }
    else {
      ; This is the status message - display it
      echo $color(Mode text) -tm %contact *** FiSH_11: %part
    }
    inc %i
  }

  ; mIRC caps one $dll result at 900 bytes and its flood protection drops
  ; bursts: send the remaining fragments one at a time.
  .timer.fish11_kexdrain_ $+ %contact 1 2 fish11_kex_drain %contact

  ; Fall back to X25519 if the peer never answers the hybrid exchange.
  .timer.fish11_kex_ $+ %contact 1 20 fish11_kex_timeout %contact
}

; Receive a FiSH11-KEX1 fragment from a peer. Raw fragments are never displayed.
on ^*:NOTICE:FiSH11-KEX1*:?:{
  ; $1- = full notice text ("FiSH11-KEX1 F <object-id> <index>/<count> <type> <data>")
  var %result = $dll(%Fish11DllFile, FiSH11_KexReceive, $nick $1-)

  ; Empty result: a fragmented object is still incomplete, nothing to display.
  if (%result == $null) halt

  var %num_parts = $numtok(%result, 126)
  var %i = 1
  while (%i <= %num_parts) {
    var %part = $gettok(%result, %i, 126)
    if ($left(%part, 1) == /) {
      ; Security: never execute arbitrary text from the DLL. Only a
      ; /notice carrying an HKX-1 wire line is forwarded.
      if ($left(%part, 7) == /notice) {
        var %wire = $mid(%part, $calc($pos(%part, :) + 1))
        if ($left(%wire, 11) == FiSH11-KEX1) .raw NOTICE $nick : $+ %wire
      }
      else {
        echo $color(Error) -at *** FiSH_11: SECURITY WARNING - unexpected command from DLL: %part
      }
    }
    else {
      ; This is the status message - display it
      echo $color(Mode text) -tm $nick *** FiSH_11: %part
    }
    inc %i
  }

  ; mIRC caps one $dll result at 900 bytes and its flood protection drops
  ; bursts: send the remaining fragments one at a time.
  .timer.fish11_kexdrain_ $+ $nick 1 2 fish11_kex_drain $nick

  ; If a key is now stored for this peer, the exchange completed:
  ; stop the X25519 fallback timer.
  if ($hget(fish11.kex, $nick)) {
    var %key = $dll(%Fish11DllFile, FiSH11_FileGetKey, $nick)
    if (%key && $left(%key, 2) != no && $left(%key, 5) != Error) {
      hdel fish11.kex $nick
      .timer.fish11_kex_ $+ $nick off
    }
  }

  halt
}

; Send one queued HKX-1 fragment, then reschedule until the queue is empty.
alias fish11_kex_drain {
  var %contact = $1
  if (%contact == $null) return
  var %next = $dll(%Fish11DllFile, FiSH11_KexNext, %contact)
  if (%next == $null) {
    .timer.fish11_kexdrain_ $+ %contact off
    return
  }
  var %wire = $mid(%next, $calc($pos(%next, :) + 1))
  if ($left(%wire, 11) == FiSH11-KEX1) .notice %contact %wire
  .timer.fish11_kexdrain_ $+ %contact 1 2 fish11_kex_drain %contact
}

; Hybrid exchange timeout: fall back to the classic X25519 exchange.
alias fish11_kex_timeout {
  if ($1 == $null) return

  var %contact = $1

  ; Only fall back if the hybrid exchange is still pending.
  if ($hget(fish11.kex, %contact)) {
    hdel fish11.kex %contact
    .timer.fish11_kex_ $+ %contact off
    .timer.fish11_kexdrain_ $+ %contact off

    echo $color(Mode text) -at *** FiSH_11: hybrid key exchange with %contact timed out, falling back to X25519
    fish11_X25519_INIT %contact
  }
}


;*******************************
;* FiSH_11 Outgoing Encryption  *
;*******************************
; Message encryption for outgoing messages

; === OUTGOING MESSAGE HANDLING ===
on *:INPUT:*: {
  ; Ignore custom windows (@debug, ...) unless an explicit IRC command is used.
  if (($1 != /msg) && ($1 != /notice) && ($window($active).type !isin channel query)) return

  ; Check if message should be processed
  var %process_outgoing = $dll(%Fish11DllFile, INI_GetBool, process_outgoing 1)
  if (%process_outgoing == 0) return
  
  ; Get plain prefix
  var %plain_prefix = $dll(%Fish11DllFile, INI_GetString, plain_prefix +p)
  
  ; Don't process if message starts with plain prefix
  if ($left($1-, $len(%plain_prefix)) == %plain_prefix) {
    return
  }
  
  ; Don't process commands
  if (($left($1, 1) == /) && ($1 != /me) && ($1 != /msg) && ($1 != /notice)) return
  
  ; Handle message too long
  if ($len($1-) > 850) {
    echo 4 -a Mirc cannot handle lines longer than 850 characters. Text not sent.
    haltdef
    halt
    return
  }
  
  ; Handle message types
  var %target = $active
  var %message = $1-
  var %encrypted = $null
  
  ; Extract target for /msg and /notice
  if ($1 == /msg || $1 == /notice) {
    ; Honour the encrypt_notice setting for notices
    if ($1 == /notice) {
      var %encrypt_notice = $dll(%Fish11DllFile, INI_GetBool, encrypt_notice 1)
      if (%encrypt_notice == 0) return
    }
    %target = $2
    %message = $3-
  }
  ; Handle /me actions
  elseif ($1 == /me) {
    ; Check if actions should be encrypted
    var %encrypt_action = $dll(%Fish11DllFile, INI_GetBool, encrypt_action 0)
    if (%encrypt_action == 0) return

    %message = $2-
  }
  
  ; Determine which encryption system to use
  ; Check for: FCEP-1 channel key, manual channel key, legacy key, or private key
  
  var %encrypted = $null
  
  ; Determine if target is a channel or private message
  ; Use window type check as primary method (more robust than character check)
  var %is_channel = 0
  if ($window(%target).type == channel) {
    %is_channel = 1
  }
  elseif ($left(%target, 1) == # || $left(%target, 1) == &) {
    %is_channel = 1
  }

  ; Honour the "no legacy FiSH 10" setting
  var %no_legacy = $dll(%Fish11DllFile, INI_GetBool, no_fish10_legacy 0)

  if (%is_channel) {
  ; FCEP-2 (MLS) takes precedence when a group is bound to this channel.
  var %f2state = $dll(%Fish11DllFile, FiSH11_FCEP2_GetGroupState, %target)
  if ($left(%f2state, 5) == STATE) {
    %encrypted = $fish11_fcep2_encrypt(%target, %message)
  }
  else {
    ; Channel target - try FiSH 11 channel-key encryption.
    %encrypted = $dll(%Fish11DllFile, FiSH11_EncryptMsg, %target %message)

    ; If FiSH11 failed (no channel key found), try legacy as fallback
    if ($left(%encrypted, 5) == Error || $left(%encrypted, 6) == Legacy || %encrypted == $null) {
      var %has_legacy_key = 0
      if (%no_legacy != 1) %has_legacy_key = $dll(%Fish11DllFile, FiSH10_HasKey, %target)
      if (%has_legacy_key == 1) {
        %encrypted = $dll(%Fish11DllFile, FiSH10_EncryptMsg, %target %message)
      }
    }
  }
  else {
    ; Private message - check for legacy key first
    var %has_legacy_key = 0
    if (%no_legacy != 1) %has_legacy_key = $dll(%Fish11DllFile, FiSH10_HasKey, %target)

    if (%has_legacy_key == 1) {
      ; Use FiSH 10 legacy encryption (Blowfish)
      %encrypted = $dll(%Fish11DllFile, FiSH10_EncryptMsg, %target %message)
    }
    else {
      ; Use FiSH 11 encryption (ChaCha20-Poly1305)
      %encrypted = $dll(%Fish11DllFile, FiSH11_EncryptMsg, %target %message)
    }
  }
  
  ; Only process if encryption was successful
  ; Check for various error indicators: "Error", "no encryption", empty result, or legacy errors
  if (%encrypted != $null && $left(%encrypted, 5) != Error && $left(%encrypted, 13) != no encryption && $left(%encrypted, 6) != Legacy && $left(%encrypted, 12) != KEY_EXPIRED) {
    ; Add encryption mark if configured
    ; Save active window for display (echo needs the actual window, not the target)
    var %display_win = $active

    var %mark_out = $dll(%Fish11DllFile, INI_GetBool, mark_outgoing 0)
    var %mark_style = $dll(%Fish11DllFile, INI_GetInt, mark_style 1)

    if (%mark_out == 1) {
      if (%mark_style == 2) {
        ; Prefix style
        echo $color(own text) -t %display_win $chr(183) $+ < $+ $me $+ > %message
      }
      elseif (%mark_style == 3) {
        ; Colored brackets style: red brackets, green plus
        var %mark3 = $+($chr(3), 04, [, $chr(3), 03, +, $chr(3), 04, ], $chr(15))
        echo $color(own text) -t %display_win %mark3 < $+ $me $+ > %message
      }
      else {
        ; Suffix style (default)
        echo $color(own text) -t %display_win < $+ $me $+ > %message $+ $chr(183)
      }
    }
    else {
      ; Display message without encryption mark
      echo $color(own text) -t %display_win < $+ $me $+ > %message
    }
    
    ; Send encrypted message based on command type
  if ($left(%encrypted, 6) == +FCEP2) {
    fish11_send_fcep2_lines %target %encrypted
    haltdef
  }
  else if ($1 == /notice) {
      .notice %target %encrypted
      haltdef
    }
    elseif ($1 == /msg) {
      .msg %target %encrypted
      haltdef
    }
    elseif ($1 == /me) {
      .action %encrypted
      haltdef
    }
    else {
      .msg %target %encrypted
      haltdef
    }
  }
  else {
    ; Encryption failed - display error and prevent sending to server
    if (!$fish11_check_keyexpired(%encrypted)) {
      if (%encrypted != $null) {
        echo $color(Error) -at *** FiSH ERROR: %encrypted
      }
      else {
        echo $color(Error) -at *** FiSH ERROR: Encryption failed (no key available)
      }
    }
    haltdef
    halt
  }
  }
}


; === ENCRYPT MESSAGE ===
alias fish11_encrypt {
  if (($1 == $null) || ($2 == $null)) return
  ; FiSH11_EncryptMsg expects one data string: "<target> <message>"
  var %encrypted = $dll(%Fish11DllFile, FiSH11_EncryptMsg, $1 $2-)
  return %encrypted
}


; === DECRYPT MESSAGE ===
alias fish11_decrypt {
  if ($1 == /query) var %cur_contact = $active
  else var %cur_contact = $1
  if ($2- == $null) return
  
  ; FiSH11_DecryptMsg expects one data string: "<target> <message>"
  var %decrypted = $dll(%Fish11DllFile, FiSH11_DecryptMsg, $+(%cur_contact,$chr(32),$2-))
  if ($left(%decrypted, 12) == KEY_EXPIRED) {
    noop $fish11_check_keyexpired(%decrypted)
    return $null
  }
  if (%decrypted != $null && $left(%decrypted, 6) != Error:) {
    return %decrypted
  }
  echo $color(Mode text) -at *** FiSH: decryption failed for %cur_contact $iif($left(%decrypted, 6) == Error:,$crlf $+ %decrypted)
  return $null
}


; === TEST ENCRYPTION ===
alias fish11_test_crypt {
  if ($1 == $null) var %msg = Test message for encryption
  else var %msg = $1-

  var %result = $dll(%Fish11DllFile, FiSH11_TestCrypt, %msg)
  echo -s *** FiSH_11 :: TestCrypt -> call DLL with $qt(%msg)
  echo -s *** FiSH_11 :: TestCrypt -> DLL returned: %result
}


;*******************************
;* FiSH_11 Incoming Decryption  *
;*******************************
; Fallback handlers for incoming encrypted messages.
; NOTE: The fish_11_inject.dll handles most incoming decryption
; transparently by hooking SSL_Read. These handlers provide a
; fallback for cases where the injection DLL is not loaded.

; === HELPER: Decrypt an incoming message ===
; $1 = sender or channel, $2- = raw message
alias -l fish11_try_decrypt {
  var %target = $1
  var %message = $2-

  ; Bouncer replay: strip timestamps / psyBNC wrappers and recover the real
  ; sender before looking for an encryption prefix.
  var %bnc = $fish11_bnc_normalize(%target, %message)
  if (%bnc != $null) {
    %target = $gettok(%bnc, 1, 32)
    %message = $gettok(%bnc, 2-, 32)
  }

  ; Check if process_incoming is enabled
  var %process_incoming = $dll(%Fish11DllFile, INI_GetBool, process_incoming 1)
  if (%process_incoming == 0) return %message

  ; --- FiSH 11 (configured prefix, default +FiSH) ---
  var %prefix = $dll(%Fish11DllFile, INI_GetString, encryption_prefix +FiSH)
  if (%prefix == $null) %prefix = +FiSH

  if ($left(%message, $len(%prefix)) == %prefix) {
    ; The DLL strips the prefix itself.
    var %decrypted = $dll(%Fish11DllFile, FiSH11_DecryptMsg, $+(%target, $chr(32), %message))

    ; Key expired: warn and keep the original message
    if ($left(%decrypted, 12) == KEY_EXPIRED) {
      noop $fish11_check_keyexpired(%decrypted)
      return %message
    }

    if (%decrypted != $null && $left(%decrypted, 6) != Error:) return %decrypted
    return %message
  }

  ; --- FiSH 10 legacy ("+OK") ---
  var %no_legacy = $dll(%Fish11DllFile, INI_GetBool, no_fish10_legacy 0)
  if (%no_legacy != 1 && $left(%message, 3) == +OK) {
    var %decrypted = $dll(%Fish11DllFile, FiSH10_DecryptMsg, $+(%target, $chr(32), %message))
    if (%decrypted != $null && $left(%decrypted, 6) != Error:) return %decrypted
  }

  ; Decryption failed, return original message
  return %message
}

alias -l fish11_try_decrypt_incoming { return $fish11_try_decrypt($1, $2-) }
alias -l fish11_try_decrypt_channel { return $fish11_try_decrypt($1, $2-) }

; Normalizes bouncer playback decorations. Returns "<nick> <payload>" or
; $null when the line has nothing to normalize.
alias -l fish11_bnc_normalize {
  if ($fish11_GetIniBoolValue(bnc_strip_timestamps 1) != 1) return
  var %r = $dll(%Fish11DllFile, FiSH11_BncNormalize, $2-)
  if ((%r == none) || ($left(%r, 6) == Error:)) return
  var %n = $gettok(%r, 1, 124)
  if (%n == $null) %n = $1
  return $+($n, $chr(32), $gettok(%r, 2-, 124))
}


; === INCOMING PRIVATE MESSAGES ===
on ^*:TEXT:*:?:{
  ; FCEP-2 transport lines are handled by the MLS layer
  if ($left($1-, 6) == +FCEP2) {
    fish11_fcep2_process $nick $nick $1-
    halt
  }
  ; Try to decrypt the message
  var %decrypted = $fish11_try_decrypt_incoming($nick, $1-)
  
  ; If decryption changed the message, display it and halt
  if (%decrypted != $1-) {
    ; Check if we should display the decrypted message
    var %show_decrypted = $dll(%Fish11DllFile, INI_GetBool, show_decrypted_messages 1)
    if (%show_decrypted != 0) {
      ; Get encryption mark from config
      var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
      var %mark_enc = $fish11_mark_encrypted
      if (%mark_enc == $null) { %mark_enc = $chr(183) }

      var %body = < $+ $nick $+ > $chr(32) $+ %decrypted
      echo $color(Message text) -t $nick $fish11_apply_mark(%mark_pos, %mark_enc, %body)
    }
    haltdef
    halt
  }
}


; === INCOMING CHANNEL MESSAGES ===
on ^*:TEXT:*:#:{
  ; FCEP-2 transport lines are handled by the MLS layer
  if ($left($1-, 6) == +FCEP2) {
    fish11_fcep2_process $nick $chan $1-
    halt
  }
  ; Try to decrypt the message
  var %decrypted = $fish11_try_decrypt_channel($chan, $1-)
  
  ; If decryption changed the message, display it and halt
  if (%decrypted != $1-) {
    ; Check if we should display the decrypted message
    var %show_decrypted = $dll(%Fish11DllFile, INI_GetBool, show_decrypted_messages 1)
    if (%show_decrypted != 0) {
      ; Get encryption mark from config
      var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
      var %mark_enc = $fish11_mark_encrypted
      if (%mark_enc == $null) { %mark_enc = $chr(183) }

      var %body = < $+ $nick $+ > $chr(32) $+ %decrypted
      echo $color(Message text) -t $chan $fish11_apply_mark(%mark_pos, %mark_enc, %body)
    }
    haltdef
    halt
  }
}




; === INCOMING PRIVATE ACTIONS ===
on ^*:ACTION:*:?:{
  ; FCEP-2 transport lines are handled by the MLS layer
  if ($left($1-, 6) == +FCEP2) {
    fish11_fcep2_process $nick $nick $1-
    halt
  }
  ; Try to decrypt the message
  var %decrypted = $fish11_try_decrypt_incoming($nick, $1-)
  
  ; If decryption changed the message, display it and halt
  if (%decrypted != $1-) {
    var %show_decrypted = $dll(%Fish11DllFile, INI_GetBool, show_decrypted_messages 1)
    if (%show_decrypted != 0) {
      var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
      var %mark_enc = $fish11_mark_encrypted
      if (%mark_enc == $null) { %mark_enc = $chr(183) }

      if (%mark_pos == 2) {
        echo $color(Action text) -t $nick * %mark_enc $+ $nick %decrypted
      }
      elseif (%mark_pos == 0) {
        echo $color(Action text) -t $nick * $nick %decrypted
      }
      else {
        echo $color(Action text) -t $nick * $nick %decrypted $+ $chr(32) $+ %mark_enc
      }
    }
    haltdef
    halt
  }
}


; === INCOMING CHANNEL ACTIONS ===
on ^*:ACTION:*:#:{
  ; FCEP-2 transport lines are handled by the MLS layer
  if ($left($1-, 6) == +FCEP2) {
    fish11_fcep2_process $nick $chan $1-
    halt
  }
  ; Try to decrypt the message
  var %decrypted = $fish11_try_decrypt_channel($chan, $1-)
  
  ; If decryption changed the message, display it and halt
  if (%decrypted != $1-) {
    var %show_decrypted = $dll(%Fish11DllFile, INI_GetBool, show_decrypted_messages 1)
    if (%show_decrypted != 0) {
      var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
      var %mark_enc = $fish11_mark_encrypted
      if (%mark_enc == $null) { %mark_enc = $chr(183) }

      if (%mark_pos == 2) {
        echo $color(Action text) -t $chan * %mark_enc $+ $nick %decrypted
      }
      elseif (%mark_pos == 0) {
        echo $color(Action text) -t $chan * $nick %decrypted
      }
      else {
        echo $color(Action text) -t $chan * $nick %decrypted $+ $chr(32) $+ %mark_enc
      }
    }
    haltdef
    halt
  }
}


; === INCOMING CHANNEL NOTICES ===
on ^*:NOTICE:*:#:{
  ; FCEP-2 transport lines are handled by the MLS layer
  if ($left($1-, 6) == +FCEP2) {
    fish11_fcep2_process $nick $chan $1-
    halt
  }
  ; Try to decrypt the message
  var %decrypted = $fish11_try_decrypt_channel($chan, $1-)
  
  ; If decryption changed the message, display it and halt
  if (%decrypted != $1-) {
    var %show_decrypted = $dll(%Fish11DllFile, INI_GetBool, show_decrypted_messages 1)
    if (%show_decrypted != 0) {
      var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
      var %mark_enc = $fish11_mark_encrypted
      if (%mark_enc == $null) { %mark_enc = $chr(183) }

      var %body = - $+ $chan $+ - $+ %decrypted
      echo $color(Mode text) -t $chan $fish11_apply_mark(%mark_pos, %mark_enc, %body)
    }
    haltdef
    halt
  }
}


; === MANUAL DECRYPTION COMMANDS ===
alias fish11_decrypt_msg {
  if ($1 == $null || $2- == $null) {
    echo 4 -a Syntax: /fish11_decrypt_msg <sender> <encrypted_message>
    return
  }
  
  var %sender = $1
  var %message = $2-
  
  var %decrypted = $fish11_try_decrypt_incoming(%sender, %message)
  
  if (%decrypted != %message) {
    echo $color(Mode text) -at *** FiSH_11 Decrypted: %decrypted
  }
  else {
    echo $color(Error) -at *** FiSH_11: failed to decrypt message from %sender
  }
}

; Short alias for manual decryption
alias fdec { fish11_decrypt_msg $1- }


;*******************************
;* FiSH_11 Channel Encryption   *
;*******************************
; Channel encryption (FCEP-1) and manual channel key management

; === CHANNEL JOIN HANDLING ===
on *:JOIN:#:{
  ; Membership on FCEP-2/MLS groups is handled by MLS commits, not by the
  ; legacy FCEP-1 re-key path.
  if ($nick != $me) return

  ; Get channel key if it exists
  var %theKey = $dll(%Fish11DllFile, FiSH11_FileGetKey, $chan)
  if ($fish11_isvalidkey(%theKey)) {
    echo $color(Mode text) -at *** FiSH_11: found encryption key for $chan

    ; Check if topic encryption is enabled for this channel
    var %encryptTopic = $fish11_GetChannelIniValue($chan, encrypt_topic)
    if (%encryptTopic == 1) {
      echo $color(Mode text) -at *** FiSH_11: topic encryption enabled for $chan
    }
  }
  unset %theKey
}


; === CHANNEL SETTINGS DIALOG ===
alias fish11_channel_settings {
  if ($window($active).type != channel) {
    echo $color(Mode text) -at *** FiSH_11: This command can only be used in channel windows
    return
  }
  
  var %choice = $input(Add Channel Key Encryption for $active $+ : $crlf $crlf 1 = Manual key $crlf 2 = FCEP-2 group, eq, FiSH_11 Add Channel Key)
  if (%choice == $null) return
  
  if (%choice == 1) {
    fish11_set_manual_key_dialog $active
  }
  elseif (%choice == 2) {
    fish11_fcep2_create_group $active
  }
}

alias fcs { fish11_channel_settings }

alias fish11_set_manual_key_dialog {
  if ($window($active).type != channel) {
    echo $color(Error) -at *** FiSH_11: Manual key can only be set for channels. Current window: $active (type: $window($active).type)
    return
  }

  var %channel = $active
  while (1) {
    var %key = $input(Enter a manual channel key for %channel $+ : $crlf $crlf Either a 44-character base64 key, or a passphrase of at least 12 characters., pvq, FiSH_11 Manual Channel Key)
    if (%key == $null || %key == $cancel) return

    var %key_error = $fish11_check_manual_key(%key)
    if (%key_error == $null) {
      fish11_setkey_manual %channel %key
      return
    }
    echo -at $fish11_bad(*** FiSH_11: %key_error)
  }
}

; Returns $null for a usable manual channel key, otherwise the reason.
; Any non-empty key is accepted: short keys are repeat-padded to 32 bytes and
; base64-encoded by fish11_normalize_manual_key.
alias fish11_check_manual_key {
  if ($1- == $null) return Enter a key or passphrase.
  return
}

; Converts a manual key to a valid base64 key:
; - 43/44-character base64 input: add the missing '=' padding;
; - anything else: repeat the text up to 32 bytes, then base64-encode it.
alias fish11_normalize_manual_key {
  var %k = $1-
  if (%k == $null) return $null
  if (($len(%k) == 44) && ($regex(%k, /^[A-Za-z0-9+\/=]+$/))) return %k
  if (($len(%k) == 43) && ($regex(%k, /^[A-Za-z0-9+\/]+$/))) return %k $+ =

  var %padded = %k
  while ($len(%padded) < 32) { %padded = %padded $+ %k }
  %padded = $left(%padded, 32)
  return $dll(%Fish11DllFile, FiSH11_Base64Encode, %padded)
}


; Display channel key information
alias fish11_show_channel_key_info {
  var %channel = $1

  var %hasManualKey = $dll(%Fish11DllFile, FiSH11_HasManualChannelKey, %channel)
  var %f2state = $dll(%Fish11DllFile, FiSH11_FCEP2_GetGroupState, %channel)
  var %hasFcep2 = $iif($left(%f2state, 5) == STATE, 1, 0)
  var %encryptTopic = $fish11_GetChannelIniValue(%channel, encrypt_topic)

  window -dCo +l @FiSH-ChannelInfo -1 -1 400 150
  titlebar @FiSH-ChannelInfo Channel Encryption Info for %channel

  aline @FiSH-ChannelInfo Channel: %channel
  aline @FiSH-ChannelInfo $chr(160)
  aline @FiSH-ChannelInfo Manual Key: $iif(%hasManualKey == 1, Set, Not set)
  aline @FiSH-ChannelInfo FCEP-2 group: $iif(%hasFcep2 == 1, Active, Not active)
  aline @FiSH-ChannelInfo Topic Encryption: $iif(%encryptTopic == 1, Enabled, Disabled)
  aline @FiSH-ChannelInfo $chr(160)

  if (%hasManualKey == 1 || %hasFcep2 == 1) {
    aline @FiSH-ChannelInfo Status: Channel encryption is ACTIVE
    aline @FiSH-ChannelInfo All messages and topics will be encrypted
  }
  else {
    aline @FiSH-ChannelInfo Status: Channel encryption is INACTIVE
    aline @FiSH-ChannelInfo Messages and topics will be sent in plain text
  }
}

; Remove channel key
alias fish11_remove_channel_key {
  var %channel = $1
  var %had_keys = 0

  var %manual = $dll(%Fish11DllFile, FiSH11_RemoveManualChannelKey, %channel)
  if (%manual && $left(%manual, 6) != Error:) { %had_keys = 1 }



  fish11_SetChannelIniValue %channel encrypt_topic 0

  if (%had_keys) {
    echo $color(Mode text) -at *** FiSH_11: encryption keys removed for %channel
  }
  else {
    echo $color(Mode text) -at *** FiSH_11: no encryption keys found for %channel
  }
}


;*******************************
;* FiSH_11 Master Key           *
;*******************************
; Keychain management for encrypting configuration

; === KEYCHAIN MANAGEMENT ===

alias fish11_check_masterkey {
  var %is_unlocked = $dll(%Fish11DllFile, FiSH11_MasterKeyIsUnlocked, $null)

  if ($left(%is_unlocked, 6) == Error:) {
    echo $color(Error) -at *** FiSH_11: could not query master key status - %is_unlocked
    return
  }

  if (%is_unlocked != 1) {
    if (!$isfile($fish11_keystore_path)) {
      echo $color(Mode text) -at *** FiSH_11: no keychain yet. Use /fish11_init to create one.
    }
    else {
      echo $color(Mode text) -at *** FiSH_11: keychain is locked. Configuration and logs are NOT encrypted.
      echo $color(Mode text) -at *** FiSH_11: use /fish11_unlock to unlock the keychain.
    }
  }
  else {
    echo $color(Mode text) -at *** FiSH_11: keychain is unlocked. Configuration and logs ARE encrypted.
  }
}

alias fish11_init {
  if ($1- != $null) {
    var %result = $dll(%Fish11DllFile, FiSH11_MasterKeyInit, $1-)
    if (%result == 1) {
      echo $color(Mode text) -at *** FiSH_11: keychain initialized (keystore: $fish11_keystore_path $+ )
    }
    else {
      echo $color(Error) -at *** FiSH_11: failed to initialize keychain - %result
    }
    return
  }
  noop $fish11_create_keychain
}

alias fish11_unlock {
  if (!$isfile($fish11_keystore_path)) {
    echo $color(Mode text) -at *** FiSH_11: no keychain yet - creating one.
    noop $fish11_create_keychain
    return
  }

  if ($1- == $null) {
    noop $fish11_unlock_keychain
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH11_MasterKeyUnlock, $1-)
  if ($left(%result, 6) == Error:) {
    echo $color(Error) -at *** FiSH_11: %result
  }
  else if (%result) {
    echo $color(Mode text) -at *** FiSH_11: master key unlocked
  }
  else {
    echo $color(Error) -at *** FiSH_11: failed to unlock keychain - incorrect password
  }
}

alias fish11_lock {
  var %result = $dll(%Fish11DllFile, FiSH11_MasterKeyLock, $null)

  if ($left(%result, 6) == Error:) {
    echo $color(Error) -at *** FiSH_11: %result
  }
  else if (%result) {
    echo $color(Mode text) -at *** FiSH_11: master key locked
  }
  else {
    echo $color(Error) -at *** FiSH_11: failed to lock master key
  }
}

alias fish11_masterkey_status {
  var %result = $dll(%Fish11DllFile, FiSH11_MasterKeyStatus, $null)
  var %path = $iif(%Fish11Dir != $null, %Fish11Dir, $mircdir) $+ fish_11_keystore.ini
  var %present = $iif($isfile(%path), present, missing)
  
  if (%result) {
    echo $color(Mode text) -at *** FiSH_11: keychain status: %result (keystore: %path - %present $+ )
  }
  else {
    echo $color(Error) -at *** FiSH_11: failed to get keychain status
  }
}

alias fish11_require_masterkey {
  if ($dll(%Fish11DllFile, FiSH11_MasterKeyIsUnlocked, $null) == 1) return 1
  return $fish11_unlock_keychain
}

; Path of the keychain keystore.
alias fish11_keystore_path {
  return $+($iif(%Fish11Dir != $null, %Fish11Dir, $mircdir), fish_11_keystore.ini)
}

; Local password policy, mirrors the DLL: returns $null when valid.
alias fish11_check_password {
  var %pw = $1-
  if ($len(%pw) < 12) return Password must be at least 12 characters long.
  var %classes = 0
  if ($regex(%pw, /[a-z]/)) inc %classes
  if ($regex(%pw, /[A-Z]/)) inc %classes
  if ($regex(%pw, /[0-9]/)) inc %classes
  if ($regex(%pw, /[^A-Za-z0-9]/)) inc %classes
  if (%classes < 3) return Password must contain at least 3 of: lowercase / uppercase / digits / special characters.
  return
}

; Prompts for a new keychain password until it is accepted. Returns 1 on success.
alias fish11_create_keychain {
  var %path = $fish11_keystore_path

  while (1) {
    unset %pw %confirm
    var %pw = $input(Create a keychain password. It protects your keys.$crlf $crlf At least 12 characters with 3 of: lowercase / uppercase / digits / special characters., pvq, FiSH_11 - Create Keychain, )
    if (%pw == $null || %pw == $cancel) {
      echo $color(Error) -at *** FiSH_11: keychain creation cancelled.
      return 0
    }

    var %confirm = $input(Confirm the keychain password:, pvq, FiSH_11 - Create Keychain, )
    if (%confirm == $null || %confirm == $cancel) {
      echo $color(Error) -at *** FiSH_11: keychain creation cancelled.
      return 0
    }

    if (%pw != %confirm) {
      echo $color(Error) -at *** FiSH_11: the two passwords do not match.
    }
    else {
      var %error = $fish11_check_password(%pw)
      if (%error != $null) {
        echo $color(Error) -at *** FiSH_11: %error
      }
      else {
        var %result = $dll(%Fish11DllFile, FiSH11_MasterKeyInit, %pw)
        unset %pw %confirm
        if (%result == 1) {
          echo $color(Mode text) -at *** FiSH_11: keychain created (keystore: %path $+ )
          return 1
        }
        echo $color(Error) -at *** FiSH_11: failed to initialize keychain - %result
      }
    }
  }
}

; Prompts for the existing keychain password until it unlocks. Returns 1 on success.
alias fish11_unlock_keychain {
  if (!$isfile($fish11_keystore_path)) return $fish11_create_keychain

  while (1) {
    unset %pw
    var %pw = $input(Enter the keychain password:, pvq, FiSH_11 - Unlock Keychain, )
    if (%pw == $null || %pw == $cancel) {
      echo $color(Error) -at *** FiSH_11: keychain unlock is required. Cancelling operation.
      return 0
    }

    var %result = $dll(%Fish11DllFile, FiSH11_MasterKeyUnlock, %pw)
    unset %pw

    if ($dll(%Fish11DllFile, FiSH11_MasterKeyIsUnlocked, $null) == 1) {
      echo $color(Mode text) -at *** FiSH_11: keychain unlocked.
      return 1
    }

    if ($left(%result, 6) == Error:) {
      echo $color(Error) -at *** FiSH_11: %result
    }
    else {
      echo $color(Error) -at *** FiSH_11: incorrect password. Try again.
    }
  }
}


;*******************************
;* FiSH_10 Legacy Compatibility *
;*******************************
; DH1080 key exchange and Blowfish encryption for backward compatibility

; === LEGACY FiSH 10 KEY MANAGEMENT ===

alias fish10_setkey {
  if ($1 == $null || $2 == $null) {
    echo 4 -a Syntax: /fish10_setkey <target> <hex_key>
    return
  }
  var %msg = $dll(%Fish11DllFile, FiSH10_SetKey, $1 $2-)
  if (%msg && $left(%msg, 6) != Error:) {
    echo -a *** FiSH_10: %msg
  }
  else {
    echo -a *** FiSH_10: error setting key - %msg
  }
}

alias fish10_delkey {
  if ($1 == $null) var %target = $active
  else var %target = $1
  var %msg = $dll(%Fish11DllFile, FiSH10_DelKey, %target)
  if (%msg && $left(%msg, 6) != Error:) {
    echo -a *** FiSH_10: %msg
  }
  else {
    echo -a *** FiSH_10: error removing key - %msg
  }
}

alias fish10_showkey {
  if ($1 == $null) var %target = $active
  else var %target = $1
  var %key = $dll(%Fish11DllFile, FiSH10_GetKey, %target)
  if ($left(%key, 6) == Error:) {
    echo -a *** FiSH_10: error retrieving key for %target : %key
  }
  elseif (%key == $null) {
    echo -a *** FiSH_10: no key found for %target
  } else {
    echo -a *** FiSH_10: key for %target : %key
  }
}

alias fish10_usechankey {
  if ($1 == $null || $2 == $null) {
    echo 4 -a Syntax: /fish10_usechankey <target> <source_channel>
    return
  }
  
  var %target = $1
  var %source = $2
  
  var %key = $dll(%Fish11DllFile, FiSH11_FileGetKey, %source)

  if (!$fish11_isvalidkey(%key)) {
    echo $color(Error) -at *** FiSH_10: no valid key found for %source
    return
  }
  
  fish10_setkey %target %key
  echo $color(Mode text) -at *** FiSH_10: using same key as %source for %target
}


; === LEGACY DH1080 KEY EXCHANGE ===

alias fish10_keyx {
  if ($1 == $null) var %target = $active
  else var %target = $1
  
  hadd -m fish10.dh %target 1
  
  var %pub = $dll(%Fish11DllFile, FiSH10_DH1080_GenerateKeyPair, %target)

  if ($left(%pub, 6) != Error: && $len(%pub) > 100 && $right(%pub, 1) == A) {
    .notice %target DH1080_INIT %pub
    echo $color(Mode text) -tm %target *** FiSH_10: sent DH1080_INIT to %target $+ , waiting for reply...
    
    if (%KEY_EXCHANGE_TIMEOUT_SECONDS == $null) { var %timeout = 10 }
    else { var %timeout = %KEY_EXCHANGE_TIMEOUT_SECONDS }
    .timer.fish10_dh1080_ $+ %target 1 %timeout fish10_timeout_keyexchange %target
  }
  else {
    hdel fish10.dh %target
    echo $color(Error) -at *** FiSH_10: DH1080 init failed - %pub
  }
}

alias fish10_timeout_keyexchange {
  if ($1 == $null) return
  var %contact = $1
  
  if ($hget(fish10.dh, %contact) == 1) {
    hdel fish10.dh %contact
    echo $color(Mode text) -at *** FiSH_10: key exchange with %contact timed out
  }
}


; === LEGACY DH1080 NOTICE HANDLERS ===

on ^*:NOTICE:DH1080_INIT*:?:{
  var %their_pub = $2

  if (!$regex(%their_pub, /^[A-Za-z0-9+\/=]+$/)) {
    echo $color(Error) -tm $nick *** FiSH_10: received invalid DH1080_INIT format from $nick
    halt
  }

  echo $color(Mode text) -tm $nick *** FiSH_10: received DH1080_INIT from $nick, responding...

  var %our_pub = $dll(%Fish11DllFile, FiSH10_DH1080_GenerateKeyPair, $nick)
  
  if ($left(%our_pub, 6) == Error:) {
    echo $color(Error) -tm $nick *** FiSH_10: key generation failed - %our_pub
    halt
  }

  var %secret = $dll(%Fish11DllFile, FiSH10_DH1080_ComputeSecret, $nick %their_pub)

  if ($left(%secret, 6) == Error:) {
    echo $color(Error) -tm $nick *** FiSH_10: key exchange failed - %secret
    halt
  }

  .notice $nick DH1080_FINISH %our_pub

  echo $color(Mode text) -tm $nick *** FiSH_10: key exchange complete with $nick
  echo $color(Error) -tm $nick *** FiSH_10 WARNING: key exchange complete, but the identity of $nick is NOT VERIFIED.
  halt
}

on ^*:NOTICE:DH1080_FINISH*:?:{
  if ($hget(fish10.dh, $nick) != 1) {
    echo -at *** FiSH_10: received DH1080_FINISH but no key exchange was in progress with $nick
    halt
  }

  var %their_pub = $2

  if (!$regex(%their_pub, /^[A-Za-z0-9+\/=]+$/)) {
    echo $color(Error) -tm $nick *** FiSH_10: received invalid DH1080_FINISH format from $nick
    hdel fish10.dh $nick
    halt
  }
  
  var %secret = $dll(%Fish11DllFile, FiSH10_DH1080_ComputeSecret, $nick %their_pub)
  
  hdel fish10.dh $nick
  
  if ($left(%secret, 6) == Error:) {
    echo $color(Error) -tm $nick *** FiSH_10: key exchange failed - %secret
    halt
  }

  echo $color(Mode text) -tm $nick *** FiSH_10: key exchange complete with $nick
  echo $color(Error) -tm $nick *** FiSH_10 WARNING: key exchange complete, but the identity of $nick is NOT VERIFIED.
  halt
}

; === INCOMING PRIVATE NOTICES ===
on ^*:NOTICE:*:?:{
  ; FCEP-2 transport lines are handled by the MLS layer
  if ($left($1-, 6) == +FCEP2) {
    fish11_fcep2_process $nick $nick $1-
    halt
  }
  ; Try to decrypt the message
  var %decrypted = $fish11_try_decrypt_incoming($nick, $1-)
  
  ; If decryption changed the message, display it and halt
  if (%decrypted != $1-) {
    var %show_decrypted = $dll(%Fish11DllFile, INI_GetBool, show_decrypted_messages 1)
    if (%show_decrypted != 0) {
      var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
      var %mark_enc = $fish11_mark_encrypted
      if (%mark_enc == $null) { %mark_enc = $chr(183) }

      var %body = - $+ $nick $+ - $+ %decrypted
      echo $color(Mode text) -t $nick $fish11_apply_mark(%mark_pos, %mark_enc, %body)
    }
    haltdef
    halt
  }
}


; === LEGACY TOPIC MANAGEMENT ===

alias fish10_settopic {
  if ($1 == $null || $2- == $null) {
    echo 4 -a Syntax: /fish10_settopic <#channel> <topic>
    return
  }

  var %channel = $1
  var %topic = $2-

  if (!$regex(%channel, /^[#&]/)) {
    echo $color(Error) -at *** FiSH_10 ERROR: Invalid channel name %channel (must start with # or &)
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH10_SetTopic, $+(%channel, $chr(32), %topic))

  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_10: %result
  }
  else {
    var %error_msg = $iif(%result, %result, "Unknown error - could not set topic for %channel")
    echo $color(Error) -at *** FiSH_10: error setting topic for %channel - %error_msg
  }
}

alias fish10_gettopic {
  if ($1 == $null) {
    echo 4 -a Syntax: /fish10_gettopic <#channel>
    return
  }

  var %channel = $1

  if (!$regex(%channel, /^[#&]/)) {
    echo $color(Error) -at *** FiSH_10 ERROR: Invalid channel name %channel (must start with # or &)
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH10_GetTopic, %channel)

  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_10: Topic for %channel is: %result
  }
  else {
    var %error_msg = $iif(%result, %result, "Unknown error - could not get topic for %channel")
    echo $color(Error) -at *** FiSH_10: error getting topic for %channel - %error_msg
  }
}

alias fish10_removetopic {
  if ($1 == $null) {
    echo 4 -a Syntax: /fish10_removetopic <#channel>
    return
  }

  var %channel = $1

  if (!$regex(%channel, /^[#&]/)) {
    echo $color(Error) -at *** FiSH_10 ERROR: Invalid channel name %channel (must start with # or &)
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH10_RemoveTopic, %channel)

  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_10: %result
  }
  else {
    var %error_msg = $iif(%result, %result, "Unknown error - could not remove topic for %channel")
    echo $color(Error) -at *** FiSH_10: error removing topic for %channel - %error_msg
  }
}


;*******************************
;* FiSH_11 Menus                *
;*******************************
; All mIRC menus for FiSH_11

; === MENUS ===

; Menu for channel windows
; Switches between the compact ("simple") and the full ("expert") popup menus.
; Menu titles are evaluated each time a popup opens, so no reload is needed.
alias fish11_set_menu_mode {
  if ($1 !isin simple expert) return
  set %Fish11MenuMode $1
  echo -at $+($fish11_ok(*** FiSH_11:), $chr(32), $fish11_dim(menu mode:), $chr(32), $fish11_cmd($1))
}

menu channel {
  $iif(%Fish11MenuMode == simple, FiSH_11 quick)
  .Show channel key info:fish11_show_channel_key_info $chan
  .Add channel key...:fish11_set_manual_key_dialog $chan
  .Create FCEP-2 group:fish11_fcep2_create_group $chan
  .Show FCEP-2 group state:fish11_fcep2_state $chan
  .Encrypt topic:fish11_SetChannelIniValue $chan encrypt_topic 1
  .Decrypt topic:fish11_SetChannelIniValue $chan encrypt_topic 0
  .Show fingerprint:fish11_showfingerprint $chan
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_11 channel encryption)
  .Add a channel key encryption
  ..Manual key : fish11_set_manual_key_dialog $chan
  ..FCEP-2 group : fish11_fcep2_create_group $chan
  ..FCEP-2 group : fish11_fcep2_create_group $chan
  .FCEP-2 group management
  ..Show group state : fish11_fcep2_state $chan
  ..Sync group : fish11_fcep2_sync $chan
  ..Export group state : fish11_fcep2_export $chan
  ..Import group state :{ var %data = $?="Enter base64 export data:" | if (%data) fish11_fcep2_import $chan %data }
  ..-
  ..Add member :{ var %kp = $?="Enter KeyPackage (base64):" | if (%kp) { fish11_fcep2_propose $chan ADD %kp | fish11_fcep2_commit $chan } }
  ..Remove member :{ var %dev = $?="Enter device ID (hex):" | if (%dev) fish11_fcep2_remove $chan %dev }
  ..-
  ..Set encryption policy
  ...Always encrypt : fish11_fcep2_policy $chan ALWAYS
  ...Require all members : fish11_fcep2_policy $chan REQUIRE_ALL
  ...Best effort : fish11_fcep2_policy $chan BEST_EFFORT
  ...Disabled : fish11_fcep2_policy $chan DISABLED
  ..-
  ..Resolve conflict : fish11_fcep2_resolve $chan
  ..Show diagnostics : fish11_fcep2_diag 10
  .Encrypt topic
  ..Enable topic encryption :fish11_SetChannelIniValue $chan encrypt_topic 1
  ..Disable topic encryption :fish11_SetChannelIniValue $chan encrypt_topic 0
  .-
  .Show channel key info : fish11_show_channel_key_info $chan
  .Remove channel key : fish11_remove_channel_key $chan
  .-
  .Show key :fish11_showkey $chan
  .Show fingerprint :fish11_showfingerprint $chan
  .Copy fingerprint to clipboard :{
    fish11_showfingerprint $chan
    var %fp = $hget(fish11.fp, $chan)
    if (%fp != $null) {
      clipboard %fp
      echo $color(Mode text) -at *** FiSH_11: fingerprint for $chan copied to clipboard
    }
  }
  .-
  .Encrypt message :{
    var %msg = $?="Enter message to encrypt:"
    if (%msg) {
      var %encrypted = $fish11_encrypt($chan,%msg)
      echo $color(Mode text) -at *** FiSH: encrypted message: %encrypted
    }
  }
  .Decrypt message :{
    var %msg = $?="Enter message to decrypt:"
    if (%msg) {
      var %decrypted = $fish11_decrypt($chan,%msg)
      echo $color(Mode text) -at *** FiSH: decrypted message: %decrypted
    }
  }
  .Set topic (encrypted) :{
    var %topic = $?="Enter encrypted topic for " $+ $chan $+ ":"
    if (%topic != $null) etopic %topic
  }
  .Set topic (plaintext) :{
    var %topic = $?="Enter plaintext topic for " $+ $chan $+ ":"
    if (%topic != $null) settopic $chan %topic
  }
  .Get topic (plaintext) :{
    var %result = $gettopic($chan)
    if (%result != $null) {
      echo $color(Mode text) -at *** FiSH_11: Topic for $chan is: %result
    }
  }
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_10 legacy (Blowfish))
  .Show legacy key :fish10_showkey $chan
  .Set legacy key... :{ var %key = $?="Enter hex Blowfish key (4-56 bytes):" | if (%key != $null) fish10_setkey $chan %key }
  .Remove legacy key :fish10_delkey $chan
}

; Menu for query windows
menu query {
  $iif(%Fish11MenuMode == simple, FiSH_11 quick)
  .Key exchange:fish11_X25519_INIT $1
  .Show key:fish11_showkey $1
  .Show fingerprint:fish11_showfingerprint $1
  .Set key...:{ var %k = $?="Enter key or passphrase:" | if (%k != $null) fish11_setkey $1 %k }
  .Remove key:fish11_removekey $1
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_11)
  .X25519 keyXchange: fish11_X25519_INIT $1
  .-
  .Show key :fish11_showkey $1
  .Show fingerprint :fish11_showfingerprint $1
  .Copy fingerprint to clipboard :{
    fish11_showfingerprint $1
    var %fp = $hget(fish11.fp, $1)
    if (%fp != $null) {
      clipboard %fp
      echo $color(Mode text) -at *** FiSH_11: fingerprint for $1 copied to clipboard
    }
  }
  .-
  .Set manual key... :{ var %key = $?="Enter manual key for " $+ $1 $+ ":" | if (%key != $null) fish11_setkey $1 %key }
  .Set new key :{ var %key = $?="Enter new key for " $+ $1 $+ ":" | if (%key != $null) fish11_setkey $1 %key }
  .Set new key (UTF-8) :{ var %key = $?="Enter new key for " $+ $1 $+ " (UTF-8):" | if (%key != $null) fish11_setkey_utf8 $1 %key }
  .Remove key :fish11_removekey $1
  .-
  .Encrypt message :{
    var %msg = $?="Enter message to encrypt:"
    if (%msg) {
      var %encrypted = $fish11_encrypt($1,%msg)
      echo $color(Mode text) -at *** FiSH: encrypted message: %encrypted
    }
  }
  .Decrypt message :{
    var %msg = $?="Enter message to decrypt:"
    if (%msg) {
      var %decrypted = $fish11_decrypt($1,%msg)
      echo $color(Mode text) -at *** FiSH: decrypted message: %decrypted
    }
  }
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_10 legacy (DH1080))
  .DH1080 keyXchange: fish10_keyx $1
  .-
  .Show legacy key :fish10_showkey $1
  .Set legacy key... :{ var %key = $?="Enter hex Blowfish key (4-56 bytes) for " $+ $1 $+ ":" | if (%key != $null) fish10_setkey $1 %key }
  .Remove legacy key :fish10_delkey $1
}

; Menu for nicklist
menu nicklist {
  $iif(%Fish11MenuMode == simple, FiSH_11 quick)
  .Key exchange:fish11_X25519_INIT $1
  .Show key:fish11_showkey $1
  .Show fingerprint:fish11_showfingerprint $1
  .Set key...:{ var %k = $?="Enter key or passphrase:" | if (%k != $null) fish11_setkey $1 %k }
  .Remove key:fish11_removekey $1
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_11)
  .X25519 keyXchange: fish11_X25519_INIT $1
  .-
  .Show key :fish11_showkey $1
  .Show fingerprint :fish11_showfingerprint $1
  .-
  .Set manual key... :{ var %key = $?="Enter manual key for " $+ $1 $+ ":" | if (%key != $null) fish11_setkey $1 %key }
  .Set new key :{ var %key = $?="Enter new key for " $+ $1 $+ ":" | if (%key != $null) fish11_setkey $1 %key }
  .Set new key (UTF-8) :{ var %key = $?="Enter new key for " $+ $1 $+ " (UTF-8):" | if (%key != $null) fish11_setkey_utf8 $1 %key }
  .Remove key :fish11_removekey $1
  .Use same key as $chan :fish11_usechankey $1 $chan
  .-
  .Encrypt message :{
    var %msg = $?="Enter message to encrypt:"
    if (%msg) {
      var %encrypted = $fish11_encrypt($1,%msg)
      echo $color(Mode text) -at *** FiSH: encrypted message: %encrypted
    }
  }
  .Decrypt message :{
    var %msg = $?="Enter message to decrypt:"
    if (%msg) {
      var %decrypted = $fish11_decrypt($1,%msg)
      echo $color(Mode text) -at *** FiSH: decrypted message: %decrypted
    }
  }
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_10 legacy (DH1080))
  .DH1080 keyXchange: fish10_keyx $1
  .-
  .Show legacy key :fish10_showkey $1
  .Set legacy key... :{ var %key = $?="Enter hex Blowfish key (4-56 bytes) for " $+ $1 $+ ":" | if (%key != $null) fish10_setkey $1 %key }
  .Remove legacy key :fish10_delkey $1
  .Use same legacy key as $chan :fish10_usechankey $1 $chan
}

; Common menu available in all windows
menu status,channel,nicklist,query {
  $iif(%Fish11MenuMode == simple && $menu == status, FiSH_11 quick)
  .Help:fish11_help
  .Version:fish11_version
  .Keychain status:fish11_masterkey_status
  .Unlock keychain:fish11_unlock
  .Lock keychain:fish11_lock
  $iif(%Fish11MenuMode == expert, FiSH_11)
  .Core version :fish11_version
  .Injection version : fish11_injection_version
  .Help :fish11_help
  .-
  .FCEP-2 (MLS)
  ..FCEP-2 Help :fish11_fcep2_help
  ..Initialize device :fish11_fcep2_init_device
  ..Generate KeyPackage :fish11_fcep2_gen_keypackage
  ..Fill KeyPackage pool :fish11_fcep2_fill_pool
  ..-
  ..Create FCEP-2 group :{ if ($window($active).type == channel) { fish11_fcep2_create_group $active } else { echo $color(Mode text) -at *** FiSH_11: select a channel first } }
  ..Show group state :{ if ($window($active).type == channel) { fish11_fcep2_state $active } else { echo $color(Mode text) -at *** FiSH_11: select a channel first } }
  ..Sync group :{ if ($window($active).type == channel) { fish11_fcep2_sync $active } else { echo $color(Mode text) -at *** FiSH_11: select a channel first } }
  ..-
  ..Export group state :{ if ($window($active).type == channel) { fish11_fcep2_export $active } else { echo $color(Mode text) -at *** FiSH_11: select a channel first } }
  ..Import group state :{ if ($window($active).type == channel) { var %data = $?="Enter base64 export data:" | if (%data) fish11_fcep2_import $active %data } else { echo $color(Mode text) -at *** FiSH_11: select a channel first } }
  ..-
  ..Show diagnostics :fish11_fcep2_diag 10
  .-
  .Keychain
  ..Initialize keychain :fish11_init
..Unlock keychain :fish11_unlock
  ..Lock keychain :fish11_lock
  ..Show keychain status :fish11_masterkey_status
  .-
  .Set topic (encrypted) :{
    ; Only allow in channel windows
    if ($window($active).type != channel) {
      echo $color(Mode text) -at *** FiSH_11: etopic can only be used in channel windows
      return
    }
    var %topic = $?="Enter encrypted topic for " $+ $active $+ ":"
    if (%topic != $null) etopic %topic
  }
  .Add channel key encryption :{
    ; Only allow in channel windows (more robust check)
    if ($window($active).type != channel) {
      echo $color(Mode text) -at *** FiSH_11: This command can only be used in channel windows
      return
    }
    ; Open a dialog to choose encryption method
    var %choice = $input(Add Channel Key Encryption for $active $+ : $crlf $crlf 1 = Manual key $crlf 2 = FCEP-2 group, eq, FiSH_11 Add Channel Key)
    if (%choice == $null) return
    
    if (%choice == 1) {
      ; Set Manual Key
      fish11_set_manual_key_dialog $active
    }
    elseif (%choice == 2) {
      ; Set FCEP-1 Key
      fish11_fcep2_create_group $active
    }
  }
  .List all keys :fish11_file_list_keys
  .Test encryption :fish11_test_crypt
  .-
  .Set plain-prefix :{ var %prefix = $?="Enter new plain-prefix:" | if (%prefix != $null) fish11_prefix %prefix }
  .Auto-KeyXchange $+ $chr(32) $+ %autokeyx
  ..Enable :set %autokeyx [On]
  ..Disable :set %autokeyx [Off]
  .Misc config
  ..Encrypt outgoing [Status]
  ...Enable :fish11_SetIniIntValue process_outgoing 1
  ...Disable :fish11_SetIniIntValue process_outgoing 0
  ..Decrypt incoming [Status]
  ...Enable :fish11_SetIniIntValue process_incoming 1
  ...Disable :fish11_SetIniIntValue process_incoming 0
  ..-
  ..Crypt-mark (Incoming)
  ...Prefix :fish11_SetIniIntValue mark_position 2
  ...Suffix :fish11_SetIniIntValue mark_position 1
  ...Disable :fish11_SetIniIntValue mark_position 0
  ..Crypt-mark (Outgoing)
  ...Enable :fish11_SetIniIntValue mark_outgoing 1
  ...Disable :fish11_SetIniIntValue mark_outgoing 0
  ...-
  ...Style 1 - suffix :fish11_SetIniIntValue mark_style 1
  ...Style 2 - prefix :fish11_SetIniIntValue mark_style 2
  ...Style 3 - colored brackets :fish11_SetIniIntValue mark_style 3
  ..NickTracker $+ $chr(32) $+ %NickTrack
  ...Enable :{ set %NickTrack [On] | echo $color(Mode text) -at *** FiSH: nick tracking enabled }
  ...Disable :{ set %NickTrack [Off] | echo $color(Mode text) -at *** FiSH: nick tracking disabled }
  ..Encrypt NOTICE [Status]
  ...Enable :fish11_SetIniIntValue encrypt_notice 1
  ...Disable :fish11_SetIniIntValue encrypt_notice 0
  ..Encrypt ACTION [Status]
  ...Enable :fish11_SetIniIntValue encrypt_action 1
  ...Disable :fish11_SetIniIntValue encrypt_action 0
  ..BNC network override... :{
    var %net = $?="Network name used through a bouncer:"
    if (%net != $null) fish11_SetIniValue bnc_network %net
  }
  ..Strip BNC playback timestamps [Status]
  ...Enable :fish11_SetIniIntValue bnc_strip_timestamps 1
  ...Disable :fish11_SetIniIntValue bnc_strip_timestamps 0
  ..Elligator stealth keys [Status]
  ...Enable :fish11_SetIniIntValue use_elligator 1
  ...Disable :fish11_SetIniIntValue use_elligator 0
  ..No legacy FiSH 10 [Status]
  ...Enable :fish11_SetIniIntValue no_fish10_legacy 1
  ...Disable :fish11_SetIniIntValue no_fish10_legacy 0
  ..-
  ..Open config file :fish11_ViewIniFile
  ..-
  ..FiSH_11 - secure IRC encryption :shell -o https://github.com/ggielly/fish_11
  .Backup and restore
  ..Create backup now :fish11_ScheduleBackup
  ..Restore from backup :echo $color(Error) -at *** FiSH: restore functionality not yet implemented in DLL
  ..Schedule daily backup :echo $color(Error) -at *** FiSH: scheduled backup not yet implemented in DLL
  ..Stop scheduled backups :echo $color(Error) -at *** FiSH: scheduled backups not yet implemented in DLL
  .Debug
  ..Show debug info :fish11_debug
  ..View INI file :fish11_ViewIniFile
  ..Show encryption stats :fish11_stats

  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, FiSH_10 legacy compatibility)
  .DH1080 key exchange :fish10_keyx $active
  .Show legacy key :fish10_showkey $active
  .Set legacy key... :{ var %key = $?="Enter hex Blowfish key (4-56 bytes):" | if (%key != $null) fish10_setkey $active %key }
  .Remove legacy key :fish10_delkey $active
  .-
  .Set topic (encrypted) :{
    ; Only allow in channel windows
    if ($window($active).type != channel) {
      echo $color(Mode text) -at *** FiSH_10: etopic can only be used in channel windows
      return
    }
    var %topic = $?="Enter encrypted topic for " $+ $active $+ ":"
    if (%topic != $null) etopic %topic
  }
  .-
  .About FiSH_10 compatibility :{
    echo $color(Mode text) -at *** FiSH_10 Legacy Compatibility
    echo $color(Mode text) -at *** Supports DH1080 key exchange and Blowfish ECB encryption
    echo $color(Mode text) -at *** Compatible with mIRC FiSH 10.x and other FiSH implementations
    echo $color(Mode text) -at *** Use DH1080 for automatic key exchange or set keys manually
  }
  Menu mode
  .$iif(%Fish11MenuMode == simple, $style(1)) Simple:fish11_set_menu_mode simple
  .$iif(%Fish11MenuMode == expert, $style(1)) Expert:fish11_set_menu_mode expert
}


; Window context menus
menu menubar {
  FiSH_11
  .$iif(%Fish11MenuMode == simple, $style(1)) Simple menu:fish11_set_menu_mode simple
  .$iif(%Fish11MenuMode == expert, $style(1)) Expert menu:fish11_set_menu_mode expert
  .-
  .Help:fish11_help
  .Keychain status:fish11_masterkey_status
}
menu @fishdebug {
  $iif(%Fish11MenuMode == expert, &Copy to Clipboard): fishdebug.clip
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, &Refresh):{ clear @fishdebug | fish11_debug }
  $iif(%Fish11MenuMode == expert, C&lose):{ window -c @fishdebug }
}


menu @iniviewer {
  $iif(%Fish11MenuMode == expert, &Save Changes):{ 
    var %temp_file = $+($nofile(%fish_config_file), fish_11.tmp)
    var %backup_file = %fish_config_file $+ .bak
    
    .remove %temp_file
    var %i = 1
    while (%i <= $line(@iniviewer, 0)) {
      write %temp_file $line(@iniviewer, %i)
      inc %i
    }

    if (!$isfile(%temp_file)) {
      echo $color(Error) -at *** FiSH: error writing temporary file. Save aborted.
      return
    }
    
    .rename %fish_config_file %backup_file
    .rename %temp_file %fish_config_file
    
    if ($isfile(%fish_config_file)) {
      echo $color(Mode text) -at *** FiSH: configuration saved
      .remove %backup_file
    } else {
      echo $color(Error) -at *** FiSH: error saving config, restoring from backup.
      .rename %backup_file %fish_config_file
    }
  }
  $iif(%Fish11MenuMode == expert, &Refresh):{ 
    clear @iniviewer
    var %i = 1
    while (%i <= $lines(%fish_config_file)) {
      aline @iniviewer $read(%fish_config_file, %i)
      inc %i
    }
  }
  $iif(%Fish11MenuMode == expert, -)
  $iif(%Fish11MenuMode == expert, C&lose):{ window -c @iniviewer }
}


;*******************************
;* FiSH_11 Utilities            *
;*******************************
; Helper functions, debug, backup, and utility aliases

; === WINDOW ACTIVATION HANDLER ===
on *:ACTIVE:*: {
  if ($window($active).type isin query channel) {
    fish11_UpdateStatusIndicator
  }
}


; === STATUS INDICATOR ===
; mIRC has no scriptable per-window status-bar icon. The closest native place
; is the switchbar at the bottom of the main window: a tiny custom window whose
; button shows a padlock for the active window. The main window is never
; spammed; the @FiSH_Status window keeps the detailed history.
alias fish11_UpdateStatusIndicator {
  var %active = $active

  if (($window(%active).type == $null) || ($window(%active).type !isin query channel)) return

  var %key = $dll(%Fish11DllFile, FiSH11_FileGetKey, %active)

  if ($fish11_isvalidkey(%key)) {
    var %colored_fp = $fish11_GetColoredFingerprint(%active)

    if (%colored_fp != $null) {
      if (!$window(@FiSH_Status)) { window -hn @FiSH_Status }
      aline -p @FiSH_Status * $timestamp $+ %active is encrypted (Key: %colored_fp $+ )
      fish11_UpdateLockButton %active locked
    }
  }
  else {
    if (!$window(@FiSH_Status)) { window -hn @FiSH_Status }
    aline -p @FiSH_Status * $timestamp $+ %active is not encrypted
    fish11_UpdateLockButton %active open

    if ($hget(fish11.fp)) hdel fish11.fp %active
  }
}

; Updates the switchbar padlock. $1 = window, $2 = locked|open
; mIRC shows the window name as the switchbar button text, so the state is
; represented by two windows (each with its own .ico) toggled in the switchbar.
alias fish11_UpdateLockButton {
  var %locked = @FiSH-Locked
  var %open = @FiSH-Unlocked
  ; Resolve the icons next to the script/DLL directory.
  var %assets = $fish11_asset_dir
  var %lock_icon = %assets $+ fish11-lock.ico
  var %open_icon = %assets $+ fish11-unlock.ico

  if (!$window(%locked)) {
    if ($isfile(%lock_icon)) { window -w0zk0 %locked 0 0 300 100 %lock_icon }
    else { window -w0zk0 %locked 0 0 300 100 }
    aline %locked FiSH_11: the active window is ENCRYPTED.
  }
  if (!$window(%open)) {
    if ($isfile(%open_icon)) { window -w0zk0 %open 0 0 300 100 %open_icon }
    else { window -w0zk0 %open 0 0 300 100 }
    aline %open FiSH_11: the active window is NOT encrypted.
  }

  if ($2 == locked) {
    window -w1 %locked
    window -w0 %open
  }
  else {
    window -w0 %locked
    window -w1 %open
  }

  ; mIRC only exposes tooltips for toolbar buttons, not for switchbar
  ; buttons. The switchbar tooltip, when the theme shows one, comes from the
  ; window title: put the algorithm there so hovering can display it.
  var %label = $fish11_crypto_label($1)
  clear %locked
  aline %locked FiSH_11 - $1
  aline %locked Encryption: %label
  clear %open
  aline %open FiSH_11 - $1
  aline %open Encryption: %label

  titlebar %locked $fish11_lock_glyph(1) $+ $chr(32) $+ $1 $+ $chr(32) $+ - $+ $chr(32) $+ %label
  titlebar %open $fish11_lock_glyph(0) $+ $chr(32) $+ $1 $+ $chr(32) $+ - $+ $chr(32) $+ %label

  fish11_UpdateToolbar $1 $2 %label
  fish11_UpdateMainTitlebar $1 %label
}

; Human-readable encryption algorithm for a window.
alias fish11_crypto_label {
  var %target = $1

  var %f2state = $dll(%Fish11DllFile, FiSH11_FCEP2_GetGroupState, %target)
  if ($left(%f2state, 5) == STATE) return FiSH 11 - MLS - FCEP-2 group

  if ($dll(%Fish11DllFile, FiSH11_HasManualChannelKey, %target) == 1) return FiSH 11 - XChaCha20-Poly1305 - manual channel key

  var %key = $dll(%Fish11DllFile, FiSH11_FileGetKey, %target)
  if ($fish11_isvalidkey(%key)) return FiSH 11 - XChaCha20-Poly1305

  var %legacy = $dll(%Fish11DllFile, FiSH10_GetKey, %target)
  if ($fish11_isvalidkey(%legacy)) return FiSH 10 - Blowfish - legacy

  return not encrypted
}

; Padlock glyphs: U+1F512 (closed) / U+1F513 (open), built as UTF-8 and
; decoded by mIRC. Falls back to ASCII text if the glyph cannot be built.
alias fish11_lock_glyph {
  var %bytes = $iif($1 == 1, $+($chr(240), $chr(159), $chr(148), $chr(146)), $+($chr(240), $chr(159), $chr(148), $chr(147)))
  var %glyph = $utfdecode(%bytes)
  if (%glyph == $null) return $iif($1 == 1, [LOCK], [OPEN])
  return %glyph
}

; Directory holding the toolbar/switchbar icons.
alias fish11_asset_dir {
  var %dir = $iif(%Fish11Dir != $null, %Fish11Dir, $nofile($script))
  if ($right(%dir, 1) != \) %dir = %dir $+ \
  return %dir $+ assets\icons\
}

; Adds the toolbar padlock button once per mIRC session.
alias fish11_InitToolbar {
  ; Already added in this mIRC session (script reload): keep the button and
  ; only refresh it later.
  if (%Fish11Toolbar == 1) return
  if ($server == $null) return
  var %png = $+($fish11_asset_dir, fish11-lock.png)
  if (!$isfile(%png)) { set %Fish11Toolbar 0 | return }
  toolbar -avu Fish11Lock $qt(FiSH_11 encryption status) %png $qt(/fish11_show_lock_status)
  set %Fish11Toolbar 1
}

; Refreshes the toolbar tooltip and icon. $1 = window, $2 = locked|open,
; $3 = algorithm label.
alias fish11_UpdateToolbar {
  if (%Fish11Toolbar != 1) return
  if ($server == $null) return
  var %png = $+($fish11_asset_dir, $iif($2 == locked, fish11-lock.png, fish11-unlock.png))
  toolbar -t Fish11Lock $qt(FiSH_11: $1 - $3)
  if ($isfile(%png)) toolbar -p Fish11Lock %png
}

; Appends the encryption state to mIRC's main titlebar without losing the
; text mIRC itself maintains there.
alias fish11_UpdateMainTitlebar {
  var %cur = $titlebar
  if (%Fish11TitleSuffix != $null) {
    var %len = $len(%Fish11TitleSuffix)
    if ($right(%cur, %len) == %Fish11TitleSuffix) {
      %cur = $left(%cur, $calc($len(%cur) - %len))
    }
  }
  var %info = $+(FiSH_11:, $chr(32), $1, $chr(32), $chr(45), $chr(32), $2-)
  var %suffix = $iif(%cur == $null, %info, $+($chr(32), $chr(124), $chr(32), %info))
  set %Fish11TitleSuffix %suffix
  titlebar %cur $+ %suffix
}

; Clicking the toolbar padlock.
alias fish11_show_lock_status {
  var %label = $fish11_crypto_label($active)
  var %state = $iif(%label == not encrypted, $fish11_bad(not encrypted), $fish11_ok(%label))
  echo -at $+($fish11_hdr(*** FiSH_11:), $chr(32), $fish11_cmd($active), $chr(32), $fish11_dim(-), $chr(32), %state)
}


; === INI CONFIG HELPERS ===
alias fish11_GetIniValue {
  return $dll(%Fish11DllFile, INI_GetString, $1 $2-)
}

alias fish11_SetIniValue {
  var %result = $dll(%Fish11DllFile, INI_SetString, $1 $2-)
  var %k = $gettok($1-, 1, 32)
  var %v = $gettok($1-, 2-, 32)
  if ($left(%result, 6) == Error:) {
    echo -at $fish11_bad(*** FiSH_11: failed to set %k = %v : %result)
  }
  else {
    echo -at $+($fish11_ok(*** FiSH_11:), $chr(32), $fish11_cmd(%k), $chr(32), $fish11_dim(= %v))
  }
}

alias fish11_GetIniBoolValue {
  return $dll(%Fish11DllFile, INI_GetBool, $1 $2-)
}

alias fish11_GetIniIntValue {
  return $dll(%Fish11DllFile, INI_GetInt, $1 $2-)
}

alias fish11_SetIniIntValue {
  var %result = $dll(%Fish11DllFile, INI_SetInt, $1 $2-)
  var %k = $gettok($1-, 1, 32)
  var %v = $gettok($1-, 2-, 32)
  if ($left(%result, 6) == Error:) {
    echo -at $fish11_bad(*** FiSH_11: failed to set %k = %v : %result)
  }
  else {
    echo -at $+($fish11_ok(*** FiSH_11:), $chr(32), $fish11_cmd(%k), $chr(32), $fish11_dim(= %v))
  }
}

; Per-channel settings are kept in a hash table: the DLL INI functions
; only know the global fish_11 keys (plain_prefix, mark_*, process_*, ...).
alias fish11_GetChannelIniValue {
  return $hget(fish11.chansettings, $1 $+ . $+ $2)
}

alias fish11_SetChannelIniValue {
  ; The table may be missing if startup was interrupted (or the script was
  ; loaded after the startup event): create it on demand.
  if (!$hget(fish11.chansettings)) hmake fish11.chansettings 20
  hadd fish11.chansettings $1 $+ . $+ $2 $3-
  echo -at $+($fish11_ok(*** FiSH_11:), $chr(32), $fish11_cmd($2), $chr(32), $fish11_dim(= $3-), $fish11_dim( for ), $fish11_cmd($1))
}
; Returns the incoming encryption mark. The INI file stores it as
; "12$chr(183)" so the "$chr(N)" form is converted to the real character.
alias -l fish11_mark_encrypted {
  var %v = $fish11_GetIniValue(mark_encrypted)
  if (%v == $null) return $chr(183)
  if ($regex(%v, /\$chr\((\d+)\)/i)) {
    var %code = $regml(1)
    var %pat = $+($chr(36),chr,$chr(40),%code,$chr(41))
    var %v = $replace(%v, %pat, $chr(%code))
  }
  ; Old configs stored the color digits without the $chr(3) control code.
  if ($asc($left(%v, 1)) != 3 && $regex(%v, /^\s*\d{1,2}/)) { %v = $chr(3) $+ %v }
  return %v
}

; Applies an incoming crypt-mark around $3-.
; $1 = mark_position (0 = none, 1 = suffix, 2 = prefix), $2 = mark.
alias fish11_apply_mark {
  if ($1 == 0) return $3-
  if ($1 == 2) return $+($2, $3-)
  return $+($3-, $chr(32), $2)
}


; === PLAIN PREFIX ===
alias fish11_prefix {
  var %value = $fish11_ask($1-, Plain-text prefix:, +p)
  if (%value == $null) return
  fish11_SetIniValue plain_prefix %value
  echo -at $+($fish11_ok(*** FiSH:), $chr(32), $fish11_dim(plain-prefix set to), $chr(32), $fish11_cmd(%value))
}


; === BACKUP FUNCTIONALITY ===
alias fish11_ScheduleBackup {
  echo $color(Error) -at *** FiSH: backup functionality not yet implemented in DLL
  echo $color(Mode text) -at *** FiSH: use /fish11_file_list_keys to export keys manually
}


; === HELP AND VERSION ===
alias fish11_help {
  var %helpText = $dll(%Fish11DllFile, FiSH11_Help, $null)
  if (%helpText && $left(%helpText, 6) != Error:) {
    fish11_display_multiline_result %helpText
  }
  else {
    echo $color(Error) -at $fish11_bad(*** FiSH: help information unavailable)
  }

  echo -at $chr(160)
  echo -at $fish11_hdr(*** FiSH_11 Keychain commands:)
  echo -at $+($fish11_cmd(/fish11_init [password]), $chr(32), $fish11_dim(- Initialize keychain (creates fish_11_keystore.ini)))
  echo -at $+($fish11_cmd(/fish11_unlock [password]), $chr(32), $fish11_dim(- Unlock keychain, encrypts config/logs))
  echo -at $+($fish11_cmd(/fish11_lock), $chr(32), $fish11_dim(- Lock keychain, clears it from memory))
  echo -at $+($fish11_cmd(/fish11_masterkey_status), $chr(32), $fish11_dim(- Show keychain status))

  echo -at $chr(160)
  echo -at $fish11_hdr(*** FiSH_11 Exchange key TTL:)
  echo -at $+($fish11_cmd(/fish11_keyttl <nickname>), $chr(32), $fish11_dim(- Show remaining lifetime of an exchange key))
  echo -at $+($fish11_dim(***   Shorthand:), $chr(32), $fish11_cmd(/fkeyttl))

  echo -at $chr(160)
  echo -at $fish11_hdr(*** FiSH_11 BNC / bouncer support:)
  echo -at $fish11_dim(***   Bouncers are detected on connect: ZNC, psyBNC or generic BNC.)
  echo -at $fish11_dim(***   Network used for keys: the bnc_network setting, else $network.)
  echo -at $fish11_dim(***   Playback timestamps and psyBNC wrappers are stripped before decryption.)

  echo -at $chr(160)
  echo -at $fish11_hdr(*** FiSH_11 Stealth keys - Elligator2:)
  echo -at $fish11_dim(***   New keypairs send X25519_ES: tokens; both formats are accepted.)
  echo -at $fish11_dim(***   Toggle with use_elligator in the config menu.)

  echo -at $chr(160)
  echo -at $fish11_hdr(*** FiSH_11 Incoming Decryption:)
  echo -at $+($fish11_cmd(/fish11_decrypt_msg <sender> <encrypted_message>), $chr(32), $fish11_dim(- Manually decrypt a message))
  echo -at $+($fish11_dim(***   Shorthand:), $chr(32), $fish11_cmd(/fdec))
}
alias fish11_version {
  var %raw_version_info = $dll(%Fish11DllFile, FiSH11_GetVersion, $null)
  
  if (%raw_version_info == $null) {
    echo -ts *** FiSH_11: ERROR - could not get version info from DLL.
    return
  }

  var %version_string = $gettok(%raw_version_info, 1, 124)
  var %build_type = $gettok(%raw_version_info, 2, 124)

  echo -ts $fish11_hdr(%version_string)

  if (%build_type == DEBUG) {
    echo 4 -ts $chr(3)4 *** SECURITY WARNING : you're running a DEBUG version which logs EVERYTHING (keys, private messages, etc.) ON YOUR DISK.
    echo 4 -ts $chr(3)4 *** DO NOT USE THIS VERSION IN REAL LIFE.
  }
  else {
    echo 4 -ts $chr(3)3 *** You are running a RELEASE version. Sensitive data is NOT logged.
    echo 4 -ts $chr(3)3 *** Logging can be configured in your fish_11.ini file.
  }
}

alias fish11_injection_version {
  var %inject_version = $dll(%Fish11InjectDllFile, FiSH11_InjectVersion, $null)
  echo -ts *** %inject_version ***
}


; === DEBUG FUNCTIONALITY ===
alias fish11_debug {
  var %w = @fishdebug
  var %a = aline -ph %w

  var %f1 = fishdebug
  var %f2 = $rand(0,9999)
  var %ftarget = %f1 $+ %f2
  var %test_key = FiSH11DebugTestKey
  ; No network prefix: FileGetKey/FileDelKey below use the default network.
  noop $iif($isfile(%Fish11DllFile),$dll(%Fish11DllFile,FiSH11_SetKeyFromPlaintext,$+(%ftarget,$chr(32),%test_key)))

  if (!$window(%w)) {
    window -a %w -1 -1 550 300 Courier New 12
  } 
  else {
    clear %w
    window -a %w
  }

  %a ---------FISH DEBUG---------
  %a $cr
  %a ::VERSION
  %a mIRC version: $version
  %a SSL version: $sslversion
  %a SSL ready: $sslready
  %a SSL mode: $iif($readini($mircini,ssl,load),$v1,default)
  %a $cr
  %a ::mIRC
  %a mIRC dir: $mircdir
  %a mIRC.exe: $mircexe
  %a mIRC.ini: $mircini
  %a Portable: $iif($readini($mircini,about,portable),$v1,NotFound)
  %a $cr
  %a ::Files
  %a fish_11.dll: %Fish11DllFile - $isfile(%Fish11DllFile)
  %a version string: $iif($isfile(%Fish11DllFile),$dll(%Fish11DllFile,FiSH11_GetVersion,$null),NotFound)
  %a fish_11.ini: %fish_config_file - $isfile(%fish_config_file)
  %a $cr
  %a ::INI Configuration
  %a Process incoming: $fish11_GetIniBoolValue(process_incoming)
  %a Process outgoing: $fish11_GetIniBoolValue(process_outgoing)
  %a Plain prefix: $fish11_GetIniValue(plain_prefix)
  %a Mark position: $fish11_GetIniIntValue(mark_position)
  %a Encrypt notice: $fish11_GetIniBoolValue(encrypt_notice)
  %a Encrypt action: $fish11_GetIniBoolValue(encrypt_action)
  %a No fish10 legacy: $fish11_GetIniBoolValue(no_fish10_legacy)
  %a $cr
  %a ::Variables
  %a fish_config_file: %fish_config_file
  %a FiSH_dll: %Fish11DllFile
  %a $cr
  %a ::Testing
  %a >> Writing key to config
  %a << Reading back key, you should see a key on the next line.
  %a !! FileGetKey: $iif($dll(%Fish11DllFile,FiSH11_FileGetKey,%ftarget),$v1,NotFound)
  %a << Deleting key from config
  noop $dll(%Fish11DllFile,FiSH11_FileDelKey,%ftarget)
}


; Debug: capture raw return from FiSH11_ExchangeKey and display hex/quoted output
alias fish11_debug_exchange {
  if ($1 == $null) { echo 4 -a Usage: /fish11_debug_exchange <nick> | return }
  var %nick = $1

  var %raw_exch = $dll(%Fish11DllFile, FiSH11_ExchangeKey, %nick)

  echo 4 -a *** FiSH_11 DEBUG: raw quoted return: $qt(%raw_exch)

  var %visible = $replace(%raw_exch, $chr(13) $+ $chr(10), <CRLF>, $chr(13), <CR>, $chr(10), <LF>, $chr(9), <TAB>)
  echo 4 -a *** FiSH_11 DEBUG: visible: %visible

  var %limited = $left(%raw_exch, 200)
  var %codes = $null
  var %i = 1
  while (%i <= $len(%limited)) {
    var %c = $mid(%limited, %i, 1)
    var %codes = %codes $+ $asc(%c) $+ " "
    inc %i
  }
  echo 4 -a *** FiSH_11 DEBUG: decimal codes (first 200 chars): %codes
}


; === INI FILE VIEWER ===
alias fish11_ViewIniFile {
  var %w = @iniviewer
  
  if (!$isfile(%fish_config_file)) {
    echo $color(Mode text) -at *** FiSH: config file not found: %fish_config_file
    return
  }
  
  if (!$window(%w)) {
    window -a %w -1 -1 550 500 Courier New 10
  } 
  else {
    clear %w
    window -a %w
  }
  
  titlebar %w FiSH 11 Configuration - %fish_config_file
  
  var %i = 1
  while (%i <= $lines(%fish_config_file)) {
    var %line = $read(%fish_config_file, %i)
    ; aline requires at least one parameter: keep blank INI lines visible.
    aline %w $iif(%line == $null, $chr(160), %line)
    inc %i
  }
}


; === HELPER FUNCTIONS ===
alias -l fishdebug.clip {
  clipboard
  var %i = 1
  while ($line(@fishdebug,%i)) { 
    clipboard -an $v1
    inc %i 
  }
}

alias statusmsg {
  echo 4 -s [FiSH_11] $1-
}


; === TOPIC MANAGEMENT ===

alias etopic {
  if ($window($active).type != channel) {
    echo $color(Mode text) -at *** FiSH_11: etopic can only be used in channel windows
    return
  }

  var %channelKey = $dll(%Fish11DllFile, FiSH11_FileGetKey, $active)
  if (!$fish11_isvalidkey(%channelKey)) { set %channelKey $null }

  var %hasLegacyKey = $dll(%Fish11DllFile, FiSH10_HasKey, $active)

  if (%channelKey == $null && %hasLegacyKey != 1) {
    echo $color(Mode text) -at *** FiSH_11: no encryption key found for $active, topic will be sent in plain text
  } else {
    echo $color(Mode text) -at *** FiSH_11: topic will be encrypted for $active $iif(%hasLegacyKey == 1, (FiSH 10 legacy))
  }

  /topic $active $1-

  unset %channelKey
}

alias settopic {
  if ($1 == $null || $2- == $null) {
    echo 4 -a Syntax: /settopic <#channel> <topic>
    return
  }

  var %channel = $1
  var %topic = $2-

  if (!$regex(%channel, /^[#&]/)) {
    echo $color(Error) -at *** FiSH_11 ERROR: Invalid channel name %channel (must start with # or &)
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH11_SetTopic, $+(%channel, $chr(32), %topic))

  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_11: %result
  }
  else {
    var %error_msg = $iif(%result, %result, "Unknown error - could not set topic for %channel")
    echo $color(Error) -at *** FiSH_11: error setting topic for %channel - %error_msg
  }
}

alias gettopic {
  if ($1 == $null) {
    echo 4 -a Syntax: /gettopic <#channel>
    return
  }

  var %channel = $1

  if (!$regex(%channel, /^[#&]/)) {
    echo $color(Error) -at *** FiSH_11 ERROR: Invalid channel name %channel (must start with # or &)
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH11_GetTopic, %channel)

  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_11: Topic for %channel is: %result
  }
  else {
    var %error_msg = $iif(%result, %result, "Unknown error - could not get topic for %channel")
    echo $color(Error) -at *** FiSH_11: error getting topic for %channel - %error_msg
  }
}

alias removetopic {
  if ($1 == $null) {
    echo 4 -a Syntax: /removetopic <#channel>
    return
  }

  var %channel = $1

  if (!$regex(%channel, /^[#&]/)) {
    echo $color(Error) -at *** FiSH_11 ERROR: Invalid channel name %channel (must start with # or &)
    return
  }

  var %result = $dll(%Fish11DllFile, FiSH11_RemoveTopic, %channel)

  if (%result && $left(%result, 6) != Error:) {
    echo $color(Mode text) -at *** FiSH_11: %result
  }
  else {
    var %error_msg = $iif(%result, %result, "Unknown error - could not remove topic for %channel")
    echo $color(Error) -at *** FiSH_11: error removing topic for %channel - %error_msg
  }
}


; === ENCRYPTION STATISTICS ===
alias fish11_stats {
  var %stats = $dll(%Fish11DllFile, FiSH11_GetEncryptionStats, $null)
  if (%stats) {
    echo $color(Mode text) -at *** FiSH_11 Encryption Statistics:
    echo $color(Mode text) -at %stats
  }
  else {
    echo $color(Error) -at *** FiSH_11: failed to retrieve encryption statistics
  }
}

; Short alias for statistics
alias fish_stats { fish11_stats }


; ***********************************************************************************
; === FCEP-2 (MLS over IRC Transport Profile) ===
; ***********************************************************************************

; === FCEP-2 DEVICE INITIALIZATION ===
alias fish11_fcep2_init_device {
  var %label = $iif($1-, $1-, mIRC_User)
  ; Device initialization writes to the keychain: unlock it first instead of
  ; failing with "keychain is locked".
  if ($fish11_require_masterkey != 1) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_InitDevice, %label)
  if ($left(%result, 2) == OK) {
    var %dev_id = $gettok(%result, 2, 32)
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: device initialized (id: %dev_id $+ )
    set %fcep2.device_id %dev_id
  }
  else {
    echo 4 -ts *** FiSH_11 FCEP-2 ERROR: failed to initialize device: %result
  }
}

; === FCEP-2 GROUP CREATION ===
alias -l fish11_send_fcep2_notice_lines {
  var %i = 1
  while ($gettok($2-, %i, 10) != $null) {
    .notice $1 $gettok($2-, %i, 10)
    inc %i
  }
}

alias -l fish11_send_fcep2_lines {
  var %i = 1
  while ($gettok($2-, %i, 10) != $null) {
    .msg $1 $gettok($2-, %i, 10)
    inc %i
  }
}

alias fish11_fcep2_create_group {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel to create the group in:, $iif($window($active).type == channel, $active,))
  if (%chan == $null) return
  var %extra = $2-
  var %args = $+(%chan, $iif(%extra != $null, $chr(32) $+ %extra,))
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_CreateGroup, %args)
  if ($left(%result, 13) == GROUP_CREATED) {
    var %gid = $gettok(%result, 2, 1)
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: group created for %chan (gid: %gid $+ )
    hadd -m fish11.fcep2.groups %chan %gid
    var %welcome = $gettok(%result, 3, 1)
    var %commit = $gettok(%result, 4, 1)
    if (%welcome != NONE) {
      echo $color(Mode text) -ts *** FiSH_11 FCEP-2: sending Welcome to %chan
      fish11_send_fcep2_notice_lines %chan %welcome
    }
    ; The Commit is only for pre-existing members: after a fresh group
    ; creation every invited member joins through the Welcome.
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 KEYPACKAGE GENERATION ===
alias fish11_fcep2_gen_keypackage {
  if ($fish11_require_masterkey != 1) return
  var %label = $fish11_ask($1-, Device label:, mIRC_User)
  if (%label == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_GenKeyPackage, %label)
  if ($left(%result, 10) == KEYPACKAGE) {
    var %kp = $gettok(%result, 2, 32)
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: KeyPackage generated
    return %kp
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result | return $null }
}

; === FCEP-2 ENCRYPT ===
alias fish11_fcep2_encrypt {
  if (($1 == $null) || ($2- == $null)) { echo 4 -a Syntax: /fcep2_encrypt <#channel> <message> | return }
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_EncryptMsg, $1 $2-)
  if (%result != $null && $left(%result, 5) != Error) { return %result }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result | return $null }
}

; === FCEP-2 DECRYPT ===
alias fish11_fcep2_decrypt {
  if (($1 == $null) || ($2- == $null)) { echo 4 -a Syntax: /fcep2_decrypt <#channel> <fcep2_line> | return }
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_DecryptMsg, $1 $2-)
  if (%result != $null && $left(%result, 6) != Error:) { return %result }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result | return $null }
}

; === FCEP-2 PROCESS INCOMING ===
alias fish11_fcep2_process {
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_ProcessMessage, $1 $2 $3-)
  if ($left(%result, 9) == DECRYPTED) {
    var %chan = $gettok(%result, 3, 32)
    var %plaintext = $gettok(%result, 4-, 32)
    var %mark_pos = $fish11_GetIniIntValue(mark_position 1)
    var %mark_enc = $fish11_mark_encrypted
    echo $color(Message text) -m %chan *** $gettok(%result, 2, 32) $+ : $fish11_apply_mark(%mark_pos, %mark_enc, %plaintext)
  }
  elseif ($left(%result, 6) == JOINED) {
    var %chan = $gettok(%result, 2, 32)
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: joined group for %chan
    hadd -m fish11.fcep2.groups %chan $gettok(%result, 3, 32)
  }
  elseif ($left(%result, 13) == COMMIT_APPLIED) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: commit applied, epoch= $+ $gettok(%result, 2, 61)
  }
  elseif ($left(%result, 16) == CONFLICT_DETECTED) {
    echo 4 -ts *** FiSH_11 FCEP-2 WARNING: commit conflict detected!
  }
}

; Returns $1 if provided, otherwise asks for it in an mIRC popup.
; $2 = prompt text, $3- = default value.
alias fish11_ask {
  if ($1 != $null) return $1
  var %default = $3-
  return $input($iif($2 != $null, $2, Enter a value:), eq, FiSH_11, %default)
}

; === FCEP-2 PROPOSAL ===
alias fish11_fcep2_propose {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel for the proposal:)
  if (%chan == $null) return
  var %op = $fish11_ask($2, Proposal type: ADD, REMOVE or UPDATE)
  if (%op == $null) return
  var %arg = $fish11_ask($3, Value for %op (optional):)
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_SubmitProposal, %chan %op %arg)
  if ($left(%result, 15) == PROPOSAL_CACHED) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: proposal cached (pending: $gettok(%result, 3, 32) $+ )
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 COMMIT ===
alias fish11_fcep2_commit {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel to commit:)
  if (%chan == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_SendCommit, %chan)
  if ($left(%result, 11) == COMMIT_SENT) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: commit sent, epoch= $+ $gettok(%result, 2, 61)
    var %envelopes = $gettok(%result, 3-, 32)
    if (%envelopes != $null) { fish11_send_fcep2_lines %chan %envelopes }
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 REMOVE DEVICE ===
alias fish11_fcep2_remove {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel of the device:)
  if (%chan == $null) return
  var %device = $fish11_ask($2, Device ID to remove:)
  if (%device == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_RemoveDevice, %chan %device)
  if ($left(%result, 17) == REMOVAL_COMMITTED) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: device removed, epoch= $+ $gettok(%result, 2, 61)
    var %envelopes = $gettok(%result, 3-, 32)
    if (%envelopes != $null) { fish11_send_fcep2_lines %chan %envelopes }
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 SYNC ===
alias fish11_fcep2_sync {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel to sync:)
  if (%chan == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_SyncGroup, %chan)
  if ($left(%result, 12) == SYNC_REQUEST) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: sync request generated
    var %envelope = $gettok(%result, 2-, 32)
    if (%Fish11RelayNick) {
      notice %Fish11RelayNick %envelope
      echo $color(Mode text) -ts *** FiSH_11 FCEP-2: sent sync request to %Fish11RelayNick
    }
    else {
      echo $color(Mode text) -ts *** FiSH_11 FCEP-2: %envelope
    }
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 GROUP STATE ===
alias fish11_fcep2_state {
  if ($1 == $null) { echo 4 -a Syntax: /fcep2_state <#channel> | return }
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_GetGroupState, $1)
  if ($left(%result, 5) == STATE) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2 Group State:
    echo $color(Mode text) -ts   Channel: $gettok($gettok(%result, 2, 32), 2, 61)
    echo $color(Mode text) -ts   Group ID: $gettok($gettok(%result, 3, 32), 2, 61)
    echo $color(Mode text) -ts   Epoch: $gettok($gettok(%result, 4, 32), 2, 61)
    echo $color(Mode text) -ts   In Conflict: $gettok($gettok(%result, 5, 32), 2, 61)
  }
  elseif ($left(%result, 8) == NO_GROUP) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: no group for $1
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 RESOLVE CONFLICT ===
alias fish11_fcep2_resolve {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel with the conflict:)
  if (%chan == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_ResolveConflict, %chan)
  if ($left(%result, 2) == OK) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: conflict resolved for %chan
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 SET TRUST ===
alias fish11_fcep2_trust {
  if ($fish11_require_masterkey != 1) return
  var %device = $fish11_ask($1, Device ID:)
  if (%device == $null) return
  var %level = $fish11_ask($2, Trust level: UNKNOWN, TOFU, VERIFIED, CHANGED or REVOKED, TOFU)
  if (%level == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_SetTrust, %device %level)
  if ($left(%result, 2) == OK) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: trust set to %level for %device
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 EXPORT STATE ===
alias fish11_fcep2_export {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel to export:)
  if (%chan == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_ExportState, %chan)
  if ($left(%result, 6) == EXPORT) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: state exported for %chan
    clipboard $gettok(%result, 2, 32)
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: export data copied to clipboard
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 IMPORT STATE ===
alias fish11_fcep2_import {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel to import into:)
  if (%chan == $null) return
  var %data = $fish11_ask($2-, Base64 group state to import:)
  if (%data == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_ImportState, %chan %data)
  if ($left(%result, 8) == IMPORTED) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: state imported for %chan (epoch= $+ $gettok(%result, 2, 61) $+ , members= $+ $gettok(%result, 4, 61) $+ )
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 FILL POOL ===
alias fish11_fcep2_fill_pool {
  if ($fish11_require_masterkey != 1) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_FillKeyPackagePool, $iif($1, $1, 10))
  if ($left(%result, 11) == POOL_FILLED) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: pool filled ($gettok(%result, 2, 61) generated, $gettok(%result, 4, 61) ready)
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 SET POLICY ===
alias fish11_fcep2_policy {
  if ($fish11_require_masterkey != 1) return
  var %chan = $fish11_ask($1, Channel for the policy:)
  if (%chan == $null) return
  var %policy = $fish11_ask($2, Policy: ALWAYS, REQUIRE_ALL, BEST_EFFORT or DISABLED, ALWAYS)
  if (%policy == $null) return
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_SetEncryptionPolicy, %chan %policy)
  if ($left(%result, 10) == POLICY_SET) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2: policy set to %policy for %chan
  }
  else { echo 4 -ts *** FiSH_11 FCEP-2 ERROR: %result }
}

; === FCEP-2 DIAGNOSTICS ===
alias fish11_fcep2_diag {
  var %result = $dll(%Fish11DllFile, FiSH11_FCEP2_GetDiagnostics, * $iif($1, $1, 10))
  if ($left(%result, 10) == DIAGNOSTICS) {
    echo $color(Mode text) -ts *** FiSH_11 FCEP-2 Diagnostics ($gettok(%result, 2, 32) events):
  }
  else { echo $color(Mode text) -ts *** FiSH_11 FCEP-2: no diagnostics available }
}

; === FCEP-2 HELP ===
alias fish11_fcep2_help {
  echo $color(Mode text) -ts *** FiSH_11 FCEP-2 Commands:
  echo $color(Mode text) -ts   /fcep2_create <#channel>        - Create FCEP-2 group
  echo $color(Mode text) -ts   /fcep2_genkeypackage            - Generate KeyPackage
  echo $color(Mode text) -ts   /fcep2_encrypt <#channel> <msg> - Encrypt message
  echo $color(Mode text) -ts   /fcep2_decrypt <#channel> <line> - Decrypt FCEP-2 line
  echo $color(Mode text) -ts   /fcep2_propose <#channel> <OP>  - Submit proposal
  echo $color(Mode text) -ts   /fcep2_commit <#channel>        - Send commit
  echo $color(Mode text) -ts   /fcep2_remove <#channel> <dev>  - Remove device
  echo $color(Mode text) -ts   /fcep2_sync <#channel>          - Request sync
  echo $color(Mode text) -ts   /fcep2_state <#channel>         - Show group state
  echo $color(Mode text) -ts   /fcep2_resolve <#channel>       - Resolve conflict
  echo $color(Mode text) -ts   /fcep2_trust <dev> <STATE>      - Set device trust
  echo $color(Mode text) -ts   /fcep2_export <#channel>        - Export group state
  echo $color(Mode text) -ts   /fcep2_import <#channel> <data> - Import group state
  echo $color(Mode text) -ts   /fcep2_fillpool [count]         - Fill KeyPackage pool
  echo $color(Mode text) -ts   /fcep2_policy <#channel> <POL>  - Set encryption policy
  echo $color(Mode text) -ts   /fcep2_diag [count]             - Show diagnostics
  echo $color(Mode text) -ts   /fcep2_help                     - Show this help
}

