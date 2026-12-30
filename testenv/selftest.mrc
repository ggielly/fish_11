; ============================================================
; FiSH_11 mIRC self-test harness (integration tests)
; Runs automatically at mIRC startup, logs to selftest-<role>.log
; Two roles: A (C:\src\_mirc782) and B (C:\src\_mirc782_clone)
; ============================================================

on *:START: {
  unset %selftest_started
  log on
  stlog STEP start mircexe=[ $+ $mircexe $+ ] mircdir=[ $+ $mircdir $+ ]
  .timer.fish11_connect 1 4 fish11_connect
}

alias fish11_connect {
  stlog STEP connect
  server 127.0.0.1 6667
}

on *:CONNECT: {
  stlog STEP connected me=[ $+ $me $+ ] network=[ $+ $network $+ ]
  nick $iif($pos($mircexe,clone,1),TestB,TestA)
  .timer.fish11_join 1 2 fish11_join
}

alias fish11_join {
  join #fish11test
}

on *:JOIN:#fish11test: {
  stlog STEP join nick=[ $+ $nick $+ ] me=[ $+ $me $+ ] started=[ $+ %selftest_started $+ ]
  if ($nick != $me) return
  if (%selftest_started) return
  set %selftest_started 1
  .timer.fish11_tests 1 3 fish11_selftest_run
  if ($role == B) {
    .timer.fish11_delpeer 1 8 fish11_e2e_del_peer
    .timer.fish11_rmmanual 1 32 fish11_e2e_remove_manual
    .timer.fish11_rmchan 1 40 fish11_e2e_remove_channel
    .timer.fish11_hkxdelB 1 50 fish11_e2e_hkx_del_peer
    .timer.fish11_hkxcheckB 1 85 fish11_e2e_b_hkx_check
  }
  else {
    .timer.fish11_e2e 1 16 fish11_e2e_start
    .timer.fish11_priv 1 22 fish11_e2e_a_private
    .timer.fish11_chan 1 26 fish11_e2e_a_channel
    .timer.fish11_rmmanualA 1 34 fish11_e2e_remove_manual
    .timer.fish11_rmchanA 1 42 fish11_e2e_remove_channel
    .timer.fish11_etopic 1 44 fish11_e2e_a_etopic
    .timer.fish11_f10x 1 46 fish11_e2e_a_fish10x
    .timer.fish11_hkxdelA 1 50 fish11_e2e_hkx_del_peer
    .timer.fish11_hkxstart 1 52 fish11_e2e_a_hkx
    .timer.fish11_hkxcheckA 1 85 fish11_e2e_a_hkx_check
  }
  .timer.fish11_exit 1 120 fish11_selftest_exit
  .timer.fish11_mkops 1 95 fish11_masterkey_ops
}

alias fish11_selftest_exit {
  stlog ===== EXIT $date $time =====
  exit
}

; ---------------- logging helpers ----------------

alias -l stlog {
  write $+($mircdir,selftest- $+ $role() $+ .log) $1-
}

alias -l stcheck {
  ; $1 = test name, $2 = 1/0, $3- = detail
  stlog $iif($2 == 1, PASS, FAIL) $1 :: $3-
}

alias -l role {
  return $iif($pos($mircexe,clone,1),B,A)
}

; ---------------- HKX-1 (hybrid PQ) helpers ----------------

; Extract the wire lines from a DLL result of the form
; "/notice nick :<line> | /notice nick :<line> | <status>".
alias -l hkx_lines {
  var %out, %i = 1
  while (%i <= $numtok($1-, 126)) {
    var %part = $gettok($1-, %i, 126)
    if ($left(%part, 7) == /notice) {
      var %line = $mid(%part, $calc($pos(%part, :) + 1))
      %out = $addtok(%out, %line, 126)
    }
    inc %i
  }
  return %out
}

; Feed every wire line in $2- to FiSH11_KexReceive as if it came from $1.
; Returns the wire lines produced by the DLL.
alias -l hkx_deliver {
  var %sender = $1, %in = $2-, %out, %i = 1
  while (%i <= $numtok(%in, 126)) {
    var %line = $gettok(%in, %i, 126)
    var %res = $dll(%Fish11DllFile, FiSH11_KexReceive, %sender %line)
    var %j = 1
    while (%j <= $numtok(%res, 126)) {
      var %part = $gettok(%res, %j, 126)
      if ($left(%part, 7) == /notice) {
        var %rline = $mid(%part, $calc($pos(%part, :) + 1))
        %out = $addtok(%out, %rline, 126)
      }
      inc %j
    }
    ; One $dll result is capped at 900 bytes: drain the remaining fragments.
    var %k = 0
    while (%k < 16) {
      inc %k
      var %nx = $dll(%Fish11DllFile, FiSH11_KexNext, %sender)
      if (%nx == $null) break
      %out = $addtok(%out, $mid(%nx, $calc($pos(%nx, :) + 1)), 126)
    }
    inc %i
  }
  return %out
}

; ---------------- local test suite ----------------

alias fish11_selftest_run {
  stlog ===== SELFTEST START $date $time mIRC $version =====
  stlog network=[ $+ $network $+ ] me=[ $+ $me $+ ]
  stlog dllfile=[ $+ %Fish11DllFile $+ ] config=[ $+ %fish_config_file $+ ]

  ; ---------- DLL basics ----------
  stlog SECTION basics
  var %v = $dll(%Fish11DllFile, FiSH11_GetVersion, $null)
  stcheck GetVersion $iif($len(%v) > 0,1,0) %v

  var %cp = $dll(%Fish11DllFile, FiSH11_GetConfigPath, $null)
  stcheck GetConfigPath $iif($right(%cp,11) == fish_11.ini,1,0) %cp

  var %help = $dll(%Fish11DllFile, FiSH11_Help, $null)
  stcheck Help $iif($len(%help) > 20,1,0) len=$len(%help)

  var %tc = $dll(%Fish11DllFile, FiSH11_TestCrypt, abc)
  stcheck TestCrypt $iif($pos(%tc,[TestCrypt],1) == 1,1,0) %tc

  ; ---------- INI helpers ----------
  stlog SECTION ini
  var %b = $fish11_GetIniBoolValue(process_incoming)
  stcheck IniGetBool $iif(%b == 1 || %b == 0,1,0) %b

  var %s = $fish11_GetIniValue(plain_prefix)
  stcheck IniGetString $iif(%s != $null,1,0) [ $+ %s $+ ]
  stlog INI-DBG file=[ $readini(%fish_config_file, FiSH11, plain_prefix) ] dll=[ $fish11_GetIniValue(plain_prefix) ]

  var %sd = $fish11_GetIniValue(unknown_key mydefault)
  stcheck IniGetStringDefault $iif(%sd == mydefault,1,0) %sd

  var %i = $fish11_GetIniIntValue(mark_position)
  stcheck IniGetInt $iif(%i isnum,1,0) %i

  noop $fish11_SetIniIntValue(mark_position 1)
  var %i2 = $fish11_GetIniIntValue(mark_position)
  stcheck IniSetInt $iif(%i2 == 1,1,0) %i2

  noop $fish11_SetIniValue(plain_prefix +p)
  var %s2 = $fish11_GetIniValue(plain_prefix)
  stcheck IniSetString $iif(%s2 == +p,1,0) %s2

  fish11_SetChannelIniValue #fish11test encrypt_topic 1
  var %ci = $fish11_GetChannelIniValue(#fish11test, encrypt_topic)
  stcheck ChannelIni $iif(%ci == 1,1,0) %ci

  ; ---------- key management ----------
  stlog SECTION keys
  var %k1 = $str(A,43) $+ =
  fish11_setkey TestPeer %k1
  var %got = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestPeer)
  stcheck SetKeyBase64 $iif(%got === %k1,1,0) got=[ $+ %got $+ ]

  fish11_setkey TestPeer2 correct horse battery staple
  var %got2 = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestPeer2)
  stcheck SetKeyPassphrase $iif($len(%got2) == 44,1,0) got=[ $+ %got2 $+ ]

  fish11_setkey_utf8 TestPeer3 clé-utf8-passphrase
  var %got3 = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestPeer3)
  stcheck SetKeyUtf8 $iif($len(%got3) == 44,1,0) got=[ $+ %got3 $+ ]

  var %fp = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, TestPeer)
  stcheck Fingerprint $iif($left(%fp,6) != Error:,1,0) %fp

  var %ttl = $dll(%Fish11DllFile, FiSH11_GetKeyTTL, TestPeer)
  stcheck KeyTTLManual $iif(%ttl == NO_TTL,1,0) %ttl

  var %item = $dll(%Fish11DllFile, FiSH11_FileListKeysItem, 0)
  stcheck ListKeysItem0 $iif(%item != $null,1,0) %item

  var %end = $dll(%Fish11DllFile, FiSH11_FileListKeysItem, 999)
  stcheck ListKeysEnd $iif(%end == === End of keys list ===,1,0) %end

  ; ---------- private encryption roundtrip ----------
  stlog SECTION encrypt
  var %enc = $fish11_encrypt(TestPeer, hello world)
  stcheck EncryptPrivate $iif($left(%enc,5) == +FiSH,1,0) %enc

  var %dec = $fish11_decrypt(TestPeer, %enc)
  stcheck DecryptPrivate $iif(%dec == hello world,1,0) %dec

  var %enc2 = $fish11_encrypt(TestPeer, second message with spaces)
  var %dec2 = $fish11_decrypt(TestPeer, %enc2)
  stcheck DecryptPrivate2 $iif(%dec2 == second message with spaces,1,0) %dec2

  ; ---------- channel manual key ----------
  stlog SECTION channel
  var %ck = $str(C,42) $+ A $+ =
  fish11_setkey_manual #fish11test %ck
  var %hmk = $dll(%Fish11DllFile, FiSH11_HasManualChannelKey, #fish11test)
  stcheck HasManualChannelKey $iif(%hmk == 1,1,0) %hmk

  var %cenc = $fish11_encrypt(#fish11test, chan hello)
  var %cdec = $fish11_decrypt(#fish11test, %cenc)
  stcheck ChannelRoundtrip $iif(%cdec == chan hello,1,0) enc=[ $+ %cenc $+ ] dec=[ $+ %cdec $+ ]

  ; legacy channel key reuse
  fish10_usechankey TestPeer5 #fish11test
  var %l5 = $dll(%Fish11DllFile, FiSH10_GetKey, TestPeer5)
  stcheck Fish10UseChanKey $iif(%l5 != $null && $left(%l5,6) != Error:,1,0) %l5
  fish10_delkey TestPeer5

  ; manual decryption alias
  var %menc = $fish11_encrypt(TestPeer, manual decrypt test)
  fish11_decrypt_msg TestPeer %menc

  ; ---------- hybrid PQ key exchange (X25519 + ML-KEM-768) ----------
  stlog SECTION hybrid
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, PQBob)
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, PQAlice)

  ; Probe as the local client, then play both peers in-process.
  ; The DLL result is kept in a variable: a literal "|" in an alias argument
  ; would be parsed as a command separator by mIRC.
  var %hkraw = $dll(%Fish11DllFile, FiSH11_HybridInit, PQBob)
  var %hkprobe = $hkx_lines(%hkraw)
  stcheck HybridProbe $iif($left(%hkprobe,11) == FiSH11-KEX1,1,0) len=[ $+ $len(%hkprobe) $+ ]

  var %hkaccept = $hkx_deliver(PQAlice, %hkprobe)
  stcheck HybridAccept $iif($left(%hkaccept,11) == FiSH11-KEX1,1,0) len=[ $+ $len(%hkaccept) $+ ]

  var %hkinit = $hkx_deliver(PQBob, %hkaccept)
  stcheck HybridInit $iif($numtok(%hkinit,126) >= 5,1,0) frags=[ $+ $numtok(%hkinit,126) $+ ]

  var %hkresp = $hkx_deliver(PQAlice, %hkinit)
  stcheck HybridResponse $iif($numtok(%hkresp,126) >= 5,1,0) frags=[ $+ $numtok(%hkresp,126) $+ ]

  noop $hkx_deliver(PQBob, %hkresp)
  var %hkfp1 = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, PQAlice)
  var %hkfp2 = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, PQBob)
  var %hkd1 = $strip($gettok(%hkfp1, 2-, 58))
  var %hkd2 = $strip($gettok(%hkfp2, 2-, 58))
  stcheck HybridKeysEqual $iif(%hkd1 != $null && %hkd1 === %hkd2,1,0) a=[ $+ %hkd1 $+ ] b=[ $+ %hkd2 $+ ]

  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, PQBob)
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, PQAlice)

  ; ---------- topics ----------
  stlog SECTION topics
  settopic #fish11test Hello topic from test
  var %t = $dll(%Fish11DllFile, FiSH11_GetTopic, #fish11test)
  stcheck SetGetTopic $iif(%t == Hello topic from test,1,0) %t

  removetopic #fish11test
  var %t2 = $dll(%Fish11DllFile, FiSH11_GetTopic, #fish11test)
  stcheck RemoveTopic $iif($left(%t2,8) == No topic,1,0) %t2

  ; ---------- extra aliases ----------
  stlog SECTION extra
  fish11_showkey TestPeer
  stcheck ShowKeyWindow $iif($window(@FiSH-Key) != $null,1,0) window=@FiSH-Key
  fish11_showfingerprint TestPeer
  fish11_prefix +p2
  stcheck PrefixSet $iif($fish11_GetIniValue(plain_prefix) == +p2,1,0) plain_prefix=$fish11_GetIniValue(plain_prefix)
  fish11_prefix +p
  fish11_usechankey TestPeer4 #fish11test
  var %ck4 = $dll(%Fish11DllFile, FiSH11_FileGetKey, #fish11test)
  var %k4 = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestPeer4)
  stcheck UseChanKey $iif(%k4 === %ck4,1,0) chan=[ $+ %ck4 $+ ] peer=[ $+ %k4 $+ ]
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, TestPeer4)
  fish11_debug
  stcheck DebugWindow $iif($window(@fishdebug) != $null,1,0) window=@fishdebug
  fish11_debug_exchange TestB
  statusmsg hello

  ; fingerprint helper intermediate values
  var %fpraw = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, TestPeer)
  var %fponly = $strip($gettok(%fpraw, 2-, 58))
  stlog FP raw=[ $+ %fpraw $+ ] only=[ $+ %fponly $+ ] numtok=[ $+ $numtok(%fponly,32) $+ ]

  ; removekey alias
  fish11_removekey TestPeer2
  var %rm2 = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestPeer2)
  stcheck RemoveKeyAlias $iif($left(%rm2,6) == Error:,1,0) %rm2

  ; list keys alias (exercises the item loop)
  fish11_file_list_keys

  ; status indicator on the active channel window
  window -a #fish11test
  fish11_UpdateStatusIndicator
  stcheck StatusIndicator $iif($window(@FiSH_Status) != $null,1,0) window=@FiSH_Status
  stcheck LockIndicator $iif($window(@FiSH-Locked) != $null || $window(@FiSH-Unlocked) != $null,1,0) locked=[ $+ $window(@FiSH-Locked).sbtext $+ ] icon= $+ $window(@FiSH-Locked).icon open=[ $+ $window(@FiSH-Unlocked).sbtext $+ ] title=[ $+ $window(@FiSH-Locked).fulltitle $+ ]
  stcheck MainTitleBar $iif($pos($titlebar, FiSH_11: #fish11test, 1) > 0,1,0) title=[ $+ $titlebar $+ ]

  ; INI viewer window
  fish11_ViewIniFile
  stcheck IniViewer $iif($window(@iniviewer) != $null,1,0) window=@iniviewer

  ; backup stub and injection version
  fish11_ScheduleBackup
  fish11_injection_version

  ; key generation shortcut (fresh nick with a key, no overwrite prompt)
  fish_genkey11 TestPeer6 $str(A,43) $+ =
  var %g6 = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestPeer6)
  stcheck GenKeyShortcut $iif($len(%g6) == 44,1,0) len=[ $+ $len(%g6) $+ ]
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, TestPeer6)

  ; timeouts clean up the in-progress hash entries
  hadd fish11.dh TimeoutTest 1
  fish11_timeout_keyexchange TimeoutTest
  stcheck TimeoutFish11 $iif($hget(fish11.dh, TimeoutTest) == $null,1,0) hash=$hget(fish11.dh, TimeoutTest)
  hadd fish10.dh TimeoutTest 1
  fish10_timeout_keyexchange TimeoutTest
  stcheck TimeoutFish10 $iif($hget(fish10.dh, TimeoutTest) == $null,1,0) hash=$hget(fish10.dh, TimeoutTest)

  ; legacy topics
  fish10_settopic #fish11test legacy topic test
  var %lt = $dll(%Fish11DllFile, FiSH10_GetTopic, #fish11test)
  stcheck Fish10Topic $iif(%lt == legacy topic test,1,0) [ $+ %lt $+ ]
  fish10_removetopic #fish11test
  fish10_showkey #fish11test

  ; key TTL alias + stats wrappers
  fish11_keyttl TestPeer
  fkeyttl TestPeer
  fish_stats
  fdec TestPeer %menc

  ; ---------- master key ----------
  stlog SECTION masterkey
  var %mk = $dll(%Fish11DllFile, FiSH11_MasterKeyIsUnlocked, $null)
  stcheck MasterKeyIsUnlocked $iif(%mk == 0 || %mk == 1,1,0) %mk

  var %mks = $dll(%Fish11DllFile, FiSH11_MasterKeyStatus, $null)
  stcheck MasterKeyStatus $iif(%mks != $null,1,0) %mks

  fish11_lock
  var %mk2 = $dll(%Fish11DllFile, FiSH11_MasterKeyIsUnlocked, $null)
  stcheck MasterKeyLocked $iif(%mk2 == 0,1,0) %mk2

  stcheck PasswordPolicyShort $iif($fish11_check_password(short) != $null,1,0)
  stcheck PasswordPolicyClasses $iif($fish11_check_password(abcdefghijkl) != $null,1,0)
  stcheck PasswordPolicyOk $iif($fish11_check_password(Abcdefgh1234) == $null,1,0)
  stcheck ManualKeyShort $iif($fish11_check_manual_key(short) == $null,1,0)
  stcheck ManualKeyNormalizeShort $iif($len($fish11_normalize_manual_key(short)) == 44,1,0) [ $+ $fish11_normalize_manual_key(short) $+ ]
  stcheck ManualKeyNormalizePad $iif($len($fish11_normalize_manual_key($str(A,43))) == 44,1,0)
  stcheck ManualKeyBase64 $iif($fish11_check_manual_key($str(A,43) $+ =) == $null,1,0)
  stcheck ManualKeyPassphrase $iif($fish11_check_manual_key(123456789012) == $null,1,0)
  stcheck MarkSuffix $iif($qt($fish11_apply_mark(1, X, msg)) == $qt(msg X),1,0)
  stcheck MarkPrefix $iif($qt($fish11_apply_mark(2, X, msg)) == $qt(Xmsg),1,0)
  stcheck MarkNone $iif($qt($fish11_apply_mark(0, X, msg)) == $qt(msg),1,0)
  stcheck MarkUpgraded $iif($remove($fish11_GetIniValue(mark_encrypted), $chr(32)) != 12 $+ $chr(36) $+ chr $+ $chr(40) $+ 183 $+ $chr(41),1,0) mark=[ $+ $fish11_GetIniValue(mark_encrypted) $+ ] pos= $+ $fish11_GetIniIntValue(mark_position 1)
  stcheck AskWithArg $iif($fish11_ask(hello, Prompt:) == hello,1,0)
  stcheck MenuModeSimple $iif(%Fish11MenuMode == simple,1,0) %Fish11MenuMode
  fish11_set_menu_mode expert
  stcheck MenuModeExpert $iif(%Fish11MenuMode == expert,1,0) %Fish11MenuMode
  fish11_set_menu_mode simple
  stcheck KeystorePath $iif($pos($fish11_keystore_path, fish_11_keystore.ini, 1) > 0,1,0) path=[ $+ $fish11_keystore_path $+ ]

  ; ---------- key exchange (needs a connection) ----------
  stlog SECTION exchange
  var %pub = $dll(%Fish11DllFile, FiSH11_ExchangeKey, TestSelf)
  stcheck ExchangeKey $iif($regex(%pub,/^X25519_INIT:[A-Za-z0-9+\/=]+$/),1,0) %pub

  var %bad = $dll(%Fish11DllFile, FiSH11_ProcessPublicKey, TestSelf X25519_INIT:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=)
  stcheck ProcessLowOrderKey $iif($left(%bad,6) == Error:,1,0) %bad

  var %procS = $dll(%Fish11DllFile, FiSH11_ProcessPublicKey, TestSelf %pub)
  stcheck ProcessSelfKey $iif(%procS == 1,1,0) %procS
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, TestSelf)

  ; ---------- fish10 legacy ----------
  stlog SECTION fish10
  fish10_setkey TestPeer 0123456789abcdef0123456789abcdef
  var %lkey = $dll(%Fish11DllFile, FiSH10_GetKey, TestPeer)
  stcheck Fish10SetGetKey $iif(%lkey != $null && $left(%lkey,6) != Error:,1,0) %lkey

  var %lenc = $dll(%Fish11DllFile, FiSH10_EncryptMsg, TestPeer legacy hello)
  stcheck Fish10Encrypt $iif($left(%lenc,3) == +OK,1,0) %lenc

  var %ldec = $dll(%Fish11DllFile, FiSH10_DecryptMsg, TestPeer %lenc)
  stcheck Fish10Decrypt $iif(%ldec == legacy hello,1,0) %ldec

  fish10_delkey TestPeer
  var %lkey2 = $dll(%Fish11DllFile, FiSH10_GetKey, TestPeer)
  stcheck Fish10DelKey $iif($left(%lkey2,6) == Error:,1,0) %lkey2

  ; ---------- stats / version / help aliases ----------
  stlog SECTION aliases
  fish11_stats
  fish11_version
  fish11_help

  stlog ===== SELFTEST END $date $time =====
}

; Master key operations are destructive for the keystore: run them after the
; end-to-end tests (timer at 95s) instead of in the middle of the suite.
alias fish11_masterkey_ops {
  stlog SECTION masterkey-ops
  var %mi = $dll(%Fish11DllFile, FiSH11_MasterKeyInit, Zq7mVp2Lr9Wt4xKd8Hs3)
  stcheck MasterKeyInit $iif(%mi == 1,1,0) %mi
  var %mu = $dll(%Fish11DllFile, FiSH11_MasterKeyUnlock, Zq7mVp2Lr9Wt4xKd8Hs3)
  stcheck MasterKeyUnlock $iif(%mu == 1,1,0) %mu
  var %mw = $dll(%Fish11DllFile, FiSH11_MasterKeyUnlock, Xw9Qm2Lp7Rt5Vk1Zd6Nf)
  stcheck MasterKeyWrongPw $iif($left(%mw,6) == Error:,1,0) %mw
  fish11_lock
}

; ============================================================
; Two-client end-to-end test
; ============================================================

alias fish11_e2e_start {
  stlog E2E start role=[ $+ $role $+ ]
  noop $dll(%Fish11DllFile, FiSH11_FileDelKey, TestB)
  var %tok = $dll(%Fish11DllFile, FiSH11_ExchangeKey, TestB)
  stlog E2E-A-key-format=[ $+ $gettok(%tok, 1, 58) $+ ]
  stcheck E2E-A-key-format $iif($gettok(%tok, 1, 58) isin X25519_INIT X25519_ES, 1, 0) [ $+ %tok $+ ]
  fish11_X25519_INIT TestB
}

alias fish11_e2e_del_peer {
  var %d = $dll(%Fish11DllFile, FiSH11_FileDelKey, TestA)
  stlog E2E-B-del-peer=[ $+ %d $+ ]
}

alias fish11_e2e_a_private {
  var %k = $dll(%Fish11DllFile, FiSH11_FileGetKey, TestB)
  stcheck E2E-A-key $iif($len(%k) == 44,1,0) len=[ $+ $len(%k) $+ ]
  var %enc = $fish11_encrypt(TestB, private from A)
  stlog E2E-A-private-send=[ $+ %enc $+ ]
  msg TestB %enc
}

alias fish11_e2e_a_channel {
  var %ck = $str(C,42) $+ A $+ =
  fish11_setkey_manual #fish11test %ck
  var %ce = $fish11_encrypt(#fish11test, channel from A)
  stlog E2E-A-channel-send=[ $+ %ce $+ ]
  msg #fish11test %ce
}

alias fish11_e2e_remove_manual {
  var %rm = $dll(%Fish11DllFile, FiSH11_RemoveManualChannelKey, #fish11test)
  stlog E2E-remove-manual role=[ $+ $role $+ ] result=[ $+ %rm $+ ]
}

alias fish11_e2e_a_ttl {
  var %ttl = $dll(%Fish11DllFile, FiSH11_GetKeyTTL, TestB)
  stcheck E2E-A-ttl $iif(%ttl isnum || %ttl == EXPIRED,1,0) ttl=[ $+ %ttl $+ ]
}

alias fish11_e2e_remove_channel {
  fish11_remove_channel_key #fish11test
}

alias fish11_e2e_a_etopic {
  window -a #fish11test
  etopic e2e topic text
}

alias fish11_e2e_a_fish10x {
  fish10_keyx TestB
}

; --- hybrid PQ key exchange over the real IRC link ---
alias fish11_e2e_hkx_del_peer {
  var %peer = $iif($role == A, TestB, TestA)
  var %d = $dll(%Fish11DllFile, FiSH11_FileDelKey, %peer)
  stlog E2E-hkx-del-peer role=[ $+ $role $+ ] peer=[ $+ %peer $+ ] result=[ $+ %d $+ ]
}

alias fish11_e2e_a_hkx {
  stlog E2E-A-hkx-start
  ; Exercise the production path: probe, then fragment drain on timers.
  fish11_keyx TestB
}

alias fish11_e2e_a_hkx_check {
  var %fp = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, TestB)
  stcheck E2E-A-hkx-fp $iif($left(%fp,6) != Error:,1,0) fp=[ $+ %fp $+ ]
}

alias fish11_e2e_b_hkx_check {
  var %fp = $dll(%Fish11DllFile, FiSH11_GetKeyFingerprint, TestA)
  stcheck E2E-B-hkx-fp $iif($left(%fp,6) != Error:,1,0) fp=[ $+ %fp $+ ]
}

alias fish11_e2e_a_fish10send {
  var %e = $dll(%Fish11DllFile, FiSH10_EncryptMsg, TestB legacy e2e hello)
  stlog E2E-A-fish10-send=[ $+ %e $+ ]
  msg TestB %e
}

; --- notices (key exchange traffic) ---
on ^*:NOTICE:*:?: {
  stlog NOTICE from=[ $+ $nick $+ ] msg=[ $+ $1- $+ ]
  if ($role == A && $nick == TestB && $1 == DH1080_FINISH) {
    .timer.fish11_f10send 1 2 fish11_e2e_a_fish10send
  }
}

; --- private messages ---
on ^*:TEXT:*:?: {
  if ($nick == $me) return
  if ($left($1-, 3) == +OK) {
    if ($role == B) {
      var %ld = $dll(%Fish11DllFile, FiSH10_DecryptMsg, $nick $1-)
      stcheck E2E-B-fish10 $iif(%ld == legacy e2e hello,1,0) dec=[ $+ %ld $+ ]
    }
    return
  }
  if ($role == B && $nick == TestA) {
    stlog E2E-B-private-raw=[ $+ $1- $+ ]
    var %dec = $dll(%Fish11DllFile, FiSH11_DecryptMsg, $nick $1-)
    stcheck E2E-B-private $iif(%dec == private from A,1,0) dec=[ $+ %dec $+ ]
    if (%dec == private from A) {
      var %ack = $fish11_encrypt(TestA, ack from B)
      msg TestA %ack
    }
  }
  if ($role == A && $nick == TestB) {
    stlog E2E-A-ack-raw=[ $+ $1- $+ ]
    var %dec = $dll(%Fish11DllFile, FiSH11_DecryptMsg, $nick $1-)
    stcheck E2E-A-ack $iif(%dec == ack from B,1,0) dec=[ $+ %dec $+ ]
  }
}

; --- channel messages ---
on ^*:TEXT:*:#fish11test: {
  if ($nick == $me) return
  if ($role == B && $nick == TestA) {
    stlog E2E-B-channel-raw=[ $+ $1- $+ ]
    var %dec = $dll(%Fish11DllFile, FiSH11_DecryptMsg, $chan $1-)
    stcheck E2E-B-channel $iif(%dec == channel from A,1,0) dec=[ $+ %dec $+ ]
  }
}
