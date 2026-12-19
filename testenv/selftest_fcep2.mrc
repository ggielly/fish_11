; ============================================================
; FiSH_11 FCEP-2 mIRC integration test
; Client A : C:\src\_mirc782      Client B : C:\src\_mirc782_clone
; ============================================================

on *:START: {
  unset %selftest_started
  unset %e2e.kp
  log on
  stlog STEP start mircexe=[ $+ $mircexe $+ ]
  .timer.fish11_connect 1 4 fish11_connect
}

alias fish11_connect {
  stlog STEP connect
  server 127.0.0.1 6667
}

on *:CONNECT: {
  nick $iif($pos($mircexe,clone,1),TestB,TestA)
  .timer.fish11_join 1 2 fish11_join
}

alias fish11_join {
  join #fcep2e2e
}

on *:JOIN:#fcep2e2e: {
  if ($nick != $me) return
  if (%selftest_started) return
  set %selftest_started 1
  .timer.fish11_tests 1 3 fish11_selftest_run
  if ($role == A) {
    .timer.e2e_create 1 24 fish11_e2e_a_create
    .timer.e2e_app 1 34 fish11_e2e_a_appmsg
  }
  else {
    .timer.e2e_kp 1 12 fish11_e2e_b_sendkp
  }
  .timer.fish11_exit 1 80 fish11_selftest_exit
}

alias fish11_selftest_exit {
  stlog ===== EXIT $date $time =====
  exit
}

; ---------------- helpers ----------------

alias -l stlog {
  write $+($mircdir,selftest- $+ $role() $+ .log) $1-
}

alias -l stcheck {
  stlog $iif($2 == 1, PASS, FAIL) $1 :: $3-
}

alias -l role {
  return $iif($pos($mircexe,clone,1),B,A)
}

; ---------------- local tests ----------------

alias fish11_selftest_run {
  stlog ===== SELFTEST START $date $time mIRC $version =====

  ; Master key: FCEP-2 storage is rooted in it.
  var %mu = $dll(%Fish11DllFile, FiSH11_MasterKeyUnlock, Zq7mVp2Lr9Wt4xKd8Hs3)
  if (%mu != 1) {
    var %mi = $dll(%Fish11DllFile, FiSH11_MasterKeyInit, Zq7mVp2Lr9Wt4xKd8Hs3)
    stcheck MasterKeyInit $iif(%mi == 1,1,0) %mi
    var %mu = $dll(%Fish11DllFile, FiSH11_MasterKeyUnlock, Zq7mVp2Lr9Wt4xKd8Hs3)
  }
  stcheck MasterKeyUnlock $iif(%mu == 1,1,0) %mu
  var %un = $dll(%Fish11DllFile, FiSH11_MasterKeyIsUnlocked, $null)
  var %stat = $dll(%Fish11DllFile, FiSH11_MasterKeyStatus, $null)
  stlog AFTER-UNLOCK isunlocked=[ $+ %un $+ ] status=[ $+ %stat $+ ]

  stlog SECTION fcep2
  var %dev = $dll(%Fish11DllFile, FiSH11_FCEP2_InitDevice, mIRC_User)
  stcheck FCEP2-InitDevice $iif($left(%dev,2) == OK,1,0) %dev

  var %kp = $dll(%Fish11DllFile, FiSH11_FCEP2_GenKeyPackage, mIRC_User)
  stcheck FCEP2-GenKP $iif($left(%kp,10) == KEYPACKAGE,1,0) type=[ $+ $gettok(%kp,1,32) $+ ]

  var %pool = $dll(%Fish11DllFile, FiSH11_FCEP2_FillKeyPackagePool, 3)
  stcheck FCEP2-Pool $iif($left(%pool,11) == POOL_FILLED,1,0) %pool

  var %req = $dll(%Fish11DllFile, FiSH11_FCEP2_RequestKeyPackage, #fcep2test ALL)
  stcheck FCEP2-RequestKP $iif($left(%req,19) == KEYPACKAGE_RESPONSE,1,0) len=[ $+ $len(%req) $+ ]

  var %cg = $dll(%Fish11DllFile, FiSH11_FCEP2_CreateGroup, #fcep2test)
  stcheck FCEP2-CreateGroup $iif($left(%cg,13) == GROUP_CREATED,1,0) head=[ $+ $gettok(%cg,1-3,32) $+ ]

  var %enc = $dll(%Fish11DllFile, FiSH11_FCEP2_EncryptMsg, #fcep2test hello mls)
  stcheck FCEP2-Encrypt $iif($left(%enc,6) == +FCEP2,1,0) head=[ $+ $left(%enc,40) $+ ]

  var %dec = $dll(%Fish11DllFile, FiSH11_FCEP2_DecryptMsg, #fcep2test %enc)
  stcheck FCEP2-DecryptOwnRejected $iif($left(%dec,6) == Error:,1,0) head=[ $+ $left(%dec,60) $+ ]

  var %pm = $dll(%Fish11DllFile, FiSH11_FCEP2_ProcessMessage, TestA #fcep2test +FCEP2 X AAAAAAAAAAAAAAAAAAAAAA AAA)
  stcheck FCEP2-ProcessMsg $iif(%pm != $null,1,0) head=[ $+ $left(%pm,60) $+ ]

  var %st = $dll(%Fish11DllFile, FiSH11_FCEP2_GetGroupState, #fcep2test)
  stcheck FCEP2-State $iif($left(%st,5) == STATE,1,0) %st

  var %pol = $dll(%Fish11DllFile, FiSH11_FCEP2_SetEncryptionPolicy, #fcep2test ALWAYS)
  stcheck FCEP2-Policy $iif($left(%pol,10) == POLICY_SET,1,0) %pol

  var %diag = $dll(%Fish11DllFile, FiSH11_FCEP2_GetDiagnostics, #fcep2test 5)
  stcheck FCEP2-Diag $iif($left(%diag,11) == DIAGNOSTICS,1,0) head=[ $+ $left(%diag,60) $+ ]

  var %exp = $dll(%Fish11DllFile, FiSH11_FCEP2_ExportState, #fcep2test)
  stcheck FCEP2-Export $iif($left(%exp,6) == EXPORT,1,0) len=[ $+ $len(%exp) $+ ]

  var %imp = $dll(%Fish11DllFile, FiSH11_FCEP2_ImportState, #fcep2test $gettok(%exp,2,32))
  stcheck FCEP2-Import $iif($left(%imp,8) == IMPORTED,1,0) %imp

  var %sy = $dll(%Fish11DllFile, FiSH11_FCEP2_SyncGroup, #fcep2test)
  stcheck FCEP2-Sync $iif($left(%sy,12) == SYNC_REQUEST,1,0) head=[ $+ $left(%sy,50) $+ ]

  var %sub = $dll(%Fish11DllFile, FiSH11_FCEP2_SubmitProposal, #fcep2test UPDATE x)
  stcheck FCEP2-Propose $iif($left(%sub,15) == PROPOSAL_CACHED,1,0) %sub

  var %com = $dll(%Fish11DllFile, FiSH11_FCEP2_SendCommit, #fcep2test)
  stcheck FCEP2-Commit $iif($left(%com,11) == COMMIT_SENT,1,0) head=[ $+ $gettok(%com,1-2,32) $+ ]

  var %tr = $dll(%Fish11DllFile, FiSH11_FCEP2_SetTrust, 00000000000000000000000000000000 VERIFIED)
  stcheck FCEP2-Trust $iif($left(%tr,2) == OK,1,0) %tr

  stlog ===== SELFTEST END $date $time =====
}

; ---------------- two-client MLS e2e ----------------

alias fish11_e2e_b_sendkp {
  var %kp = $dll(%Fish11DllFile, FiSH11_FCEP2_GenKeyPackage, mIRC_User)
  if ($left(%kp,10) != KEYPACKAGE) {
    stlog E2E-B-kp-error=[ $+ %kp $+ ]
    return
  }
  var %kpb = $gettok(%kp, 2, 32)
  stlog E2E-B-sending-kp len=[ $+ $len(%kpb) $+ ]
  notice #fcep2e2e FISHKP %kpb
}

alias fish11_e2e_a_create {
  if (%e2e.kp == $null) {
    stlog E2E-A-wait-kp
    .timer.e2e_create_retry 1 3 fish11_e2e_a_create
    return
  }
  var %cg = $dll(%Fish11DllFile, FiSH11_FCEP2_CreateGroup, #fcep2e2e %e2e.kp)
  stcheck E2E-A-create $iif($left(%cg,13) == GROUP_CREATED,1,0) head=[ $+ $left(%cg,60) $+ ]
  if ($left(%cg,13) != GROUP_CREATED) return
  var %w = $gettok(%cg, 3, 1)
  var %c = $gettok(%cg, 4, 1)
  if (%w != NONE) {
    var %i = 1
    while ($gettok(%w, %i, 10) != $null) {
      notice #fcep2e2e $gettok(%w, %i, 10)
      inc %i
    }
  }
  ; The Commit is only for pre-existing members; at creation everyone joins
  ; through the Welcome, so it is not sent.
}

alias fish11_e2e_a_appmsg {
  var %m = $dll(%Fish11DllFile, FiSH11_FCEP2_EncryptMsg, #fcep2e2e hello e2e mls)
  stlog E2E-A-appmsg=[ $+ $left(%m,50) $+ ]
  if ($left(%m,6) == +FCEP2) msg #fcep2e2e %m
}

; ---------------- events ----------------

on ^*:NOTICE:*:#:{
  if ($1 == FISHKP) {
    set %e2e.kp $2
    stlog E2E-got-kp from=[ $+ $nick $+ ] len=[ $+ $len($2) $+ ]
  }
}

on ^*:TEXT:*:#:{
  if ($left($1-,7) == +FCEP2 ) return
}
