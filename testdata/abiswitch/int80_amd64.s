#include "textflag.h"

// func int80getpid() int32 — __NR_getpid on the i386 ABI is 20.
TEXT ·int80getpid(SB),NOSPLIT,$0-4
	MOVL	$20, AX
	INT	$0x80
	MOVL	AX, ret+0(FP)
	RET

// func x32getpid() int32 — __NR_getpid on x86_64 is 39; x32 sets bit 30 (0x40000000).
TEXT ·x32getpid(SB),NOSPLIT,$0-4
	MOVL	$0x40000027, AX
	SYSCALL
	MOVL	AX, ret+0(FP)
	RET
