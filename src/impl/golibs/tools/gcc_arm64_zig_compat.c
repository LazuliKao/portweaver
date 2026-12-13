// Generated from gcc_arm64.S. cgo compiles .S files through the C
// preprocessor, which crashes zig 0.17.x on Windows for aarch64 targets.
// File-scope inline assembly avoids that path and produces identical code.
#if defined(__APPLE__)
#define CSYM(x) "_" x
#else
#define CSYM(x) x
#endif

__asm__(
    ".align\t2" "\n"
    ".globl " CSYM("crosscall1") "\n"
    CSYM("crosscall1") ":" "\n"
    "\t.cfi_startproc" "\n"
    "\tstp x29, x30, [sp, #-96]!" "\n"
    "\t.cfi_def_cfa_offset 96" "\n"
    "\t.cfi_offset 29, -96" "\n"
    "\t.cfi_offset 30, -88" "\n"
    "\tmov x29, sp" "\n"
    "\t.cfi_def_cfa_register 29" "\n"
    "\tstp x19, x20, [sp, #80]" "\n"
    "\t.cfi_offset 19, -16" "\n"
    "\t.cfi_offset 20, -8" "\n"
    "\tstp x21, x22, [sp, #64]" "\n"
    "\t.cfi_offset 21, -32" "\n"
    "\t.cfi_offset 22, -24" "\n"
    "\tstp x23, x24, [sp, #48]" "\n"
    "\t.cfi_offset 23, -48" "\n"
    "\t.cfi_offset 24, -40" "\n"
    "\tstp x25, x26, [sp, #32]" "\n"
    "\t.cfi_offset 25, -64" "\n"
    "\t.cfi_offset 26, -56" "\n"
    "\tstp x27, x28, [sp, #16]" "\n"
    "\t.cfi_offset 27, -80" "\n"
    "\t.cfi_offset 28, -72" "\n"
    "\tmov x19, x0" "\n"
    "\tmov x20, x1" "\n"
    "\tmov x0, x2" "\n"
    "\tblr x20" "\n"
    "\tblr x19" "\n"
    "\tldp x27, x28, [sp, #16]" "\n"
    "\t.cfi_restore 27" "\n"
    "\t.cfi_restore 28" "\n"
    "\tldp x25, x26, [sp, #32]" "\n"
    "\t.cfi_restore 25" "\n"
    "\t.cfi_restore 26" "\n"
    "\tldp x23, x24, [sp, #48]" "\n"
    "\t.cfi_restore 23" "\n"
    "\t.cfi_restore 24" "\n"
    "\tldp x21, x22, [sp, #64]" "\n"
    "\t.cfi_restore 21" "\n"
    "\t.cfi_restore 22" "\n"
    "\tldp x19, x20, [sp, #80]" "\n"
    "\t.cfi_restore 19" "\n"
    "\t.cfi_restore 20" "\n"
    "\tldp x29, x30, [sp], #96" "\n"
    "\t.cfi_restore 29" "\n"
    "\t.cfi_restore 30" "\n"
    "\t.cfi_def_cfa 31, 0" "\n"
    "\tret" "\n"
    "\t.cfi_endproc" "\n"
);

#if defined(__ELF__)
__asm__(
    ".section .note.GNU-stack,\"\",%progbits" "\n"
);
#endif
