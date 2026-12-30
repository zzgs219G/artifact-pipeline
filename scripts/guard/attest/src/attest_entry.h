#ifndef NC_ATTEST_ENTRY_H
#define NC_ATTEST_ENTRY_H

#ifdef __cplusplus
extern "C" {
#endif

/* 执行一次 Key Attestation 校验：OK / NA / TAMPER / ERR（见 attest_verify.h） */
int nc_attest_run_once(void);

#ifdef __cplusplus
}
#endif

#endif
