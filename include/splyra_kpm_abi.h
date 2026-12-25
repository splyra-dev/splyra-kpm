#ifndef SPLYRA_KPM_ABI_H
#define SPLYRA_KPM_ABI_H

/* MIT-licensed frozen userspace <-> KPM wire contract. */
#include <stdint.h>

#define SPLYRA_KPM_ABI_VER 1U
#define SPLYRA_KPM_VER "0.10.0"

#define SPLYRA_PRCTL_MAGIC         0x53504C59UL
#define SPLYRA_CMD_PING            1UL
#define SPLYRA_CMD_HIDE_ADD        2UL
#define SPLYRA_CMD_HIDE_DEL        3UL
#define SPLYRA_CMD_CLEAR           4UL
#define SPLYRA_CMD_LIST            5UL
#define SPLYRA_CMD_REDIRECT_ADD    6UL
#define SPLYRA_CMD_REDIRECT_DEL    7UL
#define SPLYRA_CMD_MAPS_ADD        8UL
#define SPLYRA_CMD_MAPS_DEL        9UL
#define SPLYRA_CMD_POLICY_SET      10UL
#define SPLYRA_CMD_POLICY_GET      11UL
#define SPLYRA_CMD_SC_RULE_ADD     12UL
#define SPLYRA_CMD_SC_RULE_DEL     13UL
#define SPLYRA_CMD_POLL_EVENTS     14UL
#define SPLYRA_CMD_RING_STATS      15UL
#define SPLYRA_CMD_MEM_READ        16UL
#define SPLYRA_CMD_MEM_WRITE       17UL
#define SPLYRA_CMD_HWBP_ADD        18UL
#define SPLYRA_CMD_HWBP_DEL        19UL
#define SPLYRA_CMD_RULE_SET_ENABLED 20UL
#define SPLYRA_CMD_DIAG            21UL
#define SPLYRA_CMD_FD_HIDE_ADD     22UL
#define SPLYRA_CMD_FD_HIDE_DEL     23UL
#define SPLYRA_CMD_UNAME_SET       24UL
#define SPLYRA_CMD_UNAME_CLEAR     25UL
#define SPLYRA_CMD_SC_RULE_ADD_V2  26UL
#define SPLYRA_CMD_HWBP_ATTACH_TID 27UL
#define SPLYRA_CMD_EXIT_WATCH_ADD  28UL
#define SPLYRA_CMD_EXIT_WATCH_DEL  29UL
#define SPLYRA_CMD_EXIT_HISTORY    30UL

#define SPLYRA_CMD_ADMIN_STATUS    0x100UL
#define SPLYRA_CMD_ADMIN_GRANT     0x101UL
#define SPLYRA_CMD_ADMIN_REVOKE       0x102UL
#define SPLYRA_CMD_ADMIN_CLEAR_ALL    0x103UL
#define SPLYRA_CMD_ADMIN_GRANT_PROXY  0x104UL

#define SPLYRA_RULE_PERSIST_UID    1UL
#define SPLYRA_POLICY_ENABLE_BIT   0x100UL

#define SPLYRA_POLICY_HIDE_TRACER_PID (1U << 0)
#define SPLYRA_POLICY_BLOCK_PTRACE    (1U << 1)
#define SPLYRA_POLICY_BLOCK_SELF_KILL (1U << 2)
#define SPLYRA_POLICY_BLOCK_EXIT_GRP  (1U << 3)
#define SPLYRA_POLICY_VALID_MASK      (SPLYRA_POLICY_HIDE_TRACER_PID | \
                                       SPLYRA_POLICY_BLOCK_PTRACE | \
                                       SPLYRA_POLICY_BLOCK_SELF_KILL | \
                                       SPLYRA_POLICY_BLOCK_EXIT_GRP)

#define SPLYRA_OUT_MAX    512
#define MAX_SESSIONS      16
#define MAX_RULES         64
#define MAX_REDIRECTS     32
#define MAX_MAPS_RULES    32
#define MAX_POLICIES      32
#define MAX_TRACKED_FDS   64
#define MAX_FD_HIDE_RULES 32
#define MAX_UNAME_RULES   16
#define MAX_PATTERN_LEN   64
#define MAX_REDIRECT_TO   192
#define MAX_FILTER_BUF    (256UL * 1024UL)

#define SPLYRA_SC_FLAG_TRACE       (1U << 0)
#define SPLYRA_SC_FLAG_SKIP        (1U << 1)
#define SPLYRA_SC_FLAG_SET_RET     (1U << 2)
#define SPLYRA_SC_FLAG_PERSIST_UID (1U << 3)
#define SPLYRA_SC_FLAG_MATCH_STR   (1U << 4)
#define SPLYRA_SC_FLAG_MATCH_ARG   (1U << 5)
#define SPLYRA_SC_FLAG_SET_ARGS    (1U << 6)

#define SPLYRA_EV_FLAG_SKIPPED     (1U << 0)
#define SPLYRA_EV_FLAG_HAS_RET     (1U << 1)
#define SPLYRA_EV_STR_LEN          256
#define SPLYRA_RING_CAP            512
#define MAX_SC_RULES               64
#define MAX_EVENT_RINGS            8
#define MAX_DYN_SYSCALL_NR         450
#define MAX_POLL_BATCH             64

#define SPLYRA_MEM_MAX_LEN         (256UL * 1024UL)
#define SPLYRA_MEM_FLAG_FORCE      (1U << 0)
#define SPLYRA_FOLL_WRITE          0x01U
#define SPLYRA_FOLL_FORCE          0x10U

#define SPLYRA_HW_TYPE_R           1U
#define SPLYRA_HW_TYPE_W           2U
#define SPLYRA_HW_TYPE_RW          3U
#define SPLYRA_HW_TYPE_X           4U
#define SPLYRA_HW_FLAG_ONCE        (1U << 0)
#define SPLYRA_HW_FLAG_SET_REG     (1U << 1)
#define SPLYRA_HW_FLAG_ALL_THREADS  (1U << 2)
#define SPLYRA_HW_MAX_REG_OPS      4
#define SPLYRA_HW_REG_SP           31
#define SPLYRA_HW_REG_PC           32
#define SPLYRA_HW_REG_PC_TO_LR     33 /* regs->pc = regs->regs[30] */
#define MAX_HW_RULES               16
#define MAX_HW_WATCHES             256 /* per-thread perf-event bindings */

#define FD_KIND_NONE         0
#define FD_KIND_MAPS         1
#define FD_KIND_STATUS       2
#define FD_KIND_HIDDEN_FD    3
#define FD_KIND_REDIRECTED   4
#define FD_KIND_PROC_FD_DIR  5

#define SPLYRA_UNAME_FIELD_LEN 65
#define SPLYRA_UNAME_F_SYSNAME  (1U << 0)
#define SPLYRA_UNAME_F_NODENAME (1U << 1)
#define SPLYRA_UNAME_F_RELEASE  (1U << 2)
#define SPLYRA_UNAME_F_VERSION  (1U << 3)
#define SPLYRA_UNAME_F_MACHINE  (1U << 4)

#define SPLYRA_DIAG_LOG_CAP    32
#define SPLYRA_DIAG_LINE_LEN   96
#define SPLYRA_DIAG_TEXT_MAX   2048
#define SPLYRA_DIAG_FLAG_EXIT_HOOK   (1U << 0)
#define SPLYRA_DIAG_FLAG_BUF_OPS     (1U << 1)
#define SPLYRA_DIAG_FLAG_MEM_OPS     (1U << 2)
#define SPLYRA_DIAG_FLAG_HWBP_OPS    (1U << 3)
#define SPLYRA_DIAG_FLAG_OPENAT2     (1U << 4)
#define SPLYRA_DIAG_FLAG_FACCESSAT2  (1U << 5)
#define SPLYRA_DIAG_FLAG_STATX       (1U << 6)
#define SPLYRA_DIAG_FLAG_INOTIFY     (1U << 7)
#define SPLYRA_DIAG_FLAG_UNAME       (1U << 8)
#define SPLYRA_DIAG_FLAG_PROXY_OPS   (1U << 9)
#define SPLYRA_DIAG_FLAG_EXIT_WATCH  (1U << 10)

#define SPLYRA_EV_KIND_EXIT              4U
#define SPLYRA_EXIT_FLAG_INCLUDE_THREADS (1U << 0)
#define SPLYRA_EXIT_FLAG_PERSIST_UID     (1U << 1)
#define SPLYRA_EXIT_FLAG_GROUP_LEADER    (1U << 2)
#define SPLYRA_EXIT_FLAG_COREDUMP        (1U << 3)
#define MAX_EXIT_WATCHES                 16
#define MAX_EXIT_HISTORY                 32

#define PTRACE_TRACEME    0UL
#define PTRACE_ATTACH     16UL
#define PTRACE_SEIZE      0x4206UL


struct splyra_proxy_grant_req {
    uint32_t controller_uid;
    uint32_t target_uid;
    int32_t controller_tgid;
    uint32_t flags;
    uint64_t token;
};

struct splyra_uname_req {
    uint32_t mask;
    uint32_t _pad;
    char sysname[SPLYRA_UNAME_FIELD_LEN];
    char nodename[SPLYRA_UNAME_FIELD_LEN];
    char release[SPLYRA_UNAME_FIELD_LEN];
    char version[SPLYRA_UNAME_FIELD_LEN];
    char machine[SPLYRA_UNAME_FIELD_LEN];
    char _pad2[3];
};

struct splyra_diag_info {
    char version[16];
    uint32_t kpver;
    uint32_t flags;
    int32_t hwbp_mode;
    uint32_t brp_slots;
    uint32_t wrp_slots;
    uint32_t ring_cap;
    uint64_t mdscr_el1;
    uint64_t total_hits;
    uint32_t sessions;
    uint32_t active_rules;
    uint32_t log_count;
    uint32_t log_seq;
    char logs[SPLYRA_DIAG_TEXT_MAX];
};

struct splyra_sc_rule_req {
    uint32_t nr;
    uint32_t flags;
    int32_t str_arg_idx;
    int32_t match_arg_idx;
    uint64_t match_arg_val;
    int64_t ret_val;
    char match_str[MAX_PATTERN_LEN];
};

/* Additive ABI for syscall parameter rewrites; command 12 remains frozen. */
struct splyra_sc_rule_req_v2 {
    uint32_t nr;
    uint32_t flags;
    int32_t str_arg_idx;
    int32_t match_arg_idx;
    uint64_t match_arg_val;
    int64_t ret_val;
    char match_str[MAX_PATTERN_LEN];
    uint32_t set_arg_mask;
    uint32_t _pad;
    uint64_t set_args[6];
};

struct splyra_user_pt_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

struct splyra_event {
    uint64_t seq;
    uint64_t ts_ns;
    uint32_t rule_id;
    uint32_t kind; /* 1 = trace, 2 = hook, 3 = hwbp */
    uint32_t nr;
    uint32_t uid;
    int32_t tgid;
    int32_t tid;
    uint64_t args[6];
    int64_t ret;
    uint64_t pc;
    uint64_t lr;
    uint64_t sp;
    int32_t str_arg_idx;
    uint32_t flags;
    char str[SPLYRA_EV_STR_LEN];
};

struct splyra_ring_stats {
    uint64_t dropped;
    uint32_t pending;
    uint32_t capacity;
};

struct splyra_mem_req {
    int32_t pid;
    uint32_t flags;
    uint64_t addr;
    uint64_t buf;
    uint64_t len;
};

struct splyra_hw_reg_op {
    int32_t reg_idx;
    uint32_t _pad;
    uint64_t val;
};

struct splyra_hwbp_attach_tid_req {
    uint32_t rule_id;
    int32_t tid;
};

struct splyra_hwbp_req {
    uint64_t addr;
    uint32_t bp_type;
    uint32_t bp_len;
    int32_t tid;
    uint32_t flags;
    uint32_t reg_op_cnt;
    uint32_t _pad;
    struct splyra_hw_reg_op reg_ops[SPLYRA_HW_MAX_REG_OPS];
};

struct splyra_exit_watch_req {
    uint32_t flags;
    uint32_t _pad;
};

struct splyra_exit_record {
    uint64_t seq;
    uint64_t ts_ns;
    uint32_t uid;
    int32_t tgid;
    int32_t pid;
    int32_t exit_code;
    uint32_t signal;
    uint32_t status;
    uint32_t flags;
    uint32_t _pad;
};

#endif /* SPLYRA_KPM_ABI_H */
