#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../include/splyra_kpm_abi.h"

static uint32_t parse_hw_mode(const char *s)
{
    if (strcmp(s, "r") == 0)
        return 1U;
    if (strcmp(s, "w") == 0)
        return 2U;
    if (strcmp(s, "rw") == 0)
        return 3U;
    if (strcmp(s, "x") == 0)
        return 4U;
    return 0U;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = 0;
    while (*hex) {
        char a = hex[0];
        char b = hex[1];
        unsigned int hi, lo;
        if (a == ' ' || a == '\t') {
            hex++;
            continue;
        }
        if (!b || sscanf(hex, "%1x%1x", &hi, &lo) != 2)
            return -1;
        if (n >= cap)
            return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return (n > 0) ? (int)n : -1;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s <hex_token> ping\n"
            "  %s <hex_token> hide <pattern>                        (UID-persistent)\n"
            "  %s <hex_token> hide-proc <pattern>                   (process-bound)\n"
            "  %s <hex_token> unhide <pattern>\n"
            "  %s <hex_token> redirect <from> <to>                  (UID-persistent)\n"
            "  %s <hex_token> unredirect <from>\n"
            "  %s <hex_token> maps-add <keyword>                    (UID-persistent)\n"
            "  %s <hex_token> maps-del <keyword>\n"
            "  %s <hex_token> policy <tracer|ptrace|selfkill|exitgrp> <on|off>\n"
            "  %s <hex_token> policy-get\n"
            "  %s <hex_token> sc-trace <nr> [str_arg] [match_str]\n"
            "  %s <hex_token> sc-hook <nr> <ret> [str_arg] [match_str]\n"
            "  %s <hex_token> sc-setarg <nr> <arg_idx> <value> [match_arg_idx] [match_value]\n"
            "  %s <hex_token> sc-del <rule_id>\n"
            "  %s <hex_token> poll [max_count]\n"
            "  %s <hex_token> ring-stats\n"
            "  %s <hex_token> mem-read <pid> <hex_addr> <len>     (pid=0 reads poc_client itself; target needs pid)\n"
            "  %s <hex_token> mem-write <pid> <hex_addr> <hex_bytes> (pid=0 writes poc_client itself; target needs pid)\n"
            "  %s <hex_token> hwbp-add <tid> <r|w|rw|x> <len> <hex_addr> [once]\n"
            "  %s <hex_token> hwbp-del <rule_id>\n"
            "  %s <hex_token> rule-enable <rule_id> <0|1>\n"
            "  %s <hex_token> diag\n"
            "  %s <hex_token> fd-hide <pattern>\n"
            "  %s <hex_token> fd-unhide <pattern>\n"
            "  %s <hex_token> uname-set <release>\n"
            "  %s <hex_token> uname-clear\n"
            "  %s <hex_token> exit-watch [threads]\n"
            "  %s <hex_token> exit-del <rule_id>\n"
            "  %s <hex_token> exit-history [limit]\n"
            "  %s <hex_token> list\n"
            "  %s <hex_token> clear [self]\n"
            "  %s admin-status\n"
            "  %s admin-grant <uid> [hex_token]\n"
            "  %s admin-grant-proxy <ctrl_uid> <target_uid> [ctrl_tgid] [hex_token]\n"
            "  %s admin-revoke <uid>\n"
            "  %s admin-clear\n"
            "Note: data-plane commands must run as target UID (e.g. `su <uid> -c ...`).\n",
            prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
            prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
            prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
            prog, prog, prog, prog, prog, prog);
}

static unsigned long parse_policy_bit(const char *name)
{
    if (strcmp(name, "tracer") == 0)
        return SPLYRA_POLICY_HIDE_TRACER_PID;
    if (strcmp(name, "ptrace") == 0)
        return SPLYRA_POLICY_BLOCK_PTRACE;
    if (strcmp(name, "selfkill") == 0)
        return SPLYRA_POLICY_BLOCK_SELF_KILL;
    if (strcmp(name, "exitgrp") == 0)
        return SPLYRA_POLICY_BLOCK_EXIT_GRP;
    return 0;
}

int main(int argc, char **argv)
{
    unsigned long cmd;
    unsigned long arg2 = 0;
    unsigned long arg3 = 0;
    unsigned long arg4 = 0;
    const char *op;
    char in_buf[320];
    char out_buf[512];
    struct splyra_sc_rule_req sc_req;
    struct splyra_sc_rule_req_v2 sc_req_v2;
    struct splyra_event events[MAX_POLL_BATCH];
    struct splyra_ring_stats rstats;
    struct splyra_mem_req mem_req;
    struct splyra_hwbp_req hwbp_req;
    struct splyra_uname_req uname_req;
    struct splyra_diag_info diag_info;
    struct splyra_proxy_grant_req proxy_req;
    struct splyra_exit_watch_req exit_req;
    struct splyra_exit_record exit_hist[MAX_EXIT_HISTORY];
    uint8_t mem_buf[4096];
    int is_poll = 0;
    int is_ring_stats = 0;
    int is_mem_read = 0;
    int is_diag = 0;
    int is_exit_hist = 0;
    long rc;

    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }

    memset(in_buf, 0, sizeof(in_buf));
    memset(out_buf, 0, sizeof(out_buf));
    memset(&sc_req, 0, sizeof(sc_req));
    memset(&sc_req_v2, 0, sizeof(sc_req_v2));
    memset(events, 0, sizeof(events));
    memset(&rstats, 0, sizeof(rstats));
    memset(&mem_req, 0, sizeof(mem_req));
    memset(&hwbp_req, 0, sizeof(hwbp_req));
    memset(&uname_req, 0, sizeof(uname_req));
    memset(&diag_info, 0, sizeof(diag_info));
    memset(&proxy_req, 0, sizeof(proxy_req));
    memset(&exit_req, 0, sizeof(exit_req));
    memset(exit_hist, 0, sizeof(exit_hist));
    memset(mem_buf, 0, sizeof(mem_buf));

    if (strcmp(argv[1], "admin-status") == 0) {
        op = argv[1];
        cmd = SPLYRA_CMD_ADMIN_STATUS;
        arg4 = (unsigned long)out_buf;
    } else if (strcmp(argv[1], "admin-grant") == 0) {
        if (argc < 3) {
            usage(argv[0]);
            return 2;
        }
        op = argv[1];
        cmd = SPLYRA_CMD_ADMIN_GRANT;
        arg2 = strtoul(argv[2], NULL, 10);
        arg3 = (argc >= 4) ? (unsigned long)argv[3] : 0UL;
        arg4 = (unsigned long)out_buf;
    } else if (strcmp(argv[1], "admin-grant-proxy") == 0) {
        if (argc < 4) {
            usage(argv[0]);
            return 2;
        }
        op = argv[1];
        cmd = SPLYRA_CMD_ADMIN_GRANT_PROXY;
        proxy_req.controller_uid = (uint32_t)strtoul(argv[2], NULL, 10);
        proxy_req.target_uid = (uint32_t)strtoul(argv[3], NULL, 10);
        if (argc >= 5)
            proxy_req.controller_tgid = (int32_t)strtol(argv[4], NULL, 10);
        if (argc >= 6)
            proxy_req.token = (uint64_t)strtoull(argv[5], NULL, 16);
        arg3 = (unsigned long)&proxy_req;
        arg4 = (unsigned long)out_buf;
    } else if (strcmp(argv[1], "admin-revoke") == 0) {
        if (argc < 3) {
            usage(argv[0]);
            return 2;
        }
        op = argv[1];
        cmd = SPLYRA_CMD_ADMIN_REVOKE;
        arg2 = strtoul(argv[2], NULL, 10);
        arg4 = (unsigned long)out_buf;
    } else if (strcmp(argv[1], "admin-clear") == 0) {
        op = argv[1];
        cmd = SPLYRA_CMD_ADMIN_CLEAR_ALL;
        arg4 = (unsigned long)out_buf;
    } else {
        if (argc < 3) {
            usage(argv[0]);
            return 2;
        }
        arg2 = (unsigned long)strtoull(argv[1], NULL, 16);
        op = argv[2];

        if (strcmp(op, "ping") == 0) {
            cmd = SPLYRA_CMD_PING;
            arg4 = (unsigned long)out_buf;
        } else if (strcmp(op, "hide") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_HIDE_ADD;
            arg3 = (unsigned long)argv[3];
            arg4 = SPLYRA_RULE_PERSIST_UID;
        } else if (strcmp(op, "hide-proc") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_HIDE_ADD;
            arg3 = (unsigned long)argv[3];
            arg4 = 0UL;
        } else if (strcmp(op, "unhide") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_HIDE_DEL;
            arg3 = (unsigned long)argv[3];
        } else if (strcmp(op, "redirect") == 0) {
            if (argc < 5) {
                usage(argv[0]);
                return 2;
            }
            snprintf(in_buf, sizeof(in_buf), "%s\t%s", argv[3], argv[4]);
            cmd = SPLYRA_CMD_REDIRECT_ADD;
            arg3 = (unsigned long)in_buf;
            arg4 = SPLYRA_RULE_PERSIST_UID;
        } else if (strcmp(op, "unredirect") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_REDIRECT_DEL;
            arg3 = (unsigned long)argv[3];
        } else if (strcmp(op, "maps-add") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_MAPS_ADD;
            arg3 = (unsigned long)argv[3];
            arg4 = SPLYRA_RULE_PERSIST_UID;
        } else if (strcmp(op, "maps-del") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_MAPS_DEL;
            arg3 = (unsigned long)argv[3];
        } else if (strcmp(op, "policy") == 0) {
            unsigned long bit;
            int enable;
            if (argc < 5) {
                usage(argv[0]);
                return 2;
            }
            bit = parse_policy_bit(argv[3]);
            if (bit == 0) {
                usage(argv[0]);
                return 2;
            }
            if (strcmp(argv[4], "on") == 0 || strcmp(argv[4], "1") == 0) {
                enable = 1;
            } else if (strcmp(argv[4], "off") == 0 || strcmp(argv[4], "0") == 0) {
                enable = 0;
            } else {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_POLICY_SET;
            arg3 = bit;
            arg4 = SPLYRA_RULE_PERSIST_UID | (enable ? SPLYRA_POLICY_ENABLE_BIT : 0UL);
        } else if (strcmp(op, "policy-get") == 0) {
            cmd = SPLYRA_CMD_POLICY_GET;
        } else if (strcmp(op, "sc-trace") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            sc_req.nr = (uint32_t)strtoul(argv[3], NULL, 10);
            sc_req.flags = SPLYRA_SC_FLAG_TRACE | SPLYRA_SC_FLAG_PERSIST_UID;
            sc_req.str_arg_idx = (argc >= 5) ? (int32_t)strtol(argv[4], NULL, 10) : -1;
            sc_req.match_arg_idx = -1;
            if (argc >= 6 && argv[5][0] != '\0') {
                sc_req.flags |= SPLYRA_SC_FLAG_MATCH_STR;
                snprintf(sc_req.match_str, sizeof(sc_req.match_str), "%s", argv[5]);
            }
            cmd = SPLYRA_CMD_SC_RULE_ADD;
            arg3 = (unsigned long)&sc_req;
        } else if (strcmp(op, "sc-hook") == 0) {
            if (argc < 5) {
                usage(argv[0]);
                return 2;
            }
            sc_req.nr = (uint32_t)strtoul(argv[3], NULL, 10);
            sc_req.ret_val = (int64_t)strtoll(argv[4], NULL, 10);
            sc_req.flags = SPLYRA_SC_FLAG_SKIP | SPLYRA_SC_FLAG_TRACE | SPLYRA_SC_FLAG_PERSIST_UID;
            sc_req.str_arg_idx = (argc >= 6) ? (int32_t)strtol(argv[5], NULL, 10) : -1;
            sc_req.match_arg_idx = -1;
            if (argc >= 7 && argv[6][0] != '\0') {
                sc_req.flags |= SPLYRA_SC_FLAG_MATCH_STR;
                snprintf(sc_req.match_str, sizeof(sc_req.match_str), "%s", argv[6]);
            }
            cmd = SPLYRA_CMD_SC_RULE_ADD;
            arg3 = (unsigned long)&sc_req;
        } else if (strcmp(op, "sc-setarg") == 0) {
            unsigned long arg_idx;
            if (argc < 6) {
                usage(argv[0]);
                return 2;
            }
            arg_idx = strtoul(argv[4], NULL, 10);
            if (arg_idx > 5) {
                fprintf(stderr, "arg_idx must be 0..5\n");
                return 2;
            }
            sc_req_v2.nr = (uint32_t)strtoul(argv[3], NULL, 10);
            sc_req_v2.flags = SPLYRA_SC_FLAG_SET_ARGS | SPLYRA_SC_FLAG_PERSIST_UID;
            sc_req_v2.str_arg_idx = -1;
            sc_req_v2.match_arg_idx = -1;
            sc_req_v2.set_arg_mask = 1U << arg_idx;
            sc_req_v2.set_args[arg_idx] = strtoull(argv[5], NULL, 0);
            if (argc >= 8) {
                unsigned long match_idx = strtoul(argv[6], NULL, 10);
                if (match_idx > 5) {
                    fprintf(stderr, "match_arg_idx must be 0..5\n");
                    return 2;
                }
                sc_req_v2.flags |= SPLYRA_SC_FLAG_MATCH_ARG;
                sc_req_v2.match_arg_idx = (int32_t)match_idx;
                sc_req_v2.match_arg_val = strtoull(argv[7], NULL, 0);
            }
            cmd = SPLYRA_CMD_SC_RULE_ADD_V2;
            arg3 = (unsigned long)&sc_req_v2;
        } else if (strcmp(op, "sc-del") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_SC_RULE_DEL;
            arg3 = strtoul(argv[3], NULL, 10);
        } else if (strcmp(op, "poll") == 0) {
            unsigned long want = (argc >= 4) ? strtoul(argv[3], NULL, 10) : MAX_POLL_BATCH;
            if (want == 0 || want > MAX_POLL_BATCH)
                want = MAX_POLL_BATCH;
            is_poll = 1;
            cmd = SPLYRA_CMD_POLL_EVENTS;
            arg3 = want;
            arg4 = (unsigned long)events;
        } else if (strcmp(op, "ring-stats") == 0) {
            is_ring_stats = 1;
            cmd = SPLYRA_CMD_RING_STATS;
            arg4 = (unsigned long)&rstats;
        } else if (strcmp(op, "mem-read") == 0) {
            uint64_t mlen;
            if (argc < 6) {
                usage(argv[0]);
                return 2;
            }
            mlen = strtoull(argv[5], NULL, 0);
            if (mlen == 0 || mlen > sizeof(mem_buf)) {
                fprintf(stderr, "len must be 1..%zu\n", sizeof(mem_buf));
                return 2;
            }
            mem_req.pid = (int32_t)strtol(argv[3], NULL, 10);
            mem_req.flags = 1U;
            mem_req.addr = strtoull(argv[4], NULL, 16);
            mem_req.buf = (uint64_t)(uintptr_t)mem_buf;
            mem_req.len = mlen;
            is_mem_read = 1;
            cmd = SPLYRA_CMD_MEM_READ;
            arg3 = (unsigned long)&mem_req;
        } else if (strcmp(op, "mem-write") == 0) {
            int nbytes;
            if (argc < 6) {
                usage(argv[0]);
                return 2;
            }
            nbytes = parse_hex_bytes(argv[5], mem_buf, sizeof(mem_buf));
            if (nbytes <= 0) {
                fprintf(stderr, "invalid hex_bytes\n");
                return 2;
            }
            mem_req.pid = (int32_t)strtol(argv[3], NULL, 10);
            mem_req.flags = 1U;
            mem_req.addr = strtoull(argv[4], NULL, 16);
            mem_req.buf = (uint64_t)(uintptr_t)mem_buf;
            mem_req.len = (uint64_t)nbytes;
            cmd = SPLYRA_CMD_MEM_WRITE;
            arg3 = (unsigned long)&mem_req;
        } else if (strcmp(op, "hwbp-add") == 0) {
            if (argc < 7) {
                usage(argv[0]);
                return 2;
            }
            hwbp_req.tid = (int32_t)strtol(argv[3], NULL, 10);
            hwbp_req.bp_type = parse_hw_mode(argv[4]);
            hwbp_req.bp_len = (uint32_t)strtoul(argv[5], NULL, 10);
            hwbp_req.addr = strtoull(argv[6], NULL, 16);
            hwbp_req.flags = (argc >= 8 && strcmp(argv[7], "once") == 0) ? 1U : 0U;
            hwbp_req.reg_op_cnt = 0U;
            if (hwbp_req.bp_type == 0) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_HWBP_ADD;
            arg3 = (unsigned long)&hwbp_req;
        } else if (strcmp(op, "hwbp-del") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_HWBP_DEL;
            arg3 = strtoul(argv[3], NULL, 10);
        } else if (strcmp(op, "rule-enable") == 0) {
            if (argc < 5) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_RULE_SET_ENABLED;
            arg3 = strtoul(argv[3], NULL, 10);
            arg4 = (strtoul(argv[4], NULL, 10) != 0) ? 1UL : 0UL;
        } else if (strcmp(op, "diag") == 0) {
            is_diag = 1;
            cmd = SPLYRA_CMD_DIAG;
            arg4 = (unsigned long)&diag_info;
        } else if (strcmp(op, "fd-hide") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_FD_HIDE_ADD;
            arg3 = (unsigned long)argv[3];
            arg4 = SPLYRA_RULE_PERSIST_UID;
        } else if (strcmp(op, "fd-unhide") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_FD_HIDE_DEL;
            arg3 = (unsigned long)argv[3];
        } else if (strcmp(op, "uname-set") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            uname_req.mask = (1U << 2);
            snprintf(uname_req.release, sizeof(uname_req.release), "%s", argv[3]);
            cmd = SPLYRA_CMD_UNAME_SET;
            arg3 = (unsigned long)&uname_req;
            arg4 = SPLYRA_RULE_PERSIST_UID;
        } else if (strcmp(op, "uname-clear") == 0) {
            cmd = SPLYRA_CMD_UNAME_CLEAR;
        } else if (strcmp(op, "exit-watch") == 0) {
            exit_req.flags = SPLYRA_EXIT_FLAG_PERSIST_UID;
            if (argc >= 4 && strcmp(argv[3], "threads") == 0)
                exit_req.flags |= SPLYRA_EXIT_FLAG_INCLUDE_THREADS;
            cmd = SPLYRA_CMD_EXIT_WATCH_ADD;
            arg3 = (unsigned long)&exit_req;
        } else if (strcmp(op, "exit-del") == 0) {
            if (argc < 4) {
                usage(argv[0]);
                return 2;
            }
            cmd = SPLYRA_CMD_EXIT_WATCH_DEL;
            arg3 = strtoul(argv[3], NULL, 10);
        } else if (strcmp(op, "exit-history") == 0) {
            unsigned long lim = (argc >= 4) ? strtoul(argv[3], NULL, 10) : MAX_EXIT_HISTORY;
            cmd = SPLYRA_CMD_EXIT_HISTORY;
            arg3 = lim;
            arg4 = (unsigned long)exit_hist;
            is_exit_hist = 1;
        } else if (strcmp(op, "list") == 0) {
            cmd = SPLYRA_CMD_LIST;
            arg4 = (unsigned long)out_buf;
        } else if (strcmp(op, "clear") == 0) {
            cmd = SPLYRA_CMD_CLEAR;
            arg3 = (argc >= 4 && strcmp(argv[3], "self") == 0) ? 0UL : 1UL;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    errno = 0;
    rc = syscall(SYS_prctl,
                 (unsigned long)SPLYRA_PRCTL_MAGIC,
                 cmd,
                 arg2,
                 arg3,
                 arg4);
    if (rc < 0) {
        fprintf(stderr, "prctl(%s) failed: errno=%d (%s)\n", op, errno, strerror(errno));
        return 1;
    }

    printf("rc=%ld", rc);
    if (is_poll) {
        long i;
        printf("\n");
        for (i = 0; i < rc && i < MAX_POLL_BATCH; i++) {
            printf("  #%llu rule=%u kind=%u nr=%u uid=%u tgid=%d tid=%d ret=%lld pc=0x%llx lr=0x%llx str=%s\n",
                   (unsigned long long)events[i].seq,
                   events[i].rule_id,
                   events[i].kind,
                   events[i].nr,
                   events[i].uid,
                   events[i].tgid,
                   events[i].tid,
                   (long long)events[i].ret,
                   (unsigned long long)events[i].pc,
                   (unsigned long long)events[i].lr,
                   events[i].str);
        }
        return 0;
    }
    if (is_ring_stats) {
        printf("\ndropped=%llu pending=%u capacity=%u\n",
               (unsigned long long)rstats.dropped,
               rstats.pending,
               rstats.capacity);
        return 0;
    }
    if (is_diag) {
        printf("\nver=%s kpver=0x%x flags=0x%x hwbp_mode=%d brp=%u wrp=%u ring=%u mdscr=0x%llx hits=%llu sessions=%u rules=%u logs=%u/%u\n%s",
               diag_info.version, diag_info.kpver, diag_info.flags, diag_info.hwbp_mode,
               diag_info.brp_slots, diag_info.wrp_slots, diag_info.ring_cap,
               (unsigned long long)diag_info.mdscr_el1, (unsigned long long)diag_info.total_hits,
               diag_info.sessions, diag_info.active_rules,
               diag_info.log_count, diag_info.log_seq, diag_info.logs);
        return 0;
    }
    if (is_exit_hist) {
        long i;
        printf("\n");
        for (i = 0; i < rc && i < MAX_EXIT_HISTORY; i++) {
            printf("  #%llu uid=%u tgid=%d pid=%d code=0x%x sig=%u status=%u flags=0x%x ts=%llu\n",
                   (unsigned long long)exit_hist[i].seq,
                   exit_hist[i].uid,
                   exit_hist[i].tgid,
                   exit_hist[i].pid,
                   (unsigned int)exit_hist[i].exit_code,
                   exit_hist[i].signal,
                   exit_hist[i].status,
                   exit_hist[i].flags,
                   (unsigned long long)exit_hist[i].ts_ns);
        }
        return 0;
    }
    if (is_mem_read) {
        long i;
        printf("\n");
        for (i = 0; i < rc && i < (long)sizeof(mem_buf); i++) {
            printf("%02x", mem_buf[i]);
        }
        printf("\n");
        return 0;
    }
    if (out_buf[0] != '\0') {
        printf("\n%s", out_buf);
    }
    printf("\n");
    return 0;
}
