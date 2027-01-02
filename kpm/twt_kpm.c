/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * twt-hwbp.kpm - KernelPatch module (no .ko) for the Delta Force decrypt lab.
 *
 * Replaces the TwT .ko backend with a module-free KPM backend providing:
 *   1) cross-process read                        -> access_process_vm
 *   2) per-thread hardware execution breakpoint  -> register_user_hw_breakpoint
 *   3) pt_regs sampling on every debug exception -> hook(do_debug_exception)
 *
 * Control channel (single argv token, space or comma separated):
 *   ksud kpm control twt-hwbp "syms"
 *   ksud kpm control twt-hwbp "read,<pid>,<hexaddr>,<len>"
 *   ksud kpm control twt-hwbp "arm,<tid>,<hexaddr>,x|w"
 *   ksud kpm control twt-hwbp "stat,<slot>"
 *   ksud kpm control twt-hwbp "dump" | "raw" | "clear" | "hook,0|1" | "quiet" | "verbose"
 */

#include <compiler.h>
#include <ktypes.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <asm/current.h>
#include <asm/ptrace.h>
#include <uapi/asm-generic/errno.h>

KPM_NAME("twt-hwbp");
KPM_VERSION("1.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Little Code Sauce");
KPM_DESCRIPTION("hw breakpoint sampling + cross-process read (KPM, no .ko)");

#define FOLL_FORCE_VAL 0x08
#define PERF_TYPE_BP   5
#define BP_TYPE_W      2
#define BP_TYPE_X      4
#define MAX_SLOTS      4
#define RING_N         16
#define RAW_N          8
#define STACK_WINDOW   0x2000UL

struct task_struct;

struct perf_attr_min {
    u32 type;
    u32 size;
    u64 config;
    u64 sample_period;
    u64 sample_type;
    u64 read_format;
    u64 flags;          /* bit0 disabled, bit5 exclude_kernel, bit6 exclude_hv */
    u32 wakeup;
    u32 bp_type;
    u64 bp_addr;
    u64 bp_len;
};

/* ---- resolved kernel symbols ---- */
static struct task_struct *(*k_find_task)(int);
static void (*k_put_task)(struct task_struct *);
static int (*k_access_pvm)(struct task_struct *, unsigned long, void *, int, unsigned int);
static void *(*k_reg_bp)(struct perf_attr_min *, void *, void *, struct task_struct *);
static void (*k_unreg_bp)(void *);
static void *k_do_debug_exc;
static long (*k_nofault)(void *, const void *, unsigned long);
static void *k_out_fwd;
static void *k_out_bwd;
static int (*k_bp_slots)(int type);

/* ---- state ---- */
struct bp_slot {
    int used;
    int tid;
    u64 addr;
    u32 type;
    void *ev;
    u64 hits;
};

struct hit_rec {
    u64 pc;
    u64 x0;
    u64 x1;
    u64 sp;
    u64 lr;
    u64 esr;
    u64 far;
    u32 slot;
    u32 which;
};

struct raw_rec {
    u64 a0;
    u64 a1;
    u64 a2;
    u64 top;
    int which;
};

static struct bp_slot g_slots[MAX_SLOTS];
static struct hit_rec g_ring[RING_N];
static struct raw_rec g_raw[RAW_N];
static volatile u32 g_head;
static volatile u32 g_raw_n;
static volatile u64 g_total;
static volatile u64 g_other;
static volatile int g_hook_installed;
static volatile u64 g_dbg_total;
static volatile int g_log_ctl = 0;
static hook_err_t g_hook_err = HOOK_NO_ERR;

/*
 * The pt_regs of the current exception lives at the top of this task's kernel
 * stack.  KernelPatch's get_current_stack() returns the stack base, so the top
 * is base + thread_size (16 KiB on this kernel, reported by `syms`).
 */
static unsigned long stack_top(void)
{
    return (unsigned long)get_current_stack() + (unsigned long)thread_size;
}

struct regs_view {
    u64 regs[31];
    u64 sp;
    u64 pc;
    u64 pstate;
};

/*
 * The candidates handed to the do_debug_exception wrapper are unknown by
 * position (the trap passes addr_if_watchpoint / esr / regs in different
 * orders across kernels).  Read each one through copy_from_kernel_nofault so
 * a wrong guess faults inside the helper instead of panicking the kernel, and
 * accept it only when pc/sp both look like user addresses.
 */
static int try_regs(u64 cand, struct regs_view *out)
{
    if (!k_nofault || cand < 0xffff800000000000ULL || (cand & 7ULL))
        return 0;
    if (k_nofault(out, (const void *)cand, sizeof(*out)))
        return 0;
    if (out->pc == 0 || (out->pc >> 48) != 0)
        return 0;
    if (out->sp == 0 || (out->sp >> 48) != 0)
        return 0;
    return 1;
}

static void dbg_before(hook_fargs4_t *fargs, void *udata)
{
    u64 cand[3];
    struct regs_view rv;
    int i, w = -1;
    u32 idx;
    unsigned long top;
    u64 lo, hi;

    (void)udata;
    /*
     * Runs inside the debug-exception path on every CPU: it must never fault,
     * never sleep and never recurse into anything that can take a page fault.
     * Therefore: bail out immediately when nothing is armed, and only accept a
     * candidate that lives inside this task's own kernel-stack window (the
     * pt_regs of the exception is always there, so no dereference of a guessed
     * pointer is required).
     */
    if (!g_slots[0].used && !g_slots[1].used && !g_slots[2].used && !g_slots[3].used)
        return;
    g_dbg_total++;
    top = stack_top();
    cand[0] = fargs->arg0;
    cand[1] = fargs->arg1;
    cand[2] = fargs->arg2;
    lo = top - STACK_WINDOW;
    hi = top + 0x10;
    for (i = 2; i >= 0; i--) {
        if (cand[i] >= lo && cand[i] < hi && (cand[i] & 7ULL) == 0) {
            w = i;
            break;
        }
    }
    if (w < 0) {
        if (g_raw_n < RAW_N) {
            u32 n = g_raw_n;

            g_raw[n].a0 = cand[0];
            g_raw[n].a1 = cand[1];
            g_raw[n].a2 = cand[2];
            g_raw[n].top = top;
            g_raw[n].which = -1;
            g_raw_n = n + 1;
        }
        return;
    }
    rv = *(const struct regs_view *)cand[w];
    if ((rv.pc >> 48) != 0 || rv.pc == 0)
        return;
    for (i = 0; i < MAX_SLOTS; i++) {
        struct bp_slot *s = &g_slots[i];

        if (!s->used)
            continue;
        if ((rv.pc & ~3ULL) != (s->addr & ~3ULL))
            continue;
        s->hits++;
        idx = g_head;
        g_ring[idx % RING_N].pc = rv.pc;
        g_ring[idx % RING_N].x0 = rv.regs[0];
        g_ring[idx % RING_N].x1 = rv.regs[1];
        g_ring[idx % RING_N].sp = rv.sp;
        g_ring[idx % RING_N].lr = rv.regs[30];
        g_ring[idx % RING_N].esr = cand[1];
        g_ring[idx % RING_N].far = cand[0];
        g_ring[idx % RING_N].slot = (u32)i;
        g_ring[idx % RING_N].which = (u32)w;
        g_head = idx + 1;
        g_total++;
        return;
    }
    g_other++;
}

/* Safe diagnostic: read kernel memory through the nofault helper on request,
 * never from the exception path. */
static long do_kread(u64 addr, char *buf, int len)
{
    if (!k_nofault)
        return -ENOSYS;
    if (len <= 0 || len > 32)
        return -EINVAL;
    if (k_nofault(buf, (const void *)addr, (unsigned long)len))
        return -EFAULT;
    return len;
}

/* ---- symbol resolution ---- */
static int resolve_syms(void)
{
    k_find_task = (void *)kallsyms_lookup_name("find_get_task_by_vpid");
    k_put_task = (void *)kallsyms_lookup_name("put_task_struct");
    k_access_pvm = (void *)kallsyms_lookup_name("access_process_vm");
    k_reg_bp = (void *)kallsyms_lookup_name("register_user_hw_breakpoint");
    k_unreg_bp = (void *)kallsyms_lookup_name("unregister_hw_breakpoint");
    k_do_debug_exc = (void *)kallsyms_lookup_name("do_debug_exception");
    k_nofault = (void *)kallsyms_lookup_name("copy_from_kernel_nofault");
    if (!k_nofault) k_nofault = (void *)kallsyms_lookup_name("probe_kernel_read");
    k_out_fwd = (void *)kallsyms_lookup_name("perf_event_output_forward");
    k_out_bwd = (void *)kallsyms_lookup_name("perf_event_output_backward");
    k_bp_slots = (void *)kallsyms_lookup_name("hw_breakpoint_slots");
    return (k_find_task && k_put_task && k_access_pvm && k_reg_bp &&
            k_unreg_bp && k_do_debug_exc) ? 1 : 0;
}

/* ---- memory read ---- */
static long do_read(int pid, u64 addr, char *ubuf, int len)
{
    struct task_struct *t;
    unsigned char kbuf[64];
    int done = 0;

    if (!k_access_pvm || !k_find_task)
        return -ENOSYS;
    if (len <= 0 || len > 32)
        return -EINVAL;
    t = k_find_task(pid);
    if (!t)
        return -ESRCH;
    while (done < len) {
        int n = len - done;
        int got;

        if (n > (int)sizeof(kbuf))
            n = (int)sizeof(kbuf);
        got = k_access_pvm(t, (unsigned long)(addr + done), kbuf, n, FOLL_FORCE_VAL);
        if (got <= 0)
            break;
        if (compat_copy_to_user(ubuf + done, kbuf, got))
            break;
        done += got;
        if (got < n)
            break;
    }
    k_put_task(t);
    return done > 0 ? done : -EFAULT;
}

/* ---- hardware breakpoint ---- */
static long do_arm(int tid, u64 addr, u32 type, int hvar)
{
    struct task_struct *t;
    struct perf_attr_min a;
    void *ev;
    int i, slot = -1;

    if (!k_reg_bp || !k_find_task || !k_put_task)
        return -ENOSYS;
    for (i = 0; i < MAX_SLOTS; i++) {
        if (g_slots[i].used && g_slots[i].tid == tid &&
            (g_slots[i].addr & ~3ULL) == (addr & ~3ULL))
            return i;                 /* already armed */
    }
    for (i = 0; i < MAX_SLOTS; i++) {
        if (!g_slots[i].used) { slot = i; break; }
    }
    if (slot < 0)
        return -ENOSPC;
    t = k_find_task(tid);
    if (!t)
        return -ESRCH;
    memset(&a, 0, sizeof(a));
    a.type = PERF_TYPE_BP;
    a.size = 72;
    a.sample_period = 1;
    a.flags = (1ULL << 5) | (1ULL << 6);   /* exclude_kernel | exclude_hv */
    a.bp_type = type;
    a.bp_addr = addr;
    a.bp_len = 4;
    {
        void *handler = 0;

        if (hvar == 1)
            handler = k_out_fwd;
        else if (hvar == 2)
            handler = k_out_bwd;
        ev = k_reg_bp(&a, handler, 0, t);
    }
    k_put_task(t);
    if ((u64)ev >= 0xfffff00000000000ULL)
        return (long)ev;
    g_slots[slot].used = 1;
    g_slots[slot].tid = tid;
    g_slots[slot].addr = addr;
    g_slots[slot].type = type;
    g_slots[slot].ev = ev;
    g_slots[slot].hits = 0;
    return slot;
}

static long do_disarm(int slot)
{
    if (slot < 0 || slot >= MAX_SLOTS || !g_slots[slot].used)
        return -EINVAL;
    if (k_unreg_bp && g_slots[slot].ev)
        k_unreg_bp(g_slots[slot].ev);
    memset(&g_slots[slot], 0, sizeof(g_slots[slot]));
    return 0;
}

static long do_hook(int on)
{
    if (on && !g_hook_installed) {
        if (!k_do_debug_exc)
            return -ENOSYS;
        g_hook_err = hook_wrap(k_do_debug_exc, 3, (void *)dbg_before, 0, 0);
        if (g_hook_err == HOOK_NO_ERR)
            g_hook_installed = 1;
        return g_hook_err ? -(long)g_hook_err : 0;
    }
    if (!on && g_hook_installed) {
        hook_unwrap(k_do_debug_exc, (void *)dbg_before, 0);
        g_hook_installed = 0;
        return 0;
    }
    return 0;
}

/* ---- ctl plumbing ---- */
struct obuf {
    char *p;
    int cap;
    int len;
};

static void out_s(struct obuf *o, const char *s)
{
    int n = (int)strlen(s);
    int i;

    if (o->len + n >= o->cap)
        n = o->cap - 1 - o->len;
    if (n <= 0)
        return;
    for (i = 0; i < n; i++)
        o->p[o->len + i] = s[i];
    o->len += n;
    o->p[o->len] = 0;
}

static void out_d(struct obuf *o, long v)
{
    char t[24];
    int i = 0, neg = 0;
    unsigned long u;

    if (v < 0) { neg = 1; u = (unsigned long)(-v); } else { u = (unsigned long)v; }
    do {
        t[i++] = (char)('0' + (u % 10));
        u /= 10;
    } while (u && i < 22);
    if (neg)
        t[i++] = '-';
    while (i-- > 0) {
        if (o->len + 1 < o->cap) {
            o->p[o->len++] = t[i];
            o->p[o->len] = 0;
        }
    }
}

static void out_x(struct obuf *o, u64 v)
{
    char t[20];
    int i;
    const char *hx = "0123456789abcdef";

    t[0] = '0'; t[1] = 'x';
    for (i = 0; i < 16; i++)
        t[2 + i] = hx[(v >> (60 - 4 * i)) & 0xf];
    t[18] = 0;
    out_s(o, t);
}

static int is_sep(char c)
{
    return c == ' ' || c == '\t' || c == ',' || c == ';';
}

static const char *next_tok(const char *p)
{
    while (*p && is_sep(*p))
        p++;
    return p;
}

static const char *tok_end(const char *p)
{
    while (*p && !is_sep(*p))
        p++;
    return p;
}

static int tok_eq(const char *p, const char *e, const char *s)
{
    int n = (int)(e - p);
    int i;

    for (i = 0; i < n; i++)
        if (!s[i] || s[i] != p[i])
            return 0;
    return s[n] == 0;
}

static int parse_u64(const char *p, const char *e, u64 *out)
{
    u64 v = 0;
    int any = 0, base = 10;

    if (p + 2 <= e && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        base = 16;
        p += 2;
    }
    while (p < e) {
        int d;
        char c = *p;

        if (c >= '0' && c <= '9') d = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (base == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return 0;
        v = v * (u64)base + (u64)d;
        any = 1;
        p++;
    }
    if (!any)
        return 0;
    *out = v;
    return 1;
}

static long tw_ctl(const char *args, char *__user out_msg, int outlen)
{
    char buf[1024];
    struct obuf o;
    const char *cmd = "?";
    const char *p, *e;
    long rc = 0;

    o.p = buf;
    o.cap = (int)sizeof(buf);
    o.len = 0;
    buf[0] = 0;

    p = next_tok(args ? args : "");
    e = tok_end(p);
    if (*p)
        cmd = p;

    if (!*p || tok_eq(p, e, "ver")) {
        out_s(&o, "twt-hwbp 1.1.0 kpm");
    } else if (tok_eq(p, e, "syms")) {
        out_s(&o, "find="); out_d(&o, k_find_task ? 1 : 0);
        out_s(&o, " put="); out_d(&o, k_put_task ? 1 : 0);
        out_s(&o, " apvm="); out_d(&o, k_access_pvm ? 1 : 0);
        out_s(&o, " regbp="); out_d(&o, k_reg_bp ? 1 : 0);
        out_s(&o, " unreg="); out_d(&o, k_unreg_bp ? 1 : 0);
        out_s(&o, " dbg="); out_x(&o, (u64)k_do_debug_exc);
        out_s(&o, " ts="); out_d(&o, thread_size);
        out_s(&o, " se="); out_d(&o, stack_end_offset);
        out_s(&o, " sp0="); out_d(&o, sp_el0_is_current);
        out_s(&o, " ti="); out_d(&o, thread_info_in_task);
        out_s(&o, " base="); out_x(&o, (u64)get_current_stack());
        out_s(&o, " top="); out_x(&o, stack_top());
        out_s(&o, " brps="); out_d(&o, k_bp_slots ? (long)k_bp_slots(1) : -1);
        out_s(&o, " wrps="); out_d(&o, k_bp_slots ? (long)k_bp_slots(2) : -1);
        out_s(&o, " hook="); out_d(&o, g_hook_installed);
        out_s(&o, " herr="); out_d(&o, (long)g_hook_err);
    } else if (tok_eq(p, e, "hook")) {
        u64 on = 1;

        p = next_tok(e);
        e = tok_end(p);
        if (p < e)
            parse_u64(p, e, &on);
        rc = do_hook((int)on);
        out_s(&o, "hook="); out_d(&o, g_hook_installed);
        out_s(&o, " err="); out_d(&o, (long)g_hook_err);
        out_s(&o, " rc="); out_d(&o, rc);
    } else if (tok_eq(p, e, "read")) {
        u64 pid = 0, addr = 0, len = 0;
        char tmp[33];
        long n;
        int i;

        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &pid)) { out_s(&o, "bad pid"); goto done; }
        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &addr)) { out_s(&o, "bad addr"); goto done; }
        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &len)) { out_s(&o, "bad len"); goto done; }
        if (len > 32)
            len = 32;
        memset(tmp, 0, sizeof(tmp));
        n = do_read((int)pid, addr, tmp, (int)len);
        if (n < 0) {
            out_s(&o, "read_err="); out_d(&o, n);
        } else {
            out_s(&o, "len="); out_d(&o, n); out_s(&o, " hex=");
            for (i = 0; i < (int)n; i++) {
                const char *hx = "0123456789abcdef";
                char c2[3];

                c2[0] = hx[((unsigned char)tmp[i] >> 4) & 0xf];
                c2[1] = hx[(unsigned char)tmp[i] & 0xf];
                c2[2] = 0;
                out_s(&o, c2);
            }
        }
    } else if (tok_eq(p, e, "armtest")) {
        u64 tid = 0, addr = 0;
        int v;

        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &tid)) { out_s(&o, "bad tid"); goto done; }
        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &addr)) { out_s(&o, "bad addr"); goto done; }
        out_s(&o, "nofault="); out_d(&o, k_nofault ? 1 : 0);
        out_s(&o, " fwd="); out_x(&o, (u64)k_out_fwd);
        out_s(&o, " bwd="); out_x(&o, (u64)k_out_bwd);
        for (v = 0; v < 3; v++) {
            long r = do_arm((int)tid, addr, BP_TYPE_X, v);

            out_s(&o, " v"); out_d(&o, v); out_s(&o, "="); out_d(&o, r);
            if (r >= 0)
                do_disarm((int)r);
        }
        {
            long r = do_arm((int)tid, addr, BP_TYPE_W, 1);

            out_s(&o, " w1="); out_d(&o, r);
            if (r >= 0)
                do_disarm((int)r);
        }
    } else if (tok_eq(p, e, "arm")) {
        u64 tid = 0, addr = 0;
        u32 type = BP_TYPE_X;

        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &tid)) { out_s(&o, "bad tid"); goto done; }
        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &addr)) { out_s(&o, "bad addr"); goto done; }
        p = next_tok(e); e = tok_end(p);
        if (p < e && (*p == 'w' || *p == 'W'))
            type = BP_TYPE_W;
        rc = do_arm((int)tid, addr, type, 0);
        if (rc < 0) {
            out_s(&o, "arm_err="); out_d(&o, rc);
        } else {
            out_s(&o, "armed slot="); out_d(&o, rc);
            out_s(&o, " addr="); out_x(&o, addr);
        }
    } else if (tok_eq(p, e, "disarm")) {
        u64 idx = 0;

        p = next_tok(e); e = tok_end(p);
        parse_u64(p, e, &idx);
        rc = do_disarm((int)idx);
        out_s(&o, "disarm rc="); out_d(&o, rc);
    } else if (tok_eq(p, e, "stat")) {
        u64 idx = 0;
        int i;

        p = next_tok(e); e = tok_end(p);
        parse_u64(p, e, &idx);
        if (idx < MAX_SLOTS && g_slots[idx].used) {
            out_s(&o, "slot="); out_d(&o, (long)idx);
            out_s(&o, " hits="); out_d(&o, (long)g_slots[idx].hits);
            out_s(&o, " tid="); out_d(&o, g_slots[idx].tid);
            out_s(&o, " addr="); out_x(&o, g_slots[idx].addr);
            out_s(&o, " type="); out_d(&o, (long)g_slots[idx].type);
        } else {
            out_s(&o, "slot"); out_d(&o, (long)idx); out_s(&o, "=idle");
        }
        out_s(&o, " total="); out_d(&o, (long)g_total);
        out_s(&o, " other="); out_d(&o, (long)g_other);
        out_s(&o, " dbg="); out_d(&o, (long)g_dbg_total);
        for (i = 0; i < MAX_SLOTS; i++) {
            if (!g_slots[i].used)
                continue;
            out_s(&o, " s"); out_d(&o, i); out_s(&o, "="); out_d(&o, (long)g_slots[i].hits);
        }
    } else if (tok_eq(p, e, "dump")) {
        u32 i, n = g_head < RING_N ? g_head : RING_N;

        out_s(&o, "total="); out_d(&o, (long)g_total);
        out_s(&o, " head="); out_d(&o, (long)g_head);
        for (i = 0; i < n; i++) {
            u32 k = (u32)((g_head - 1 - i) % RING_N);

            out_s(&o, " | pc="); out_x(&o, g_ring[k].pc);
            out_s(&o, " x0="); out_x(&o, g_ring[k].x0);
            out_s(&o, " sp="); out_x(&o, g_ring[k].sp);
            out_s(&o, " lr="); out_x(&o, g_ring[k].lr);
            if (i >= 2)
                break;
        }
    } else if (tok_eq(p, e, "raw")) {
        u32 i;

        out_s(&o, "dbg="); out_d(&o, (long)g_dbg_total);
        out_s(&o, " n="); out_d(&o, (long)g_raw_n);
        for (i = 0; i < g_raw_n && i < 4; i++) {
            out_s(&o, " | a0="); out_x(&o, g_raw[i].a0);
            out_s(&o, " a1="); out_x(&o, g_raw[i].a1);
            out_s(&o, " a2="); out_x(&o, g_raw[i].a2);
            out_s(&o, " top="); out_x(&o, g_raw[i].top);
            out_s(&o, " w="); out_d(&o, (long)g_raw[i].which);
        }
    } else if (tok_eq(p, e, "kread")) {
        u64 addr = 0, len = 8;
        char tmp[33];
        long n;
        int i;

        p = next_tok(e); e = tok_end(p);
        if (!parse_u64(p, e, &addr)) { out_s(&o, "bad addr"); goto done; }
        p = next_tok(e); e = tok_end(p);
        if (p < e) parse_u64(p, e, &len);
        if (len > 32) len = 32;
        memset(tmp, 0, sizeof(tmp));
        n = do_kread(addr, tmp, (int)len);
        if (n < 0) {
            out_s(&o, "kread_err="); out_d(&o, n);
        } else {
            out_s(&o, "hex=");
            for (i = 0; i < (int)n; i++) {
                const char *hx = "0123456789abcdef";
                char c2[3];

                c2[0] = hx[((unsigned char)tmp[i] >> 4) & 0xf];
                c2[1] = hx[(unsigned char)tmp[i] & 0xf];
                c2[2] = 0;
                out_s(&o, c2);
            }
        }
    } else if (tok_eq(p, e, "quiet")) {
        g_log_ctl = 0;
        out_s(&o, "log_ctl=0");
    } else if (tok_eq(p, e, "verbose")) {
        g_log_ctl = 1;
        out_s(&o, "log_ctl=1");
    } else if (tok_eq(p, e, "clear")) {
        g_head = 0;
        g_raw_n = 0;
        g_total = 0;
        g_other = 0;
        g_dbg_total = 0;
        memset(g_ring, 0, sizeof(g_ring));
        memset(g_raw, 0, sizeof(g_raw));
        out_s(&o, "cleared");
    } else {
        out_s(&o, "unknown cmd");
    }

done:
    if (g_log_ctl)
        pr_info("twt-hwbp ctl[%s]: %s\n", cmd, buf);
    if (out_msg && outlen > 0) {
        int n = o.len;

        if (n >= outlen)
            n = outlen - 1;
        compat_copy_to_user(out_msg, buf, n + 1);
    }
    return o.len;
}

static long tw_init(const char *args, const char *event, void *__user reserved)
{
    (void)event;
    (void)reserved;
    if (!resolve_syms()) {
        pr_err("twt-hwbp: symbol resolve failed\n");
        return -1;
    }
    memset(g_slots, 0, sizeof(g_slots));
    memset(g_ring, 0, sizeof(g_ring));
    memset(g_raw, 0, sizeof(g_raw));
    g_head = 0;
    g_raw_n = 0;
    g_total = 0;
    g_other = 0;
    g_dbg_total = 0;
    g_hook_installed = 0;
    if (g_log_ctl) {
        pr_info("twt-hwbp: ready args=%s ts=%d se=%d base=%px top=%px\n",
                args ? args : "-", thread_size, stack_end_offset,
                (void *)get_current_stack(), (void *)stack_top());
    }
    return 0;
}

static long tw_exit(void *__user reserved)
{
    int i;

    (void)reserved;
    if (g_hook_installed)
        do_hook(0);
    for (i = 0; i < MAX_SLOTS; i++)
        if (g_slots[i].used)
            do_disarm(i);
    if (g_log_ctl)
        pr_info("twt-hwbp: unloaded\n");
    return 0;
}

KPM_INIT(tw_init);
KPM_CTL0(tw_ctl);
KPM_EXIT(tw_exit);
