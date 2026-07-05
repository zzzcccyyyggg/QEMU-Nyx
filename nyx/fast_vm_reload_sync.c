#include "qemu/osdep.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "exec/memory.h"
#include "qapi/error.h"
#include "qapi/qapi-types-run-state.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "qemu-common.h"

#include "sysemu/kvm.h"
#include "sysemu/kvm_int.h"
#include "sysemu/cpus.h"
#include "sysemu/runstate.h"

#include "fast_vm_reload_sync.h"
#include "nyx/debug.h"
#include "nyx/fast_vm_reload.h"
#include "nyx/helpers.h"
#include "nyx/kvm_nested.h"
#include "nyx/memory_access.h"
#include "nyx/state/state.h"
#include "nyx/state/snapshot_state.h"

extern int save_snapshot(const char *name, Error **errp);
extern int load_snapshot(const char *name, Error **errp);

static void pmb_fast_reload_host_marker(const char *marker)
{
    fprintf(stderr, "[PMB-NYX-HOST] %s\n", marker);
    fflush(stderr);
}

static bool pmb_fast_reload_env_flag(const char *name)
{
    const char *value = getenv(name);

    return value && (!strcmp(value, "1") || !strcmp(value, "true") ||
                     !strcmp(value, "yes") || !strcmp(value, "on"));
}

static void pmb_fast_reload_dump_clock_state(const char *marker)
{
    CPUState *cpu;

    if (!pmb_fast_reload_env_flag("PMB_NYX_TRACE_CLOCK")) {
        return;
    }

    fprintf(stderr,
            "[PMB-NYX-HOST] %s_CLOCK running=%d virtual_ns=%" PRId64
            " virtual_rt_ns=%" PRId64 " host_ns=%" PRId64
            " realtime_ns=%" PRId64 " virtual_deadline_ns=%" PRId64 "\n",
            marker, runstate_is_running(),
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL_RT),
            qemu_clock_get_ns(QEMU_CLOCK_HOST),
            qemu_clock_get_ns(QEMU_CLOCK_REALTIME),
            qemu_clock_deadline_ns_all(QEMU_CLOCK_VIRTUAL,
                                       QEMU_TIMER_ATTR_ALL));
    CPU_FOREACH(cpu) {
        X86CPU      *x86_cpu = X86_CPU(cpu);
        CPUX86State *env     = &x86_cpu->env;

        fprintf(stderr,
                "[PMB-NYX-HOST] %s_CPU cpu=%d stopped=%d stop=%d"
                " tsc=0x%" PRIx64 " tsc_valid=%d tsc_khz=%" PRId64
                " tsc_deadline=0x%" PRIx64 " system_time_msr=0x%" PRIx64
                " wall_clock_msr=0x%" PRIx64 "\n",
                marker, cpu->cpu_index, cpu->stopped, cpu->stop, env->tsc,
                env->tsc_valid, env->tsc_khz, env->tsc_deadline,
                env->system_time_msr, env->wall_clock_msr);
    }
    fflush(stderr);
}

static void pmb_fast_reload_dump_cpu_context(CPUState *cpu, const char *marker)
{
    X86CPU      *x86_cpu = X86_CPU(cpu);
    CPUX86State *env     = &x86_cpu->env;
    uint64_t     rip     = get_rip(cpu);
    uint8_t      code[32];

    fprintf(stderr, "[PMB-NYX-HOST] %s cpu=%d rip=0x%lx rax=0x%lx\n", marker,
            cpu->cpu_index, rip, env->regs[R_EAX]);
    if (read_virtual_memory(rip - 16, code, sizeof(code), cpu)) {
        fprintf(stderr, "[PMB-NYX-HOST] %s_CODE=", marker);
        for (size_t i = 0; i < sizeof(code); i++) {
            fprintf(stderr, "%02x", code[i]);
        }
        fprintf(stderr, "\n");
    } else {
        fprintf(stderr, "[PMB-NYX-HOST] %s_CODE_UNREADABLE\n", marker);
    }
    fflush(stderr);
}

static void adjust_rip(CPUX86State *env, fast_reload_t *snapshot)
{
    /* PT mode relies on a custom kernel which uses 'vmcall' hypercalls instead of
     * vmware-backdoor based hypercalls (via 'out' instructions). 
     */
    if (GET_GLOBAL_STATE()->nyx_pt == true){
        env->eip -= 3; /* vmcall */
    }
    else{
        env->eip -= 1; /* out */
    }
}

fast_vm_reload_sync_t *init_fast_vm_reload_sync(void)
{
    fast_vm_reload_sync_t *self = malloc(sizeof(fast_vm_reload_sync_t));
    memset(self, 0, sizeof(fast_vm_reload_sync_t));

    self->request_exists     = false;
    self->request_exists_pre = false;
    self->current_request    = REQUEST_VOID;
    self->debug_mode         = false;

    /* TODO: only RELOAD_MODE_NO_BLOCK is supported for actual fuzzing */
    self->mode = RELOAD_MODE_NO_BLOCK;

    return self;
}

bool fast_snapshot_exists(fast_vm_reload_sync_t *self, FastReloadRequest type)
{
    assert(self->mode != RELOAD_MODE_DEBUG);

    switch (type) {
    case REQUEST_PRE_EXISTS:
        abort();
    case REQUEST_ROOT_EXISTS:
        return fast_reload_root_created(get_fast_reload_snapshot());
    case REQUEST_TMP_EXISTS:
        return fast_reload_tmp_created(get_fast_reload_snapshot());
    default:
        abort();
    }
}


static inline void perform_task_debug_mode(fast_vm_reload_sync_t *self,
                                           FastReloadRequest      request)
{
    struct Error *errp = NULL;

    switch (request) {
    case REQUEST_SAVE_SNAPSHOT_PRE_FIX_RIP:
        abort();
    case REQUEST_SAVE_SNAPSHOT_PRE:
        vm_stop(RUN_STATE_SAVE_VM);
        save_snapshot("pre_root", &errp);
        qemu_system_shutdown_request(SHUTDOWN_CAUSE_GUEST_SHUTDOWN);
        return; /* return here to skip the vm_start call */
    case REQUEST_SAVE_SNAPSHOT_ROOT_FIX_RIP:
        abort();
    case REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE:
    case REQUEST_SAVE_SNAPSHOT_ROOT:
        vm_stop(RUN_STATE_SAVE_VM);
        save_snapshot("root", &errp);
        break;
    case REQUEST_SAVE_SNAPSHOT_TMP_FIX_RIP:
        abort();
    case REQUEST_SAVE_SNAPSHOT_TMP:
        vm_stop(RUN_STATE_SAVE_VM);
        save_snapshot("tmp", &errp);
        break;
    case REQUEST_LOAD_SNAPSHOT_PRE:
        /* probably never called */
        abort();
        break;
    case REQUEST_LOAD_SNAPSHOT_ROOT:
        vm_stop(RUN_STATE_RESTORE_VM);
        load_snapshot("root", &errp);
        break;
    case REQUEST_LOAD_SNAPSHOT_TMP:
        vm_stop(RUN_STATE_RESTORE_VM);
        load_snapshot("tmp", &errp);
        break;

    default:
        abort();
    }
    if (errp) {
        error_reportf_err(errp, "Error: ");
        errp = NULL;
        abort();
    }
    vm_start();
}

static inline void create_root_snapshot(void)
{
    if (GET_GLOBAL_STATE()->fast_reload_enabled) {
        nyx_debug("===> GET_GLOBAL_STATE()->fast_reload_enabled: TRUE\n");
        if (GET_GLOBAL_STATE()->fast_reload_mode) {
            nyx_debug("===> GET_GLOBAL_STATE()->fast_reload_mode: TRUE\n");
            /* we've loaded an external snapshot folder - so do nothing and don't create any new snapshot files */
        } else {
            nyx_debug("===> GET_GLOBAL_STATE()->fast_reload_mode: FALSE\n");
            /* store the current state as a snapshot folder */
            fast_reload_create_in_memory(get_fast_reload_snapshot());
            fast_reload_serialize_to_file(get_fast_reload_snapshot(),
                                          GET_GLOBAL_STATE()->fast_reload_path, false);

            serialize_root_snapshot_meta_data(GET_GLOBAL_STATE()->fast_reload_path);
        }
    } else {
        nyx_debug("===> GET_GLOBAL_STATE()->fast_reload_enabled: FALSE\n");
        /* so we haven't set a path for our snapshot files - just store everything in memory */
        fast_reload_create_in_memory(get_fast_reload_snapshot());

        /* Even if we don't serialize the snapshot we still want to have the 
         * option to export the meta data of the root snapshot as yaml file.
         * This might be useful for the fuzzing frontend in charge; thus it 
         * is also up to the frontend to set a path for the snapshot directory.
         * If the path is not set, we just skip this step.
         */ 
        if (GET_GLOBAL_STATE()->fast_reload_path != NULL) {
            serialize_root_snapshot_meta_data(GET_GLOBAL_STATE()->fast_reload_path);
        }
    }
}

static inline void perform_task_no_block_mode_locked(fast_vm_reload_sync_t *self,
                                                     FastReloadRequest      request,
                                                     bool iothread_locked)
{
    CPUState    *cpu     = self->request_cpu ? self->request_cpu : qemu_get_cpu(0);
    X86CPU      *x86_cpu = X86_CPU(cpu);
    CPUX86State *env     = &x86_cpu->env;

    if (!iothread_locked) {
        qemu_mutex_lock_iothread();
    }

    switch (request) {
    case REQUEST_SAVE_SNAPSHOT_PRE:
        vm_stop(RUN_STATE_SAVE_VM);
        fast_reload_create_in_memory(get_fast_reload_snapshot());
        fast_reload_serialize_to_file(get_fast_reload_snapshot(),
                                      GET_GLOBAL_STATE()->fast_reload_pre_path, true);

        qemu_system_shutdown_request(SHUTDOWN_CAUSE_GUEST_SHUTDOWN);
        if (!iothread_locked) {
            qemu_mutex_unlock_iothread();
        }
        return; /* return here to skip the vm_start call */
    case REQUEST_SAVE_SNAPSHOT_ROOT_FIX_RIP:
        adjust_rip(env, get_fast_reload_snapshot());
        kvm_arch_put_registers(cpu, KVM_PUT_FULL_STATE);
    case REQUEST_SAVE_SNAPSHOT_ROOT:
        kvm_arch_get_registers(cpu);
        vm_stop(RUN_STATE_SAVE_VM);
        create_root_snapshot();

        fast_reload_restore(get_fast_reload_snapshot());
        break;
    case REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE:
        fprintf(stderr, "[PMB-NYX-HOST] PMB_ROOT_POST_CPU_INDEX=%d\n",
                cpu->cpu_index);
        fflush(stderr);
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_BEFORE_VM_STOP");
        pmb_fast_reload_host_marker("PMB_ROOT_POST_VM_STOP_START");
        vm_stop(RUN_STATE_SAVE_VM);
        pmb_fast_reload_host_marker("PMB_ROOT_POST_VM_STOP_DONE");
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_AFTER_VM_STOP");
        kvm_arch_get_registers(cpu);
        pmb_fast_reload_dump_cpu_context(cpu, "PMB_ROOT_POST_REGS");
        kvm_arch_put_registers(cpu, KVM_PUT_FULL_STATE);
        fprintf(stderr, "[PMB-NYX-HOST] PMB_ROOT_POST_SYNCED_RIP=0x%lx\n",
                get_rip(cpu));
        fflush(stderr);
        pmb_fast_reload_host_marker("PMB_ROOT_POST_CREATE_START");
        create_root_snapshot();
        pmb_fast_reload_host_marker("PMB_ROOT_POST_CREATE_DONE");
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_AFTER_CREATE");
        pmb_fast_reload_host_marker("PMB_ROOT_POST_RESTORE_START");
        fast_reload_restore(get_fast_reload_snapshot());
        pmb_fast_reload_host_marker("PMB_ROOT_POST_RESTORE_DONE");
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_AFTER_RESTORE");
        break;
    case REQUEST_SAVE_SNAPSHOT_TMP_FIX_RIP:
        adjust_rip(env, get_fast_reload_snapshot());
        kvm_arch_put_registers(cpu, KVM_PUT_FULL_STATE);
    case REQUEST_SAVE_SNAPSHOT_TMP:
        fast_reload_create_tmp_snapshot(get_fast_reload_snapshot());
        fast_reload_restore(get_fast_reload_snapshot());
        break;
    case REQUEST_LOAD_SNAPSHOT_PRE:
        abort();
        break;
    case REQUEST_LOAD_SNAPSHOT_ROOT:
    case REQUEST_LOAD_SNAPSHOT_TMP:
        fast_reload_restore(get_fast_reload_snapshot());
        break;
    case REQUEST_SAVE_SNAPSHOT_ROOT_NESTED_FIX_RIP:
        kvm_arch_get_registers(cpu);

        adjust_rip(env, get_fast_reload_snapshot());
        set_nested_rip(cpu, env->eip);
        kvm_arch_put_registers(cpu, KVM_PUT_FULL_STATE);

        kvm_arch_get_registers(cpu);
        vm_stop(RUN_STATE_SAVE_VM);
        create_root_snapshot();

        fast_reload_restore(get_fast_reload_snapshot());
        break;
    default:
        abort();
    }

    if (request == REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE) {
        pmb_fast_reload_host_marker("PMB_ROOT_POST_VM_START");
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_BEFORE_VM_START");
    }
    vm_start();
    if (request == REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE) {
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_AFTER_VM_START");
        pmb_fast_reload_host_marker("PMB_ROOT_POST_RESUME_ALL_START");
    }
    resume_all_vcpus();
    if (request == REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE) {
        pmb_fast_reload_dump_clock_state("PMB_ROOT_POST_AFTER_RESUME_ALL");
        pmb_fast_reload_host_marker("PMB_ROOT_POST_DONE");
    }
    if (!iothread_locked) {
        qemu_mutex_unlock_iothread();
    }
}

static inline void perform_task_no_block_mode(fast_vm_reload_sync_t *self,
                                              FastReloadRequest      request)
{
    perform_task_no_block_mode_locked(self, request, false);
}

static inline void perform_task_block_mode(fast_vm_reload_sync_t *self,
                                           FastReloadRequest      request)
{
    switch (request) {
    case REQUEST_SAVE_SNAPSHOT_PRE_FIX_RIP:
    case REQUEST_SAVE_SNAPSHOT_PRE:
        vm_stop(RUN_STATE_SAVE_VM);
        fast_reload_create_in_memory(get_fast_reload_snapshot());
        fast_reload_serialize_to_file(get_fast_reload_snapshot(),
                                      GET_GLOBAL_STATE()->fast_reload_pre_path, true);
        qemu_system_shutdown_request(SHUTDOWN_CAUSE_GUEST_SHUTDOWN);
        return; /* return here to skip the vm_start call */
    case REQUEST_SAVE_SNAPSHOT_ROOT_FIX_RIP:
    case REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE:
    case REQUEST_SAVE_SNAPSHOT_ROOT:
        /* TODO: fix this */
        vm_stop(RUN_STATE_SAVE_VM);
        create_root_snapshot(); /* TODO: fix this -> broken in ahci mode */
        break;
    case REQUEST_SAVE_SNAPSHOT_TMP_FIX_RIP:
    case REQUEST_SAVE_SNAPSHOT_TMP:
        vm_stop(RUN_STATE_SAVE_VM);
        fast_reload_create_tmp_snapshot(get_fast_reload_snapshot());
        break;
    case REQUEST_LOAD_SNAPSHOT_PRE:
        abort();
        break;
    case REQUEST_LOAD_SNAPSHOT_ROOT:
    case REQUEST_LOAD_SNAPSHOT_TMP:
        vm_stop(RUN_STATE_RESTORE_VM);
        fast_reload_restore(get_fast_reload_snapshot());
        break;
    default:
        abort();
    }
    vm_start();
}

static inline void perform_task(fast_vm_reload_sync_t *self, FastReloadRequest request)
{
    switch (self->mode) {
    case RELOAD_MODE_DEBUG:
        abort();
        perform_task_debug_mode(self, request);
        break;
    case RELOAD_MODE_NO_BLOCK:
        perform_task_no_block_mode(self, request);
        break;
    case RELOAD_MODE_BLOCK:
        perform_task_block_mode(self, request);
        break;
    }
}

void request_fast_vm_reload(fast_vm_reload_sync_t *self, FastReloadRequest request)
{
    assert(!self->request_exists);
    assert(self->current_request == REQUEST_VOID);

    if (self->mode == RELOAD_MODE_NO_BLOCK) {
        CPUState *cpu = qemu_get_cpu(0);
        kvm_arch_get_registers(cpu);
        // perform_task(self, request);
        perform_task_no_block_mode(self, request);
    } else {
        self->current_request    = request;
        self->request_exists     = true;
        self->request_exists_pre = true;
    }
}

void request_fast_vm_reload_deferred(fast_vm_reload_sync_t *self,
                                     FastReloadRequest      request,
                                     CPUState              *cpu)
{
    assert(!self->request_exists);
    assert(self->current_request == REQUEST_VOID);

    self->current_request    = request;
    self->request_exists     = true;
    self->request_exists_pre = true;
    self->request_cpu        = cpu;
}

bool reload_request_exists(fast_vm_reload_sync_t *self)
{
    return self->request_exists_pre;
}

void reload_request_discard_tmp(fast_vm_reload_sync_t *self)
{
    fast_reload_discard_tmp_snapshot(get_fast_reload_snapshot());
}

bool check_if_relood_request_exists_pre(fast_vm_reload_sync_t *self)
{
    /* TODO: always returns false or abort() ? */
    if (self->request_exists_pre) {
        self->request_exists_pre = false;
        if (self->current_request != REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE) {
            abort();
        }

        CPUState    *cpu     = qemu_get_cpu(0);
        X86CPU      *x86_cpu = X86_CPU(cpu);
        CPUX86State *env     = &x86_cpu->env;

        switch (self->current_request) {
        case REQUEST_VOID:
            nyx_abort("%s: REQUEST_VOID requested!\n", __func__);

        case REQUEST_SAVE_SNAPSHOT_PRE_FIX_RIP:
        case REQUEST_SAVE_SNAPSHOT_ROOT_FIX_RIP:
        case REQUEST_SAVE_SNAPSHOT_TMP_FIX_RIP:
            kvm_arch_get_registers(cpu);
            adjust_rip(env, get_fast_reload_snapshot());
            kvm_arch_put_registers(cpu, KVM_PUT_FULL_STATE);
            qemu_system_vmstop_request(RUN_STATE_SAVE_VM);
            break;

        case REQUEST_SAVE_SNAPSHOT_PRE:
        case REQUEST_SAVE_SNAPSHOT_ROOT:
        case REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE:
        case REQUEST_SAVE_SNAPSHOT_TMP:
            qemu_system_vmstop_request(RUN_STATE_SAVE_VM);
            break;

        case REQUEST_SAVE_SNAPSHOT_ROOT_NESTED_FIX_RIP:
        case REQUEST_SAVE_SNAPSHOT_TMP_NESTED_FIX_RIP:
            kvm_arch_get_registers(cpu);
            adjust_rip(env, get_fast_reload_snapshot());
            set_nested_rip(cpu, env->eip);
            kvm_arch_put_registers(cpu, KVM_PUT_FULL_STATE);
            qemu_system_vmstop_request(RUN_STATE_SAVE_VM);

        case REQUEST_LOAD_SNAPSHOT_PRE:
        case REQUEST_LOAD_SNAPSHOT_ROOT:
        case REQUEST_LOAD_SNAPSHOT_TMP:
            qemu_system_vmstop_request(RUN_STATE_RESTORE_VM);
            break;

        default:
            nyx_abort("%s: Unkown request: %d\n", __func__, self->current_request);
        }
        return true;
    }
    return false;
}

bool check_if_relood_request_exists_post(fast_vm_reload_sync_t *self)
{
    if (self->request_exists) {
        FastReloadRequest request = self->current_request;
        self->request_exists      = false;

        assert(self->current_request != REQUEST_VOID);
        self->current_request = REQUEST_VOID;
        if (self->mode == RELOAD_MODE_NO_BLOCK &&
            request == REQUEST_SAVE_SNAPSHOT_ROOT_CONTINUE) {
            perform_task_no_block_mode_locked(self, request, true);
        } else {
            perform_task(self, request);
        }
        self->request_cpu = NULL;

        return true;
    }
    return false;
}
