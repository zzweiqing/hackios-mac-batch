// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef XNU_NABU_DPU_VBLANK
#define XNU_NABU_DPU_VBLANK 0
#endif
#if XNU_NABU_DPU_VBLANK != 0 && XNU_NABU_DPU_VBLANK != 1
#error XNU_NABU_DPU_VBLANK_must_be_zero_or_one
#endif
#include "NabuDpuVBlank.h"
#ifndef NABU_DPU_VBLANK_SOURCE_ID
#if XNU_NABU_DPU_VBLANK
#error Enabled_dpu_vblank_requires_bound_source_identity
#else
#define NABU_DPU_VBLANK_SOURCE_ID "unbound-default-off"
#endif
#endif

extern "C" {
extern __attribute__((used)) const char nabu_dpu_vblank_identity[] =
    "NABUDPUVBLANK_SOURCE_SHA256=" NABU_DPU_VBLANK_SOURCE_ID;
extern __attribute__((used)) const uint32_t nabu_dpu_vblank_build_policy[4] = {
    XNU_NABU_DPU_VBLANK, NabuDpuVBlank::Interrupt,
    static_cast<uint32_t>(NabuDpuVBlank::MdssPhysical), NabuDpuVBlank::MdssBytes
};
}

namespace NabuDpuVBlank { namespace Core {
static uint32_t counters(const Io &io, Sample &s) {
    uint32_t timing[2], frame[2], line[2];
    if (!io.read32(io.cookie, Intf1, &timing[0]) ||
        !io.read32(io.cookie, Intf2, &timing[1])) return RegisterIo;
    // GPU185: COUNT_EN reads zero with live frame/line counters. Android's
    // get_status gates only on timing-engine enable; do not write COUNT_EN.
    if (!(timing[0] & 1) || !(timing[1] & 1)) return TimingStopped;
    if (!io.read32(io.cookie, Intf1 + 0xac, &frame[0]) ||
        !io.read32(io.cookie, Intf1 + 0xb0, &line[0]) ||
        !io.read32(io.cookie, Intf2 + 0xac, &frame[1]) ||
        !io.read32(io.cookie, Intf2 + 0xb0, &line[1])) return RegisterIo;
    for (unsigned i = 0; i < 2; ++i) { s.frame[i] = frame[i]; s.line[i] = line[i]; }
    return None;
}
static bool acknowledge(const Io &io, uint32_t bits) {
    return !bits || (io.write32(io.cookie, TopClear, bits & Owned) && io.barrier(io.cookie));
}
uint32_t disable(const Io &io, State &s) {
    s.enabled = false;
    uint32_t enabled, after, status;
    if (!io.read32(io.cookie, TopEnable, &enabled) ||
        !io.write32(io.cookie, TopEnable, enabled & ~Owned) || !io.barrier(io.cookie) ||
        !io.read32(io.cookie, TopEnable, &after) || (after & Owned) ||
        !io.read32(io.cookie, TopStatus, &status) || !acknowledge(io, status & Owned))
        s.sample.fault |= RegisterIo;
    else { s.sample.topEnable = after; s.sample.topStatus = status; }
    return s.sample.fault;
}
uint32_t prepare(const Io &io, State &s) {
    s = {};
    s.sample.fault = counters(io, s.sample);
    if (s.sample.fault) return s.sample.fault;
    // Remove inherited stale owned interrupts before seeding the counter. A
    // pending bit from before attach must not invent the first delivered frame.
    if (disable(io, s)) return s.sample.fault;
    s.sample.fault = counters(io, s.sample);
    if (s.sample.fault) return s.sample.fault;
    s.countedMaster = s.sample.frame[0];
    s.prepared = true;
    return None;
}
uint32_t enable(const Io &io, State &s) {
    if (!s.prepared || s.sample.fault) return s.sample.fault ? s.sample.fault : RegisterIo;
    uint32_t before, after;
    if (!io.read32(io.cookie, TopEnable, &before) ||
        !io.write32(io.cookie, TopEnable, before | Owned) || !io.barrier(io.cookie) ||
        !io.read32(io.cookie, TopEnable, &after) || (after & Owned) != Owned) {
        s.sample.fault |= RegisterIo; return s.sample.fault;
    }
    s.sample.topEnable = after;
    s.enabled = true;
    return None;
}
uint32_t rearm(const Io &io, State &s) {
    if (!s.prepared || s.enabled || s.sample.fault)
        return s.sample.fault ? s.sample.fault : RegisterIo;
    // No MMIO IRQ ran while XINs were halted. Record and clear the latched
    // source, then seed from the live counters after the caller resumed XINs.
    // Keep previous sequence/timestamps; only a subsequent IRQ advances them.
    if (!io.read32(io.cookie, TopStatus, &s.sample.topStatus) ||
        !acknowledge(io, s.sample.topStatus & Owned)) {
        s.sample.fault |= RegisterIo; return s.sample.fault;
    }
    s.sample.fault |= counters(io, s.sample);
    if (s.sample.fault) return s.sample.fault;
    s.countedMaster = s.sample.frame[0];
    return enable(io, s);
}
bool interrupt(const Io &io, State &state, uint64_t irqTimestamp) {
    if (!state.enabled) return false;
    Sample &s = state.sample;
    ++s.irqCount; s.irqTimestamp = irqTimestamp;
    if (!io.read32(io.cookie, RootStatus, &s.rootStatus) ||
        !io.read32(io.cookie, TopStatus, &s.topStatus) ||
        !io.read32(io.cookie, TopEnable, &s.topEnable)) {
        s.fault |= RegisterIo; return true;
    }
    const uint32_t pending = s.topStatus & s.topEnable;
    const uint32_t owned = pending & Owned;
    if (s.rootStatus & ~1u) s.fault |= ForeignRoot;
    if (pending & ~Owned) s.fault |= ForeignTop;
    // Other MDP groups share root bit0. They are not ours to clear. If an
    // unknown group coincides with an owned event, the residual level triggers
    // again and is masked here on the next dispatch, without a broad ACK.
    if ((s.rootStatus & 1) && !pending) s.fault |= UnhandledMdp;
    if (!acknowledge(io, owned)) { s.fault |= RegisterIo; return true; }
    if (!owned) { if (!s.fault) ++s.spurious; return s.fault != None; }
    if (owned & MasterUnderrun) ++s.underrun[0];
    if (owned & SlaveUnderrun) ++s.underrun[1];
    if (owned & MasterVSync) ++s.vsync[0];
    if (owned & SlaveVSync) ++s.vsync[1];
    s.fault |= counters(io, s);
    if (!s.fault && (owned & MasterVSync)) {
        // Keep the counted master independent of slave-only counter samples.
        const uint32_t delta = s.frame[0] - state.countedMaster;
        if (delta >= 0x80000000u) s.fault |= CounterDiscontinuity;
        else if (delta) {
            s.masterSequence += delta; s.masterTimestamp = irqTimestamp;
            state.countedMaster = s.frame[0];
        }
    }
    return true;
}
} } // namespace NabuDpuVBlank::Core

namespace NabuDpuVBlank {

static uint32_t elapsedMs(uint64_t now, uint64_t deadline) {
    return now >= deadline ? 0u : static_cast<uint32_t>(deadline - now);
}

void Binding::init(const Core::Io &io_ops, const SpiOps &spi_ops, const OsOps &os_ops,
                   uint32_t log_ms) {
    io = io_ops;
    spi = spi_ops;
    os = os_ops;
    state = {};
    published = {};
    published_seq = 0;
    accepting = 0;
    pending = 0;
    rearm_needed = 0;
    faulted = 0;
    stopping = 0;
    worker_running = 0;
    worker_stopped = 0;
    gic_attached = 0;
    mdss_mapped = 0;
    retained = 0;
    readback = 0;
    router = 0;
    log_interval_ms = log_ms;
    last_log_ms = 0;
    logged_first_master = false;
}

void Binding::publishSample(const Sample &sample) {
    const uint32_t next = __atomic_load_n(&published_seq, __ATOMIC_RELAXED) + 1u;
    __atomic_store_n(&published_seq, next, __ATOMIC_RELEASE);
    published = sample;
    __atomic_store_n(&published_seq, next + 1u, __ATOMIC_RELEASE);
}

bool Binding::latest(Sample *out) const {
    if (!out) return false;
    for (;;) {
        const uint32_t before = __atomic_load_n(&published_seq, __ATOMIC_ACQUIRE);
        if (before & 1u) continue;
        if (before == 0u) return false;
        const Sample copy = published;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const uint32_t after = __atomic_load_n(&published_seq, __ATOMIC_ACQUIRE);
        if (before == after) {
            *out = copy;
            return copy.fault == None;
        }
    }
}

void Binding::isrTrampoline(void *context) {
    if (!context) return;
    Binding *self = static_cast<Binding *>(context);
    if (__atomic_load_n(&self->accepting, __ATOMIC_ACQUIRE) == 0u ||
        __atomic_load_n(&self->stopping, __ATOMIC_ACQUIRE) != 0u ||
        __atomic_load_n(&self->faulted, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }
    const uint64_t ts = self->os.now_ticks ? self->os.now_ticks(self->os.cookie) : 0ULL;
    const bool notify = Core::interrupt(self->io, self->state, ts);
    self->publishSample(self->state.sample);
    if (self->state.sample.fault != None) {
        __atomic_store_n(&self->accepting, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->faulted, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->pending, 1u, __ATOMIC_RELEASE);
    } else if (notify) {
        __atomic_store_n(&self->rearm_needed, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->pending, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&self->rearm_needed, 1u, __ATOMIC_RELEASE);
    }
    if (self->os.wake) self->os.wake(self->os.cookie);
}

int32_t Binding::start(unsigned timeout_ms) {
    if (!io.read32 || !io.write32 || !io.barrier ||
        !spi.attach || !spi.mask || !spi.unmask || !spi.detach) {
        return StatusInvalidState;
    }
    // Own INTID 115 in deferred (initially masked) mode BEFORE any MDSS I/O.
    int32_t rc = spi.attach(spi.cookie, Interrupt, false, isrTrampoline, this,
                            &readback, &router);
    if (rc != 0) return rc;
    __atomic_store_n(&gic_attached, 1u, __ATOMIC_RELEASE);

    if (os.map_mdss && !os.map_mdss(os.cookie)) {
        if (spi.detach(spi.cookie, Interrupt, isrTrampoline, this, timeout_ms) == 0) {
            __atomic_store_n(&gic_attached, 0u, __ATOMIC_RELEASE);
        } else {
            __atomic_store_n(&retained, 1u, __ATOMIC_RELEASE);
        }
        return StatusMapFailed;
    }
    __atomic_store_n(&mdss_mapped, 1u, __ATOMIC_RELEASE);

    auto cleanupStartFailure = [&](int32_t status) -> int32_t {
        Core::disable(io, state);
        publishSample(state.sample);
        if (spi.detach(spi.cookie, Interrupt, isrTrampoline, this, timeout_ms) == 0) {
            __atomic_store_n(&gic_attached, 0u, __ATOMIC_RELEASE);
            if (os.unmap_mdss && __atomic_load_n(&mdss_mapped, __ATOMIC_ACQUIRE)) {
                os.unmap_mdss(os.cookie);
                __atomic_store_n(&mdss_mapped, 0u, __ATOMIC_RELEASE);
            }
        } else {
            __atomic_store_n(&retained, 1u, __ATOMIC_RELEASE);
        }
        return status;
    };

    if (Core::prepare(io, state) != None) {
        publishSample(state.sample);
        return cleanupStartFailure(StatusPrepareFailed);
    }
    if (Core::enable(io, state) != None) {
        publishSample(state.sample);
        return cleanupStartFailure(StatusEnableFailed);
    }
    publishSample(state.sample);
    last_log_ms = os.now_ms ? os.now_ms(os.cookie) : 0ULL;
    __atomic_store_n(&accepting, 1u, __ATOMIC_RELEASE);
    rc = spi.unmask(spi.cookie, Interrupt, isrTrampoline, this, timeout_ms);
    if (rc != 0) {
        __atomic_store_n(&accepting, 0u, __ATOMIC_RELEASE);
        return cleanupStartFailure(rc);
    }
    return StatusOk;
}

void Binding::workerStep() {
    const bool had_pending = __atomic_exchange_n(&pending, 0u, __ATOMIC_ACQ_REL) != 0u;
    const bool need_rearm = __atomic_exchange_n(&rearm_needed, 0u, __ATOMIC_ACQ_REL) != 0u;

    if (__atomic_load_n(&faulted, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&accepting, 0u, __ATOMIC_RELEASE);
        if (__atomic_load_n(&gic_attached, __ATOMIC_ACQUIRE)) {
            spi.mask(spi.cookie, Interrupt, isrTrampoline, this, 1000);
        }
        Core::disable(io, state);
        publishSample(state.sample);
        if (os.log_event) os.log_event(os.cookie, state.sample, StatusIoError, true);
        return;
    }

    Sample snap{};
    latest(&snap);
    if (had_pending && os.log_event) {
        const uint64_t now = os.now_ms ? os.now_ms(os.cookie) : 0ULL;
        const bool first_master = !logged_first_master && snap.masterSequence > 0u;
        const bool interval_elapsed = !os.now_ms || (now >= last_log_ms && (now - last_log_ms) >= log_interval_ms);
        if (first_master || interval_elapsed) {
            last_log_ms = now;
            if (snap.masterSequence > 0u) logged_first_master = true;
            os.log_event(os.cookie, snap, StatusOk, false);
        }
    }

    if ((need_rearm || had_pending) &&
        __atomic_load_n(&stopping, __ATOMIC_ACQUIRE) == 0u &&
        __atomic_load_n(&faulted, __ATOMIC_ACQUIRE) == 0u &&
        __atomic_load_n(&gic_attached, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&accepting, 1u, __ATOMIC_RELEASE);
        const int32_t rc = spi.unmask(spi.cookie, Interrupt, isrTrampoline, this, 1000);
        if (rc != 0) {
            __atomic_store_n(&accepting, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&faulted, 1u, __ATOMIC_RELEASE);
            spi.mask(spi.cookie, Interrupt, isrTrampoline, this, 1000);
            Core::disable(io, state);
            state.sample.fault |= RegisterIo;
            publishSample(state.sample);
            if (os.log_event) os.log_event(os.cookie, state.sample, rc, true);
        }
    }
}

void Binding::workerLoop() {
    __atomic_store_n(&worker_running, 1u, __ATOMIC_RELEASE);
    for (;;) {
        while (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) == 0u &&
               __atomic_load_n(&pending, __ATOMIC_ACQUIRE) == 0u &&
               __atomic_load_n(&rearm_needed, __ATOMIC_ACQUIRE) == 0u &&
               __atomic_load_n(&faulted, __ATOMIC_ACQUIRE) == 0u) {
            if (!os.wait_wake) {
                __atomic_store_n(&worker_stopped, 1u, __ATOMIC_RELEASE);
                return;
            }
            os.wait_wake(os.cookie);
        }
        if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0u) break;
        workerStep();
        if (__atomic_load_n(&faulted, __ATOMIC_ACQUIRE) != 0u ||
            __atomic_load_n(&stopping, __ATOMIC_ACQUIRE) != 0u) {
            break;
        }
    }
    __atomic_store_n(&worker_stopped, 1u, __ATOMIC_RELEASE);
}

int32_t Binding::stop(unsigned timeout_ms) {
    __atomic_store_n(&stopping, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&accepting, 0u, __ATOMIC_RELEASE);
    if (os.wake) os.wake(os.cookie);

    const uint64_t now = os.now_ms ? os.now_ms(os.cookie) : 0ULL;
    const uint64_t deadline = now + timeout_ms;

    if (__atomic_load_n(&worker_running, __ATOMIC_ACQUIRE) != 0u) {
        for (unsigned polls = 0; __atomic_load_n(&worker_stopped, __ATOMIC_ACQUIRE) == 0u; ++polls) {
            const uint64_t cur = os.now_ms ? os.now_ms(os.cookie) : 0ULL;
            if (polls >= timeout_ms || (os.now_ms && cur >= deadline)) {
                if (__atomic_load_n(&gic_attached, __ATOMIC_ACQUIRE) && spi.mask) {
                    spi.mask(spi.cookie, Interrupt, isrTrampoline, this, 0);
                }
                __atomic_store_n(&retained, 1u, __ATOMIC_RELEASE);
                return StatusTimeout;
            }
            if (os.sleep_ms) os.sleep_ms(os.cookie, 1);
            if (os.wake) os.wake(os.cookie);
        }
    }

    if (__atomic_load_n(&gic_attached, __ATOMIC_ACQUIRE) != 0u) {
        const unsigned remaining = os.now_ms ? elapsedMs(os.now_ms(os.cookie), deadline) : timeout_ms;
        const int32_t mask_rc = spi.mask(spi.cookie, Interrupt, isrTrampoline, this, remaining);
        if (mask_rc != 0) {
            __atomic_store_n(&retained, 1u, __ATOMIC_RELEASE);
            return mask_rc;
        }
        if (__atomic_load_n(&mdss_mapped, __ATOMIC_ACQUIRE) != 0u) {
            Core::disable(io, state);
            publishSample(state.sample);
        }
        const unsigned detach_remaining = os.now_ms ? elapsedMs(os.now_ms(os.cookie), deadline) : timeout_ms;
        const int32_t detach_rc = spi.detach(spi.cookie, Interrupt, isrTrampoline, this, detach_remaining);
        if (detach_rc != 0) {
            // Retain object and MMIO mapping on detach timeout to prevent UAF.
            __atomic_store_n(&retained, 1u, __ATOMIC_RELEASE);
            return detach_rc;
        }
        __atomic_store_n(&gic_attached, 0u, __ATOMIC_RELEASE);
    }

    if (__atomic_load_n(&mdss_mapped, __ATOMIC_ACQUIRE) != 0u) {
        if (os.unmap_mdss) os.unmap_mdss(os.cookie);
        __atomic_store_n(&mdss_mapped, 0u, __ATOMIC_RELEASE);
    }
    return StatusOk;
}

} // namespace NabuDpuVBlank

#if !defined(NABU_DPU_VBLANK_HOST_TEST) && XNU_NABU_DPU_VBLANK
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <mach/mach_time.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>

extern "C" {
int32_t armcpu_spi_attach_deferred(uint32_t, bool, void (*)(void *), void *, uint32_t *, uint64_t *);
int32_t armcpu_spi_mask(uint32_t, void (*)(void *), void *, unsigned);
int32_t armcpu_spi_unmask(uint32_t, void (*)(void *), void *, unsigned);
int32_t armcpu_spi_detach(uint32_t, void (*)(void *), void *, unsigned);
kern_return_t thread_terminate(thread_t);
}

namespace {
struct KernelContext {
    NabuDpuVBlank::Binding binding;
    IOMemoryMap *mapping;
    volatile uint8_t *mdss_base;
    uint32_t signaled;
    uint32_t interval_ms;
    uint32_t started;
};

KernelContext gVBlankContext{};

bool kernelMapMdss(void *cookie) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    if (ctx->mdss_base) return true;
    IODeviceMemory *mem = IODeviceMemory::withRange(NabuDpuVBlank::MdssPhysical, NabuDpuVBlank::MdssBytes);
    if (!mem) return false;
    IOMemoryMap *map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < NabuDpuVBlank::MdssBytes) {
        if (map) map->release();
        return false;
    }
    ctx->mapping = map;
    ctx->mdss_base = reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress());
    return true;
}

void kernelUnmapMdss(void *cookie) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    ctx->mdss_base = nullptr;
    if (ctx->mapping) {
        ctx->mapping->release();
        ctx->mapping = nullptr;
    }
}

bool kernelRead32(void *cookie, uint32_t offset, uint32_t *out) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    if (!ctx->mdss_base || (offset & 3u) != 0u || offset > NabuDpuVBlank::MdssBytes - 4u) {
        return false;
    }
    *out = *reinterpret_cast<const volatile uint32_t *>(ctx->mdss_base + offset);
#if defined(__aarch64__)
    __asm__ volatile("dmb oshld" ::: "memory");
#endif
    return true;
}

bool kernelWrite32(void *cookie, uint32_t offset, uint32_t value) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    if (!ctx->mdss_base || (offset & 3u) != 0u || offset > NabuDpuVBlank::MdssBytes - 4u) {
        return false;
    }
    *reinterpret_cast<volatile uint32_t *>(ctx->mdss_base + offset) = value;
    return true;
}

bool kernelBarrier(void *) {
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
    return true;
}

int32_t kernelSpiAttach(void *, uint32_t intid, bool edge, void (*cb)(void *), void *cb_ctx,
                        uint32_t *readback, uint64_t *router) {
    return armcpu_spi_attach_deferred(intid, edge, cb, cb_ctx, readback, router);
}

int32_t kernelSpiMask(void *, uint32_t intid, void (*cb)(void *), void *cb_ctx, unsigned timeout_ms) {
    return armcpu_spi_mask(intid, cb, cb_ctx, timeout_ms);
}

int32_t kernelSpiUnmask(void *, uint32_t intid, void (*cb)(void *), void *cb_ctx, unsigned timeout_ms) {
    return armcpu_spi_unmask(intid, cb, cb_ctx, timeout_ms);
}

int32_t kernelSpiDetach(void *, uint32_t intid, void (*cb)(void *), void *cb_ctx, unsigned timeout_ms) {
    return armcpu_spi_detach(intid, cb, cb_ctx, timeout_ms);
}

uint64_t kernelNowTicks(void *) { return mach_absolute_time(); }

uint64_t kernelNowMs(void *) {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}

void kernelSleepMs(void *, unsigned ms) { IOSleep(ms); }

void kernelWake(void *cookie) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    __atomic_store_n(&ctx->signaled, 1u, __ATOMIC_RELEASE);
    thread_wakeup(reinterpret_cast<event_t>(&ctx->signaled));
}

void kernelWaitWake(void *cookie) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    for (;;) {
        assert_wait(reinterpret_cast<event_t>(&ctx->signaled), THREAD_UNINT);
        if (__atomic_exchange_n(&ctx->signaled, 0u, __ATOMIC_ACQ_REL) != 0u) {
            clear_wait(current_thread(), THREAD_AWAKENED);
            return;
        }
        thread_block(THREAD_CONTINUE_NULL);
    }
}

void kernelLogEvent(void *, const NabuDpuVBlank::Sample &sample, int32_t status, bool faulted) {
    IOLog("NABU DPU VBLANK %s seq=%llu irqs=%llu vsync=%u/%u underrun=%u/%u spurious=%llu "
          "frame=%u/%u line=%u/%u root=%#x top=%#x en=%#x fault=%#x status=%#x runtime_qualified=0\n",
          faulted ? "fault" : "tick",
          static_cast<unsigned long long>(sample.masterSequence),
          static_cast<unsigned long long>(sample.irqCount),
          static_cast<unsigned>(sample.vsync[0]), static_cast<unsigned>(sample.vsync[1]),
          static_cast<unsigned>(sample.underrun[0]), static_cast<unsigned>(sample.underrun[1]),
          static_cast<unsigned long long>(sample.spurious),
          sample.frame[0], sample.frame[1], sample.line[0], sample.line[1],
          sample.rootStatus, sample.topStatus, sample.topEnable, sample.fault,
          static_cast<unsigned>(status));
}

void vblankWorkerThread(void *cookie, wait_result_t) {
    KernelContext *ctx = static_cast<KernelContext *>(cookie);
    const NabuDpuVBlank::Core::Io io = {ctx, kernelRead32, kernelWrite32, kernelBarrier};
    const NabuDpuVBlank::SpiOps spi = {ctx, kernelSpiAttach, kernelSpiMask, kernelSpiUnmask, kernelSpiDetach};
    const NabuDpuVBlank::OsOps os = {
        ctx, kernelMapMdss, kernelUnmapMdss, kernelNowTicks, kernelNowMs,
        kernelSleepMs, kernelWake, kernelWaitWake, kernelLogEvent
    };

    int32_t rc = NabuDpuVBlank::StatusInvalidState;
    for (unsigned attempt = 0; attempt < 200; ++attempt) {
        ctx->binding.init(io, spi, os, ctx->interval_ms);
        rc = ctx->binding.start(1000);
        if (rc != kIOReturnNotReady) break;
        IOSleep(100);
    }
    if (rc != NabuDpuVBlank::StatusOk) {
        IOLog("NABU DPU VBLANK start aborted status=%#x fault=%#x retained=%u\n",
              static_cast<unsigned>(rc), ctx->binding.state.sample.fault, ctx->binding.retained);
        thread_terminate(current_thread());
        return;
    }
    IOLog("NABU DPU VBLANK active intid=%u rb=%#x route=0x%llx interval_ms=%u runtime_qualified=0\n",
          NabuDpuVBlank::Interrupt, ctx->binding.readback,
          static_cast<unsigned long long>(ctx->binding.router), ctx->interval_ms);
    ctx->binding.workerLoop();
    IOLog("NABU DPU VBLANK stopped fault=%#x; GIC115 masked\n", ctx->binding.state.sample.fault);
    thread_terminate(current_thread());
}
} // namespace

extern "C" void nabu_dpu_vblank_start(void) {
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("nabu-dpu-vblank", &enabled, sizeof(enabled)) || enabled != 1) {
        return;
    }
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gVBlankContext.started, &expected, 1u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    uint32_t interval_ms = 5000;
    if (PE_parse_boot_argn("nabu-dpu-vblank-ms", &interval_ms, sizeof(interval_ms))) {
        if (interval_ms < 1000u) interval_ms = 1000u;
        if (interval_ms > 60000u) interval_ms = 60000u;
    }
    gVBlankContext.interval_ms = interval_ms;
    thread_t thread = nullptr;
    const kern_return_t rc = kernel_thread_start(vblankWorkerThread, &gVBlankContext, &thread);
    if (rc != KERN_SUCCESS) {
        __atomic_store_n(&gVBlankContext.started, 0u, __ATOMIC_RELEASE);
        IOLog("NABU DPU VBLANK worker creation failed status=%d\n", rc);
        return;
    }
    thread_deallocate(thread);
}

extern "C" bool nabu_dpu_vblank_latest(NabuDpuVBlank::Sample *out) {
    if (!__atomic_load_n(&gVBlankContext.started, __ATOMIC_ACQUIRE)) {
        if (out) *out = {};
        return false;
    }
    return gVBlankContext.binding.latest(out);
}
#else
extern "C" void nabu_dpu_vblank_start(void) {}
extern "C" bool nabu_dpu_vblank_latest(NabuDpuVBlank::Sample *out) {
    if (out) *out = {};
    return false;
}
#endif
