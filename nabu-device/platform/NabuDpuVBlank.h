// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>

extern "C" void nabu_dpu_vblank_start(void);

namespace NabuDpuVBlank {
constexpr uint64_t MdssPhysical = 0x0ae00000ull;
constexpr uint32_t MdssBytes = 0x6c0b4, Interrupt = 115; // DT SPI 83 + 32.
// All offsets are relative to the MDSS ROOT, not the DPU child at +0x1000.
constexpr uint32_t RootStatus = 0x10, TopEnable = 0x1010;
constexpr uint32_t TopStatus = 0x1014, TopClear = 0x1018;
constexpr uint32_t Intf1 = 0x6b800, Intf2 = 0x6c000;
constexpr uint32_t MasterVSync = 1u << 27, SlaveVSync = 1u << 29;
constexpr uint32_t MasterUnderrun = 1u << 26, SlaveUnderrun = 1u << 28;
constexpr uint32_t Owned = MasterVSync | SlaveVSync | MasterUnderrun | SlaveUnderrun;

enum Fault : uint32_t {
    None = 0, RegisterIo = 1, TimingStopped = 2, ForeignRoot = 4,
    ForeignTop = 8, UnhandledMdp = 16, CounterDiscontinuity = 32
};
struct Sample {
    // Number of master frame advances observed since start, initially zero.
    // Coalesced IRQs may advance by more than one; never manufacture callbacks
    // for the missing frames. Slave-only IRQs do not advance this sequence.
    uint64_t masterSequence;
    // mach_absolute_time at IRQ entry, not a reconstructed scan-start time.
    // masterTimestamp stays zero until the first actual master advancement.
    uint64_t masterTimestamp, irqTimestamp, irqCount;
    uint64_t vsync[2], underrun[2], spurious;
    // Sequential MMIO observations, not an atomic dual-interface snapshot.
    uint32_t frame[2], line[2], rootStatus, topStatus, topEnable, fault;
};

// Register engine shared verbatim by the kernel IRQ and host fault fixtures.
// Caller serializes accesses, with GIC115 masked during prepare/enable/disable.
// No allocation, sleeping, logging, callbacks or timer events occur here.
namespace Core {
struct Io {
    void *cookie;
    bool (*read32)(void *, uint32_t offset, uint32_t *);
    bool (*write32)(void *, uint32_t offset, uint32_t);
    bool (*barrier)(void *); // Complete posted MMIO writes before GIC EOI.
};
struct State {
    Sample sample;
    uint32_t countedMaster;
    bool prepared, enabled;
};
uint32_t prepare(const Io &, State &);
uint32_t enable(const Io &, State &);
uint32_t disable(const Io &, State &);
uint32_t rearm(const Io &, State &);
// Return whether the worker should observe this event. On sample.fault the
// binding MUST mask GIC115 before returning from the interrupt. It must not
// clear any foreign device source or report a successful native vblank.
bool interrupt(const Io &, State &, uint64_t irqTimestamp);
}

enum Status : int32_t {
    StatusOk = 0,
    StatusTimeout = -5,
    StatusInvalidState = -6,
    StatusIoError = -7,
    StatusMapFailed = -10,
    StatusPrepareFailed = -11,
    StatusEnableFailed = -12,
};

struct SpiOps {
    void *cookie;
    int32_t (*attach)(void *, uint32_t intid, bool edge, void (*cb)(void *), void *cb_ctx,
                      uint32_t *readback, uint64_t *router);
    int32_t (*mask)(void *, uint32_t intid, void (*cb)(void *), void *cb_ctx, unsigned timeout_ms);
    int32_t (*unmask)(void *, uint32_t intid, void (*cb)(void *), void *cb_ctx, unsigned timeout_ms);
    int32_t (*detach)(void *, uint32_t intid, void (*cb)(void *), void *cb_ctx, unsigned timeout_ms);
};

struct OsOps {
    void *cookie;
    bool (*map_mdss)(void *);
    void (*unmap_mdss)(void *);
    uint64_t (*now_ticks)(void *);
    uint64_t (*now_ms)(void *);
    void (*sleep_ms)(void *, unsigned ms);
    void (*wake)(void *);
    void (*wait_wake)(void *);
    void (*log_event)(void *, const Sample &, int32_t status, bool faulted);
};

// Target lifecycle wrapper around Core. Always attaches INTID 115 via deferred
// SPI ownership BEFORE touching MDSS registers, keeps ISR allocation/sleep/log-
// free, masks forever on fault, and retains mappings on teardown timeouts.
struct Binding {
    Core::Io io;
    SpiOps spi;
    OsOps os;
    Core::State state;
    Sample published;
    uint32_t published_seq;
    uint32_t accepting;
    uint32_t pending;
    uint32_t rearm_needed;
    uint32_t faulted;
    uint32_t stopping;
    uint32_t worker_running;
    uint32_t worker_stopped;
    uint32_t gic_attached;
    uint32_t mdss_mapped;
    uint32_t retained;
    uint32_t readback;
    uint64_t router;
    uint32_t log_interval_ms;
    uint64_t last_log_ms;
    bool logged_first_master;

    void init(const Core::Io &io_ops, const SpiOps &spi_ops, const OsOps &os_ops,
              uint32_t log_ms = 5000);
    int32_t start(unsigned timeout_ms);
    void workerLoop();
    void workerStep();
    int32_t stop(unsigned timeout_ms);
    bool latest(Sample *out) const;
    void publishSample(const Sample &sample);
    static void isrTrampoline(void *context);
};
}

extern "C" bool nabu_dpu_vblank_latest(NabuDpuVBlank::Sample *out);
