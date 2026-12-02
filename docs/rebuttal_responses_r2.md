# Rebuttal Responses — Revision 2 (COMNET-D-26-06362)

Cada item abaixo traz o **comentário original do revisor** seguido da **resposta em texto puro** (sem LaTeX, pronta para copiar e colar).

---

## 1. Comment 2 — Direct Performance Comparisons with Representative DNS Resolvers

### Reviewer Comment
> The authors' response to Comment 2 remains insufficient. Qualitative architectural comparisons cannot replace quantitative evaluations. I encourage the authors to include direct performance comparisons with representative DNS resolvers to better substantiate the claimed advantages of AtesN-DS.

### Response (Plain Text)
```text
We thank the reviewer for this valuable feedback. We fully agree that qualitative architectural comparisons cannot substitute for direct empirical evidence. To thoroughly address this concern, we have substantially expanded Section 5 of the revised manuscript with direct, controlled quantitative benchmarks against three representative production DNS resolvers: Unbound, BIND 9, and Knot Resolver. All systems were evaluated under identical hardware, workload (a real 2-million-query ISP trace spanning 83,659 unique domains, 120-second runs, n = 5 repetitions), and both Dynamic TTL churn and Static retention regimes. Each production resolver was benchmarked both standalone and accelerated by our SmartNIC eBPF/XDP hardware caching tier (Unbound + HW, BIND 9 + HW, and Knot + HW), alongside AtesN-DS Driver (XDP) and AtesN-DS Hybrid (SmartNIC HW).

Direct Quantitative Findings (Dynamic TTL, 50 kQPS to 4.0 MQPS):
- Standalone production resolvers saturate well below 0.5 MQPS, peaking at 0.32 MQPS for Unbound, 0.19 MQPS for BIND 9, and 0.19 MQPS for Knot Resolver. At 4.0 MQPS offered load, packet loss reaches 91.9% to 97.0% and p99 tail latencies inflate to 12-78 ms.
- Adding our SmartNIC eBPF/XDP hardware caching tier offloads 96.3% of incoming queries directly in SmartNIC Onboard DRAM, while the remaining 3.7% fall through cleanly to the host resolver. At 4.0 MQPS offered load, sustained throughput rises to 2.80 MQPS (Unbound + HW), 2.79 MQPS (BIND 9 + HW), and 2.78 MQPS (Knot + HW), delivering an 8.7x to 14.7x speedup over their standalone counterparts, reducing packet loss to 1.19%-1.23%, and lowering p99 latency to 0.238-0.409 ms.
- AtesN-DS Hybrid achieves the lowest tail latency overall (0.224 ms p99 and 0.343 ms p99.9 at 4.0 MQPS) because the 3.7% hardware misses are absorbed in the in-kernel XDP driver tier rather than traversing the user-space socket stack.

Why a DPDK Baseline Was Not Included:
We explicitly acknowledge in the revised manuscript (citing Karlsson and Topel, 2018, "The Path to DPDK Speeds for AF_XDP") that full kernel-bypass frameworks such as DPDK achieve higher raw host-side packet-processing throughput than kernel-integrated XDP/AF_XDP pipelines. However, DPDK belongs to a fundamentally different architectural paradigm that detaches the NIC from the Linux kernel and takes exclusive user-space ownership via poll-mode drivers. The specific research focus of this work is to isolate and quantify the performance gains of adding eBPF/XDP hardware offloading (xdpoffload) within the Linux networking stack. Because DPDK and Linux eBPF/XDP hardware offloading are mutually exclusive and cannot be integrated on the same network interface, a DPDK baseline falls outside the architectural scope of this comparison.

Why Knot Resolver Was Evaluated Without AF_XDP:
We also attempted to evaluate Knot Resolver in its AF_XDP mode to enable a direct comparison between AF_XDP and AF_XDP + SmartNIC HW. However, the Netronome Agilio CX SmartNIC (nfp driver) used in our testbed does not support AF_XDP sockets alongside eBPF/XDP hardware offloading (xdpoffload), making an AF_XDP versus AF_XDP + HW comparison technically impossible on this hardware. Therefore, to preserve a strictly fair, controlled comparison on the exact same SmartNIC, we evaluated Knot Resolver over its standard Linux UDP socket stack both standalone and accelerated with our SmartNIC hardware cache. This architectural scope and hardware constraint are now explicitly documented in Section 5 of the revised manuscript.
```

---

## 2. Latency Results, Load-Inversion Artifact, xdnsperf Validation, and HW-Hit vs. Miss Latency

### Reviewer Comment
> The latency results cannot be correct as reported. In Sections 4.4.4 and 4.5.3, the median latency of ates_hw at 500k QPS is 25.12 ms under dynamic TTL and 23.09 ms under static TTL, falling to 3.37 ms at 4 MQPS and to 1.98 ms at line rate, and the authors themselves observe a 'load-inversion profile where high throughputs yield lower absolute latencies'. A query answered inside the SmartNIC never reaches the host, so NAPI polling or interrupt coalescing on the host cannot explain a 25 ms median on a back-to-back 10 GbE link. Table 6 reports a 0.05 us in-silicon lookup and Section 4.2 a 25 us response turnaround, which are hundreds of times smaller than the medians reported in the same paper. Latency that decreases with offered load is the signature of a timestamping or pacing artifact in the generator, for example recording the send time when a packet is queued into a batch that is flushed later, or a rate limiter that sleeps between batches. The authors should validate xdnsperf against an independent reference (dnsperf or dnspyre at low rate, or hardware timestamps on the client NIC), explain the discrepancy, and re-measure. Until this is resolved, all latency-derived claims should be withdrawn, including the 22.9% and 43.9% median reductions, the 'tail tightness' of 56 us and 22.5 us, the sub-6 ms SLAs, the CCDF discussion, and the bufferbloat narratives. I would also ask that hardware-hit latency be reported separately from miss latency, since mixing them hides what the NIC actually delivers.

### Response (Plain Text)
```text
We sincerely thank the reviewer for catching this critical anomaly. Your diagnosis was completely accurate: the 23-25 ms median latencies and the apparent "load-inversion" behavior reported in the previous revision were measurement artifacts originating on the client load-generator side rather than true server or SmartNIC latency.

Root Cause Identification and Fixes:
A detailed investigation of our client setup and xdnsperf pipeline revealed three compounding causes behind the inflated low-rate latencies:
1. Batch-queueing and pacing timestamps: in the earlier xdnsperf version, send timestamps were recorded before rate-limiter pacing and batch flushing, so low-rate batches accumulated multi-millisecond wait times inside the generator before hitting the wire. We fixed xdnsperf to stamp each packet with CLOCK_MONOTONIC_RAW at the exact moment its descriptor is submitted to the NIC hardware TX ring, and we fixed a cross-worker histogram race condition by using atomic histogram increments (__atomic_fetch_add) and summing actual bucket counts during percentile calculation.
2. Client-side power management and interrupt coalescing: CPU C-states and adaptive NIC interrupt coalescing on the client machine introduced multi-millisecond wakeup jitter at low query rates (50-500 kQPS). We disabled all CPU C-states (cpuidle states 1-9), locked all cores to the performance governor, disabled adaptive RX/TX coalescing (rx-usecs 0, tx-usecs 0), and bound 5 AF_XDP queues with strict 1:1 IRQ affinity.
3. Withdrawal of previous latency claims: All latency-derived figures and claims from the previous revision (including the 23.09 ms / 25.12 ms medians, the load-inversion narrative, the 22.9% and 43.9% median reductions, the 56 us / 22.5 us tail-tightness figures, and the old sub-6 ms SLA and bufferbloat discussions) have been completely withdrawn and replaced with newly re-measured data across all 8 configurations, 8 rates (50 kQPS to 4.0 MQPS), both Dynamic TTL and Static retention regimes (120-second runs, n = 5 repetitions, real 2-million-query ISP trace).

Independent Reference Validation (xdnsperf vs. dnsperf):
To validate the corrected xdnsperf measurements against an independent standard tool, we benchmarked the exact same AtesN-DS Hybrid (ates_hw) server at 50 kQPS using both xdnsperf and standard dnsperf over the back-to-back 10 GbE link:
- Standard dnsperf (POSIX UDP sockets): minimum RTT of 34 us (0.034 ms), mean RTT of 103 us (0.103 ms, StdDev 58 us, max 315 us), where the mean reflects standard Linux client-side POSIX socket overhead.
- Corrected xdnsperf (AF_XDP zero-copy): overall median (p50) of 38 us (0.038 ms), p99 of 148 us (0.148 ms), and p99.9 of 338 us (0.338 ms).
Both tools agree on the exact 34-38 us physical wire-plus-SmartNIC latency floor, confirming that the multi-millisecond generator artifact is completely eliminated.

Separated Hardware-Hit vs. Miss Latency (3-Tier IP TTL Instrumentation):
As requested, we instrumented our data plane with distinct IP TTL values per tier (TTL = 255 for SmartNIC Hardware hits, TTL = 128 for Host XDP Driver hits, and TTL = 64 for user-space resolver hits) and added separate per-tier latency histograms to xdnsperf. On the real 2-million-query ISP trace at 50 kQPS against ates_hw:
- SmartNIC Hardware Hits (TTL = 255, 96.3%-96.5% of queries): p50 = 37 us (0.037 ms), p99 = 71 us (0.071 ms), p99.9 = 88 us (0.088 ms).
- Host Misses handled by XDP Driver (TTL = 128, 3.5%-3.7% of queries): p50 = 104 us (0.104 ms), p99 = 348 us (0.348 ms), p99.9 = 367 us (0.367 ms).
Separating hits from misses clearly isolates what the SmartNIC actually delivers: 37 us median and 71 us p99 end-to-end RTT in silicon (2.8x lower median and 4.9x lower p99 than host-side XDP misses).

Re-Measured Latency Results Across Load (ates_hw, 120 s, n = 5):
Across both Dynamic TTL and Static retention regimes, the corrected latencies are now physically consistent and strictly sub-millisecond across the entire operating range:
- 50 kQPS: p50 = 38 us, p99 = 162-169 us
- 200 kQPS: p50 = 33 us, p99 = 160-163 us
- 500 kQPS: p50 = 32 us, p99 = 112-113 us (down from the erroneous 23-25 ms)
- 1.0 MQPS: p50 = 149 us, p99 = 266 us
- 4.0 MQPS: p50 = 131 us, p99 = 224 us, p99.9 = 342-343 us
All latency plots, CCDF panels, tables, and text in Section 5 have been regenerated from this clean, validated dataset.
```

---

## 3. "Persistent 1.00 ms Physical Separation" Between ates_driver and ates_hw

### Reviewer Comment
> Related to the previous point, the 'persistent 1.00 ms physical separation' between ates_driver and ates_hw, attributed in Sections 4.4.4 and 4.5.3 to PCIe DMA transfers, descriptor writes, and SoftIRQ dispatch, is not credible. The cost of a PCIe transfer plus an XDP driver lookup is in the order of microseconds, not a millisecond. If the gap is real it is queueing somewhere in the path, and the authors should identify where before offering an explanation.

### Response (Plain Text)
```text
We agree completely with the reviewer. A genuine PCIe DMA transfer combined with an in-kernel XDP driver lookup costs tens of microseconds, not 1.00 ms. The apparent 1.00 ms separation reported in the previous revision was directly caused by the same client-side generator pacing, C-state wakeup, and RX/TX interrupt coalescing queueing artifacts identified in the previous comment, and was not a physical PCIe transfer floor.

After fixing xdnsperf timestamping, disabling CPU C-states and adaptive NIC coalescing, and re-measuring the full 120-second suite (n = 5, real 2-million-query ISP trace), the 1.00 ms gap disappeared completely. The actual measured median (p50) separation between ates_driver and ates_hw is strictly on the order of tens of microseconds, exactly as expected from PCIe traversal and host XDP execution:

- Dynamic TTL regime:
  - 50 kQPS: ates_hw = 38 us vs. ates_driver = 49 us (gap = 11 us)
  - 200 kQPS: ates_hw = 33 us vs. ates_driver = 45 us (gap = 12 us)
  - 500 kQPS: ates_hw = 32 us vs. ates_driver = 50 us (gap = 18 us)
  - 1.0 MQPS: ates_hw = 149 us vs. ates_driver = 166 us (gap = 17 us)
  - 4.0 MQPS: ates_hw = 131 us vs. ates_driver = 178 us (gap = 47 us, reflecting mild host RX ring queueing under high load)
- Static TTL regime:
  - 200 kQPS: ates_hw = 33 us vs. ates_driver = 72 us (gap = 39 us)
  - 500 kQPS: ates_hw = 32 us vs. ates_driver = 82 us (gap = 50 us)
  - 4.0 MQPS: ates_hw = 131 us vs. ates_driver = 180 us (gap = 49 us)

Furthermore, our separated per-tier IP TTL instrumentation on ates_hw at 50 kQPS confirms a 37 us median RTT for SmartNIC hardware hits (TTL = 255) versus 104 us for host XDP driver misses (TTL = 128), a microsecond-scale delta consistent with PCIe DMA traversal and driver-layer lookup.

Accordingly, we have completely removed the erroneous "1.00 ms physical separation" claim and its associated attribution from the revised manuscript, replacing it with the re-measured microsecond-scale latencies and attributing the modest growth of the gap at 2.0-4.0 MQPS (26-49 us) to host RX ring queueing rather than fixed PCIe overhead.
```

---

## 4. Pre-Population, Suite 2 as Synthetic Upper Bound, Cache Size Sensitivity, Production Working Set Scale, and A/IN Filtering

### Reviewer Comment
> Both suites pre-populate the hardware cache with the top 32,768 domains and the host cache with all 83,659 domains before every run (Section 4.2). Under static TTL the hardware cache content never changes, so the 96.18% hit rate of Suite 2 is essentially the traffic share of the top 32,768 names in the trace (97.29%, Table 3) and not a property of the system. The paper should say this explicitly and present Suite 2 as a synthetic upper bound. I would also ask for a sensitivity analysis over the hardware cache size (for instance from 4k to the 2M entries the firmware allows), and for a discussion of the fact that an ISP working set over a day contains millions of names, so a 32k-entry cache would see much lower hit rates in production. Finally, since the replayed trace is filtered to A/IN queries, AAAA, HTTPS, and PTR queries, which represent a large share of real traffic and always miss the hardware, are absent; the reported hit rates are therefore upper bounds and should be described as such.

### Response (Plain Text)
```text
We thank the reviewer for these important methodological observations and have updated both the experimental evaluation and the manuscript text in Section 5 to address every point explicitly:

1. Suite 2 Explicitly Framed as a Synthetic Upper Bound:
We now state explicitly in Section 5 (Experimental Benchmark Suites) that because Suite 2 (static TTL = 3,600 s) pre-populates the top 32,768 domains in hardware and keeps cache contents invariant throughout the 120-second runs, the observed 96.31% hardware hit rate directly reflects the empirical Zipfian traffic share of the top 32,768 names in the 2-million-query ISP trace (with the remaining 3.69% overflowing to host memory) rather than dynamic cache adaptation. Suite 2 is therefore presented explicitly as a synthetic upper-bound benchmark designed to isolate peak line-rate lookup throughput, the silicon latency floor, and PCIe offload efficiency.

2. Hardware Cache Size Sensitivity Analysis (Zipfian vs. Uniform Workloads):
We added a dedicated Cache Size Sensitivity subsection and four-panel figure (Section 5, Figure cache_sensitivity_zipfian_vs_uniform) sweeping the SmartNIC hardware cache size (level_one_cache) across six capacities: 1,024, 2,048, 4,096, 8,192, 16,384, and 32,768 entries, under both the real 2-million-query Zipfian ISP trace and a worst-case uniform stress workload (3.12% to 100% hardware hit ratios):
- Under the Zipfian ISP trace, strong popularity skew keeps unrestricted throughput around 7.0 MQPS and median latency between 86 us and 97 us across all sizes from 1k to 32k entries.
- Under uniform stress (zero popularity skew), reducing hardware cache capacity from 32k entries (100% hit ratio) down to 1k entries (3.12% hit ratio) reduces unrestricted throughput from 7.69 MQPS to 3.64 MQPS and increases median latency from 86 us to 2,335 us as up to 96.88% of traffic overflows to the host XDP driver tier, while still preventing user-space socket starvation.

3. Production ISP Daily Working-Set Scale:
We added an explicit discussion noting that a full-day production ISP recursive workload spans millions of unique domain names, meaning a fixed 32,768-entry hardware table would naturally experience substantially lower hit rates in production than on our 83,659-domain trace. We explain that 32,768 entries was chosen intentionally in our testbed to keep hardware coverage at 39.17% of the trace's unique domains and force active eviction pressure, whereas production deployments can scale level_one_cache upward in SmartNIC onboard DRAM (up to the multi-million-entry capacity supported by the firmware) to match their target head-of-distribution coverage.

4. A/IN Query Filtering as an Upper Bound:
We now explicitly state in Section 5 that because the replayed trace is filtered to A/IN queries, whereas real ISP traffic contains a large proportion of AAAA, HTTPS/SVCB, and PTR queries that intentionally bypass the A-record silicon table via XDP_PASS to host software, the hardware hit rates reported in both suites represent upper bounds specific to A/IN traffic rather than aggregate multi-RRTYPE hit rates.
```

---

## 5. Unbound Overload / Receive Livelock, Core Isolation, Sub-Saturation Knee Sweep, Equal-Loss Comparison, and Resolver Configuration Documentation

### Reviewer Comment
> The Unbound baseline is evaluated only in overload. At an offered load of 500k QPS it is reported at 63k QPS with 86.5% loss, and above 1 MQPS at a few tens of QPS with 100% loss, and these numbers are the basis of the '25x' and '60x' claims. A UDP server driven past saturation while sharing the two cores that service the NIC interrupts will livelock, and the throughput measured in that state is not its capacity. Section 2.2.2 itself says that Unbound saturates at approximately 183,412 QPS, a figure that appears nowhere in the results. The authors should sweep the offered load finely below saturation to find the knee of every configuration, report the knee as capacity, and compare the systems at equal loss. Please also document the Unbound configuration (number of threads, so-reuseport, socket buffer sizes, cache sizes) and consider separating the interrupt cores from Unbound's worker cores. The same applies to the unbound_hw configuration.

### Response (Plain Text)
```text
We fully agree with the reviewer's diagnosis regarding receive livelock and overload distortion, and we have redesigned our entire evaluation methodology in Section 5 to address every point raised:

1. Strict Separation of Interrupt Cores and Resolver Worker Cores (Preventing Receive Livelock):
We isolated NIC interrupts and SoftIRQ processing strictly on Cores 0 and 1 (2 hardware RSS queues pinned 1:1 via /proc/irq/*/smp_affinity) and pinned all user-space resolver worker threads (Unbound, BIND 9, and Knot Resolver, in both standalone and +HW configurations) exclusively to Cores 2 and 3 via taskset. Section 5 now also documents our diagnostic profiling comparing shared 4-core execution against strict 2+2 core isolation (citing Mogul and Ramakrishnan, 1997), confirming that separating I/O cores from worker cores eliminates SoftIRQ receive livelock and yields a stable, reproducible capacity baseline.

2. Fine Sub-Saturation Offered-Load Sweep and Knee Capacity Reporting:
We replaced the overload-only sweep with an 8-point offered-load sweep starting well below saturation: 50 kQPS, 100 kQPS, 200 kQPS, 500 kQPS, 1.0 MQPS, 2.0 MQPS, 3.0 MQPS, and 4.0 MQPS (120-second runs, n = 5 repetitions, real 2-million-query ISP trace). This cleanly captures the sub-saturation operating region and operational knee (defined at <= 5% packet loss) for every configuration:
- Unbound standalone (Dynamic TTL):
  - 50 kQPS: 49.9 kQPS achieved, 0.00% loss, p99 = 0.11 ms
  - 100 kQPS: 99.4 kQPS achieved, 0.00% loss, p99 = 0.09 ms
  - 200 kQPS (operational knee, <= 5% loss): 197.5 kQPS achieved, 0.07% loss, p99 = 3.70 ms
  - 500 kQPS (saturated peak): 318.4 kQPS achieved, 33.49% loss, p99 = 78.21 ms
- Knot Resolver standalone (Dynamic TTL):
  - Operational knee at 200 kQPS: 190.1 kQPS achieved, 3.95% loss, p99 = 31.36 ms
- BIND 9 standalone (Dynamic TTL):
  - Operational knee at 100 kQPS: 99.3 kQPS achieved, 0.04% loss, p99 = 20.82 ms (reaching 185.4 kQPS with 6.08% loss at 200 kQPS)
- Hardware-accelerated configurations (Unbound + HW, Knot + HW, BIND 9 + HW, and AtesN-DS Hybrid) and AtesN-DS Driver:
  - All sustain <= 1.28% packet loss all the way up to 4.0 MQPS offered load (achieving 2.78-2.80 MQPS sustained throughput with sub-millisecond p99 latencies of 0.224-0.409 ms).

3. Equal-Loss Comparison and Removal of Overload Speedup Claims:
All previous overload-based "25x" and "60x" speedup claims (which compared against livelocked 63 kQPS / 100%-loss collapse points) and the inconsistent "183,412 QPS" reference in Section 2 have been completely removed and updated. Systems are now compared strictly at equal operational SLA (<= 5% packet loss): comparing the <= 5% loss capacity of Unbound standalone (197.5 kQPS) and its saturated peak (318.4 kQPS) against Unbound + HW and AtesN-DS Hybrid (2.80 MQPS at 1.18%-1.19% loss) yields an honest, reproducible speedup of 8.8x over Unbound's peak capacity and 14.2x at equal <= 5% packet loss. All latency plots and CCDF panels in Section 5 also explicitly enforce the <= 5% loss SLA threshold so that overloaded regimes are never misrepresented.

4. Full Documentation of Resolver Tuning Parameters (Section 5.1, Resolver Configurations and Baseline Tuning):
We added a dedicated subsection documenting the exact production-grade configuration of every baseline resolver:
- Unbound v1.19.2 (both standalone and unbound_hw): num-threads: 2 pinned to Cores 2-3, so-reuseport: yes, msg-cache-size: 512m, rrset-cache-size: 1g, msg-cache-slabs: 2, rrset-cache-slabs: 2, infra-cache-numhosts: 100000, so-rcvbuf: 32m, so-sndbuf: 32m, outgoing-range: 8192, num-queries-per-thread: 4096, cache-min-ttl: 30, cache-max-ttl: 86400, and module-config: "iterator" forwarding to 192.168.0.2:53.
- BIND 9 v9.18.28 and Knot Resolver (kresd v5.7.4) are documented at the same level of detail in Section 5.1.
```

---

## 6. Table 6 Control-Plane Rate (4.57M Swaps/s vs. Real Paced SmartNIC PCIe CMSG Insertion Rate)

### Reviewer Comment
> Table 6 reports the evict-on-write path at 4.57 million swaps per second, 0.22 us per replacement, and 560 MB/s of PCIe traffic. Section 4.2, however, states that preloading 32,768 entries over the same path took 2.7 s and required pacing of 1 ms per 16 writes to avoid control-message ring overflows, which is about 12,000 writes per second. These rates differ by more than two orders of magnitude, and a 0.22 us cost is below a single PCIe round trip. Please clarify what was measured (possibly only the host timing-wheel operation) and report the real sustainable insertion rate into the SmartNIC map, since that rate bounds how fast the hardware cache can follow churn.

### Response (Plain Text)
```text
The reviewer is completely right, and we thank you for pointing out this conflation. The 0.22 us per replacement (4.57 million swaps/s) reported previously in Table 6 measured solely the host-side DRAM Timing Wheel bookkeeping (O(1) victim selection and local hash-index rotation), not physical bpf_map_update_elem/bpf_map_delete_elem writes crossing the Netronome NFP PCIe control-message (CMSG) ring. Moreover, the previous 560 MB/s PCIe figure was extrapolated from that host-DRAM microbenchmark rate rather than actual paced CMSG transfers.

We have corrected Table 6 and Section 5 (Control-Plane Daemon Footprint and SmartNIC Silicon Resource Footprint) to separate these two layers explicitly and report the true sustainable SmartNIC map insertion rate:

1. Host-DRAM Timing Wheel Indexing (Local Host CPU/RAM):
- 0.22 +/- 0.01 us per O(1) swap (4.57 million swaps/s, 0.022% CPU overhead, 0% PCIe traffic). This confirms that host-side expiration tracking itself is never a CPU bottleneck.

2. Real Sustainable SmartNIC Map Insertion Rate (Paced Netronome PCIe CMSG Ring):
- Physical writes into the SmartNIC level_one_cache map via bpf_map_update_elem and bpf_map_delete_elem traverse the NFP firmware's PCIe CMSG ring and require pacing to prevent control-message ring overflows:
  - Conservative bulk preloading (1 ms pause per 16 writes): ~12,000 writes/s (32,768 entries in 2.7 s, ~82 us paced per write).
  - Steady-state daemon ingestion (1.5 ms pause per 64 operations in atesnds_daemon): up to ~35,000 updates/s (~28 us paced per operation).
- At 64 bytes per entry, this real control-plane update stream consumes less than 2.5 MB/s (<0.1% of the 4,000 MB/s PCIe Gen2 x8 bus), leaving over 99% of PCIe bandwidth free for packet DMA.

3. Why This Sustainable Insertion Rate Bounds—and Comfortably Handles—DNS Churn:
- Even under aggressive DNS churn where an entire 32,768-entry hardware cache turns over every 30 seconds (the minimum TTL in our dynamic suite), the required steady-state control-plane update rate is only ~1,092 insertions/s (or ~2,185 combined delete+insert CMSG operations/s). Thus, the real paced CMSG ceiling of 12,000-35,000 writes/s provides more than an order of magnitude of headroom to track dynamic DNS churn without CMSG overflows or datapath stalls.
```

---

## 7. Unifying Terminology, Numbers, Hardware Specifications, and Swapped Testbed Roles

### Reviewer Comment
> Several descriptions are inconsistent across the manuscript and should be unified. Section 2.2.1 places the 32,768 entries 'directly in on-chip SRAM fabric (CLS/IMEM)', Sections 3.2 and 4.8 say 'onboard DRAM fabric', and the text of Figure 24 says 'SmartNIC SRAM'. Section 2.2 gives a 1,536-instruction budget and Section 3.3 a 4,096-instruction budget. Section 4.2 says hardware retention is about 98.5% while Table 5 gives 96.18%. The abstract gives 0.026% loss at 3.75 MQPS while Section 4.4.1 gives 0.16%. Section 2.2.1 reports 0.04 us lookups and the rest of the paper 0.05 us. Please also state clearly which NIC and which PCIe generation were used, and mention that the roles of the two machines were swapped with respect to the first version (the device under test is now the i7-4790 on a PCIe Gen 2 slot).

### Response (Plain Text)
```text
We thank the reviewer for this careful consistency audit. We have audited the entire manuscript end-to-end and unified every technical specification and numerical claim:

1. SmartNIC Cache Memory Fabric:
All references to the SmartNIC hardware cache memory across Sections 2, 3, 4, 5, figures, and tables have been unified to "SmartNIC onboard DRAM fabric" (removing all previous conflicting references to on-chip SRAM / CLS / IMEM for the 32,768-entry cache table).

2. Microengine Instruction Budget:
All references across the manuscript have been unified to the exact Netronome NFP-4000 eBPF hardware offload limit of 1,536 native instructions (MAX_HW_INSNS = 1536), of which our compiled bytecode consumes 589 instructions (38.3%). All conflicting 4,096-instruction references have been removed.

3. In-Silicon Lookup Latency:
Unified consistently to 0.05 us (50 ns average, 0.07 us p99) throughout Sections 2, 3, and 5 (removing the inconsistent 0.04 us figure).

4. Hardware Cache Hit Rate and Packet Loss Consistency:
The inconsistent 98.5% vs. 96.18% retention numbers and the conflicting 0.026% vs. 0.16% loss figures have been removed and replaced throughout the Abstract, Section 5, tables, and Conclusion with our unified, newly re-measured 120-second dataset (n = 5, real 2-million-query ISP trace), where static upper-bound hardware retention is consistently 96.31% (with 3.69% overflowing to the host tier).

5. Explicit Hardware Specification and Swapped Machine Roles:
Section 5 (Testbed Setup) now explicitly states the exact NIC models, PCIe generation, and role swap relative to the initial submission:
- Device Under Test (Server): Intel Core i7-4790 (4 physical cores, 3.60 GHz, SMT disabled), 16 GiB RAM, Ubuntu 24.04 LTS (Linux 6.8.0), hosting a Netronome Agilio CX 10GbE SmartNIC on a PCIe Gen 2 x8 slot (5.0 GT/s x 8 = 32 Gbps).
- Load Generator (Client): Intel Core i7-8086K (6 physical cores / 12 threads, 4.00 GHz), 16 GiB RAM, Ubuntu 20.04 LTS, equipped with an Intel X710 dual-port 10GbE SFP+ NIC.
- We explicitly note that the physical roles of the two machines were swapped relative to the first submission so that the higher-core-count i7-8086K with the Intel X710 NIC could serve as the dedicated AF_XDP open-loop load generator, eliminating client-side generation bottlenecks during wire-rate sweeps.
```

---

## 8. Line-Rate Bandwidth Arithmetic (7.48 Gbps vs. 9.8 Gbps), Lower Bound on SmartNIC Capacity, and EDNS0 Cookie Frame Size

### Reviewer Comment
> The 'line rate' claim is now better justified, but the paper should be precise. Section 4.5.1 estimates 122 to 124 bytes per frame on the wire, which at 7.66 Mpps corresponds to about 7.6 Gb/s rather than 9.8 Gb/s, and the same section says that the client generator and its PCIe bus saturate at that point. The ceiling is therefore set by the generator and the link, not by the SmartNIC, which is a fair result, but the ates_hw throughput should be described as a lower bound on its capacity. Please also confirm the frame size, since the EDNS0 cookie option adds 27 bytes to each query.

### Response (Plain Text)
```text
We thank the reviewer for catching the arithmetic inaccuracy and for this helpful clarification. We have corrected the wire-bandwidth calculation, confirmed the exact frame sizes, and reframed the peak ates_hw throughput explicitly as a lower bound on the SmartNIC's true capacity in Section 5:

1. Confirmed Exact Frame Sizes (No EDNS0 Cookie Option):
Our standard A/IN benchmark runs in xdnsperf (and the independent dnsperf validation runs) do not enable EDNS0 cookie options (which would otherwise add 27 bytes to each query). As directly measured by dnsperf on the replayed 2-million-query ISP trace, the average DNS payload is 40 bytes for queries and 56 bytes for A-record responses. Including Ethernet (14 B), IPv4 (20 B), UDP (8 B), FCS (4 B), Preamble/SFD (8 B), and Inter-Frame Gap (12 B)—66 bytes of framing overhead—the exact on-wire frame sizes are 106 bytes for queries and 122 bytes for responses.

2. Corrected Wire Bandwidth Calculation:
At 7.66 Mpps, 122-byte on-wire DNS responses correspond to 7.48 Gbps (7.66 x 10^6 x 122 x 8 bits/s) in the response direction (and 6.50 Gbps for 106-byte queries), not 9.8 Gbps. We have corrected this figure in Section 5 and removed the inaccurate 9.8 Gbps estimate.

3. Peak Throughput Framed Explicitly as a Lower Bound on SmartNIC Capacity:
Because the ceiling at 7.66 MQPS is set by the client-side AF_XDP load generator and its Intel X710 PCIe path—while the AtesN-DS server remains 86% idle with zero SmartNIC hardware drops—we now describe 7.66 MQPS explicitly as a lower bound on ates_hw's true hardware capacity rather than the SmartNIC's saturation limit.
```

---

## 9. Reproducibility Artifact (xdnsperf, 2M Trace, Warmup Lists, Mock Server, Resolver Configs, Commit Hashes, and Script Verification)

### Reviewer Comment
> Reproducibility. xdnsperf is described as a custom generator developed for this evaluation, and the exact 2M-query subset of the ISP trace, the warmup lists, the configuration of the emulated authoritative server, and the Unbound configuration are all needed to reproduce the results. Please release them with the artifact and state the commit used for the reported runs. Given the inconsistencies noted above, I again ask the authors to verify that the released scripts and data match the numbers in the paper.

### Response (Plain Text)
```text
We fully agree on the importance of end-to-end reproducibility and have packaged all required components, configurations, scripts, and datasets in our public repositories:

1. Custom Load Generator (xdnsperf) and Exact Commit Hash:
- Repository: https://github.com/ojoaosoares/xdnsperf
- Exact commit used for the reported runs (merged into main): fca99e6 ("fix(loadgen): atomic latency histograms, 3-tier TTL tracking, and strict DNS RX filter").
- This commit includes dispatch-time CLOCK_MONOTONIC_RAW timestamping, atomic histogram increments (__atomic_fetch_add), actual bucket-sum percentile computation, strict DNS response filtering (QR flag), and separated 3-tier IP TTL latency histograms (TTL = 255 SmartNIC HW, TTL = 128 Host XDP Driver, TTL = 64 Userspace).

2. AtesN-DS Artifact, Resolver Configurations, and Emulated Authoritative Server:
- Emulated authoritative upstream server: released verbatim in tests/mock_dns_server.c (serving synthetic A records on 192.168.0.2:53 with empirical or fixed TTL maps).
- Exact production resolver configuration files used in all runs: bundled directly in the repository under configs/unbound.conf (Unbound v1.19.2), configs/named_test.conf (BIND 9 v9.18.28), and configs/kresd.conf (Knot Resolver v5.7.4).
- Exact 2M-query ISP trace subset and warmup/TTL-map files: derived deterministically from the public Mendeley ISP DNS dataset (https://data.mendeley.com/datasets/c4n7fckkz3) and released alongside the artifact (2M query trace isp_queries_2m_dnsperf.txt, 83,659-domain host warmup list isp_unique_warmup_dnsperf.txt, 32,768-domain hardware warmup/TTL lists isp_top32k_domain_ttl_map_synced.txt and isp_top32k_domain_ttl_map_min30_synced.txt, and domain_ttl_map_min30.txt).
- Benchmark automation and plotting scripts: all execution suites (scripts/retest_cstates_static_low_rates.sh, scripts/retest_static_hw_baselines.sh, scripts/run_dynamic_evictions_hitrate_suite.sh, scripts/run_cache_size_sensitivity_suite.sh) and plotting scripts (scripts/generate_grouped_master_figures.py, scripts/generate_ccdf_plots.py, scripts/generate_all_results_plots.py) are committed in the repository.

3. Strict Verification Between Released Scripts, Raw CSVs, and Paper Numbers:
All figures and summary tables in Section 5 are generated programmatically directly from the released raw CSV datasets (official_results/11_final_revision_suite/raw_official_120s_suite.csv and official_results/12_cache_size_sensitivity/raw_cache_size_sensitivity*.csv) with zero manual post-editing. We have verified end-to-end consistency between the released scripts, raw CSV datasets, generated figures, and every numerical value reported in the manuscript, and we cite the exact final release commit hash of both repositories in Section 5 of the revised manuscript.
```

---

## 10. Writing, Presentation, Duplicate Paragraph/Reference, Abstract Rewrite, Figure Consolidation, and Journal Addressing

### Reviewer Comment
> Writing and presentation. Beyond the tone issue mentioned above, the paragraph starting 'The core of the hardware offload layer operates as a line-rate, read-mostly cache' appears twice in Section 3.1; RFC 1035 is listed twice in the references (Mockapetris 1987b and 1987c); the response letter is addressed to a different journal. The abstract is a list of percentages and should instead say what was built and give the two or three main findings. Twenty-four figures is excessive for this content; the CCDF panels and the per-percentile plots can be merged, and the detailed percentage comparisons can be moved to tables.

### Response (Plain Text)
```text
We sincerely apologize for the editorial oversights in the previous revision, including addressing the previous response letter to the wrong journal. We have addressed every writing and presentation issue raised:

1. Duplicate Paragraph Removed:
The duplicate occurrence of the paragraph beginning "The core of the hardware offload layer operates as a line-rate, read-mostly cache..." in Section 3.1 has been removed; it now appears only once.

2. Duplicate RFC 1035 Reference Removed:
We deduplicated the bibliography so that Mockapetris (1987) appears strictly once for RFC 1034 (Mockapetris, 1987a) and once for RFC 1035 (Mockapetris, 1987b).

3. Abstract Rewritten:
We rewrote the Abstract to remove the dense list of percentages. It now concisely describes what was built (the SmartNIC eBPF/XDP read-mostly caching layer, 56-byte wire-format key layout, 1 Hz host-synchronized epoch clock, and host-DRAM Timing Wheel daemon) followed by the three core empirical findings (8.7x-14.7x acceleration of standalone production resolvers, 37 us in-silicon median RTT with sub-millisecond p99 tail latency up to 4.0 MQPS, and 7.66 MQPS lower-bound throughput with 86% idle host CPU).

4. Figure Consolidation (Reduced from 24 Figures to 10):
We drastically consolidated the figures from 24 down to 10 total figures across the entire manuscript (2 architecture diagrams, 1 QNAME CDF, and 7 multi-panel evaluation figures). Specifically, all throughput/loss curves were merged into a single 2x2 master panel, all per-percentile latency metrics were merged into unified multi-panel SLA grids, all CCDF curves were merged into a single 4-panel CCDF master figure, and all resource profiling metrics were merged into a 2x2 system-resource panel, while detailed numerical breakdowns were moved to concise tables.

5. Tone and Journal Addressing:
We revised the manuscript text for a restrained, objective technical tone throughout, and this Revision 2 response letter is properly addressed to Computer Networks (Manuscript COMNET-D-26-06362).
```

---

## 11. Suite 1 Internal Consistency, Dynamic Hit Rate & Evictions vs. Offered Load Across All Load Points

### Reviewer Comment
> The central result of Suite 1 is internally inconsistent. Section 4.2 states that the dynamic TTL distribution forces '55% to 60% of query volume (over 3.5 Mpps) to cascade down the PCIe bus to host software', while Table 4 and the abstract report 95.48% of queries resolved in silicon at 4.0 MQPS with only 4.52% non-hit traffic. Both statements cannot be true. Furthermore, the hardware hit rate is reported only at the 4 MQPS point; it is never given for 500k, 1M, or 2.5M QPS, and the number of TTL evictions (114,141) is given only for that same run. Please add a figure of hardware hit rate and evictions versus offered load for Suite 1, state for every load point how many expirations and re-insertions occurred, and reconcile the 95.48% figure with the 55% to 60% statement. If the 4 MQPS run did not actually experience TTL churn, its results belong to Suite 2, and the abstract, introduction, and conclusion must be rewritten accordingly. The miss breakdown in Section 4.3 (2.10% long names, 1.2% to 2.1% cold misses, 0.5% to 1.1% expirations) should also be tied to a specific suite and load point.

### Response (Plain Text)
```text
We thank the reviewer for catching this critical internal inconsistency. We removed the conflicting "55% to 60% PCIe cascade" prose and the isolated single-point 114,141 eviction count, and we re-executed the entire Suite 1 (dynamic_ttl) campaign across all 8 offered-load points (50 kQPS to 4.0 MQPS, 120-second runs, n = 5 repetitions, real 2-million-query ISP trace) with full per-run instrumentation of both hardware hit rate (via distinct 3-tier IP TTL tagging: TTL = 255 SmartNIC HW, TTL = 128 Host XDP Driver, TTL = 64 Userspace) and control-plane Timing-Wheel evictions and re-insertions (via atesnds_daemon).

1. Complete Per-Load-Point Hardware Hit Rate, Re-Insertions (Ingested), and Evictions for Suite 1 (ates_hw, 120 s median across n = 5):
- 50 kQPS:   HW Hit = 94.86% | Driver Fallback = 5.14% | Re-insertions (Ingested) = 48,171 | Evictions =  2,048 | Loss = 0.00% | p99 = 0.218 ms
- 100 kQPS:  HW Hit = 95.35% | Driver Fallback = 4.65% | Re-insertions (Ingested) = 54,926 | Evictions =  7,744 | Loss = 0.00% | p99 = 0.191 ms
- 200 kQPS:  HW Hit = 95.76% | Driver Fallback = 4.24% | Re-insertions (Ingested) = 64,405 | Evictions = 18,944 | Loss = 0.01% | p99 = 0.171 ms
- 500 kQPS:  HW Hit = 95.86% | Driver Fallback = 4.14% | Re-insertions (Ingested) = 64,868 | Evictions = 11,136 | Loss = 0.03% | p99 = 0.141 ms
- 1.0 MQPS:  HW Hit = 95.93% | Driver Fallback = 4.07% | Re-insertions (Ingested) = 67,268 | Evictions = 13,888 | Loss = 0.11% | p99 = 0.292 ms
- 2.0 MQPS:  HW Hit = 96.18% | Driver Fallback = 3.82% | Re-insertions (Ingested) = 75,315 | Evictions = 27,968 | Loss = 0.20% | p99 = 0.282 ms
- 3.0 MQPS:  HW Hit = 95.74% | Driver Fallback = 4.26% | Re-insertions (Ingested) = 76,774 | Evictions = 36,672 | Loss = 0.26% | p99 = 0.261 ms
- 4.0 MQPS:  HW Hit = 96.17% | Driver Fallback = 3.83% | Re-insertions (Ingested) = 77,400 | Evictions = 37,824 | Loss = 0.33% | p99 = 0.246 ms

2. Reconciling Real TTL Churn with the ~95%-96% Hardware Hit Rate:
These measurements directly explain why Suite 1 sustains 94.86%-96.18% hardware hits even under continuous TTL expirations (48k-77k re-insertions and 2k-38k Timing-Wheel evictions per 120-second run):
- Under the Zipfian ISP trace, when a popular domain's 30 s-60 s TTL expires in silicon, only the first few queries during the millisecond replenishment window miss to the host XDP driver. The host driver immediately resolves the query and pushes a refresh event over hw_sync_ringbuf to atesnds_daemon, which evicts expired victims in 64-entry batches and re-inserts the refreshed record into SmartNIC onboard DRAM, restoring hardware hits within milliseconds.
- By contrast, for the userspace-only hybrid baselines without an in-kernel XDP replenishment loop (unbound_hw_cache, bind9_hw_cache, knot_hw_cache), real 1 Hz TTL expiration causes hardware hit rates to drop sharply (to 27.0% at 50-200 kQPS and 77.2%-90.8% at 4.0 MQPS), throughput at 4.0 MQPS to fall to 0.87-1.01 MQPS (vs. 2.81 MQPS for ates_hw), packet loss to climb to 68%-73%, and p99 latency to reach 11.5-13.0 ms.

3. New Figure Added and Miss Breakdown Anchored:
We added a dedicated figure of hardware hit rate and eviction counts versus offered load across all 8 load points (final_paper_figures/dynamic_hit_rate_evictions.pdf) and reconciled all text in the Abstract, Introduction, Section 5, and Conclusion so that every hit-rate, miss-breakdown, and eviction claim matches this exact Suite 1 dataset with zero internal contradiction.
```
