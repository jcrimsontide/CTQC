//! Gate 4: Empirical Constant-Time Verification (`dudect` Welch's two-sample t-test +
//! `SILENT` [`arXiv:2504.19821`] / `RTLF` [`USENIX Security 2024`] non-parametric multi-quantile
//! analysis with $m$-dependent block variance, Student-$t_{K-1}$ critical values, randomized
//! paired batched sampling, affirmative equivalence reporting, and raw JSON evidence export).
//!
//! Combines two complementary statistical tests on randomized paired, chronologically ordered
//! timing measurements (`SPEC.md` §4):
//! 1. **Cropped Welch's two-sample t-test** (Reparaz–Balasch–Verbauwhede, CHES 2017): pooled
//!    95th-percentile OS-outlier cropping with `|t| < 4.5` (failing closed on degenerate
//!    zero-variance separated classes, short inputs, or non-finite samples).
//! 2. **`SILENT` / `RTLF` Non-Parametric Multi-Quantile Analysis**: evaluates 10 quantiles
//!    `q in {0.1, 0.2, ..., 0.9, 0.95}` without normality assumptions, estimates
//!    autocorrelation-aware $m$-dependent standard errors using a Bartlett / Newey-West kernel
//!    over `K` time-aligned contiguous sample blocks, and uses exact Bonferroni Student-$t_{K-1}$
//!    critical values (`alpha_FWER = 0.01`, `M = 10`, `t_{0.9995, K-1}`):
//!    - **Relevant-difference test (`silent_pass`)**: fails if any quantile exceeds `Delta`
//!      beyond `t_crit * SE_m(q)` (`H_0: max_q |Q_1(q) - Q_0(q)| <= Delta`). Passing indicates
//!      no statistically significant leak exceeding `Delta` was detected, NOT affirmative proof
//!      of equivalence when measurement noise is high.
//!    - **Affirmative equivalence (`equivalence_established`)**: `true` ONLY when for ALL 10
//!      quantiles `|Q_1(q) - Q_0(q)| + t_crit * SE_m(q) <= Delta` with finite `SE_m(q)`, so
//!      high-noise underpowered runs never claim affirmative equivalence.
//!
//! Note on scientific scope: passing statistical timing tests provides empirical regression
//! evidence under the tested host CPU, OS timer, compiler, and workload — it is NOT a universal
//! hardware constant-time proof across all microarchitectures or compilers.
//!
//! Run in release mode per `SPEC.md` §4:
//! `cargo test --release -p ctai-verify --test dudect_suite -- --nocapture`
//!
//! Optional raw JSON evidence export:
//! `CTQC_CT_REPORT_PATH=target/ct-report.json cargo test --release -p ctai-verify --test dudect_suite -- --nocapture`

use std::fmt::Write as _;
use std::hint::black_box;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ctai_aead::{AeadSession, open_detached, seal_detached, wrap_dek};
use ctai_combiners::{
    ComponentSeed, LocalSplitKemCustody, SplitKemCustody, decapsulate, decapsulate_split_custody,
    derive_multirecip_kek, encapsulate, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::wire::{EnvelopeType, build_a_canon, write_header};
use ctai_envelope::{
    ExpectedContext, RecipientMode, RequiredContextSchema, SteNonRepudiationReceipt,
    open_authenticated_object_with_receipt, open_multi_recipient, seal_authenticated_object,
    seal_multi_recipient, verify_ste_receipt,
};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::hash::sha3_512;
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{
    FRODO1344_MU_BYTES, FRODO1344_SALT_BYTES, FRODO1344_SEED_BYTES, Frodo1344ExpandedKey,
    FrodoKem1344Shake,
};
use ctai_primitives::{
    AlgId, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignMaxHqc,
    CtaiSovereignStreamAegis, CtaiSovereignTurboMrae, CtaiSovereignTurboSwMrae, DecapsulationSeed,
    MinimumPolicy, SigningSeed, Suite, SuiteId, ct_eq,
};

/// Classic CHES 2017 `dudect` Welch's two-sample `|t|` rejection threshold.
const WELCH_T_THRESHOLD: f64 = 4.5;

/// Minimum required paired sample count per class before analysis is accepted (fails closed below).
const MIN_SAMPLES_PER_CLASS: usize = 8;

/// Ten empirical quantiles evaluated by the SILENT / RTLF non-parametric multi-quantile test
/// (9 deciles plus upper-tail `q = 0.95` to detect rare secret-dependent tail branches).
const SILENT_QUANTILES: [f64; 10] = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95];

/// Family-wise Type-I error rate (`alpha_FWER = 0.01`) across all 10 quantiles
/// (Bonferroni per-quantile two-sided `alpha_q = 0.001`, upper-tail `0.0005`).
const SILENT_ALPHA_FWER: f64 = 0.01;

/// Exact two-sided Student-$t$ critical values `t_{0.9995, df}` for `df = 1..=30`
/// (`alpha_FWER = 0.01`, `M = 10` quantiles => `alpha_q = 0.001`, upper-tail `0.0005`).
const STUDENT_T_09995_TABLE: [f64; 30] = [
    636.619_249, // df = 1
    31.599_055,  // df = 2
    12.923_979,  // df = 3
    8.610_302,   // df = 4
    6.868_827,   // df = 5
    5.958_816,   // df = 6
    5.407_883,   // df = 7
    5.041_305,   // df = 8
    4.780_913,   // df = 9
    4.586_894,   // df = 10
    4.436_979,   // df = 11
    4.317_791,   // df = 12
    4.220_832,   // df = 13
    4.140_454,   // df = 14
    4.072_765,   // df = 15
    4.014_996,   // df = 16
    3.965_126,   // df = 17
    3.921_646,   // df = 18
    3.883_406,   // df = 19
    3.849_516,   // df = 20
    3.819_277,   // df = 21
    3.792_131,   // df = 22
    3.767_627,   // df = 23
    3.745_399,   // df = 24
    3.725_144,   // df = 25
    3.706_612,   // df = 26
    3.689_592,   // df = 27
    3.673_906,   // df = 28
    3.659_405,   // df = 29
    3.645_959,   // df = 30
];

/// Practical OS timer resolution floor in nanoseconds (~100 ns Windows QPC tick / Linux
/// `Instant` measurement floor plus quantization margin for single-iteration sampling).
const SILENT_TIMER_FLOOR_NS: f64 = 125.0;

/// Tight relative practical threshold (`1%` of class-0 median), capped by [`MAX_DELTA_CAP_NS`]:
/// `Delta = max(timer_floor_ns, min(rel_delta * median_0, MAX_DELTA_CAP_NS))`.
const SILENT_DEFAULT_REL_DELTA: f64 = 0.01;

/// Hard absolute ceiling (`50 us`) on `Delta` so multi-millisecond PQ operations never tolerate
/// multi-hundred-microsecond timing leaks.
const MAX_DELTA_CAP_NS: f64 = 50_000.0;

/// Default batch size for fast sub-microsecond primitives (`ct_eq`, symmetric AEADs, receipt
/// digest checks) so coarse OS timer ticks (`~100 ns` Windows QPC) cannot mask sub-tick leaks.
const FAST_OP_BATCH_ITERS: usize = 64;

/// Returns the Bonferroni-corrected two-sided Student-$t$ critical value `t_{0.9995, df}`
/// (`alpha_FWER = 0.01`, `M = 10` quantiles). Uses exact lookup for `1 <= df <= 30` and a
/// 3-term Cornish-Fisher asymptotic expansion around `z_{0.9995}` for `df > 30`.
fn student_t_critical(df: usize) -> f64 {
    if df == 0 {
        return f64::INFINITY;
    }
    if let Some(&val) = STUDENT_T_09995_TABLE.get(df - 1) {
        return val;
    }
    let z: f64 = 3.290_526_731_491_925_5;
    let d = df as f64;
    let z2 = z * z;
    let z3 = z2 * z;
    let z5 = z3 * z2;
    let z7 = z5 * z2;
    z + (z3 + z) / (4.0 * d)
        + (5.0 * z5 + 16.0 * z3 + 3.0 * z) / (96.0 * d * d)
        + (3.0 * z7 + 19.0 * z5 + 17.0 * z3 - 15.0 * z) / (384.0 * d * d * d)
}

/// Per-quantile non-parametric SILENT/RTLF statistics.
#[derive(Debug, Clone)]
struct CtDecileStat {
    quantile: f64,
    q0_ns: f64,
    q1_ns: f64,
    diff_ns: f64,
    se_m_dep_ns: f64,
    z_excess: f64,
}

/// Unified Gate 4 statistical timing analysis result pairing classic cropped Welch's `t`-test
/// with SILENT (`arXiv:2504.19821`) / RTLF (`USENIX Security 2024`) non-parametric multi-quantile
/// $m$-dependent analysis.
#[derive(Debug, Clone)]
struct CtAnalysisResult {
    name: String,
    samples_per_class: usize,
    batch_iters: usize,
    // Classic CHES 2017 cropped Welch two-sample t-test
    welch_n0: usize,
    welch_n1: usize,
    welch_mean0_ns: f64,
    welch_mean1_ns: f64,
    welch_abs_t: f64,
    welch_threshold: f64,
    welch_pass: bool,
    // SILENT / RTLF non-parametric multi-quantile analysis with m-dependent block variance
    median0_ns: f64,
    median1_ns: f64,
    block_count: usize,
    lag_m: usize,
    rel_delta: f64,
    timer_floor_ns: f64,
    delta_threshold_ns: f64,
    t_critical: f64,
    alpha_fwer: f64,
    max_abs_quantile_diff_ns: f64,
    max_quantile_z: f64,
    worst_quantile: f64,
    deciles: Vec<CtDecileStat>,
    /// Relevant-difference gate: `true` iff no quantile exceeded `Delta` at Bonferroni Student-t.
    /// Does NOT by itself claim affirmative equivalence when `se_m_dep_ns` is large.
    silent_pass: bool,
    /// Affirmative equivalence: `true` ONLY when for ALL 10 quantiles,
    /// `|diff_q| + t_critical * se_m_dep_ns <= delta_threshold_ns` with finite `se_m_dep_ns`.
    equivalence_established: bool,
}

struct DetEntropy(u8);
impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(29);
        }
        self.0 = self.0.wrapping_add(7);
        Ok(())
    }
}

/// Process-wide serialization lock for live timing loops so parallel `cargo test` worker threads
/// do not contend for shared L3 cache or multi-threaded FrodoKEM row-tiling cores during sampling.
fn timing_bench_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Process-wide accumulator for deterministic raw JSON evidence export (`CTQC_CT_REPORT_PATH`).
fn report_store() -> &'static Mutex<Vec<CtAnalysisResult>> {
    static STORE: OnceLock<Mutex<Vec<CtAnalysisResult>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(Vec::new()))
}

/// Measures randomized paired timing samples for class 0 vs class 1 (`batch_iters = 1`),
/// runs both cropped Welch's `t`-test and SILENT/RTLF non-parametric 10-quantile analysis,
/// logs the summary, and records the result for `CTQC_CT_REPORT_PATH` JSON export.
fn ct_analyze_classes<F0, F1>(
    name: &str,
    samples_per_class: usize,
    f0: F0,
    f1: F1,
) -> CtAnalysisResult
where
    F0: FnMut(),
    F1: FnMut(),
{
    ct_analyze_classes_batched(name, samples_per_class, 1, f0, f1)
}

/// Measures randomized paired batched timing samples (`batch_iters` consecutive invocations per
/// timing observation, amortized to per-call nanoseconds) so coarse OS timer quantization
/// cannot mask sub-microsecond timing leaks.
fn ct_analyze_classes_batched<F0, F1>(
    name: &str,
    samples_per_class: usize,
    batch_iters: usize,
    f0: F0,
    f1: F1,
) -> CtAnalysisResult
where
    F0: FnMut(),
    F1: FnMut(),
{
    let batch = batch_iters.max(1);
    let effective_timer_floor_ns = SILENT_TIMER_FLOOR_NS / (batch as f64);
    ct_analyze_classes_inner(
        name,
        samples_per_class,
        batch,
        effective_timer_floor_ns,
        SILENT_DEFAULT_REL_DELTA,
        true,
        f0,
        f1,
    )
}

/// Internal runner shared by cryptographic tests (`record_in_report = true`) and synthetic
/// leak self-tests (`record_in_report = false`).
#[allow(clippy::too_many_arguments)]
fn ct_analyze_classes_inner<F0, F1>(
    name: &str,
    samples_per_class: usize,
    batch_iters: usize,
    timer_floor_ns: f64,
    rel_delta: f64,
    record_in_report: bool,
    mut f0: F0,
    mut f1: F1,
) -> CtAnalysisResult
where
    F0: FnMut(),
    F1: FnMut(),
{
    let _bench_guard = timing_bench_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let batch = batch_iters.max(1);
    let batch_f = batch as f64;

    // Warmup both classes identically to prime caches and branch predictors.
    for _ in 0..32 {
        f0();
        f1();
    }

    let mut s0 = Vec::with_capacity(samples_per_class);
    let mut s1 = Vec::with_capacity(samples_per_class);
    let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;

    // Randomized paired sampling: each pair measures `(f0, f1)` or `(f1, f0)` back-to-back in
    // lockstep time alignment to cancel common-mode thermal/DVFS drift while randomizing order.
    for _ in 0..samples_per_class {
        lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let f1_first = (lcg >> 63) == 1;
        if f1_first {
            let t1 = Instant::now();
            for _ in 0..batch {
                f1();
            }
            let d1 = (t1.elapsed().as_nanos() as f64) / batch_f;

            let t0 = Instant::now();
            for _ in 0..batch {
                f0();
            }
            let d0 = (t0.elapsed().as_nanos() as f64) / batch_f;

            s0.push(d0);
            s1.push(d1);
        } else {
            let t0 = Instant::now();
            for _ in 0..batch {
                f0();
            }
            let d0 = (t0.elapsed().as_nanos() as f64) / batch_f;

            let t1 = Instant::now();
            for _ in 0..batch {
                f1();
            }
            let d1 = (t1.elapsed().as_nanos() as f64) / batch_f;

            s0.push(d0);
            s1.push(d1);
        }
    }

    let res = ct_analyze_samples_with_batch(name, &s0, &s1, batch, timer_floor_ns, rel_delta);
    println!(
        "[ct-gate4] {} (batch={}x): welch |t|={:.3} (<{:.1}, mean0={:.1}ns mean1={:.1}ns n0={} n1={}) | \
         SILENT/RTLF relevant-diff max|dq|={:.1}ns (q={:.2}, Delta={:.1}ns) max_t={:.3} (<={:.3}, K={} df={} m={}) \
         equiv={} => {}",
        res.name,
        res.batch_iters,
        res.welch_abs_t,
        res.welch_threshold,
        res.welch_mean0_ns,
        res.welch_mean1_ns,
        res.welch_n0,
        res.welch_n1,
        res.max_abs_quantile_diff_ns,
        res.worst_quantile,
        res.delta_threshold_ns,
        res.max_quantile_z,
        res.t_critical,
        res.block_count,
        res.block_count.saturating_sub(1),
        res.lag_m,
        if res.equivalence_established {
            "YES"
        } else {
            "NO(underpowered)"
        },
        if res.welch_pass && res.silent_pass {
            "PASS"
        } else {
            "FAIL"
        }
    );

    if record_in_report {
        record_and_flush_report(&res);
    }
    res
}

fn fail_closed_result(
    name: &str,
    samples_per_class: usize,
    batch_iters: usize,
    timer_floor_ns: f64,
    rel_delta: f64,
) -> CtAnalysisResult {
    CtAnalysisResult {
        name: name.to_owned(),
        samples_per_class,
        batch_iters,
        welch_n0: 0,
        welch_n1: 0,
        welch_mean0_ns: f64::NAN,
        welch_mean1_ns: f64::NAN,
        welch_abs_t: f64::INFINITY,
        welch_threshold: WELCH_T_THRESHOLD,
        welch_pass: false,
        median0_ns: f64::NAN,
        median1_ns: f64::NAN,
        block_count: 0,
        lag_m: 0,
        rel_delta,
        timer_floor_ns,
        delta_threshold_ns: f64::NAN,
        t_critical: f64::INFINITY,
        alpha_fwer: SILENT_ALPHA_FWER,
        max_abs_quantile_diff_ns: f64::INFINITY,
        max_quantile_z: f64::INFINITY,
        worst_quantile: 0.5,
        deciles: Vec::new(),
        silent_pass: false,
        equivalence_established: false,
    }
}

/// Pure statistical analyzer operating directly on chronologically ordered class-0 and class-1
/// sample slices (nanoseconds). Enables deterministic synthetic self-testing without mocking.
fn ct_analyze_samples(
    name: &str,
    s0: &[f64],
    s1: &[f64],
    timer_floor_ns: f64,
    rel_delta: f64,
) -> CtAnalysisResult {
    ct_analyze_samples_with_batch(name, s0, s1, 1, timer_floor_ns, rel_delta)
}

fn ct_analyze_samples_with_batch(
    name: &str,
    s0: &[f64],
    s1: &[f64],
    batch_iters: usize,
    timer_floor_ns: f64,
    rel_delta: f64,
) -> CtAnalysisResult {
    let batch = batch_iters.max(1);
    let n_min = s0.len().min(s1.len());

    // Fail closed immediately on undersized or non-finite inputs (NaN / +/-Inf).
    if s0.len() < MIN_SAMPLES_PER_CLASS
        || s1.len() < MIN_SAMPLES_PER_CLASS
        || !timer_floor_ns.is_finite()
        || timer_floor_ns < 0.0
        || !rel_delta.is_finite()
        || rel_delta < 0.0
        || s0.iter().any(|x| !x.is_finite())
        || s1.iter().any(|x| !x.is_finite())
    {
        return fail_closed_result(name, n_min, batch, timer_floor_ns, rel_delta);
    }

    // 1. Classic CHES 2017 pooled 95th-percentile cropped Welch's two-sample t-test
    let mut pooled = Vec::with_capacity(s0.len().saturating_add(s1.len()));
    pooled.extend_from_slice(s0);
    pooled.extend_from_slice(s1);
    pooled.sort_by(f64::total_cmp);
    let p95_idx = (pooled.len().saturating_mul(95) / 100).min(pooled.len().saturating_sub(1));
    let cutoff = pooled.get(p95_idx).copied().unwrap_or(f64::INFINITY);
    let c0: Vec<f64> = s0.iter().copied().filter(|&x| x <= cutoff).collect();
    let c1: Vec<f64> = s1.iter().copied().filter(|&x| x <= cutoff).collect();

    let (m0, v0) = mean_and_var(&c0);
    let (m1, v1) = mean_and_var(&c1);
    let welch_abs_t = if c0.is_empty() || c1.is_empty() {
        f64::INFINITY
    } else {
        let denom = (v0 / (c0.len() as f64) + v1 / (c1.len() as f64)).sqrt();
        if !denom.is_finite() {
            f64::INFINITY
        } else if denom > 0.0 {
            ((m0 - m1) / denom).abs()
        } else if (m0 - m1).abs() > 0.0 {
            // Zero variance in both cropped classes with separated means is an exact timing leak.
            f64::INFINITY
        } else {
            0.0
        }
    };
    let welch_pass = welch_abs_t.is_finite() && welch_abs_t < WELCH_T_THRESHOLD;

    // 2. SILENT (arXiv:2504.19821) / RTLF (USENIX Security 2024) non-parametric multi-quantile
    //    analysis over 10 quantiles (including upper-tail q = 0.95) with m-dependent block
    //    variance and Bonferroni Student-t_{K-1} critical values.
    let mut sorted0 = s0.to_vec();
    let mut sorted1 = s1.to_vec();
    sorted0.sort_by(f64::total_cmp);
    sorted1.sort_by(f64::total_cmp);

    let median0_ns = empirical_quantile(&sorted0, 0.5);
    let median1_ns = empirical_quantile(&sorted1, 0.5);
    let delta_threshold_ns =
        timer_floor_ns.max((rel_delta * median0_ns.max(0.0)).min(MAX_DELTA_CAP_NS));

    // Partition chronological streams into K time-aligned contiguous blocks (>= 20 samples/block
    // when available) so common-mode CPU frequency/thermal drift cancels within each block while
    // residual inter-block serial dependence is captured by the lag-m Bartlett/Newey-West kernel.
    let block_count = (n_min / 20).clamp(4, 25).min(n_min / 2);
    let lag_m = if block_count <= 2 {
        0
    } else {
        (block_count / 4).clamp(1, 4).min(block_count - 1)
    };
    let t_critical = student_t_critical(block_count.saturating_sub(1));

    // Pre-sort each contiguous block once so all 10 quantiles reuse sorted block slices.
    let mut blocks0: Vec<Vec<f64>> = Vec::with_capacity(block_count);
    let mut blocks1: Vec<Vec<f64>> = Vec::with_capacity(block_count);
    for k in 0..block_count {
        let start0 = k.saturating_mul(s0.len()) / block_count;
        let end0 = (k.saturating_add(1)).saturating_mul(s0.len()) / block_count;
        let start1 = k.saturating_mul(s1.len()) / block_count;
        let end1 = (k.saturating_add(1)).saturating_mul(s1.len()) / block_count;

        let mut b0 = s0.get(start0..end0).unwrap_or(&[]).to_vec();
        let mut b1 = s1.get(start1..end1).unwrap_or(&[]).to_vec();
        b0.sort_by(f64::total_cmp);
        b1.sort_by(f64::total_cmp);
        blocks0.push(b0);
        blocks1.push(b1);
    }

    let mut deciles = Vec::with_capacity(SILENT_QUANTILES.len());
    let mut max_abs_quantile_diff_ns: f64 = 0.0;
    let mut max_quantile_z: f64 = 0.0;
    let mut worst_quantile: f64 = 0.5;
    let mut any_decile_failed = false;
    let mut all_quantiles_equivalent = t_critical.is_finite() && delta_threshold_ns.is_finite();

    for &q in &SILENT_QUANTILES {
        let q0_ns = empirical_quantile(&sorted0, q);
        let q1_ns = empirical_quantile(&sorted1, q);
        let diff_ns = q1_ns - q0_ns;
        let abs_diff = diff_ns.abs();

        let mut block_diffs = Vec::with_capacity(block_count);
        for (b0, b1) in blocks0.iter().zip(blocks1.iter()) {
            let bq0 = empirical_quantile(b0, q);
            let bq1 = empirical_quantile(b1, q);
            block_diffs.push(bq1 - bq0);
        }

        let se_m_dep_ns = bartlett_m_dep_se(&block_diffs, lag_m);

        // Relevant-difference test (H_0: max_q |delta_q| <= Delta vs H_1: > Delta).
        // Excess beyond Delta is tested against Bonferroni Student-t_{0.9995, K-1}.
        let z_excess = if abs_diff <= delta_threshold_ns {
            0.0
        } else if se_m_dep_ns > 0.0 && se_m_dep_ns.is_finite() {
            (abs_diff - delta_threshold_ns) / se_m_dep_ns
        } else {
            f64::INFINITY
        };

        if abs_diff > delta_threshold_ns && !(z_excess.is_finite() && z_excess <= t_critical) {
            any_decile_failed = true;
        }

        // Affirmative equivalence holds ONLY when the simultaneous upper confidence bound
        // `abs_diff + t_critical * se_m_dep_ns` lies within `Delta` for EVERY quantile.
        if !se_m_dep_ns.is_finite()
            || !abs_diff.is_finite()
            || (abs_diff + t_critical * se_m_dep_ns) > delta_threshold_ns
        {
            all_quantiles_equivalent = false;
        }

        if abs_diff > max_abs_quantile_diff_ns {
            max_abs_quantile_diff_ns = abs_diff;
        }
        if z_excess > max_quantile_z
            || (max_quantile_z == 0.0 && abs_diff >= max_abs_quantile_diff_ns)
        {
            max_quantile_z = z_excess;
            worst_quantile = q;
        }

        deciles.push(CtDecileStat {
            quantile: q,
            q0_ns,
            q1_ns,
            diff_ns,
            se_m_dep_ns,
            z_excess,
        });
    }

    let silent_pass = !any_decile_failed;
    let equivalence_established = silent_pass && all_quantiles_equivalent;

    CtAnalysisResult {
        name: name.to_owned(),
        samples_per_class: n_min,
        batch_iters: batch,
        welch_n0: c0.len(),
        welch_n1: c1.len(),
        welch_mean0_ns: m0,
        welch_mean1_ns: m1,
        welch_abs_t,
        welch_threshold: WELCH_T_THRESHOLD,
        welch_pass,
        median0_ns,
        median1_ns,
        block_count,
        lag_m,
        rel_delta,
        timer_floor_ns,
        delta_threshold_ns,
        t_critical,
        alpha_fwer: SILENT_ALPHA_FWER,
        max_abs_quantile_diff_ns,
        max_quantile_z,
        worst_quantile,
        deciles,
        silent_pass,
        equivalence_established,
    }
}

/// Hyndman–Fan Type-7 linearly interpolated empirical quantile on an already-sorted slice.
fn empirical_quantile(sorted: &[f64], q: f64) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n == 1 {
        return sorted.first().copied().unwrap_or(0.0);
    }
    let clamped_q = q.clamp(0.0, 1.0);
    let pos = clamped_q * ((n - 1) as f64);
    let lo = (pos.floor() as usize).min(n - 1);
    let hi = (pos.ceil() as usize).min(n - 1);
    let frac = pos - (lo as f64);
    let v_lo = sorted.get(lo).copied().unwrap_or(0.0);
    let v_hi = sorted.get(hi).copied().unwrap_or(v_lo);
    v_lo + frac * (v_hi - v_lo)
}

/// Autocorrelation-aware $m$-dependent standard error of the block-quantile difference sequence
/// using a positive semi-definite Bartlett / Newey-West kernel with lag bandwidth `lag_m`.
fn bartlett_m_dep_se(block_diffs: &[f64], lag_m: usize) -> f64 {
    let k = block_diffs.len();
    if k < 2 {
        return 0.0;
    }
    let kf = k as f64;
    let mean = block_diffs.iter().sum::<f64>() / kf;

    let gamma0 = block_diffs
        .iter()
        .map(|&d| {
            let r = d - mean;
            r * r
        })
        .sum::<f64>()
        / kf;

    let eff_lag = lag_m.min(k.saturating_sub(1));
    let mut long_run_var = gamma0;
    for h in 1..=eff_lag {
        let weight = 1.0 - (h as f64) / ((eff_lag + 1) as f64);
        let mut cov_sum = 0.0;
        for (a, b) in block_diffs.iter().zip(block_diffs.iter().skip(h)) {
            cov_sum += (*a - mean) * (*b - mean);
        }
        let gamma_h = cov_sum / kf;
        long_run_var += 2.0 * weight * gamma_h;
    }

    // Never dip below lag-0 i.i.d. block variance due to finite-sample negative autocovariance;
    // apply small-sample K / (K - 1) Bessel scaling so SE = sqrt(var_LR / (K - 1)).
    let conservative_var = long_run_var.max(gamma0).max(0.0);
    (conservative_var / ((k - 1) as f64)).sqrt()
}

fn mean_and_var(xs: &[f64]) -> (f64, f64) {
    if xs.is_empty() {
        return (0.0, 0.0);
    }
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0).max(1.0);
    (mean, var)
}

fn assert_ct_pass(res: &CtAnalysisResult) {
    assert!(
        res.welch_pass,
        "{} Welch t-test timing leak detected: |t|={:.3} >= {:.1} (mean0={:.1}ns, mean1={:.1}ns)",
        res.name, res.welch_abs_t, res.welch_threshold, res.welch_mean0_ns, res.welch_mean1_ns
    );
    assert!(
        res.silent_pass,
        "{} SILENT/RTLF relevant-difference leak detected: max|delta_q|={:.1}ns (q={:.2}, \
         Delta={:.1}ns), max_t={:.3} > t_crit={:.3}",
        res.name,
        res.max_abs_quantile_diff_ns,
        res.worst_quantile,
        res.delta_threshold_ns,
        res.max_quantile_z,
        res.t_critical
    );
}

fn record_and_flush_report(res: &CtAnalysisResult) {
    let mut store = report_store()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    store.push(res.clone());

    let Ok(report_path) = std::env::var("CTQC_CT_REPORT_PATH") else {
        return;
    };
    if report_path.trim().is_empty() {
        return;
    }

    let mut ordered = store.clone();
    ordered.sort_by(|a, b| a.name.cmp(&b.name));
    let json = format_ct_report_json(&ordered);

    let path = Path::new(&report_path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let write_res = std::fs::write(path, json);
    assert!(
        write_res.is_ok(),
        "failed to write Gate 4 CT JSON report to {report_path}: {write_res:?}"
    );
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_f64(out: &mut String, v: f64, decimals: usize) {
    if v.is_finite() {
        let _ = write!(out, "{v:.decimals$}");
    } else {
        out.push_str("null");
    }
}

/// Pure `std::fmt` deterministic RFC 8259 JSON formatter (zero external serde dependency).
fn format_ct_report_json(results: &[CtAnalysisResult]) -> String {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let portable_scalar = cfg!(feature = "portable-scalar");

    let welch_passed = results.iter().filter(|r| r.welch_pass).count();
    let silent_passed = results.iter().filter(|r| r.silent_pass).count();
    let equivalence_established_count =
        results.iter().filter(|r| r.equivalence_established).count();
    let all_passed = results.iter().all(|r| r.welch_pass && r.silent_pass);

    let mut out = String::with_capacity(results.len().saturating_mul(1280).saturating_add(1280));
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"ctqc.gate4.ct-report.v2\",\n");
    let _ = writeln!(out, "  \"generated_unix_secs\": {unix_secs},");
    out.push_str("  \"environment\": {\n");
    out.push_str("    \"os\": ");
    push_json_escaped(&mut out, std::env::consts::OS);
    out.push_str(",\n");
    out.push_str("    \"arch\": ");
    push_json_escaped(&mut out, std::env::consts::ARCH);
    out.push_str(",\n");
    let _ = writeln!(out, "    \"profile\": \"{profile}\",");
    let _ = writeln!(out, "    \"portable_scalar\": {portable_scalar}");
    out.push_str("  },\n");
    out.push_str("  \"methodology\": {\n");
    let _ = writeln!(out, "    \"welch_t_threshold\": {WELCH_T_THRESHOLD:.1},");
    out.push_str("    \"welch_pooled_crop_percentile\": 95,\n");
    out.push_str("    \"sampling_design\": \"randomized_paired_batched\",\n");
    out.push_str(
        "    \"silent_quantiles\": [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95],\n",
    );
    let _ = writeln!(out, "    \"silent_alpha_fwer\": {SILENT_ALPHA_FWER:.6},");
    out.push_str("    \"silent_critical_distribution\": \"bonferroni_student_t_df_k_minus_1\",\n");
    let _ = writeln!(
        out,
        "    \"silent_timer_floor_ns\": {SILENT_TIMER_FLOOR_NS:.1},"
    );
    let _ = writeln!(
        out,
        "    \"silent_default_rel_delta\": {SILENT_DEFAULT_REL_DELTA:.4},"
    );
    let _ = writeln!(
        out,
        "    \"silent_max_delta_cap_ns\": {MAX_DELTA_CAP_NS:.1},"
    );
    out.push_str(
        "    \"hypothesis_semantics\": \"silent_pass tests relevant-difference H_0: max_q |delta_q| <= Delta (failure to reject H_0, not proof of equivalence under high noise); equivalence_established requires |delta_q| + t_crit * SE_m(q) <= Delta for all 10 quantiles.\",\n",
    );
    out.push_str(
        "    \"scope_caveat\": \"Empirical statistical timing regression evidence on tested host/compiler/workload only; not a universal hardware constant-time proof across all CPUs or compilers.\"\n",
    );
    out.push_str("  },\n");
    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"total\": {},", results.len());
    let _ = writeln!(out, "    \"welch_passed\": {welch_passed},");
    let _ = writeln!(out, "    \"silent_passed\": {silent_passed},");
    let _ = writeln!(
        out,
        "    \"equivalence_established\": {equivalence_established_count},"
    );
    let _ = writeln!(out, "    \"all_passed\": {all_passed}");
    out.push_str("  },\n");
    out.push_str("  \"results\": [\n");

    for (idx, r) in results.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"name\": ");
        push_json_escaped(&mut out, &r.name);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"samples_per_class\": {},", r.samples_per_class);
        let _ = writeln!(out, "      \"batch_iters\": {},", r.batch_iters);
        out.push_str("      \"welch\": {\n");
        let _ = writeln!(out, "        \"n0\": {},", r.welch_n0);
        let _ = writeln!(out, "        \"n1\": {},", r.welch_n1);
        out.push_str("        \"mean0_ns\": ");
        push_json_f64(&mut out, r.welch_mean0_ns, 2);
        out.push_str(",\n");
        out.push_str("        \"mean1_ns\": ");
        push_json_f64(&mut out, r.welch_mean1_ns, 2);
        out.push_str(",\n");
        out.push_str("        \"abs_t\": ");
        push_json_f64(&mut out, r.welch_abs_t, 4);
        out.push_str(",\n");
        out.push_str("        \"threshold\": ");
        push_json_f64(&mut out, r.welch_threshold, 2);
        out.push_str(",\n");
        let _ = writeln!(out, "        \"pass\": {}", r.welch_pass);
        out.push_str("      },\n");
        out.push_str("      \"silent_rtlf\": {\n");
        out.push_str("        \"median0_ns\": ");
        push_json_f64(&mut out, r.median0_ns, 2);
        out.push_str(",\n");
        out.push_str("        \"median1_ns\": ");
        push_json_f64(&mut out, r.median1_ns, 2);
        out.push_str(",\n");
        let _ = writeln!(out, "        \"block_count\": {},", r.block_count);
        let _ = writeln!(out, "        \"df\": {},", r.block_count.saturating_sub(1));
        let _ = writeln!(out, "        \"lag_m\": {},", r.lag_m);
        out.push_str("        \"rel_delta\": ");
        push_json_f64(&mut out, r.rel_delta, 4);
        out.push_str(",\n");
        out.push_str("        \"timer_floor_ns\": ");
        push_json_f64(&mut out, r.timer_floor_ns, 2);
        out.push_str(",\n");
        out.push_str("        \"delta_threshold_ns\": ");
        push_json_f64(&mut out, r.delta_threshold_ns, 2);
        out.push_str(",\n");
        out.push_str("        \"alpha_fwer\": ");
        push_json_f64(&mut out, r.alpha_fwer, 6);
        out.push_str(",\n");
        out.push_str("        \"t_critical\": ");
        push_json_f64(&mut out, r.t_critical, 4);
        out.push_str(",\n");
        out.push_str("        \"max_abs_quantile_diff_ns\": ");
        push_json_f64(&mut out, r.max_abs_quantile_diff_ns, 2);
        out.push_str(",\n");
        out.push_str("        \"max_quantile_z\": ");
        push_json_f64(&mut out, r.max_quantile_z, 4);
        out.push_str(",\n");
        out.push_str("        \"worst_quantile\": ");
        push_json_f64(&mut out, r.worst_quantile, 2);
        out.push_str(",\n");
        let _ = writeln!(out, "        \"pass\": {},", r.silent_pass);
        let _ = writeln!(
            out,
            "        \"equivalence_established\": {},",
            r.equivalence_established
        );
        out.push_str("        \"deciles\": [\n");
        for (d_idx, d) in r.deciles.iter().enumerate() {
            out.push_str("          {\"q\": ");
            push_json_f64(&mut out, d.quantile, 2);
            out.push_str(", \"q0_ns\": ");
            push_json_f64(&mut out, d.q0_ns, 2);
            out.push_str(", \"q1_ns\": ");
            push_json_f64(&mut out, d.q1_ns, 2);
            out.push_str(", \"diff_ns\": ");
            push_json_f64(&mut out, d.diff_ns, 2);
            out.push_str(", \"se_m_dep_ns\": ");
            push_json_f64(&mut out, d.se_m_dep_ns, 2);
            out.push_str(", \"z_excess\": ");
            push_json_f64(&mut out, d.z_excess, 4);
            out.push('}');
            if d_idx + 1 < r.deciles.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("        ]\n");
        out.push_str("      },\n");
        let _ = writeln!(
            out,
            "      \"equivalence_established\": {},",
            r.equivalence_established
        );
        let _ = writeln!(out, "      \"pass\": {}", r.welch_pass && r.silent_pass);
        out.push_str("    }");
        if idx + 1 < results.len() {
            out.push(',');
        }
        out.push('\n');
    }

    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Deterministic pseudo-random unit uniform in `(0, 1)` for synthetic statistical self-tests.
fn lcg_unit_f64(state: &mut u64) -> f64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let mantissa = (*state >> 11) as f64;
    (mantissa + 1.0) / (((1u64 << 53) as f64) + 2.0)
}

#[test]
fn silent_rtlf_engine_catches_synthetic_timing_leak_and_passes_equal_distributions() {
    // 1. Equal skewed heavy-tailed distributions with shared thermal/DVFS drift (+20% ramp +
    //    periodic OS preemption spikes) must PASS SILENT/RTLF cleanly.
    let n = 1000usize;
    let mut rng0: u64 = 0x1234_5678_9ABC_DEF0;
    let mut rng1: u64 = 0xFEDC_BA98_7654_3210;
    let mut eq0 = Vec::with_capacity(n);
    let mut eq1 = Vec::with_capacity(n);
    for i in 0..n {
        let thermal_drift = 200.0 * (i as f64) / (n as f64);
        // Right-skewed exponential + occasional 5% heavy-tail OS spike
        let u0 = lcg_unit_f64(&mut rng0);
        let u1 = lcg_unit_f64(&mut rng1);
        let spike0 = if i % 20 == 7 { 8000.0 } else { 0.0 };
        let spike1 = if i % 20 == 13 { 8000.0 } else { 0.0 };
        eq0.push(1000.0 + thermal_drift - 40.0 * u0.ln() + spike0);
        eq1.push(1000.0 + thermal_drift - 40.0 * u1.ln() + spike1);
    }
    let eq_res = ct_analyze_samples(
        "synthetic_equal_skewed_with_thermal_drift",
        &eq0,
        &eq1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(
        eq_res.silent_pass,
        "equal skewed distributions with shared thermal drift should pass SILENT/RTLF: \
         max|dq|={:.1}ns Delta={:.1}ns max_z={:.3}",
        eq_res.max_abs_quantile_diff_ns, eq_res.delta_threshold_ns, eq_res.max_quantile_z
    );

    // 2. Synthetic constant shift (+400 ns > Delta=125 ns) injected into class 1 must FAIL
    //    deterministically under SILENT/RTLF.
    let shifted1: Vec<f64> = eq1.iter().map(|&x| x + 400.0).collect();
    let shift_res = ct_analyze_samples(
        "synthetic_constant_400ns_leak",
        &eq0,
        &shifted1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(
        !shift_res.silent_pass,
        "SILENT/RTLF failed to detect synthetic +400ns timing shift!"
    );
    assert!(
        shift_res.max_abs_quantile_diff_ns > shift_res.delta_threshold_ns,
        "expected quantile shift above Delta"
    );
    assert!(
        shift_res.max_quantile_z > shift_res.t_critical,
        "expected max_quantile_z > t_critical ({:.3}), got {:.3}",
        shift_res.t_critical,
        shift_res.max_quantile_z
    );

    // 3. Synthetic tail-only bimodal leak (only 20% of class 1 executes an extra +1500 ns branch;
    //    median stays nearly unchanged, proving multi-quantile deciles catch leaks that median-only
    //    tests miss!).
    let bimodal1: Vec<f64> = eq1
        .iter()
        .enumerate()
        .map(|(i, &x)| if i % 5 == 0 { x + 1500.0 } else { x })
        .collect();
    let bimodal_res = ct_analyze_samples(
        "synthetic_20pct_tail_branch_leak",
        &eq0,
        &bimodal1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(
        !bimodal_res.silent_pass,
        "SILENT/RTLF failed to detect synthetic 20% tail-branch timing leak!"
    );
    assert!(
        bimodal_res.worst_quantile >= 0.8,
        "expected tail leak to trigger at upper deciles (>=0.8), got q={:.1}",
        bimodal_res.worst_quantile
    );

    // 4. Live wall-clock synthetic leak through `ct_analyze_classes_inner` (unrecorded in JSON
    //    report): class 1 performs deterministic extra work (~5+ us), proving the live measurement
    //    pipeline deterministically catches real secret-dependent execution-time differences.
    let mut acc0: u64 = 1;
    let mut acc1: u64 = 1;
    let live_leak = ct_analyze_classes_inner(
        "synthetic_live_clock_leak_self_test",
        400,
        1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
        false,
        || {
            let mut v = black_box(acc0);
            for _ in 0..8 {
                v = v.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            acc0 = black_box(v);
        },
        || {
            let mut v = black_box(acc1);
            for _ in 0..8000 {
                v = v.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            acc1 = black_box(v);
        },
    );
    assert!(
        !live_leak.silent_pass,
        "live SILENT/RTLF pipeline failed to catch real synthetic wall-clock timing leak!"
    );
    assert!(
        !live_leak.welch_pass,
        "live Welch pipeline failed to catch real synthetic wall-clock timing leak!"
    );
}

#[test]
fn ct_analyzer_zero_variance_separated_fails_closed() {
    let s0 = vec![100.0; 100];
    let s1 = vec![500.0; 100];
    let res = ct_analyze_samples(
        "synthetic_zero_variance_separated",
        &s0,
        &s1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(
        !res.welch_pass,
        "zero-variance separated classes MUST fail closed on Welch (got |t|={})",
        res.welch_abs_t
    );
    assert!(res.welch_abs_t.is_infinite());
    assert!(!res.silent_pass);
    assert!(!res.equivalence_established);

    // Identical zero-variance classes MUST return |t| == 0.0 and establish equivalence cleanly.
    let eq = ct_analyze_samples(
        "synthetic_zero_variance_identical",
        &s0,
        &s0,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert_eq!(eq.welch_abs_t, 0.0);
    assert!(eq.welch_pass);
    assert!(eq.silent_pass);
    assert!(eq.equivalence_established);
}

#[test]
fn ct_analyzer_nan_and_short_inputs_fail_closed() {
    let short = vec![100.0; 7];
    let normal = vec![100.0; 100];
    let short_res = ct_analyze_samples(
        "synthetic_short_input",
        &short,
        &normal,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(!short_res.welch_pass, "short input (<8) MUST fail closed");
    assert!(!short_res.silent_pass, "short input (<8) MUST fail closed");
    assert!(!short_res.equivalence_established);
    assert!(short_res.welch_abs_t.is_infinite());

    let mut with_nan = normal.clone();
    if let Some(slot) = with_nan.get_mut(10) {
        *slot = f64::NAN;
    }
    let nan_res = ct_analyze_samples(
        "synthetic_nan_input",
        &with_nan,
        &normal,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(!nan_res.welch_pass, "NaN input MUST fail closed");
    assert!(!nan_res.silent_pass, "NaN input MUST fail closed");
    assert!(!nan_res.equivalence_established);
    assert!(nan_res.welch_abs_t.is_infinite());

    let mut with_inf = normal.clone();
    if let Some(slot) = with_inf.get_mut(20) {
        *slot = f64::INFINITY;
    }
    let inf_res = ct_analyze_samples(
        "synthetic_inf_input",
        &normal,
        &with_inf,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(!inf_res.welch_pass, "Inf input MUST fail closed");
    assert!(!inf_res.silent_pass, "Inf input MUST fail closed");
    assert!(!inf_res.equivalence_established);
    assert!(inf_res.welch_abs_t.is_infinite());
}

#[test]
fn ct_analyzer_noisy_underpowered_cannot_claim_equivalence() {
    // High-noise equal-mean classes: relevant-difference test finds no significant leak
    // (`silent_pass == true`), YET the wide confidence interval (`abs_diff + t_crit * SE > Delta`)
    // MUST prevent claiming affirmative equivalence (`equivalence_established == false`).
    let n = 100usize;
    let mut rng0: u64 = 0x1111_2222_3333_4444;
    let mut rng1: u64 = 0x5555_6666_7777_8888;
    let mut noisy0 = Vec::with_capacity(n);
    let mut noisy1 = Vec::with_capacity(n);
    for _ in 0..n {
        let e0 = (lcg_unit_f64(&mut rng0) - 0.5) * 16_000.0;
        let e1 = (lcg_unit_f64(&mut rng1) - 0.5) * 16_000.0;
        noisy0.push(10_000.0 + e0);
        noisy1.push(10_000.0 + e1);
    }
    let noisy_res = ct_analyze_samples(
        "synthetic_high_noise_underpowered",
        &noisy0,
        &noisy1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(
        noisy_res.silent_pass,
        "zero-shift noisy streams should not trigger a false relevant-difference failure"
    );
    assert!(
        !noisy_res.equivalence_established,
        "high-noise underpowered run MUST NOT claim affirmative equivalence!"
    );

    // Verify MAX_DELTA_CAP_NS hard ceiling on multi-millisecond operations (20 ms median ->
    // 1% = 200 us MUST be capped at 50 us = 50_000 ns) and verify JSON export carries
    // `equivalence_established`.
    let slow0 = vec![20_000_000.0; 100];
    let slow1 = vec![20_000_000.0; 100];
    let slow_res = ct_analyze_samples(
        "synthetic_20ms_delta_cap",
        &slow0,
        &slow1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert_eq!(slow_res.delta_threshold_ns, MAX_DELTA_CAP_NS);
    assert!(slow_res.equivalence_established);

    let report_json = format_ct_report_json(&[noisy_res, slow_res]);
    assert!(report_json.contains("\"equivalence_established\": false"));
    assert!(report_json.contains("\"equivalence_established\": true"));
}

#[test]
fn ct_analyzer_catches_upper_tail_p95_spike() {
    // 7% of class-1 samples take a +600 ns secret-dependent branch; deciles 0.1..=0.9 are
    // unaffected, so only upper-tail q = 0.95 catches the leak cleanly.
    let n = 1000usize;
    let mut rng0: u64 = 0xCAFE_BABE_1234_5678;
    let mut rng1: u64 = 0x8765_4321_FACE_B00C;
    let mut s0 = Vec::with_capacity(n);
    let mut s1 = Vec::with_capacity(n);
    for i in 0..n {
        let j0 = (lcg_unit_f64(&mut rng0) - 0.5) * 4.0;
        let j1 = (lcg_unit_f64(&mut rng1) - 0.5) * 4.0;
        let spike = if i % 14 == 0 { 600.0 } else { 0.0 };
        s0.push(1000.0 + j0);
        s1.push(1000.0 + j1 + spike);
    }
    let res = ct_analyze_samples(
        "synthetic_7pct_upper_tail_p95_spike",
        &s0,
        &s1,
        SILENT_TIMER_FLOOR_NS,
        SILENT_DEFAULT_REL_DELTA,
    );
    assert!(
        !res.silent_pass,
        "10-quantile analyzer (with q=0.95) MUST catch 7% upper-tail spike"
    );
    assert!(!res.equivalence_established);
    assert!(
        (res.worst_quantile - 0.95).abs() < 1e-9,
        "expected worst_quantile == 0.95, got {}",
        res.worst_quantile
    );
}

#[test]
fn dudect_ct_eq_and_dh_kem_implicit_rejection() -> Result<(), CtaiError> {
    let a = [0xAAu8; 64];
    let mut b_diff_first = a;
    b_diff_first[0] ^= 0x01;
    assert!(ct_eq(&a, &a));
    assert!(!ct_eq(&a, &b_diff_first));

    let res_cteq = ct_analyze_classes_batched(
        "ct_eq(64B equal vs diff@0)",
        1000,
        FAST_OP_BATCH_ITERS,
        || {
            black_box(ct_eq(black_box(&a), black_box(&a)));
        },
        || {
            black_box(ct_eq(black_box(&a), black_box(&b_diff_first)));
        },
    );
    assert_ct_pass(&res_cteq);

    // X25519 DH-KEM valid ciphertext vs all-zero low-order implicit rejection
    let sk25519 = [0x33u8; 32];
    let rej_seed = [0x77u8; 32];
    let pk25519 = X25519DhKem::public_key_from_seed(&sk25519);
    let (valid_ct, expected_ss25519) =
        X25519DhKem::encapsulate_deterministic(&pk25519, &[0x44u8; 32])?;
    let low_order_ct = [0u8; 32];
    assert_eq!(
        X25519DhKem::decapsulate(&sk25519, &rej_seed, &valid_ct),
        expected_ss25519
    );
    assert_ne!(
        X25519DhKem::decapsulate(&sk25519, &rej_seed, &low_order_ct),
        expected_ss25519
    );

    let res_x25519 = ct_analyze_classes(
        "X25519 DH-KEM decap (valid vs low-order implicit reject)",
        1000,
        || {
            black_box(X25519DhKem::decapsulate(
                black_box(&sk25519),
                black_box(&rej_seed),
                black_box(&valid_ct),
            ));
        },
        || {
            black_box(X25519DhKem::decapsulate(
                black_box(&sk25519),
                black_box(&rej_seed),
                black_box(&low_order_ct),
            ));
        },
    );
    assert_ct_pass(&res_x25519);

    // X448 DH-KEM valid ciphertext vs all-zero low-order implicit rejection
    let sk448 = [0x55u8; 56];
    let pk448 = X448DhKem::public_key_from_seed(&sk448);
    let (valid_ct448, expected_ss448) =
        X448DhKem::encapsulate_deterministic(&pk448, &[0x66u8; 56])?;
    let low_order_ct448 = [0u8; 56];
    assert_eq!(
        X448DhKem::decapsulate(&sk448, &rej_seed, &valid_ct448),
        expected_ss448
    );
    assert_ne!(
        X448DhKem::decapsulate(&sk448, &rej_seed, &low_order_ct448),
        expected_ss448
    );

    let res_x448 = ct_analyze_classes(
        "X448 DH-KEM decap (valid vs low-order implicit reject)",
        600,
        || {
            black_box(X448DhKem::decapsulate(
                black_box(&sk448),
                black_box(&rej_seed),
                black_box(&valid_ct448),
            ));
        },
        || {
            black_box(X448DhKem::decapsulate(
                black_box(&sk448),
                black_box(&rej_seed),
                black_box(&low_order_ct448),
            ));
        },
    );
    assert_ct_pass(&res_x448);
    Ok(())
}

#[test]
fn dudect_kem_combiner_0101_and_rtc_cmt4_unconditional_verify() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(11))?;
    let sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x21u8; 64], 1);
    let ek = keygen_from_seed(&sk)?;
    let (valid_ct, expected_ss) = encapsulate(&ek, &mut rng)?;
    let mut tampered_ct = valid_ct.clone();
    if let Some(last) = tampered_ct.last_mut() {
        *last ^= 0xFF;
    }
    assert_eq!(
        decapsulate(&sk, &ek, &valid_ct)?.as_bytes(),
        expected_ss.as_bytes()
    );
    assert_ne!(
        decapsulate(&sk, &ek, &tampered_ct)?.as_bytes(),
        expected_ss.as_bytes()
    );

    let res_kem = ct_analyze_classes(
        "0x0101 CTAI-KEM-COMB-v1 decap (valid vs implicit-reject)",
        300,
        || {
            let _ = black_box(decapsulate(
                black_box(&sk),
                black_box(&ek),
                black_box(&valid_ct),
            ));
        },
        || {
            let _ = black_box(decapsulate(
                black_box(&sk),
                black_box(&ek),
                black_box(&tampered_ct),
            ));
        },
    );
    assert_ct_pass(&res_kem);

    // 0x0101 AES-256-GCM-SIV + RtC-384: bad P vs bad T_base must take indistinguishable time
    let k = [0x88u8; 32];
    let n12 = [0x11u8; 12];
    let aad = b"dudect-rtc-cmt4";
    let pt = [0x33u8; 256];
    let (ct1, tag1) = seal_detached::<CtaiSovereignMaxHqc>(&k, &n12, aad, &pt)?;
    let mut bad_tbase = tag1.clone();
    if let Some(b) = bad_tbase.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p = tag1.clone();
    if let Some(b) = bad_p.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        open_detached::<CtaiSovereignMaxHqc>(&k, &n12, aad, &ct1, &tag1)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        open_detached::<CtaiSovereignMaxHqc>(&k, &n12, aad, &ct1, &bad_tbase),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_detached::<CtaiSovereignMaxHqc>(&k, &n12, aad, &ct1, &bad_p),
        Err(CtaiError::AuthenticationFailed)
    );

    let res_rtc_gcm = ct_analyze_classes_batched(
        "0x0101 RtC-384 open (bad T_base vs bad P)",
        400,
        FAST_OP_BATCH_ITERS,
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxHqc>(
                black_box(&k),
                black_box(&n12),
                aad,
                black_box(&ct1),
                black_box(&bad_tbase),
            ));
        },
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxHqc>(
                black_box(&k),
                black_box(&n12),
                aad,
                black_box(&ct1),
                black_box(&bad_p),
            ));
        },
    );
    assert_ct_pass(&res_rtc_gcm);

    // 0x0102 XChaCha20-SIV + RtC-384: bad SIV vs bad P must take indistinguishable time
    let n24 = [0x22u8; 24];
    let (ct2, tag2) = seal_detached::<CtaiSovereignMaxFrodo>(&k, &n24, aad, &pt)?;
    let mut bad_siv = tag2.clone();
    if let Some(b) = bad_siv.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p2 = tag2.clone();
    if let Some(b) = bad_p2.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        open_detached::<CtaiSovereignMaxFrodo>(&k, &n24, aad, &ct2, &tag2)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        open_detached::<CtaiSovereignMaxFrodo>(&k, &n24, aad, &ct2, &bad_siv),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_detached::<CtaiSovereignMaxFrodo>(&k, &n24, aad, &ct2, &bad_p2),
        Err(CtaiError::AuthenticationFailed)
    );

    let res_rtc_xsiv = ct_analyze_classes_batched(
        "0x0102 XChaCha20-SIV + RtC-384 open (bad SIV vs bad P)",
        400,
        FAST_OP_BATCH_ITERS,
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxFrodo>(
                black_box(&k),
                black_box(&n24),
                aad,
                black_box(&ct2),
                black_box(&bad_siv),
            ));
        },
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxFrodo>(
                black_box(&k),
                black_box(&n24),
                aad,
                black_box(&ct2),
                black_box(&bad_p2),
            ));
        },
    );
    assert_ct_pass(&res_rtc_xsiv);

    Ok(())
}

#[test]
fn dudect_frodokem1344_decap_valid_vs_implicit_reject() -> Result<(), CtaiError> {
    let seed = [0x42u8; FRODO1344_SEED_BYTES];
    let pk = FrodoKem1344Shake::public_key_from_seed(&seed);
    let mu = [0x19u8; FRODO1344_MU_BYTES];
    let salt = [0x7Au8; FRODO1344_SALT_BYTES];
    let (valid_ct, expected_ss) = FrodoKem1344Shake::encapsulate_deterministic(&pk, &mu, &salt)?;
    let mut tampered_ct = valid_ct.clone();
    if let Some(b) = tampered_ct.get_mut(0) {
        *b ^= 0x80;
    }

    assert_eq!(
        FrodoKem1344Shake::decapsulate_from_seed(&seed, &valid_ct)?,
        expected_ss
    );
    assert_ne!(
        FrodoKem1344Shake::decapsulate_from_seed(&seed, &tampered_ct)?,
        expected_ss
    );

    let res_frodo = ct_analyze_classes(
        "FrodoKEM-1344-SHAKE decap (seed-only, valid vs implicit-reject)",
        300,
        || {
            let _ = black_box(FrodoKem1344Shake::decapsulate_from_seed(
                black_box(&seed),
                black_box(&valid_ct),
            ));
        },
        || {
            let _ = black_box(FrodoKem1344Shake::decapsulate_from_seed(
                black_box(&seed),
                black_box(&tampered_ct),
            ));
        },
    );
    assert_ct_pass(&res_frodo);

    // Pre-expanded Frodo1344ExpandedKey (uncached Matrix A): valid vs FO implicit-reject
    let expanded_uncached = Frodo1344ExpandedKey::from_seed(&seed);
    assert!(!expanded_uncached.has_cached_matrix_a());
    assert_eq!(expanded_uncached.decapsulate(&valid_ct)?, expected_ss);
    assert_ne!(expanded_uncached.decapsulate(&tampered_ct)?, expected_ss);

    let res_frodo_exp = ct_analyze_classes(
        "Frodo1344ExpandedKey decap (uncached, valid vs FO implicit-reject)",
        300,
        || {
            let _ = black_box(expanded_uncached.decapsulate(black_box(&valid_ct)));
        },
        || {
            let _ = black_box(expanded_uncached.decapsulate(black_box(&tampered_ct)));
        },
    );
    assert_ct_pass(&res_frodo_exp);

    // Pre-expanded Frodo1344ExpandedKey with ISO/IEC 18033-2 §9.4 cached Matrix A (3.45 MiB)
    let expanded_cached = Frodo1344ExpandedKey::from_seed(&seed).with_cached_matrix_a();
    assert!(expanded_cached.has_cached_matrix_a());
    assert_eq!(expanded_cached.decapsulate(&valid_ct)?, expected_ss);
    assert_ne!(expanded_cached.decapsulate(&tampered_ct)?, expected_ss);

    let res_frodo_cached = ct_analyze_classes(
        "Frodo1344ExpandedKey decap (cached Matrix A, valid vs FO implicit-reject)",
        300,
        || {
            let _ = black_box(expanded_cached.decapsulate(black_box(&valid_ct)));
        },
        || {
            let _ = black_box(expanded_cached.decapsulate(black_box(&tampered_ct)));
        },
    );
    assert_ct_pass(&res_frodo_cached);

    Ok(())
}

#[test]
fn dudect_multirecip_anonymous_enrolled_vs_absent_corrupted_payload() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(55))?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);

    let enrolled_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x11u8; 64], 1);
    let other_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x22u8; 64], 1);
    let absent_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x99u8; 64], 1);

    let enrolled_ek = keygen_from_seed(&enrolled_sk)?;
    let other_ek = keygen_from_seed(&other_sk)?;

    let payload = [0x5Au8; 1024];
    let aad = b"dudect-multirecip-anon";
    let mut env = seal_multi_recipient(
        &mut rng,
        &[&enrolled_ek, &other_ek],
        RecipientMode::Anonymous,
        None,
        &payload,
        aad,
        &policy,
    )?;

    assert_eq!(
        open_multi_recipient(&enrolled_sk, None, &env, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    assert_eq!(
        open_multi_recipient(&absent_sk, None, &env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    if let Some(last) = env.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        open_multi_recipient(&enrolled_sk, None, &env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient(&absent_sk, None, &env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    let res_multi = ct_analyze_classes(
        "0x0102 MultiRecip anonymous open (enrolled vs absent, corrupted 1KiB tag)",
        200,
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&enrolled_sk),
                None,
                black_box(&env),
                aad,
                &policy,
            ));
        },
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&absent_sk),
                None,
                black_box(&env),
                aad,
                &policy,
            ));
        },
    );
    assert_ct_pass(&res_multi);
    Ok(())
}

#[test]
fn dudect_multirecip_0101_anonymous_forged_zero_dek_payload() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(88))?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max_non_lattice(1, &exp);

    let enrolled_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x13u8; 64], 1);
    let other_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x24u8; 64], 1);
    let absent_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x97u8; 64], 1);

    let enrolled_ek = keygen_from_seed(&enrolled_sk)?;
    let other_ek = keygen_from_seed(&other_sk)?;

    // Forge a 0x0101 Anonymous MultiRecip envelope whose payload is validly encrypted & RtC-384
    // committed under the public all-zero [0u8; 32] DEK while the enrolled slot wraps a non-zero DEK.
    let mut forged_env = Vec::new();
    write_header(
        &mut forged_env,
        EnvelopeType::MultiRecip,
        SuiteId::CtaiSovereignMaxHqc,
        1,
        0x0000,
        &[],
    )?;
    let header_dig = sha3_512(&forged_env);
    let aead_nonce = [0x3Au8; CtaiSovereignMaxHqc::AEAD_NONCE_BYTES];
    forged_env.extend_from_slice(&aead_nonce);
    forged_env.extend_from_slice(&2u16.to_be_bytes());

    let real_slot_dek = [0x5Cu8; 32];
    for ek in [&enrolled_ek, &other_ek] {
        let (kem_ct, ss) = encapsulate(ek, &mut rng)?;
        let kek = derive_multirecip_kek(&ss, &header_dig, ek, &aead_nonce)?;
        let wrapped = wrap_dek::<CtaiSovereignMaxHqc>(
            &kek,
            &header_dig,
            ek.pk_bundle_digest(),
            &aead_nonce,
            &real_slot_dek,
        )?;
        let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        forged_env.extend_from_slice(&[0u8; 16]);
        forged_env.extend_from_slice(&kem_ct_len.to_be_bytes());
        forged_env.extend_from_slice(&kem_ct);
        forged_env.extend_from_slice(&wrapped);
    }

    let payload = [0x5Au8; 1024];
    let aad = b"dudect-multirecip-0101-forged-zero-dek";
    let pt_len_u64 = u64::try_from(payload.len()).map_err(|_| CtaiError::MalformedHeader)?;
    forged_env.extend_from_slice(&pt_len_u64.to_be_bytes());
    let a_canon = build_a_canon(&forged_env, aad);
    let (ct, wire_tag) =
        seal_detached::<CtaiSovereignMaxHqc>(&[0u8; 32], &aead_nonce, &a_canon, &payload)?;
    forged_env.extend_from_slice(&ct);
    forged_env.extend_from_slice(&wire_tag);

    assert_eq!(
        open_multi_recipient(&enrolled_sk, None, &forged_env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient(&absent_sk, None, &forged_env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    let res_forged = ct_analyze_classes(
        "0x0101 MultiRecip anonymous open (enrolled vs absent, [0u8; 32]-forged payload)",
        200,
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&enrolled_sk),
                None,
                black_box(&forged_env),
                aad,
                &policy,
            ));
        },
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&absent_sk),
                None,
                black_box(&forged_env),
                aad,
                &policy,
            ));
        },
    );
    assert_ct_pass(&res_forged);
    Ok(())
}

#[test]
fn dudect_v03_turbo_aead_0112_0113_0114_unconditional_verify() -> Result<(), CtaiError> {
    let k = [0x88u8; 32];
    let aad = b"dudect-v03-turbo-aead";
    let pt = [0x33u8; 256];

    // 0x0112 AES-256-GCM-SIV + TurboSHAKE256 RtC-384 (bad T_base vs bad P)
    let s112 = AeadSession::<CtaiSovereignTurboMrae>::new(&k)?;
    let n12 = [0x11u8; 12];
    let (ct112, tag112) = s112.seal_detached(&n12, aad, &pt)?;
    let mut bad_tb = tag112.clone();
    if let Some(b) = bad_tb.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p = tag112.clone();
    if let Some(b) = bad_p.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        s112.open_detached(&n12, aad, &ct112, &tag112)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        s112.open_detached(&n12, aad, &ct112, &bad_tb),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        s112.open_detached(&n12, aad, &ct112, &bad_p),
        Err(CtaiError::AuthenticationFailed)
    );

    let res112 = ct_analyze_classes_batched(
        "0x0112 Turbo-MRAE RtC-384 open (bad T_base vs bad P)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            let _ = black_box(s112.open_detached(
                black_box(&n12),
                aad,
                black_box(&ct112),
                black_box(&bad_tb),
            ));
        },
        || {
            let _ = black_box(s112.open_detached(
                black_box(&n12),
                aad,
                black_box(&ct112),
                black_box(&bad_p),
            ));
        },
    );
    assert_ct_pass(&res112);

    // 0x0113 XChaCha20-TurboSIV + TurboSHAKE256 RtC-384 (bad SIV vs bad P)
    let s113 = AeadSession::<CtaiSovereignTurboSwMrae>::new(&k)?;
    let n24 = [0x22u8; 24];
    let (ct113, tag113) = s113.seal_detached(&n24, aad, &pt)?;
    let mut bad_siv = tag113.clone();
    if let Some(b) = bad_siv.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p113 = tag113.clone();
    if let Some(b) = bad_p113.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        s113.open_detached(&n24, aad, &ct113, &tag113)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        s113.open_detached(&n24, aad, &ct113, &bad_siv),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        s113.open_detached(&n24, aad, &ct113, &bad_p113),
        Err(CtaiError::AuthenticationFailed)
    );

    let res113 = ct_analyze_classes_batched(
        "0x0113 Turbo-SW-MRAE RtC-384 open (bad SIV vs bad P)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            let _ = black_box(s113.open_detached(
                black_box(&n24),
                aad,
                black_box(&ct113),
                black_box(&bad_siv),
            ));
        },
        || {
            let _ = black_box(s113.open_detached(
                black_box(&n24),
                aad,
                black_box(&ct113),
                black_box(&bad_p113),
            ));
        },
    );
    assert_ct_pass(&res113);

    // 0x0114 AEGIS-256 + TurboSHAKE256 CTX-384 (bad CT vs bad CTX tag)
    let s114 = AeadSession::<CtaiSovereignStreamAegis>::new(&k)?;
    let n32 = [0x44u8; 32];
    let (ct114, tag114) = s114.seal_detached(&n32, aad, &pt)?;
    let mut bad_ct114 = ct114.clone();
    if let Some(b) = bad_ct114.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_tag114 = tag114.clone();
    if let Some(b) = bad_tag114.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        s114.open_detached(&n32, aad, &ct114, &tag114)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        s114.open_detached(&n32, aad, &bad_ct114, &tag114),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        s114.open_detached(&n32, aad, &ct114, &bad_tag114),
        Err(CtaiError::AuthenticationFailed)
    );

    let res114 = ct_analyze_classes_batched(
        "0x0114 AEGIS-256 + CTX-384 open (bad CT vs bad CTX tag)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            let _ = black_box(s114.open_detached(
                black_box(&n32),
                aad,
                black_box(&bad_ct114),
                black_box(&tag114),
            ));
        },
        || {
            let _ = black_box(s114.open_detached(
                black_box(&n32),
                aad,
                black_box(&ct114),
                black_box(&bad_tag114),
            ));
        },
    );
    assert_ct_pass(&res114);

    Ok(())
}

#[test]
fn dudect_v03_aead_open_in_place_detached_0112_0113_0114() -> Result<(), CtaiError> {
    let k = [0x99u8; 32];
    let aad = b"dudect-v03-session-in-place";
    let pt = [0x5Au8; 256];

    // 0x0112 AeadSession::open_in_place_detached (bad T_base vs bad P)
    let s112 = AeadSession::<CtaiSovereignTurboMrae>::new(&k)?;
    let n12 = [0x12u8; 12];
    let mut ct112 = pt;
    let mut tag112 = [0u8; CtaiSovereignTurboMrae::WIRE_TAG_BYTES];
    s112.seal_in_place_detached(&n12, aad, &mut ct112, &mut tag112)?;
    let mut bad_tb = tag112;
    bad_tb[0] ^= 0x01;
    let mut bad_p = tag112;
    if let Some(b) = bad_p.last_mut() {
        *b ^= 0x01;
    }

    let mut check_buf = ct112;
    s112.open_in_place_detached(&n12, aad, &mut check_buf, &tag112)?;
    assert_eq!(check_buf, pt);
    check_buf = ct112;
    assert_eq!(
        s112.open_in_place_detached(&n12, aad, &mut check_buf, &bad_tb),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(check_buf, [0u8; 256]);
    check_buf = ct112;
    assert_eq!(
        s112.open_in_place_detached(&n12, aad, &mut check_buf, &bad_p),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(check_buf, [0u8; 256]);

    let mut scratch0 = [0u8; 256];
    let mut scratch1 = [0u8; 256];
    let res112_ip = ct_analyze_classes_batched(
        "0x0112 AeadSession::open_in_place_detached (bad T_base vs bad P)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            scratch0.copy_from_slice(&ct112);
            let _ = black_box(s112.open_in_place_detached(
                black_box(&n12),
                aad,
                black_box(&mut scratch0),
                black_box(&bad_tb),
            ));
        },
        || {
            scratch1.copy_from_slice(&ct112);
            let _ = black_box(s112.open_in_place_detached(
                black_box(&n12),
                aad,
                black_box(&mut scratch1),
                black_box(&bad_p),
            ));
        },
    );
    assert_ct_pass(&res112_ip);

    // 0x0113 AeadSession::open_in_place_detached (bad SIV vs bad P)
    let s113 = AeadSession::<CtaiSovereignTurboSwMrae>::new(&k)?;
    let n24 = [0x23u8; 24];
    let mut ct113 = pt;
    let mut tag113 = [0u8; CtaiSovereignTurboSwMrae::WIRE_TAG_BYTES];
    s113.seal_in_place_detached(&n24, aad, &mut ct113, &mut tag113)?;
    let mut bad_siv = tag113;
    bad_siv[0] ^= 0x01;
    let mut bad_p113 = tag113;
    if let Some(b) = bad_p113.last_mut() {
        *b ^= 0x01;
    }

    check_buf = ct113;
    s113.open_in_place_detached(&n24, aad, &mut check_buf, &tag113)?;
    assert_eq!(check_buf, pt);
    check_buf = ct113;
    assert_eq!(
        s113.open_in_place_detached(&n24, aad, &mut check_buf, &bad_siv),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(check_buf, [0u8; 256]);
    check_buf = ct113;
    assert_eq!(
        s113.open_in_place_detached(&n24, aad, &mut check_buf, &bad_p113),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(check_buf, [0u8; 256]);

    let res113_ip = ct_analyze_classes_batched(
        "0x0113 AeadSession::open_in_place_detached (bad SIV vs bad P)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            scratch0.copy_from_slice(&ct113);
            let _ = black_box(s113.open_in_place_detached(
                black_box(&n24),
                aad,
                black_box(&mut scratch0),
                black_box(&bad_siv),
            ));
        },
        || {
            scratch1.copy_from_slice(&ct113);
            let _ = black_box(s113.open_in_place_detached(
                black_box(&n24),
                aad,
                black_box(&mut scratch1),
                black_box(&bad_p113),
            ));
        },
    );
    assert_ct_pass(&res113_ip);

    // 0x0114 AeadSession::open_in_place_detached (bad CT vs bad CTX-384 tag)
    let s114 = AeadSession::<CtaiSovereignStreamAegis>::new(&k)?;
    let n32 = [0x45u8; 32];
    let mut ct114 = pt;
    let mut tag114 = [0u8; CtaiSovereignStreamAegis::WIRE_TAG_BYTES];
    s114.seal_in_place_detached(&n32, aad, &mut ct114, &mut tag114)?;
    let mut bad_ct114 = ct114;
    bad_ct114[0] ^= 0x01;
    let mut bad_tag114 = tag114;
    if let Some(b) = bad_tag114.last_mut() {
        *b ^= 0x01;
    }

    check_buf = ct114;
    s114.open_in_place_detached(&n32, aad, &mut check_buf, &tag114)?;
    assert_eq!(check_buf, pt);
    check_buf = bad_ct114;
    assert_eq!(
        s114.open_in_place_detached(&n32, aad, &mut check_buf, &tag114),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(check_buf, [0u8; 256]);
    check_buf = ct114;
    assert_eq!(
        s114.open_in_place_detached(&n32, aad, &mut check_buf, &bad_tag114),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(check_buf, [0u8; 256]);

    let res114_ip = ct_analyze_classes_batched(
        "0x0114 AeadSession::open_in_place_detached (bad CT vs bad CTX-384 tag)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            scratch0.copy_from_slice(&bad_ct114);
            let _ = black_box(s114.open_in_place_detached(
                black_box(&n32),
                aad,
                black_box(&mut scratch0),
                black_box(&tag114),
            ));
        },
        || {
            scratch1.copy_from_slice(&ct114);
            let _ = black_box(s114.open_in_place_detached(
                black_box(&n32),
                aad,
                black_box(&mut scratch1),
                black_box(&bad_tag114),
            ));
        },
    );
    assert_ct_pass(&res114_ip);

    Ok(())
}

#[test]
fn dudect_m2_ste_receipt_and_split_custody_ct() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(101))?;
    let policy = MinimumPolicy::production_v1_compact(1);

    // 1. SteNonRepudiationReceipt (CTAI-RCPT-v1): valid vs tampered digest comparison and
    //    verify_ste_receipt byte-position timing invariance on canonical_aad_digest mismatch.
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x31u8; 64], 1);
    let recip_ek = keygen_from_seed(&recip_sk)?;
    let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x41u8; 64], 1);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;

    let schema = RequiredContextSchema::standard_object_v1();
    let expected_ctx = ExpectedContext::builder(&schema)
        .set("tenant", b"ctqc-tenant-alpha")
        .set("application", b"ctai-verify-gate4")
        .set("purpose", b"ste-receipt-ct")
        .set("record_type", b"audit-record")
        .set("object_id", b"obj-0001")
        .set("policy_version", b"1")
        .build()?;
    let payload = [0x6Cu8; 128];

    let env = seal_authenticated_object(
        &mut rng,
        &recip_ek,
        &sender_sk,
        &payload,
        &expected_ctx,
        &policy,
    )?;
    let (opened_pt, valid_receipt) = open_authenticated_object_with_receipt(
        &recip_sk,
        &sender_vk,
        &env,
        &expected_ctx,
        &policy,
    )?;
    assert_eq!(opened_pt.as_slice(), payload.as_slice());
    verify_ste_receipt(
        &valid_receipt,
        &sender_vk,
        &recip_ek,
        &payload,
        &expected_ctx,
        &policy,
    )?;

    // Wire layout of CTAI-RCPT-v1:
    //   0..12 magic, 12..14 suite_id, 14..18 epoch, 18..82 sender_vk_dig,
    //   82..146 recip_pk_dig, 146..210 canonical_aad_digest, 210..214 sig_len, 214.. sig_bundle.
    let raw_rcpt = valid_receipt.to_bytes()?;
    let mut raw_tampered_first = raw_rcpt.clone();
    if let Some(b) = raw_tampered_first.get_mut(146) {
        *b ^= 0x01;
    }
    let mut raw_tampered_last = raw_rcpt;
    if let Some(b) = raw_tampered_last.get_mut(209) {
        *b ^= 0x01;
    }
    let tampered_rcpt_first =
        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&raw_tampered_first)?;
    let tampered_rcpt_last =
        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&raw_tampered_last)?;

    assert_ne!(
        valid_receipt.canonical_aad_digest(),
        tampered_rcpt_first.canonical_aad_digest()
    );
    assert_ne!(
        valid_receipt.canonical_aad_digest(),
        tampered_rcpt_last.canonical_aad_digest()
    );
    assert_eq!(
        verify_ste_receipt(
            &tampered_rcpt_first,
            &sender_vk,
            &recip_ek,
            &payload,
            &expected_ctx,
            &policy
        ),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        verify_ste_receipt(
            &tampered_rcpt_last,
            &sender_vk,
            &recip_ek,
            &payload,
            &expected_ctx,
            &policy
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    let canonical_aad = expected_ctx.to_canonical_aad()?;
    let expected_aad_dig = sha3_512(&canonical_aad);

    let res_rcpt_ct_eq = ct_analyze_classes_batched(
        "M2 SteNonRepudiationReceipt digest ct_eq (valid vs tampered@0)",
        1000,
        FAST_OP_BATCH_ITERS,
        || {
            let ok = ct_eq(
                black_box(valid_receipt.sender_vk_digest()),
                black_box(sender_vk.sig_pk_digest()),
            ) & ct_eq(
                black_box(valid_receipt.canonical_aad_digest()),
                black_box(&expected_aad_dig),
            );
            black_box(ok);
        },
        || {
            let ok = ct_eq(
                black_box(tampered_rcpt_first.sender_vk_digest()),
                black_box(sender_vk.sig_pk_digest()),
            ) & ct_eq(
                black_box(tampered_rcpt_first.canonical_aad_digest()),
                black_box(&expected_aad_dig),
            );
            black_box(ok);
        },
    );
    assert_ct_pass(&res_rcpt_ct_eq);

    let res_rcpt_verify = ct_analyze_classes_batched(
        "M2 verify_ste_receipt tampered digest (diff@0 vs diff@63)",
        500,
        FAST_OP_BATCH_ITERS,
        || {
            let _ = black_box(verify_ste_receipt(
                black_box(&tampered_rcpt_first),
                black_box(&sender_vk),
                black_box(&recip_ek),
                black_box(&payload),
                black_box(&expected_ctx),
                black_box(&policy),
            ));
        },
        || {
            let _ = black_box(verify_ste_receipt(
                black_box(&tampered_rcpt_last),
                black_box(&sender_vk),
                black_box(&recip_ek),
                black_box(&payload),
                black_box(&expected_ctx),
                black_box(&policy),
            ));
        },
    );
    assert_ct_pass(&res_rcpt_verify);

    // 2. Zero-MPC Split-Custody decapsulation (`decapsulate_split_custody`): valid vs implicit
    //    rejection across both v1.0 Production Profile suites (`0x0201` and `0x0102`).
    let xwing_seeds = [
        ComponentSeed::new(AlgId::X25519, [0x51u8; 64]),
        ComponentSeed::new(AlgId::MlKem768, [0x52u8; 64]),
    ];
    let xwing_custody =
        LocalSplitKemCustody::<CtaiInteropXWing>::from_independent_seeds(1, &xwing_seeds)?;
    let (valid_xwing_ct, expected_xwing_ss) =
        encapsulate(xwing_custody.encapsulation_key(), &mut rng)?;
    let mut tampered_xwing_ct = valid_xwing_ct.clone();
    if let Some(last) = tampered_xwing_ct.last_mut() {
        *last ^= 0xFF;
    }
    assert_eq!(
        decapsulate_split_custody(&xwing_custody, &valid_xwing_ct)?.as_bytes(),
        expected_xwing_ss.as_bytes()
    );
    assert_ne!(
        decapsulate_split_custody(&xwing_custody, &tampered_xwing_ct)?.as_bytes(),
        expected_xwing_ss.as_bytes()
    );

    let res_split_0201 = ct_analyze_classes(
        "M2 0x0201 decapsulate_split_custody (valid vs implicit-reject)",
        600,
        || {
            let _ = black_box(decapsulate_split_custody(
                black_box(&xwing_custody),
                black_box(&valid_xwing_ct),
            ));
        },
        || {
            let _ = black_box(decapsulate_split_custody(
                black_box(&xwing_custody),
                black_box(&tampered_xwing_ct),
            ));
        },
    );
    assert_ct_pass(&res_split_0201);

    let frodo_seeds = [
        ComponentSeed::new(AlgId::X448, [0x61u8; 64]),
        ComponentSeed::new(AlgId::MlKem1024, [0x62u8; 64]),
        ComponentSeed::new(AlgId::FrodoKem1344Shake, [0x63u8; 64]),
    ];
    let frodo_custody =
        LocalSplitKemCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(1, &frodo_seeds)?;
    let (valid_frodo_ct, expected_frodo_ss) =
        encapsulate(frodo_custody.encapsulation_key(), &mut rng)?;
    let mut tampered_frodo_ct = valid_frodo_ct.clone();
    if let Some(last) = tampered_frodo_ct.last_mut() {
        *last ^= 0xFF;
    }
    assert_eq!(
        decapsulate_split_custody(&frodo_custody, &valid_frodo_ct)?.as_bytes(),
        expected_frodo_ss.as_bytes()
    );
    assert_ne!(
        decapsulate_split_custody(&frodo_custody, &tampered_frodo_ct)?.as_bytes(),
        expected_frodo_ss.as_bytes()
    );

    let res_split_0102 = ct_analyze_classes(
        "M2 0x0102 decapsulate_split_custody (valid vs implicit-reject)",
        250,
        || {
            let _ = black_box(decapsulate_split_custody(
                black_box(&frodo_custody),
                black_box(&valid_frodo_ct),
            ));
        },
        || {
            let _ = black_box(decapsulate_split_custody(
                black_box(&frodo_custody),
                black_box(&tampered_frodo_ct),
            ));
        },
    );
    assert_ct_pass(&res_split_0102);

    Ok(())
}
