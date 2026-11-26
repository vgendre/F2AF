"""
f2af.analysis.statistics
=========================
Validated statistical engine for f2af evaluation.

Primary implementation uses scipy.stats + statsmodels when available.
If statsmodels is unavailable, mathematically equivalent fallback
implementations are used for Bonferroni correction and power estimation.

References
----------
- Romano et al. (2006): Cliff's delta magnitude thresholds
- Cohen (1988): Effect size conventions
- Bonferroni (1936): Multiple comparison correction
- DiCiccio & Efron (1996): BCa bootstrap CI
- NIST SP 800-90B: Statistical testing of entropy sources
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass

import numpy as np
from scipy import stats as scipy_stats
from scipy.optimize import brentq
from scipy.stats import bootstrap as scipy_bootstrap

try:
    from statsmodels.stats.multitest import multipletests as _sm_multipletests
except Exception:  # pragma: no cover - optional dependency fallback
    _sm_multipletests = None

try:
    from statsmodels.stats.power import TTestIndPower as _SMTTestIndPower
except Exception:  # pragma: no cover - optional dependency fallback
    _SMTTestIndPower = None

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Dataclasses for structured results
# ---------------------------------------------------------------------------


@dataclass
class BootstrapCI:
    """95% BCa bootstrap confidence interval result."""

    mean: float
    median: float
    std: float
    ci_lower: float
    ci_upper: float
    confidence: float
    n_samples: int
    n_resamples: int

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)

    def latex(self, decimals: int = 0) -> str:
        """Format as LaTeX: mean ± half-width (CI lower–upper)."""
        hw = (self.ci_upper - self.ci_lower) / 2
        fmt = f"{{:.{decimals}f}}"
        return (
            f"{fmt.format(self.mean)} \\pm {fmt.format(hw)} "
            f"[{fmt.format(self.ci_lower)}, {fmt.format(self.ci_upper)}]"
        )


@dataclass
class KruskalWallisResult:
    """Kruskal-Wallis H-test result across k groups."""

    H_statistic: float
    p_value: float
    degrees_of_freedom: int
    significant: bool  # at alpha = 0.05
    group_names: list[str]
    group_n: list[int]
    note: str = (
        "Kruskal-Wallis tests H0: all groups drawn from same distribution. "
        "Tie correction applied automatically by scipy.stats.kruskal."
    )

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


@dataclass
class CliffsDeltaResult:
    """Cliff's delta non-parametric effect size."""

    delta: float
    magnitude: str  # negligible | small | medium | large
    n_a: int
    n_b: int
    group_a_name: str
    group_b_name: str

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


@dataclass
class DunnPostHocResult:
    """Dunn's post-hoc pairwise test after a significant Kruskal-Wallis result."""

    pairs: list[str]  # "GroupA vs GroupB"
    p_values_raw: list[float]
    p_values_bonferroni: list[float]
    p_values_bh: list[float]  # Benjamini-Hochberg FDR
    reject_bonferroni: list[bool]
    reject_bh: list[bool]
    alpha: float
    note: str = (
        "Dunn's test uses rank sums from the overall KW ranking. "
        "Bonferroni controls FWER (conservative); BH controls FDR (higher power). "
        "Run only when KW p_value < alpha."
    )

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


@dataclass
class MultipleComparisonResult:
    """Unified multiple-comparison result: Bonferroni + BH side by side."""

    original_p_values: list[float]
    corrected_p_values_bonferroni: list[float]
    corrected_p_values_bh: list[float]
    reject_bonferroni: list[bool]
    reject_bh: list[bool]
    alpha: float
    note: str = (
        "Bonferroni controls FWER (conservative, appropriate for confirmatory tests). "
        "BH (Benjamini-Hochberg) controls FDR (higher power, appropriate for exploratory tests). "
        "Report both; use Bonferroni for the primary claim."
    )

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


@dataclass
class BonferroniResult:
    """Bonferroni-corrected multiple comparison result (legacy — prefer MultipleComparisonResult)."""

    original_p_values: list[float]
    corrected_p_values: list[float]
    reject_h0: list[bool]
    alpha: float
    method: str = "bonferroni"
    note: str = (
        "Bonferroni correction controls familywise error rate (FWER). "
        "See MultipleComparisonResult for BH (FDR) correction alongside Bonferroni."
    )

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


@dataclass
class PowerAnalysisResult:
    """Minimum sample size from power analysis."""

    n_per_group: int
    effect_size: float
    alpha: float
    power: float
    test: str
    note: str = ""

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


@dataclass
class EntropyResult:
    """Shannon entropy and chi-square uniformity test on a byte region."""

    region_name: str
    n_bytes: int
    entropy_bits: float  # Shannon entropy in bits/byte (max = 8.0)
    chi2_statistic: float
    chi2_p_value: float | None  # None when region < 1280 B (chi-square invalid)
    is_anomalous: bool
    interpretation: str
    limitation: str = (
        "AES-256-GCM ciphertext is computationally indistinguishable from "
        "uniform random. This detector cannot flag properly encrypted payloads. "
        "Structural consistency checking is required for encrypted artifact detection."
    )

    def to_dict(self) -> dict:
        """Serialise to JSON-compatible dict."""
        return asdict(self)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def bootstrap_ci(
    samples: list[float],
    confidence: float = 0.95,
    n_resamples: int = 10_000,
    seed: int = 0,
) -> BootstrapCI:
    """
    Compute a BCa (bias-corrected and accelerated) bootstrap confidence interval.

    BCa is preferred over percentile bootstrap for skewed distributions
    (DiCiccio & Efron 1996). Capacity distributions are typically right-skewed.

    Parameters
    ----------
    samples : list[float]
        Observed values (e.g., capacity measurements from N independent images).
    confidence : float
        Confidence level, default 0.95 (95% CI).
    n_resamples : int
        Number of bootstrap resamples; 10,000 is standard for release.
    seed : int
        Random seed for reproducibility (ISO/IEC 27042).

    Returns
    -------
    BootstrapCI
        Dataclass containing mean, median, std, and CI bounds.
    """
    if len(samples) < 2:
        raise ValueError(f"Need at least 2 samples for bootstrap CI, got {len(samples)}")

    arr = np.array(samples, dtype=float)
    rng = np.random.default_rng(seed)

    # BCa raises DegenerateDataWarning on constant arrays (e.g. all observations
    # identical, which is common for NAT/CP/SIT capacity — their target regions
    # are structural and produce the same byte count on every image of a given
    # size). In that case, CI collapses to the single observed value; suppress
    # the benign warning.
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        result = scipy_bootstrap(
            (arr,),
            statistic=np.mean,
            n_resamples=n_resamples,
            confidence_level=confidence,
            method="BCa",
            random_state=rng,
        )

    ci_lo = float(result.confidence_interval.low)
    ci_hi = float(result.confidence_interval.high)
    # Scipy returns NaN CI when distribution is degenerate; replace with the
    # constant value (correct limiting behaviour for a zero-variance sample).
    import math

    if math.isnan(ci_lo):
        ci_lo = float(np.mean(arr))
    if math.isnan(ci_hi):
        ci_hi = float(np.mean(arr))

    return BootstrapCI(
        mean=float(np.mean(arr)),
        median=float(np.median(arr)),
        std=float(np.std(arr, ddof=1)),
        ci_lower=ci_lo,
        ci_upper=ci_hi,
        confidence=confidence,
        n_samples=len(samples),
        n_resamples=n_resamples,
    )


def kruskal_wallis_test(
    groups: dict[str, list[float]],
    alpha: float = 0.05,
) -> KruskalWallisResult:
    """
    Kruskal-Wallis H-test: non-parametric one-way ANOVA.

    Tests H0: all groups are drawn from the same distribution.
    Appropriate for capacity data (non-normal, ordinal-scale).
    Tie correction is applied automatically by scipy.

    Parameters
    ----------
    groups : dict[str, list[float]]
        Mapping from group name to list of observations.
    alpha : float
        Significance threshold, default 0.05.

    Returns
    -------
    KruskalWallisResult
    """
    if len(groups) < 2:
        raise ValueError("Need at least 2 groups for Kruskal-Wallis test.")

    group_names = list(groups.keys())
    group_data = [np.array(v, dtype=float) for v in groups.values()]

    H, p = scipy_stats.kruskal(*group_data)

    return KruskalWallisResult(
        H_statistic=float(H),
        p_value=float(p),
        degrees_of_freedom=len(groups) - 1,
        significant=bool(p < alpha),
        group_names=group_names,
        group_n=[len(v) for v in groups.values()],
    )


def dunn_posthoc(
    groups: dict[str, list[float]],
    alpha: float = 0.05,
) -> DunnPostHocResult:
    """
    Dunn's post-hoc pairwise test after a significant Kruskal-Wallis result.

    Uses rank sums from the overall pooled ranking with Bonferroni and
    Benjamini-Hochberg corrections for all pairwise comparisons.
    Required by FSI:DI / IEEE TIFS reviewers when KW is significant.

    Parameters
    ----------
    groups : dict[str, list[float]]
        Same groups dict passed to kruskal_wallis_test().
    alpha : float
        Significance threshold before correction.

    Returns
    -------
    DunnPostHocResult
    """
    from itertools import combinations

    from scipy.stats import norm as sp_norm
    from scipy.stats import rankdata

    group_names = list(groups.keys())
    all_vals = [v for vals in groups.values() for v in vals]
    all_ranks = rankdata(all_vals)

    # Build rank arrays per group
    group_ranks: dict[str, np.ndarray] = {}
    pos = 0
    for name, vals in groups.items():
        n = len(vals)
        group_ranks[name] = all_ranks[pos : pos + n]
        pos += n

    N = len(all_vals)
    pairs, p_raw = [], []

    for a, b in combinations(group_names, 2):
        na, nb = len(group_ranks[a]), len(group_ranks[b])
        R_a = group_ranks[a].mean()
        R_b = group_ranks[b].mean()
        # Dunn's z-statistic
        se = np.sqrt((N * (N + 1) / 12.0) * (1.0 / na + 1.0 / nb))
        if se == 0:
            z = 0.0
        else:
            z = abs(R_a - R_b) / se
        p = float(2 * (1 - sp_norm.cdf(z)))
        pairs.append(f"{a} vs {b}")
        p_raw.append(p)

    # Bonferroni correction
    m = len(p_raw)
    p_bonf = [min(1.0, p * m) for p in p_raw]
    reject_bonf = [p < alpha for p in p_bonf]

    # Benjamini-Hochberg FDR correction
    if _sm_multipletests is not None:
        _, p_bh_arr, _, _ = _sm_multipletests(p_raw, alpha=alpha, method="fdr_bh")
        p_bh = [float(p) for p in p_bh_arr]
    else:
        # Manual BH: sort p-values, apply step-up procedure
        indexed = sorted(enumerate(p_raw), key=lambda x: x[1])
        p_bh = [0.0] * m
        for rank, (orig_idx, p) in enumerate(indexed, 1):
            p_bh[orig_idx] = min(1.0, p * m / rank)
        # Enforce monotonicity (step-down pass)
        sorted_bh = [p_bh[i] for i, _ in sorted(enumerate(p_raw), key=lambda x: x[1])]
        for k in range(len(sorted_bh) - 2, -1, -1):
            sorted_bh[k] = min(sorted_bh[k], sorted_bh[k + 1])
        for rank, (orig_idx, _) in enumerate(indexed):
            p_bh[orig_idx] = sorted_bh[rank]

    reject_bh = [p < alpha for p in p_bh]

    return DunnPostHocResult(
        pairs=pairs,
        p_values_raw=p_raw,
        p_values_bonferroni=p_bonf,
        p_values_bh=p_bh,
        reject_bonferroni=reject_bonf,
        reject_bh=reject_bh,
        alpha=alpha,
    )


def multiple_comparison_correction(
    p_values: list[float],
    alpha: float = 0.05,
) -> MultipleComparisonResult:
    """
    Apply both Bonferroni (FWER) and Benjamini-Hochberg (FDR) corrections.

    FSI:DI / IEEE TIFS standard: report both so reviewers can assess
    conservative vs liberal multiple-testing decisions.

    Parameters
    ----------
    p_values : list[float]
        Raw p-values from pairwise or omnibus tests.
    alpha : float
        Family-wise / FDR significance threshold.

    Returns
    -------
    MultipleComparisonResult
    """
    m = len(p_values)
    p_arr = np.array(p_values, dtype=float)

    # Bonferroni
    if _sm_multipletests is not None:
        _, p_bonf_arr, _, _ = _sm_multipletests(p_arr, alpha=alpha, method="bonferroni")
        _, p_bh_arr, _, _ = _sm_multipletests(p_arr, alpha=alpha, method="fdr_bh")
    else:
        p_bonf_arr = np.minimum(1.0, p_arr * m)
        # Manual BH (same logic as dunn_posthoc)
        indexed = sorted(range(m), key=lambda i: p_arr[i])
        p_bh_arr = np.zeros(m)
        for rank, idx in enumerate(indexed, 1):
            p_bh_arr[idx] = min(1.0, p_arr[idx] * m / rank)
        for k in range(m - 2, -1, -1):
            p_bh_arr[indexed[k]] = min(p_bh_arr[indexed[k]], p_bh_arr[indexed[k + 1]])

    return MultipleComparisonResult(
        original_p_values=list(p_values),
        corrected_p_values_bonferroni=[float(p) for p in p_bonf_arr],
        corrected_p_values_bh=[float(p) for p in p_bh_arr],
        reject_bonferroni=[bool(p < alpha) for p in p_bonf_arr],
        reject_bh=[bool(p < alpha) for p in p_bh_arr],
        alpha=alpha,
    )


def cliffs_delta(
    group_a: list[float],
    group_b: list[float],
    group_a_name: str = "A",
    group_b_name: str = "B",
) -> CliffsDeltaResult:
    """
    Cliff's delta: non-parametric effect size for two independent groups.

    Cliff's delta is appropriate for ordinal or non-normal numeric data.
    Magnitude thresholds follow Romano et al. (2006):
      |d| < 0.147 = negligible
      |d| < 0.330 = small
      |d| < 0.474 = medium
      |d| >= 0.474 = large

    Parameters
    ----------
    group_a, group_b : list[float]
        Observations from two groups.
    group_a_name, group_b_name : str
        Labels for reporting.

    Returns
    -------
    CliffsDeltaResult
    """
    a = np.array(group_a, dtype=float)
    b = np.array(group_b, dtype=float)

    # Compute: proportion of (a_i, b_j) pairs where a > b, minus a < b
    n_pairs = len(a) * len(b)
    dominance = sum(1 if a_value > bj else (-1 if a_value < bj else 0) for a_value in a for bj in b)
    delta = dominance / n_pairs

    abs_d = abs(delta)
    if abs_d < 0.147:
        magnitude = "negligible"
    elif abs_d < 0.330:
        magnitude = "small"
    elif abs_d < 0.474:
        magnitude = "medium"
    else:
        magnitude = "large"

    return CliffsDeltaResult(
        delta=float(delta),
        magnitude=magnitude,
        n_a=len(a),
        n_b=len(b),
        group_a_name=group_a_name,
        group_b_name=group_b_name,
    )


def bonferroni_correction(
    p_values: list[float],
    alpha: float = 0.05,
) -> BonferroniResult:
    """
    Bonferroni correction for multiple comparisons.

    Controls the familywise error rate (FWER) by adjusting the significance
    threshold: alpha_adjusted = alpha / n_tests.

    Parameters
    ----------
    p_values : list[float]
        Raw p-values from multiple hypothesis tests.
    alpha : float
        Family-wise significance threshold.

    Returns
    -------
    BonferroniResult
    """
    if _sm_multipletests is not None:
        reject, p_corrected, _, _ = _sm_multipletests(
            p_values,
            alpha=alpha,
            method="bonferroni",
            is_sorted=False,
        )
    else:
        m = len(p_values)
        p_corrected = np.minimum(1.0, np.array(p_values, dtype=float) * m)
        reject = p_corrected < alpha
    return BonferroniResult(
        original_p_values=list(p_values),
        corrected_p_values=[float(p) for p in p_corrected],
        reject_h0=[bool(r) for r in reject],
        alpha=alpha,
    )


def power_analysis(
    effect_size: float = 0.5,
    alpha: float = 0.05,
    power: float = 0.80,
    n_groups: int = 6,
) -> PowerAnalysisResult:
    """
    Minimum sample size per group from power analysis.

    Uses two-sample t-test power model as a conservative estimate.
    Cohen (1988) conventions: small=0.2, medium=0.5, large=0.8.

    Parameters
    ----------
    effect_size : float
        Expected Cohen's d (default 0.5 = medium).
    alpha : float
        Type I error rate.
    power : float
        Desired statistical power (1 - Type II error rate).
    n_groups : int
        Number of groups (for Bonferroni-adjusted alpha).

    Returns
    -------
    PowerAnalysisResult
        n_per_group is the minimum sample size for each group.
    """
    adjusted_alpha = alpha / n_groups
    if _SMTTestIndPower is not None:
        analysis = _SMTTestIndPower()
        n = analysis.solve_power(
            effect_size=effect_size,
            alpha=adjusted_alpha,
            power=power,
            alternative="two-sided",
        )
    else:
        z_alpha = scipy_stats.norm.ppf(1 - adjusted_alpha / 2)
        target = float(power)

        def objective(n_per_group: float) -> float:
            z_effect = effect_size * np.sqrt(max(n_per_group, 1e-12) / 2.0)
            return scipy_stats.norm.cdf(z_effect - z_alpha) - target

        n = brentq(objective, 2.0, 1_000_000.0)
    n_per_group = int(np.ceil(n))

    return PowerAnalysisResult(
        n_per_group=n_per_group,
        effect_size=effect_size,
        alpha=adjusted_alpha,
        power=power,
        test="two-sample t-test (conservative for non-normal data)",
        note=(
            f"With Bonferroni adjustment for {n_groups} comparisons "
            f"(alpha={adjusted_alpha:.4f}), N≥{n_per_group} per group "
            f"achieves {power:.0%} power to detect d={effect_size} effect."
        ),
    )


def entropy_test(
    data: bytes,
    region_name: str,
    anomaly_entropy_threshold_low: float = 1.0,
    anomaly_entropy_threshold_high: float = 7.0,
) -> EntropyResult:
    """
    Shannon entropy and chi-square uniformity test on byte data.

    Interprets entropy in context of expected F2FS metadata values:
    - Padding regions should be near-zero entropy (all zeros)
    - AES-256-GCM ciphertext should be near-8.0 bits/byte
    - Anomaly: entropy significantly above expected baseline for clean region

    Parameters
    ----------
    data : bytes
        Raw bytes from the target region.
    region_name : str
        Human-readable region identifier for reporting.
    anomaly_entropy_threshold_low : float
        Entropy below this in a region expected to be uniform = anomalous.
    anomaly_entropy_threshold_high : float
        Entropy above this in a region expected to be zero = anomalous.

    Returns
    -------
    EntropyResult
    """
    if len(data) == 0:
        raise ValueError(f"Cannot compute entropy of empty data for region {region_name!r}")

    byte_counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    total = len(data)
    probabilities = byte_counts / total
    probabilities = probabilities[probabilities > 0]
    entropy_bits = float(-np.sum(probabilities * np.log2(probabilities)))

    # Chi-square test: expected = uniform distribution (each byte = total/256).
    # Pearson's chi-square is only valid when every expected cell count >= 5,
    # i.e. total >= 256*5 = 1280 bytes. Below that (e.g. 64-byte NAT slack) the
    # p-value is unreliable, so we report it as None rather than a bogus number.
    # Entropy remains the primary statistic for these small regions.
    CHI2_MIN_BYTES = 1280
    if total >= CHI2_MIN_BYTES:
        expected = np.full(256, total / 256)
        chi2, p_value = scipy_stats.chisquare(byte_counts, f_exp=expected)
        chi2 = float(chi2)
        p_value = float(p_value)
    else:
        chi2, p_value = 0.0, None

    # Anomaly: entropy above threshold for a region that should be zero-padded
    is_anomalous = (
        entropy_bits > anomaly_entropy_threshold_high
        or entropy_bits < anomaly_entropy_threshold_low
    )

    if entropy_bits > 7.5:
        interpretation = (
            "Near-maximum entropy (>7.5 bits/byte). Consistent with AES-256-GCM "
            "ciphertext OR random padding. Cannot distinguish without structural analysis."
        )
    elif entropy_bits > anomaly_entropy_threshold_high:
        interpretation = (
            f"High entropy ({entropy_bits:.3f} bits/byte) in region expected to be "
            "structured/sparse. Possible unencrypted payload detected."
        )
    elif entropy_bits < anomaly_entropy_threshold_low:
        interpretation = (
            f"Very low entropy ({entropy_bits:.3f} bits/byte). "
            "Region appears empty or zero-padded. No payload detected."
        )
    else:
        interpretation = (
            f"Moderate entropy ({entropy_bits:.3f} bits/byte). "
            "Consistent with normal F2FS metadata content."
        )

    return EntropyResult(
        region_name=region_name,
        n_bytes=total,
        entropy_bits=entropy_bits,
        chi2_statistic=float(chi2),
        chi2_p_value=(float(p_value) if p_value is not None else None),
        is_anomalous=is_anomalous,
        interpretation=interpretation,
    )


def generate_stats_report(
    capacity_samples: dict[str, list[float]],
    seed: int = 0,
) -> dict:
    """
    Aggregate all statistics into a single JSON-serialisable report dict.

    Parameters
    ----------
    capacity_samples : dict[str, list[float]]
        Mapping from technique name to list of capacity measurements.
    seed : int
        RNG seed for bootstrap (ISO/IEC 27042).

    Returns
    -------
    dict
        Complete statistical report, suitable for direct JSON serialisation
        and as source data for paper tables.
    """
    report: dict = {
        "per_technique": {},
        "kruskal_wallis": None,
        "pairwise_cliffs_delta": [],
        "bonferroni": None,
        "power_analysis": None,
    }

    # Per-technique bootstrap CIs
    for name, samples in capacity_samples.items():
        if len(samples) >= 2:
            ci = bootstrap_ci(samples, seed=seed)
            report["per_technique"][name] = ci.to_dict()

    # Kruskal-Wallis across all techniques
    if len(capacity_samples) >= 2:
        kw = kruskal_wallis_test(capacity_samples)
        report["kruskal_wallis"] = kw.to_dict()

    # Pairwise Cliff's delta (each technique vs NAT as baseline)
    techniques = list(capacity_samples.keys())
    baseline_name = techniques[0]
    baseline_samples = capacity_samples[baseline_name]
    p_values_for_bonferroni = []

    for name, samples in list(capacity_samples.items())[1:]:
        cd = cliffs_delta(baseline_samples, samples, baseline_name, name)
        report["pairwise_cliffs_delta"].append(cd.to_dict())
        # Approximate p-value via Mann-Whitney U (related to Cliff's delta)
        _, p = scipy_stats.mannwhitneyu(baseline_samples, samples, alternative="two-sided")
        p_values_for_bonferroni.append(float(p))

    # Bonferroni correction
    if p_values_for_bonferroni:
        bonf = bonferroni_correction(p_values_for_bonferroni)
        report["bonferroni"] = bonf.to_dict()

    # Power analysis
    pa = power_analysis(effect_size=0.5, alpha=0.05, power=0.80, n_groups=len(capacity_samples))
    report["power_analysis"] = pa.to_dict()

    return report
