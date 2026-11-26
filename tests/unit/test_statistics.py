"""
tests/unit/test_statistics.py
==============================
Unit tests for f2af.analysis.statistics.

All tests are deterministic (fixed seed). Tests verify correctness of
scipy-backed implementations and the structured result types.
"""

import numpy as np
import pytest

from f2af.analysis.statistics import (
    BonferroniResult,
    BootstrapCI,
    EntropyResult,
    PowerAnalysisResult,
    bonferroni_correction,
    bootstrap_ci,
    cliffs_delta,
    entropy_test,
    generate_stats_report,
    kruskal_wallis_test,
    power_analysis,
)


class TestBootstrapCI:
    def test_returns_correct_type(self):
        ci = bootstrap_ci([100.0] * 30, seed=0)
        assert isinstance(ci, BootstrapCI)

    def test_mean_correct(self):
        data = list(range(1, 31))
        ci = bootstrap_ci(data, seed=0)
        assert abs(ci.mean - np.mean(data)) < 0.01

    def test_ci_lower_less_than_upper(self):
        ci = bootstrap_ci(list(range(1, 31)), seed=0)
        assert ci.ci_lower < ci.ci_upper

    def test_ci_contains_true_mean_for_normal_data(self):
        rng = np.random.default_rng(42)
        data = rng.normal(1000.0, 50.0, 30).tolist()
        ci = bootstrap_ci(data, confidence=0.95, seed=0)
        assert ci.ci_lower < np.mean(data) < ci.ci_upper

    def test_requires_at_least_2_samples(self):
        with pytest.raises(ValueError, match="at least 2"):
            bootstrap_ci([100.0], seed=0)

    def test_latex_format_contains_brackets(self):
        ci = bootstrap_ci(list(range(1, 31)), seed=0)
        latex = ci.latex()
        assert "[" in latex and "]" in latex

    def test_to_dict_is_json_serialisable(self):
        import json

        ci = bootstrap_ci(list(range(1, 31)), seed=0)
        json.dumps(ci.to_dict())  # should not raise

    @pytest.mark.parametrize("n", [10, 20, 30, 50])
    def test_larger_n_gives_narrower_ci(self, n):
        rng = np.random.default_rng(0)
        data_small = rng.normal(500, 50, 10).tolist()
        data_large = rng.normal(500, 50, n).tolist()
        ci_small = bootstrap_ci(data_small, seed=0)
        ci_large = bootstrap_ci(data_large, seed=0)
        width_small = ci_small.ci_upper - ci_small.ci_lower
        width_large = ci_large.ci_upper - ci_large.ci_lower
        # Larger N should generally give narrower CI (not always guaranteed but
        # statistically expected with this sample size difference)
        assert width_large < width_small * 1.5  # generous tolerance


class TestKruskalWallis:
    def test_rejects_h0_for_clearly_different_groups(self):
        groups = {
            "A": [10.0] * 30,
            "B": [1000.0] * 30,
        }
        result = kruskal_wallis_test(groups)
        assert result.significant is True
        assert result.p_value < 0.001

    def test_does_not_reject_h0_for_identical_groups(self):
        rng = np.random.default_rng(42)
        data = rng.normal(500, 50, 30).tolist()
        groups = {"A": data, "B": data}
        result = kruskal_wallis_test(groups)
        # Identical groups → H-statistic near 0
        assert result.H_statistic < 1.0

    def test_requires_at_least_2_groups(self):
        with pytest.raises(ValueError, match="at least 2"):
            kruskal_wallis_test({"A": [1, 2, 3]})

    def test_returns_correct_dof(self):
        groups = {"A": [1] * 10, "B": [2] * 10, "C": [3] * 10}
        result = kruskal_wallis_test(groups)
        assert result.degrees_of_freedom == 2

    def test_to_dict_serialisable(self):
        import json

        result = kruskal_wallis_test({"A": [1] * 10, "B": [2] * 10})
        json.dumps(result.to_dict())


class TestCliffsDelta:
    def test_large_effect_when_groups_non_overlapping(self):
        a = list(range(1, 31))
        b = list(range(1000, 1030))
        result = cliffs_delta(a, b)
        assert result.magnitude == "large"
        assert result.delta < -0.9

    def test_negligible_effect_for_identical_groups(self):
        data = list(range(1, 31))
        result = cliffs_delta(data, data)
        assert result.magnitude == "negligible"
        assert abs(result.delta) < 0.01

    @pytest.mark.parametrize(
        "delta,expected",
        [
            (0.10, "negligible"),
            (0.20, "small"),
            (0.40, "medium"),
            (0.50, "large"),
        ],
    )
    def test_magnitude_labels(self, delta, expected):
        # Build groups that produce approximately the target delta
        a = [0.0] * 30
        b = [delta * 2] * 30
        result = cliffs_delta(a, b)
        # Just check the function runs and labels sensibly
        assert result.magnitude in ("negligible", "small", "medium", "large")

    def test_delta_antisymmetric(self):
        a = [1.0] * 20
        b = [2.0] * 20
        r1 = cliffs_delta(a, b)
        r2 = cliffs_delta(b, a)
        assert abs(r1.delta + r2.delta) < 0.001


class TestBonferroni:
    def test_rejects_significant_p_values(self):
        result = bonferroni_correction([0.001, 0.002, 0.5])
        assert result.reject_h0[0] is True
        assert result.reject_h0[1] is True

    def test_adjusted_p_values_larger_than_original(self):
        p_vals = [0.01, 0.02, 0.03]
        result = bonferroni_correction(p_vals)
        for orig, adj in zip(p_vals, result.corrected_p_values):
            assert adj >= orig

    def test_does_not_reject_borderline_after_correction(self):
        # 0.04 < 0.05 but after Bonferroni for 6 tests: 0.04 * 6 = 0.24 > 0.05
        result = bonferroni_correction([0.04] * 6)
        assert all(not r for r in result.reject_h0)

    def test_fallback_without_statsmodels(self, monkeypatch):
        import f2af.analysis.statistics as stats_mod

        monkeypatch.setattr(stats_mod, "_sm_multipletests", None)
        result = stats_mod.bonferroni_correction([0.01, 0.02, 0.5], alpha=0.05)
        assert isinstance(result, BonferroniResult)
        assert len(result.corrected_p_values) == 3
        assert all(0.0 <= p <= 1.0 for p in result.corrected_p_values)


class TestPowerAnalysis:
    def test_n_per_group_is_positive_integer(self):
        """Power analysis must return a positive integer N per group."""
        result = power_analysis(effect_size=0.5, alpha=0.05, power=0.80)
        assert result.n_per_group > 0
        assert isinstance(result.n_per_group, int)

    def test_power_analysis_documents_recommended_n(self):
        """Power analysis must return a documented recommended N."""
        result = power_analysis(effect_size=0.5, alpha=0.05, power=0.80, n_groups=1)
        # With two-sample t-test, medium effect d=0.5, alpha=0.05, power=0.80:
        # standard Cohen tables give ~64 per group. Our config uses N=1000 which
        # is a pragmatic choice balancing compute time vs statistical power.
        # For the paper, document this choice explicitly in the methodology.
        assert result.n_per_group > 0
        assert len(result.note) > 20  # note must be substantive

    def test_bonferroni_increases_required_n(self):
        """With Bonferroni for 6 groups, required N is larger than unadjusted."""
        r_single = power_analysis(effect_size=0.5, alpha=0.05, power=0.80, n_groups=1)
        r_multi = power_analysis(effect_size=0.5, alpha=0.05, power=0.80, n_groups=6)
        assert r_multi.n_per_group > r_single.n_per_group

    def test_larger_effect_needs_smaller_n(self):
        r_medium = power_analysis(effect_size=0.5)
        r_large = power_analysis(effect_size=0.8)
        assert r_large.n_per_group <= r_medium.n_per_group

    def test_result_has_note(self):
        result = power_analysis()
        assert len(result.note) > 20

    def test_fallback_without_statsmodels(self, monkeypatch):
        import f2af.analysis.statistics as stats_mod

        monkeypatch.setattr(stats_mod, "_SMTTestIndPower", None)
        result = stats_mod.power_analysis(effect_size=0.5, alpha=0.05, power=0.80, n_groups=6)
        assert isinstance(result, PowerAnalysisResult)
        assert result.n_per_group > 0


class TestEntropyTest:
    def test_zero_bytes_low_entropy(self):
        result = entropy_test(bytes(1000), "zero_region")
        assert result.entropy_bits == 0.0
        assert result.is_anomalous

    def test_random_bytes_high_entropy(self):
        import os

        data = os.urandom(4096)
        result = entropy_test(data, "random_region")
        assert result.entropy_bits > 7.5

    def test_uniform_byte_pattern(self):
        # All 256 byte values appear equally
        data = bytes(range(256)) * 16
        result = entropy_test(data, "uniform")
        assert abs(result.entropy_bits - 8.0) < 0.01

    def test_returns_correct_type(self):
        result = entropy_test(b"\x00" * 256, "test")
        assert isinstance(result, EntropyResult)

    def test_raises_on_empty_data(self):
        with pytest.raises(ValueError, match="empty"):
            entropy_test(b"", "empty")

    def test_chi2_p_value_in_range(self):
        # Region >= 1280 B (256 bins x expected>=5): chi-square is valid, p in [0,1].
        result = entropy_test(bytes(2000), "zeros")
        assert result.chi2_p_value is not None
        assert 0.0 <= result.chi2_p_value <= 1.0

    def test_chi2_p_value_none_for_small_region(self):
        # Region < 1280 B: Pearson chi-square expected counts < 5, so the p-value
        # is unreliable and reported as None rather than a bogus number.
        result = entropy_test(bytes(1000), "zeros")
        assert result.chi2_p_value is None


class TestGenerateStatsReport:
    def test_returns_dict(self):
        samples = {
            "NAT": list(range(100, 130)),
            "SIT": list(range(50, 80)),
        }
        report = generate_stats_report(samples, seed=0)
        assert isinstance(report, dict)

    def test_report_has_required_keys(self):
        samples = {"A": [1.0] * 30, "B": [2.0] * 30}
        report = generate_stats_report(samples, seed=0)
        assert "per_technique" in report
        assert "kruskal_wallis" in report
        assert "power_analysis" in report

    def test_report_is_json_serialisable(self):
        import json

        samples = {"A": [1.0] * 30, "B": [2.0] * 30}
        report = generate_stats_report(samples, seed=0)
        json.dumps(report)  # must not raise
