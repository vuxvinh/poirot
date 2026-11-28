"""Kiểm tra tools/oracle.py: bộ học từ lịch sử để xếp ưu tiên manh mối.

Lớp model, trích đặc trưng và đánh giá được kiểm tra ở đây không dùng mạng hoặc hunt-memory thật. conftest đã thêm poirot/tools vào sys.path. Oracle ở đây là bộ xếp hạng, không phải nguồn giá DeFi.
"""

import json
import os

import pytest

import oracle as oc


# ---------------------------------------------------------------------------
# Trích và xây dựng đặc trưng đầu vào.
# ---------------------------------------------------------------------------


def test_norm_class_strips_hunt_prefix():
    assert oc.norm_class("hunt-idor") == "idor"
    assert oc.norm_class("IDOR") == "idor"
    assert oc.norm_class(None) == ""


def test_endpoint_tokens():
    toks = oc.endpoint_tokens("https://api.acme.com/v1/users/1?id=5&admin=1")
    assert "ep:has_params" in toks
    assert "ep:numeric_id" in toks
    assert "ep:kw_api" in toks
    assert "ep:kw_user" in toks
    assert any(t.startswith("ep:depth_") for t in toks)


def test_endpoint_tokens_empty():
    assert oc.endpoint_tokens("") == set()
    assert oc.endpoint_tokens(None) == set()


def test_tech_tokens_handles_list_and_string():
    assert oc._tech_tokens("nginx, PHP") == {"tech:nginx", "tech:php"}
    assert oc._tech_tokens(["Next.js", "node"]) == {"tech:next.js", "tech:node"}
    assert oc._tech_tokens(None) == set()


def test_features_from_lead_maps_skill_to_class():
    lead = {"skill": "hunt-idor", "evidence": "https://acme.com/api/order?id=3",
            "target": "acme.com"}
    feats = oc.features_from_lead(lead, {"acme.com": {"tech:nginx"}})
    assert "class:idor" in feats
    assert "ep:numeric_id" in feats
    assert "tech:nginx" in feats


def test_label_from_journal():
    assert oc.label_from_journal({"result": "confirmed"}) == 1
    assert oc.label_from_journal({"result": "rejected"}) == 0
    assert oc.label_from_journal({"result": "false_positive"}) == 0
    assert oc.label_from_journal({"result": "partial"}) is None  # Kết quả mơ hồ nên loại khỏi dữ liệu học.
    assert oc.label_from_journal({"result": "informational"}) is None


# ---------------------------------------------------------------------------
# Kiểm tra model có học được tín hiệu trong dữ liệu mẫu.
# ---------------------------------------------------------------------------


def _signal_samples(n=40):
    """IDOR kèm numeric_id dẫn tới confirmed; XSS thiếu tín hiệu dẫn tới rejected trong tập dữ liệu thử."""
    samples = []
    for i in range(n):
        if i % 2 == 0:
            samples.append(({"class:idor", "ep:numeric_id", "sev:high"}, 1))
        else:
            samples.append(({"class:xss", "ep:has_params", "sev:low"}, 0))
    return samples


def test_model_learns_positive_signal():
    m = oc.OracleModel().train(_signal_samples())
    good = m.score({"class:idor", "ep:numeric_id", "sev:high"})
    bad = m.score({"class:xss", "ep:has_params", "sev:low"})
    assert good > 0.7
    assert bad < 0.3
    assert good > bad


def test_scores_are_probabilities():
    m = oc.OracleModel().train(_signal_samples())
    for feats in ({"class:idor", "ep:numeric_id"}, {"class:xss"}, set(), {"unknown:feat"}):
        s = m.score(feats)
        assert 0.0 <= s <= 1.0


def test_explanation_points_at_the_learned_feature():
    m = oc.OracleModel().train(_signal_samples())
    top = m.explain({"class:idor", "ep:numeric_id", "sev:high"}, k=3)
    # Đặc trưng góp điểm dương mạnh nhất phải thuộc nhóm tín hiệu IDOR.
    best = max(top, key=lambda r: r["logodds"])
    assert best["feature"] in {"class:idor", "ep:numeric_id", "sev:high"}
    assert best["logodds"] > 0


def test_expected_value_uses_mean_payout():
    samples = [({"class:idor", "ep:numeric_id"}, 1)] * 10 + [({"class:xss"}, 0)] * 10
    payouts = [("idor", 500.0)] * 10
    m = oc.OracleModel().train(samples, payouts)
    ev = m.expected_value({"class:idor", "ep:numeric_id"})
    assert 0 < ev <= 500.0


def test_serialization_round_trip():
    m = oc.OracleModel().train(_signal_samples())
    m2 = oc.OracleModel.from_dict(json.loads(json.dumps(m.to_dict())))
    feats = {"class:idor", "ep:numeric_id", "sev:high"}
    assert abs(m.score(feats) - m2.score(feats)) < 1e-9


# ---------------------------------------------------------------------------
# Điểm prior khi chưa có dữ liệu và cách trộn với điểm đã học.
# ---------------------------------------------------------------------------


def test_prior_favors_high_value_class():
    assert oc.prior_score({"class:idor"}) > oc.prior_score({"class:misc"})
    assert oc.prior_score({"sev:critical"}) > oc.prior_score({"sev:low"})


def test_empty_model_falls_back_to_prior():
    m = oc.OracleModel()  # Chưa huấn luyện.
    assert m.confidence() == "prior"
    # Chưa có dữ liệu học thì điểm phải bằng prior ban đầu.
    feats = {"class:idor", "ep:numeric_id"}
    assert abs(m.score(feats) - oc.prior_score(feats)) < 1e-9


def test_confidence_grows_with_data():
    assert oc.OracleModel().train(_signal_samples(4)).confidence() in ("prior", "blended")
    assert oc.OracleModel().train(_signal_samples(40)).confidence() in ("blended", "learned")
    assert oc.OracleModel().train(_signal_samples(60)).confidence() == "learned"


# ---------------------------------------------------------------------------
# Đánh giá: Oracle phải vượt các baseline khi dữ liệu có tín hiệu học được.
# ---------------------------------------------------------------------------


def test_loocv_oracle_beats_majority_on_signal():
    ev = oc.loocv(_signal_samples(40))
    assert ev["oracle"]["accuracy"] >= 0.9
    assert ev["oracle"]["accuracy"] >= ev["baseline_majority"]["accuracy"]


def test_loocv_reports_deployed_and_learned_upper_bound():
    """Chỉ số oracle công bố phải dùng chính bộ chấm điểm đã trộn mà người dùng thực tế nhận được. Điểm chỉ từ phần học được báo riêng làm mốc so sánh, để mức cải thiện không phóng đại hành vi triển khai."""
    ev = oc.loocv(_signal_samples(40))
    assert "oracle" in ev and "oracle_learned_only" in ev
    # Cả hai đều là dict chỉ số hợp lệ.
    for key in ("oracle", "oracle_learned_only"):
        assert 0.0 <= ev[key]["accuracy"] <= 1.0
    # Với dữ liệu tín hiệu sạch của test này, điểm chỉ từ phần học không kém
    # điểm triển khai đã trộn, vì phép trộn kéo kết quả về prior.
    assert ev["oracle_learned_only"]["accuracy"] >= ev["oracle"]["accuracy"] - 1e-9


def test_loocv_deployed_matches_model_score_not_learned_only(monkeypatch):
    """Kiểm tra hồi quy sau review: LOOCV phải gọi score() dùng khi triển khai, không phải _learned_score(). Đánh dấu đường gọi và khẳng định score() đã được sử dụng."""
    calls = {"score": 0, "learned": 0}
    real_score = oc.OracleModel.score
    real_learned = oc.OracleModel._learned_score

    def spy_score(self, feats):
        calls["score"] += 1
        return real_score(self, feats)

    def spy_learned(self, feats):
        calls["learned"] += 1
        return real_learned(self, feats)

    monkeypatch.setattr(oc.OracleModel, "score", spy_score)
    monkeypatch.setattr(oc.OracleModel, "_learned_score", spy_learned)
    oc.loocv(_signal_samples(6))
    assert calls["score"] > 0  # Ở mỗi fold đều dùng bộ chấm điểm triển khai.


def test_loocv_needs_min_samples():
    assert "error" in oc.loocv([({"a"}, 1), ({"b"}, 0)])


# ---------------------------------------------------------------------------
# Đọc dữ liệu và tạo tập huấn luyện.
# ---------------------------------------------------------------------------


def _write_memory(tmp_path, journal_rows, pattern_rows=()):
    d = tmp_path / "hunt-memory"
    d.mkdir()
    with open(d / "journal.jsonl", "w", encoding="utf-8") as fh:
        for r in journal_rows:
            fh.write(json.dumps(r) + "\n")
    if pattern_rows:
        with open(d / "patterns.jsonl", "w", encoding="utf-8") as fh:
            for r in pattern_rows:
                fh.write(json.dumps(r) + "\n")
    return str(d)


def test_build_tech_index():
    patterns = [{"target": "acme.com", "tech_stack": "nginx, php"},
                {"target": "acme.com", "tech_stack": ["laravel"]}]
    idx = oc.build_tech_index(patterns)
    assert idx["acme.com"] == {"tech:nginx", "tech:php", "tech:laravel"}


def test_build_training_set_skips_ambiguous_and_featureless():
    journal = [
        {"vuln_class": "idor", "endpoint": "https://a/x?id=1", "result": "confirmed", "payout": 300},
        {"vuln_class": "xss", "endpoint": "https://a/y?q=1", "result": "rejected"},
        {"vuln_class": "ssrf", "endpoint": "https://a/z", "result": "partial"},  # Kết quả còn mơ hồ.
    ]
    samples, payouts = oc.build_training_set(journal, {})
    assert len(samples) == 2
    assert ("idor", 300.0) in payouts


# ---------------------------------------------------------------------------
# Giao diện dòng lệnh.
# ---------------------------------------------------------------------------


def _big_journal(n=30):
    rows = []
    for i in range(n):
        if i % 2 == 0:
            rows.append({"vuln_class": "idor", "endpoint": "https://a/api/o?id=2",
                         "result": "confirmed", "severity": "high", "payout": 400,
                         "target": "a", "action": "hunt", "ts": "t", "schema_version": 2})
        else:
            rows.append({"vuln_class": "xss", "endpoint": "https://a/s?q=1",
                         "result": "rejected", "severity": "low",
                         "target": "a", "action": "hunt", "ts": "t", "schema_version": 2})
    return rows


def test_cli_train_saves_model(tmp_path):
    mem = _write_memory(tmp_path, _big_journal())
    rc = oc.main(["--memory-dir", mem, "train"])
    assert rc == 0
    model = json.loads((tmp_path / "hunt-memory" / "oracle_model.json").read_text(encoding="utf-8"))
    assert model["schema"] == "oracle-model/1"
    assert model["n_pos"] > 0 and model["n_neg"] > 0


def test_cli_train_no_data_is_graceful(tmp_path, capsys):
    mem = _write_memory(tmp_path, [])
    rc = oc.main(["--memory-dir", mem, "train"])
    assert rc == 0
    assert "cold-start" in capsys.readouterr().out


def test_cli_score_json(tmp_path, capsys):
    mem = _write_memory(tmp_path, _big_journal())
    oc.main(["--memory-dir", mem, "train"])
    capsys.readouterr()  # Bỏ đầu ra huấn luyện trước khi thu JSON.
    rc = oc.main(["--memory-dir", mem, "score", "--class", "idor",
                  "--url", "https://a/api/o?id=9", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert 0.0 <= out["score"] <= 1.0
    assert out["confidence"] in ("prior", "blended", "learned")


def test_cli_rank_uses_lead_board(tmp_path, monkeypatch, capsys):
    mem = _write_memory(tmp_path, _big_journal())
    oc.main(["--memory-dir", mem, "train"])
    leads = [
        {"id": "lb-1", "skill": "hunt-idor", "evidence": "https://a/api/o?id=1",
         "target": "a", "status": "new"},
        {"id": "lb-2", "skill": "hunt-xss", "evidence": "https://a/s?q=x",
         "target": "a", "status": "new"},
    ]
    monkeypatch.setattr(oc.lead_board, "load_ledger", lambda t: leads)
    capsys.readouterr()  # Bỏ đầu ra huấn luyện trước khi thu JSON.
    rc = oc.main(["--memory-dir", mem, "rank", "a", "--json"])
    assert rc == 0
    ranked = json.loads(capsys.readouterr().out)
    assert ranked[0]["skill"] == "hunt-idor"  # Lead có giá trị cao theo model đã học phải đứng đầu.
    assert ranked[0]["score"] >= ranked[1]["score"]
