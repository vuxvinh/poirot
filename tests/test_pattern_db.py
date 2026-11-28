"""Kiểm tra memory/pattern_db.py: lưu, khớp mẫu, loại trùng và dùng mẫu giữa các mục tiêu."""

import time

import pytest

from memory.pattern_db import PatternDB
from memory.schemas import CURRENT_SCHEMA_VERSION


class TestPatternSave:

    def test_save_creates_file(self, patterns_path, sample_pattern_entry):
        db = PatternDB(patterns_path)
        result = db.save(sample_pattern_entry)
        assert result is True
        assert patterns_path.exists()

    def test_save_returns_false_for_duplicate(self, patterns_path, sample_pattern_entry):
        db = PatternDB(patterns_path)
        assert db.save(sample_pattern_entry) is True
        assert db.save(sample_pattern_entry) is False

    def test_save_allows_same_technique_different_target(self, patterns_path, sample_pattern_entry):
        db = PatternDB(patterns_path)
        db.save(sample_pattern_entry)

        entry2 = sample_pattern_entry.copy()
        entry2["target"] = "other.com"
        assert db.save(entry2) is True

    def test_save_allows_same_target_different_technique(self, patterns_path, sample_pattern_entry):
        db = PatternDB(patterns_path)
        db.save(sample_pattern_entry)

        entry2 = sample_pattern_entry.copy()
        entry2["technique"] = "auth_bypass_via_method_override"
        assert db.save(entry2) is True


class TestPatternRead:

    def test_read_empty(self, patterns_path):
        db = PatternDB(patterns_path)
        assert db.read_all() == []

    def test_read_nonexistent(self, patterns_path):
        db = PatternDB(patterns_path)
        assert db.read_all() == []


class TestPatternMatch:

    def _seed_patterns(self, db):
        """Tạo sẵn ba pattern để dùng cho test so khớp."""
        patterns = [
            {
                "ts": "2026-03-20T10:00:00Z",
                "target": "alpha.com",
                "vuln_class": "idor",
                "technique": "id_swap",
                "tech_stack": ["express", "postgresql"],
                "payout": 1500,
                "schema_version": CURRENT_SCHEMA_VERSION,
            },
            {
                "ts": "2026-03-21T10:00:00Z",
                "target": "beta.com",
                "vuln_class": "idor",
                "technique": "uuid_to_int",
                "tech_stack": ["django", "postgresql"],
                "payout": 800,
                "schema_version": CURRENT_SCHEMA_VERSION,
            },
            {
                "ts": "2026-03-22T10:00:00Z",
                "target": "gamma.com",
                "vuln_class": "xss",
                "technique": "dom_clobbering",
                "tech_stack": ["react", "express"],
                "payout": 500,
                "schema_version": CURRENT_SCHEMA_VERSION,
            },
        ]
        for p in patterns:
            db.save(p)

    def test_match_by_vuln_class(self, patterns_path):
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        results = db.match(vuln_class="idor")
        assert len(results) == 2

    def test_match_by_tech_stack_partial_overlap(self, patterns_path):
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        # Tìm express phải khớp alpha.com và gamma.com.
        results = db.match(tech_stack=["express"])
        assert len(results) == 2
        targets = {r["target"] for r in results}
        assert targets == {"alpha.com", "gamma.com"}

    def test_match_combined_filters(self, patterns_path):
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        # Kết hợp IDOR với express thì chỉ còn alpha.com.
        results = db.match(vuln_class="idor", tech_stack=["express"])
        assert len(results) == 1
        assert results[0]["target"] == "alpha.com"

    def test_match_no_results(self, patterns_path):
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        results = db.match(vuln_class="ssrf")
        assert len(results) == 0

    def test_match_sorted_by_payout(self, patterns_path):
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        results = db.match(vuln_class="idor")
        assert results[0]["payout"] >= results[1]["payout"]

    def test_match_case_insensitive_tech_stack(self, patterns_path):
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        results = db.match(tech_stack=["Express"])  # Biến thể chữ hoa.
        assert len(results) == 2

    def test_cross_target_learning(self, patterns_path):
        """Mẫu học từ mục tiêu A phải tìm được khi kiểm tra mục tiêu B dùng cùng công nghệ."""
        db = PatternDB(patterns_path)
        self._seed_patterns(db)
        # Mục tiêu mới dùng PostgreSQL phải tìm được mẫu từ alpha và beta.
        results = db.match(tech_stack=["postgresql"])
        assert len(results) == 2


class TestPatternPerformance:
    """TODO-8: kiểm tra hiệu năng PatternDB.save() với 10.000 bản ghi.
    
    save() cũ đọc lại toàn bộ JSONL ở mỗi lần lưu để loại trùng, khiến tổng công việc tăng theo O(n²). Với 10.000 mục, ước tính khoảng 50 triệu lượt đọc dòng/phân tích JSON, có thể tốn hàng chục giây. Test giữ đúng hành vi loại trùng sau tối ưu và đặt trần thời gian chèn hợp lý cho ca thử.
    """

    def _make_entry(self, n: int) -> dict:
        return {
            "ts": "2026-04-30T12:00:00Z",
            "target": f"t{n}.com",
            "vuln_class": "idor",
            "technique": f"technique_{n}",
            "tech_stack": ["express", "postgresql"],
            "payout": 100 + (n % 1000),
            "schema_version": CURRENT_SCHEMA_VERSION,
        }

    def test_save_10k_completes_under_5s(self, patterns_path):
        db = PatternDB(patterns_path)
        n = 10_000

        start = time.perf_counter()
        for i in range(n):
            assert db.save(self._make_entry(i)) is True
        elapsed = time.perf_counter() - start

        # Ràng buộc: không được mất hàng giây cho mỗi lần lưu khi đang kiểm thử.
        # Năm giây cho 10.000 lần chèn, khoảng 0,5 ms/lần, là trần của test này
        # cho thao tác nối JSONL. Nguồn ghi cách O(n²) cũ từng mất hơn 30 giây trên laptop.
        assert elapsed < 5.0, f"save() at 10k entries took {elapsed:.2f}s, expected < 5s"

    def test_save_10k_dedup_still_works(self, patterns_path):
        """Tối ưu hiệu năng không được đổi tính đúng đắn: vẫn phải chặn bản ghi trùng."""
        db = PatternDB(patterns_path)
        n = 10_000
        for i in range(n):
            db.save(self._make_entry(i))

        # Lưu lại bất kỳ mục cũ nào vẫn phải trả False.
        assert db.save(self._make_entry(0)) is False
        assert db.save(self._make_entry(n // 2)) is False
        assert db.save(self._make_entry(n - 1)) is False

        # Mục hoàn toàn mới vẫn trả True.
        new_entry = self._make_entry(n)
        assert db.save(new_entry) is True

    def test_save_dedup_survives_reopen(self, patterns_path):
        """Một instance PatternDB mới phải nhận biết bản ghi trùng với dữ liệu đã lưu trước."""
        db1 = PatternDB(patterns_path)
        for i in range(20):
            db1.save(self._make_entry(i))

        db2 = PatternDB(patterns_path)
        # Mục đã có vẫn bị coi là trùng dù dùng instance mới.
        assert db2.save(self._make_entry(5)) is False
        # Mục mới được lưu.
        assert db2.save(self._make_entry(100)) is True

    def test_dedup_skips_corrupted_lines(self, patterns_path):
        """Một dòng hỏng không được làm lỗi quá trình đọc dữ liệu loại trùng.
        
        Hành vi mong đợi: bỏ dòng hỏng. Lần lưu sau có khóa chỉ xuất hiện trong dòng hỏng đó vẫn được chấp nhận, vì dòng hỏng chưa phải bản ghi hợp lệ.
        """
        db1 = PatternDB(patterns_path)
        db1.save(self._make_entry(1))
        db1.save(self._make_entry(2))

        # Chèn dòng hỏng giữa hai mục hợp lệ.
        with open(patterns_path, "a") as f:
            f.write("not valid json at all\n")

        db2 = PatternDB(patterns_path)
        # Các mục hợp lệ đã có vẫn được nhận diện là trùng.
        assert db2.save(self._make_entry(1)) is False
        assert db2.save(self._make_entry(2)) is False
        # Mục mới vẫn lưu được.
        assert db2.save(self._make_entry(3)) is True
