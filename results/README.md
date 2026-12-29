# Kết quả thực nghiệm (T58)

Thư mục này chỉ chứa bảng và hình đã tổng hợp, không chứa mẫu, đặc trưng hay prediction thô (những thứ đó nằm trên VM, ngoài Git). Mọi số liệu tính trên `data/manifests/split_v1.csv` (sha256 `94ba36ce…5079`).

**Trạng thái 25/12/2026:** đã có đủ kết quả trên **validation** (1.205 gói, hoặc 200 gói của T46 khi có LLM). Kết quả trên **test** (1.230 gói) chưa có; sẽ chạy đúng một lần với `--final` sau khi T46 chạy LLM trên test. Mô hình, ngưỡng và prompt đều được chọn trên validation, nên số validation có thể lạc quan; so sánh cuối cùng dùng tập test.

## Bảng

| File | Nội dung | Task | Tạo bằng | Chương |
| --- | --- | --- | --- | --- |
| `tables/ml_tuning_val.csv` | 21 cấu hình LR, RF, XGBoost trên validation: PR-AUC, ROC-AUC, F1, FPR theo hệ sinh thái; cấu hình được chọn | T45 | `scripts/tune_ml.py` | 4, 6 |
| `tables/screening_threshold_val.csv` | Ngưỡng sàng lọc ML theo recall mục tiêu (0,95 / 0,98 / 0,99 / 1,00): số gói chuyển LLM, số gói độc bị bỏ sót theo npm/PyPI | T48 | `scripts/select_screening_threshold.py` | 4, 6 |
| `screening_threshold.json` | Ngưỡng đã chọn 0,094 (giữ ≥ 98% gói độc) và cách chọn | T48 | như trên | 4 |
| `tables/error_analysis_val.csv` | 106 gói ML phân loại sai trên validation: bỏ sót / báo nhầm, điểm, GuardDog có bắt không, đặc trưng hành vi khác 0 | T54 | `scripts/error_analysis.py` | 6 |
| `tables/val_methods.csv` | GuardDog và ML trên cả 1.205 gói validation: TP, FN, FP, TN, precision, recall, F1, FPR, chung và theo npm/PyPI | T50, T52 | `scripts/group_tables.py --part val` | 6 |
| `tables/val_routing.csv` | Định tuyến ML → LLM trên validation: số gói chuyển LLM, gói độc giữ lại, tỉ lệ giảm số lần gọi LLM ở tỉ lệ gói độc 50% / 1% / 0,1% | T51 | như trên | 6 |
| `tables/val_category.csv` | Recall của GuardDog, ML và bước sàng lọc theo loại tấn công: npm có compromised_lib và malicious_intent, PyPI chỉ có malicious_intent | T53 | như trên | 6 |
| `tables/val200_methods.csv` | GuardDog và ML trên đúng 200 gói của T46, để ghép với dòng LLM và pipeline trong `docs/llm-eval.md` thành bảng 4 phương án | T50, T52 | `scripts/group_tables.py --extra …` | 6 |
| `tables/val200_routing.csv` | Định tuyến trên 200 gói: gọi LLM 112/200 | T51 | như trên | 6 |
| `tables/val200_category.csv` | Recall theo loại tấn công trên 200 gói | T53 | như trên | 6 |
| `tables/llm_explain_summary.csv` | Chấm thủ công lời giải thích của LLM (30 gói, 41 bằng chứng): điểm của Hiếu, Nhu, kết quả thống nhất, độ đồng thuận và Cohen's kappa, chung và theo npm/PyPI | T57 | Tổng hợp từ phiếu chấm (ngoài Git) | 6 |
| `tables/llm_explain_scores.csv` | Điểm từng bằng chứng của hai người và điểm thống nhất, không kèm mã | T57 | như trên | 6 |
| `tables/val_robustness.csv` | Độ bền trước làm rối mã trên 607 gói độc validation: recall trước/sau và tỉ lệ né của GuardDog, ML (0,170) và bước sàng lọc (0,094) theo từng phép biến đổi, chung và theo npm/PyPI. Chưa có LLM và pipeline | T55 | `scripts/run_robustness.py evaluate`, chạy riêng cho cả tập, npm và PyPI | 6 |
| `tables/val_injection.csv` | Prompt injection trên 20 gói độc validation, payload `dev`: tỉ lệ tấn công thành công của LLM theo biến thể prompt, payload và hệ sinh thái. Chỉ để kiểm tra quy trình; chưa có hybrid và tập test | T56 | Tổng hợp từ `scripts/run_injection.py evaluate`, tách thêm npm/PyPI | 6 |

## Hình

| File | Nội dung | Task | Chương |
| --- | --- | --- | --- |
| `figures/ml_feature_importance.png` | Độ quan trọng đặc trưng của Random Forest đã chọn (kiểm tra "đường tắt") | T45, T38 | 4, 6 |
| `figures/screening_curve_val.png` | Đường recall theo ngưỡng sàng lọc, đánh dấu ngưỡng 0,094 | T48 | 4, 6 |

## Kết quả LLM nằm ở `docs/`

Dòng LLM và pipeline của bảng 4 phương án, so sánh ba kiểu prompt, chi phí và độ trễ (T46, T47) nằm trong `docs/llm-eval.md`; tiêu chí, kết quả và mẫu chấm lời giải thích (T57) nằm trong `docs/llm-explanations.md` và `data/manifests/llm_explain_30.csv`.

## Còn thiếu (sau khi chạy test)

- [ ] `tables/test_methods.csv`, `test_routing.csv`, `test_category.csv`: chạy `scripts/group_tables.py --part test --final` một lần.
- [ ] Chi phí và độ trễ LLM trên test (T47).
- [ ] Kết quả robustness: T55 còn LLM, pipeline và tập test (GuardDog, ML trên validation đã có); T56 prompt injection còn hybrid và tập test (LLM trên 20 gói validation đã có).
