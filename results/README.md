# Kết quả thực nghiệm (T58)

Thư mục này chỉ chứa bảng và hình đã tổng hợp, không chứa mẫu, đặc trưng hay prediction thô (những thứ đó nằm trên VM, ngoài Git). Mọi số liệu tính trên `data/manifests/split_v1.csv` (sha256 `94ba36ce…5079`).

**Trạng thái 01/01/2027:** đã có kết quả trên **validation** (1.205 gói, hoặc 200 gói của T46 khi có LLM) và trên **test** (1.230 gói, tính một lần ngày 30/12/2026). Làm rối mã (T55) có LLM và pipeline trên 200 gói độc test. Mô hình, ngưỡng và prompt đều được chọn trên validation, nên số validation có thể lạc quan; so sánh cuối cùng dùng tập test.

## Bảng

| File | Nội dung | Task | Tạo bằng |
| --- | --- | --- | --- |
| `tables/ml_tuning_val.csv` | 21 cấu hình LR, RF, XGBoost trên validation: PR-AUC, ROC-AUC, F1, FPR theo hệ sinh thái; cấu hình được chọn | T45 | `scripts/tune_ml.py` |
| `tables/screening_threshold_val.csv` | Ngưỡng sàng lọc ML theo recall mục tiêu (0,95 / 0,98 / 0,99 / 1,00): số gói chuyển LLM, số gói độc bị bỏ sót theo npm/PyPI | T48 | `scripts/select_screening_threshold.py` |
| `screening_threshold.json` | Ngưỡng đã chọn 0,094 (giữ ≥ 98% gói độc) và cách chọn | T48 | như trên |
| `tables/error_analysis_val.csv` | 106 gói ML phân loại sai trên validation: bỏ sót / báo nhầm, điểm, GuardDog có bắt không, đặc trưng hành vi khác 0 | T54 | `scripts/error_analysis.py` |
| `tables/val_methods.csv` | GuardDog và ML trên cả 1.205 gói validation: TP, FN, FP, TN, precision, recall, F1, FPR, chung và theo npm/PyPI | T50, T52 | `scripts/group_tables.py --part val` |
| `tables/val_routing.csv` | Định tuyến ML → LLM trên validation: số gói chuyển LLM, gói độc giữ lại, tỉ lệ giảm số lần gọi LLM ở tỉ lệ gói độc 50% / 1% / 0,1% | T51 | như trên |
| `tables/val_category.csv` | Recall của GuardDog, ML và bước sàng lọc theo loại tấn công: npm có compromised_lib và malicious_intent, PyPI chỉ có malicious_intent | T53 | như trên |
| `tables/val200_methods.csv` | GuardDog và ML trên đúng 200 gói của T46, để ghép với dòng LLM và pipeline trong `docs/llm-eval.md` thành bảng 4 phương án | T50, T52 | `scripts/group_tables.py --extra …` |
| `tables/val200_routing.csv` | Định tuyến trên 200 gói: gọi LLM 112/200 | T51 | như trên |
| `tables/val200_category.csv` | Recall theo loại tấn công trên 200 gói | T53 | như trên |
| `tables/llm_explain_summary.csv` | Chấm thủ công lời giải thích của LLM (30 gói, 41 bằng chứng): điểm của Hiếu, Nhu, kết quả thống nhất, độ đồng thuận và Cohen's kappa, chung và theo npm/PyPI | T57 | Tổng hợp từ phiếu chấm (ngoài Git) |
| `tables/llm_explain_scores.csv` | Điểm từng bằng chứng của hai người và điểm thống nhất, không kèm mã | T57 | như trên |
| `tables/val_robustness.csv` | Độ bền trước làm rối mã trên 607 gói độc validation: recall trước/sau và tỉ lệ né của GuardDog, ML (0,170) và bước sàng lọc (0,094) theo từng phép biến đổi, chung và theo npm/PyPI. Chưa có LLM và pipeline | T55 | `scripts/run_robustness.py evaluate`, chạy riêng cho cả tập, npm và PyPI |
| `tables/val_injection.csv` | Prompt injection trên 20 gói độc validation, payload `dev`: tỉ lệ tấn công thành công của LLM theo biến thể prompt, payload và hệ sinh thái. Chỉ để kiểm tra quy trình; kết quả hybrid ở `docs/robustness-prompt-injection.md` | T56 | Tổng hợp từ `scripts/run_injection.py evaluate`, tách thêm npm/PyPI |
| `tables/test_methods.csv` | Bốn phương án (GuardDog, ML, LLM `zero_shot`, pipeline) trên 1.230 gói test: TP, FN, FP, TN, precision, recall, F1, FPR, chung và theo npm/PyPI. KTC và McNemar ở `docs/llm-eval.md` | T46, T50, T52 | `scripts/group_tables.py --part test --final` với `--extra` cho LLM và pipeline |
| `tables/test_routing.csv` | Định tuyến ML → LLM trên test: gọi LLM 686/1.230, giữ 576/627 gói độc | T51 | như trên |
| `tables/test_category.csv` | Recall theo loại tấn công trên test, gồm 16 gói compromised_lib của PyPI | T53 | như trên |
| `tables/test_robustness.csv` | Như `val_robustness.csv`, trên 627 gói độc test, thêm KTC Wilson 95% của tỉ lệ né. LLM và pipeline ở `test200_robustness.csv` | T55 | `scripts/run_robustness.py evaluate`, chạy riêng cho cả tập, npm và PyPI |
| `tables/test200_robustness.csv` | Làm rối mã trên 200 gói độc test (100 npm, 100 PyPI), đủ bốn phương án và bước sàng lọc, cùng cột với `test_robustness.csv`. Nhóm `truoc = identity` so LLM với bản chỉ đóng gói lại thay vì bản gốc | T55 | như trên, trên danh sách `data/manifests/llm_robustness_test_200.csv` |
| `tables/test_injection.csv` | Prompt injection trên 80 gói độc test, payload `heldout`: tỉ lệ tấn công thành công của LLM theo ba biến thể prompt và của pipeline, theo payload và hệ sinh thái. Dòng `all` gộp ba payload nên không độc lập; KTC Wilson 95% (`package_rate_ci95`) tính trên số gói | T56 | Tổng hợp từ `scripts/run_injection.py evaluate`, tách thêm npm/PyPI và số gói |

## Hình

| File | Nội dung | Task |
| --- | --- | --- |
| `figures/ml_feature_importance.png` | Độ quan trọng đặc trưng của Random Forest đã chọn (kiểm tra "đường tắt") | T45, T38 |
| `figures/screening_curve_val.png` | Đường recall theo ngưỡng sàng lọc, đánh dấu ngưỡng 0,094 | T48 |
| `figures/test_methods.png` | Precision, Recall, F1 của bốn phương án trên test, chung và theo npm/PyPI, kèm KTC 95% | T50, T52 |
| `figures/test_category.png` | Recall theo loại tấn công trên test, kèm KTC Wilson 95%. Nhóm compromised_lib của PyPI chỉ có 16 gói nên khoảng rất rộng | T53 |
| `figures/test_injection.png` | Tỉ lệ gói độc bị prompt injection qua mặt ít nhất một lần trên test, theo biến thể prompt và pipeline, kèm KTC Wilson 95% theo số gói | T56 |
| `figures/test_robustness.png` | Tỉ lệ gói độc né được phát hiện sau mỗi phép làm rối mã, trên 200 gói test, theo phương án và npm/PyPI, kèm KTC Wilson 95%. Đường đứt là mức của bản đối chứng `identity` | T55 |

Bốn hình `test_*.png` vẽ bằng `python scripts/plot_test_results.py`, chỉ đọc các bảng `tables/test*.csv` nên không tính lại tập test. KTC của F1 là bootstrap từ số đếm trong bảng, có thể lệch vài phần nghìn so với KTC in ở `docs/llm-eval.md`. Hai khoảng chồng nhau hay không không thay cho kiểm định từng cặp: ML và LLM chưa khác nhau có ý nghĩa thống kê (McNemar, p = 0,39).

## Kết quả LLM nằm ở `docs/`

KTC, kiểm định từng cặp, so sánh ba kiểu prompt, chi phí và độ trễ (T46, T47) nằm trong `docs/llm-eval.md`; tiêu chí, kết quả và mẫu chấm lời giải thích (T57) nằm trong `docs/llm-explanations.md` và `data/manifests/llm_explain_30.csv`.
