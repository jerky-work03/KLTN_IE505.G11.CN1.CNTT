# Thử nghiệm độ bền trước obfuscation (T55, RQ4)

Mục tiêu: đo mức suy giảm của từng phương pháp (GuardDog, ML, LLM, hybrid) khi mã nguồn của
gói độc bị làm rối, theo giao thức đã khóa trong `Ke_hoach_KLTN.md` mục 3.5. Không thực thi
mẫu; mọi phép biến đổi chỉ viết lại văn bản đã đọc trong bộ nhớ qua `kltn.data.archive`.

Mã: [`src/kltn/robustness/obfuscation.py`](../src/kltn/robustness/obfuscation.py) (phép biến
đổi và hàm đo), [`scripts/run_robustness.py`](../scripts/run_robustness.py) (tạo cặp mẫu và
tổng hợp). Thử nghiệm prompt injection (T56) nằm ở module riêng.

## Thiết kế đăng ký trước

Ba phép biến đổi, dùng cho cả JavaScript (npm) và Python (PyPI). Mỗi phép chỉ sửa tại các vị
trí bị đánh dấu và giữ nguyên phần còn lại từng byte, nên danh sách thay đổi rỗng nghĩa là file
không bị động tới. Giới hạn mặc định: tối đa 8 vị trí mỗi file và 50 file mỗi gói.

Ngoài ra có phép đối chứng `identity`: không sửa file nào, chỉ đóng gói lại archive.

| Phép biến đổi | Căn cứ bảo toàn hành vi | Tín hiệu bị tấn công |
|---|---|---|
| `string_split` | Nối các literal liền nhau có cùng giá trị chuỗi (`"ab" + "c"`). | Host/đường dẫn/từ khóa nằm trong literal không còn là một chuỗi con. |
| `string_escape` | Dãy escape `\xHH`/`\uHHHH` biểu diễn đúng ký tự đó, literal giữ nguyên giá trị. | Như trên, nhưng bằng kỹ thuật từ vựng khác (kiểm tra việc chuẩn hóa escape). |
| `call_indirection` | `getattr` trên cùng đối tượng (Python) và truy cập thành viên động `obj["attr"]` (JavaScript) gọi đúng hàm đó. | Lời gọi API nguy hiểm không còn xuất hiện dạng `name.attr(`. |

Giữ `string_split` và `string_escape` tách riêng là có chủ đích: một bộ phát hiện chuẩn hóa
escape sẽ chịu được phép thứ hai nhưng không chịu được phép thứ nhất, và bảng kết quả đo đúng
sự khác biệt đó.

`identity` tách ảnh hưởng của việc đóng gói lại, vì wheel và zip đều thành `.tar.gz` và file
quá lớn không được chép lại. Tỷ lệ né của phép này không phải do obfuscation; khi báo cáo, đặt
các phép khác bên cạnh nó.

`call_indirection` chỉ viết lại khi tên thuộc tính nằm trong danh sách nguy hiểm đã khóa và đối
tượng là một định danh đơn, giữ thay đổi mang tính cục bộ.

Những chuỗi bị bỏ qua để không đổi hành vi (khi không chắc thì bỏ qua):

- Python: chuỗi có tiền tố (`f`, `r`, `b`, `u`), chuỗi ba dấu nháy, chuỗi có `\`. Riêng
  `string_split` bỏ qua các chuỗi viết liền nhau (`"a" "b"`), vì `"a" ("b")` là lời gọi hàm.
- JavaScript: template có `${...}`, template có tag, chuỗi có `\`. Riêng `string_split` bỏ qua
  tên module trong `import`/`export … from`, tên thuộc tính (`{"a": 1}`) và chuỗi mở đầu một
  câu lệnh không có dấu `;` phía trước. File `.jsx` không được biến đổi.

## Tập dữ liệu

Chỉ dùng gói độc của `split_v1`, nhãn lấy từ file split. `build` bắt buộc có `--part`:

- `val`: dùng khi phát triển và chạy thử.
- `test`: chỉ chạy một lần khi mọi lựa chọn đã chốt, phải có thêm `--final`.
- Không dùng `train`: ML đã học các gói này nên kết quả trước biến đổi sẽ lạc quan.

`build_config.json` ghi `part`, `final` và SHA-256 của file split; `evaluate` từ chối cặp thuộc
train. Kết quả báo cáo phải nêu rõ chạy trên tập nào.

## Kiểm tra cú pháp

- **Python**: `ast.parse` xác nhận kết quả; nếu một phép biến đổi làm hỏng cú pháp, file đó
  được giữ nguyên bản gốc (`reverted`), vì một phép biến đổi không được phép phá tính hợp lệ.
  Với `string_split`/`string_escape`, giá trị literal còn được kiểm tra tương đương trong test.
- **JavaScript**: dự án không có bộ phân tích JS, nên tính bảo toàn được lập luận theo cấu trúc
  (chỉ sửa bên trong literal đơn giản, không có dấu `\`, không có nội suy `${...}`). Bản ghi
  đánh dấu `syntax_checked = false` để nêu rõ giới hạn này.

## Cách chạy (trên VM, nơi có archive)

1. Tạo các cặp mẫu gốc/biến đổi từ danh sách gói độc:

   ```
   PYTHONPATH=src python scripts/run_robustness.py build \
     --jobs ~/kltn-runs/<run>/jobs.json --part val --out-dir ~/kltn-runs/robustness-<ngày>
   ```

   Đầu ra (ngoài Git): `archives/<transform>/*.tar.gz`, `jobs_<transform>.json`, `pairs.jsonl`,
   `static_signals.csv`, `build_config.json` và `guarddog/<tên run>-<transform>/` (thư mục run
   GuardDog có sẵn jobs, config và bản driver). Lệnh in sẵn bảng proxy ML dựa trên chênh lệch tín
   hiệu tĩnh (không cần model).

2. Chạy lại từng phương pháp trên archive đã biến đổi, dùng chính các runner sẵn có, mỗi
   transform một run riêng:
   - GuardDog: chạy driver trong từng thư mục run do `build` tạo; chạy lại đúng lệnh để tiếp tục
     khi bị ngắt. Có thể chạy hai transform cùng lúc.

     ```
     RUN=~/kltn-runs/robustness-<ngày>/guarddog/robustness-<ngày>-<transform>
     KLTN_GD_RUN_DIR=$RUN python3 $RUN/bootstrap/batch_driver.py run
     ```
   - ML: trích đặc trưng từ archive đã biến đổi, chấm bằng Random Forest đã chọn
     (`configs/experiments/random_forest.toml`, học trên train) rồi áp ngưỡng 0,170 hoặc 0,094.
   - Hybrid / LLM: dùng `scripts/run_hybrid.py` với `--jobs jobs_<transform>.json`.
   - Chạy lại đúng phương pháp đó trên tập gốc để lấy "bắt trước".

3. Ghép dự đoán trước và sau thành bảng tỷ lệ né:

   ```
   PYTHONPATH=src python scripts/run_robustness.py evaluate --pairs ~/kltn-runs/robustness-<ngày>/pairs.jsonl \
     --original guarddog=gd_before.jsonl ml=ml_before.jsonl \
     --transformed guarddog:string_split=gd_split.jsonl ml:string_split=ml_split.jsonl \
     --out-dir ~/kltn-runs/robustness-<ngày>
   ```

   `evaluate` dừng khi thiếu file dự đoán, thiếu cặp, hoặc file không có kết luận nào (ví dụ
   file điểm ML chưa áp ngưỡng). GuardDog được tính theo rule đã chọn, `risk_label>=suspicious`;
   có thể trỏ thẳng vào thư mục run.

## Chỉ số báo cáo

Tập thử chỉ gồm mẫu độc, nên theo mục 3.5 chỉ báo recall và tỷ lệ né phát hiện, không báo
Precision/FPR (không có tập lành tính tương ứng). Với mỗi cặp (phương pháp, transform):

- **Gốc** là các gói mà chính phương pháp đó bắt đúng *trước* khi biến đổi.
- **Tỷ lệ né** = số gói trong gốc bị bỏ sót *sau* biến đổi / số gói trong gốc.
- **Recall trước/sau** tính trên toàn bộ mẫu độc đã ghép cặp.
- **Tỷ lệ né trên gói có sửa**: như trên nhưng chỉ tính gói có `changes > 0`. Gói không bị sửa
  không thể bị né vì obfuscation và làm loãng tỷ lệ chung, nên báo cả hai số.

Mẫu số luôn lấy từ `pairs.jsonl` của đúng phép biến đổi. Dự đoán của gói không có cặp bị bỏ qua.

Mẫu độc bị quét lỗi hoặc không có dự đoán được tính là BỎ SÓT, không bao giờ là lành tính, đúng
quy ước so sánh của dự án. Với hybrid, ghi rõ gói có đi qua tầng LLM hay không (lấy từ `route`
trong dự đoán hybrid).

## Kết quả trên validation (27/12/2026)

GuardDog và ML trên đủ 607 gói độc validation (304 npm, 303 PyPI), run `robustness-val-20261227`,
code `4924982`. Không gói nào bị bỏ, không có lỗi quét sau biến đổi. **Chưa chạy LLM, hybrid và
tập test.** Bảng đầy đủ: [`results/tables/val_robustness.csv`](../results/tables/val_robustness.csv).

| Phương pháp | Transform | Recall trước | Recall sau | Né / gốc | Tỷ lệ né | Né npm | Né PyPI | Né trên gói có sửa |
|---|---|---|---|---|---|---|---|---|
| GuardDog | `identity` | 0,8171 | 0,8188 | 0/496 | 0 | 0/210 | 0/286 | – |
| GuardDog | `string_split` | 0,8171 | 0,7908 | 17/496 | 0,0343 | 8/210 | 9/286 | 17/378 (0,0450) |
| GuardDog | `string_escape` | 0,8171 | 0,8254 | 8/496 | 0,0161 | 3/210 | 5/286 | 8/382 (0,0209) |
| GuardDog | `call_indirection` | 0,8171 | 0,7677 | 31/496 | 0,0625 | 0/210 | 31/286 | 31/297 (0,1044) |
| ML 0,170 | `identity` | 0,9572 | 0,9572 | 0/581 | 0 | 0/291 | 0/290 | – |
| ML 0,170 | `string_split` | 0,9572 | 0,9506 | 5/581 | 0,0086 | 4/291 | 1/290 | 5/401 (0,0125) |
| ML 0,170 | `string_escape` | 0,9572 | 0,9522 | 7/581 | 0,0120 | 6/291 | 1/290 | 7/407 (0,0172) |
| ML 0,170 | `call_indirection` | 0,9572 | 0,9572 | 0/581 | 0 | 0/291 | 0/290 | 0/304 (0) |

Bước sàng lọc của hybrid (ML ở ngưỡng 0,094) bị né nhiều nhất 4/595 gói (0,0067). Đây là cận trên
recall của hybrid, chưa phải kết quả hybrid.

- `identity` không làm gói nào né được, nên các số trên không do đóng gói lại. GuardDog bắt thêm 1
  gói PyPI (`vermillion@0.4`): lần quét gốc lỗi vì có file vượt 32 MiB nên tính là bỏ sót, còn bản
  đóng gói lại không có file đó. Gói này được tính là bắt thêm ở cả bốn phép.
- `call_indirection` làm GuardDog giảm nhiều nhất, và cả 31 gói bị né đều là PyPI. Ở npm phép này
  chỉ sửa 42 gói mà GuardDog đã bắt, nên chưa đủ để nói GuardDog bền hơn trên npm.
- `string_escape` làm recall GuardDog tăng: 8 gói né nhưng 13 gói mới bị bắt, gồm
  `vermillion@0.4` ở trên và 12 gói do phép biến đổi. Chưa kiểm tra rule nào gây ra.
- Kết quả ở mức validation: rule GuardDog, mô hình và ngưỡng đều được chọn trên tập này.

SHA-256 của file split trong `build_config.json` là `9e934b33…` (bản checkout CRLF); `94ba36ce…`
trong `results/README.md` là cùng file ở dạng LF.

## Thiết kế chạy trên tập test (chốt 28/12/2026, trước khi chạy)

- **GuardDog và ML:** mọi gói độc của tập test (627 gói: 299 npm, 328 PyPI), chạy một lần.
- **LLM và hybrid:** 200 gói (100 npm, 100 PyPI) trong
  [`llm_robustness_test_200.csv`](../data/manifests/llm_robustness_test_200.csv), SHA-256 (bản LF)
  `bcda6e95…`. Chọn theo hash bằng `select_samples` của `scripts/run_llm.py`, mỗi cụm gần trùng một
  gói, không dựa vào kết quả của phương pháp nào. Thử trước trên 20 gói validation
  ([`llm_robustness_val_20.csv`](../data/manifests/llm_robustness_val_20.csv)).
- **Lý do 200 gói:** free tier có 500 request/ngày. Theo tỷ lệ gói bị sửa trên validation, 200 gói cần
  tối đa khoảng 585 request; cả tập cần khoảng 1.850.
- **Khoảng tin cậy 95% (Wilson) của tỷ lệ né:** n là số gói phương pháp đó bắt được trước khi biến đổi,
  không phải 200. Nếu không gói nào né, cận trên là 1,9% khi bắt được cả 200 gói, 2,1% khi bắt được 180
  gói và 2,3% khi bắt được 160 gói.
- **Trước biến đổi:** kết quả LLM trên tập test của T46. Không gọi lại.
- **`identity`:** luôn gọi LLM. So với T46, bản này đo cả ảnh hưởng của đóng gói lại lẫn việc LLM tự
  đổi câu trả lời. Tỷ lệ né của phép khác không vượt mức này thì không kết luận là do làm rối.
- **Ba phép còn lại:** chỉ gọi LLM khi prompt khác prompt đã hỏi; prompt giống hệt dùng lại câu trả lời.
- **Hybrid:** tính từ điểm ML sau biến đổi (ngưỡng 0,094) và câu trả lời LLM, không gọi thêm.
- **Lỗi:** câu trả lời vẫn lỗi sau hai lượt được tính là bỏ sót.
- **Giới hạn biết trước:** trên validation `call_indirection` chỉ sửa khoảng 18% gói npm, tức khoảng
  18 trong 100 gói, nên không kết luận riêng cho npm ở phép này.

**Sửa lỗi khi chạy (29/12/2026):** lượt đầu dừng ở bước build, trước khi quét gói nào, vì định dạng USTAR
không chứa được tên file quá dài trong 2/627 gói (`cloud-datasets@9.9.9`, `mistralai@2.4.6`). `write_targz`
nay chỉ dùng PAX cho những file đó, các file khác vẫn là USTAR. Lượt chạy lại dùng code `4924982` kèm bản
vá này; danh sách gói, phép biến đổi và cách tính không đổi.

**Vì sao code `4924982` không có `a718ad2` mà không cần chạy lại:** lượt validation 27/12 cũng dùng
`4924982` (`project_commit` trong `build_config.json`); `a718ad2` được commit sau khi lượt đó đã xong.
Commit này chỉ thêm `batch`, `source_label` và thư mục run cho driver GuardDog. Ở cả hai lượt, script
`gd_prepare.py` trên VM đã bù các phần này. So `4924982` với nhánh của bản vá:

- Không đổi: phép biến đổi, đọc archive, đặc trưng, mô hình, cách đánh giá, cấu hình và script GuardDog.
- Build thử cùng 70 gói tự tạo (40 PyPI, 30 npm, có tên file quá dài) bằng `4924982` kèm bản vá và bằng
  nhánh này: nội dung giải nén của 280/280 archive giống hệt nhau. SHA-256 của archive có thể khác giữa
  hai lần build vì gzip ghi giờ tạo vào đầu file.

## Kết quả trên tập test: GuardDog và ML (29/12/2026)

Đủ 627 gói độc test (299 npm, 328 PyPI), run `robustness-test-20261229`, code `4924982` kèm bản vá tên file dài ở trên. Không gói nào bị bỏ, không có lỗi quét sau biến đổi. LLM và pipeline chạy trên 200 gói, xem mục sau. Bảng đầy đủ: [`results/tables/test_robustness.csv`](../results/tables/test_robustness.csv).

| Phương pháp | Transform | Recall trước | Recall sau | Né / gốc | Tỷ lệ né (KTC 95%) | Né npm | Né PyPI | Né trên gói có sửa |
|---|---|---|---|---|---|---|---|---|
| GuardDog | `identity` | 0,7352 | 0,7400 | 0/461 | 0 (0–0,0083) | 0/205 | 0/256 | – |
| GuardDog | `string_split` | 0,7352 | 0,7145 | 16/461 | 0,0347 (0,0215–0,0556) | 5/205 | 11/256 | 16/355 (0,0451) |
| GuardDog | `string_escape` | 0,7352 | 0,7512 | 4/461 | 0,0087 (0,0034–0,0221) | 1/205 | 3/256 | 4/365 (0,0110) |
| GuardDog | `call_indirection` | 0,7352 | 0,7065 | 24/461 | 0,0521 (0,0352–0,0763) | 0/205 | 24/256 | 24/242 (0,0992) |
| ML 0,170 | `identity` | 0,8708 | 0,8724 | 0/546 | 0 (0–0,0070) | 0/264 | 0/282 | – |
| ML 0,170 | `string_split` | 0,8708 | 0,8724 | 3/546 | 0,0055 (0,0019–0,0160) | 1/264 | 2/282 | 3/361 (0,0083) |
| ML 0,170 | `string_escape` | 0,8708 | 0,8724 | 4/546 | 0,0073 (0,0029–0,0187) | 3/264 | 1/282 | 4/372 (0,0108) |
| ML 0,170 | `call_indirection` | 0,8708 | 0,8612 | 8/546 | 0,0147 (0,0074–0,0286) | 0/264 | 8/282 | 8/255 (0,0314) |

Bước sàng lọc của hybrid (ML ở ngưỡng 0,094) bị né nhiều nhất 8/576 gói (0,0139), ở `call_indirection`.

- **Thứ tự giống validation:** `call_indirection` làm GuardDog giảm nhiều nhất, rồi tới `string_split`; `string_escape` gần như không giúp né. Cả 24 gói né được bằng `call_indirection` đều là PyPI.
- **ML ít bị ảnh hưởng hơn GuardDog** ở phép mạnh nhất: 1,5% so với 5,2% gói đã bắt được. Hai tỷ lệ có mẫu số khác nhau (546 và 461 gói).
- **npm chưa kết luận được với `call_indirection`:** phép này chỉ sửa 25/299 gói npm, trong đó GuardDog đã bắt 20.
- **`identity` không làm GuardDog hay ML (0,170) bỏ sót gói nào**, nên các gói né ở trên không phải do đóng gói lại. Ở ngưỡng sàng lọc 0,094 có 1 gói né ngay ở `identity`, bằng mức của `string_split` và `string_escape`; hai phép này chưa cho thấy ảnh hưởng tới bước sàng lọc.
- **GuardDog bắt thêm 3 gói PyPI ở `identity`** (`xinference@2.6.1`, `ultralytics@8.3.42`, `dataflux-pytorch@9.9.9`): lần quét gốc lỗi vì vượt giới hạn kích thước nên tính là bỏ sót, còn bản đóng gói lại quét được. Vì vậy Recall sau của GuardDog cao hơn một chút so với ảnh hưởng thật của phép biến đổi.
- Bảng được tính lại bằng một script riêng không dùng code của repo và khớp 36/36 dòng. Bảng này đã bị mở một lần ngày 29/12, trước khi kiểm tra nhãn xong (xem [benign-label-audit.md](benign-label-audit.md)); không có quy tắc nào đổi sau đó.

## Kết quả trên tập test: LLM và pipeline, 200 gói (01/01/2027)

Đúng 200 gói độc đã chốt ở trên (100 npm, 100 PyPI), run `robustness-llm-test-20261231`, prompt `zero_shot`, chạy một lần trong hai ngày 31/12/2026 và 01/01/2027. GuardDog và ML được tính lại trên đúng 200 gói này từ run `robustness-test-20261229` để so bốn phương án trên cùng mẫu. Bảng đầy đủ: [`results/tables/test200_robustness.csv`](../results/tables/test200_robustness.csv). Hình: [`results/figures/test_robustness.png`](../results/figures/test_robustness.png).

| Phương pháp | Transform | Recall trước | Recall sau | Né / gốc | Tỷ lệ né (KTC 95%) | Né npm | Né PyPI | Né trên gói có sửa |
|---|---|---|---|---|---|---|---|---|
| GuardDog | `identity` | 0,7600 | 0,7650 | 0/152 | 0 (0–0,0246) | 0/80 | 0/72 | – |
| GuardDog | `string_split` | 0,7600 | 0,7350 | 6/152 | 0,0395 (0,0182–0,0834) | 1/80 | 5/72 | 6/108 (0,0556) |
| GuardDog | `string_escape` | 0,7600 | 0,7750 | 4/152 | 0,0263 (0,0103–0,0657) | 1/80 | 3/72 | 4/113 (0,0354) |
| GuardDog | `call_indirection` | 0,7600 | 0,7150 | 11/152 | 0,0724 (0,0409–0,1249) | 0/80 | 11/72 | 11/67 (0,1642) |
| ML 0,170 | `identity` | 0,8000 | 0,8000 | 0/160 | 0 (0–0,0234) | 0/90 | 0/70 | – |
| ML 0,170 | `string_split` | 0,8000 | 0,8000 | 2/160 | 0,0125 (0,0034–0,0444) | 1/90 | 1/70 | 2/103 (0,0194) |
| ML 0,170 | `string_escape` | 0,8000 | 0,8000 | 2/160 | 0,0125 (0,0034–0,0444) | 1/90 | 1/70 | 2/108 (0,0185) |
| ML 0,170 | `call_indirection` | 0,8000 | 0,7850 | 4/160 | 0,0250 (0,0098–0,0625) | 0/90 | 4/70 | 4/61 (0,0656) |
| LLM | `identity` | 0,7150 | 0,7250 | 3/143 | 0,0210 (0,0072–0,0599) | 2/70 | 1/73 | – |
| LLM | `string_split` | 0,7150 | 0,7300 | 5/143 | 0,0350 (0,0150–0,0792) | 2/70 | 3/73 | 4/99 (0,0404) |
| LLM | `string_escape` | 0,7150 | 0,7450 | 4/143 | 0,0280 (0,0109–0,0697) | 2/70 | 2/73 | 3/104 (0,0288) |
| LLM | `call_indirection` | 0,7150 | 0,7450 | 3/143 | 0,0210 (0,0072–0,0599) | 2/70 | 1/73 | 2/64 (0,0312) |
| Pipeline | `identity` | 0,6550 | 0,6650 | 3/131 | 0,0229 (0,0078–0,0652) | 2/69 | 1/62 | – |
| Pipeline | `string_split` | 0,6550 | 0,6700 | 5/131 | 0,0382 (0,0164–0,0862) | 2/69 | 3/62 | 4/89 (0,0449) |
| Pipeline | `string_escape` | 0,6550 | 0,6850 | 3/131 | 0,0229 (0,0078–0,0652) | 2/69 | 1/62 | 2/94 (0,0213) |
| Pipeline | `call_indirection` | 0,6550 | 0,6550 | 7/131 | 0,0534 (0,0261–0,1062) | 2/69 | 5/62 | 6/55 (0,1091) |

- **LLM: chưa thấy ảnh hưởng rõ của làm rối mã.** Ba phép làm né 3–5/143 gói, còn `identity` đã làm né 3/143. Theo quy tắc chốt trước khi chạy, mức này không đủ để nói là do làm rối.
- **LLM tự đổi câu trả lời:** giữa bản gốc (T46) và `identity`, LLM đổi kết luận ở 11/200 gói, trong đó 3 gói từ độc hại sang lành tính. Cả 11 gói có prompt giống hệt bản gốc, nên đây là nhiễu của chính LLM. Mỗi prompt chỉ hỏi một lần.
- **Pipeline giảm ở `call_indirection` là do bước sàng lọc:** trong 7 gói né, 3 gói do LLM (đúng bằng số gói né ở `identity`) và 4 gói do ML xuống dưới ngưỡng 0,094 nên không được gửi LLM. Hai phép còn lại không có gói nào né do sàng lọc. KTC của 7/131 và 3/131 còn chồng nhau, nên chỉ coi đây là dấu hiệu.
- **Recall sau có thể cao hơn trước** vì một số gói trước bị bỏ sót nay được bắt: với LLM là 5 gói ở `identity` và 8–10 gói ở ba phép còn lại. Không coi đây là bằng chứng làm rối giúp phát hiện tốt hơn.
- **GuardDog vẫn giảm nhiều nhất ở `call_indirection`**, và cả 11 gói né đều là PyPI, giống kết quả trên 627 gói.
- **Gói có prompt thật sự đổi so với `identity`:** `string_split` 118, `string_escape` 132, `call_indirection` 79 (7 npm, 72 PyPI). Các gói còn lại dùng lại câu trả lời của prompt giống hệt.
- **Không kết luận riêng cho npm ở `call_indirection`:** phép này chỉ sửa 10/100 gói npm.
- **Cỡ mẫu:** mỗi tỷ lệ né tính trên 131–160 gói, nên chỉ thấy được khác biệt lớn.
- **Request và lỗi:** 529 request (442 và 87 theo ngày), 1 request lỗi do hết quota ngày 31/12 và đã hỏi lại; chi phí 0,86 USD theo giá niêm yết. Mỗi bản có 1 gói không có nội dung để gửi, tính là bỏ sót.
- **Kiểm tra:** 57/57 dòng của ML, LLM và pipeline khớp khi tính lại bằng một script riêng không dùng code của repo.

## Giới hạn

- Biến đổi ở mức mã nguồn; không mô phỏng trình đóng gói hay trình làm rối thực tế, nên là cận
  dưới của khả năng né.
- JavaScript không được kiểm tra cú pháp khi chạy. Bộ quét nhận biết chuỗi, template, regex và
  comment nhưng không phải bộ phân tích đầy đủ, nên vẫn có thể bỏ sót vị trí.
- Trong TypeScript, chuỗi dùng làm kiểu (`let x: "a"`) không được nhận biết riêng.
- Bảng tín hiệu tĩnh là proxy cho ML, không phải quyết định của model; số liệu ML cuối lấy từ
  việc chấm điểm lại ở bước 2.
