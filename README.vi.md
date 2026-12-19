[English](README.md) | **Tiếng Việt**

# 1GOV

**Khung quản trị kỹ thuật phần mềm tự trị cho đội ngũ AI coding agent — xây dựng và bàn giao sản phẩm chạy thật đúng trọn vẹn ý đồ của bạn, từ đầu đến cuối.**

`v2.4.2` · `Giấy phép MIT` · `Python 3.9+ stdlib (0 gói phụ thuộc)` · `6 Code CLI` · `macOS, Linux & Windows`

---

**1GOV** là một plugin quản trị toàn cục, đa CLI dành cho các AI coding agent. Bạn chỉ cần đưa ra mục tiêu, phương hướng và ràng buộc một lần qua **`/1gov`**; 1GOV sẽ điều phối đội ngũ agent tách vai chặt chẽ đi trọn vòng đời từ định hình ý đồ, lập đặc tả, thi công cô lập, phản biện đối kháng, nghiệm thu độc lập trên sản phẩm thật đến hội tụ hợp nhất — được bảo chứng bằng hệ thống cổng kiểm tra tất định **0 token** và các ranh giới an toàn cứng.

Cài đặt **một lần duy nhất** trên máy, mở **bất kỳ** dự án nào và gõ `/1gov`.

---

## Vì Sao Cần 1GOV?

AI coding agent xử lý rất nhanh các chỉnh sửa cục bộ, nhưng khi chạy tự trị dài hơi trên dự án thật, chúng thường vấp phải bốn điểm gãy quen thuộc:

- **Trượt mục tiêu và khuếch đại sai số:** Một điểm mơ hồ nhỏ ở bước 1 có thể biến thành sai lệch kiến trúc ở bước 10.
- **Tự đá bóng, tự thổi còi:** Khi cùng một phiên vừa viết mã, vừa chạy test, vừa tự chấm đạt, mã giả (stub), đoạn nối chết và bài kiểm thử bị làm yếu dễ dàng lọt lưới.
- **Mòn kỷ luật theo ngữ cảnh:** Những quy tắc dài dòng viết bằng văn xuôi trong prompt vừa tốn token mỗi lượt, vừa nhanh chóng bị quên khi ngữ cảnh phình to.
- **Tự trị kiểu được ăn cả ngã về không:** Hoặc agent hỏi lắt nhắt ở từng tệp nhỏ, hoặc chạy mất kiểm soát vượt ngân sách và chạm vào vùng nguy hiểm.

1GOV giải quyết tận gốc bằng cấu trúc hệ thống thay vì viết thêm prompt dài:

- **Cưỡng chế tất định bằng 0 token:** Điều phối bước, cô lập Git worktree, kẹp phạm vi ghi, quét bí mật, kiểm tra tính trung thực mã nguồn & lint kiến trúc/chú thích/dấu chấm phẩy 0-token, phòng ngừa lỗi 4 tầng, kiểm toán đặc tả SpecKit hai lớp (`spec_audit.py`), bộ máy chứng minh hình thức `V3`/`V4` tích hợp sẵn (`v3_cli_native_guard`, `v4_per_acc_evidence`), kiểm định ảnh chụp 1:1 theo `ACC-*` và lớp chặn đi đường vòng đều chạy bằng mã Python thuần — không tốn một token suy luận nào.
- **Phễu đặc tả SpecKit Hai Lớp Khâu 1 & Hội tụ Khóa Tiền Tố:** Mọi công việc quan trọng khóa chặt Hiến chương dự án hợp nhất, lát cắt MVP `US-*`, ý đồ Chủ nhân (`INT-*`), trích dẫn chuẩn `Entity.field`, `domain_quality_checks[]` chỉ-đọc, phân tích 6 lượt, liên thông chỉ-đọc `.specify/`, và hội tụ mã nguồn–đặc tả Khâu 2.5 khóa tiền tố mật mã (`1gov converge assess`) không gây `STAGE1_SPEC_HASH_DRIFT`.
- **Tách vai làm–kiểm thực thụ, nguồn gốc trung thực `EP-1/2/3` & cầu nối bản địa 6 CLI mở:** Bên nghiệm thu chạy thử sản phẩm thật khi bị bịt mắt, ưu tiên **Antigravity `/browser` bậc 1** theo thang Mode A/B/C gom lô tiết kiệm token (`1gov ecosystem discover`, `register-brief`, `ingest-evidence --batch-manifest -`, `record-visual-audit`), phân tầng nguồn gốc trung thực `EP-1`/`EP-2`/`EP-3`, niêm phong SHA-256 và xuất Hồ sơ Nghiệm thu ký HMAC ngoài repo (`acceptance-dossier.{json,md}`).
- **Thủ tục thích ứng, giao tiếp theo vai trò Chủ nhân & rào chắn cứng:** Việc nhỏ đi đường nhanh, việc lớn tự động nâng mức kiểm chứng, `1gov profile` & `1gov status` điều chỉnh phong cách giải thích và lộ trình theo đúng nền tảng của bạn (`dev`, `pm_po`, `vibecoder`), còn bốn chế độ tự trị (`A1`–`A4`) cho phép chọn mức đồng hành trong khi mọi Ranh Giới Đỏ Vật Lý luôn được khóa cứng.

---

## Bắt Đầu Trong 2 Phút

**Yêu cầu:** Python 3.9+ (chỉ dùng thư viện chuẩn — không cần cài gói `pip`), Git, macOS, Linux hoặc Windows, và ít nhất một trong 6 Code CLI được hỗ trợ.

### 1. Cài một lần cho toàn máy

```bash
# macOS / Linux
git clone https://github.com/lexifyluther/1gov.git ~/.local/share/1gov
cd ~/.local/share/1gov && ./install.sh
```

```powershell
# Windows (PowerShell)
git clone https://github.com/lexifyluther/1gov.git "$env:LOCALAPPDATA\1gov"
cd "$env:LOCALAPPDATA\1gov"; .\install.ps1
```

Lệnh duy nhất này cài đặt toàn cục 1GOV cho cả 6 Code CLI (`antigravity`, `claude-code`, `gemini-cli`, `cursor`, `codex`, `opencode`) và gắn lệnh `1gov` vào `~/.local/bin/1gov` (hoặc `%USERPROFILE%\.local\bin\1gov.cmd` trên Windows) *(hãy đảm bảo thư mục này đã có trong `PATH`)*.

- Chỉ cài cho một CLI cụ thể: `./install.sh --cli claude-code` *(hoặc `.\install.ps1 -Cli claude-code`)*
- Xem trước thay đổi mà chưa ghi tệp: `./install.sh --dry-run` *(hoặc `.\install.ps1 -DryRun`)*
- **Hoàn toàn im lặng ở dự án không dùng 1GOV:** Các hook toàn cục tự động cho qua ngay lập tức trên mọi thư mục dự án chưa có `.1gov/policy.yaml` và không ở trong phiên chạy 1GOV.

### 2. Mở bất kỳ dự án nào và gọi `/1gov`

Mở Code CLI của bạn tại **bất kỳ** kho mã nào và giao mục tiêu trực tiếp:

```text
/1gov Xây dựng dịch vụ gửi webhook có giãn cách thử lại theo lũy thừa, hàng đợi thư lỗi và công cụ CLI tra cứu
```

```text
/1gov Tái cấu trúc luồng xử lý webhook thanh toán để đảm bảo bất biến khi gọi lại mà không phá vỡ client hiện hành
```

1GOV chạy ngay lập tức với bộ tham số mặc định hợp lý (tự trị `A2`, tự phân cỡ rủi ro `S`/`M`/`L`, trần ngân sách và tự điều tiết theo tài nguyên phần cứng thực tế). Bạn **không cần** cài đặt lặp lại cho từng dự án.

Khi chỉ muốn dùng riêng một khâu lẻ, cả 8 skill thành phần đều chạy độc lập trực tiếp: `/1gov-discover`, `/1gov-explore`, `/1gov-plan`, `/1gov-build`, `/1gov-debug`, `/1gov-review`, `/1gov-verify`, và `/1gov-converge`.

### 3. Theo dõi lộ trình hằng ngày & tùy chọn nâng cao

Xem nhanh lộ trình sống (`1gov status --markdown`), khai báo nền tảng để điều chỉnh phong cách giải thích (`dev` | `pm_po` | `vibecoder` qua `1gov profile set`), khởi tạo `.1gov/policy.yaml` cho từng dự án (`1gov init`), gắn cặp Git hook hợp nhất `pre-commit` (`V1 --staged`) + `pre-push` (`V1 --public-release-check`) mà vẫn giữ nguyên `.husky`/`.githooks` hiện có (`1gov init --with-git-hook`), chạy lint kiến trúc & chú thích 0-token (`1gov lint check --full-repo`), hoặc gỡ cài đặt sạch sẽ và khôi phục nguyên trạng cấu hình CLI (`install.sh --uninstall`):

```bash
1gov status --markdown
1gov profile set --persona pm_po --language vi
1gov init
1gov init --with-git-hook
1gov lint check --full-repo
~/.local/share/1gov/install.sh --uninstall
```

Xem đầy đủ các tham số tùy biến tại [config/policy.default.yaml](config/policy.default.yaml).

---

## Cách 1GOV Vận Hành

### Vòng Đời Hai Khâu Khép Kín

```text
           Mục tiêu, Phương hướng & Ràng buộc của Chủ nhân (/1gov)
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  KHÂU 1 — PHỄU ĐỊNH HÌNH & ĐẶC TẢ CHẶT CHẼ (SDD + V0 + V3/V4)                │
│  /1gov-discover ─[V0]─▶ /1gov-explore ─[V0]─▶ /1gov-plan ─[V0 + V3/V4]─▶     │
│  Hồ sơ, khóa INT-*,     Bản đồ mã sống, đồ     REQ → DES (SSOT & khung       │
│  5-Why & phản biện PRD  thị & Spike thăm dò    UX/UI) → TASK & ACC           │
│  độc lập                                       + reviewer duyệt đa tệp spec  │
├──────────────────────────────────────────────────────────────────────────────┤
│  ═════════ CỔNG CHUYỂN KHÂU BẮT BUỘC: V0 + V3/V4 (--spec-phase) & Duyệt ═══  │
├──────────────────────────────────────────────────────────────────────────────┤
│  KHÂU 2 — THỰC THI TỰ TRỊ THEO LÁT CẮT DỌC                                   │
│  /1gov-build ─[V1–V4]─▶ /1gov-review ─▶ /1gov-verify ────▶ /1gov-converge    │
│  Worktree &      ▲      Soi diff sạch   Nghiệm thu mù 2 pha Cổng hợp nhất    │
│  khóa vùng ghi   │      độc lập (M/L)   + ảnh chụp UI       & hội tụ mục tiêu│
│                  └─── /1gov-debug (Chẩn đoán nâng bậc & Ratchet) ◀─── Lỗi    │
├──────────────────────────────────────────────────────────────────────────────┤
│  BỘ MÁY TẤT ĐỊNH 0-TOKEN (Python stdlib · Không chạy tiến trình nền)         │
│  Biên quyền · Bộ chứng minh V3/V4 sẵn có · Soi ảnh UI · Chặn đường vòng Git  │
│  Worktree · Kho trạng thái ngoài Git (~/.local/state/1gov/) · Khe cắm mở     │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Phân Cỡ Rủi Ro Thích Ứng (`S` / `M` / `L`)

Việc nhỏ không phải gánh thủ tục của dự án lớn. 1GOV tự đo quy mô thay đổi tích lũy trên nhánh Git và đối chiếu với *Vùng Bảo Vệ* để chọn đúng đường chạy:

| Cỡ rủi ro | Tiêu chí khách quan mặc định | Chuỗi xử lý `/1gov` tự động kích hoạt |
| --- | --- | --- |
| **`S` (Đường nhanh)** | `<= 3` tệp, tổng thêm+xóa `<= 80` dòng, không chạm Vùng Bảo Vệ, không đổi giao diện công khai | `build` (kẹp phạm vi ghi + `V1`) → `converge`. Cơ chế chống xé lẻ tự kích hoạt rà soát tích lũy cỡ `M` sau `4` lượt hợp nhất `S` liên tiếp hoặc `>= 240` dòng. |
| **`M` (Tiêu chuẩn)** | `<= 15` tệp, tổng thêm+xóa `<= 500` dòng, không làm thay đổi định hướng lớn | `discover` (`V0`) → `explore` → `plan` (3 bước `V0` + reviewer duyệt đặc tả độc lập) → `build` (worktree cô lập + `V1`–`V2`, kèm `V3`/`V4` trên mô-đun gắn nhãn) → `review` (rà soát diff độc lập) → `verify` *(bắt buộc kiểm định ảnh chụp màn hình nếu có thay đổi UI)* → `converge`. |
| **`L` (Đầy đủ)** | Lớn hơn `M`, đa phân hệ, chạm Vùng Bảo Vệ (`auth/`, `billing/`, `migrations/`, `infra/`...) hoặc có quyết định định hướng lớn | Toàn bộ chuỗi `M` **cộng thêm** `verify` đầy đủ (nghiệm thu mù 2 pha + kiểm định ảnh chụp UI trên sản phẩm chạy thật) và cổng chứng minh hình thức `V3`/`V4` ở cả pha đặc tả (`--spec-phase`) lẫn pha cài đặt (`--impl-phase`). |

Mọi thất bại ở Khâu 2 đều tự động chuyển vào **`1gov-debug`**: hệ thống phân tách rõ lỗi hạ tầng tạm thời, lỗi kỹ thuật thuần túy, điểm dừng ngân sách hay hành vi gian lận cần cách ly pháp y. Với lỗi kỹ thuật, vai trò chẩn đoán chỉ-đọc ở bậc suy luận sâu truy tìm nguyên nhân gốc trước khi `builder` khóa bài kiểm thử hồi quy **Ratchet** (chứng minh lỗi trước khi sửa và đạt sau khi sửa) rồi mới sửa mã nguồn.

### Bốn Chế Độ Tự Trị (`A1`–`A4`) & Ranh Giới Đỏ Vật Lý

1GOV tách rạch ròi ba nhóm quyết định: việc cục bộ dễ hoàn tác *(agent tự thực hiện 100%)*, quyết định định hướng sản phẩm/kiến trúc *(đi theo `A1`–`A4`)* và **Ranh Giới Đỏ Vật Lý** *(khóa cứng ở mọi chế độ)*.

| Chế độ | Cơ chế vận hành |
| --- | --- |
| **`A1` — Đồng hành sát** | Dừng xin duyệt sau Khâu 1 (đặc tả), sau mỗi chặng và tại mọi quyết định định hướng lớn. |
| **`A2` — Tự trị theo chặng lớn *(mặc định)*** | Tự chạy liền mạch nhiều chặng nhỏ liên tiếp trong cùng một mảng công việc; chỉ dừng báo cáo khi chốt mảng lớn hoặc gặp quyết định định hướng ngoài khung đã chốt. |
| **`A3` — Tự trị xuyên đêm** | Chạy liên tục trong hành lang ngân sách và thời gian được cấp. Khi gặp quyết định định hướng ngoài khung, chọn phương án bảo thủ kèm nhãn khôi phục Git sạch — hoặc tạm cất nhánh bị tắc vào Hộp thư Chủ nhân đặt ngoài cây Git rồi tiếp tục làm các nhánh độc lập khác. |
| **`A4` — Toàn quyền trong hộp cát** | Chạy trọn từ đầu đến đích trong nhánh và môi trường cô lập, bàn giao sản phẩm đã kiểm chứng kèm nhật ký quyết định đầy đủ và các điểm khôi phục Git sạch. |

> **Ranh Giới Đỏ Vật Lý (Khóa cứng ở mọi chế độ `A1`–`A4`):** Đưa sản phẩm lên môi trường vận hành chính thức (production), xóa dữ liệu thật, gửi hoặc đăng thông tin ra bên ngoài, vượt trần ngân sách, làm lộ bí mật và thay đổi gây rủi ro pháp lý luôn bị chặn tuyệt đối và đòi hỏi Chủ nhân duyệt trực tiếp.

### Thang Cổng Kiểm Chứng 0-Token (`V0`–`V4`)

Mọi tiêu chí kiểm tra khách quan đều được chuyển thành cổng tự động 0-token và tăng cường tương xứng theo độ nhạy cảm của từng mô-đun:

| Bậc | Phạm vi | Nội dung kiểm chứng |
| --- | --- | --- |
| **`V0`** | Phễu Khâu 1 & Đồng bộ | Kiểm tra lược đồ, Tầm nhìn Khâu 1 (khóa ý đồ Chủ nhân `INT-*`, `SC-*`, `INV-*`, `NG-*`, chặn `PROJECT-OVERVIEW.md` ở trạng thái `draft`), bảng SSOT, hợp đồng khung giao diện UX/UI cho dự án có UI, phản biện 5-Why có cấu trúc, phân tầng phòng ngừa lỗi 4 bậc (`tier1_api_type` > `tier2_zero_token_lint` > `tier3_automated_test` > `tier4_prose_only`), truy vết đủ 100% `REQ → DES → TASK → ACC`, hợp đồng sở hữu tệp song song và đồng bộ quản trị. |
| **`V1`** | Tĩnh, Phạm vi & Lint | Kẹp cứng phạm vi ghi, lint kiến trúc/ranh giới tầng/API cấm/dấu chấm phẩy/chú thích 0-token (`v1-arch-and-comment-lint`), kiểm tra kiểu/biên dịch/hợp đồng, quét bí mật & giấy phép SPDX trên nội dung Git, vệ sinh phát hành công khai (`v1-public-hygiene`), kiểm tra tính trung thực mã nguồn (chặn mã giả/lỗi cú pháp), khóa toàn vẹn bộ kiểm thử cũ và lớp chặn đi đường vòng lệnh Git. |
| **`V2`** | Hành vi, Ảnh UI & Ratchet | Chạy thật bộ kiểm thử đơn vị, tích hợp và kịch bản nghiệm thu `ACC-*` (`> 0` ca chạy thực tế) hỗ trợ `--pythonpath` an toàn (tự nhận `src/`), kiểm thử sinh biên / chỉ số đối trọng, bằng chứng hồi quy Ratchet (thất bại trước sửa, đạt sau sửa) và kiểm định ảnh chụp màn hình UI bắt buộc. |
| **`V3`** | Kiểm tra mô hình tích hợp *(0 gói ngoài)* | **Bộ kiểm tra mô hình BFS tích hợp sẵn bằng Python thuần** (hộp cát 6 lớp chống giả mạo: danh sách cho phép AST, cô lập `python3 -I`, snapshot SHA chống sửa repo, nonce bí mật, giám sát đích PEP 669 `sys.monitoring` / `sys.settrace`) cho máy trạng thái, luồng xử lý và đồng thời — chạy cả pha đặc tả (`--spec-phase`) lẫn pha cài đặt (`--impl-phase`) trên mô-đun cỡ `M`/`L`, tự ưu tiên `TLA+`/`Quint`/`Z3` ngoài nếu máy có cài. |
| **`V4`** | Chứng minh vét cạn tích hợp *(0 gói ngoài)* | **Bộ chứng minh vét cạn miền hữu hạn & đại số tích hợp sẵn bằng Python thuần** (cùng hộp cát 6 lớp chống giả mạo, bắt buộc có mẫu phản chứng âm & đầu ra không hằng số) cho bất biến, lớp chặn bảo mật và hạt nhân toán/tài chính — chạy cả `--spec-phase` lẫn `--impl-phase`, tự ưu tiên `Lean 4`/`Kani` ngoài nếu máy có cài. |

---

## Cơ Cấu Nhân Sự & Tách Vai Làm–Kiểm

1GOV tách bạch hoàn toàn **quy trình vận hành** khỏi **thẩm quyền nhân sự**, biên dịch từng vai trò thành cấu hình agent gọn nhẹ (`<= 120` dòng) gắn thẳng lên CLI và cưỡng chế quyền hạn ở tầng chạy 0-token. Ba bậc năng lực mô hình (`fast`, `standard`, `deep`) hoàn toàn độc lập với nhà cung cấp AI và ánh xạ linh hoạt theo cấu hình CLI hoặc `.1gov/policy.yaml` của bạn.

| Đội chức năng | Vai trò | Bậc mô hình | Trách nhiệm & Biên quyền độc lập |
| --- | --- | --- | --- |
| **Điều tuyến & Phân xử** | **`orchestrator`** | `deep` | Chỉ nằm ở tầng điều phối: định tuyến chặng, giao việc phiên phụ, duyệt gia hạn ngân sách khi có tiến triển thật và chạy Hội tụ Vĩ mô. Không bao giờ sửa mã sản phẩm. |
| **Điều tuyến & Phân xử** | **`arbitrator`** | `deep` | Ngủ đông 0 token ở `A1`–`A3`. Chỉ thức dậy ở `A4` để phân xử duy nhất một lượt khiếu nại phạm vi từ đúng 4 nguồn dữ liệu đã khóa; tuyệt đối không vượt cổng `V0`–`V4`, Ranh Giới Đỏ hay khóa gian lận. |
| **Khởi tạo & Xây dựng** | **`architect`** | `deep` | Định hình Tầm nhìn/PRD, lập đặc tả SDD 3 bước và chạy thăm dò Spike có hạn giờ trong thư mục nháp cô lập. Không sửa mã sản phẩm đang chạy. |
| **Khởi tạo & Xây dựng** | **`scout`** | `fast` | Tuyệt đối chỉ-đọc, tắt hoàn toàn dòng lệnh. Dựa trên bản đồ mã nguồn đã nén sẵn để xác định điểm vào đang chạy thật, đồ thị phụ thuộc và rủi ro mã cũ. |
| **Khởi tạo & Xây dựng** | **`builder`** | `standard` | **Vai trò duy nhất được phép sửa mã sản phẩm và viết kiểm thử** — bị kẹp chặt vào phần giao giữa quyền vai trò và phạm vi tác vụ bên trong Git worktree cô lập. |
| **Khởi tạo & Xây dựng** | **`debugger`** | `deep` | Bác sĩ chẩn đoán gốc rễ tuyệt đối chỉ-đọc. Tái lập nguyên nhân gốc tối thiểu rồi bàn giao lại cho `builder` viết bài kiểm thử hồi quy Ratchet và sửa mã sạch. |
| **Kiểm chứng Độc lập** | **`reviewer`** | `standard` | Chỉ-đọc, tắt dòng lệnh, chạy ở phiên tách biệt với `architect`/`builder`. Kiểm toán đối kháng Tầm nhìn/PRD, đặc tả SDD và diff mã nguồn đã tước bỏ văn xuôi giải trình. |
| **Kiểm chứng Độc lập** | **`verifier`** | `standard` | Không được sửa mã nguồn, tách phiên với `builder`. Pha 1 tự chạy thử sản phẩm thật khi bị bịt mắt trước nhật ký bên làm và niêm phong bằng chứng bằng SHA-256; Pha 2 mới đối chiếu nhật ký nội bộ (`L`). |

### Bộ Skill Lõi & Khe Cắm Hệ Sinh Thái Mở

- **9 Skill lõi đóng gói sẵn:** `/1gov` tự động điều phối 8 skill chặng (`1gov-discover`, `1gov-explore`, `1gov-plan`, `1gov-build`, `1gov-debug`, `1gov-review`, `1gov-verify`, `1gov-converge`) — đồng thời bạn có thể gọi lẻ bất kỳ skill nào bất cứ lúc nào (chẳng hạn dùng `/1gov-review` để soi một PR hoặc `/1gov-explore` để khảo sát nhanh một kho mã lạ).
- **Khe cắm Hệ sinh thái Mở:** Mọi Skill chuyên biệt hoặc MCP server bên ngoài đã cài trên máy của bạn (bao gồm khe cắm `ui_design_system` dành riêng cho skill thiết kế UX/UI ở bước Lập kế hoạch, cùng trình duyệt tự động, cơ sở dữ liệu, dịch ngược, tra cứu web hay công cụ chứng minh hình thức ngoài...) đều nối thẳng vào các bước quy trình mà không phải điều kiện bắt buộc của lõi 1GOV. Mọi khe cắm ngoài đều đi qua lớp phân loại tác dụng phụ (`read_only` / `workspace_write` / `external_side_effect`), hàng rào dữ liệu không tin cậy và bộ lọc che bí mật.
- **Kho trạng thái ngoài cây Git:** Điểm nối phiên (checkpoint), Hộp thư Chủ nhân, sổ ngoại lệ, nhật ký cầu dao và bằng chứng niêm phong SHA-256 đều lưu ngoài kho mã tại `~/.local/state/1gov/`, giữ cho cây thư mục dự án luôn sạch sẽ.

---

## Hỗ Trợ 6 Code CLI & Ma Trận Đảm Bảo Trung Thực

Mỗi nền tảng Code CLI cung cấp mức độ hỗ trợ móc chặn tiền công cụ (*pre-tool hook*) khác nhau. 1GOV cài đặt đồng nhất cho cả 6 CLI và công bố minh bạch những gì được chặn trực tiếp trước lúc chạy công cụ so với cơ chế bù đắp đóng mặc định an toàn (*fail-closed*):

| Code CLI (`--cli`) | Đường dẫn cài toàn cục | Móc chặn tiền công cụ bản địa | Các lớp bảo vệ đồng nhất trên mọi CLI |
| --- | --- | --- | --- |
| **`antigravity`** | `~/.gemini/config/plugins/1gov/` | **Plugin bản địa đầy đủ** (`plugin.json` + `hooks.json`): `PreToolUse` (`*`, JSON allow/deny) bao phủ dòng lệnh, tệp tin, ủy quyền và MCP. | Biên quyền trong lệnh `1gov`, Git worktree cô lập, kho trạng thái ngoài Git, kiểm toàn vẹn bản cài đặt, cặp Git hook hợp nhất `pre-commit` + `pre-push` tùy chọn (`--with-git-hook`) và tái kiểm toàn bộ cổng trước khi hợp nhất. |
| **`claude-code`** | `~/.claude/` | **Hook bản địa đầy đủ:** `PreToolUse` bao phủ dòng lệnh, đọc/tìm/sửa tệp, subagent và MCP (`exit 2`), kết hợp khóa hẹp bản địa `Bash(1gov:*)`. | Giống các lớp bảo vệ chung ở trên. |
| **`gemini-cli`** | `~/.gemini/` | **Hook bản địa đầy đủ:** `BeforeTool` (`.*`) bao phủ toàn bộ lượt gọi công cụ (`exit 2`). | Giống các lớp bảo vệ chung ở trên. |
| **`cursor`** | `~/.cursor/` | **Hook dòng lệnh & MCP:** `beforeShellExecution` và `beforeMCPExecution` (`failClosed`); thao tác đọc/tìm nội bộ được bù bằng gói ngữ cảnh đã lọc và hậu kiểm. | Giống các lớp bảo vệ chung ở trên. |
| **`codex`** | `~/.codex/` | **Hook bản địa `PreToolUse` (`hooks.json`, `matcher: ".*"`, `exit 2`)** gọi `1gov-pre-tool-guard.py`, kết hợp chiến lược fail-closed tắt hẳn shell (`[]`) cho các vai `gov_cli_only`. | Giống các lớp bảo vệ chung ở trên. |
| **`opencode`** | `~/.config/opencode/` | **Chưa có pre-tool hook bản địa:** áp dụng chiến lược fail-closed (tắt shell `[]` cho các vai quản trị, cưỡng chế biên quyền trong CLI `1gov` và tách worktree). | Giống các lớp bảo vệ chung ở trên. |

*Lưu ý minh bạch về ranh giới thực thi:* Trên máy cá nhân không dùng hộp cát hệ điều hành, hệ thống hook, worktree cô lập, kho trạng thái ngoài Git và bước tái kiểm toàn phần trước khi hợp nhất giúp chặn sai lệch vô ý và hành vi vượt rào ở lớp CLI. Với các phiên chạy xuyên đêm không người lái (`A3`) hoặc hộp cát toàn quyền (`A4`), hãy kết hợp 1GOV với OS sandbox/container và khóa ký ngoại lệ đặt ngoài môi trường agent để đạt mức cô lập ở tầng hệ điều hành.

---

## Trạng Thái Dự Án & Lộ Trình

**Trạng thái hiện tại: `v2.4.2`**
Kiến trúc lõi 5 lớp, bộ máy thực thi 0-token bằng Python thuần (`85` mô-đun, `30` tệp chia sẻ `L0`–`L2`, `31` nhóm lệnh CLI, `109` khóa lá chính sách, `42` cổng không cổng ma), hỗ trợ đa nền tảng macOS/Linux/Windows (`platform_compat.py`, `bin/1gov.cmd`, `install.ps1`), bộ chứng minh hình thức `V3`/`V4` tích hợp sẵn (`8` mô hình `V3` & `30` chứng minh `V4` phủ `I1`–`I18`), bộ kiểm định đặc tả SDD 2 tầng kế thừa SpecKit (`spec_audit.py` + tương thích chỉ-đọc `.specify/`), hệ thống nghiệm thu chuẩn bằng chứng (`verify_dossier.py` + `verify_evidence.py` + `verify_ratchet.py` phủ 1:1 từng `ACC-*`, kiểm định ảnh DPR/entropy, phân tầng xuất xứ `EP-1`/`EP-2`/`EP-3`, hồ sơ nghiệm thu ký HMAC), cầu nối năng lực bản địa 6 CLI (`11` khe khai báo, ưu tiên Antigravity `/browser` Bậc 1), bộ lint kiến trúc & chú thích đa ngôn ngữ 0-token, 8 hồ sơ vai trò, 9 skill đóng gói sẵn và trình cài đặt 6 CLI đã hoàn thiện và sẵn sàng sử dụng.

- **Tính năng chính trong `v2.4.2`:** Tương thích Windows bản địa đầy đủ (`platform_compat.py`, `msvcrt.locking`, `GlobalMemoryStatusEx`, cô lập hiển thị `shell=False`, `bin/1gov.cmd`, `install.ps1`), tối ưu hóa Zero-Tax toàn diện trên đường chạy thực thi, chứng minh hình thức, móc chặn công cụ, đóng gói ngữ cảnh và bản đồ mã nguồn (giám sát hàm đích qua PEP 669 `sys.monitoring` & chạy song song `V3 || V4` với `8` mô hình `V3` & `30` chứng minh `V4`, điều phối `1gov-pre-tool-guard.py` đơn tiến trình dưới `python -I` + nạp lười lệnh CLI & bộ đệm `.git`/`hooksPath` gắn chữ ký `stat`, tiền lọc bí mật tương đương `I9` & lắp ráp Context Capsule tuyến tính `O(N)` `I16`, bản đồ mã nguồn `16K` phân tầng 3 bậc ưu tiên hub kèm bộ đệm tăng tiến & gói diff ưu tiên khung tĩnh cho Prompt Caching), gia cố bảo mật & ranh giới tin cậy (xác thực HMAC cho `stage1_spec_approval.json` & `merge_clearances.json`, chặn hạ cấp `MC-1`→`MC-3`, chặn `cmd`/`powershell` & SSRF/IP nội bộ, đối xứng dấu `/` cuối `I15.1` trên `glob_algebra`), cùng khóa đồng bộ `V0` 7 trục (`6` cuốn sách `v2.4`, `0` cổng ma).
- **Mảng tiếp theo:** Xuất bản bộ tài liệu quản trị tiếng Anh cho `docs/`, mở rộng các mẫu Khe cắm Hệ sinh thái Mở và tối ưu thêm luồng hợp nhất song song nhiều nhánh.
- **Mảng tương lai (`v2.5+`):** Mở rộng móc chặn tiền công cụ bản địa cho thêm nhiều CLI (như `opencode`) khi các nền tảng bổ sung API.

---

## Tài Liệu Chuyên Sâu

Mã nguồn, CLI, lược đồ JSON, hồ sơ vai trò và cấu hình prompt của từng agent được viết bằng tiếng Anh; bộ tài liệu quản trị chuyên sâu đọc liền mạch cho Con người nằm trong thư mục `docs/`:

| Tài liệu | Nội dung chính |
| --- | --- |
| [docs/01-CONSTITUTION.md](docs/01-CONSTITUTION.md) | Hiến pháp: triết lý, 5 thước đo thực chứng, kiến trúc 5 lớp và 8 nguyên lý cốt lõi |
| [docs/02-LAWS.md](docs/02-LAWS.md) | Bộ Luật: 18 điều luật vận hành & bảo mật ánh xạ 1:1 với `registry/laws.registry.json` |
| [docs/03-PLAYBOOK-OVERVIEW.md](docs/03-PLAYBOOK-OVERVIEW.md) | Playbook Tổng quát: 8 luồng vận hành chi tiết, lược đồ bàn giao và phân cỡ rủi ro |
| [docs/04-RUNTIME-INFRASTRUCTURE.md](docs/04-RUNTIME-INFRASTRUCTURE.md) | Hạ tầng Thực thi Lớp 5: bộ máy 0-token, trình đóng gói đa CLI và kho trạng thái ngoài Git |
| [docs/04-FORMAL-INVARIANTS.md](docs/04-FORMAL-INVARIANTS.md) | Đặc tả và chứng minh toán học cho các bất biến quản trị lõi (`I1`–`I18`, `8` mô hình `V3` & `30` chứng minh `V4`) |
| [docs/05-WORKFORCE-AND-ROLES.md](docs/05-WORKFORCE-AND-ROLES.md) | Hồ sơ Tổ chức & Nhân sự: 8 vai trò bất biến, hạn mức 3 chiều và ma trận đảm bảo 6 CLI |

---

## Đóng Góp

Hoan nghênh mọi đóng góp mã nguồn và báo lỗi. Xem hướng dẫn phát triển cục bộ, các rào chắn kiến trúc và lệnh kiểm chứng dành cho cộng tác viên tại [CONTRIBUTING.md](CONTRIBUTING.md).

## Ghi Công Nguồn Mở

1GOV chắt lọc và đóng gói trực tiếp phần tinh túy từ nhiều dự án mã nguồn mở xuất sắc vào bên trong bộ skill lõi để cài một lần là chạy ngay — kèm đầy đủ thông tin ghi công và bản sao nguyên văn giấy phép gốc tại [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md):

- **Định hình ý đồ & kỷ luật SDD:** kế thừa kỹ thuật từ `BMAD-METHOD`, `spec-kit` và phương pháp luận `Kiro SDD`
- **Bản đồ mã nguồn tăng tiến & đồ thị phụ thuộc:** kế thừa kỹ thuật từ `repomix` và `graphify`
- **Cô lập worktree & thực thi cô đọng:** kế thừa kỹ thuật từ `pstack` và `caveman`
- **Kiểm chứng hình thức (`V3`/`V4`):** bộ kiểm tra mô hình BFS & chứng minh vét cạn tích hợp sẵn bằng Python thuần (0 gói phụ thuộc), kèm móc kết nối tùy chọn cho `TLA+`, `Quint`, `Z3`, `Lean 4` và `Kani` do người dùng tự cài đặt (không đóng gói kèm)

## Giấy Phép

1GOV được phát hành theo [Giấy phép MIT](LICENSE).
