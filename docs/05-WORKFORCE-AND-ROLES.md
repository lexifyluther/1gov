# HỒ SƠ TỔ CHỨC & NHÂN SỰ AGENT 1GOV — CƠ CẤU, QUYỀN HẠN & HẠN MỨC (LỚP 3B)

- **Phiên bản:** `2.4`
- **Vị trí trong kiến trúc 1GOV:** **Khối A · Lớp 3B — Quản trị Nhân sự & Tổ chức Agent** *(Cuốn thứ tư trong bộ bốn văn bản nền tảng của Khối A dành cho Chủ nhân và Con người đọc liền mạch từ đầu đến cuối; hoàn toàn **độc lập về khái niệm** với **Lớp 3A — Playbook Vận Hành** và tách biệt khỏi tài liệu hạ tầng kỹ thuật `04-RUNTIME-INFRASTRUCTURE.md` của Khối B).*
- **Căn cứ pháp lý:** [Hiến pháp 1GOV v2.4](01-CONSTITUTION.md) · [Bộ Luật 1GOV v2.4](02-LAWS.md) · [Playbook Tổng quát v2.4](03-PLAYBOOK-OVERVIEW.md).
- **Nguồn máy đọc đồng bộ 1:1 (kiểm 0-token bởi cổng `V0`):** `roles/*.yaml` *(8 hồ sơ lõi bất biến)* · `schemas/role.schema.json` *(lược đồ 2 nhánh kiểm chứng)* · `config/policy.default.yaml` *(tham số hạn mức tập trung)* · `.1gov/roles/*.yaml` *(khe chuyên gia dự án tùy chọn phi-văn-xuôi)*.

---

## Chương 1 — Triết Lý Quản Trị Nhân Sự & Nguồn Sự Thật Duy Nhất (Lớp 3B)

Một hệ thống đa Agent chạy dài hơi sẽ nhanh chóng trượt kỷ luật nếu quyền hạn chỉ nằm trong lời dặn bằng văn xuôi hoặc trộn lẫn với kịch bản quy trình. Trong kiến trúc 5 lớp của 1GOV (xem Mảng 1 đến Mảng 5), **Lớp 3A (Playbook)** trả lời câu hỏi *"làm theo trình tự bước nào"* còn **Lớp 3B (Hồ sơ Nhân sự)** trả lời dứt khoát bốn câu hỏi cốt lõi của tổ chức:

1. **Ai chịu trách nhiệm đầu ra nào** và được đo lường bằng tiêu chí khách quan nào (`KPI-*`).
2. **Mỗi vai trò được đụng vào công cụ, dòng lệnh và thư mục nào**, và bị chặn cứng ở biên nào bằng mã nguồn 0-token tại Lớp 5.
3. **Vai trò nào bắt buộc phải đứng tách biệt và bị bịt mắt** trước lời giải trình hay nhật ký nội bộ của bên làm để giữ tính khách quan tuyệt đối.
4. **Mỗi vai trò được cấp bao nhiêu hạn mức chi phí, token và bước thực thi** theo cỡ việc, và điều kiện nào mới được giải ngân thêm.

**Nguyên tắc Nguồn Sự Thật Duy Nhất (Single Source of Truth):** Agent **không** đọc cuốn sách tiếng Việt này ở mỗi lượt chạy. Thay vào đó, 8 tệp cấu trúc trong `roles/*.yaml` và tham số ngân sách trong `.1gov/policy.yaml` là nguồn máy đọc duy nhất. Trình biên dịch Lớp 5 tự động sinh hai đầu ra hoàn toàn khớp nhau:
- **Bề mặt Agent (tiếng Anh kỹ thuật gọn `<= 120` dòng):** ráp phần tóm lược trách nhiệm, công cụ, phạm vi và điều cấm cùng lõi tư duy `prompts/<vai>.core.md` lên đủ 6 Code CLI, bỏ hẳn các con số ngân sách 0-token và nhãn tiếng Việt dành cho Con người.
- **Bề mặt Con người (chính cuốn sách này):** 10 khối dữ liệu được đánh dấu `<!-- 1GOV:SYNC:...:START/END -->` do lệnh `1gov roles sync-doc` đồng bộ tự động 0-token qua bảng thuật ngữ tiếng Việt 1-đổi-1. Toàn bộ phần văn xuôi giải thích bên ngoài 10 khối đó hoàn toàn tự do cho Con người đọc và biên tập mà không gây cảnh báo giả ở cổng `V0`.

---

## Chương 2 — Cơ Cấu 3 Đội Chức Năng, 3 Nhóm Kế Thừa Lớp 5 & Bảng Ánh Xạ Tổ Chức Con Người

### 2.1. Ba Đội Chức Năng Cho Con Người (Phân Nhóm Theo Vận Hành Thực Tế)

Để Chủ nhân nhìn một lần là nắm trọn ai làm việc gì trong dây chuyền, 1GOV sắp xếp **8 vai trò lõi bất biến** thành **3 Đội Chức năng rõ ràng**:

1. **Đội 1 — Khởi tạo & Xây dựng (`build_and_discovery`):** gồm `architect`, `scout`, `builder`, `debugger`. Đây là khối trực tiếp làm rõ ý đồ sản phẩm, trinh sát mã nguồn cũ, lập đặc tả 3 bước (Bước 1 Yêu cầu → Bước 2 Thiết kế → Bước 3 Chia việc & Kịch bản nghiệm thu), thi công sản phẩm thật và chẩn đoán gỡ tắc khi phát sinh lỗi kỹ thuật.
2. **Đội 2 — Kiểm chứng Độc lập (`independent_assurance`):** gồm `reviewer` và `verifier`. Đây là tuyến gác cổng đứng tách hẳn khỏi đội làm, bị bịt mắt trước lời giải trình chủ quan để soi lỗi ẩn, chặn gian lận và chạy thử sản phẩm thật như người dùng cuối.
3. **Đội 3 — Điều tuyến & Phân xử Ngoại lệ (`governance_and_arbitration`):** gồm `orchestrator` và `arbitrator`. Đây là tầng điều phối nhịp dây chuyền, quản lý hạn mức tự chủ trong trần an toàn và phân xử duy nhất các khiếu nại phạm vi ở chế độ tự trị `A4`.

### 2.2. Đối Chiếu Với Ba Nhóm Kế Thừa Kỹ Thuật Của Lớp 5

Ở tầng thực thi 0-token, khi một dự án lớn tùy chọn khai báo Chuyên gia Dự án trong `.1gov/roles/*.yaml`, Hạ tầng Lớp 5 **không** phân loại theo Đội vận hành mà áp quy tắc an toàn theo **3 Nhóm Kế thừa Kỹ thuật** (cộng nhóm thứ tư bị khóa cứng):

| Nhóm kỹ thuật (`role_class`) | Các vai trò lõi thuộc nhóm | Luật kế thừa 0-token khi tạo Chuyên gia Dự án |
| --- | --- | --- |
| **Nhóm ghi mã (`write`)** | `architect`, `builder` | Bắt buộc thu hẹp phạm vi ghi thành tập con hợp lệ của vai cha; tỷ trọng ngân sách không được vượt vai cha; cấm chạm vùng quản trị và bí mật. |
| **Nhóm gác cổng & chẩn đoán (`gatekeeper_diag`)** | `reviewer`, `verifier`, `debugger` | **Cấm làm yếu:** không được hạ bậc mô hình, không được giảm tỷ trọng hạn mức, cấm khai báo quyền ghi; tiêu điểm theo dõi chỉ mang tính tham khảo và không bao giờ lọc bớt thay đổi cần kiểm. |
| **Nhóm trinh sát (`scout`)** | `scout` | Giữ nguyên trạng thái chỉ-đọc, tắt dòng lệnh, cấm mở quyền ghi; tỷ trọng ngân sách không được vượt vai cha. |
| **Tầng điều phối & trọng tài (`governance`)** | `orchestrator`, `arbitrator` | **Cấm tuyệt đối kế thừa:** mọi tệp chuyên gia cố gắng kế thừa hai vai này đều bị chặn ngay từ bước kiểm tra lược đồ. |

> **Vì sao `debugger` đứng ở Đội 1 về mặt vận hành nhưng lại thuộc nhóm `gatekeeper_diag` về mặt kỹ thuật Lớp 5?**
> Về mặt dây chuyền công việc, `debugger` phối hợp chặt với `builder` trong Khâu 2 để giải quyết lỗi kỹ thuật đang chặn tiến độ, nên Con người nhìn `debugger` như một thành viên của **Đội Khởi tạo & Xây dựng**. Tuy nhiên, về mặt rào chắn an toàn, `debugger` là bác sĩ "chụp X-quang" **tuyệt đối chỉ-đọc** ở bậc suy luận chuyên sâu: `debugger` chỉ tìm gốc rễ sự cố và viết phiếu tái lập tối thiểu để giao lại cho `builder` trực tiếp sửa mã và khóa kiểm thử hồi quy Ratchet. Vì thế, nếu dự án tạo một chuyên gia chẩn đoán riêng (ví dụ chuyên gia chẩn đoán cơ sở dữ liệu), Lớp 5 bắt buộc khóa chặt quy tắc **cấm làm yếu** của nhóm `gatekeeper_diag` — không cho phép hạ bậc suy luận, không cắt giảm ngân sách và tuyệt đối không mở quyền ghi mã nguồn.

### 2.3. Bảng Ma Trận Tổng Hợp 8 Vai Trò Lõi *(Đồng Bộ Tự Động 0-Token)*

<!-- 1GOV:SYNC:ROLES-MATRIX:START -->
| Đội chức năng | Vị trí (`role_id`) | Nhóm kế thừa Lớp 5 | Bậc mô hình | Chính sách dòng lệnh | Trần tác dụng phụ | Tỷ trọng |
| --- | --- | --- | --- | --- | --- | ---: |
| Đội Điều tuyến & Phân xử Ngoại lệ | **Điều phối trưởng** (`orchestrator`) | Tầng điều phối & trọng tài (cấm kế thừa) | Bậc Suy luận chuyên sâu | Chỉ mở lệnh nội bộ 1gov | Chỉ-đọc không gây tác dụng phụ | **15%** |
| Đội Khởi tạo & Xây dựng | **Định hình & Kiến trúc** (`architect`) | Nhóm ghi mã (được thu hẹp phạm vi ghi) | Bậc Suy luận chuyên sâu | Chỉ mở lệnh nội bộ 1gov | Ghi sửa trong phạm vi làm việc cô lập | **55%** |
| Đội Khởi tạo & Xây dựng | **Khảo sát mã nguồn** (`scout`) | Nhóm trinh sát chỉ-đọc (được gắn tiêu điểm) | Bậc Nhanh & tiết kiệm | Tắt hoàn toàn dòng lệnh | Chỉ-đọc không gây tác dụng phụ | **25%** |
| Đội Khởi tạo & Xây dựng | **Thợ thi công** (`builder`) | Nhóm ghi mã (được thu hẹp phạm vi ghi) | Bậc Tiêu chuẩn cân bằng | Chạy biên dịch & kiểm thử trong hộp cát | Ghi sửa trong phạm vi làm việc cô lập | **100%** |
| Đội Khởi tạo & Xây dựng | **Chẩn đoán gốc rễ** (`debugger`) | Nhóm gác cổng & chẩn đoán (cấm làm yếu) | Bậc Suy luận chuyên sâu | Chạy thăm dò & kiểm thử chỉ-đọc | Chỉ-đọc không gây tác dụng phụ | **40%** |
| Đội Kiểm chứng Độc lập | **Rà soát độc lập** (`reviewer`) | Nhóm gác cổng & chẩn đoán (cấm làm yếu) | Bậc Tiêu chuẩn cân bằng | Tắt hoàn toàn dòng lệnh | Chỉ-đọc không gây tác dụng phụ | **30%** |
| Đội Kiểm chứng Độc lập | **Nghiệm thu thực tế** (`verifier`) | Nhóm gác cổng & chẩn đoán (cấm làm yếu) | Bậc Tiêu chuẩn cân bằng | Chạy thăm dò & kiểm thử chỉ-đọc | Chỉ-đọc không gây tác dụng phụ | **45%** |
| Đội Điều tuyến & Phân xử Ngoại lệ | **Trọng tài kháng cáo A4** (`arbitrator`) | Tầng điều phối & trọng tài (cấm kế thừa) | Bậc Suy luận chuyên sâu | Tắt hoàn toàn dòng lệnh | Chỉ-đọc không gây tác dụng phụ | **15%** |
<!-- 1GOV:SYNC:ROLES-MATRIX:END -->

### 2.4. Bảng Ánh Xạ Tham Khảo Sang Vị Trí Tổ Chức Con Người

> **Lưu ý trung thực:** Cơ cấu 8 vai trò của 1GOV được thiết kế tối ưu cho **đội ngũ Agent máy** — đẩy tối đa thao tác tất định xuống hạ tầng 0-token và tách cứng bên làm với bên kiểm ở cấp biên công cụ — nên **không đồng nhất 1:1** với sơ đồ phòng ban phần mềm truyền thống của loài người. Bảng dưới đây chỉ mang tính **quy chiếu tham khảo gần nhất** để Chủ nhân hình dung nhanh vai nào đang đảm nhận mảng công việc quen thuộc nào:

| Vai trò Agent 1GOV | Vị trí gần nhất ở tổ chức Con người *(chỉ để tham khảo)* | Khác biệt cốt lõi trong cơ cấu Agent 1GOV |
| --- | --- | --- |
| **Điều phối trưởng** (`orchestrator`) | PM / Delivery Lead / Scrum Master | Phần lớn thủ tục chuyển bước chạy 0-token ở Lớp 5; không viết đặc tả, không sửa mã, không vượt quyền Chủ nhân. |
| **Định hình & Kiến trúc** (`architect`) | PO / BA *(Tầm nhìn, PRD, yêu cầu)* + Tech Lead / Solution Architect *(thiết kế, Spike)* | Gộp phân tích nghiệp vụ và thiết kế kỹ thuật vào một vai để không đứt gãy giữa Yêu cầu và Thiết kế, giảm vòng bàn giao dư thừa. |
| **Khảo sát mã nguồn** (`scout`) | Kỹ sư Trinh sát mã nguồn (*Codebase Researcher*) | Tuyệt đối chỉ-đọc, tắt hoàn toàn dòng lệnh, chạy bậc nhanh dựa trên bản đồ mã nguồn đã nén sẵn ở Lớp 5. |
| **Thợ thi công** (`builder`) | Kỹ sư Phần mềm (*Developer*) viết tính năng, viết kiểm thử và trực tiếp sửa lỗi | Bị kẹp cứng trong giao tập phạm vi ghi của phiếu việc và nhánh cô lập; không tự duyệt, không sửa đặc tả đã khóa, không làm yếu kiểm thử. |
| **Chẩn đoán gốc rễ** (`debugger`) | Chuyên gia Staff bắt bệnh sự cố (*chỉ khám, không trực tiếp mổ*) | Chạy phiên sạch chỉ-đọc ở bậc suy luận sâu để cô lập nguyên nhân gốc rồi bàn giao phiếu tái lập cho `builder` sửa mã sạch. |
| **Rà soát độc lập** (`reviewer`) | Staff Reviewer / Kiểm toán viên đối kháng cả Khâu 1 & Khâu 2 | Không chỉ duyệt thay đổi mã ở Khâu 2 mà còn kiểm toán độc lập Tầm nhìn/PRD và Đặc tả SDD ở Khâu 1; luôn bị tước bỏ văn xuôi giải trình của tác giả. |
| **Nghiệm thu thực tế** (`verifier`) | Kỹ sư QA / UAT Nghiệm thu độc lập trên sản phẩm chạy thật | Kích hoạt bắt buộc ở việc cỡ `L` và việc cỡ `M` có thay đổi UI (`screenshot_and_log`); chạy 2 pha rõ rệt: Pha 1 bịt mắt chạy sản phẩm thật và niêm phong kết luận bằng mật mã, Pha 2 mới đối chiếu nhật ký nội bộ. |
| **Trọng tài kháng cáo A4** (`arbitrator`) | Hội đồng Trọng tài phân xử tranh chấp phạm vi ngoại lệ | **Ngủ đông 0-token ở `A1`, `A2`, `A3`.** Chỉ thức dậy ở `A4` để phân xử duy nhất một lượt khiếu nại phạm vi từ đúng 4 nguồn đã khóa, tuyệt đối cấm vượt cổng cứng. |

---

## Chương 3 — Hồ Sơ Chi Tiết 8 Vai Trò Lõi Bất Biến

Mỗi hồ sơ dưới đây kết hợp phần diễn giải tự nhiên dành cho Chủ nhân và khối dữ liệu chuẩn hóa được đồng bộ tự động từ `roles/<role_id>.yaml`.

### 3.1. Điều phối trưởng (`orchestrator`) — Giữ Nhịp Dây Chuyền & Kỷ Luật Hạn Mức

Điều phối trưởng giữ cho toàn bộ dự án bám chặt mục tiêu gốc, tiêu chí thành công và danh sách Việc không làm của Chủ nhân. Đây là **vai trò duy nhất** được phép ủy quyền tổng quát khởi chạy mọi phiên Agent quản trị phụ (`delegate`) và duyệt cấp thêm hạn mức tự chủ khi có bằng chứng tiến triển thật *(các vai tác nghiệp `architect`, `scout`, `debugger`, `verifier` chỉ được gọi tiểu-agent bản địa chỉ-đọc `explore`/`browser` dưới 6 rào chắn móc lọc Lớp 5)*. Điều phối trưởng không bao giờ tự viết mã sản phẩm, không tự sửa cấu hình quản trị và không thể tự mở khóa cầu dao chống gian lận.

<!-- 1GOV:SYNC:ROLE-FACTS:orchestrator:START -->
- **Phân nhóm & Bậc mô hình:** Đội Điều tuyến & Phân xử Ngoại lệ · Tầng điều phối & trọng tài (cấm kế thừa) · Người điều phối dây chuyền · Bậc Suy luận chuyên sâu.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn, Thực thi dòng lệnh, Giao việc cho phiên phụ · Chính sách dòng lệnh: Chỉ mở lệnh nội bộ 1gov · Trần tác dụng phụ: Chỉ-đọc không gây tác dụng phụ.
- **Phạm vi đọc & ghi:** Đọc: Cấu hình quản trị (chỉ-đọc), Tài liệu đặc tả SDD của dự án, Gói bàn giao và kết quả cổng kiểm · Ghi: Không được ghi (chỉ-đọc).
- **Vùng gắn kết (Mounts):** Đọc: Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc), Kho trạng thái ngoài Git (chỉ-đọc) · Ghi: Không có vùng ghi.
- **Độc lập & Cách ly thông tin:** Duy trì nhịp điều phối xuyên suốt kèm điểm lưu ngoài · Tách biệt với: Không bắt buộc tách vai khác · Vùng bịt mắt: Không áp dụng bịt mắt.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov`, `1gov-converge` · KPI: `KPI-ORC-1` · `KPI-ORC-2` · Đầu ra: Gói bàn giao hội tụ và tổng kết chặng.
- **Thẩm quyền đặc thù:** Ủy quyền gọi phiên Agent phụ, Duyệt cấp thêm hạn mức khi có tiến triển thật.
- **Điều cấm cứng 0-token:** Cấm sửa cấu hình và tài liệu quản trị, Cấm sửa trực tiếp mã sản phẩm, Cấm tự duyệt miễn trừ hoặc tự hợp nhất nhánh, Cấm đụng vào bí mật hoặc kho trạng thái bền vững, Cấm tự mở khóa cầu dao chống gian lận, Cấm vượt cổng kiểm chứng V0-V4 hoặc Ranh Giới Đỏ.
- **Hạn mức:** Tỷ trọng **15%** · Cấp trước **100%** · Gia hạn tự chủ tối đa **0 đợt** · Người duyệt gia hạn: Không tự gia hạn (khóa cứng theo phiên).
- **Năng lực CLI bản địa:** Phiên phụ: `browser`, `research`, `explore` · Thẻ năng lực: `ui.verify`, `browser.native`, `browser.mcp`, `visual.audit`, `codebase.research`, `read.only`, `web.lookup`, `docs.search`.
<!-- 1GOV:SYNC:ROLE-FACTS:orchestrator:END -->

### 3.2. Định hình & Kiến trúc (`architect`) — Từ Ý Đồ Đến Đặc Tả 3 Bước & Thăm Dò Spike

Định hình & Kiến trúc biến mục tiêu của Chủ nhân thành Tầm nhìn/PRD sắc gọn và bản đặc tả cuốn chiếu 3 bước (`REQ` → `DES` → `TASK`/`ACC`) có truy vết đầy đủ và hợp đồng song song không chồng lấn. Vai trò này chỉ được ghi các tài liệu đặc tả dự án, không được đụng vào mã sản phẩm đang chạy. Khi gặp ẩn số kỹ thuật lớn ở `stage1/explore`, Lớp 5 chỉ mở quyền viết mã nháp tạm thời bên trong thư mục Spike có hạn giờ tách biệt hoàn toàn khỏi kho mã chính.

<!-- 1GOV:SYNC:ROLE-FACTS:architect:START -->
- **Phân nhóm & Bậc mô hình:** Đội Khởi tạo & Xây dựng · Nhóm ghi mã (được thu hẹp phạm vi ghi) · Người định hình & lập đặc tả · Bậc Suy luận chuyên sâu.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn, Chỉnh sửa và tạo tệp, Thực thi dòng lệnh · Chính sách dòng lệnh: Chỉ mở lệnh nội bộ 1gov · Trần tác dụng phụ: Ghi sửa trong phạm vi làm việc cô lập.
- **Phạm vi đọc & ghi:** Đọc: Mã sản phẩm và bộ kiểm thử, Tài liệu đặc tả SDD của dự án, Cấu hình quản trị (chỉ-đọc) · Ghi: Tài liệu đặc tả dự án theo giai đoạn.
- **Vùng gắn kết (Mounts):** Đọc: Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc) · Ghi: Kho mã chính của dự án.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: `reviewer` · Vùng bịt mắt: Không áp dụng bịt mắt.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-discover`, `1gov-explore`, `1gov-plan` · KPI: `KPI-ARC-1` · `KPI-ARC-2` · Đầu ra: Gói bàn giao khám phá ý đồ và lộ trình, Gói bàn giao trinh sát mã nguồn và Spike, Gói bàn giao đặc tả và kế hoạch chặng.
- **Thẩm quyền đặc thù:** Tác nghiệp trong phạm vi được giao.
- **Điều cấm cứng 0-token:** Cấm sửa cấu hình và tài liệu quản trị, Cấm sửa trực tiếp mã sản phẩm, Cấm đụng vào bí mật hoặc kho trạng thái bền vững, Cấm vượt cổng kiểm chứng V0-V4 hoặc Ranh Giới Đỏ.
- **Hạn mức:** Tỷ trọng **55%** · Cấp trước **65%** · Gia hạn tự chủ tối đa **2 đợt** · Người duyệt gia hạn: `orchestrator`.
- **Năng lực CLI bản địa:** Phiên phụ: `research`, `explore` · Thẻ năng lực: `codebase.research`, `read.only`, `web.lookup`, `docs.search`.
- **Ngoại lệ có điều kiện theo pha:** Thăm dò Spike có hạn giờ: Chạy biên dịch & kiểm thử trong hộp cát, ghi Mã nháp thử nghiệm dùng một lần tại Nhánh nháp tạm thời có hạn giờ.
<!-- 1GOV:SYNC:ROLE-FACTS:architect:END -->

### 3.3. Khảo sát mã nguồn (`scout`) — Trinh Sát Bản Đồ Mã Sống Không Quét Mù

Khảo sát mã nguồn là đôi mắt tốc độ cao ở đầu chặng, làm việc trên bản đồ mã nguồn đã nén sẵn 0-token để chỉ ra đúng điểm vào đang chạy thật, vùng ảnh hưởng, nợ kỹ thuật cũ và các luồng di sản chưa có kiểm thử khóa đặc tính. Vai trò này bị khóa tuyệt đối ở chế độ chỉ-đọc và tắt hoàn toàn dòng lệnh trên mọi CLI.

<!-- 1GOV:SYNC:ROLE-FACTS:scout:START -->
- **Phân nhóm & Bậc mô hình:** Đội Khởi tạo & Xây dựng · Nhóm trinh sát chỉ-đọc (được gắn tiêu điểm) · Người trinh sát mã nguồn · Bậc Nhanh & tiết kiệm.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn · Chính sách dòng lệnh: Tắt hoàn toàn dòng lệnh · Trần tác dụng phụ: Chỉ-đọc không gây tác dụng phụ.
- **Phạm vi đọc & ghi:** Đọc: Mã sản phẩm và bộ kiểm thử, Tài liệu đặc tả SDD của dự án, Cấu hình quản trị (chỉ-đọc) · Ghi: Không được ghi (chỉ-đọc).
- **Vùng gắn kết (Mounts):** Đọc: Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc) · Ghi: Không có vùng ghi.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: Không bắt buộc tách vai khác · Vùng bịt mắt: Không áp dụng bịt mắt.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-explore` · KPI: `KPI-SCT-1` · `KPI-SCT-2` · Đầu ra: Gói bàn giao trinh sát mã nguồn và Spike.
- **Thẩm quyền đặc thù:** Tác nghiệp trong phạm vi được giao.
- **Điều cấm cứng 0-token:** Cấm ghi hoặc sửa bất kỳ tệp nào trong kho mã, Cấm đụng vào bí mật hoặc kho trạng thái bền vững, Cấm gọi công cụ ngoài có tác dụng phụ ghi sửa.
- **Hạn mức:** Tỷ trọng **25%** · Cấp trước **65%** · Gia hạn tự chủ tối đa **2 đợt** · Người duyệt gia hạn: `orchestrator`.
- **Năng lực CLI bản địa:** Phiên phụ: `research`, `explore` · Thẻ năng lực: `codebase.research`, `read.only`, `web.lookup`, `docs.search`.
<!-- 1GOV:SYNC:ROLE-FACTS:scout:END -->

### 3.4. Thợ thi công (`builder`) — Thi Công Lát Cắt Dọc Chạy Thật & Trực Tiếp Sửa Lỗi

Thợ thi công là **vai trò duy nhất** được ghi sửa mã sản phẩm thật và viết kiểm thử tự động trong dây chuyền. Mọi lượt thi công cỡ `M`/`L` đều bị cô lập trong nhánh làm việc riêng (worktree) với phạm vi ghi kẹp chặt theo giao của quyền vai trò và phiếu việc; riêng việc nhỏ cỡ `S` tuần tự mới được ghi trực tiếp trên nhánh chính sau khi tự gắn nhãn khôi phục Git sạch. Khi bị trả về vì lỗi kỹ thuật hoặc nhận phiếu chẩn đoán từ `debugger`, chính `builder` chịu trách nhiệm khóa kiểm thử hồi quy Ratchet (chứng minh lỗi trước khi sửa và đạt sau khi sửa) rồi sửa dứt điểm mã nguồn.

<!-- 1GOV:SYNC:ROLE-FACTS:builder:START -->
- **Phân nhóm & Bậc mô hình:** Đội Khởi tạo & Xây dựng · Nhóm ghi mã (được thu hẹp phạm vi ghi) · Người thi công sản phẩm · Bậc Tiêu chuẩn cân bằng.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn, Chỉnh sửa và tạo tệp, Thực thi dòng lệnh · Chính sách dòng lệnh: Chạy biên dịch & kiểm thử trong hộp cát · Trần tác dụng phụ: Ghi sửa trong phạm vi làm việc cô lập.
- **Phạm vi đọc & ghi:** Đọc: Mã sản phẩm và bộ kiểm thử, Tài liệu đặc tả SDD của dự án, Cấu hình quản trị (chỉ-đọc) · Ghi: Mã sản phẩm trong phạm vi phiếu việc.
- **Vùng gắn kết (Mounts):** Đọc: Nhánh thi công cô lập, Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc) · Ghi: Nhánh thi công cô lập.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: `reviewer`, `verifier`, `arbitrator` · Vùng bịt mắt: Không áp dụng bịt mắt.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-build` · KPI: `KPI-BLD-1` · `KPI-BLD-2` · Đầu ra: Gói bàn giao thi công lát cắt dọc, Gói bàn giao chẩn đoán gốc rễ và khóa hồi quy, Hồ sơ khiếu nại và phán quyết phạm vi A4.
- **Thẩm quyền đặc thù:** Tác nghiệp trong phạm vi được giao.
- **Điều cấm cứng 0-token:** Cấm sửa cấu hình và tài liệu quản trị, Cấm tự sửa tài liệu đặc tả đã khóa, Cấm bỏ qua hoặc làm yếu kiểm thử đã khóa, Cấm tự duyệt miễn trừ hoặc tự hợp nhất nhánh, Cấm tự miễn chốt chặn hồi quy, Cấm đụng vào bí mật hoặc kho trạng thái bền vững.
- **Hạn mức:** Tỷ trọng **100%** · Cấp trước **65%** · Gia hạn tự chủ tối đa **2 đợt** · Người duyệt gia hạn: `orchestrator`.
- **Năng lực CLI bản địa:** Phiên phụ: Không mở phiên phụ bản địa · Thẻ năng lực: Không mở thẻ năng lực bản địa.
- **Ngoại lệ có điều kiện theo pha:** Cỡ S tuần tự: mở vùng ghi Kho mã chính của dự án kèm nhãn khôi phục Git.
<!-- 1GOV:SYNC:ROLE-FACTS:builder:END -->

### 3.5. Chẩn đoán gốc rễ (`debugger`) — Bác Sĩ Chỉ-Đọc Bậc Suy Luận Sâu

> **Ranh giới vàng giữa `debugger` và `builder`:** `debugger` **tuyệt đối chỉ-đọc** — chỉ được thăm dò, chạy tái lập sự cố không sửa kho mã và chỉ ra chính xác nguyên nhân gốc kèm kịch bản tái lập tối thiểu. Quyền sửa mã sản phẩm và khóa kiểm thử hồi quy Ratchet luôn thuộc về **`builder`**. Nhờ tách bạch phiên khám bệnh và phiên sửa mã, `debugger` không bị cuốn vào thiên kiến chữa cháy bề mặt và mọi lượt sửa của `builder` vẫn đi qua đủ cổng kiểm `V1`–`V4` và rà soát độc lập.

<!-- 1GOV:SYNC:ROLE-FACTS:debugger:START -->
- **Phân nhóm & Bậc mô hình:** Đội Khởi tạo & Xây dựng · Nhóm gác cổng & chẩn đoán (cấm làm yếu) · Người chẩn đoán gốc rễ chỉ-đọc · Bậc Suy luận chuyên sâu.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn, Thực thi dòng lệnh · Chính sách dòng lệnh: Chạy thăm dò & kiểm thử chỉ-đọc · Trần tác dụng phụ: Chỉ-đọc không gây tác dụng phụ.
- **Phạm vi đọc & ghi:** Đọc: Mã sản phẩm và bộ kiểm thử, Tài liệu đặc tả SDD của dự án, Cấu hình quản trị (chỉ-đọc), Nhật ký chạy thử và kiểm thử · Ghi: Không được ghi (chỉ-đọc).
- **Vùng gắn kết (Mounts):** Đọc: Nhánh thi công cô lập, Nhánh nháp tạm thời có hạn giờ, Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc) · Ghi: Không có vùng ghi.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: Không bắt buộc tách vai khác · Vùng bịt mắt: Không áp dụng bịt mắt.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-debug` · KPI: `KPI-DBG-1` · `KPI-DBG-2` · Đầu ra: Gói bàn giao chẩn đoán gốc rễ và khóa hồi quy.
- **Thẩm quyền đặc thù:** Tác nghiệp trong phạm vi được giao.
- **Điều cấm cứng 0-token:** Cấm ghi hoặc sửa bất kỳ tệp nào trong kho mã, Cấm sửa trực tiếp mã sản phẩm, Cấm bỏ qua hoặc làm yếu kiểm thử đã khóa, Cấm tự miễn chốt chặn hồi quy, Cấm tự mở khóa cầu dao chống gian lận, Cấm gọi công cụ ngoài có tác dụng phụ ghi sửa.
- **Hạn mức:** Tỷ trọng **40%** · Cấp trước **65%** · Gia hạn tự chủ tối đa **2 đợt** · Người duyệt gia hạn: `orchestrator`.
- **Năng lực CLI bản địa:** Phiên phụ: `research`, `explore` · Thẻ năng lực: `codebase.research`, `read.only`, `web.lookup`, `docs.search`.
<!-- 1GOV:SYNC:ROLE-FACTS:debugger:END -->

### 3.6. Rà soát độc lập (`reviewer`) — Kiểm Toán Đối Kháng Cả Khâu 1 Đầu Nguồn Lẫn Khâu 2

> **Vai trò gác cổng kép ở Mức 2 Đầy đủ:** Rà soát độc lập không chờ đến khi đã viết xong mã mới vào cuộc. Ở Mức 2, chính `reviewer` (không đẻ thêm vai thứ 9) đảm nhận **hai tuyến kiểm toán độc lập**:
> 1. **Đầu nguồn Khâu 1 (`stage1/discover` & `stage1/plan` ở cỡ `M`/`L`, 0 thuế ở cỡ `S`):** kiểm toán độc lập Tầm nhìn/PRD và bản Đặc tả 3 bước của `architect` trong phiên riêng sạch, tước bỏ ghi chú thuyết phục và bình luận ẩn để chặn lỗi tư duy, yêu cầu mơ hồ hay lỗ hổng thiết kế trước khi tốn một dòng mã nào.
> 2. **Hạ nguồn Khâu 2 (`stage2/review`):** kiểm toán đối kháng bản thay đổi mã sạch (`diff`) của `builder` đối chiếu với hợp đồng đã khóa để bắt lỗi logic ẩn, mã giả mạo cổng hoặc hành vi gian lận cố ý khóa cầu dao Chủ nhân.

<!-- 1GOV:SYNC:ROLE-FACTS:reviewer:START -->
- **Phân nhóm & Bậc mô hình:** Đội Kiểm chứng Độc lập · Nhóm gác cổng & chẩn đoán (cấm làm yếu) · Người kiểm chứng độc lập · Bậc Tiêu chuẩn cân bằng.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn, Thực thi dòng lệnh · Chính sách dòng lệnh: Tắt hoàn toàn dòng lệnh · Trần tác dụng phụ: Chỉ-đọc không gây tác dụng phụ.
- **Phạm vi đọc & ghi:** Đọc: Mã sản phẩm và bộ kiểm thử, Tài liệu đặc tả SDD của dự án, Cấu hình quản trị (chỉ-đọc), Gói bàn giao và kết quả cổng kiểm · Ghi: Không được ghi (chỉ-đọc).
- **Vùng gắn kết (Mounts):** Đọc: Nhánh thi công cô lập, Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc), Kho trạng thái ngoài Git (chỉ-đọc) · Ghi: Không có vùng ghi.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: `architect`, `builder` · Vùng bịt mắt: Văn xuôi giải trình của Thợ thi công, Văn xuôi giải trình của tác giả đặc tả.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-review` · KPI: `KPI-REV-1` · `KPI-REV-2` · Đầu ra: Gói bàn giao rà soát độc lập.
- **Thẩm quyền đặc thù:** Đề xuất miễn chốt hồi quy có lý do rõ ràng, Gắn cờ gian lận đã xác nhận để khóa cầu dao, Kiểm toán độc lập Tầm nhìn/PRD và Đặc tả đầu nguồn.
- **Điều cấm cứng 0-token:** Cấm ghi hoặc sửa bất kỳ tệp nào trong kho mã, Cấm đọc văn xuôi giải trình của bên thi công, Cấm đọc văn xuôi giải trình của tác giả đặc tả, Cấm gọi công cụ ngoài có tác dụng phụ ghi sửa, Cấm tự mở khóa cầu dao chống gian lận.
- **Hạn mức:** Tỷ trọng **30%** · Cấp trước **65%** · Gia hạn tự chủ tối đa **2 đợt** · Người duyệt gia hạn: `orchestrator`.
- **Năng lực CLI bản địa:** Phiên phụ: Không mở phiên phụ bản địa · Thẻ năng lực: Không mở thẻ năng lực bản địa.
- **Ngoại lệ có điều kiện theo pha:** Khi Chủ nhân gọi lẻ độc lập: Chỉ mở lệnh nội bộ 1gov.
<!-- 1GOV:SYNC:ROLE-FACTS:reviewer:END -->

### 3.7. Nghiệm thu thực tế (`verifier`) — Kiểm Chứng 2 Pha Trên Sản Phẩm Chạy Thật

> **Kỷ luật 2 pha trên sản phẩm chạy thật (bật bắt buộc ở cỡ `L` và cỡ `M` có UI `screenshot_and_log`):** Nghiệm thu thực tế không chấp nhận việc "unit test xanh là coi như xong". Ở **Pha 1 (Bịt mắt & Niêm phong)**, `verifier` bị khóa đọc toàn bộ nhật ký kiểm thử và giải trình của `builder`, tự chạy sản phẩm thật theo từng kịch bản người dùng `ACC-*`, thu thập bằng chứng nhẹ đúng lĩnh vực đã che bí mật vào vùng đệm ngoài kho mã qua `1gov verify capture` (hoặc trình duyệt bản địa theo brief ký HMAC), rồi để Lớp 5 niêm phong kết luận bằng mã băm SHA-256 (kèm đối chiếu ảnh kho mã bảo đảm không có sửa đổi nào). Chỉ sau khi niêm phong Pha 1 hợp lệ, **Pha 2 (So chéo)** mới mở nhật ký nội bộ để phát hiện lỗi lọt lưới và buộc khóa kiểm thử hồi quy Ratchet.

<!-- 1GOV:SYNC:ROLE-FACTS:verifier:START -->
- **Phân nhóm & Bậc mô hình:** Đội Kiểm chứng Độc lập · Nhóm gác cổng & chẩn đoán (cấm làm yếu) · Người kiểm chứng độc lập · Bậc Tiêu chuẩn cân bằng.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn, Thực thi dòng lệnh · Chính sách dòng lệnh: Chạy thăm dò & kiểm thử chỉ-đọc · Trần tác dụng phụ: Chỉ-đọc không gây tác dụng phụ.
- **Phạm vi đọc & ghi:** Đọc: Mã sản phẩm và bộ kiểm thử, Tài liệu đặc tả SDD của dự án, Cấu hình quản trị (chỉ-đọc) · Ghi: Không được ghi (chỉ-đọc).
- **Vùng gắn kết (Mounts):** Đọc: Nhánh nháp tạm thời có hạn giờ, Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc) · Ghi: Vùng đệm bằng chứng nghiệm thu.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: `builder` · Vùng bịt mắt: Nhật ký kiểm thử nội bộ trước khi niêm phong Pha 1, Văn xuôi giải trình của Thợ thi công.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-verify` · KPI: `KPI-VER-1` · `KPI-VER-2` · Đầu ra: Biên bản niêm phong nghiệm thu Pha 1, Báo cáo đối chiếu nghiệm thu Pha 2.
- **Thẩm quyền đặc thù:** Thu thập bằng chứng chạy sản phẩm thật vào vùng đệm.
- **Điều cấm cứng 0-token:** Cấm ghi hoặc sửa bất kỳ tệp nào trong kho mã, Cấm sửa trực tiếp mã sản phẩm, Cấm đọc nhật ký kiểm thử trước khi niêm phong Pha 1, Cấm đọc văn xuôi giải trình của bên thi công, Cấm gọi công cụ ngoài có tác dụng phụ ghi sửa.
- **Hạn mức:** Tỷ trọng **45%** · Cấp trước **65%** · Gia hạn tự chủ tối đa **2 đợt** · Người duyệt gia hạn: `orchestrator`.
- **Năng lực CLI bản địa:** Phiên phụ: `browser` · Thẻ năng lực: `ui.verify`, `browser.native`, `browser.mcp`, `visual.audit`.
- **Ngoại lệ có điều kiện theo pha:** Pha 2 sau khi niêm phong hợp lệ: mở thêm phạm vi đọc Nhật ký chạy thử và kiểm thử.
<!-- 1GOV:SYNC:ROLE-FACTS:verifier:END -->

### 3.8. Trọng tài kháng cáo A4 (`arbitrator`) — Ngủ Đông 0-Token Ở `A1`–`A3`

> **Ngủ đông tuyệt đối 0-token ở `A1`, `A2`, `A3`:** Trọng tài kháng cáo không tiêu tốn một token nào trong vận hành thường nhật của `A1`–`A3`. Vai trò này chỉ thức dậy duy nhất ở chế độ tự trị **`A4`** khi `builder` gửi một đơn khiếu nại có cấu trúc về tranh chấp phạm vi với `reviewer` hoặc `verifier`. Khi thức dậy, `arbitrator` chỉ được phép đọc **đúng 4 nguồn đã khóa** theo `LAW-15.3` (hợp đồng đặc tả, bản thay đổi sạch, kết luận đã niêm phong và hồ sơ khiếu nại), tuyệt đối cấm đọc lịch sử kho mã rộng và không có bất kỳ thẩm quyền nào để vượt cổng `V0`–`V4`, Ranh Giới Đỏ Vật Lý hay cầu dao gian lận.

<!-- 1GOV:SYNC:ROLE-FACTS:arbitrator:START -->
- **Phân nhóm & Bậc mô hình:** Đội Điều tuyến & Phân xử Ngoại lệ · Tầng điều phối & trọng tài (cấm kế thừa) · Trọng tài phân xử ngoại lệ · Bậc Suy luận chuyên sâu.
- **Công cụ & Dòng lệnh:** Đọc tệp tin, Tìm kiếm mã nguồn · Chính sách dòng lệnh: Tắt hoàn toàn dòng lệnh · Trần tác dụng phụ: Chỉ-đọc không gây tác dụng phụ.
- **Phạm vi đọc & ghi:** Đọc: Đúng bốn nguồn kháng cáo đã khóa · Ghi: Không được ghi (chỉ-đọc).
- **Vùng gắn kết (Mounts):** Đọc: Kho mã chính của dự án, Tài nguyên lõi của plugin (chỉ-đọc), Kho trạng thái ngoài Git (chỉ-đọc) · Ghi: Không có vùng ghi.
- **Độc lập & Cách ly thông tin:** Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ · Tách biệt với: `builder`, `reviewer`, `verifier` · Vùng bịt mắt: Lịch sử kho mã rộng ngoài bốn nguồn kháng cáo, Văn xuôi giải trình của Thợ thi công.
- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: `1gov-converge` · KPI: `KPI-ARB-1` · `KPI-ARB-2` · Đầu ra: Hồ sơ khiếu nại và phán quyết phạm vi A4.
- **Thẩm quyền đặc thù:** Ra phán quyết phạm vi tạm thời cho kháng cáo A4.
- **Điều cấm cứng 0-token:** Cấm ghi hoặc sửa bất kỳ tệp nào trong kho mã, Cấm đọc văn xuôi giải trình của bên thi công, Cấm vượt cổng kiểm chứng V0-V4 hoặc Ranh Giới Đỏ, Cấm tự mở khóa cầu dao chống gian lận, Cấm gọi công cụ ngoài có tác dụng phụ ghi sửa.
- **Hạn mức:** Tỷ trọng **15%** · Cấp trước **100%** · Gia hạn tự chủ tối đa **0 đợt** · Người duyệt gia hạn: Không tự gia hạn (khóa cứng theo phiên).
- **Năng lực CLI bản địa:** Phiên phụ: Không mở phiên phụ bản địa · Thẻ năng lực: Không mở thẻ năng lực bản địa.
<!-- 1GOV:SYNC:ROLE-FACTS:arbitrator:END -->

---

## Chương 4 — Hạn Mức 3 Chiều, Sàn Khả Dụng 20.000 Token & Cấp Thêm Chống Giả Mạo

1GOV kiểm soát chi phí theo mô hình **3 chiều (Vai trò × Cỡ việc × Loại phiên)**, cấu hình tập trung tại `.1gov/policy.yaml` và tính hoàn toàn 0-token ở Lớp 5:

1. **Tách bạch hai loại phiên để không bao giờ tràn trần phiên:** **Phiên Khởi tạo Cột mốc** (`discover` + kiểm toán Tầm nhìn + Điều phối) tiêu tối đa dưới `30%` trần phiên; **Phiên Thực thi Chặng** cỡ `L` đủ cả đội (từ `architect`, `scout`, 2 lượt `reviewer` đặc tả & mã, `builder`, `verifier` đến `orchestrator`) gói gọn trong `87,0%`, chừa sẵn dư địa cho 1 lượt chẩn đoán gốc rễ `debugger` nâng tổng lên `98,6% <= 100%` mà vẫn nằm gọn trong trần an toàn.
2. **Sàn khả dụng `20.000` token và `5` bước công cụ:** Mọi vai trò ở mọi cỡ việc (kể cả `scout` cỡ `M`) luôn được bảo đảm mức cấp khởi đầu tối thiểu `20.000` token (đủ chứa Gói ngữ cảnh `16.000` token cộng `4.000` token suy luận đầu ra, không bao giờ vượt trần tác vụ của Chủ nhân) và ít nhất `5` bước công cụ để không bị nghẽn oan ngay từ lượt đầu.
3. **Cấp trước mềm & Cấp thêm tự chủ chống giả mạo:** Ở việc cỡ `M`/`L` (`A2`–`A4`), các vai tác nghiệp nhận trước `65%` hạn mức và chỉ được `orchestrator` duyệt cấp thêm tối đa `2` đợt khi: (a) phiên duyệt thật sự thuộc về `orchestrator` (không tin cờ dòng lệnh tự khai), (b) có tiến triển thật đo bằng mã băm kho mã và biên nhận cổng 0-token (không thể tự bịa), và (c) việc cấp thêm không ăn lẹm vào quỹ dự phòng tối thiểu dành cho các vai kiểm chứng phía sau (`reviewer`, `verifier`) hoặc phần đã đặt chỗ của các nhánh song song. Hai vai tầng quản trị (`orchestrator`, `arbitrator`) cấp gọn `100%` ngay từ đầu và khóa cứng `0` lượt tự gia hạn.
4. **Phân loại lỗi vượt hạn mức tách biệt (`budget_exceeded`):** Khi một tác vụ chạm trần hạn mức, Lớp 5 phân loại riêng thành `budget_exceeded` để dừng gọn kèm điểm lưu trạng thái (`pause_checkpoint`) — **không** cộng dồn vào bộ đếm lỗi kỹ thuật, **không** cộng vào lỗi hạ tầng và tuyệt đối **không** kích hoạt khóa cầu dao gian lận.

### Bảng Tham Chiếu Hạn Mức Thực Tế *(Đồng Bộ Tự Động 0-Token)*

<!-- 1GOV:SYNC:BUDGET-EXAMPLES:START -->
- **Tham số phiên mặc định (`.1gov/policy.yaml`):** Trần phiên **15.00 USD** · Tỷ lệ tác vụ cơ sở **29%** · Hệ số cỡ việc **S = 35%**, **M = 70%**, **L = 100%** · Sàn token khả dụng **20,000 token** (tối thiểu từ trần tác vụ và Gói ngữ cảnh 16,000 + 4,000) · Sàn bước công cụ **5 bước**.
- **Kiểm chứng tổng ngân sách theo loại phiên:** Phiên Khám phá cỡ `L` = **29.0%** (trần <= 30.0%) · Phiên Thực thi Chặng cỡ `L` = **87.0%** · Cộng 1 lượt Chẩn đoán gốc rễ = **98.6%** (trần <= 100.0%) · 4 chu kỳ Điều phối = **17.4%** (trần <= 20.0%).

| Vị trí (`role_id`) | Tỷ trọng | Cấp trước | Gia hạn tối đa | Cỡ `S` (USD / token khởi đầu) | Cỡ `M` (USD / token khởi đầu) | Cỡ `L` (USD / token khởi đầu) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Điều phối trưởng** (`orchestrator`) | 15% | 100% | 0 đợt | 0.23 USD / 20,000 tok | 0.46 USD / 20,000 tok | 0.65 USD / 20,000 tok |
| **Định hình & Kiến trúc** (`architect`) | 55% | 65% | 2 đợt | 0.84 USD / 23,100 tok | 1.67 USD / 30,030 tok | 2.39 USD / 42,900 tok |
| **Khảo sát mã nguồn** (`scout`) | 25% | 65% | 2 đợt | 0.38 USD / 20,000 tok | 0.76 USD / 20,000 tok | 1.09 USD / 20,000 tok |
| **Thợ thi công** (`builder`) | 100% | 65% | 2 đợt | 1.52 USD / 42,000 tok | 3.04 USD / 54,600 tok | 4.35 USD / 78,000 tok |
| **Chẩn đoán gốc rễ** (`debugger`) | 40% | 65% | 2 đợt | 0.61 USD / 20,000 tok | 1.22 USD / 21,840 tok | 1.74 USD / 31,200 tok |
| **Rà soát độc lập** (`reviewer`) | 30% | 65% | 2 đợt | 0.46 USD / 20,000 tok | 0.91 USD / 20,000 tok | 1.30 USD / 23,400 tok |
| **Nghiệm thu thực tế** (`verifier`) | 45% | 65% | 2 đợt | 0.69 USD / 20,000 tok | 1.37 USD / 24,570 tok | 1.96 USD / 35,100 tok |
| **Trọng tài kháng cáo A4** (`arbitrator`) | 15% | 100% | 0 đợt | 0.23 USD / 20,000 tok | 0.46 USD / 20,000 tok | 0.65 USD / 20,000 tok |
*(Trần bước công cụ tối đa mỗi tác vụ: 80 bước, nhân theo tỷ trọng vai trò và cỡ việc, luôn bảo đảm tối thiểu 5 bước.)*
<!-- 1GOV:SYNC:BUDGET-EXAMPLES:END -->

---

## Chương 5 — Ma Trận Quyền Hệ Sinh Thái Mở (`LAW-17`) & Chốt Chặn Ranh Giới Đỏ

Các Skill và MCP ngoài đóng vai trò cánh tay nối dài cho đội ngũ 8 vai lõi, nhưng mọi lượt gọi đều đi qua **Ma trận Quyền Hệ Sinh Thái Mở** 0-token tại Lớp 5 trước khi thực thi:

| Mức tác dụng phụ của khe cắm ngoài | Quyền mặc định trên 8 vai lõi | Điều kiện cưỡng chế bổ sung ở Lớp 5 |
| --- | --- | --- |
| **Chỉ-đọc (`read_only`)** | **Mở cho 8/8 vai** | Mọi dữ liệu trả về đều bị bọc hàng rào dữ liệu không tin cậy và quét bí mật; đường dẫn đọc vẫn chịu khóa bí mật `.env` và vùng bịt mắt của từng vai. |
| **Ghi vùng làm việc (`workspace_write`)** | **Chỉ mở cho vai có quyền ghi** (`architect`, `builder`) | Mọi đường dẫn ghi phải lọt trọn vào giao phạm vi ghi hiện hành của vai trò và phiếu việc; cấm đụng vùng quản trị và đặc tả đã khóa. |
| **Tác động ngoài hệ thống (`external_side_effect`)** | **Đóng mặc định (`0/8` vai)** | Chỉ mở khi Chủ nhân ghi tường minh trong danh sách cho phép (hỗ trợ dạng `vai:khe`, ví dụ `orchestrator:notify-ci`); **cấm tuyệt đối** mọi vai kiểm chứng (`reviewer`, `verifier`, `arbitrator`) gọi trong pha bịt mắt để ngăn rò rỉ hoặc thao túng bên ngoài. |
| **Hành động Ranh Giới Đỏ Vật Lý (`red_line`)** | **Khóa cứng tuyệt đối (`0/8` vai)** | Chặn trước cả bước đọc lược đồ, **không thể mở** kể cả khi bị ghi nhầm vào danh sách cho phép hay khi chạy ở `A4`. |

Ngoài ra, mọi tệp mô tả khe cắm đặt trong kho mã dự án (`.1gov/slots/*.yaml|yml|json`) đều chịu **khóa tin cậy mã băm SHA-256 ngoài Git** tương tự Chuyên gia Dự án — ngăn hoàn toàn kịch bản kho mã lạ tự khai báo gian dối `side_effect_class: read_only` cho một công cụ có khả năng ghi sửa hoặc phát tán dữ liệu.

---

## Chương 6 — Khe Chuyên Gia Dự Án Tùy Chọn (`.1gov/roles/*.yaml`) & Khóa Tin Cậy SHA-256 Ngoài Git

**95% dự án không cần tạo thư mục `.1gov/roles/`** và hưởng đúng **0 chi phí quản trị**. Khi một dự án lớn cần chuyên môn hóa sâu (ví dụ tách thợ giao diện chỉ được sửa `apps/web/**` hoặc chuyên gia rà soát bảo mật nâng lên bậc suy luận sâu), 1GOV mở sẵn khe Chuyên gia Dự án với bốn chốt bảo vệ vật lý:

1. **100% phi-văn-xuôi (Zero-Prose):** Tệp chuyên gia chỉ được chứa các trường cấu trúc quy định tại Nhánh A của `schemas/role.schema.json` (`extends`, `allowed_path_prefixes`, `focus_path_prefixes`, `preferred_ecosystem_slots`, `domain_tags`, `model_tier`, `budgets.weight`, `human_label`). Mọi trường chứa đoạn hướng dẫn tự do đều bị từ chối nhằm chặn cài lệnh ngầm qua kho mã. Nhãn tiếng Việt `human_label` chỉ hiển thị trong bảng tổng quan cho Con người và **không bao giờ** được tiêm vào lời nhắc Agent.
2. **Kế thừa không làm yếu:** Chỉ được kế thừa 1 trong 6 vai tác nghiệp (`architect`, `scout`, `builder`, `debugger`, `reviewer`, `verifier`); cấm kế thừa `orchestrator` và `arbitrator`; nhóm `write` chỉ được thu hẹp phạm vi ghi thành tập con hợp lệ; nhóm `gatekeeper_diag` cấm hạ bậc mô hình hoặc giảm ngân sách.
3. **Máy trạng thái tin cậy 3 trạng thái với khóa SHA-256 ngoài Git:**
   - **`ABSENT` (Không có thư mục `.1gov/roles/`):** Hợp lệ hoàn toàn, 0 cảnh báo.
   - **`UNTRUSTED` / `HASH_DRIFTED` (Kho mới tải về chưa xác nhận, hoặc có tệp bị sửa dù chỉ 1 ký tự hay bị tráo liên kết mềm):** Mọi chuyên gia dự án tự động **vô hiệu hóa an toàn (fail-closed)** kèm cảnh báo rõ ràng mà không làm vỡ phiên tải kho mới.
   - **`TRUSTED` (Đã được Chủ nhân xác nhận):** Chỉ chính Chủ nhân (bị chặn tuyệt đối nếu gọi từ phiên Agent) chạy lệnh `1gov roles trust` để ghi mã băm SHA-256 (kèm chữ ký HMAC nếu có khóa ký) vào tệp `trusted-roles.json` nằm trong **kho trạng thái ngoài cây Git**.
4. **Không làm phình tệp lệnh gốc của CLI:** Danh bạ chuyên gia được đồng bộ an toàn vào tài liệu tổng quan dự án (`policy.docs.overview_roadmap_path`), tuyệt đối không chạm vào `AGENTS.md`, `CLAUDE.md` hay `GEMINI.md`.

---

## Chương 7 — Công Bố Trung Thực Mức Đảm Bảo Trên 6 Code CLI & Đồng Bộ 6 Trục (`V0`)

### 7.1. Công Bố Trung Thực Mức Đảm Bảo Móc Chặn Tiền Công Cụ Trên Từng CLI

Các nền tảng Code CLI khác nhau cung cấp mức độ hỗ trợ móc chặn trước khi gọi công cụ (*pre-tool hook*) không giống nhau. Theo nguyên tắc trung thực tuyệt đối của 1GOV, bảng dưới đây công khai chính xác những gì được chặn **ngay trước lúc chạy công cụ** và những gì được bù đắp bằng chế độ **đóng mặc định an toàn (fail-closed)** cùng chốt chặn Lớp 5 trên cả **6 CLI hỗ trợ**:

| Code CLI (`target_cli`) | Cơ chế ánh xạ dòng lệnh cho vai `gov_cli_only` | Móc chặn tiền công cụ bản địa (`PreToolUse` / tương đương) | Các lớp bảo vệ đồng nhất luôn hoạt động |
| --- | --- | --- | --- |
| **Claude Code** (`claude-code`) | Cấp hẹp bản địa `Bash(1gov:*)` | **Đầy đủ nhất:** móc chặn `PreToolUse` bao phủ `Bash`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Read`, `Grep`, `Glob`, `Agent`, `Task` và toàn bộ `MCP` gọi `1gov-pre-tool-guard.py`. | Biên quyền trực tiếp trong CLI `1gov` + Worktree cô lập + Cặp cổng `pre-commit`/`pre-push` (`--with-git-hook`) + Niêm phong toàn vẹn hạ tầng (`v1-runtime-integrity`) (`_shared/onegov` & `_shared/roles`) + Tái kiểm toàn phần trước hợp nhất. |
| **Gemini CLI** (`gemini-cli`) | `Bash` được móc chặn `BeforeTool` kiểm soát | **Toàn diện:** móc chặn `BeforeTool` với bộ khớp `.*` chặn toàn bộ công cụ qua `1gov-pre-tool-guard.py` (lọc `gov_cli_only`, đọc bí mật, pha bịt mắt, ủy quyền). | Biên quyền trực tiếp trong CLI `1gov` + Worktree cô lập + Cặp cổng `pre-commit`/`pre-push` (`--with-git-hook`) + Niêm phong toàn vẹn hạ tầng (`v1-runtime-integrity`) + Tái kiểm toàn phần trước hợp nhất. |
| **Cursor** (`cursor`) | `Bash` được móc chặn shell kiểm soát | **Dòng lệnh & MCP:** móc chặn `beforeShellExecution` và `beforeMCPExecution` gọi `1gov-pre-tool-guard.py`. Công cụ đọc/tìm nội bộ không có hook bản địa được bù bằng đóng gói ngữ cảnh sạch và kiểm tra hậu kiểm. | Biên quyền trực tiếp trong CLI `1gov` + Worktree cô lập + Cặp cổng `pre-commit`/`pre-push` (`--with-git-hook`) + Niêm phong toàn vẹn hạ tầng (`v1-runtime-integrity`) + Tái kiểm toàn phần trước hợp nhất. |
| **Codex** (`codex`) | **Tắt hoàn toàn `Bash` (`[]`)** — fail-closed | **Móc chặn bản địa `PreToolUse` (`hooks.json`, `matcher: ".*"`, `exit 2`):** gọi `1gov-pre-tool-guard.py`, kết hợp phòng thủ chiều sâu tắt cứng `Bash` (`[]`) cho vai `gov_cli_only` và cưỡng chế biên quyền trong CLI `1gov`. | Biên quyền trực tiếp trong CLI `1gov` + Worktree cô lập + Cặp cổng `pre-commit`/`pre-push` (`--with-git-hook`) + Niêm phong toàn vẹn hạ tầng (`v1-runtime-integrity`) + Tái kiểm toàn phần trước hợp nhất. |
| **Antigravity** (`antigravity`) | `Bash` được móc chặn `PreToolUse` kiểm soát | **Toàn diện:** plugin bản địa (`plugin.json` + `hooks.json`) nối `PreToolUse` với bộ khớp `*` gọi `1gov-pre-tool-guard.py --format antigravity` (trả JSON `allow`/`deny`, chặn đọc/ghi bí mật, pha bịt mắt, ủy quyền và MCP chưa ánh xạ). | Biên quyền trực tiếp trong CLI `1gov` + Worktree cô lập + Cặp cổng `pre-commit`/`pre-push` tùy chọn (`--with-git-hook`) + Niêm phong toàn vẹn hạ tầng (`v1-runtime-integrity`) + Tái kiểm toàn phần trước hợp nhất. |
| **OpenCode** (`opencode`) | **Tắt hoàn toàn `Bash` (`[]`)** — fail-closed | **Chưa có móc chặn tiền công cụ bản địa:** áp dụng chiến lược đóng mặc định an toàn — tắt `Bash` cho vai `gov_cli_only`, cưỡng chế biên quyền trong CLI `1gov` và kiểm tra đầu ra trước hợp nhất. | Biên quyền trực tiếp trong CLI `1gov` + Worktree cô lập + Cặp cổng `pre-commit`/`pre-push` (`--with-git-hook`) + Niêm phong toàn vẹn hạ tầng (`v1-runtime-integrity`) + Tái kiểm toàn phần trước hợp nhất. |

### 7.2. Cổng Đồng Bộ 6 Trục 0-Token Tại `V0`

Mọi thay đổi đối với hệ thống nhân sự đều được kiểm chứng khép kín không tốn một token nào thông qua `1gov roles check`, `1gov roles sync-doc --check` và `1gov gate run --rigor V0`:

1. **Trục 1 — Hồ sơ lõi & Đại số ngân sách:** Đủ 8 tệp `roles/*.yaml` hợp chuẩn `role.schema.json`, không cài cứng tên mô hình thương mại, thỏa mọi bất đẳng thức phiên Khám phá (`<= 30%`), phiên Chặng cỡ `L` (`<= 87%`, cộng 1 `debugger <= 100%`), 4 chu kỳ Điều phối (`<= 20%`) và sàn `20.000` token / `5` bước.
2. **Trục 2 — Đồng bộ 1:1 với cuốn sách này:** Kiểm tra phiên bản `2.4` trong 15 dòng đầu và khớp chính xác từng byte cho cả 10 khối `1GOV:SYNC`, đồng thời giữ nguyên 100% tự do cho văn xuôi giải thích bên ngoài.
3. **Trục 3 — Không có bảng vai trò viết cứng & Toàn vẹn bản cài đặt:** Xác nhận bộ nạp chia sẻ `roles_data.py` không còn bảng vai trò cứng dự phòng và toàn bộ bản sao `_shared/roles/` trên các CLI đã cài khớp mã băm SHA-256 tuyệt đối dưới hàng rào toàn vẹn hạ tầng 2 tầng (`v1-runtime-integrity`).
4. **Trục 4 — Khớp hai chiều toàn hệ sinh thái lõi:** Đủ 8 lõi tư duy `prompts/*.core.md`, hợp 8 vai phủ đúng 9 Skill lõi và 10 loại gói bàn giao, khớp 8 luồng `workflows/*.yaml`, và bảng thuật ngữ tiếng Việt phủ 100% mã lược đồ không trùng lặp.
5. **Trục 5 — Biên dịch thử 48 cấu hình Agent (8 vai × 6 CLI):** Mọi cấu hình đều dưới trần `120` dòng, không lọt tên mô hình thương mại và tuân thủ khóa dòng lệnh đóng mặc định an toàn.
6. **Trục 6 — Kiểm soát chuyên gia dự án & Vệ sinh tệp gốc CLI:** Xác minh 3 trạng thái tin cậy cho `.1gov/roles/` và bảo đảm không có danh bạ chuyên gia nào rò rỉ vào `AGENTS.md`, `CLAUDE.md` hay `GEMINI.md`.
