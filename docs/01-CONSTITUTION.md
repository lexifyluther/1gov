# HIẾN PHÁP 1GOV — TRIẾT LÝ & KIẾN TRÚC QUẢN TRỊ ĐỘI NGŨ AGENT TỰ TRỊ

- **Phiên bản:** `2.2`
- **Vị trí trong kiến trúc 1GOV:** **Khối A · Lớp 1 — Hiến pháp** *(Văn bản nền tảng viết trọn vẹn cho Chủ nhân và Con người đọc liền mạch từ đầu đến cuối; được cụ thể hóa thành Bộ Luật ở Lớp 2, hai trụ độc lập Playbook Vận hành và Quản trị Nhân sự ở Lớp 3, Bộ Skill Khởi chạy & Hệ sinh thái Mở ở Lớp 4, và được cưỡng chế – thực thi bằng Hạ tầng 0-token ở Khối B · Lớp 5).*
- **Phạm vi áp dụng:** Mọi dự án phần mềm và hệ thống lớn, khó, phức tạp thuộc bất kỳ lĩnh vực nào (Web/Desktop/Mobile, Backend/Hệ thống phân tán, dự án có sẵn mã nguồn cũ, Dữ liệu & AI/ML, công cụ CLI, hạ tầng, giao thức/bảo mật, lõi thuật toán–toán học), hoàn toàn độc lập với công cụ Code CLI và nhà cung cấp mô hình AI.

---

## 1. Sứ Mệnh & 5 Thước Đo Thực Chứng

**1GOV** là một bộ quản trị đội ngũ AI Agent được đóng gói dưới dạng **Plugin mở, đa Skill, đa CLI**. Chủ nhân chỉ cần đưa vào **mục tiêu, phương hướng và ý tưởng**; 1GOV cung cấp kỷ luật đặc tả, cấu trúc nhân sự rõ trách nhiệm–quyền hạn, quy trình vận hành gắn thẳng vào công cụ và hạ tầng rào chắn kỹ thuật – toán học để các Agent hoàn thành trọn vẹn dự án lớn mà không trượt mục tiêu, không khuếch đại sai số, không làm ẩu và không làm phiền Chủ nhân một cách vụn vặt.

Mọi nguyên lý, điều luật, quy trình, phân vai nhân sự, skill và công cụ trong 1GOV đều phải phục vụ đồng thời **5 thước đo thực chứng**:

1. **Chất lượng thật trên sản phẩm chạy thật:** Đúng ý đồ Chủ nhân, toàn vẹn từ đặc tả đến sản phẩm hoàn chỉnh chứ không chỉ đẹp trên giấy hay qua loa trong kiểm thử giả lập.
2. **Tốc độ giao hàng cao:** Cắt bỏ thủ tục hình thức; dồn năng lượng vào đặc tả rõ đích, thi công lát cắt dọc chạy thật và chặn lỗi sớm bằng cổng tự động.
3. **Chi phí token tối ưu:** Đẩy tối đa phần quy trình và rào chắn tất định xuống máy chạy **0 token**; chỉ cài phần hướng dẫn cần suy nghĩ thật gọn vào bản thân từng Agent; đóng gói ngữ cảnh sắc gọn theo chỉ mục, giữ tiền tố ổn định để tận dụng bộ nhớ đệm đầu vào, dùng đúng bậc mô hình AI cho đúng độ khó công việc.
4. **Thích nghi linh hoạt với mọi phần cứng:** Vận hành bền bỉ, không treo máy hay đầy ổ đĩa từ máy tính cá nhân phổ thông đến máy chủ mạnh và hạ tầng CI quy mô lớn.
5. **Tài liệu mạch lạc cho Con người:** Chủ nhân luôn nắm trọn bức tranh của cả bộ quản trị (Hiến pháp, Bộ Luật, Playbook Tổng quát, Hồ sơ Tổ chức & Nhân sự) lẫn dự án thực tế bằng các văn bản đọc liền mạch tại chỗ, không phải lần mò qua mạng nhện liên kết rời rạc — đồng thời luôn khớp 100% với những gì máy và từng Agent đang thực thi.

---

## 2. Kiến Trúc Tổng Thể 1GOV — Hai Khối, Năm Lớp Đồng Bộ

Một bộ quản trị Agent chỉ có văn bản trên giấy mà thiếu hạ tầng kỹ thuật cưỡng chế sẽ thất bại ngay khi Agent tự chạy dài hơi. Ngược lại, nếu gộp chung **Quy trình vận hành** với **Quản trị nhân sự** hoặc bắt Agent mỗi lượt phải đọc lại toàn bộ tài liệu quy trình như Con người sẽ vừa rối loạn quản trị vừa lãng phí token và loãng khả năng suy nghĩ. Vì vậy, 1GOV được thiết kế gồm **2 Khối gắn kết chặt chẽ thành 5 Lớp hoàn chỉnh**:

### Khối A — Hệ Thống Quản Trị Văn Bản, Quy Trình & Nhân Sự Agent (Lớp 1 → Lớp 4)

| Lớp | Thành phần | Đối tượng chính | Vai trò & Cấu trúc |
| --- | --- | --- | --- |
| **Lớp 1** | **Hiến pháp** (`docs/01-CONSTITUTION.md`) | **Con người** *(đọc trọn vẹn)* | Tuyên ngôn triết lý, 5 thước đo, kiến trúc tổng thể và các bất biến tối cao. Hiếm khi thay đổi. |
| **Lớp 2** | **Bộ Luật & Cấu hình** (`docs/02-LAWS.md` + `laws.registry.json` + `.1gov/policy.yaml`) | **Con người** *(đọc luật)* + **Máy** *(chạy cổng)* | Hệ thống điều luật ràng buộc bằng ngôn ngữ rõ ràng, ánh xạ 1:1 sang bản đăng ký điều khoản để máy thực thi và ngưỡng số tùy biến theo từng dự án. |
| **Lớp 3A** | **Playbook Vận Hành** *(Quy trình chi tiết & JD tác nghiệp — Làm flow gì?)* | **Con người** *(1 cuốn Playbook Tổng quát)* + **Hạ tầng Lớp 5 & Từng Agent** *(cài sẵn vật lý)* | Cụ thể hóa Bộ Luật thành hướng dẫn vận hành chi tiết trong khối Hạ tầng Thực thi: đi theo flow nào, bước nào **tất định** (máy tự chạy tool/cổng `V0`–`V4`/nạp–xuất tệp), bước nào **phải suy nghĩ**, dùng Skill nào vào lúc nào, đọc dữ liệu ở đâu, bàn giao theo lược đồ nào và rẽ nhánh lỗi ra sao. |
| **Lớp 3B** | **Quản Trị Nhân Sự & Tổ Chức Agent** *(Ai là Ai — Độc lập với Playbook)* | **Con người** *(1 cuốn Hồ sơ Tổ chức & Nhân sự)* + **Hạ tầng Lớp 5 & Từng Agent** *(cài sẵn vật lý)* | Khái niệm quản trị **độc lập hoàn toàn** với quy trình công việc: định danh toàn bộ đội ngũ Agent, phân công trách nhiệm giải trình, mục tiêu/KPI, **quyền hạn** (quyền đọc, quyền ghi, công cụ & Skill được phép gọi, vùng cấm), bậc năng lực mô hình AI và trần nguồn lực/ngân sách của từng vị trí. |
| **Lớp 4** | **Bộ Skill Khởi Chạy & Hệ Sinh Thái Mở** (`skills/<skill>/SKILL.md` + Khe cắm mở) | **Agent & CLI** *(triệu hồi linh hoạt)* | Bộ Skill lõi gọn sắc mà **mỗi Skill đều chạy được độc lập** hoặc ghép dây chuyền qua `/1gov` — đồng thời mở **Khe cắm không giới hạn** cho mọi Skill/MCP bên ngoài sẵn có trên máy Chủ nhân. |

> **Nguyên tắc Cài Sẵn Vật Lý (Runtime Binding) giữa Lớp 3A, Lớp 3B và Khối B:**
> - **Độc lập ở nguồn quản trị:** Playbook Vận hành (**3A**) và Quản trị Nhân sự (**3B**) được thiết kế, quản trị và xuất bản tài liệu người đọc **tách bạch hoàn toàn** (1 cuốn *Playbook Tổng quát* + 1 cuốn *Hồ sơ Tổ chức & Nhân sự*; cùng nguồn cấu hình máy đọc riêng cho quy trình và nhân sự) để khi điều chỉnh quyền hạn nhân sự không làm xáo trộn quy trình và ngược lại.
> - **Agent không "đọc Playbook dài" như Con người:** Khi đóng gói cài đặt lên từng Code CLI, bộ đóng gói 1GOV tự động gắn sẵn hai nguồn 3A và 3B vào đúng hai bề mặt thực thi:
>   1. **Gắn vào công cụ tất định ở Khối B / Lớp 5 *(0 token)*:** Toàn bộ phần flow tất định (trình tự bước, kích hoạt tool/skill, rào chắn, cổng `V0`–`V4`, nạp đầu vào, kiểm lược đồ đầu ra) và toàn bộ ranh giới quyền hạn nhân sự (phạm vi đọc/ghi, danh sách công cụ được phép, ngân sách/thời gian) được máy thực thi và cưỡng chế trực tiếp bằng code — Agent không cần đọc, không cần tự nhớ và không tốn token.
>   2. **Gắn trực tiếp vào tệp cấu hình vật lý định nghĩa chính từng Agent *(phần phải suy nghĩ)*:** Chỉ dẫn tư duy tác nghiệp cốt lõi, mục tiêu và tóm lược quyền hạn thuộc riêng vai trò đó được **ráp sẵn thành cấu hình của bản thân Agent** theo chuẩn từng CLI. Vì mọi việc tất định đã đẩy xuống Lớp 5 chạy 0-token (và hướng dẫn xử lý ngoại lệ hiếm gặp chỉ nạp khi thực sự rơi vào sự cố), phần hướng dẫn gửi kèm mỗi lượt suy luận của Agent luôn cực gọn, tránh đốt token lặp lại và tránh làm loãng sự tập trung.

### Khối B — Hạ Tầng Thực Thi, Công Cụ, Hàng Rào Kỹ Thuật & Cổng Toán Học (Lớp 5)

Lớp 5 là **nền vật lý 0-token** biến toàn bộ Khối A thành kỷ luật vận hành thực sự thay vì lời hứa trong prompt. Lớp 5 gồm 4 cụm hạ tầng cốt lõi:

1. **Môi trường & Hàng rào Vật lý:** Vùng làm việc cô lập theo nhánh/worktree, cưỡng chế trực tiếp quyền đọc/ghi và danh sách công cụ từ **Hồ sơ Nhân sự (3B)** (hộp cát hệ điều hành & đối chiếu thay đổi từ bên ngoài), kho trạng thái quản trị đặt ngoài cây mã nguồn, rào chắn dữ liệu không tin cậy chống dẫn dắt độc hại, điều độ tài nguyên phần cứng thực tế và thu hồi tiến trình con.
2. **Bộ Điều Phối Flow Tất Định & Công Cụ Ngữ Cảnh:** Thực thi trực tiếp phần tất định của **Playbook Vận hành (3A)** bằng 0 token (chuyển bước, kích hoạt đúng tool/skill ở đúng thời điểm, kiểm lược đồ bàn giao `JSON/YAML/CSV`); lắp ráp Gói Ngữ Cảnh (*Context Capsule*), cắt lát tài liệu theo chỉ mục tự động (`INDEX`), duy trì Bản đồ Mã Nguồn Sống tăng tiến, lưu trạng thái nối phiên (*Checkpointing*) và quản lý Hộp thư Chủ nhân (`.1gov/inbox/`).
3. **Thang Cổng Kiểm Chứng Xác Định & Toán Học (`V0`–`V4`):** Chuỗi cổng kiểm tra tự động đặt tại **mọi ranh giới bước** từ đặc tả đến nghiệm thu, leo thang từ kiểm tra cấu trúc & truy vết (`V0`) → kiểm tra tĩnh & hợp đồng (`V1`) → kiểm thử bất biến/sinh biên (`V2`) → kiểm tra mô hình hình thức như `TLA+`/`Quint`/`Z3` (`V3`) → chứng minh định lý như `Lean 4`/`Coq` (`V4`) cho các hạt nhân tối trọng yếu.
4. **Trình Đóng Gói Đa CLI, Điều Tuyến & Giám Sát Kinh Tế:** Tự động ráp nguồn 3A + 3B thành tệp định nghĩa vật lý của từng Agent và hooks tương ứng cho mọi Code CLI (chạy thống nhất trên cả *IDE/CLI tương tác* lẫn *tự trị không người lái / CI*), điều tuyến bậc mô hình theo trạng thái lỗi, áp trần ngân sách/thời gian và đo lường hiệu quả quản trị (*Zero-Tax Governance*).

---

## 3. Bốn Trụ Cột & Tám Nguyên Lý Cốt Lõi

### Trụ cột I — Đặc Tả Rõ Đích, Nhân Sự – Quy Trình Độc Lập & Tự Trị An Toàn

#### Nguyên lý 1: Đặc Tả Hai Khâu (SDD), Giải Mù Trước Khi Cam Kết & Chống Khuếch Đại Sai Số
Trong các dự án lớn và chuỗi tự trị dài hơi, một sai số hoặc điểm mơ hồ nhỏ ở bước 1 sẽ khuếch đại thành thảm họa kiến trúc ở bước 10 nếu để Agent vừa đoán vừa sinh mã ngẫu hứng. 1GOV tách rõ vòng đời thành **2 Khâu có cổng chặn xác định ở cuối mỗi bước**:

- **Khâu 1 — Định Hình & Đặc Tả (`Khám phá → Yêu cầu → Thiết kế → Tác vụ & Hợp đồng`):**
  1. *Định hình ý đồ sắc gọn:* Đặt ít câu hỏi nhất nhưng mang tính quyết định nhất kèm phương án đề xuất; chốt sớm **tiêu chí thành công kiểm chứng được** và **danh sách Việc không làm**.
  2. *Thử nghiệm giải mù (Spike):* Mọi ẩn số kỹ thuật có nguy cơ làm vỡ thiết kế đều phải qua thử nghiệm thăm dò ngắn có trần thời gian bằng mã nháp bỏ đi để lấy số đo thật trước khi khóa kiến trúc.
  3. *Truy vết liên hoàn qua cổng xác định:* Đầu dự án chỉ khóa *Tầm nhìn, Kiến trúc khung và Lộ trình Cột mốc*; trước từng chặng mới triển khai chuỗi **Yêu cầu (`Requirements`) → Thiết kế (`Design`) → Tác vụ & Hợp đồng (`Tasks`)**. Cuối mỗi bước bắt buộc đi qua **cổng kiểm tra xác định (`V0`)** để đảm bảo 100% yêu cầu được ánh xạ đủ sang thiết kế, tác vụ và kịch bản nghiệm thu — không sót việc, không phình việc ngoài phạm vi.
- **Khâu 2 — Thực Thi Tự Trị Theo Lát Cắt Dọc (`Thi công → Rà soát → Nghiệm thu → Hội tụ`):**
  Chỉ sau khi Khâu 1 vượt cổng, đội ngũ thi công mới chạy tự trị theo từng **lát cắt dọc hoàn chỉnh từ đầu tới cuối**, có ranh giới sở hữu tệp và hợp đồng giao tiếp khóa chặt trước khi mở luồng song song.

#### Nguyên lý 2: Tách Bạch Quản Trị Nhân Sự & Playbook Vận Hành, Cài Sẵn Vào Từng Agent & Tối Thiểu Quyền Hạn
Đội ngũ Agent trong 1GOV vận hành như một **tổ chức có kỷ luật nhân sự và dây chuyền rõ ràng**, tuyệt đối không trộn lẫn chức năng tổ chức với chi tiết thao tác:

- **Độc lập về khái niệm quản trị:**
  - **Quản trị Nhân sự (Lớp 3B)** trả lời câu hỏi *Ai chịu trách nhiệm gì, mục tiêu ra sao, có quyền đọc/ghi/dùng công cụ gì, giới hạn vùng cấm, bậc mô hình và trần nguồn lực ở đâu*.
  - **Playbook Vận hành (Lớp 3A)** trả lời câu hỏi *Quy trình chi tiết từng bước trong hạ tầng Lớp 5 diễn ra thế nào, bước nào máy chạy tất định, bước nào giao Agent suy nghĩ, gọi Skill nào vào lúc nào, lấy đầu vào ở đâu và bàn giao đầu ra theo lược đồ nào*.
- **Cài sẵn vào bản thân Agent & Máy chạy phần tất định:** Thay vì để Agent mỗi phiên phải tự đọc và tự nhớ một tài liệu quy trình đồ sộ, phần tất định của Playbook và ranh giới quyền hạn của Nhân sự được **gắn thẳng vào Hạ tầng Lớp 5 để chạy 0-token**; phần mục tiêu, quyền tóm lược và hướng dẫn suy nghĩ gọn sắc của riêng từng vai trò được **cài sẵn vào tệp định nghĩa vật lý của chính Agent đó** khi đóng gói cho từng CLI.
- **Tối thiểu quyền hạn cưỡng chế tại biên:** Vai trò trinh sát/rà soát không có quyền sửa mã sản phẩm; vai trò thi công không có quyền sửa bài kiểm thử đã khóa, không được sửa cấu hình quản trị hay tự ký duyệt ngoại lệ; vai trò nghiệm thu không đọc văn bản giải trình của bên làm mã trước khi chấm. Mọi giới hạn này do Hạ tầng Lớp 5 cưỡng chế trực tiếp dựa trên Hồ sơ Nhân sự.

#### Nguyên lý 3: Tự Trị Linh Hoạt (`A1`–`A4`), Ranh Giới Đỏ & Hành Lang An Toàn
1GOV phân biệt rạch ròi 3 nhóm quyết định để Chủ nhân thật sự rảnh tay mà không mất kiểm soát:

1. **Quyết định 2 chiều *(cục bộ, dễ hoàn tác)*:** Agent **tự quyết và thực hiện 100%** ở mọi chế độ.
2. **Ranh Giới Đỏ Vật Lý *(tác động thật, không thể hoàn tác)*:** Đưa sản phẩm lên môi trường vận hành chính thức (production), xóa dữ liệu thật, gửi/đăng thông tin ra bên ngoài, chi tiêu vượt trần ngân sách, lộ thông tin bảo mật, hoặc thay đổi tạo rủi ro pháp lý. Nhóm này **khóa cứng 100%** ở mọi mức tự trị và luôn đòi hỏi Chủ nhân duyệt trực tiếp.
3. **Quyết định Định hướng Sản phẩm & Kiến trúc *(đổi trải nghiệm lõi, đổi cấu trúc khó quay đầu, đánh đổi phạm vi)*:** Vận hành theo **4 Mức Tự Động Hóa** tùy chọn theo từng dự án hoặc từng phiên chạy:
   - **`A1` — Đồng hành sát:** Dừng xin duyệt sau Khâu 1, sau mỗi chặng và tại mọi quyết định định hướng lớn.
   - **`A2` — Tự trị theo Cột mốc *(mặc định)*:** Tự chạy thông nhiều chặng liên tiếp trong cùng một cột mốc; chỉ dừng báo cáo cuối cột mốc hoặc khi phát sinh quyết định định hướng ngoài khung đã chốt.
   - **`A3` — Tự trị Xuyên đêm:** Chạy liên tục trong hành lang ngân sách và thời gian ủy quyền. Gặp quyết định định hướng ngoài khung, Agent chọn phương án bảo thủ kèm **điểm khôi phục Git sạch** và ghi nhật ký — hoặc **tạm cất nhánh bị tắc vào Hộp thư Chủ nhân (`.1gov/inbox/`)** rồi chuyển sang làm tiếp các nhánh độc lập khác để Chủ nhân duyệt gọn một lần.
   - **`A4` — Toàn quyền trong Hộp cát:** Tự trị từ đầu tới đích trong môi trường và nhánh cô lập, bàn giao sản phẩm hoàn chỉnh kèm nhật ký đầy đủ mọi quyết định và điểm khôi phục.

Mọi phiên tự trị đều có **Hành lang Cứng** về ngân sách, thời gian và số bước; có **lưu trạng thái nối phiên mượt mà** sau sự cố mạng/hết hạn mức/đổi máy; và có nhịp **Hội tụ Vĩ mô** định kỳ đối chiếu sản phẩm chạy thật với mục tiêu gốc.

---

### Trụ cột II — Một Nguồn Sự Thật, Kiến Trúc Ngữ Cảnh Vật Lý & Giao Tiếp Cô Đọng

#### Nguyên lý 4: Một Nguồn Sự Thật, Hai Bề Mặt Đọc & Chống Lệch Pha Tự Động
1GOV giải quyết tận gốc mâu thuẫn giữa *"Con người cần tài liệu đọc trọn vẹn, không nhảy link chằng chịt"* và *"Máy & Agent cần cấu hình chính xác, gọn nhẹ, không tốn token đọc lại"* bằng nguyên tắc **Một Nguồn Sự Thật — Hai Chế Độ Chiếu** (tuyệt đối không duy trì hai bản viết tay rời nhau):

- **Ở cấp Bộ Quản Trị 1GOV:** Con người đọc trọn vẹn 4 văn bản liền mạch tại chỗ (*Hiến pháp*, *Bộ Luật*, *Playbook Tổng quát* và *Hồ sơ Tổ chức & Nhân sự*). Máy và từng Agent vận hành trực tiếp trên nguồn cấu hình chuẩn (`laws.registry.json`, luồng tất định, hồ sơ nhân sự máy đọc, tệp định nghĩa Agent đã gắn sẵn, `SKILL.md` và hạ tầng Lớp 5). Một **cổng kiểm đồng bộ 0-token (`V0`)** tự động đối chiếu giữa văn bản người đọc ↔ nguồn máy đọc ↔ cấu hình cài sẵn của từng Agent và mã cổng thực thi để loại trừ hoàn toàn tình trạng tài liệu nói một đằng, máy chạy một nẻo.
- **Ở cấp Dự án Cụ thể:** Bộ tài liệu sống của dự án được giữ gọn thành các hồ sơ đọc liền mạch cho Con người (mặc định: *Hồ sơ Tổng quan & Lộ trình*, *Hồ sơ Chặng hiện tại* và *Sổ Quyết định & Bẫy kỹ thuật*, linh hoạt thích ứng với cấu trúc có sẵn ở dự án cũ và định kỳ lưu trữ phần đã xong). Bảng tiến độ được đồng bộ tự động từ trạng thái thực. Khi Agent làm việc, **Lớp 5 tự động cắt lát đúng đoạn cần đọc từ chính nguồn đó thông qua tệp Chỉ mục (`INDEX`) sinh tự động**, thay vì bắt duy trì hai bộ tài liệu riêng.

#### Nguyên lý 5: Đóng Gói Ngữ Cảnh Sạch, Bản Đồ Mã Nguồn Sống & Bàn Giao Có Cấu Trúc
- **Gói Ngữ Cảnh Sạch (Context Capsule):** Mỗi phiên thực thi chỉ nhận đúng các tệp, đoạn trích theo chỉ mục và ràng buộc thuộc nhiệm vụ hiện tại; tước bỏ các liên kết rườm rà và lịch sử hội thoại cũ để tránh loãng tập trung; giữ thứ tự phần bất biến (cấu hình vai trò cài sẵn, luật liên quan, hợp đồng đã khóa) ở đầu để tối ưu bộ nhớ đệm đầu vào (*Prompt Caching*).
- **Bản Đồ Mã Nguồn Sống Tăng Tiến:** Trước khi đọc hàng loạt tệp mã nguồn lớn, Agent dùng công cụ trinh sát cập nhật tăng tiến (phân tích cấu trúc AST, đồ thị phụ thuộc hoặc gói ngữ cảnh nén) để xác định chính xác vùng tác động với chi phí token tối thiểu.
- **Bàn Giao Có Cấu Trúc, Không Thuyết Phục:** Giao tiếp giữa các vai trò Agent dùng **tệp cấu trúc gọn (`JSON/YAML/CSV`)** theo lược đồ định sẵn trong Playbook (chứa đích danh: mã tác vụ, danh sách tệp đổi, kết quả cổng thô, bằng chứng, trạng thái lỗi) thay vì bài văn xuôi dài dòng vừa tốn token vừa gây thiên kiến dẫn dắt.
- **Trí Nhớ Bẫy Chọn Lọc & Chốt Chặn Không Lùi:** Kinh nghiệm bẫy kỹ thuật được gắn thẻ theo phân hệ và chỉ tiêm một số ít cảnh báo liên quan trực tiếp nhất khi Agent chạm đúng phân hệ đó; mọi lỗi nghiêm trọng lọt lưới đều bị khóa vĩnh viễn bằng kiểm thử hồi quy hoặc quy tắc tự động mới.

---

### Trụ cột III — Sự Thật Thực Chứng, Cổng Toán Học & Kiểm Chứng Độc Lập

#### Nguyên lý 6: Rào Chắn 0-Token & Thang Cổng Xác Định – Toán Học (`V0`–`V4`)
Bất cứ điều gì kiểm tra khách quan được phải chuyển thành cổng tự động ở Lớp 5 thay vì lời dặn trong prompt. 1GOV áp dụng **Thang Kiểm Chứng 5 Bậc** thích ứng theo rủi ro để vừa **chặn triệt để khuếch đại sai số**, vừa **không lãng phí tốc độ và token vào chỗ không cần thiết**:

- **`V0` — Cấu trúc & Truy vết *(Mọi chặng SDD)*:** Hợp lệ lược đồ dữ liệu, truy vết đủ `Yêu cầu → Thiết kế → Tác vụ → Kiểm thử`, đồng bộ văn bản–luật–playbook–nhân sự–skill–tệp định nghĩa Agent.
- **`V1` — Tĩnh & Hợp đồng *(Mọi thay đổi `S`/`M`/`L`)*:** Kiểu dữ liệu nghiêm ngặt, biên dịch, linter, hợp đồng API/DB, quét bí mật, quét mã bỏ dở/mã giả, kiểm tra kết nối điểm vào thật và khóa toàn vẹn bộ kiểm thử cũ.
- **`V2` — Bất biến & Hành vi *(Logic lõi `M`/`L`)*:** Kiểm thử đơn vị/tích hợp, kiểm thử sinh biên tự động (*property-based testing / fuzzing*), kiểm tra độ nhạy đầu vào và cặp chỉ số đối trọng *(tối ưu tốc độ/chi phí không được làm suy giảm tính năng/chất lượng)*.
- **`V3` — Kiểm tra Mô hình Hình thức *(Lõi đồng thời/phân tán/máy trạng thái nhạy cảm)*:** Dùng công cụ kiểm tra mô hình (như `TLA+`, `Quint`, `Alloy`, `SMT/Z3`) để vét cạn trạng thái lỗi khó gặp (deadlock, race condition, hỏng bất biến giao dịch hay phân quyền).
- **`V4` — Chứng minh Định lý *(Hạt nhân toán học/mật mã/tài chính/an toàn tối trọng yếu)*:** Dùng ngôn ngữ chứng minh định lý (như `Lean 4`, `Coq/Rocq`, `Kani/Verus`) cho phần lõi được gắn nhãn bắt buộc chứng minh hình thức.

1GOV công khai trung thực đâu là rào chắn được **máy/CI hoặc hộp cát chặn cứng**, đâu là khâu **rà soát độc lập**, và đâu là quyền **Chủ nhân duyệt cuối**; đồng thời luôn cô lập dữ liệu từ thế giới bên ngoài để chống dẫn dắt độc hại (*Prompt Injection*).

#### Nguyên lý 7: Tách Vai Làm–Kiểm, Nghiệm Thu Độc Lập Hai Pha & Bằng Chứng Đúng Miền
- **Không tự đá bóng tự thổi còi:** Mức kiểm chứng thích ứng theo cỡ rủi ro khách quan (`S / M / L`) và *Vùng Bảo Vệ*. Với thay đổi `M`/`L`, một phiên độc lập chỉ xem diff và kết quả cổng thô để rà soát nội bộ.
- **Nghiệm thu Thực tế Hai Pha (`L`):** Một vai trò Nghiệm thu độc lập kiểm tra sản phẩm chạy thật theo đúng kịch bản nghiệm thu đã chốt từ Khâu 1:
  - *Pha 1 (Đánh giá độc lập — Không đọc giải trình):* Tự vận hành sản phẩm và chốt phán quyết khách quan **trước khi** xem bất kỳ báo cáo hay nhật ký nội bộ nào của bên thi công.
  - *Pha 2 (Đối chiếu chéo & Khóa hồi quy):* Mở hồ sơ nội bộ ra so chéo; mọi sai lệch lọt lưới lập tức kích hoạt Chốt Chặn Không Lùi.
- **Bằng chứng nhẹ và đúng bản chất sản phẩm:** Mỗi loại sản phẩm chọn bằng chứng đơn giản, khách quan và tự nhiên nhất — ảnh chụp màn hình theo từng trạng thái kèm nhật ký lỗi cho giao diện; bản ghi yêu cầu/phản hồi và biến đổi dữ liệu cho API/backend; đầu ra và mã thoát cho CLI; chỉ số đánh giá tái lập trên tập độc lập cho dữ liệu/AI; bản chạy thử và kiểm tra chính sách cho hạ tầng. Chỉ ghi hình video hoặc âm thanh mẫu ngắn khi chuyển động liên tục, thời gian thực hoặc âm thanh thật sự là tính năng cốt lõi cần nghiệm thu.

---

### Trụ cột IV — Kiến Trúc Skill Mở, Đa CLI, Thích Nghi Phần Cứng & Tự Tinh Gọn

#### Nguyên lý 8: Skill Lõi Độc Lập, Hệ Sinh Thái Cắm Mở, Phần Cứng Thực Tế & Quản Trị Không Thuế Thừa
- **Skill Lõi Độc Lập (Core Pack — Đóng gói & Cắt gọt tinh túy):** 1GOV **chủ động kế thừa, cắt gọt và đóng gói phần tinh túy từ các dự án, công cụ và phương pháp mã nguồn mở xuất sắc** *(về lập lộ trình, đặc tả SDD, trinh sát & đồ thị mã nguồn, thi công phân nhánh tự trị, tinh gọn ngữ cảnh...)* để tạo thành bộ Skill lõi gọn sắc tích hợp sẵn trong plugin 1GOV (tuân thủ đầy đủ giấy phép nguồn mở). **Mỗi Skill lõi đều chạy được độc lập** khi Chủ nhân chỉ muốn xử lý một việc lẻ, hoặc **ghép thành dây chuyền khép kín** qua bộ điều phối `/1gov`.
- **Khe Cắm Hệ Sinh Thái Mở Không Giới Hạn:** Song song với bộ Skill lõi đóng gói sẵn, 1GOV không tự khép kín hệ sinh thái: **bất kỳ Skill độc lập hoặc MCP chuyên biệt nào đã cài trên máy Chủ nhân** — hoàn toàn không giới hạn danh mục (phân tích/dịch ngược, thẩm mỹ giao diện, nghiên cứu web, cơ sở dữ liệu, kiểm chứng hình thức, đám mây, bảo mật...) — đều có thể kết nối trực tiếp vào bất kỳ bước nào trong Playbook thông qua giao thức đầu vào–đầu ra có cấu trúc, và tự động thừa hưởng hành lang an toàn cùng cổng kiểm chứng của Lớp 5.
- **Độc lập CLI & Điều tuyến Đa Model:** Toàn bộ Bộ Luật, Playbook và Hồ sơ Nhân sự chỉ định theo *bậc năng lực mô hình* (nhanh gọn / thi công tiêu chuẩn / kiến trúc & chẩn đoán sâu), không trói vào một hãng AI hay một Code CLI cố định. Khi gặp lỗi làm lại, hệ thống tự nâng bậc mô hình cho khâu chẩn đoán nguyên nhân gốc rễ.
- **Thích nghi Phần cứng Thực tế & Tự cắt Thủ tục Thừa (Zero-Tax Governance):** Không chạy tiến trình nền nặng; luôn đo RAM/CPU/đĩa rảnh thực tế để điều tiết độ song song. Sau mỗi cột mốc, hệ thống tự đo tỷ lệ lỗi lọt lưới, vòng làm lại, chi phí quản trị và số lần làm phiền Chủ nhân để cắt gọn hoặc tự động hóa về 0 token các bước nhận thức kém hiệu quả — trong khi luôn bảo vệ tuyệt đối các chốt chặn răn đe 0-token.

---

## 4. Bản Đồ Kiến Trúc & Vòng Đời Vận Hành 1GOV

```text
  [Chủ nhân: Mục tiêu · Phương hướng · Ý tưởng · Chọn mức tự trị A1..A4]
                                    │
                                    ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  KHỐI A — QUẢN TRỊ VĂN BẢN, QUY TRÌNH & NHÂN SỰ (4 Lớp · 1 Nguồn Sự Thật)    │
│  [Lớp 1] Hiến pháp (Con người đọc trọn vẹn)                                  │
│     └──▶ [Lớp 2] Bộ Luật + laws.registry.json + .1gov/policy.yaml            │
│             ├──▶ [Lớp 3A] Playbook Vận Hành (Quy trình & JD · Flow tất định  │
│             │             + hướng dẫn suy nghĩ · 1 cuốn Tổng quát cho Người) │
│             └──▶ [Lớp 3B] Quản Trị Nhân Sự & Tổ Chức (Độc lập: Trách nhiệm,  │
│                           Mục tiêu, Quyền hạn, Model, Ngân sách · 1 cuốn)    │
│                                     │                                        │
│  [Đóng gói Vật lý đa CLI] 3A + 3B tự động ráp thành:                         │
│   • Phần tất định & ranh giới quyền ──▶ Gắn thẳng vào Khối B / Lớp 5 (0 tok) │
│   • Hướng dẫn suy nghĩ gọn + quyền  ──▶ Cài sẵn vào tệp định nghĩa từng Agent│
│                                     │                                        │
│  [Lớp 4] Bộ Skill Lõi Độc Lập (`SKILL.md` gọn) + Khe Cắm Mở Không Giới Hạn   │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │ Điều phối (`/1gov` hoặc gọi từng Skill lẻ)
                                    ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  KHÂU 1 — ĐỊNH HÌNH & ĐẶC TẢ (SDD)                                           │
│  1gov-discover ─[V0]─▶ 1gov-explore ─[V0]─▶ 1gov-plan (Req → Design → Tasks) │
│  (Ý đồ / Tiêu chí)     (Bản đồ / Spike)     (Hợp đồng song song & Kịch bản)  │
├──────────────────────────────────────────────────────────────────────────────┤
│  ══════ CỔNG CHUYỂN KHÂU BẮT BUỘC: V0 Truy vết (+ V3/V4 nếu có nhãn) ══════  │
├──────────────────────────────────────────────────────────────────────────────┤
│  KHÂU 2 — THỰC THI TỰ TRỊ THEO LÁT CẮT DỌC                                   │
│  1gov-build ──[V1/V2..]──▶ 1gov-review ──▶ 1gov-verify ──▶ 1gov-converge     │
│  (Cô lập)     ▲            (Soi diff)      (2 pha độc lập) (Hội tụ / Hộp thư)│
│               └─── 1gov-debug (Chẩn đoán nâng bậc & Khóa hồi quy) ◀── [Lỗi]  │
├──────────────────────────────────────────────────────────────────────────────┤
│  KHE CẮM HỆ SINH THÁI MỞ KHÔNG GIỚI HẠN (External Skills & MCP trên máy)     │
│  Gắn trực tiếp vào bất kỳ bước nào trong Playbook qua hợp đồng I/O cấu trúc  │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │ Cưỡng chế & Thực thi Tất định (0-token)
                                    ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  KHỐI B (LỚP 5) — HẠ TẦNG THỰC THI, CÔNG CỤ, HÀNG RÀO & CỔNG TOÁN HỌC        │
│  • Môi trường: Worktree · Cưỡng chế quyền từ 3B · Kho ngoài · Chống độc hại  │
│  • Điều phối & Ngữ cảnh: Flow tất định từ 3A · Capsule · INDEX · Live Map    │
│  • Thang Cổng: V0 Cấu trúc/Đồng bộ · V1 Tĩnh · V2 Bất biến · V3 Model · V4   │
│  • Đa CLI & Vận hành: Gắn cấu hình Agent · Checkpoint · Phần cứng · Đo ROI   │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    ▼
       [Sản phẩm chạy thật đã kiểm chứng + Bộ hồ sơ mạch lạc cho Con người]
```

Mọi điều luật cụ thể tại **Lớp 2 ([Bộ Luật 1GOV](02-LAWS.md))**, quy trình tác nghiệp tại **Lớp 3A (Playbook Vận hành)**, cơ cấu vai trò – quyền hạn tại **Lớp 3B (Quản trị Nhân sự & Tổ chức)**, bộ Skill tại **Lớp 4 (`skills/`)** và mọi công cụ thực thi tại **Lớp 5** đều phải tuân thủ tuyệt đối bản Hiến pháp này.
