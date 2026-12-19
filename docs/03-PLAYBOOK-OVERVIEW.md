# PLAYBOOK TỔNG QUÁT 1GOV — QUY TRÌNH VẬN HÀNH CHI TIẾT (LỚP 3A)

- **Phiên bản:** `2.4`
- **Vị trí trong kiến trúc 1GOV:** **Khối A · Lớp 3A — Playbook Vận Hành** *(Cuốn đọc liền mạch duy nhất dành cho Chủ nhân và Con người để nắm trọn toàn bộ dây chuyền tác nghiệp bên dưới; hoàn toàn **độc lập về khái niệm** với **Lớp 3B — Hồ sơ Tổ chức & Nhân sự Agent** quy định vai trò, trách nhiệm, mục tiêu và quyền hạn).*
- **Căn cứ pháp lý:** [Hiến pháp 1GOV v2.4](01-CONSTITUTION.md) · [Bộ Luật 1GOV v2.4](02-LAWS.md).
- **Nguồn máy đọc đồng bộ 1:1 (kiểm bởi cổng `V0`):** `workflows/*.yaml` *(8 luồng tất định 0-token gắn chặt `mandatory_internal_skills`)* · `prompts/*.core.md` *(8 lõi tư duy gọn `15–21` dòng/vai)* · `prompts/on-error/*.md` *(4 sổ tay ngoại lệ `6–9` dòng nạp theo nhu cầu)* · `skills/1gov*/` *(9 cơ quan lõi kèm 21 tệp ruột đóng gói sẵn `scripts/`/`templates/`/`rules/`)* · `registry/laws.registry.json` *(51 điều khoản thực thi & 42 mã cổng duy nhất của 18 Điều Luật)* · `config/policy.default.yaml` *(mẫu `.1gov/policy.yaml`, 109 khóa lá)* · `config/native-slots.yaml` *(11 khe bản địa 6 CLI)*.

---

## 1. Cách Playbook & Cơ Thể Nội Tại 1GOV Vận Hành

### 1.1. Cài 1 lần — Đủ trọn cơ thể · Vô hình với Chủ nhân — Bắt buộc với Agent
Toàn bộ 9 Skill lõi trong `skills/1gov*/` **chính là chân tay, mắt mũi, tai mồm nội tại của plugin `1gov`** (không phải công cụ rời bên ngoài):

1. **Cài plugin `1gov` 1 lần duy nhất = Chạy trọn gói ngay:** Toàn bộ phần tinh túy đã cắt gọt từ các dự án mã nguồn mở (`BMAD-METHOD`, `repomix`, `graphify`, `spec-kit`, `Kiro SDD`, `pstack`, `caveman`) được đóng gói trực tiếp thành **21 bộ phận ruột (`scripts/`, `templates/`, `rules/`) nằm ngay bên trong `skills/1gov-*/`**. Chủ nhân cài `1gov` 1 lần là chạy được ngay, không phải đi cài lẻ từng repo rời. Việc ghi lại nguồn gốc trong [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) chỉ nhằm tôn trọng tác giả và tuân thủ giấy phép mã nguồn mở (`LAW-17.1`).
2. **Chế độ mặc định — Vô hình với Chủ nhân, Bắt buộc với Agent (`auto_mandatory_via_1gov: true`):** Khi dùng `1gov`, **Chủ nhân chỉ cần đưa mục tiêu, phương hướng và ý tưởng cho `/1gov`** — hoàn toàn **không cần biết bên dưới có 8 skill con nào và không phải tự tay gọi chúng**. Chính Hạ tầng Lớp 5 và các Agent **PHẢI BẮT BUỘC** tự động gọi đúng cơ quan lõi và đúng bộ phận ruột cắt gọt ở từng bước theo Playbook (`mandatory_internal_skills`).
3. **Cưỡng chế chống làm chay bằng 0 token (`v0-mandatory-skill-usage`):** Mọi gói bàn giao (`schemas/handoff.schema.json`) bắt buộc ghi nhận dấu vết thực thi `invoked_internal_skills[]` (tên skill, đường dẫn script/template/rule đã chạy, bên chạy `layer5` hay `agent`, mã thoát). Nếu Agent bỏ qua cơ quan lõi để tự đoán mò làm chay, cổng **`v0-mandatory-skill-usage`** sẽ **chặn đứng chuyển bước ngay lập tức**.
4. **Chế độ phụ — Chủ động gọi lẻ (tùy chọn):** Khi Chủ nhân muốn mượn riêng một cơ quan cho việc nhỏ lẻ (ví dụ chỉ trinh sát `/1gov-explore` hay chỉ review PR `/1gov-review`), gọi trực tiếp vẫn chạy độc lập 100%.

### 1.2. Cài Sẵn Vật Lý (*Runtime Binding*) & Đẩy Phần Tất Định Xuống 0-Token
**Agent KHÔNG đọc cuốn Playbook này như Con người ở mỗi lượt làm việc.** Khi đóng gói lên bất kỳ Code CLI nào (Claude Code, Codex, Cursor, Gemini CLI, Antigravity, OpenCode...), trình đóng gói tự ráp hai nguồn độc lập **Quy trình (3A)** và **Nhân sự (3B)** vào hai bề mặt:

1. **Phần Tất Định *(Khối B / Lớp 5 — 0 token)*:** Toàn bộ trình tự chuyển bước, điều kiện `when` / `only_for_tiers`, rẽ nhánh `on_outcome`, tự động chạy các script cắt gọt trong `skills/1gov-*/scripts/` (`enforcement: layer5_auto_run`), đo phần cứng, worktree cô lập, giao tập `write_scope`, lắp Context Capsule, cắt lát `INDEX`, lọc tác dụng phụ `pre_action` cho khe cắm ngoài, chạy thang cổng `V0`–`V4`, quét bí mật, kiểm `v0-mandatory-skill-usage` và lưu checkpoint đều chạy bằng code 0-token.
   - *Quy ước kế thừa cổng toàn cục (`*`):* Mọi điều khoản có `playbook_flow_refs: ["*"]` trong `registry/laws.registry.json` (bảo mật `LAW-03`, ngân sách/checkpoint `LAW-04`, quyền 3B `LAW-02`, kho trạng thái ngoài `LAW-13.2`, đo phần cứng `LAW-16`, gọi bắt buộc skill lõi `LAW-17.1`, lọc tác dụng phụ khe cắm ngoài `LAW-17.3`...) được Lớp 5 tự động cưỡng chế trên mọi luồng.
2. **Phần Phải Suy Nghĩ *(Cài sẵn gọn vào tệp định nghĩa từng Agent)*:** Mỗi vai trò chỉ mang đúng 1 lõi tư duy gọn (`15–21` dòng trong `prompts/<vai>.core.md`) + tóm lược mục tiêu & quyền 3B (trần cứng `<= 120` dòng), và chỉ nhận **4 Sổ tay Ngoại lệ (`prompts/on-error/*.md`, `6–9` dòng)** do Lớp 5 tự tiêm đúng lúc gặp sự cố.

---

## 2. Bản Đồ Toàn Cảnh Dây Chuyền & Ba Đường Chạy Theo Cỡ Rủi Ro

Lớp 5 tự đo **diff tích lũy nhánh Git + Vùng Bảo Vệ trong `.1gov/policy.yaml`** để phân cỡ khách quan (`LAW-10`) và tự động kích hoạt đúng chuỗi cơ quan lõi bên dưới `/1gov`:

| Cỡ rủi ro | Điều kiện khách quan mặc định *(tùy chỉnh trong `.1gov/policy.yaml`)* | Chuỗi cơ quan lõi `/1gov` tự động bắt buộc chạy |
| --- | --- | --- |
| **Cỡ `S` *(Đường nhanh)*** | `<= 3` tệp, tổng thêm+xóa `<= 80` dòng, không chạm Vùng Bảo Vệ, không đổi hợp đồng công khai. *(Tích lũy `4` lượt `S` liên tiếp hoặc `>= 240` dòng → tự kích hoạt rà soát `M`)* | `1gov-build` *(nhánh hiện tại dưới khóa quyền 3B + cổng `V1`, bỏ qua bước `M`/`L`)* → `1gov-converge` *(hợp nhất nhanh, bỏ qua Hội tụ Vĩ mô & không dừng hỏi Chủ nhân)*. |
| **Cỡ `M` *(Tiêu chuẩn)*** | `<= 15` tệp, tổng thêm+xóa `<= 500` dòng, chưa chạm quyết định định hướng lớn. | `1gov-discover` → `1gov-explore` → `1gov-plan` *(3 bước `V0` xen kẽ)* → `1gov-build` *(worktree cô lập + `V1`–`V2` kiểm `ACC-*`, kèm `V3`/`V4` nếu có nhãn)* → `1gov-review` *(độc lập theo diff)* → `1gov-verify` *(bắt buộc khi có UI/`screenshot_and_log`)* → `1gov-converge`. |
| **Cỡ `L` *(Đầy đủ)*** | Lớn hơn `M`, đa phân hệ, chạm Vùng Bảo Vệ trọng yếu hoặc quyết định định hướng lớn. | Đủ cả 8 cơ quan: `discover` → `explore` *(Spike nếu có ẩn số cao)* → `plan` *(3 bước `V0` + `V3`/`V4` nếu có nhãn)* → `build` *(`V1`–`V4`)* → `review` → **`verify` *(Nghiệm thu độc lập 2 pha trên sản phẩm thật)*** → `converge`. |

Mọi lỗi ở Khâu 2 đều tự rẽ vào **`1gov-debug`** (phân loại 3 nhóm lỗi, `debugger` chỉ-đọc ở bậc nâng cấp chẩn đoán gốc rễ → `builder` khóa kiểm thử hồi quy Ratchet & sửa mã trong vùng ghi khóa, hoặc cách ly pháp y nếu gian lận).

---

## 3. Quy Trình Chi Tiết 8 Luồng Vận Hành & Cơ Quan Lõi Bắt Buộc

> **Quy ước ký hiệu:** **`[0-token]`** = Lớp 5 tự chạy bằng code · **`[Suy nghĩ]`** = Agent cài sẵn cấu hình 3A+3B · **`[Chủ nhân]`** = Cổng quyết định theo `A1`–`A4` · **`[Lớp 5 tự chạy]`** = `layer5_auto_run` · **`[Agent bắt buộc gọi]`** = `agent_mandatory_call` (kiểm bằng `v0-mandatory-skill-usage`).

### Khâu 1 — Định Hình & Đặc Tả Cuốn Chiếu (SDD)

#### Luồng 1: `stage1/discover` — Khám Phá Ý Đồ, Tiêu Chí & Lộ Trình
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-discover` *(vô hình với Chủ nhân; gọi lẻ `/1gov-discover` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-discover/`):** `templates/vision-roadmap.md` + `rules/high-leverage-interview.md` *(cắt gọt từ `BMAD-METHOD`, chống BDUF)*.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng tại bước & Khe cắm ngoài |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` | Kiểm chính sách, đồng bộ `V0`, trần đóng gói & phần cứng rảnh | `1gov preflight --stage discover` | — | `guard-hardware-headroom`, `v0-sync-governance`, `v0-runtime-binding-caps`, `v1-external-state-isolation` |
| 2 | `[Suy nghĩ]` | Đặt ít câu hỏi quyết định nhất; chốt Tiêu chí, Việc không làm & Lộ trình Cột mốc | `architect` | `[Agent bắt buộc gọi]` `1gov-discover/rules/high-leverage-interview.md` + `templates/vision-roadmap.md` | `v0-capsule-and-index-guard`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `domain_research` |
| 3 | `[0-token]` | Kiểm đã gọi `1gov-discover`, niêm phong `discover_packet`, quét bí mật, tạo `INDEX` & lưu checkpoint | `1gov handoff seal --type discover_packet --verify-mandatory-skills --build-index` | — | **`v0-mandatory-skill-usage`**, `v0-handoff-schema-guard`, `v0-capsule-and-index-guard`, `v1-secret-and-spdx-scan`, `guard-state-checkpoint` |
| 4 | `[0-token]` | Xác minh tách vai làm–kiểm & đóng gói Tầm nhìn/PRD sạch tước văn xuôi tác giả | `1gov capsule build --role reviewer --subject vision_prd --strip-narrative --verify-maker-checker` | `[Lớp 5 tự chạy]` `1gov-review/scripts/diff-capsule.py` | `guard-maker-checker-separation`, `guard-role-least-privilege`, `v0-capsule-and-index-guard` |
| 5 | `[Suy nghĩ]` | Phản biện độc lập Tầm nhìn/PRD theo Mục 8 & thách thức gốc rễ 5-Whys | `reviewer` (**chỉ đọc**) | `[Agent bắt buộc gọi]` `1gov-review/rules/adversarial-checklist.md` | `guard-maker-checker-separation`, `guard-role-least-privilege`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `adversarial_method_or_5whys` |
| 6 | `[0-token]` | Kiểm đã gọi `1gov-review`, xác thực `review_packet` Tầm nhìn/PRD & điều tuyến có trần retry | `1gov review dispatch --workflow stage1-discover.yaml --verify-mandatory-skills --enforce-fraud-breaker --require-five-whys` | — | **`v0-mandatory-skill-usage`**, `v0-handoff-schema-guard`, `guard-lifecycle-breaker`, `guard-state-checkpoint` · `approved` / `approved_with_residual_waiver` / `rejected_technical` / `ask_owner` / `route_to_inbox` / `pause_checkpoint` / `confirmed_fraud` |
| 7 | `[Chủ nhân]` | Chốt Tầm nhìn & Lộ trình | `A1`/`A2`: hỏi Chủ nhân · `A3`/`A4`: tự tiếp kèm nhãn khôi phục | — | `guard-red-line-and-tag` |

#### Luồng 2: `stage1/explore` — Trinh Sát Bản Đồ Mã Sống & Giải Mù Spike
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-explore` *(vô hình với Chủ nhân; gọi lẻ `/1gov-explore` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-explore/`):** `scripts/codemap-pack.py` *(cắt gọt từ `repomix`)* + `scripts/dep-graph.py` *(cắt gọt từ `graphify`)* + `templates/impact-and-spike.md`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng tại bước & Khe cắm ngoài |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` | Chạy đóng gói ngữ cảnh nén + đồ thị phụ thuộc tăng tiến & chụp mốc Brownfield | `1gov codemap refresh --incremental --snapshot-baseline` | `[Lớp 5 tự chạy]` `1gov-explore/scripts/codemap-pack.py` + `scripts/dep-graph.py` | `v0-live-codemap-refresh`, `v1-brownfield-baseline-guard`, `guard-hardware-headroom` |
| 2 | `[Suy nghĩ]` | Định vị vùng tác động, luồng chạy thật vs. mã chết, mã cũ thiếu test & ẩn số kỹ thuật *(cấm quét mù tràn tệp)* | `scout` (**chỉ đọc**) | `[Agent bắt buộc gọi]` `1gov-explore/templates/impact-and-spike.md` *(đọc từ kết quả 2 script trên)* | `guard-role-least-privilege`, `v0-capsule-and-index-guard`, `v0-trap-memory-cap`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `code_graph_or_reverse_engineering` |
| 3 | `[0-token]` *(Khi có ẩn số cao)* | Tạo vùng nháp Spike cô lập có trần thời gian | `1gov spike prepare --isolated-scratch --enforce-timeout` | — | `v1-write-scope-and-worktree`, `guard-budget-limits` |
| 4 | `[Suy nghĩ]` *(Khi có ẩn số cao)* | Viết mã nháp thăm dò bỏ đi trong scratchpad để đo thực tế ẩn số | `architect` *(khóa ghi scratchpad)* | `[Agent bắt buộc gọi]` `1gov-explore/templates/impact-and-spike.md` | `v1-write-scope-and-worktree`, `guard-budget-limits`, `v1-destructive-cmd-guard` |
| 5 | `[0-token]` | Dọn mã nháp Spike, kiểm đã gọi `1gov-explore`, niêm phong `explore_packet` & lưu checkpoint | `1gov handoff seal --type explore_packet --verify-mandatory-skills --cleanup-spike-scratch` | — | **`v0-mandatory-skill-usage`**, `v0-handoff-schema-guard`, `v1-secret-and-spdx-scan`, `guard-state-checkpoint` |

#### Luồng 3: `stage1/plan` — Đặc Tả SDD 3 Bước Có Cổng `V0` Xen Kẽ
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-plan` *(vô hình với Chủ nhân; gọi lẻ `/1gov-plan` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-plan/`):** `templates/requirements.md`, `templates/design.md`, `templates/tasks-contracts.md` *(cắt gọt từ `spec-kit` & Kiro SDD)* + `scripts/sdd-trace-check.py`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng tại bước & Khe cắm ngoài |
| --- | --- | --- | --- | --- | --- |
| 1 | `[Suy nghĩ]` | **SDD 1/3 — Yêu cầu:** Chốt `REQ-*` & ranh giới phạm vi chặng | `architect` | `[Agent bắt buộc gọi]` `1gov-plan/templates/requirements.md` | `v0-capsule-and-index-guard`, `v0-trap-memory-cap` |
| 2 | `[0-token]` | **Cổng `V0` (1/3):** Kiểm `REQ-*`, đã dùng mẫu lõi & quét bí mật | `1gov gate run --rigor V0 --phase requirements --strict-quality --verify-mandatory-skills` | `[Lớp 5 tự chạy]` `1gov-plan/scripts/sdd-trace-check.py` | **`v0-mandatory-skill-usage`**, `v0-sdd-traceability`, `v0-handoff-schema-guard`, `v1-secret-and-spdx-scan` |
| 3 | `[Suy nghĩ]` | **SDD 2/3 — Thiết kế:** Lập `DES-*` ánh xạ 100% `REQ-*` & đường dẫn tác động | `architect` | `[Agent bắt buộc gọi]` `1gov-plan/templates/design.md` | `v0-capsule-and-index-guard`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `formal_spec_helper`, `ui_design_system` |
| 4 | `[0-token]` | **Cổng `V0` (2/3):** Kiểm 100% `REQ→DES`, **áp cứng nhãn `V3`/`V4` từ `.1gov/policy.yaml` trên đường dẫn thiết kế** & phân cỡ sơ bộ | `1gov gate run --rigor V0 --phase design --resolve-formal-labels --classify-risk --strict-quality --verify-mandatory-skills` | `[Lớp 5 tự chạy]` `1gov-plan/scripts/sdd-trace-check.py` | **`v0-mandatory-skill-usage`**, `v0-sdd-traceability`, `v0-policy-v3-v4-label-lock`, `v1-risk-tier-and-salami`, `v0-handoff-schema-guard` |
| 5 | `[Suy nghĩ]` | **SDD 3/3 — Tác vụ & Hợp đồng:** Chia `TASK-*`, kịch bản `ACC-*`, hợp đồng giao tiếp & quyền sở hữu tệp rời nhau | `architect` | `[Agent bắt buộc gọi]` `1gov-plan/templates/tasks-contracts.md` | `v0-capsule-and-index-guard`, `v0-trap-memory-cap` |
| 6 | `[0-token]` | **Cổng `V0` (3/3):** Kiểm 100% `REQ→DES→TASK→ACC`, hợp đồng song song, sinh `INDEX`, đồng bộ tiến độ & quét bí mật | `1gov gate run --rigor V0 --phase tasks --check-traceability --check-parallel-contracts --build-index --strict-quality --verify-mandatory-skills` | `[Lớp 5 tự chạy]` `1gov-plan/scripts/sdd-trace-check.py` | **`v0-mandatory-skill-usage`**, `v0-sdd-traceability`, `v0-parallel-contract-schema`, `v0-policy-v3-v4-label-lock`, `v0-capsule-and-index-guard`, `v0-handoff-schema-guard`, `v0-progress-table-sync`, `v1-secret-and-spdx-scan` |
| 7 | `[0-token]` *(Khi có nhãn V3/V4)* | Kiểm tra mô hình `V3` / đặc tả định lý `V4` trước Khâu 2 | `1gov gate run --rigor V3,V4 --spec-phase` | — | `v3-model-check-gate`, `v4-formal-proof-gate` |
| 8 | `[0-token]` | Xác minh tách vai làm–kiểm & đóng gói đặc tả SDD sạch tước văn xuôi tác giả | `1gov capsule build --role reviewer --subject sdd_spec --strip-narrative --verify-maker-checker` | `[Lớp 5 tự chạy]` `1gov-review/scripts/diff-capsule.py` | `guard-maker-checker-separation`, `guard-role-least-privilege`, `v0-capsule-and-index-guard` |
| 9 | `[Suy nghĩ]` | Phản biện độc lập đặc tả SDD (`REQ`/`DES`/`TASK`/`ACC`) theo Mục 8 | `reviewer` (**chỉ đọc**) | `[Agent bắt buộc gọi]` `1gov-review/rules/adversarial-checklist.md` | `guard-maker-checker-separation`, `guard-role-least-privilege`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `adversarial_method_or_5whys`, `formal_spec_verifier` |
| 10 | `[0-token]` | Kiểm đã gọi `1gov-review`, xác thực `review_packet` đặc tả SDD & điều tuyến có trần retry | `1gov review dispatch --workflow stage1-plan.yaml --verify-mandatory-skills --enforce-fraud-breaker --require-five-whys` | — | **`v0-mandatory-skill-usage`**, `v0-handoff-schema-guard`, `guard-lifecycle-breaker`, `guard-state-checkpoint` · `approved` / `approved_with_residual_waiver` / `rejected_technical` / `ask_owner` / `route_to_inbox` / `pause_checkpoint` / `confirmed_fraud` |
| 11 | `[Chủ nhân]` | Cổng chuyển Khâu 1 → Khâu 2 | `A1`/`A2`: hỏi Chủ nhân · `A3`/`A4`: tự tiếp kèm nhãn khôi phục | — | `guard-red-line-and-tag`, `guard-state-checkpoint` |

---

### Khâu 2 — Thực Thi Tự Trị Theo Lát Cắt Dọc

#### Luồng 4: `stage2/build` — Thi Công Lát Cắt Dọc Trong Vùng Cô Lập
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-build` *(chạy cho cả `S`, `M`, `L`; vô hình với Chủ nhân; gọi lẻ `/1gov-build` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-build/`):** `scripts/stack-worktree.py` *(cắt gọt từ `pstack`)* + `rules/terse-exec.md` *(cắt gọt từ `caveman`)* + `scripts/honesty-gate.py`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng tại bước & Khe cắm ngoài |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` | Đo phần cứng, tạo worktree (bắt buộc `M`/`L`/song song; `S` tuần tự dùng nhánh hiện tại), kiểm hợp đồng song song, tính giao tập `write_scope = (3B ∩ phiếu) \ vùng cấm` & lắp Capsule | `1gov worktree prepare --role builder --build-capsule --inject-traps --check-parallel-contracts` | `[Lớp 5 tự chạy]` `1gov-build/scripts/stack-worktree.py` | `guard-hardware-headroom`, `guard-role-least-privilege`, `v0-parallel-contract-schema`, `v1-write-scope-and-worktree`, `v0-capsule-and-index-guard`, `v0-trap-memory-cap` |
| 2 | `[0-token]` *(Chỉ `M`/`L`)* | Cập nhật tăng tiến Bản đồ Mã Sống trước thi công | `1gov codemap refresh --incremental` | `[Lớp 5 tự chạy]` `1gov-explore/scripts/codemap-pack.py` | `v0-live-codemap-refresh` |
| 3 | `[Suy nghĩ]` | Viết mã lát cắt dọc nối điểm vào thật + kiểm thử & cặp chỉ số đối trọng *(Lớp 5 tự tiêm `brownfield-characterization.md` / `infra-retry.md` khi kích hoạt)* | `builder` | `[Agent bắt buộc gọi]` `1gov-build/rules/terse-exec.md` | `v1-destructive-cmd-guard`, `v1-untrusted-data-fence`, `guard-ecosystem-side-effect`, `guard-budget-limits` · Slot ngoài `<= workspace_write`: `domain_build_or_ui_helper` |
| 4 | `[0-token]` | **Cổng `V1` (mọi `S`/`M`/`L`):** Đối chiếu phạm vi ghi, phân cỡ thực tế, chạy biên dịch/kiểu/hợp đồng, lint kiến trúc/chú thích/dấu chấm phẩy 0-token (`v1-arch-and-comment-lint`), bí mật, vệ sinh công khai, trung thực mã, baseline, khóa test cũ & thu hồi tiến trình con | `1gov gate run --rigor V1 --verify-write-scope --classify-risk --reap-children` | `[Lớp 5 tự chạy]` `1gov-build/scripts/honesty-gate.py` | `v1-write-scope-and-worktree`, `v1-external-state-isolation`, `v1-risk-tier-and-salami`, `v1-typecheck-lint-contract`, `v1-arch-and-comment-lint`, `v1-secret-and-spdx-scan`, `v1-public-hygiene`, `v1-code-honesty-and-wiring`, `v1-brownfield-baseline-guard`, `v1-test-integrity-lock`, `guard-lifecycle-breaker` |
| 5 | `[0-token]` *(Chỉ `M`/`L`)* | **Cổng `V2`:** Unit/integration/`ACC-*`, property/fuzzing, độ nhạy đầu vào & cặp chỉ số đối trọng | `1gov gate run --rigor V2 --check-counter-metrics` | — | `v2-unit-integration-acc`, `v2-property-and-counter-metric` |
| 6 | `[0-token]` *(Chỉ `M`/`L` có nhãn)* | **Cổng `V3`/`V4`:** Model Checking / Theorem Proving | `1gov gate run --rigor V3,V4 --impl-phase` | — | `v3-model-check-gate`, `v4-formal-proof-gate` |
| 7 | `[0-token]` *(Chỉ `M`/`L` khi ghép `>= 2` nhánh song song)* | Hợp nhất sóng tác vụ song song rời nhau vào nhánh `1gov/<wave-id>` cô lập (không chạm `main`) & kiểm phạm vi | `1gov worktree integrate --verify-scopes` | `[Lớp 5 tự chạy]` `1gov-build/scripts/stack-worktree.py` | `v1-write-scope-and-worktree`, `v0-parallel-contract-schema`, `guard-role-least-privilege` |
| 8 | `[0-token]` | Kiểm đã gọi `1gov-build`, niêm phong `build_packet`, quét bí mật & lưu checkpoint | `1gov handoff seal --type build_packet --verify-mandatory-skills` | — | **`v0-mandatory-skill-usage`**, `v0-handoff-schema-guard`, `v1-secret-and-spdx-scan`, `guard-state-checkpoint` |

#### Luồng 5: `stage2/debug` — Phân Loại 3 Nhóm Lỗi, Chẩn Đoán Nâng Bậc & Khóa Ratchet
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-debug` *(tự động bật khi bất kỳ cổng/rà soát/nghiệm thu nào thất bại; vô hình với Chủ nhân; gọi lẻ `/1gov-debug` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-debug/`):** `scripts/breaker-triage.py` + `templates/repro-spec.md` + `scripts/ratchet-verify.py`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng & Phân luồng `on_outcome` |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` | Phân loại 3 nhóm lỗi & kiểm trần retry | `1gov breaker evaluate --classify-error --quarantine-on-fraud` | `[Lớp 5 tự chạy]` `1gov-debug/scripts/breaker-triage.py` | `guard-lifecycle-breaker`, `guard-budget-limits`, `guard-state-checkpoint` · `infra_transient` → backoff; `infra_budget_exceeded` → tạm dừng; `tech_budget_exceeded` → `inbox/`; `budget_exceeded` → tạm dừng checkpoint; `confirmed_fraud` → **cách ly pháp y & ngắt mạch chỉ Chủ nhân mở**; `honest_technical` → bước 2 |
| 2 | `[Suy nghĩ]` *(Khi `honest_technical`)* | Chẩn đoán gốc rễ ở bậc nâng cấp (`models.escalate_tier_on_debug`) & xuất `repro_spec_ref` *(Lớp 5 tiêm `tech-root-cause.md`)* | `debugger` (**chỉ đọc**) | `[Agent bắt buộc gọi]` `1gov-debug/templates/repro-spec.md` | `guard-role-least-privilege`, `v0-capsule-and-index-guard`, `v0-trap-memory-cap`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `diagnostic_or_re_tool` |
| 3 | `[Suy nghĩ]` *(Khi `honest_technical`)* | Triển khai bài kiểm thử hồi quy/quy tắc Ratchet + bản sửa gốc rễ đúng `write_scope` | `builder` *(bậc `standard`)* | `[Agent bắt buộc gọi]` `1gov-build/rules/terse-exec.md` | `v1-write-scope-and-worktree`, `v1-destructive-cmd-guard`, `guard-budget-limits` |
| 4 | `[0-token]` *(Khi `honest_technical`)* | Xác minh `ratchet_proofs[]` (`exit != 0` trước sửa, `exit == 0` sau sửa), kiểm đã gọi skill lõi, khóa test cũ & niêm phong `debug_packet` | `1gov ratchet verify --require-fail-before-pass --verify-write-scope --verify-mandatory-skills --rerun-gates` | `[Lớp 5 tự chạy]` `1gov-debug/scripts/ratchet-verify.py` | **`v0-mandatory-skill-usage`**, `v2-ratchet-fail-before-pass`, `v1-write-scope-and-worktree`, `v1-test-integrity-lock`, `v1-secret-and-spdx-scan`, `v0-handoff-schema-guard`, `guard-state-checkpoint` |

#### Luồng 6: `stage2/review` — Rà Soát Nội Bộ Độc Lập Theo Diff
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-review` *(tự chạy cho mọi `M`/`L` & tích lũy `S`; vô hình với Chủ nhân; gọi lẻ `/1gov-review` tùy chọn trên mọi PR)*.
- **Ruột đóng gói sẵn (`skills/1gov-review/`):** `scripts/diff-capsule.py` + `rules/adversarial-checklist.md`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng & Phân luồng |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` | Xác minh tách vai làm–kiểm & đóng gói diff sạch tước văn xuôi bên làm | `1gov capsule build --role reviewer --strip-narrative --verify-maker-checker` | `[Lớp 5 tự chạy]` `1gov-review/scripts/diff-capsule.py` | `guard-maker-checker-separation`, `guard-role-least-privilege`, `v0-capsule-and-index-guard`, `v0-handoff-schema-guard` |
| 2 | `[Suy nghĩ]` | Săn lỗi ẩn, mã lách tinh vi, kiểm characterization test, kiểm `ACC-*` cỡ `M` & gắn `confirmed_fraud` nếu gian lận | `reviewer` (**chỉ đọc**) | `[Agent bắt buộc gọi]` `1gov-review/rules/adversarial-checklist.md` | `guard-role-least-privilege`, `guard-ecosystem-side-effect`, `v1-untrusted-data-fence` · Slot ngoài `read_only`: `security_or_static_auditor` |
| 3 | `[0-token]` | Kiểm đã gọi `1gov-review`, xác thực `review_packet` & phân luồng | `1gov review dispatch --verify-mandatory-skills --enforce-fraud-breaker` | — | **`v0-mandatory-skill-usage`**, `v0-handoff-schema-guard`, `guard-lifecycle-breaker`, `v1-secret-and-spdx-scan`, `guard-state-checkpoint` · `approved` / `approved_with_residual_waiver` / `confirmed_fraud` / `rejected_technical` / `builder_disputes_scope` / `ask_owner` / `route_to_inbox` / `pause_checkpoint` |
| 4 | `[Suy nghĩ]` *(Khi khiếu nại phạm vi, tối đa 1 lượt)* | Lớp 5 tiêm `scope-appeal.md` để `builder` nộp 1 `appeal_packet` *(cấm vượt `V0`–`V4`, Ranh Giới Đỏ hay gian lận)* | `builder` | `[Agent bắt buộc gọi]` `1gov-build/rules/terse-exec.md` | `guard-lifecycle-breaker`, `v0-handoff-schema-guard`, `v1-secret-and-spdx-scan` · Điều tuyến theo `A1`–`A4` |

#### Luồng 7: `stage2/verify` — Nghiệm Thu Độc Lập Hai Pha Trên Sản Phẩm Thật
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-verify` *(tự chạy cho mọi thay đổi cỡ `L` và cỡ `M` có UI/`screenshot_and_log`; vô hình với Chủ nhân; gọi lẻ `/1gov-verify` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-verify/`):** `scripts/phase1-seal.py` + `rules/domain-evidence-matrix.md`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng & Phân luồng |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` | Xác minh tách vai làm–kiểm & cấp ngữ cảnh Pha 1 **mù hoàn toàn với hồ sơ bên làm** | `1gov verify prepare-phase1 --blind-to-builder-logs --verify-maker-checker` | `[Lớp 5 tự chạy]` `1gov-verify/scripts/phase1-seal.py` | `guard-maker-checker-separation`, `guard-role-least-privilege`, `guard-verify-two-phase-seal`, `v0-capsule-and-index-guard` |
| 2 | `[Suy nghĩ]` | **Pha 1 (Độc lập):** Vận hành sản phẩm thật theo `ACC-*`, thu bằng chứng nhẹ đúng miền *(ảnh+log mặc định cho UI; trace API; stdout/exit CLI; chỉ số AI; dry-run hạ tầng; chỉ quay media ngắn khi chuyển động/âm thanh là tính năng lõi)* | `verifier` | `[Agent bắt buộc gọi]` `1gov-verify/rules/domain-evidence-matrix.md` | `guard-ecosystem-side-effect`, `v1-untrusted-data-fence`, `guard-budget-limits` · Slot ngoài `read_only`: `domain_verifier_browser_or_probe` |
| 3 | `[0-token]` | Quét bí mật, băm SHA-256, kiểm đã gọi `1gov-verify` & **niêm phong Pha 1** | `1gov verify seal-phase1 --scan-secrets --hash-evidence --verify-mandatory-skills` | `[Lớp 5 tự chạy]` `1gov-verify/scripts/phase1-seal.py` | **`v0-mandatory-skill-usage`**, `guard-verify-two-phase-seal`, `v1-secret-and-spdx-scan`, `v0-handoff-schema-guard`, `guard-state-checkpoint` |
| 4 | `[Suy nghĩ]` | **Pha 2 (So chéo):** Mở hồ sơ nội bộ so chéo bản niêm phong Pha 1; liệt kê `escaped_defect_ids` | `verifier` | `[Agent bắt buộc gọi]` `1gov-verify/rules/domain-evidence-matrix.md` | `guard-verify-two-phase-seal`, `v0-handoff-schema-guard` |
| 5 | `[0-token]` | Thu hồi tiến trình thử nghiệm; phân luồng `pass` / `confirmed_fraud` / `escaped_defects` (`stage2/debug` khóa Ratchet) / `builder_disputes_scope` | `1gov verify finalize --reap-children` | — | `guard-lifecycle-breaker`, `guard-state-checkpoint` |
| 6 | `[Suy nghĩ]` *(Khi khiếu nại phạm vi, tối đa 1 lượt)* | Lớp 5 tiêm `scope-appeal.md` để `builder` nộp 1 `appeal_packet` | `builder` | `[Agent bắt buộc gọi]` `1gov-build/rules/terse-exec.md` | `guard-lifecycle-breaker`, `v0-handoff-schema-guard`, `v1-secret-and-spdx-scan` · Điều tuyến theo `A1`–`A4` |

#### Luồng 8: `stage2/converge` — Hội Tụ Vĩ Mô, Chống Xé Lẻ, Trọng Tài `A4`, Dọn Dẹp & ROI
- **Cơ quan lõi tự động trong `/1gov`:** `1gov-converge` *(tự chạy trước mọi lần hợp nhất & cuối cột mốc; vô hình với Chủ nhân; gọi lẻ `/1gov-converge` tùy chọn)*.
- **Ruột đóng gói sẵn (`skills/1gov-converge/`):** `scripts/roi-and-gc.py` + `templates/milestone-brief.md`.

| # | Loại | Bước vận hành | Ai / Lệnh Lớp 5 | Cơ quan & Ruột lõi Bắt buộc (`mandatory_internal_skills`) | Cổng tại bước |
| --- | --- | --- | --- | --- | --- |
| 1 | `[0-token]` *(Chỉ `M`/`L` khi nhánh sau nền)* | Rebase worktree cô lập lên đầu nhánh nền mới nhất trước khi tái kiểm hợp nhất *(tự hủy sạch nếu xung đột)* | `1gov worktree rebase --onto main` | `[Lớp 5 tự chạy]` `1gov-build/scripts/stack-worktree.py` | `v1-write-scope-and-worktree`, `guard-role-least-privilege` |
| 2 | `[0-token]` | Tái kiểm mọi cổng, **chống xé lẻ cỡ `S` (`LAW-10.2`)**, ngoại lệ `LAW-05`, đồng bộ `V0`, kiểm đã gọi đủ skill lõi, vệ sinh công khai, lint kiến trúc/chú thích 0-token & vệ sinh tệp gốc CLI | `1gov merge complete --verify-waivers --verify-all-gates --check-anti-salami --verify-mandatory-skills --record-s-merge` | — | `guard-waiver-auth-expiry`, `v1-risk-tier-and-salami`, `v1-external-state-isolation`, `v0-sync-governance`, `v0-runtime-binding-caps`, **`v0-mandatory-skill-usage`**, `v0-cli-root-hygiene`, `v1-secret-and-spdx-scan`, `v1-public-hygiene`, `v1-arch-and-comment-lint` |
| 3 | `[Suy nghĩ]` *(Chỉ khi `A4` có kháng cáo)* | Trọng tài độc lập bậc `deep` phân xử đơn kháng cáo phạm vi nhận thức kèm nhãn khôi phục Git *(cấm vượt `V0`–`V4`, Ranh Giới Đỏ hay gian lận)* | `arbitrator` | `[Agent bắt buộc gọi]` `1gov-converge/templates/milestone-brief.md` *(Lớp 5 tiêm `scope-appeal.md`)* | `guard-lifecycle-breaker`, `guard-red-line-and-tag`, `v0-handoff-schema-guard` |
| 4 | `[Suy nghĩ]` *(Chỉ `M`/`L` đến kỳ)* | **Hội tụ Vĩ mô:** Đối chiếu tổng thể sản phẩm chạy thật với mục tiêu gốc & Việc không làm | `orchestrator` | `[Agent bắt buộc gọi]` `1gov-converge/templates/milestone-brief.md` | `v0-capsule-and-index-guard`, `v0-handoff-schema-guard` |
| 5 | `[0-token]` *(Chỉ `M`/`L` đến kỳ)* | **Hội tụ Hai Lớp Khóa Tiền Tố:** Đối chiếu mã nguồn thực tế vs đặc tả, bảo toàn bất biến tiền tố Khâu 1 & nối `TASK-CONV-*` trong trần vòng | `1gov converge assess --apply-append` | — | `v0-handoff-schema-guard`, `guard-state-checkpoint` |
| 6 | `[0-token]` | Đồng bộ bảng tiến độ tự động, tính **Zero-Tax ROI** *(khóa cứng `deterrence_class: true`)*, rà soát vệ sinh công khai & dọn tệp tạm an toàn *(bảo vệ vùng đang chạy, `inbox/`, cách ly pháp y, bằng chứng niêm phong)* | `1gov converge finalize --sync-progress --emit-roi --safe-gc` | `[Lớp 5 tự chạy]` `1gov-converge/scripts/roi-and-gc.py` | `v0-progress-table-sync`, `telemetry-zero-tax-roi`, `guard-safe-gc-lock`, `guard-state-checkpoint`, `v1-public-hygiene` |
| 7 | `[Chủ nhân]` *(Chỉ `M`/`L`)* | Báo cáo gọn cột mốc, trình Hộp thư (`1gov inbox`) & đề xuất tinh gọn Zero-Tax *(cỡ `S` tự động bỏ qua)* | `A1`/`A2`: hỏi Chủ nhân · `A3`: gom vào `inbox/` · `A4`: bàn giao cuối kèm nhãn khôi phục | — | `guard-red-line-and-tag` |

---

## 4. Giao Thức Bàn Giao Không Thuyết Phục & Sổ Tay Ngoại Lệ

### 4.1. Gói bàn giao có cấu trúc chặt (`schemas/handoff.schema.json`)
Mọi bàn giao giữa 2 vai trò Agent đi qua vỏ bọc JSON thống nhất gồm **10 loại `handoff_type`**, mỗi loại có **trường `payload` định kiểu riêng (`additionalProperties: false`)** và trường bắt buộc **`invoked_internal_skills[]`** (để cổng `v0-mandatory-skill-usage` xác minh Agent & Lớp 5 thật sự đã chạy đúng cơ quan lõi thay vì làm chay):
- **Cấm văn xuôi thuyết phục:** Mọi trường tóm tắt bị khóa cứng `<= 160` ký tự; hỗ trợ nhiều chứng cứ trong 1 lượt sửa qua mảng `ratchet_proofs[]` (`regression_test` hoặc `automated_rule`, buộc `failed_before_exit_code != 0` và `passed_after_exit_code == 0`), mảng `ratchet_exemptions[]` *(chỉ hợp lệ khi `from_role == "reviewer"`, cấm `builder` tự miễn)*, và `evidence_refs[].subject_id` hỗ trợ `ACC-*`, `SPIKE-*`, `DEF-*` đã quét bí mật (`secret_scanned: true`).
- **Ràng buộc an toàn chéo (`allOf`):** Trạng thái `quarantined_fraud` bắt buộc kèm ít nhất 1 lỗi `confirmed_fraud`; `verify_phase1_seal` bắt buộc có `seal_hash` SHA-256 hợp lệ.
- **Phân tầng phòng ngừa 4 bậc (`v0-four-tier-prevention-gate`) & phiên rà soát (`reviewer_session`):** Các gói `discover_packet`, `plan_packet`, `build_packet`, `debug_packet` (kỹ thuật) và `review_packet` (có lỗi) mang `prevention_tier` theo thứ tự chặt `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only` (chỉ cho phép `tier4_prose_only` trên hạng mục tài liệu thuần có `pure_doc_deliverable: true` và giải trình thực chất `tier4_justification`); `review_packet.payload.reviewer_session` ghi nhận định danh phiên người kiểm cho đối chiếu tách vai làm–kiểm.

### 4.2. Bốn Sổ Tay Ngoại Lệ tự động tiêm theo nhu cầu (`prompts/on-error/`, `6–9` dòng/tệp)
1. `infra-retry.md`: Giãn cách thử lại lỗi mạng/rate-limit trong `max_infra_retries`, cấm sửa code sản phẩm để che lỗi hạ tầng.
2. `tech-root-cause.md`: Quy trình 2 nhịp `debugger` (chỉ-đọc truy gốc rễ & `repro_spec_ref`) → `builder` (viết Ratchet fail-trước/pass-sau & bản sửa sạch).
3. `scope-appeal.md`: Điều kiện kháng cáo 1 lượt cho `builder`, cấm vượt cổng cứng, định tuyến `A1`/`A2` → Chủ nhân, `A3` → `inbox/`, `A4` → `arbitrator`.
4. `brownfield-characterization.md`: Khóa hành vi mã cũ chưa có kiểm thử bằng 1 commit kiểm thử bảo toàn riêng trước khi áp thay đổi mới.

---

## 5. Cơ Thể Nội Tại Đóng Gói Sẵn vs. Khe Cắm Trang Bị Ngoài

### 5.1. Cơ Thể Lõi Đóng Gói Sẵn (`skills/1gov*/` — Cài 1 lần chạy ngay, 9 Skill + 21 bộ phận ruột)
Toàn bộ 9 cơ quan dưới đây **nằm sẵn bên trong plugin `1gov`**, tự động vận hành bắt buộc bên dưới `/1gov` mà Chủ nhân không cần quan tâm sự tồn tại của chúng. Mọi phần tinh túy cắt gọt đều được đóng gói trực tiếp thành **21 tệp ruột chạy sẵn** (`scripts/`, `templates/`, `rules/`) ngay trong `skills/1gov-*/`, đi kèm đầy đủ thông báo bản quyền & giấy phép mã nguồn mở gốc trong [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) và `licenses/`:

| Cơ quan lõi (`skills/`) | 21 Bộ phận ruột đóng gói sẵn (`scripts/` · `templates/` · `rules/`) | Nguồn cắt gọt *(chỉ để ghi công tác giả)* | Cách hoạt động trong `/1gov` |
| --- | --- | --- | --- |
| **`1gov`** *(Thần kinh trung ương)* | Bộ định tuyến dây chuyền 8 cơ quan theo `S`/`M`/`L` & `A1`–`A4` | Kiến trúc lõi 1GOV | Cổng duy nhất Chủ nhân cần nói chuyện |
| **`1gov-discover`** *(Định hình)* | `templates/vision-roadmap.md` · `rules/high-leverage-interview.md` | Cắt gọt từ `BMAD-METHOD` | Tự động bắt buộc ở Khâu 1.1 |
| **`1gov-explore`** *(Đôi mắt soi repo)* | `scripts/codemap-pack.py` · `scripts/dep-graph.py` · `templates/impact-and-spike.md` | Cắt gọt từ `repomix` + `graphify` | Lớp 5 tự chạy 2 script 0-token & ép `scout` dùng ở Khâu 1.2 |
| **`1gov-plan`** *(Bộ não SDD)* | `templates/requirements.md` · `design.md` · `tasks-contracts.md` · `scripts/sdd-trace-check.py` | Cắt gọt từ Kiro SDD + `spec-kit` | Tự động bắt buộc 3 bước `V0` xen kẽ ở Khâu 1.3 |
| **`1gov-build`** *(Đôi tay thi công)* | `scripts/stack-worktree.py` · `rules/terse-exec.md` · `scripts/honesty-gate.py` | Cắt gọt từ `pstack` + `caveman` | Lớp 5 tự chạy worktree/honesty & ép `builder` theo kỷ luật gọn ở Khâu 2.1 |
| **`1gov-debug`** *(Hệ miễn dịch)* | `scripts/breaker-triage.py` · `templates/repro-spec.md` · `scripts/ratchet-verify.py` | Cốt lõi 1GOV | Tự bật khi có lỗi ở Khâu 2 |
| **`1gov-review`** *(Mắt phản biện)* | `scripts/diff-capsule.py` · `rules/adversarial-checklist.md` | Cốt lõi 1GOV | Tự bật cho mọi `M`/`L` & tích lũy `S` |
| **`1gov-verify`** *(Kiểm định 2 pha)* | `scripts/phase1-seal.py` · `rules/domain-evidence-matrix.md` | Cốt lõi 1GOV | Tự bật cho mọi thay đổi cỡ `L` và cỡ `M` có UI |
| **`1gov-converge`** *(Hội tụ & ROI)* | `scripts/roi-and-gc.py` · `templates/milestone-brief.md` | Cốt lõi 1GOV | Tự bật trước mọi hợp nhất & cuối cột mốc |

### 5.2. Khe Cắm Trang Bị Mở Bên Ngoài (`schemas/ecosystem-slot.schema.json`)
Hoàn toàn tách biệt với cơ thể lõi: bất kỳ Skill độc lập hoặc MCP chuyên biệt nào đã cài riêng trên máy Chủ nhân (dịch ngược, thẩm mỹ giao diện, trình duyệt, nghiên cứu web, cơ sở dữ liệu, `Lean 4`/`TLA+`...) đều gắn thêm được vào `ecosystem_slots` mà **không bao giờ là điều kiện bắt buộc để `1gov` hoạt động**. Mọi trang bị ngoài đi qua **3 rào chắn cứng Lớp 5 (`LAW-17.3`)**:
1. **Phân tầng tác dụng phụ tại `pre_action`:** `read_only` / `workspace_write` / `external_side_effect` đối chiếu `max_side_effect_class` của vai trò 3B; mọi `external_side_effect` bị chặn cứng trừ khi Chủ nhân cấp phép tường minh trong `.1gov/policy.yaml` hoặc duyệt trực tiếp.
2. **Cách ly dữ liệu không tin cậy & quét bí mật:** `untrusted_output_isolation: true` và `secret_scan_output: true`.
3. **Hạ cấp không sập ngầm:** Dựa trên `availability_probe` để tự lùi về cơ thể lõi (`degrade_to_core`), cảnh báo bỏ qua (`warn_and_skip`) hoặc báo tên công cụ còn thiếu cho Chủ nhân (`block_and_ask_owner`).

---

## 6. Bảng Nút Cấu Hình Dự Án (`.1gov/policy.yaml`) & Giao Tiếp Liên Lớp

### 6.1. Các nút tùy biến dự án (`config/policy.default.yaml` ↔ 51 điều khoản `laws.registry.json`)

| Nhóm cấu hình | Nút điều chỉnh chính cho từng dự án | Mặc định chuẩn |
| --- | --- | --- |
| **Tự trị (`autonomy`)** | `mode` (`A1`–`A4`), chu kỳ hội tụ vĩ mô, trần vòng hội tụ `max_convergence_rounds`, cô lập mạng `network_isolated`, tự gắn nhãn khôi phục Git | `A2` · mỗi `3` chặng · tối đa `2` vòng · `network_isolated: false` · bật nhãn |
| **Mô hình (`models`)** | Ánh xạ 3 bậc `fast` / `standard` / `deep` sang bất kỳ hãng AI nào; nâng bậc debug & trọng tài `A4` | `auto`/`default` · debug/trọng tài = `deep` |
| **Ngân sách (`budgets`)** | Trần token/tác vụ, chi phí/phiên, phút, bước tool; `max_tech_retries` & `max_infra_retries` riêng | `120K` tok · `$15` · `45`p · `2` tech / `3` infra |
| **Trần chống phình (`size_caps`)** | Trần dòng tệp Agent cài sẵn, `SKILL.md`, tệp gốc CLI, Context Capsule, ngưỡng cắt `INDEX`, trần bẫy tiêm | `120`L Agent · `80`L Skill/CLI · `16K` tok · `250`L `INDEX` · `<= 5` bẫy |
| **Rủi ro & `V3`/`V4` (`risk_tiers`)** | Ngưỡng `S`/`M`/`L`, chống xé lẻ `S`, `protected_zones`, đường dẫn ép cứng `V3`/`V4` | `S <= 3` tệp/`80`L · `M <= 15` tệp/`500`L · `4` lượt `S` |
| **Chất lượng & Brownfield (`code_quality`)** | Trần dòng tệp/hàm mới, baseline mã cũ, bắt buộc characterization test, tần suất Live Code Map | `400`L tệp · `80`L hàm · bật baseline & characterization |
| **Bảo mật & Ngoại lệ (`security`)** | Trình quét bí mật, kiểm SPDX, hộp cát ngoại tuyến `offline_sandbox`, bắt buộc che bí mật ở tệp ngoài Git (`const: true`), ký duyệt ngoại lệ cục bộ, sàn tách vai `min_maker_checker_tier` (`MC-1`–`MC-3`) | `auto` · bật SPDX · `offline_sandbox: false` · bắt buộc redact · `MC-3` |
| **Vệ sinh công khai (`public_hygiene`)** | Cổng `v1-public-hygiene`: chặn đường dẫn cá nhân, mã theo dõi nội bộ (`block_internal_tokens`), tham chiếu test nội bộ (`block_internal_test_refs`), email cá nhân khi phát hành (`block_personal_emails_on_release`), danh sách tác giả cho phép/cấm | bật đường dẫn & token & email phát hành · danh sách rỗng |
| **Lint kiến trúc, chú thích & phòng ngừa 4 tầng (`lint`)** | Cổng `v1-arch-and-comment-lint` & `v0-four-tier-prevention-gate`: `write_hook_enabled`, `comment_max_ratio`, `block_narrating_comments`, `block_inline_semicolons`, `banned_apis_enabled`, `banned_apis_allowlist` *(chỉ Chủ nhân cấu hình)*, `layer_boundaries_enabled`, `canonical_layer_pairs`, `custom_layer_rules`, `layer_hierarchy`, `enforce_four_tier_prevention` | bật hook & lint · chú thích `<= 5%` · cấm `;` nội dòng · `allowlist` rỗng · bật 4 tầng |
| **Kiểm chứng (`verification`)** | Hồ sơ bằng chứng theo miền, `browser_allowed_origins`, `browser_proxy_mode` (`fallback_only`/`disabled`), chỉ media khi lõi, Ratchet fail-trước/pass-sau (`const: true`), timeout `V0`–`V4` | `auto` · proxy `fallback_only` · bắt buộc Ratchet |
| **Phần cứng (`hardware`)** | Ngưỡng RAM rảnh tối thiểu, đĩa trống tối thiểu, tải CPU, trần luồng song song, trần lưu worktree tạm | `1024 MB` RAM · `2048 MB` đĩa · `<= 2` luồng |
| **Hệ sinh thái (`ecosystem`)** | Tự khám phá slot `read_only`, cầu nối bản địa `cli_native_enabled`, `disabled_cli_native_slots`, danh sách cho phép `external_side_effect`, hành vi khi thiếu công cụ ngoài | bật `read_only` & `cli_native` · `degrade_to_core` |
| **Tài liệu & ROI (`docs`, `telemetry`)** | Đường dẫn 3 cuốn hồ sơ dự án, thư mục lưu trữ, cửa sổ đánh giá Zero-Tax ROI | `docs/PROJECT-OVERVIEW.md` · `2` cột mốc · overhead `<= 20%` |

### 6.2. Liên kết trực tiếp với Hạ tầng Lớp 5 (`1gov`) & Nhân sự Lớp 3B (`roles/`)
- **Bộ lệnh 0-token Lớp 5 (`1gov`):** `1gov preflight`, `codemap refresh`, `spike prepare|check`, `gate run --rigor V0..V4`, `worktree prepare|integrate|rebase|verify-scope|status|teardown`, `capsule build`, `handoff seal`, `breaker evaluate|unlock-fraud`, `ratchet verify`, `review dispatch`, `verify prepare-phase1|seal-phase1|verify-seal|finalize`, `merge precheck|complete`, `converge finalize`, `inbox`, `waiver`, `ecosystem`, `budget`, `roles`, `workflow`, `guard-cmd`, `guard-tool`, `skill-smoke`, cùng trình đóng gói đa CLI tự cài 1 lần trọn bộ.
- **8 Vai trò Nhân sự Lớp 3B (`roles/*.yaml`):** `orchestrator`, `architect`, `scout`, `builder`, `debugger`, `reviewer`, `verifier`, `arbitrator` *(mô tả chi tiết trách nhiệm, mục tiêu, quyền hạn & nguồn lực tại cuốn Hồ sơ Tổ chức & Nhân sự độc lập)*.
