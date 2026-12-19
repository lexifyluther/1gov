# HẠ TẦNG THỰC THI LỚP 5 — BỘ MÁY 0-TOKEN `1gov`

- **Phiên bản:** `2.4`
- **Vị trí trong kiến trúc 1GOV:** **Khối B · Lớp 5 — Hạ tầng Thực thi Tất định (0-Token)** *(Đọc liền mạch cho Chủ nhân và Con người để hiểu, cài đặt và vận hành bộ công cụ dòng lệnh `1gov`, kho trạng thái ngoài cây mã nguồn, Thang Cổng `V0`–`V4`, mô hình đảm bảo trung thực và Trình Đóng Gói Đa CLI).*
- **Căn cứ pháp lý:** [Hiến pháp 1GOV v2.4](01-CONSTITUTION.md) · [Bộ Luật 1GOV v2.4](02-LAWS.md) · [Playbook Tổng quát 1GOV v2.4](03-PLAYBOOK-OVERVIEW.md) · [Bất biến Hình thức & Chứng minh Toán học](04-FORMAL-INVARIANTS.md).
- **Yêu cầu môi trường:** **Python 3.9+ chỉ dùng thư viện chuẩn (`0` gói `pip`)** · Git · không chạy tiến trình nền (daemon) · chạy ngay trên macOS, Linux & Windows (`install.sh`, `install.ps1`, `bin/1gov.cmd`).

---

## 1. Triết Lý Thiết Kế: Đẩy Phần Tất Định Xuống 0-Token & Cài 1 Lệnh Chạy Ngay

Hạ tầng Lớp 5 hiện thực hóa nguyên tắc **Cài sẵn Vật lý (*Runtime Binding*, `LAW-02.2`)**: mọi kiểm tra máy móc, đối chiếu đồng bộ, cô lập worktree, đóng gói ngữ cảnh, quét bí mật, tính cỡ rủi ro và kiểm cổng `V0`–`V4` đều chạy bằng mã Python tất định **tốn 0 token suy luận** và mang đặc tính **fail-closed** (lỗi, thiếu thông số bắt buộc, hoặc thiếu công cụ/lệnh xác minh → chặn cứng, tuyệt đối không giả pass).

### Cài đặt 1 phát duy nhất (`./install.sh` trên macOS/Linux · `.\install.ps1` trên Windows)
Cài toàn cục mặc định 1 lần cho cả 6 Code CLI (tự bỏ qua hoàn toàn các repo không dùng 1GOV), cài riêng một CLI (`claude-code | codex | cursor | gemini-cli | antigravity | opencode`), cài cục bộ theo dự án (`--scope project --target ...`), hoặc xem trước thuần không ghi đĩa và không `chmod` (`--dry-run` / `-DryRun`):

```bash
./install.sh
./install.sh --cli antigravity
./install.sh --scope project --cli all --target /duong/dan/du-an
./install.sh --dry-run
# Windows PowerShell:
.\install.ps1
.\install.ps1 -Cli antigravity -DryRun
```

Trong một lệnh duy nhất, `install.sh` tự thực hiện 4 việc liền mạch (bỏ qua mọi ghi đĩa/`chmod` khi truyền `--dry-run`):
1. Cấp quyền thực thi cho `bin/1gov` và gắn symlink `--install-bin/1gov` (mặc định `~/.local/bin/1gov`).
2. Chạy `1gov bind` cài đủ **8 cấu hình Agent** (`tools` bọc ngoặc kép chuẩn YAML), **9 Skill lõi `skills/1gov*/` kèm trọn 21 tệp ruột (`scripts/`, `templates/`, `rules/`)** cùng thư viện lõi chia sẻ `_shared/onegov/` (để mọi skill cài ra chạy độc lập không cần thư mục plugin gốc), sinh shim hook fail-closed và **nối hook thật an toàn** (hỗ trợ JSONC, merge không ghi đè cấu hình hiện có) vào CLI mục tiêu (kèm plugin gốc `plugin.json` + `hooks.json` cho Antigravity). Hook `.git/hooks/pre-commit` và `.git/hooks/pre-push` là **tùy chọn (`--with-git-hook`)** và không bao giờ ghi đè `.husky` / `.githooks` nếu chưa có `--force`.
3. Xác minh toàn bộ YAML frontmatter của mọi tệp Agent vừa cài parse sạch bằng `onegov.yamlish`.
4. Chạy ngay `1gov skill-smoke all` để xác minh tất cả 9 Skill, 21 tệp ruột và 10 script lõi chạy được ngay trước khi bàn giao.

Khởi tạo `.1gov/policy.yaml` cho một repo mới, tùy chọn gắn cặp Git hook hợp nhất `pre-commit` (`V1 --staged`) và `pre-push` (`V1 --public-release-check`) bằng `--with-git-hook`, sau đó kiểm tra tiền điều kiện:

```bash
1gov init --repo /duong/dan/du-an
1gov init --repo /duong/dan/du-an --with-git-hook
1gov preflight --stage discover --repo /duong/dan/du-an
```

---

## 2. Sơ Đồ Thành Phần `engine/onegov/` (Một Nguồn Chân Lý, Không Trùng Lặp)

Toàn bộ bộ máy Lớp 5 gồm **85 mô-đun** nằm trong `engine/onegov/` (đăng ký 1:1 trong đồ thị 6 tầng không chu trình `ENGINE_LAYER_MAP` `L0`–`L5`, đóng gói chặt **30 tệp** `_SHARED_ENGINE_FILES` thuộc `L0`–`L2` vào `_shared/onegov/`, mỗi tệp tuân thủ trần `<= 380` dòng, hàm `<= 75` dòng theo `LAW-11.3`, cấm dấu chấm phẩy nội dòng `;`, 0 phụ thuộc `pip`, 0 hàm thừa):

```text
1gov/
├── bin/1gov                      # Wrapper thực thi mỏng đưa engine/ vào sys.path (macOS/Linux)
├── bin/1gov.cmd                  # Wrapper thực thi mỏng tương đương cho Windows CMD/PowerShell
├── install.sh / install.ps1      # Bộ cài đặt 1 phát (POSIX & Windows) + xác minh YAML frontmatter + skill-smoke all
└── engine/onegov/
    ├── __init__.py               # VERSION ("2.4.2") và PLUGIN_ROOT chuẩn
    ├── platform_compat.py        # Tương thích đa nền tảng L0 (khóa tệp fcntl/msvcrt, O_BINARY, RAM/đĩa Windows, trích exe, so đường dẫn nhạy hoa-thường, UTF-8 subprocess)
    ├── glob_algebra.py           # Đại số glob POSIX chính xác (regex không vượt `/`, chồng chéo đoạn, đối xứng dấu `/` cuối I15.1, bao hàm NFA powerset `glob_is_subset`)
    ├── targets.py / targets_patch.py  # Nguồn chân lý đường dẫn, URI RFC 8089, khớp glob an toàn, lọc nhị phân tin cậy hậu-CWD & bộ trích đích bản vá an toàn (PEP 420 `_shared/onegov/`)
    ├── common.py / common_git.py / common_redact.py  # Nguồn chân lý dùng chung cho engine & 9 skills (redact_secrets, atomic I/O, Git cô lập an toàn, state_lock, HMAC)
    ├── yamlish.py                # Bộ đọc YAML thuần stdlib (hỗ trợ BOM UTF-8, luồng nhiều dòng, chặn khóa trùng, chuỗi thiếu ngoặc đóng, `---` giữa tài liệu)
    ├── schema_check.py           # Bộ kiểm lược đồ JSON Draft 2020-12 (neo \A...\Z, phân biệt số/bool chặt, additionalProperties: false)
    ├── state.py / state_waivers.py  # Kho trạng thái ngoài dùng chung common.state_lock (checkpoint tuyến tính, inbox, fraud locks, biên lai, anti-salami, sổ ngoại lệ LAW-05 có archive-revoked)
    ├── budget.py / budget_clock.py  # Cưỡng chế 4 trần ngân sách đơn điệu (LAW-04.1), đồng hồ trừ khoảng tạm dừng ký HMAC & thời hạn Spike bắt buộc (LAW-06.2)
    ├── router_receipts.py / router.py  # Xác thực biên lai HMAC, dấu 5-Whys & điều phối đồ thị trạng thái 8 workflows/*.yaml (fail-closed nhãn lạ)
    ├── hardware.py / display_isolation.py  # Đo RAM/đĩa/CPU đồng bộ 0 daemon (macOS/Linux/Windows) & cô lập hiển thị `shell=False` đa nền tảng (LAW-16)
    ├── capsule.py / owner_profile.py  # Đóng gói Context Capsule (Prefix tĩnh), sinh INDEX, lọc bẫy, hàng rào untrusted & hồ sơ Chủ nhân (`dev`/`pm_po`/`vibecoder`)
    ├── ecosystem.py / cli_capabilities.py  # Kiểm lược đồ Khe cắm Mở (`config/native-slots.yaml`, 11 khe bản địa), lọc tác dụng phụ `pre_action`, phát hiện CLI bản địa 6 nền tảng
    ├── roles_data.py / roles_lease.py / roles_session.py / roles_project.py / roles_render.py / roles_sync.py / roles_flow.py  # 8 vai trò lõi, RBAC 1gov, thuê phiên, chuyên gia dự án SHA-256 & đồng bộ Cuốn 05
    ├── session_attest.py         # Chứng thực phiên làm–kiểm 3 bậc không daemon (`MC-1`/`MC-2`/`MC-3`) chống hạ cấp & mạo danh bằng sổ HMAC
    ├── public_hygiene.py / public_hygiene_git.py  # Cổng vệ sinh công khai `v1-public-hygiene` (đường dẫn cá nhân, 14 mẫu mã nội bộ, lịch sử Git `--rev-range`)
    ├── guard_flags.py / guard_git_flags.py / guard_shell_tools.py / guard_runners.py / guard_lex.py / guard_role.py / guard_cmd.py  # Rào chắn lệnh vỏ thống nhất RoleCapability (POSIX + Windows cmd/PowerShell)
    ├── guard_cli_native.py / guard_tool.py / guard_tool_policy.py / interactive_guard.py  # 6 rào chắn cầu nối bản địa (`I17`), `1gov guard-tool`, kiểm `v1-runtime-integrity`, bản vá & MCP
    ├── jsonc.py / integrity_rules.py / integrity_checks.py / integrity.py  # Bộ đọc JSONC & hàng rào toàn vẹn hạ tầng 2 tầng `v1-runtime-integrity` (Tầng A/Tầng B SHA-256)
    ├── handoff.py / spec_audit.py / spec_v0.py / spec_converge.py  # Kiểm lược đồ handoff, phòng ngừa 4 tầng, kiểm toán SDD SpecKit 2 tầng (`.specify/` chỉ-đọc) & hội tụ khóa tiền tố Khâu 2.5
    ├── lint_lex.py / lint_lex_polyglot.py / lint_rules.py / lint_rules_js.py / guard_lint_hook.py  # Bộ lint đa ngôn ngữ 0-token (`v1-arch-and-comment-lint`, ranh giới 6 tầng 85 mô-đun, `;`, API cấm)
    ├── formal_builtins.py / formal_engine.py  # Bộ máy chứng minh hình thức tích hợp sẵn 0 phụ thuộc (`8` mô hình V3 & `30` chứng minh V4 trong hộp cát 6 lớp PEP 669 `sys.monitoring`)
    ├── gates.py / gates_sync_checks.py / gates_v1.py / gates_v2.py  # Chính sách dự án, đồng bộ `V0` 7 trục (`6` cuốn sách `v2.4`, `SCHEMA_VERSION` script, `VERSION` phát hành, `109` khóa lá, `42` cổng / `0` cổng ma, `11` khe bản địa) & cổng `V1`–`V4`
    ├── verify_gates.py / verify_ratchet.py / verify_evidence.py / verify_dossier.py / review_dispatch.py / merge_gates.py  # Tiền điều kiện tái nghiệm thu, biên lai Ratchet HMAC, xuất xứ `EP-1/2/3`, hồ sơ `acceptance-dossier` (`I18`), điều tuyến rà soát & cổng hợp nhất
    ├── binder_templates.py / binder_specs.py / binder.py / unbinder.py  # Trình Đóng Gói & Gỡ Cài Đặt Đa CLI (8 Agent <=120L, 9 Skill + 21 ruột + 30 tệp PEP 420 `_shared/onegov` + `_shared/roles`, manifest toàn vẹn)
    └── cli_parser.py / cli_capsule.py / cli_worktree.py / cli_ops.py / cli_flow.py / cli.py  # Điểm vào CLI thống nhất (31 nhóm lệnh, `--json`, mã thoát 0/1/2)
```

---

## 3. Kho Trạng Thái Ngoài Cây Mã Nguồn & Mức Đảm Bảo Trung Thực (`LAW-13.2`, `LAW-05`)

Trong khi `.1gov/policy.yaml` nằm trong Git (thuộc *Vùng Bảo Vệ*), toàn bộ trạng thái vận hành sống **bắt buộc đặt ngoài cây mã nguồn** tại `~/.local/state/1gov/<sha256-12-cua-repo>/` (hoặc ghi đè qua `ONEGOV_STATE_DIR` / `--state-dir`). Hàm `resolve_state_dir()` **chặn cứng (`ValueError`)** nếu kho trạng thái nằm bên trong thư mục dự án. Mọi lệnh CLI tự chuẩn hóa `--repo` về `git rev-parse --show-toplevel` khi chạy trong thư mục con của repo.

| Thư mục / Tệp trong kho ngoài | Vai trò & Rào chắn Bảo vệ |
| --- | --- |
| `checkpoints/latest.json`, `*.json` | Lưu nguyên tử tuyến tính hóa (`state_lock` + `O_EXCL` + `fsync` + `os.replace`, `LAW-04.2`, Bất biến `I10`). |
| `inbox/<item_id>.json` | Hộp thư Chủ nhân cho quyết định `A3`/kháng cáo (tự che bí mật trước khi ghi). Cấm phiên Agent (`ONEGOV_AGENT_SESSION` / `ONEGOV_ROLE!=owner`) tự duyệt. |
| `waivers/waivers.json` | Sổ ngoại lệ `LAW-05`: tách biệt rõ `waivable: true` với `deterrence_class` (`LAW-18`), cưỡng chế trần `max_duration_days` (`30`) & `max_duration_milestones` (`2`) cả lúc tạo và lúc tái kiểm (`I6`), ký `HMAC-SHA256` chống hạ cấp. |
| `salami_ledger.json` | Chống xé lẻ cỡ `S` (`LAW-10.2`, `I5`), khử trùng lặp `commit_sha`; nâng cỡ lên `M`/`L` bắt buộc có `--review-handoff` đã duyệt. |
| `breakers/`, `quarantine/` | Cầu dao 3 nhóm lỗi & chứng cứ pháp y đóng băng (`LAW-15.2`, `I3`). Bất kỳ tệp cầu dao nào `fraud_locked: true` hoặc sai lược đồ/hỏng → `merge` chặn cứng `exit 2`. |
| `handoffs/`, `verify/`, `evidence/` | Gói bàn giao niêm phong, ngữ cảnh mù Pha 1 & niêm phong `SHA-256` bất biến (`O_EXCL`, `LAW-14.2`, `I4`). `verify finalize` ghi `phase2-finalized.json` để `merge` cỡ `L` đối chiếu sống với `phase1-seal.py verify-seal`. |
| `codemap/`, `scratch/<task_id>/`, `worktrees/` | Bản đồ mã sống + `baseline.json`, vùng nháp Spike cách ly luôn bật `enforce_timeout: true` (`LAW-06.2`), và worktree cô lập được bảo vệ chung bởi `common.collect_state_holds`. |
| `telemetry/` (`budgets.json`, `appeals.json`, `skill_receipts.json`, `gate_receipts.json`, `events.json`) | Ngân sách đơn điệu (`I7`), giới hạn tối đa 1 kháng cáo/task (`LAW-15.3`), biên lai Layer 5 ràng buộc `task_id`/`stage_id`, biên lai cổng gắn `commit_sha` & nhật ký ROI Zero-Tax (`LAW-18`). |

### Đảm bảo trung thực theo môi trường triển khai (không thổi phồng)
| Thiết lập môi trường | Mức đảm bảo thực tế | Giới hạn minh bạch |
| --- | --- | --- |
| **Máy cục bộ không OS sandbox & không HMAC key** | Mọi hook (`1gov-pre-tool-guard.py` → `1gov guard-tool`, `1gov-pre-commit.sh`), biến `ONEGOV_AGENT_SESSION`, chặn `guard-cmd` & cờ `--confirm-unsigned-waivers` ngăn lỗi vô ý và tự ý vượt rào ở lớp CLI/hook. | Nếu Agent chạy cùng UID hệ điều hành không có sandbox/container, tiến trình có toàn quyền POSIX vẫn có thể chạm tệp cùng UID nếu bỏ qua hook của CLI. Cần Chủ nhân duyệt lại tại `merge precheck --confirm-unsigned-waivers`. |
| **Có HMAC key ngoài (`ONEGOV_WAIVER_SIGNING_KEY` / `~/.config/1gov/waiver.key`)** | Ngoại lệ ký `HMAC-SHA256`; chặn tấn công hạ cấp sang không ký và chặn fail-open khi thiếu khóa. | Khóa cần được bảo vệ quyền đọc (`chmod 600` hoặc giữ ở phiên Chủ nhân ngoài môi trường Agent). |
| **Có OS sandbox / container + khóa ngoài Chủ nhân (khuyến nghị cho `A3`/`A4`)** | Ranh giới vật lý hệ điều hành tách biệt `state_dir`, khóa HMAC/unlock token và tiến trình Agent — đạt mức cưỡng chế cứng cho chế độ tự trị cao. | Cần cấu hình mount chỉ-đọc cho vùng quản trị và chỉ cấp quyền ghi trên worktree được giao. |

---

## 4. Thang Cổng Kiểm Chứng `V0`–`V4` (`gates.py`, `handoff.py`, `gates_v1.py`, `guard_cmd.py`, `guard_role.py`)

Mọi lệnh `1gov` dùng chung quy ước mã thoát: **`0`** = Đạt · **`1`** = Chặn / Lỗi kỹ thuật · **`2`** = Cách ly pháp y `confirmed_fraud` (chỉ Chủ nhân mở cầu dao).

| Bậc | Phạm vi & Cơ chế cưỡng chế 0-token |
| --- | --- |
| **`V0`** *(Cấu trúc & Đồng bộ)* | `v0-sync-governance` xác minh song ánh `I12`: `6` cuốn sách phiên bản `2.4` ↔ `18` luật/`51` khoản (`02-LAWS.md` ↔ `laws.registry.json`) ↔ `109` khóa lá `policy.default.yaml` ↔ `42` cổng (`0` cổng ma) ↔ `8` workflows (`schema_version: "2.4"`) ↔ `8` hồ sơ vai trò (`roles/*.yaml` ↔ Cuốn 05) ↔ `11` khe bản địa (`config/native-slots.yaml`) ↔ `85` mô-đun / `31` nhóm lệnh CLI ↔ `21` tệp ruột (`+x` / `#!`, khóa `SCRIPT_SCHEMA_VERSION_DRIFT` & `RELEASE_VERSION_DOC_DRIFT`) ↔ `9` `SKILL.md` (`<= 80L`) ↔ `8` core prompts (`<= 120L`) ↔ cấm hardcode tên model. `v0-mandatory-skill-usage` ràng buộc biên lai Layer 5 theo `task_id`/`stage_id` (từ chối biên lai `null` vô chủ & từ chối lệch `handoff_type` khỏi workflow). `v0-four-tier-prevention-gate` cưỡng chế thứ bậc `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`. |
| **`V1`** *(Tĩnh, Bảo mật, Lint & Phạm vi)* | `guard_cmd.py` + `guard_role.py` chặn bypass qua chuyển hướng `>`/`>>`/`>|`/`1>`/`2>`/`&>`, `cd`/`pushd`, `mv` nguồn+đích, `export`/`unset`/`env`, `cmd /c` & `powershell`, `git -c alias.*`/`core.*`/`config`, cờ ngắn `-n` trên `commit`/`merge`/`rebase`/`cherry-pick`/`push`, force-push/xóa nhánh bảo vệ, và lệnh quản trị Chủ nhân kể cả khi đảo vị trí cờ (`1gov waiver --repo . add`). `v1-arch-and-comment-lint` (`lint_rules.py`, `lint_lex*.py`, `lint_rules_js.py`, `guard_lint_hook.py`) kiểm tra tỷ lệ chú thích `<= 5%` đa ngôn ngữ (gồm khối mã Markdown), chặn chú thích kể lể/biện minh, cấm dấu chấm phẩy nội dòng Python (`lint.block_inline_semicolons`), cấm chú thích tắt luật nội dòng (`LINT_INLINE_SUPPRESSION_FORBIDDEN`), cưỡng chế ranh giới tầng + đồ thị 6 tầng `85` mô-đun và chặn API cấm với **`lint.banned_apis_allowlist` chỉ Chủ nhân cấu hình** trong Vùng Bảo Vệ `.1gov/policy.yaml` (`LAW-13.1`). `scan_secrets_in_blobs` đọc đúng Git index blob (`git show :<path>`) hỗ trợ UTF-16/UTF-32 BOM qua một bộ `common.redact_secrets` duy nhất (bắt `AKIAEXAMPLE...`, `ASIA`, `glpat-`, `ghp_`, `sk-`, JWT, PEM). `honesty-gate.py` chặn cứng `SYNTAX_ERROR` (`LAW-12.2`), giảm số assertion (`LAW-12.5`), và trần dòng `<= 400L`/`<= 80L`. |
| **`V2`** *(Hành vi & Đối trọng)* | Chạy `check_destructive_command` lên cả `--test-cmd` và `--counter-metric-cmd`; **bắt buộc có số ca kiểm thử chạy thật `> 0`** kể cả khi truyền `--test-cmd` tường minh (chặn lệnh rỗng như `--test-cmd true`, `LAW-12.3`). |
| **`V3` / `V4`** *(Mô hình & Chứng minh)* | Hợp nhất mô-đun từ chính sách `.1gov/policy.yaml` + handoff + `--modules` (không cho phép cắt bớt mục tiêu bắt buộc của chính sách), chạy sẵn `8` mô hình `V3` & `30` chứng minh `V4` (song song `V3 \|\| V4` khi đủ tài nguyên phần cứng) trong hộp cát 6 lớp (tự ưu tiên `TLA+`/`Quint`/`Z3`/`Lean 4`/`Kani` nếu có). Thiếu tệp, thiếu thực thi hàm đích (`FORMAL_TARGET_NOT_EXERCISED`), thiếu toolchain hoặc thiếu `--formal-cmd` hợp lệ → **chặn cứng `passed: false` (fail-closed)**. |

---

## 5. Trình Đóng Gói Đa CLI (`binder.py`) & Phần Cứng (`hardware.py`)

### 5.1. Trình Đóng Gói Đa CLI (`1gov bind`) & Shim Hook Mỏng Không Trôi Lệch
`1gov bind` ráp 3B + 3A thành 8 tệp cấu hình Agent `<= 120` dòng, chép đủ **9 Skill lõi + 21 tệp ruột** (kèm **30 tệp** `_shared/onegov/` thuộc `L0`–`L2` để script chạy độc lập), và sinh `1gov-pre-commit.sh` + `1gov-pre-push.sh` + `1gov-pre-tool-guard.py`:
- `1gov-pre-tool-guard.py` là **shim mỏng fail-closed** ủy quyền trực tiếp sang `1gov guard-tool` ngay trong tiến trình cô lập `python -I` (tự dự phòng sang tiến trình con `-I` nếu thiếu cờ cô lập, triệt tiêu hoàn toàn nguy cơ trôi lệch quy tắc giữa hook và engine!). Ở chế độ toàn cục (`--global`), hook tự thoát **ALLOW** tức thì trên mọi workspace không có `.1gov/policy.yaml`. Khi chặn trong phiên agent 1GOV: với Antigravity trả stdout JSON `{"decision": "deny", "reason": "..."}` (mã thoát `0`); với Claude Code / Codex / Cursor / Gemini CLI ghi lỗi ra `stderr` và trả mã thoát **`2`**.
- **Lối nhanh UI `<1ms` đóng mặc định an toàn (loại trừ `manage_task`, `send_message`, `list_resources`):** Với đúng 3 công cụ hiển thị/hỏi đáp UI thuần không tác dụng phụ (`update_focus`, `update_steps`, `ask_question`), shim trả **ALLOW** trong `<1ms` không mở tiến trình con **chỉ khi** tên công cụ đơn nhất không mâu thuẫn, toàn bộ cây tham số (độ sâu `<= 6`) không chứa khóa lệnh/bản vá/CWD/đường dẫn, không bật `ONEGOV_STRICT_HOOK`, không phải phiên subagent/agent định danh và không đặt `ONEGOV_STATE_DIR`; các công cụ **`manage_task`**, **`send_message`**, **`list_resources`** bị loại trừ tường minh khỏi lối nhanh và luôn đi qua `1gov guard-tool`.
- **Nối hook thật không phá cấu hình người dùng:** tự merge an toàn (chấp nhận cả JSONC) `PreToolUse` vào `settings.json` (Claude Code), `hooks.json` (Codex, `matcher: ".*"`) & `plugin.json`/`hooks.json` (Antigravity), `beforeShellExecution`/`beforeMCPExecution` vào `hooks.json` (Cursor), `BeforeTool` vào `settings.json` (Gemini CLI), và nối tiếp cả `.git/hooks/pre-commit` lẫn `.git/hooks/pre-push` qua `.user-backup` khi người dùng bật `--with-git-hook`.

| CLI mục tiêu (`--cli`) | Đường dẫn Toàn cục (Mặc định `--scope global`) | Đường dẫn Dự án (`--scope project`) | Cổng Hook Tiền Công Cụ |
| --- | --- | --- | --- |
| `antigravity` | `~/.gemini/config/plugins/1gov/` *(native `plugin.json` + `hooks.json`)* | `.agents/plugins/1gov/` + `.agents/skills/1gov*/` | `PreToolUse` (`matcher: "*"`, JSON allow/deny) |
| `claude-code` | `~/.claude/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `.claude/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `PreToolUse` (`exit 2`) |
| `gemini-cli` | `~/.gemini/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `.gemini/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `BeforeTool` (`exit 2`) |
| `cursor` | `~/.cursor/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `.cursor/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `beforeShellExecution` + `beforeMCPExecution` (`failClosed`) |
| `codex` | `~/.codex/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `.codex/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `PreToolUse` (`matcher: ".*"`, `exit 2`) + tắt `Bash` (`[]`) cho vai `gov_cli_only` |
| `opencode` | `~/.config/opencode/` (`agents/`, `skills/`) | `.opencode/` (`agents/`, `skills/`) | Chưa có native pre-tool hook (dùng CLI & Git hook tùy chọn) |

### 5.2. Kiểm Tra Phần Cứng Không Daemon (`LAW-16`) & Tương Thích Đa Nền Tảng
Trước các bước nặng (`preflight`, `worktree prepare`), `hardware.py` + `platform_compat.py` đo trực tiếp (`sysctl`/`vm_stat` trên macOS, `/proc/meminfo` trên Linux, `GlobalMemoryStatusEx` trên Windows, `shutil.disk_usage`, `os.getloadavg`) và khóa tệp nguyên tử bằng `fcntl.flock` (POSIX) hoặc `msvcrt.locking` (Windows) rồi so với `.1gov/policy.yaml`: `ok` → cấp đủ worker; cận ngưỡng → `throttled` (`1` worker); cạn đĩa/RAM/CPU quá tải → `paused` (`recommended_workers: 0`).

---

## 6. Bảng Tra Cứu Các Nhóm Lệnh `1gov`

Mọi lệnh hỗ trợ `--json`, `--repo <dir>` (tự chuẩn hóa về Git root) và `--state-dir <dir>`.

| Lệnh `1gov` | Chức năng chính | Ghi chú & Fail-closed guards |
| --- | --- | --- |
| `1gov preflight [--stage <name>]` | Kiểm `V0`, vệ sinh CLI root, phần cứng & checkpoint mới nhất | Chạy đầu mọi phiên |
| `1gov init [--force] [--with-git-hook]` | Tạo `.1gov/policy.yaml`, khởi tạo kho trạng thái ngoài & tùy chọn gắn `pre-commit` + `pre-push` | Thiết lập dự án lần đầu |
| `1gov install --cli <cli> --target <dir>` | Gắn symlink `1gov`, chạy `bind` và chạy ngay `skill-smoke all` | Cài 1 phát chạy ngay |
| `1gov uninstall --target <dir> [--cli all\|...]` | Gỡ sạch ràng buộc 1GOV, khôi phục `pre-commit.user-backup`, IDE JSON & `.git/info/exclude` | `unbinder.py` (chỉ Chủ nhân) |
| `1gov bind --cli <cli> --target <dir> [--dry-run]` | Ráp 8 Agent `<= 120L`, chép 9 Skill + 21 ruột + `_shared/onegov` + `_shared/roles`, sinh & nối hook thật | `binder.py` |
| `1gov skill-smoke [all\|<skill>]` | Xác minh `SKILL.md <= 80L`, đủ tệp ruột & `--help` mọi script | `LAW-17.1` |
| `1gov index build --file <path> [--out <json>]` | Sinh tọa độ dòng `INDEX` cho tài liệu/mã dài (`>= 250L`) | `capsule.py` (`LAW-08.2`) |
| `1gov codemap refresh [--incremental] [--snapshot-baseline]` | Chạy `dep-graph.py` + `codemap-pack.py` (3 tầng ưu tiên hub) & chụp `baseline.json` | Ghi biên lai Layer 5 gắn `task_id` |
| `1gov spike prepare\|check --task-id <id> [--timeout-min N]` | Tạo `scratch/<task_id>` cô lập & kiểm tra hết hạn | Luôn ép `enforce_timeout: true` (`LAW-06.2`) |
| `1gov gate run --rigor V0\|V1\|V2\|V3\|V4 [...]` | Chạy thang cổng (`--staged`, `--baseline`, `--formal-cmd`, `--context-json`, `--task-id`) | V2 buộc `> 0` test chạy thật; V3/V4 fail-closed |
| `1gov lint check [--base <ref> \| --staged \| --full-repo \| --files ...]` | Chạy bộ lint đa ngôn ngữ 0-token (`v1-arch-and-comment-lint`: chú thích, `;`, tầng & API cấm) | Brownfield theo dòng sửa; `allowlist` chỉ Chủ nhân |
| `1gov worktree prepare\|integrate\|rebase\|verify-scope\|status\|teardown` | Quản lý worktree cô lập, giao `write_scope` & dọn an toàn | Chặn vai chỉ-đọc; bảo vệ hold qua `collect_state_holds` |
| `1gov capsule build --role <vai> [...]` | Lắp Context Capsule tĩnh-trước hoặc diff sạch cho `reviewer` | Bắt buộc `--builder-session` ≠ `--reviewer-session` |
| `1gov handoff seal --input <json> [--verify-mandatory-skills] [--cleanup-spike-scratch]` | Kiểm lược đồ, che bí mật, đối chiếu biên lai Layer 5, giới hạn kháng cáo `LAW-15.3` & định tuyến | Xóa đúng `scratch/<task_id>` |
| `1gov breaker evaluate\|reset\|reset-tech\|list\|resume\|unlock-fraud\|set-owner-unlock-token --task-id <id>` | Phân loại 3 nhóm lỗi, đặt mã mở khóa Chủ nhân, đặt lại cầu dao kỹ thuật (yêu cầu `--approved-review-seal` HMAC), cách ly pháp y (`exit 2`) & mở khóa Chủ nhân | `breaker-triage.py` (`LAW-15.2`) |
| `1gov ratchet verify --defect-id <DEF-*> (--pre-fix-ref ... --test-cmd ... \| --before-cmd ... --after-cmd ...)` | Chứng minh fail-before-fix & pass-after-fix qua `guard_cmd` & ghi biên lai Ratchet ký HMAC (`verify_ratchet.py`) | `ratchet-verify.py` (`LAW-09.3`) |
| `1gov review dispatch --handoff <json> [--verify-mandatory-skills] [--enforce-fraud-breaker]` | Xác thực `review_packet`, tự kích hoạt cầu dao gian lận (`exit 2`), định tuyến `approved`/`rejected_technical`/`builder_disputes_scope` | `stage2/review` (`LAW-14.1`) |
| `1gov verify prepare-phase1\|register-brief\|capture\|ingest-evidence\|record-visual-audit\|seal-phase1\|verify-seal\|finalize` | Cách ly mù Pha 1, đăng ký brief trình duyệt HMAC, nạp bằng chứng 1:1 theo `ACC-*` (`EP-1`/`EP-2`/`EP-3`), kiểm định ảnh UI, niêm phong `SHA-256` bất biến & hồ sơ `acceptance-dossier` | `finalize` buộc `verdict=="pass"` & khớp `phase1_seal_hash` (`I18`) |
| `1gov merge precheck\|complete [--base <ref>] [--verify-all-gates] [--review-handoff <json>] [--verify-stage <id>] [--confirm-unsigned-waivers]` | Chặn `fraud_locked` (`exit 2`), tái kiểm waiver, chạy đủ cổng, bắt buộc review duyệt cho cỡ `M`/`L` & verify 2 pha cho cỡ `L`; `complete` tạo tag khôi phục `1gov-restore/...` (`LAW-01.1`) | Chặn `--confirm-unsigned-waivers` nếu Agent |
| `1gov converge assess\|finalize [--apply-append] [--sync-progress] [--emit-roi] [--safe-gc]` | Hội tụ mã nguồn–đặc tả khóa tiền tố Khâu 2.5 (`--format speckit`, `--dry-run` thuần không tác dụng phụ), đồng bộ tiến độ, báo cáo ROI khóa `deterrence_class` & GC an toàn | Fail-closed nếu thiếu tham số yêu cầu |
| `1gov inbox list\|add\|resolve` | Xem, thêm (tự che bí mật) & duyệt Hộp thư Chủ nhân (cấm Agent duyệt) | `state.py` (`LAW-01.2`) |
| `1gov waiver add\|list\|verify\|archive-revoked` | Ghi nhận, tái kiểm & lưu trữ ngoại lệ đã thu hồi (chỉ `waivable: true`, trần ngày/cột mốc, HMAC-SHA256) | `state_waivers.py` (`LAW-05`) |
| `1gov ecosystem check\|discover [--slot <file>] [--role <vai>] [--probe]` | Khám phá 11 khe bản địa (`config/native-slots.yaml`), xác thực Khe cắm Mở, chặn `--owner-approved` từ Agent, probe chặn interpreter/shell | `ecosystem.py`, `cli_capabilities.py` (`LAW-17.3`) |
| `1gov budget record\|check\|extend\|pause\|resume\|reconcile --task-id <id>` | Ghi nhận đơn điệu, kiểm tra 4 trần ngân sách, tạm dừng/nối lại đồng hồ ký HMAC & xin nới chống tự cấp | `budget.py`, `budget_clock.py` (`LAW-04.1`) |
| `1gov profile get\|set` | Đọc/cập nhật hồ sơ nền tảng Chủ nhân (`dev` / `pm_po` / `vibecoder`) & ngôn ngữ hiển thị ngoài cây Git | `owner_profile.py` (chỉ Chủ nhân đặt) |
| `1gov status [--markdown]` | Hiển thị bảng lộ trình sống, trạng thái chặng, cầu dao & ngân sách hiện hành từ kho trạng thái ngoài | `cli_ops.py` (0-token) |
| `1gov session bind-role` | Gắn phiên chứng thực vai trò làm–kiểm `MC-1`/`MC-2`/`MC-3` ký HMAC | `session_attest.py` (chống hạ cấp) |
| `1gov roles sync-doc\|check\|trust` | Kiểm tra 8 vai trò lõi, đồng bộ Cuốn 05 & ghim SHA-256 chuyên gia dự án | `roles_sync.py`, `roles_project.py` (`LAW-02`) |
| `1gov workflow next\|state [--workflow <name>] [--outcome <key>]` | Đọc & chuyển trạng thái đồ thị `workflows/*.yaml` tất định | `router.py` (`LAW-02.2`) |
| `1gov guard-cmd --cmd "<lệnh>" [--role <vai>]` | Chặn fail-closed lệnh hủy diệt, chuyển hướng/`cd`/`mv`, bypass hook, env tamper & lệnh Chủ nhân | `guard_cmd.py` (`LAW-03.2`) |
| `1gov guard-tool [--cmd ... \| --file ... \| --slot ... \| stdin JSON]` | Điểm vào hợp nhất của hook `1gov-pre-tool-guard.py` (kiểm `v1-runtime-integrity`, 6 rào chắn bản địa `I17`, fail-closed khi thiếu đích ghi hoặc MCP chưa ánh xạ) | `guard_tool.py`, `guard_cli_native.py` (`LAW-02.4`, `LAW-13.1`) |
