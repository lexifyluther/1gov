# HẠ TẦNG THỰC THI LỚP 5 — BỘ MÁY 0-TOKEN `1gov`

- **Phiên bản:** `2.3`
- **Vị trí trong kiến trúc 1GOV:** **Khối B · Lớp 5 — Hạ tầng Thực thi Tất định (0-Token)** *(Đọc liền mạch cho Chủ nhân và Con người để hiểu, cài đặt và vận hành bộ công cụ dòng lệnh `1gov`, kho trạng thái ngoài cây mã nguồn, Thang Cổng `V0`–`V4`, mô hình đảm bảo trung thực và Trình Đóng Gói Đa CLI).*
- **Căn cứ pháp lý:** [Hiến pháp 1GOV v2.3](01-CONSTITUTION.md) · [Bộ Luật 1GOV v2.3](02-LAWS.md) · [Playbook Tổng quát 1GOV v2.3](03-PLAYBOOK-OVERVIEW.md) · [Bất biến Hình thức & Chứng minh Toán học](04-FORMAL-INVARIANTS.md).
- **Yêu cầu môi trường:** **Python 3.9+ chỉ dùng thư viện chuẩn (`0` gói `pip`)** · Git · không chạy tiến trình nền (daemon) · chạy ngay trên macOS & Linux.

---

## 1. Triết Lý Thiết Kế: Đẩy Phần Tất Định Xuống 0-Token & Cài 1 Lệnh Chạy Ngay

Hạ tầng Lớp 5 hiện thực hóa nguyên tắc **Cài sẵn Vật lý (*Runtime Binding*, `LAW-02.2`)**: mọi kiểm tra máy móc, đối chiếu đồng bộ, cô lập worktree, đóng gói ngữ cảnh, quét bí mật, tính cỡ rủi ro và kiểm cổng `V0`–`V4` đều chạy bằng mã Python tất định **tốn 0 token suy luận** và mang đặc tính **fail-closed** (lỗi, thiếu thông số bắt buộc, hoặc thiếu công cụ/lệnh xác minh → chặn cứng, tuyệt đối không giả pass).

### Cài đặt 1 phát duy nhất (`./install.sh`)
Cài toàn cục mặc định 1 lần cho cả 6 Code CLI (tự bỏ qua hoàn toàn các repo không dùng 1GOV), cài riêng một CLI (`claude-code | codex | cursor | gemini-cli | antigravity | opencode`), cài cục bộ theo dự án (`--scope project --target ...`), hoặc xem trước thuần không ghi đĩa và không `chmod` (`--dry-run`):

```bash
./install.sh
./install.sh --cli antigravity
./install.sh --scope project --cli all --target /duong/dan/du-an
./install.sh --dry-run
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

Toàn bộ bộ máy Lớp 5 gồm **76 mô-đun** nằm trong `engine/onegov/` (đăng ký 1:1 trong đồ thị 6 tầng không chu trình `ENGINE_LAYER_MAP` `L0`–`L5`, đóng gói chặt **27 tệp** `_SHARED_ENGINE_FILES` thuộc `L0`–`L2` vào `_shared/onegov/`, mỗi tệp tuân thủ trần `<= 380` dòng, hàm `<= 75` dòng theo `LAW-11.3`, cấm dấu chấm phẩy nội dòng `;`, 0 phụ thuộc `pip`, 0 hàm thừa):

```text
1gov/
├── bin/1gov                      # Wrapper thực thi mỏng đưa engine/ vào sys.path
├── install.sh                    # Bộ cài đặt 1 phát + xác minh YAML frontmatter + skill-smoke all
└── engine/onegov/
    ├── __init__.py               # VERSION ("2.3.0") và PLUGIN_ROOT chuẩn
    ├── glob_algebra.py           # Đại số glob POSIX chính xác (regex không vượt `/`, chồng chéo đoạn, bao hàm NFA powerset `glob_is_subset` cho phạm vi ghi và vùng bảo vệ)
    ├── targets.py                # Nguồn chân lý đường dẫn, URI RFC 8089, khớp glob an toàn, lọc nhị phân tin cậy hậu-CWD & bộ trích đích bản vá an toàn (PEP 420 `_shared/onegov/`)
    ├── common.py                 # Nguồn chân lý dùng chung cho engine & 9 skills (redact_secrets, atomic I/O 3 trạng thái, Git cô lập an toàn, state_lock, HMAC, tái xuất targets & glob_algebra)
    ├── yamlish.py                # Bộ đọc YAML thuần stdlib (chặn khóa trùng, chuỗi thiếu ngoặc đóng, `---` giữa tài liệu, nội dung sau `...`)
    ├── schema_check.py           # Bộ kiểm lược đồ JSON Draft 2020-12 (neo \A...\Z chặn \n cuối, bool!=int, additionalProperties: false)
    ├── state.py                  # Kho trạng thái ngoài dùng chung common.state_lock (checkpoint tuyến tính, inbox, fraud locks, biên lai Layer 5, anti-salami, giới hạn kháng cáo LAW-15.3)
    ├── state_waivers.py          # Sổ ngoại lệ LAW-05 (tách rạch ròi waivable vs deterrence_class, trần ngày/cột mốc, ký HMAC-SHA256 & chống hạ cấp)
    ├── budget.py                 # Cưỡng chế 4 trần ngân sách đơn điệu (LAW-04.1) & thời hạn Spike bắt buộc (LAW-06.2)
    ├── router_receipts.py        # Xác thực biên lai HMAC gắn HEAD/freshness/phạm vi, chứng cứ bước nhận thức & dấu 5-Whys cho router/review
    ├── router.py                 # Điều phối đồ thị trạng thái 8 workflows/*.yaml (tiến bước nghiêm ngặt, hỗ trợ làm lại lùi theo handoff_type, fail-closed nhãn lạ)
    ├── hardware.py               # Đo RAM/đĩa/CPU đồng bộ tức thời, 0 daemon (LAW-16)
    ├── capsule.py                # Đóng gói Context Capsule (Prefix tĩnh), sinh INDEX, lọc bẫy & hàng rào untrusted
    ├── ecosystem.py              # Kiểm lược đồ Khe cắm Mở qua schema_check, lọc tác dụng phụ pre_action, probe chặn interpreter/shell
    ├── roles_data.py             # Hồ sơ 8 vai trò + RoleCapability bất biến (PEP 420 `_shared/onegov/` cho kỹ năng độc lập)
    ├── session_attest.py         # Chứng thực phiên làm–kiểm 3 bậc không daemon (`MC-1`/`MC-2`/`MC-3`) bằng sổ HMAC chống mạo danh
    ├── public_hygiene_git.py     # Quét lịch sử Git, danh tính tác giả/committer (`--rev-range`), email cá nhân & thông điệp commit (`v1-public-hygiene`)
    ├── public_hygiene.py         # Cổng vệ sinh công khai `v1-public-hygiene` (đường dẫn cá nhân, 14 mẫu mã nội bộ, bộ lọc phát hành công khai)
    ├── guard_flags.py            # FlagSpec dataclass bất biến & khóa đường dẫn toàn phần cho 32 lệnh con Git, file, sort, rg, động từ ghi & 16 runner (gồm unittest/pytest/formal)
    ├── guard_lex.py              # Bộ phân tích từ vựng POSIX 1 lượt ngữ pháp đóng EBNF (cấm `$(...)`/heredoc/`|&`/C0), kiểm biến môi trường & lọc python/node hậu-CWD
    ├── guard_role.py             # Rào chắn vai trò, miền CWD logic+vật lý `(cur, alt)`, kiểm sed/phạm vi/wildcard/cp/mv & trích đích Git/script
    ├── guard_cmd.py              # Rào chắn lệnh vỏ thống nhất RoleCapability (allowlist chỉ-đọc và ngữ pháp shell đóng), chặn `!`/từ khóa điều khiển & thực thi lai `shell=False` (`exec_guarded_command`)
    ├── guard_tool.py             # Rào chắn tiền công cụ `1gov guard-tool` (engine-only), kiểm `v1-runtime-integrity`, ghi chứng thực phiên HMAC, giải mã URI 1 lần, kiểm bản vá & khóa khe MCP
    ├── jsonc.py                  # Bộ đọc JSONC có nhận thức chuỗi (bóc BOM, comment `//` / `/* */` & dấu phẩy thừa cho cài đặt IDE/Cursor)
    ├── integrity_rules.py        # Luật toàn vẹn hạ tầng cho Git config allowlist, `.gitattributes` (LFS/lockfile), `.husky` & ranh giới đỏ tương tác
    ├── integrity_checks.py       # Kiểm tra Tầng A/Tầng B SHA-256 cho manifest runtime, hook `pre-commit`/`pre-push` & cấu hình IDE
    ├── integrity.py              # Hàng rào toàn vẹn hạ tầng 2 tầng `v1-runtime-integrity` (engine-only): neo worktree chính, tra cứu kép manifest toàn cục/dự án, Tầng A SHA-256 & Tầng B IDE/Git/exclude
    ├── handoff.py                # Kiểm lược đồ handoff & v0-mandatory-skill-usage (ràng buộc biên lai Layer 5 theo task_id/stage_id, chặn null & lệch workflow)
    ├── lint_lex.py / lint_lex_polyglot.py / lint_rules.py / lint_rules_js.py / guard_lint_hook.py  # Bộ lint đa ngôn ngữ 0-token (`v1-arch-and-comment-lint`, ranh giới 6 tầng, dấu chấm phẩy `;`, API cấm & móc tiền công cụ khi ghi)
    ├── formal_builtins.py / formal_engine.py  # Bộ máy chứng minh hình thức tích hợp sẵn 0 phụ thuộc (`7` mô hình V3 & `23` chứng minh V4 trong hộp cát 6 lớp)
    ├── gates.py                  # Chính sách dự án & V0 (Sync 1:1 5 cuốn sách v2.3 / 18 luật / 51 khoản / 102 khóa / 42 cổng / 8 workflows / 8 vai trò / 21 ruột)
    ├── gates_v1.py               # Cổng V1 (quét bí mật blob Git index UTF-16/32 + SPDX, `v1-public-hygiene`, `v1-arch-and-comment-lint`, phân cỡ S/M/L + untracked & tái xuất V2–V4)
    ├── gates_v2.py               # Cổng V2–V4 (đếm kiểm thử đa ngôn ngữ trên toàn đầu ra trước cắt gọn 2000 ký tự, V2 bắt buộc >0 test, V3/V4 fail-closed)
    ├── verify_gates.py           # Cổng tiền điều kiện tái Nghiệm thu sau lượt thất bại (ràng buộc `debug_packet` & biên lai Ratchet theo stage/task/HEAD, khóa gian lận)
    ├── binder_templates.py       # Khuôn mẫu hook Git `pre-commit` & `pre-push` fail-closed có nối chuỗi bản sao lưu người dùng
    ├── binder_specs.py           # Đặc tả 6 bộ chuyển đổi CLI (toàn cục & dự án), khuôn shim hook fail-closed, plugin Antigravity & mẫu loại trừ khoanh vùng
    ├── binder.py                 # Trình Đóng Gói Đa CLI (ráp 8 Agent <=120L, chép 9 Skill + 21 ruột + 27 tệp PEP 420 `_shared/onegov` + `_shared/roles`, sinh shim & manifest `v1-runtime-integrity`)
    ├── unbinder.py               # Trình Gỡ Cài Đặt Đa CLI (`1gov uninstall`): gỡ sạch ràng buộc 1GOV, khôi phục `.git/hooks/pre-commit.user-backup` & `pre-push.user-backup`, IDE JSON & `.git/info/exclude`
    ├── cli_capsule.py            # Điều phối lệnh `1gov capsule build` (tách mô-đun giữ trần dòng, truyền ngưỡng `min_maker_checker_tier` & nối tiếp debug)
    ├── cli_ops.py                # CheckPipeline (`evaluate_checks`), điều phối V0–V4 (nối `v1-runtime-integrity` & `v1-public-hygiene` tại V1), worktree, skill-smoke & kiểm tra hợp nhất
    ├── cli_flow.py               # Điều phối handoff, ratchet, review, verify Pha 1/2, merge precheck|complete (nối `v1-runtime-integrity` & tag khôi phục LAW-01.1) & converge
    └── cli.py                    # Điểm vào CLI thống nhất (31 nhóm lệnh, gồm `lint`, `profile`, `status`, `session`; nối `v1-runtime-integrity` tại preflight, --state-dir cho bind/install/uninstall, --json, mã thoát 0/1/2)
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
| **`V0`** *(Cấu trúc & Đồng bộ)* | `v0-sync-governance` xác minh song ánh `I12`: 5 cuốn sách phiên bản `2.3` ↔ `18` luật/`51` khoản (`02-LAWS.md` ↔ `laws.registry.json`) ↔ `102` khóa lá `policy.default.yaml` ↔ `42` cổng ↔ `8` workflows ↔ `8` hồ sơ vai trò (`roles/*.yaml` ↔ Cuốn 05) ↔ `21` tệp ruột (`+x`) ↔ `9` `SKILL.md` (`<= 80L`) ↔ `8` core prompts (`<= 120L`) ↔ cấm hardcode tên model. `v0-mandatory-skill-usage` ràng buộc biên lai Layer 5 theo `task_id`/`stage_id` (từ chối biên lai `null` vô chủ & từ chối lệch `handoff_type` khỏi workflow). `v0-four-tier-prevention-gate` cưỡng chế thứ bậc `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`. |
| **`V1`** *(Tĩnh, Bảo mật, Lint & Phạm vi)* | `guard_cmd.py` + `guard_role.py` chặn bypass qua chuyển hướng `>`/`>>`/`>|`/`1>`/`2>`/`&>`, `cd`/`pushd`, `mv` nguồn+đích, `export`/`unset`/`env`, `git -c alias.*`/`core.*`/`config`, cờ ngắn `-n` trên `commit`/`merge`/`rebase`/`cherry-pick`/`push`, force-push/xóa nhánh bảo vệ, và lệnh quản trị Chủ nhân kể cả khi đảo vị trí cờ (`1gov waiver --repo . add`). `v1-arch-and-comment-lint` (`lint_rules.py`, `lint_lex*.py`, `lint_rules_js.py`, `guard_lint_hook.py`) kiểm tra tỷ lệ chú thích `<= 5%` đa ngôn ngữ (gồm khối mã Markdown), chặn chú thích kể lể/biện minh, cấm dấu chấm phẩy nội dòng Python (`lint.block_inline_semicolons`), cấm chú thích tắt luật nội dòng (`LINT_INLINE_SUPPRESSION_FORBIDDEN`), cưỡng chế ranh giới tầng + đồ thị 6 tầng `76` mô-đun và chặn API cấm với **`lint.banned_apis_allowlist` chỉ Chủ nhân cấu hình** trong Vùng Bảo Vệ `.1gov/policy.yaml` (`LAW-13.1`). `scan_secrets_in_blobs` đọc đúng Git index blob (`git show :<path>`) hỗ trợ UTF-16/UTF-32 BOM qua một bộ `common.redact_secrets` duy nhất (bắt `AKIAEXAMPLE...`, `ASIA`, `glpat-`, `ghp_`, `sk-`, JWT, PEM). `honesty-gate.py` chặn cứng `SYNTAX_ERROR` (`LAW-12.2`), giảm số assertion (`LAW-12.5`), và trần dòng `<= 400L`/`<= 80L`. |
| **`V2`** *(Hành vi & Đối trọng)* | Chạy `check_destructive_command` lên cả `--test-cmd` và `--counter-metric-cmd`; **bắt buộc có số ca kiểm thử chạy thật `> 0`** kể cả khi truyền `--test-cmd` tường minh (chặn lệnh rỗng như `--test-cmd true`, `LAW-12.3`). |
| **`V3` / `V4`** *(Mô hình & Chứng minh)* | Hợp nhất mô-đun từ chính sách `.1gov/policy.yaml` + handoff + `--modules` (không cho phép cắt bớt mục tiêu bắt buộc của chính sách). Thiếu tệp, thiếu toolchain hoặc thiếu `--formal-cmd` hợp lệ → **chặn cứng `passed: false` (fail-closed)**. |

---

## 5. Trình Đóng Gói Đa CLI (`binder.py`) & Phần Cứng (`hardware.py`)

### 5.1. Trình Đóng Gói Đa CLI (`1gov bind`) & Shim Hook Mỏng Không Trôi Lệch
`1gov bind` ráp 3B + 3A thành 8 tệp cấu hình Agent `<= 120` dòng, chép đủ **9 Skill lõi + 21 tệp ruột** (kèm **27 tệp** `_shared/onegov/` thuộc `L0`–`L2` để script chạy độc lập), và sinh `1gov-pre-commit.sh` + `1gov-pre-push.sh` + `1gov-pre-tool-guard.py`:
- `1gov-pre-tool-guard.py` là **shim mỏng fail-closed** ủy quyền trực tiếp sang `1gov guard-tool` (triệt tiêu hoàn toàn nguy cơ trôi lệch quy tắc giữa hook và engine!). Ở chế độ toàn cục (`--global`), hook tự thoát **ALLOW** tức thì trên mọi workspace không có `.1gov/policy.yaml`. Khi chặn trong phiên agent 1GOV: với Antigravity trả stdout JSON `{"decision": "deny", "reason": "..."}` (mã thoát `0`); với Claude Code / Codex / Cursor / Gemini CLI ghi lỗi ra `stderr` và trả mã thoát **`2`**.
- **Lối nhanh UI `<1ms` đóng mặc định an toàn (loại trừ `manage_task`):** Với đúng 5 công cụ điều phối UI thuần (`update_focus`, `update_steps`, `ask_question`, `send_message`, `list_resources`), shim trả **ALLOW** trong `<1ms` không mở tiến trình con **chỉ khi** tên công cụ đơn nhất không mâu thuẫn, toàn bộ cây tham số (độ sâu `<= 6`) không chứa khóa lệnh/bản vá/CWD/đường dẫn và không bật `ONEGOV_STRICT_HOOK`; công cụ **`manage_task` bị loại trừ tường minh** khỏi lối nhanh và luôn đi qua `1gov guard-tool` (`check_manage_task_guard`).
- **Nối hook thật không phá cấu hình người dùng:** tự merge an toàn (chấp nhận cả JSONC) `PreToolUse` vào `settings.json` (Claude Code), `hooks.json` (Codex, `matcher: ".*"`) & `plugin.json`/`hooks.json` (Antigravity), `beforeShellExecution`/`beforeMCPExecution` vào `hooks.json` (Cursor), `BeforeTool` vào `settings.json` (Gemini CLI), và nối tiếp cả `.git/hooks/pre-commit` lẫn `.git/hooks/pre-push` qua `.user-backup` khi người dùng bật `--with-git-hook`.

| CLI mục tiêu (`--cli`) | Đường dẫn Toàn cục (Mặc định `--scope global`) | Đường dẫn Dự án (`--scope project`) | Cổng Hook Tiền Công Cụ |
| --- | --- | --- | --- |
| `antigravity` | `~/.gemini/config/plugins/1gov/` *(native `plugin.json` + `hooks.json`)* | `.agents/plugins/1gov/` + `.agents/skills/1gov*/` | `PreToolUse` (`matcher: "*"`, JSON allow/deny) |
| `claude-code` | `~/.claude/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `.claude/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `PreToolUse` (`exit 2`) |
| `gemini-cli` | `~/.gemini/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `.gemini/` (`agents/`, `skills/`, `hooks/`, `settings.json`) | `BeforeTool` (`exit 2`) |
| `cursor` | `~/.cursor/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `.cursor/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `beforeShellExecution` + `beforeMCPExecution` (`failClosed`) |
| `codex` | `~/.codex/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `.codex/` (`agents/`, `skills/`, `hooks/`, `hooks.json`) | `PreToolUse` (`matcher: ".*"`, `exit 2`) + tắt `Bash` (`[]`) cho vai `gov_cli_only` |
| `opencode` | `~/.config/opencode/` (`agents/`, `skills/`) | `.opencode/` (`agents/`, `skills/`) | Chưa có native pre-tool hook (dùng CLI & Git hook tùy chọn) |

### 5.2. Kiểm Tra Phần Cứng Không Daemon (`LAW-16`)
Trước các bước nặng (`preflight`, `worktree prepare`), `hardware.py` đo trực tiếp (`sysctl`/`vm_stat` trên macOS, `/proc/meminfo` trên Linux, `os.statvfs`, `os.getloadavg`) và so với `.1gov/policy.yaml`: `ok` → cấp đủ worker; cận ngưỡng → `throttled` (`1` worker); cạn đĩa/RAM/CPU quá tải → `paused` (`recommended_workers: 0`).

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
| `1gov codemap refresh [--incremental] [--snapshot-baseline]` | Chạy `codemap-pack.py` + `dep-graph.py` & chụp `baseline.json` | Ghi biên lai Layer 5 gắn `task_id` |
| `1gov spike prepare\|check --task-id <id> [--timeout-min N]` | Tạo `scratch/<task_id>` cô lập & kiểm tra hết hạn | Luôn ép `enforce_timeout: true` (`LAW-06.2`) |
| `1gov gate run --rigor V0\|V1\|V2\|V3\|V4 [...]` | Chạy thang cổng (`--staged`, `--baseline`, `--formal-cmd`, `--context-json`, `--task-id`) | V2 buộc `> 0` test chạy thật; V3/V4 fail-closed |
| `1gov lint check [--base <ref> \| --staged \| --full-repo \| --files ...]` | Chạy bộ lint đa ngôn ngữ 0-token (`v1-arch-and-comment-lint`: chú thích, `;`, tầng & API cấm) | Brownfield theo dòng sửa; `allowlist` chỉ Chủ nhân |
| `1gov worktree prepare\|integrate\|rebase\|verify-scope\|status\|teardown` | Quản lý worktree cô lập, giao `write_scope` & dọn an toàn | Chặn vai chỉ-đọc; bảo vệ hold qua `collect_state_holds` |
| `1gov capsule build --role <vai> [...]` | Lắp Context Capsule tĩnh-trước hoặc diff sạch cho `reviewer` | Bắt buộc `--builder-session` ≠ `--reviewer-session` |
| `1gov handoff seal --input <json> [--verify-mandatory-skills] [--cleanup-spike-scratch]` | Kiểm lược đồ, che bí mật, đối chiếu biên lai Layer 5, giới hạn kháng cáo `LAW-15.3` & định tuyến | Xóa đúng `scratch/<task_id>` |
| `1gov breaker evaluate\|unlock-fraud --task-id <id>` | Phân loại 3 nhóm lỗi, cách ly pháp y (`exit 2`) & mở khóa Chủ nhân | `breaker-triage.py` (`LAW-15.2`) |
| `1gov ratchet verify --defect-id <DEF-*> (--pre-fix-ref ... --test-cmd ... \| --before-cmd ... --after-cmd ...)` | Chứng minh fail-before-fix & pass-after-fix qua `guard_cmd` | `ratchet-verify.py` (`LAW-09.3`) |
| `1gov review dispatch --handoff <json> [--verify-mandatory-skills] [--enforce-fraud-breaker]` | Xác thực `review_packet`, tự kích hoạt cầu dao gian lận (`exit 2`), định tuyến `approved`/`rejected_technical`/`builder_disputes_scope` | `stage2/review` (`LAW-14.1`) |
| `1gov verify prepare-phase1\|seal-phase1\|verify-seal\|finalize` | Cách ly mù Pha 1, niêm phong `SHA-256` bất biến, đối chiếu Pha 2 & ghi `phase2-finalized.json` | `finalize` buộc `verdict=="pass"` & khớp `phase1_seal_hash` |
| `1gov merge precheck\|complete [--base <ref>] [--verify-all-gates] [--review-handoff <json>] [--verify-stage <id>] [--confirm-unsigned-waivers]` | Chặn `fraud_locked` (`exit 2`), tái kiểm waiver, chạy đủ cổng, bắt buộc review duyệt cho cỡ `M`/`L` & verify 2 pha cho cỡ `L`; `complete` tạo tag khôi phục `1gov-restore/...` (`LAW-01.1`) | Chặn `--confirm-unsigned-waivers` nếu Agent |
| `1gov converge finalize [--sync-progress] [--emit-roi] [--safe-gc]` | Đồng bộ bảng tiến độ, báo cáo ROI khóa `deterrence_class`, GC an toàn & tạo tag khôi phục `1gov-restore/...` | Fail-closed nếu thiếu tham số yêu cầu |
| `1gov inbox list\|add\|resolve` | Xem, thêm (tự che bí mật) & duyệt Hộp thư Chủ nhân (cấm Agent duyệt) | `state.py` (`LAW-01.2`) |
| `1gov waiver add\|list\|verify` | Ghi nhận & tái kiểm sổ ngoại lệ (chỉ `waivable: true`, trần ngày/cột mốc, HMAC-SHA256) | `state_waivers.py` (`LAW-05`) |
| `1gov ecosystem check --slot <file> --role <vai> [--probe]` | Xác thực Khe cắm Mở, chặn `--owner-approved` từ Agent, probe chặn interpreter/shell | `ecosystem.py` (`LAW-17.3`) |
| `1gov budget record\|check\|extend --task-id <id>` | Ghi nhận đơn điệu, kiểm tra 4 trần ngân sách & xin nới chống tự cấp | `budget.py` (`LAW-04.1`) |
| `1gov roles sync-doc\|check\|trust` | Kiểm tra 8 vai trò lõi, đồng bộ Cuốn 05 & ghim SHA-256 chuyên gia dự án | `roles_sync.py`, `roles_project.py` (`LAW-02`) |
| `1gov workflow next\|state [--workflow <name>] [--outcome <key>]` | Đọc & chuyển trạng thái đồ thị `workflows/*.yaml` tất định | `router.py` (`LAW-02.2`) |
| `1gov guard-cmd --cmd "<lệnh>" [--role <vai>]` | Chặn fail-closed lệnh hủy diệt, chuyển hướng/`cd`/`mv`, bypass hook, env tamper & lệnh Chủ nhân | `guard_cmd.py` (`LAW-03.2`) |
| `1gov guard-tool [--cmd ... \| --file ... \| --slot ... \| stdin JSON]` | Điểm vào hợp nhất của hook `1gov-pre-tool-guard.py` (kiểm `v1-runtime-integrity`, fail-closed khi thiếu đích ghi hoặc MCP chưa ánh xạ) | `guard_tool.py` (`LAW-02.4`, `LAW-13.1`) |
