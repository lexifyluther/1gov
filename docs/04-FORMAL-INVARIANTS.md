# ĐẶC TẢ BẤT BIẾN HÌNH THỨC & CHỨNG MINH TOÁN HỌC (`1GOV v2.4`)

- **Phiên bản:** `2.4`
- **Vị trí trong kiến trúc 1GOV:** Tài liệu kiểm chứng hình thức đồng hành cùng [Hạ tầng Thực thi Lớp 5](04-RUNTIME-INFRASTRUCTURE.md) & [Bộ Luật 1GOV v2.4](02-LAWS.md).

---

## 1. Mục Tiêu & Phương Pháp Luận

1. **Rút trích tường minh 18 Bất biến Lõi (`I1`–`I18`)** từ toàn bộ kiến trúc 1GOV (`LAW-01` đến `LAW-18`).
2. **Định nghĩa & chứng minh chặt chẽ** từng bất biến bằng đại số dàn (*lattice*), kiểm bao hàm văn phạm hữu hạn (*NFA powerset BFS*), quy nạp toán học (*structural/step induction*), bảng chân trị vét cạn (*exhaustive Cartesian verification*) và duyệt không gian trạng thái hữu hạn (*Bounded Model Checking — BFS*) trực tiếp trên mã thực thi sản phẩm.

---

## 2. Danh Mục 18 Bất Biến Lõi & Chứng Minh

### `I1` — Tính Không Mở Rộng Của Dàn Phạm Vi Ghi (`LAW-02.4`, `LAW-13.1`)
- **Định nghĩa hình thức:** Với mọi tập glob vai trò $R$, tập glob tác vụ $T$, tập đường dẫn bảo vệ $P = \text{PROTECTED\_FILES} \cup \text{PROTECTED\_PREFIXES}$:
  $$\text{EffectiveScope}(R, T, P) \subseteq R \setminus P, \qquad \text{ReadOnly}(\text{role}) \implies \text{EffectiveScope} = \emptyset$$
  và hàm kiểm trùng đường dẫn thỏa phản xạ & đối xứng:
  $$\forall a, b:\quad \text{paths\_overlap}(a, a) = \text{True} \;\land\; \text{paths\_overlap}(a, b) = \text{paths\_overlap}(b, a).$$
- **Cơ chế bảo đảm:** `compute_effective_scope` dùng phép bao hàm tự động hữu hạn chính xác `glob_algebra.glob_is_subset` (xem `I15`) để giao từng cặp $(r, t)$, bảo đảm chỉ giữ ứng viên $c$ thỏa $L(c) \subseteq L(r)$, rồi loại bỏ mọi ứng viên giao với $P$. Với vai chỉ-đọc, `handle_worktree`, `guard_role.check_role_command_policy` và `check_write_target_path` đều fail-closed; mọi lệnh ghi thiếu đường dẫn đích bị chặn cứng (`MISSING_WRITE_TARGET_FAIL_CLOSED`).

---

### `I2` — Tính Đơn Điệu Cấp Tác Dụng Phụ Theo Vai Trò (`LAW-02.4`, `LAW-17.3`)
- **Định nghĩa hình thức:** Đặt thứ tự toàn phần $\text{rank}(\text{read\_only}) = 0 < \text{rank}(\text{workspace\_write}) = 1 < \text{rank}(\text{external\_side\_effect}) = 2$. Với mọi khe cắm hợp lệ $s$, vai trò $r$, chính sách $\pi$, cờ duyệt Chủ nhân $o$, và phiên Agent $a$:
  $$\text{Allowed}(s, r, \pi, o, a) \iff \text{rank}(s) \le \text{rank}(r) \;\land\; \big(s.\text{class} = \text{external} \implies (s.\text{id} \in \pi.\text{allowlist} \lor (o \land \neg a))\big).$$
- **Cơ chế bảo đảm:** `ecosystem.check_slot_permission` tự kiểm `is_agent_session()` trực tiếp ở tầng thư viện; tại biên probe (`probe_slot_availability`), mọi tệp thực thi chứa `/` hoặc `\` bị chặn cứng (`blocked_path_probe_executable`).

---

### `I3` — Tính An Toàn, Hấp Thụ Gian Lận & Chấm Dứt Hữu Hạn Của Cầu Dao 3 Nhóm (`LAW-15.2`)
- **Định nghĩa hình thức:** Xét máy trạng thái hữu hạn $\mathcal{M}_{\text{br}}$ với trạng thái $(c_{\text{inf}}, c_{\text{tech}}, L) \in \mathbb{N} \times \mathbb{N} \times \{0, 1\}$:
  1. *(Hấp thụ gian lận — Safety):* Mọi sự kiện `confirmed_fraud` đưa hệ về $L = 1$ sau 1 bước; từ $L = 1$, mọi sự kiện mới giữ nguyên $L = 1$ và mã thoát `2`.
  2. *(Cô lập bộ đếm):* `infra_transient` bảo toàn $c_{\text{tech}}$; `honest_technical` bảo toàn $c_{\text{inf}}$.
  3. *(Độc quyền mở khóa):* Không tồn tại phép chuyển $L = 1 \to L = 0$ khi `ONEGOV_AGENT_SESSION=1` hoặc sai mã băm `owner-unlock.sha256`.
  4. *(Liveness):* Mọi chuỗi lỗi không gian lận dừng trong $\le M_{\text{inf}} + M_{\text{tech}} + 2$ bước.
- **Cơ chế bảo đảm:** Cưỡng chế trực tiếp trong `breaker-triage.py:evaluate_error` và `unlock_fraud` dưới khóa tệp nguyên tử.

---

### `I4` — Máy Trạng Thái Cách Ly Mù & Bất Biến Niêm Phong Nghiệm Thu Hai Pha (`LAW-14.1`, `LAW-14.2`, `LAW-15.2`)
- **Định nghĩa hình thức:** Trạng thái `verify finalize == PASS` chỉ đạt được khi và chỉ khi `distinct_sessions ∧ sealed ∧ seal_verdict == "pass" ∧ phase2_status == "pass" ∧ hash_match ∧ escaped_empty ∧ ¬fraud_detected`. Một khi niêm phong (`O_CREAT | O_EXCL`), `phase1-seal.json` bất biến (kèm `target_commit_sha`) và mọi sửa đổi tệp chứng cứ sau niêm phong bị `verify-seal` chặn (`EVIDENCE_TAMPER_DETECTED`). Mọi phát hiện gian lận (`status == "quarantined_fraud"` hoặc lỗi mang `error_class == "confirmed_fraud"`) trong `verify finalize` **bắt buộc** kích hoạt `breaker-triage.py` trước cả khi kiểm `seal_verdict == "pass"`.

---

### `I5` — Tính Đơn Điệu Của Cỡ Rủi Ro, Bất Biến Đổi Tên & Giới Hạn Chống Xé Lẻ (`LAW-10.1`, `LAW-10.2`)
- **Định nghĩa hình thức:** Đặt $S < M < L$ và $d = (f, c, Z)$ với $Z = \{p \in \text{OldPaths}(d) \cup \text{NewPaths}(d) \mid p \text{ khớp ProtectedZone/V3/V4}\}$:
  1. *(Đơn điệu):* $(f' \ge f \land c' \ge c \land Z' \supseteq Z) \implies \text{RawTier}(d') \ge \text{RawTier}(d)$.
  2. *(Áp đảo & Bất biến đổi tên):* $Z \neq \emptyset \implies \text{RawTier}(d) = L$, bất kể tệp thuộc vùng bảo vệ bị sửa tại chỗ hay đổi tên ra/vào vùng bảo vệ (`git mv`).
  3. *(Chống Xé Lẻ):* Chuỗi $K = \text{anti\_salami\_max\_consecutive\_s}$ lượt hợp nhất cỡ `S` khác `commit_sha` chắc chắn nâng cỡ lên `M`; trùng SHA trên cây Git sạch là lũy đẳng (`already_recorded_head`).
- **Cơ chế bảo đảm:** `gates_v1.classify_risk_tier` phân tích `git diff --numstat -z` (trích xuất cả đường dẫn cũ và mới) kết hợp tệp chưa theo dõi (`untracked`) và sổ `salami_ledger.json`.

---

### `I6` — Tính Đúng Đắn Mật Mã & Giới Hạn Thời Lượng Ngoại Lệ (`LAW-05.1`)
- **Định nghĩa hình thức:** Với mọi bản ghi ngoại lệ $w$ (cả theo ngày `expires_at` lẫn chỉ theo mốc `expires_milestone`):
  1. `waivable(w.clause) == False` $\implies w$ không bao giờ `active`.
  2. Chữ ký HMAC-SHA256 phủ cả `created_milestone` và `created_at_utc`; thiếu chữ ký khi không có khóa bắt buộc `requires_pre_merge_confirm == True`.
  3. Từ chối `created_at_utc > now + 5m` (cho mọi ngoại lệ kể cả khi `expires_at == None`), `created_milestone > current_milestone`, `(expires_at - now) > max_duration_days`, `(expires_milestone - current_milestone) > max_duration_milestones`.
- **Cơ chế bảo đảm:** Xác thực chặt ở cả lúc thêm và lúc tái kiểm trong `state_waivers.py`.

---

### `I7` — Tính Đơn Điệu Ngân Sách, Đồng Hồ Thực Bất Khả Đông Cứng & Khóa Thời Hạn Spike (`LAW-04.1`, `LAW-06.2`)
- **Định nghĩa hình thức:** Với vector $u_t = (\text{tokens}_t, \text{cost}_t, \text{steps}_t, \text{eff\_elapsed}_t)$ trong đó $\text{eff\_elapsed}_t = \max(\text{now} - \text{started\_at\_utc}, \text{override}_t)$:
  $$u_{t+1} \ge u_t, \qquad \neg\text{WithinLimit}(u_t) \implies \neg\text{WithinLimit}(u_{t+1}), \qquad \text{override} < \max(\text{prev\_override}, \text{wall\_elapsed}) \implies \text{ValueError}.$$
  Mọi `spike-meta.json` yêu cầu `meta.get("enforce_timeout") is True` chặt (`bool`, chặn `1` / `"true"`).
- **Cơ chế bảo đảm:** `budget.py` lưu bộ đếm bằng số nguyên độ chính xác tùy ý (`_nonneg_int`), tính `max(wall_elapsed, override)` ở cả ghi lẫn kiểm tra, và xác thực chặt cờ timeout trong `check_spike_expiry`.

---

### `I8` — Tính Đầy Đủ & Tiến Triển Của Đồ Thị Điều Phối 8 Workflow (`LAW-02.2`)
- **Định nghĩa hình thức:** Mọi nhãn `on_outcome` trong 8 `workflows/*.yaml` đều hợp lệ, mọi đích `"continue"` đẩy chỉ số bước tăng nghiêm ngặt ($\text{idx}(\text{next}) > \text{idx}(v)$ hoặc `"workflow_complete"`), và **mọi nhãn kết quả chưa khai báo đều bị từ chối fail-closed trước khi ghi `workflow_state.json`** — áp dụng cho cả bước có `on_outcome` lẫn bước không có `on_outcome` (chỉ chấp nhận tập đóng `_DEFAULT_PASS_OUTCOMES ∪ _DEFAULT_FAIL_OUTCOMES`).
- **Cơ chế bảo đảm:** Xác thực tập đóng trong `router.py:_resolve_target`.

---

### `I9` — Tính Đầy Đủ & Lũy Đẳng Của Bộ Che Bí Mật (`LAW-03.1`)
- **Định nghĩa hình thức:** Với mọi quy tắc $R \in \text{common.\_SECRET\_RULES}$ và mẫu bí mật $s \in L(R)$:
  $$s \notin \text{redact}(s) \;\land\; \text{redact}(\text{redact}(s)) = \text{redact}(s) \;\land\; \text{findings}(\text{redact}(s)) = \emptyset.$$
  Đồng thời `common.redact_secrets` dùng bộ tiền lọc điều kiện cần một lượt (`len < 11` + `_SECRET_PREFILTER_RE` + gợi ý quy tắc, chứng minh tương đương tuyệt đối bởi `redact_secrets_prefilter_i9_equivalence`), còn `capsule.assemble_capsule` áp dụng `redact_secrets` trên từng lát và toàn bộ markdown đầu ra theo thời gian tuyến tính $O(N)$, bảo toàn thẻ đóng `</untrusted_data>` khi cắt gọn lát dữ liệu không tin cậy.

---

### `I10` — Tính Tuyến Tính Hóa & Bảo Toàn Lịch Sử Checkpoint Dưới Đồng Thời (`LAW-04.2`)
- **Định nghĩa hình thức:** $N$ luồng/tiến trình đồng thời gọi `save_checkpoint` sinh song ánh chặt $\{1, \dots, N\}$ và `latest.json["seq"] == N`.
- **Cơ chế bảo đảm:** `state_lock` (`RLock` + `flock`) + `O_CREAT | O_EXCL` + `fsync + os.replace` trong `state.py`.

---

### `I11` — Tính Rời Nhau Của Bộ Dọn Rác An Toàn (`LAW-16.2`)
- **Định nghĩa hình thức:** $\text{DeletedSet}(\text{safe\_gc}) \cap (P_{\text{state}} \cup E_{\text{ext}}) = \emptyset$ với mọi $\text{max\_mb} \ge 0$.
- **Cơ chế bảo đảm:** Bảo vệ 3 tầng chống xóa trạng thái đang giữ hoặc symlink trỏ ra ngoài trong `roi-and-gc.py`.

---

### `I12` — Song Ánh Đồng Bộ Quản Trị V0 Liên Tầng (`LAW-07.3`)
- **Định nghĩa hình thức:** Song ánh 1:1 giữa `18 luật / 51 khoản` $\leftrightarrow$ `109 khóa lá chính sách` $\leftrightarrow$ `42 cổng` (`0` cổng ma) $\leftrightarrow$ `8 workflows` (`schema_version: "2.4"`) $\leftrightarrow$ `21 tệp ruột` (`SCHEMA_VERSION == "2.4"`, `SCRIPT_SCHEMA_VERSION_DRIFT`) $\leftrightarrow$ `9 skills` $\leftrightarrow$ `8 core prompts` $\leftrightarrow$ `8 hồ sơ vai trò` $\leftrightarrow$ `11 khe bản địa` (`config/native-slots.yaml`) $\leftrightarrow$ `6 cuốn sách v2.4` & tài liệu phát hành khớp `VERSION` (`RELEASE_VERSION_DOC_DRIFT`) $\leftrightarrow$ `85 mô-đun` (`30` tệp chia sẻ `L0`–`L2`) $\leftrightarrow$ `31 nhóm lệnh CLI` $\leftrightarrow$ tập lệnh Lớp 5 `layer5_command` trong `workflows/*.yaml` và `docs/03-PLAYBOOK-OVERVIEW.md` (`PLAYBOOK_WORKFLOW_CMD_DRIFT`), và không chứa tên mô hình cứng (`HARDCODED_MODEL_NAME`).
- **Cơ chế bảo đảm:** Cưỡng chế tự động 0-token qua `gates.py:run_v0_sync_governance` và `gates_sync_checks.py`.

---

### `I13` — Kiến Trúc Phòng Thủ 3 Tầng Khép Kín: Allowlist Chỉ-Đọc, Chặn Indirection Cấu Trúc & Khóa Quản Trị Tầng Git (`LAW-02.4`, `LAW-03.2`, `LAW-13.1`)
- **Định nghĩa hình thức (3 bất biến con phân định rõ ranh giới Định lý Rice — Defense-in-Depth):**
  1. **Tầng 1 — Allowlist Mặc Định Chặn (Default-Deny) Cho 6 Vai Chỉ-Đọc (`guard_cmd.py`, `guard_flags.py`, `guard_lex.py`):** Mọi vai `read_only` (`scout`, `reviewer`, `verifier`, `debugger`, `orchestrator`, `arbitrator`) bị khóa cứng qua hồ sơ `RoleCapability` thống nhất trong bộ lọc từ vựng ngữ pháp đóng EBNF: từ chối tuyệt đối lệnh nhiều dòng `\n`/`\r` (kể cả trong ngoặc), lọc chú thích `#` chuẩn POSIX, cấm mọi cú pháp chuyển hướng/thay thế lệnh/biến môi trường/ANSI-C `$'...'` (`>`, `<`, `$(`, `` ` ``, `$`, `( )`, `{ }`, `&` lẻ, trừ `2>/dev/null`), theo dõi miền CWD logic+vật lý `(cur, alt)` bảo toàn qua `&&`/`||`/`;` cùng kiểm tồn tại & `os.X_OK` (cấm `cd` trong pipeline `|`), chỉ cho phép 24 lệnh đọc thuần túy, `file`/`rg`/`git` chỉ-đọc với `FlagSpec` dataclass bất biến, `cd` trong repo và 7 lệnh `1gov` chỉ-đọc với danh sách trắng cờ dương tính.
  2. **Tầng 2 — Allowlist Dương Tính Toàn Diện, Ngữ Pháp Shell Đóng EBNF & Toàn Vẹn Hạ Tầng (`v1-runtime-integrity`) (`targets.py`, `guard_flags.py`, `guard_lex.py`, `guard_cmd.py`, `guard_role.py`, `guard_tool.py`, `integrity.py`):** Đối với vai có `write_scope` (`builder`, `architect`), bộ từ vựng duy nhất `lex_and_split_segments` lọc `#...`/`\\\n` và chặn tuyệt đối `$(...)`, `` `...` ``, `<(`, `>(`, `=(`, `<<`/`<<<`, `( )`, `{ }`, `|&`, `\n`, `\r`, C0, `$'...'`, `!`/từ khóa điều khiển, và `${...}` phức hợp/nhạy cảm; kiểm tra nhị phân chỉ định đường dẫn hậu-CWD (`is_trusted_exe_path`), khóa đường dẫn mọi đối số runner hậu-CWD (`unittest`, `pytest::nodeid`, `mypy`, `ruff`, `flake8`, formal runners), chặn `cd` trong pipeline, mở rộng đích thư mục `cp`/`mv` & chặn xóa thư mục cha của `task_forbidden`, thực thi lệnh đã duyệt qua `exec_guarded_command` lai `shell=False`; `guard-tool` kiểm toàn vẹn hạ tầng 2 tầng **`v1-runtime-integrity`** (`integrity.py`), giải mã URI RFC 8089 đúng 1 lần, bóc bản vá cấm `mode 120000`/`160000`, chuyển tiếp `ev_cwd`, kiểm khe MCP ghi & fail-closed khi vượt độ sâu 6.
  3. **Tầng 3 — Khóa Tuyệt Đối Tầng Trạng Thái Git & Toàn Vẹn Hạ Tầng Hai Hàng Rào (`integrity.py`, `gates_v1.py`, `cli_ops.py`, `cli_flow.py`):** Do vai `builder` được chạy tệp kiểm thử/mã dựng (ngôn ngữ Turing-complete), phân tích chuỗi tĩnh ở Tầng 2 là lớp chặn sớm (*early-stop guard*); **tính bất khả xâm phạm đối với tệp quản trị (`PROTECTED_FILES ∪ PROTECTED_PREFIXES`), `write_scope`, và hạ tầng hook/config (Tầng A/Tầng B)** được bảo đảm bởi cổng hậu kỳ trên trạng thái Git thật cô lập an toàn (`run_git` gỡ `GIT_DIR`/`GIT_COMMON_DIR`/`GIT_WORK_TREE` và khóa `-c core.hooksPath=/dev/null -c diff.external=`) cùng kiểm tra **`v1-runtime-integrity`** tại đủ 5 điểm (`guard-tool`, `preflight`, `V1`/`pre-commit`, `verify finalize`, `merge`).

---

### `I14` — Tính Đầy Đủ Của Cổng Hợp Nhất (`merge complete`), Chống Rỗng `HEAD..HEAD` & Áp Đảo Khóa Gian Lận (`LAW-10.1`, `LAW-12.1`, `LAW-14.1`, `LAW-15.2`)
- **Định nghĩa hình thức:** Khi thực thi `1gov merge complete` (dù có hay không có `--verify-all-gates` và `--base`):
  1. *(Áp đảo gian lận):* $\text{ActiveFraudLocks}(\text{state}) \neq \emptyset \implies \text{exit\_code} = 2$.
  2. *(Chống diff rỗng `HEAD..HEAD` & khóa `base_sha` của task):* `--base` mặc định `None` và được phân giải qua `resolve_merge_base` (`tasks/<task_id>.json` `base_sha` → `git merge-base` nhánh tính năng → `HEAD`); cấm thu hẹp `--base` hẹp hơn `base_sha` của task (`MERGE_BASE_NARROWED_BELOW_TASK_BASE`); trên cây Git sạch, luôn từ chối `base_sha == head_sha` (`EMPTY_MERGE_DIFF_BASE_EQUALS_HEAD`) và `files_changed == 0` (`EMPTY_MERGE_DIFF_NO_CHANGES`).
  3. *(Cây làm việc sạch, Khóa quản trị & Đầy đủ cổng):* Yêu cầu cây Git sạch, khóa `FORBIDDEN_PROTECTED_GOVERNANCE_WRITE` khi phiên Agent chạm tệp quản trị, `honesty-gate.py`, biên lai `V2`/`V3`/`V4` gắn `commit_sha`, `--review-handoff` gắn `commit_sha`/`task_id`, `verify prepare-phase1` fail-closed khi `--target-ref` không tồn tại (`INVALID_TARGET_REF`), và `phase2-finalized.json` cỡ `L` gắn `commit_sha`/`task_id`.

---

### `I15` — Tính Đúng Đắn Của Đại Số Glob POSIX `FNM_PATHNAME` Đơn-AST, Phân Hoạch Symbolic Automata Trên Toàn Bộ Unicode (`LAW-06.4`, `LAW-13.1`)
- **Định nghĩa hình thức:** Đặt vũ trụ điểm mã phân đoạn $U = [0, \text{0x10FFFF}] \setminus \{10, 47\}$ và $L(g) = \{p \mid \text{glob\_match}(p, g) = \text{True}\}$ với chuẩn hóa đồng nhất `/./` và hợp nhất **một AST phân đoạn duy nhất** (`_path_segs` + `_parse_seg_ast`) dùng chung cho cả `glob_to_regex`, `paths_overlap` và `glob_is_subset` theo chuẩn POSIX `FNM_PATHNAME` (dấu `/` trong `[...]` ngắt ngoặc vuông khiến `[` là ký tự thường; đường dẫn có `/` đầu không bao giờ khớp/chồng chéo với glob tương đối):
  1. *(Không tách não — Zero Split-Brain & Đối xứng dấu gạch chéo cuối `I15.1`):* Với mọi đường dẫn nguyên văn (*literal path*) $p$ (gồm cả đường dẫn kết thúc bằng `/` như `"a/"`, `"a/b/"`, `"/"`, `""`, `"/a/"`) và glob $g$: $\text{glob\_match}(p, g) \iff \text{paths\_overlap}(p, g, \text{literal\_left}=\text{True}) \iff \text{paths\_overlap}(g, p, \text{literal\_right}=\text{True}) \iff \text{paths\_overlap}(\text{glob\_escape}(p), g)$, phân biệt rạch ròi toán hạng đường dẫn nguyên văn với phép kiểm chồng chéo mẫu-với-mẫu `paths_overlap(g1, g2)` nơi mọi mẫu phân đoạn rỗng (`[z-a]`, `[\n]`) có $L(g) = \emptyset$ và không bao giờ chồng chéo với `*` hay `**` (`paths_overlap == False`); trên gốc `"/"`, `/*` và `/**/*` đòi hỏi ít nhất một phân đoạn không rỗng sau `/` nên $L(\text{"/**"}) = \{\text{"/"}\} \cup L(\text{"/**/*"})$ đồng nhất giữa khớp, chồng chéo và bao hàm.
  2. *(Tính đúng đắn & đầy đủ trên toàn bộ 1.114.112 điểm mã Unicode):* `_seg_compile_pair` phân hoạch chính xác không gian điểm mã $U$ theo mọi đầu mút `[lo, hi + 1)` của ký tự/dải trong $(s_1, s_2)$ (không dùng bảng chữ cái cố định hay sentinel `\x01`), bảo đảm $\forall g_1, g_2:\ \text{glob\_is\_subset}(g_1, g_2) \implies L(g_1) \subseteq L(g_2)$ kể cả trên dải Unicode và đường dẫn tuyệt đối vs tương đối.
  3. *(Tiền thứ tự — Preorder):* `glob_is_subset` phản xạ và bắc cầu trên mọi glob hợp lệ (kể cả `/`, `/*`, `/**`, `/**/*`, `***`, `""`, `.`).

---

### `I16` — Trần Token Tuyệt Đối Bất Khả Bác Bỏ Của Context Capsule, Kế Thừa Chính Sách & Định Danh Checkpoint Hữu Hạn (`LAW-04.2`, `LAW-08.1`)
- **Định nghĩa hình thức:**
  1. *(Trần token tuyệt đối sau khi che bí mật):* Với mọi `role_id`, tài liệu lõi $P$, lát hợp đồng $K$ (gồm cả `name`, `source`, `content`), bẫy $T$, lát bổ sung $E$ và giới hạn $C \ge 0$:
     $$\text{assemble\_capsule}(\dots, C).\text{ok} \implies \text{estimate\_tokens}(\text{markdown}) = \left\lceil \frac{|\text{markdown}|}{4} \right\rceil \le C,$$
     được bảo đảm ở tầng cú pháp nhờ tích lũy độ dài tuyến tính $O(N)$ (`cur_chars`), che bí mật trên từng lát và toàn bộ markdown đầu ra, lặp pop nguyên khối `dyn_parts` hậu kỳ (bảo toàn cân bằng `</untrusted_data>` của `I9`) và chốt trả về cuối `if est > max_tokens: ok = False`. Tương tự, `codemap-pack.py` phân bổ dàn ngân sách 3 tầng không hậu cắt đuôi và `diff-capsule.py` đặt `Contract Excerpt` tĩnh lên đầu kèm `_redact` trước chốt cắt trần `estimate_tokens(md_text) <= max_tokens` (`capsule_and_codemap_o_n_i9_i16_bounds`).
  2. *(Kế thừa chính sách CLI):* `1gov capsule build` và `1gov codemap refresh` khi bỏ trống `--max-tokens` kế thừa đúng `size_caps.context_capsule_max_tokens` từ `.1gov/policy.yaml`.
  3. *(Định danh Checkpoint hữu hạn):* Với mọi tiền tố $p \in \{\text{spike}, \text{budget-pause}, \text{handoff}, \text{verify}\}$ và mọi mã hợp lệ $id \in L(\text{SAFE\_ID\_RE})$ (độ dài $1\dots 64$):
     $$|\text{bounded\_checkpoint\_id}(p, id)| \le 64 \;\land\; \text{bounded\_checkpoint\_id}(p, id) \in L(\text{SAFE\_ID\_RE}).$$

---

### `I17` — 6 Rào Chắn Bảo Mật Cầu Nối Năng Lực Bản Địa 6 CLI & Máy Trạng Thái Proxy Mode-B (`LAW-01.1`, `LAW-02.4`, `LAW-03.3`, `LAW-14.2`, `LAW-17.3`)
- **Định nghĩa hình thức:** Trên mọi lượt gọi tiểu-agent hoặc công cụ web/trình duyệt bản địa qua `guard_cli_native.py` (`check_native_subagent_guard`, `check_web_tool_guard`, `validate_browser_url`, `validate_native_browser_prompt`), máy trạng thái $\mathcal{M}_{\text{nat}}$ thỏa mãn đồng thời 6 rào chắn bất biến:
  1. *(Ủy quyền & Thẻ năng lực theo vai trò):* Chỉ vai trò mang `subagent_type` trong `allowed_native_subagents` và thẻ năng lực trong `allowed_native_capability_tags` mới được kích hoạt tiểu-agent/công cụ web tương ứng; vai `builder` không có thẻ web bị chặn cứng.
  2. *(Hàng rào cách ly mù Pha 1):* Trong cửa sổ bịt mắt `verify` Pha 1, mọi nỗ lực đọc nhật ký bên thi công hoặc bỏ qua `browser-brief.json` đều bị chặn fail-closed.
  3. *(Chống SSRF & Khóa nguồn gốc trình duyệt):* `validate_browser_url` chặn cứng lược đồ `file://`, địa chỉ siêu dữ liệu đám mây (`169.254.169.254`), dải IP nội bộ trái phép và nguồn gốc ngoài `verification.browser_allowed_origins`.
  4. *(Khóa cô lập mạng / hộp cát ngoại tuyến):* Khi `autonomy.network_isolated == True` hoặc `security.offline_sandbox == True`, mọi công cụ web và URL ngoài `localhost`/`127.0.0.1` đều bị từ chối tuyệt đối.
  5. *(Khóa lời nhắc mật mã & Chống tiêm lệnh):* Lời nhắc trình duyệt bản địa bắt buộc khớp mã băm chuẩn hóa trong `browser-brief.json` ký HMAC đã đăng ký bởi `verifier` qua `1gov verify register-brief`.
  6. *(Tuần tự Proxy Mode-B):* Chu trình `prepare -> register_brief -> proxy_call -> ingest_1to1 -> seal` không có bước nhảy cóc và không deadlock.
- **Cơ chế bảo đảm:** `guard_cli_native.py`, `cli_capabilities.py` và chứng minh máy trạng thái `formal/v3_cli_native_guard.py`.

---

### `I18` — Phủ Bằng Chứng 1:1 Theo Từng `ACC-*`, Xuất Xứ Trung Thực `EP-1`/`EP-2`/`EP-3` & Hồ Sơ Nghiệm Thu Ký HMAC (`LAW-12.3`, `LAW-14.2`, `LAW-14.3`)
- **Định nghĩa hình thức:** Với tập kịch bản nghiệm thu khóa $A = \{\text{ACC-1}, \dots, \text{ACC-}k\}$, tệp bằng chứng thu thập $E$, bảng nỗ lực chụp $C$ và kết luận $v \in \{\text{pass}, \text{fail}\}$:
  1. *(Phủ 1:1 không chia vòng & Không bỏ sót lần chụp):* `validate_per_acc_evidence_coverage` chỉ trả `passed == True` khi $v = \text{pass}$ nếu và chỉ nếu $\forall a \in A:\ \text{len}(\text{by\_acc}[a]) \ge 1$, mọi mã thoát khớp hợp đồng `parse_acceptance_contract`, không phát sinh gán vòng tròn (*round-robin*), và 100% lần chụp $c \in C$ đều được nạp 1:1 (`ingested == True`).
  2. *(Trung thực xuất xứ `EP-1`/`EP-2`/`EP-3`):* Hàm thực thi `verify_evidence.resolve_provenance` chỉ cấp `EP-1` (`host_facts_verified == True`) cho kênh trực tiếp (`core_headless`, `shell_capture`) hoặc ảnh chứng thực qua `BROWSER_HOST_FACTS` bản địa; trên các CLI có móc lọc tiền công cụ, việc thiếu chứng thực `EP-1`/`EP-2` bị chặn fail-closed (`PROVENANCE_TIER_DOWNGRADE_FORBIDDEN`), cấm hạ cấp âm thầm xuống `EP-3`.
  3. *(Hồ sơ nghiệm thu ký HMAC bất biến):* `verify_acceptance_dossier` buộc tồn tại hồ sơ ngoài repo gắn `phase1_seal_hash`, chữ ký HMAC hợp lệ và tham chiếu không chu trình; thiếu tệp hoặc sai chữ ký luôn trả `passed == False`.
- **Cơ chế bảo đảm:** `verify_dossier.py`, `verify_evidence.py`, `spec_audit.py` và bộ chứng minh vét cạn `formal/v4_per_acc_evidence.py`.

---

## 3. Bộ Kiểm Chứng Hình Thức Tích Hợp Sẵn (`formal/` — `8` Mô Hình `V3` & `30` Chứng Minh `V4`)

Toàn bộ bộ chứng minh thực thi trong hộp cát cô lập 6 lớp chống giả mạo (`engine/onegov/formal_engine.py`, `formal_builtins.py`, 0 gói ngoài, giám sát thực thi đích hậu-import qua PEP 669 `sys.monitoring` trên Python 3.12+ và `sys.settrace` trên Python 3.9–3.11, fail-closed `FORMAL_TARGET_NOT_EXERCISED`):

| Mô-đun (`formal/`) | Bậc | Số lượng | Phạm vi bất biến đã kiểm chứng |
| --- | --- | ---: | --- |
| `formal/v3_stage_fsm.py` | `V3` | `3` mô hình | Định tuyến luồng & cầu dao gian lận, trình tự cổng hợp nhất đa chặng, trần bão hòa rà soát |
| `formal/v3_receipt_verify_fsm.py` | `V3` | `4` mô hình | Lùi bước sửa lại & chống nhảy cóc, tái sử dụng/hủy dấu 5-Whys, biên lai gắn trạng thái, tiền điều kiện tái nghiệm thu đa vòng Ratchet |
| `formal/v3_cli_native_guard.py` | `V3` | `1` mô hình | 6 rào chắn bảo mật cầu nối năng lực bản địa 6 CLI (`I17`: vai trò/thẻ năng lực, chặn web ở `builder`, khóa `network_isolated`/`offline_sandbox`, SSRF, brief HMAC, proxy Mode-B) |
| `formal/v4_governance_math.py` | `V4` | `10` chứng minh | Bảo toàn ngân sách, đồng hồ hoạt động, chữ ký HMAC, phân hoạch phiên 4 chiều, lũy đẳng `normalize_role_id`, RBAC Chủ nhân, phân loại lỗi tồn dư, phân hoạch MCP, đồ thị 6 tầng, trần tuyến tính $O(N)$ `I9`/`I16` của capsule & dàn 3 tầng `codemap-pack` |
| `formal/v4_hygiene_proofs.py` | `V4` | `5` chứng minh | Đường dẫn cá nhân, 14 mẫu mã nội bộ, danh tính tác giả/committer & 18 miền email cá nhân, phân tích `--rev-range` fail-closed, tương đương bit-for-bit tiền lọc bí mật `I9` (`redact_secrets_prefilter_i9_equivalence`) |
| `formal/v4_receipt_mc_proofs.py` | `V4` | `5` chứng minh | Độ tươi biên lai, phạm vi & 5-Whys, thứ tự tách vai `MC-1`–`MC-3`, chống giả mạo tách vai & vai ghi |
| `formal/v4_prevention_lint_invariants.py` | `V4` | `7` chứng minh | Phòng ngừa 4 tầng không bỏ qua v2.2 & đóng lỗ hổng `tier4_prose_only`, tách phạm vi ghi `sdd_docs`, đồ thị `85` mô-đun & bao đóng chia sẻ `30` tệp `L0`–`L2`, tính đúng đắn bộ lint dấu chấm phẩy nội dòng `;`, đối xứng dấu gạch chéo `I15.1` trên `glob_algebra`, đơn điệu quyền khe cắm `I2` |
| `formal/v4_per_acc_evidence.py` | `V4` | `3` chứng minh | Phủ bằng chứng 1:1 theo từng `ACC-*` không gán vòng tròn, trung thực phân tầng xuất xứ `EP-1`/`EP-2`/`EP-3` trực tiếp trên `verify_evidence.resolve_provenance`, hợp đồng nghiệm thu & hồ sơ `acceptance-dossier` ký HMAC fail-closed (`I18`) |

**Tổng kiểm chứng thực thi tích hợp sẵn:** **`8` mô hình `V3`** và **`30` chứng minh `V4`** chạy tự động qua `1gov gate run --rigor V3,V4` (trên bản sao sạch chưa có `.1gov/policy.yaml`, người đóng góp chạy kèm `--use-default-policy --modules`, ví dụ: `./bin/1gov gate run --rigor V3,V4 --impl-phase --use-default-policy --modules engine/onegov/router.py,engine/onegov/review_dispatch.py,engine/onegov/handoff.py,engine/onegov/lint_rules.py,engine/onegov/roles_data.py,engine/onegov/public_hygiene.py,engine/onegov/public_hygiene_git.py,engine/onegov/guard_cli_native.py,engine/onegov/verify_evidence.py --json`).
