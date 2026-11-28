# GLOW-GODFATHER-HOST (`v1.0.0`)

**Public Hostinger / Cloud Streamable HTTP MCP & `GLOW Native Auth` (OAuth 2.0 + PKCE `S256`) Gateway Adapter cho hệ thống điều phối thông minh `GLOW-GODFATHER-CAPABILITY`.**

> **Ranh giới bảo mật (`PUBLIC HOST != PROTECTED BACKEND`):** Repo công khai này **chỉ** chứa lớp vỏ kết nối công khai (0 thư viện npm ngoài, 0 bí mật, 0 mã nguồn lõi, 0 nội dung 7 skills). Toàn bộ lõi điều phối độc quyền nằm trong repo riêng tư `digitaltavi-source/GLOW-GODFATHER-CAPABILITY` và chỉ được nạp vào thư mục ẩn `private-runtime/` (khóa trong `.gitignore`) kèm kiểm định SHA-256 Fail-Closed (`scripts/assembly.mjs`) khi triển khai lên máy chủ Hosting.

```text
               ┌──────────────────────────────────────────────────┐
               │   1. GLOW-GODFATHER-CAPABILITY (PRIVATE REPO)    │
               │   (Lõi 7 Skills, Phễu 3 Giai Đoạn, 11 Cổng Ops,  │
               │    Dual-Ledger, 20 Founder Runtime Invariants)   │
               └────────────────────────┬─────────────────────────┘
                                        │
        [Xuất target-4-mcp/private-runtime/ + assembly-manifest.json]
            (Ghim cứng SHA-256 từng tệp & Source Commit 40 ký tự)
                                        │
                                        ▼
       ┌────────────────────────────────────────────────────────────────┐
       │      2. GLOW-GODFATHER-HOST TRÊN HOSTINGER / VPS / CLOUD       │
       │  - Kiểm định Fail-Closed bằng lstatSync (cấm symlink & dư tệp) │
       │  - GLOW Native Auth tự chủ (OAuth 2.0 + PKCE S256 + RFC 7591   │
       │    DCR + RFC 8707 Audience + tùy chọn 2FA TOTP RFC 6238)       │
       │  - 1 cổng HTTP duy nhất -> cầu nối stdio nội bộ sang Python    │
       │    ở chế độ brain_only (cấm tool xóa & đụng ổ đĩa server)      │
       └────────────────────────────────┬───────────────────────────────┘
                                        │
                   [1 URL HTTPS duy nhất: https://<domain>/mcp]
                                        │
                                        ▼
       ┌────────────────────────────────────────────────────────────────┐
       │  3. MỌI NỀN TẢNG AI (Điện thoại, Web, Desktop)                 │
       │  Antigravity • ChatGPT • Claude • Cursor • Codex • Gemini CLI  │
       └────────────────────────────────────────────────────────────────┘
```

## Điểm nổi bật kế thừa bài học toàn hệ sinh thái GLOW
- **0 lỗ hổng chuỗi cung ứng npm & Python:** 100% Node.js 22 built-in (`node:http`, `node:crypto`, `node:child_process`) + 100% Python stdlib trong `private-runtime/`.
- **Chống lộ IP ở đầu ra (`MODEL_SESSION_PRIVATE != PUBLIC_DECLASSIFIED`):** Công cụ `glow_get_step_directive` trả về chỉ thị gọn theo từng pha thay vì xả nguyên văn toàn bộ 7 file `SKILL.md` gốc.
- **Khóa cứng chế độ `brain_only`:** Cấm tuyệt đối `glow_trash_artifact`, `glow_vet_candidate`, `glow_inspect_repo_provenance`, `glow_verify_handoff_against_diff` và tham số `workspace_root` trên cổng public.
- **`Zero-Touch Host & Plugin Upgrade`:** Khi nâng cấp `GLOW-GODFATHER-CAPABILITY`, chỉ xuất gói `private-runtime/` mới và cập nhật 2 biến `GLOW_GODFATHER_APPROVED_SOURCE_SHA` / `GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256` — mọi AI đã kết nối tự động nhận phiên bản mới mà không cần sửa host hay cài lại plugin.

## Lệnh kiểm thử & vận hành
```bash
npm test              # Chạy toàn bộ kiểm thử lắp ráp, OAuth 2.0 + PKCE + TOTP, MCP end-to-end & quét rò rỉ
npm run build         # Kiểm định Fail-Closed SHA-256 gói private-runtime/ trước khi khởi chạy
npm start             # Xác minh private-runtime/ và khởi chạy cổng HTTP duy nhất
```

Xem chi tiết triển khai Hostinger / Cloudflare Tunnel / Docker và cách dán URL vào từng AI tại [docs/CONNECT.md](docs/CONNECT.md).
