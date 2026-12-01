# Hướng Dẫn Triển Khai & Đấu Nối Mọi AI (`GLOW-GODFATHER-HOST`)

## 1. Các Điểm Cuối Bất Biến (`Canonical Endpoints`)

Khi triển khai `GLOW-GODFATHER-HOST` lên tên miền HTTPS của bạn (ví dụ `https://mcp.glow.yourdomain.com`):

- **Cửa MCP duy nhất (Streamable HTTP JSON-RPC 2.0):** `https://<domain>/mcp`
- **Khám phá tài nguyên bảo vệ (RFC 9728):**
  - `https://<domain>/.well-known/oauth-protected-resource`
  - `https://<domain>/.well-known/oauth-protected-resource/mcp`
- **Trạm cấp vé tự chủ (`GLOW Native Auth` — OAuth 2.0 + PKCE `S256`):**
  - Metadata (RFC 8414): `https://<domain>/.well-known/oauth-authorization-server`
  - Đăng ký client tự động (RFC 7591 DCR, lưu bền vững `0o600` qua restart): `https://<domain>/oauth/register`
  - Ủy quyền & đăng nhập Founder (hỗ trợ 2FA TOTP): `https://<domain>/oauth/authorize`
  - Cấp phát JWT (`HS256`, ghim `RFC 8707 aud`) & xoay vòng `refresh_token`: `https://<domain>/oauth/token`
  - Thu hồi token (RFC 7009): `https://<domain>/oauth/revoke`
- **Kiểm tra sức khỏe (không lộ bí mật):** `https://<domain>/healthz`

---

## 2. Quy Trình 5 Bước Nạp `private-runtime/` Từ Repo Private

1. **Biên dịch gói tại `GLOW-GODFATHER-CAPABILITY` (private repo):**
   ```bash
   python3 -B 05_PACKS/build_all_targets.py --out dist --targets target-4-mcp
   ```
   Chọn đúng 1 trong 2 gói xuất sẵn:
   - **Hostinger Shared Node (không cần Python trên server):** `dist/target-4-mcp/private-runtime-node/` *(100% thuần Node.js ESM)*
   - **VPS / Docker / Cloud Run (đầy đủ 11 công cụ Python stdlib):** `dist/target-4-mcp/private-runtime/`
2. **Đưa thư mục đã chọn lên máy chủ Hosting dưới tên `private-runtime/`** (đặt tại gốc thư mục triển khai của `GLOW-GODFATHER-HOST`; **tuyệt đối không** `git add` vào repo public). Server tự nhận diện `run_remote_brain_node.mjs` hoặc `run_remote_brain_stdio.py`.
3. **Lấy 2 mã băm định danh phiên bản:**
   ```bash
   sha256sum private-runtime/assembly-manifest.json
   jq -r .source_commit private-runtime/assembly-manifest.json
   ```
4. **Khai báo biến môi trường trên Hostinger / VPS / Cloud Run** (xem `.env.example`):
   - `GLOW_GATEWAY_PROFILE=PRODUCTION`
   - `GLOW_PUBLIC_ORIGIN=https://<domain>`
   - `GLOW_ALLOWED_HOSTS=<domain>`
   - `GLOW_AUTH_MODE=oauth`
   - `GLOW_OAUTH_STATE_FILE=state/oauth-state.json` *(giữ nguyên đăng ký client & refresh token sau restart)*
   - `GLOW_NATIVE_OAUTH_SECRET=<chuỗi-ngẫu-nhiên->=32-ký-tự>`
   - `GLOW_NATIVE_OPERATOR_PASSCODE=<mật-mã-Founder->=16-ký-tự>`
   - *(Khuyên dùng)* `GLOW_NATIVE_OPERATOR_TOTP_SECRET=<khóa-Base32-Google-Authenticator>`
   - `GLOW_GODFATHER_APPROVED_SOURCE_SHA=<40-ký-tự>`
   - `GLOW_GODFATHER_ASSEMBLY_MANIFEST_SHA256=<64-ký-tự>`
5. **Kiểm định & Khởi chạy:**
   ```bash
   npm run build   # Kiểm định Fail-Closed SHA-256 + lstatSync cấm symlink
   npm start       # Mở 1 cổng HTTP duy nhất phục vụ OAuth + /mcp
   ```

---

## 3. Cách Kết Nối Từ Bất Kỳ AI Nào (Chỉ Dán 1 URL)

- **Antigravity (Điện thoại / Web / Desktop):** Vào **Customizations -> MCP Servers -> Add Remote MCP**, nhập URL `https://<domain>/mcp` -> đăng nhập qua màn hình `GLOW Native Auth` (Passcode + TOTP).
- **ChatGPT (Connectors / Developer Mode) & Claude (Web / Mobile Connectors):** Chọn thêm Custom MCP Connector, dán `https://<domain>/mcp`. Client sẽ tự động gọi RFC 9728 -> RFC 8414 -> RFC 7591 `/oauth/register` -> mở trang `/oauth/authorize` của bạn để xác thực.
- **Cursor / Codex / Gemini CLI:** Khai báo Remote Streamable HTTP MCP trỏ về `https://<domain>/mcp` (hỗ trợ OAuth 2.0 + PKCE `S256`).
