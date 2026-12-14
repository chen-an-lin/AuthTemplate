# 第三方登入 + 信箱二次認證 範本

Node.js + Express。支援 Google、Facebook、LINE 登入；信箱登入必須再通過 Google Authenticator（TOTP）。

## 執行
```bash
npm install
cp .env.example .env     # 填入 SESSION_SECRET 與各平台金鑰
npm start                # http://localhost:3000
```
需要 Node.js 22.13 以上（使用內建的 `node:sqlite`，不需編譯任何原生模組）。沒填金鑰的社群登入按鈕會自動隱藏，所以只填信箱登入也能先跑起來。

## 流程
- 社群登入：導向平台授權 → 回呼 → 建立/找到使用者 → 登入（不需 2FA，平台本身已驗證身分）
- 信箱註冊：建立帳號 → 顯示 QR Code 綁定 Authenticator → 輸入驗證碼 → 登入
- 信箱登入：密碼正確 → 輸入 6 位數驗證碼 → 登入（密碼正確但未過 2FA 不算登入）

## 防機器人驗證（選用）
在 `.env` 填入 `TURNSTILE_SITE_KEY` 與 `TURNSTILE_SECRET`，信箱註冊/登入就會出現「我不是機器人」驗證，後端也會檢查；沒填則不啟用。

## 檔案
- `server.js`  全部後端邏輯（資料庫、社群登入、信箱 + 2FA、API）
- `public/index.html`  登入頁面
- `.env.example`  設定範本（含各平台回呼網址）

## 上線前請注意
- 改用 HTTPS，`BASE_URL` 寫 https 開頭，cookie 會自動加上 secure
- session 目前存在記憶體，正式環境請換成持久化 store
- 社群帳號與同信箱的帳號是分開的（不自動合併，避免帳號被劫持）；若要合併，需先驗證信箱所有權
- Facebook / LINE 不一定回傳信箱（LINE 需在後台申請 email 權限）
- 建議加上備用復原碼，使用者換手機時才不會被鎖在外面
