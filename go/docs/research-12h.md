# 12 小時自主研究紀錄（2026-11-29 21:37 → 2026-11-30 09:33）

> 分支：`research-12h`（只在本機 commit，沒有 push）
> 目標：補上第 5 層後端化剩下的洞，並量測 oracle 攻擊的實際成本。

## 階段 1：HMAC 改成 Ed25519（完成）

### 問題

舊版 demo 的 token、`/license/verify` 回應、`/signal/compute` 回應和離線 grant 快取，全部用同一把 HMAC 金鑰 `LICENSE_SALT`。用戶端要驗證就得持有這把金鑰，而 HMAC 的驗證金鑰就是簽章金鑰。

所以有人從用戶端挖出 `LICENSE_SALT`，就可以：

1. 自己簽一個含 `feature.algo.full_precision`、永不過期的 token；
2. 直接拿去打 `/signal/compute`。伺服器會接受，等於第 5 層的授權閘門失效；
3. 偽造離線 grant 快取，任意延長寬限期。

`LICENSE_SALT` 在 exe 裡是 AES-GCM 加密的，但金鑰片段也在 exe 裡。執行期它一定會被解密出來（`parseToken` 要用），所以只要 dump 記憶體或 hook `secure.With` 就拿得到。加密只是提高門檻，擋不住。

### 修法

- 新增 `internal/lictoken`：
  - token 格式改成 `base64url(payload).base64url(ed25519 簽章)`。
  - 統一定義兩種回應要簽的位元組字串（`LicenseCanonical`、`ComputeCanonical`）。
  - 這個套件不含任何金鑰。
- 伺服器（`internal/backend/config.go`）持有 Ed25519 私鑰：
  - demo 用的 seed 寫在只有伺服器會連結的套件裡；
  - 正式環境用 `SENTINEL_SIGNING_SEED` 覆寫。
- 用戶端只放公鑰 `LICENSE_SIGNING_PUBKEY`（仍經第 3 層加密）。`LICENSE_SALT` 已從 manifest 和程式碼完全移除。
- `/license/verify` 回應的簽章現在也涵蓋**裝置指紋**和**伺服器決定的寬限截止時間 `until`**：
  - 寬限期由伺服器決定，而且不會超過授權本身的到期時間；
  - 用戶端把整份簽章過的回應原樣存成 grant 快取。用戶端沒有私鑰，改了任何欄位都會驗不過。
- `/signal/compute` 回應的簽章也涵蓋裝置指紋。

### 驗證

- 單元測試新增：
  - 外來金鑰簽的 token 被拒；
  - 舊 HMAC 格式的 token 被拒；
  - 伺服器 seed 的公鑰和用戶端內建的公鑰一致（避免兩邊不同步，否則線上授權會全部靜默失敗）；
  - license 回應的簽章綁定指紋，而且 `until` 不超過 `exp`；
  - 離線 grant 斷網後可用，但不能呼叫後端；
  - 手改 grant 的 `until` 會失效。
- `verify.ps1` 新增：
  - 用戶端 exe 裡**沒有**簽章 seed（原始位元組和 hex 兩種形式都查），伺服器 exe 裡**有**（掃描 sanity）；
  - `mocklicense mint-foreign` 產生「完整逆向用戶端後能做出的最好 token」，線上執行只拿到預覽值。
- `verify.ps1` 和 `verify.ps1 -Dev` 都是 **ALL CHECKS PASSED**。

### 結論

逆向用戶端已經拿不到任何能簽發授權的東西。要拿到完整精度的結果，唯一的路是持有伺服器真正核發的 token。剩下的威脅就只剩 **有合法 token 的人把伺服器當 oracle**，這是階段 2 和 3 的主題。
