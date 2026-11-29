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

## 階段 2：oracle 攻擊實驗

### 做法

- `tools/oracle`：扮演「持有合法 token 的用戶」，直接打 `/signal/compute`，並記錄每一次查詢。
- 分析員是不知情的 Claude 子代理：
  - 只能讀寫自己的 arena 目錄，禁止讀原始碼和伺服器 exe，也禁止看查詢紀錄；
  - 預算約 80 次工具呼叫，查詢次數不限，但會量測；
  - 產出 `candidate.py` 的 `f(series)`。
- 評分：300 組隱藏的隨機 series（長度 1～257，數值尺度 0.1～10），由伺服器算出真值，比對容許誤差 1e-12 / 1e-9 / 1e-6 / 1e-3。
  - 評分腳本 sanity：參考實作 300/300；全回 0 只有 3/300。

### 實驗 A：沒有任何 oracle 防護

| 項目 | 結果 |
|---|---|
| 隱藏測試集 | **300/300**（四種容許誤差全過），最大誤差 7.1e-16 |
| 查詢次數 | 3,581 |
| 工具呼叫 / 時間 | 約 45 次 / 約 14 分鐘 |

分析員還原出完整的結構，包括：

- 4 個係數（它甚至認出是 1/φ、√φ、1/φ²、φ^1.5 的 10 位數近似）；
- tanh × cos 的位置週期 4；
- `sin(x/2)` 累加的 drift 項；
- 外層的 3 次 Newton 迭代，連分母的 `+1e-9` 都找到了。

它把 `cos(i·c)` 重新參數化成「r=1、3 用 sin、換一組頻率」，數值上和原式等價。

它用的關鍵探測手法：

1. **在 0 附近做 one-hot 微擾**（ε=1e-6）求梯度，看出每個位置的權重、週期 4 和正弦形狀；
2. **在 0 附近求 Hessian**（長度 2、6 的 ±t 探測），找出 drift 累加項；
3. **單點大值掃描**（長度 1）找出外層 atanh 和 Newton 截斷誤差；
4. 最後用 299 組隨機 series 做 Gauss-Newton 精修。

**結論：第 5 層沒有 oracle 防護時，持有合法授權的 AI 大約 15 分鐘、3,600 次查詢就能逐位元複製演算法。後端化本身擋不住這種攻擊。**
