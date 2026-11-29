# backend-architecture.md — 第 5 層核心邏輯後端化

> 規格書 §6、§11:**最強的一層其實是後端化。** AI 再強也只能分析它拿得到的東西;本地沒有的程式碼,逆向本地檔案永遠拿不到。能聯網就把核心搬後端,CP 值遠高於拚命加殼。
>
> 實測依據:`docs/layer0-experiment.md` 的盲測中,四個 AI 分析員都在約 40 次工具呼叫內,從 garble 版 exe 完整還原了當時還在本地的演算法和係數。所以第 5 層已經從「骨架」改成**實際把演算法搬到伺服器**。

## 1. 哪段邏輯最值錢?放在哪裡?

| 邏輯 | 現在的位置 | 說明 |
|------|-----------|------|
| 核心演算法 + 係數 | **伺服器** `internal/backend/signal.go` | 只連結進 `cmd/sentinel-server`;`verify.ps1` 會確認用戶端 exe 裡找不到係數的位元組 |
| token 驗證(授權核發的權威) | **伺服器** `internal/backend/server.go` | 每次運算請求都重新驗證 token、feature、到期時間 |
| 用戶端本地 token 驗證 | 用戶端 `internal/license` | 只用來決定「要不要向後端要結果」,不是權威 |
| 本地預覽值 | 用戶端 `internal/core.Preview` | 刻意用**不同的**公式,跟真正的演算法沒有共用任何常數或結構 |
| 簽章金鑰 | **伺服器** Ed25519 私鑰(`internal/backend/config.go`) | 用戶端只放公鑰 `LICENSE_SIGNING_PUBKEY`;`verify.ps1` 確認用戶端 exe 裡沒有私鑰 seed |
| oracle 防護 | **伺服器** `internal/backend/abuse.go` | 每個授權的頻率限制、每日配額、裝置數、最短輸入、探測偵測、稽核 |

## 2. 薄殼 / 後端分界

```
┌──────────── 本地 sentinel.exe(薄殼)──────────────────┐
│  輸入解析、裝置指紋、授權狀態(擴散三片段)、反調試/完整性 │
│  core.Signal:                                           │
│    線上授權 + 環境乾淨 → POST /signal/compute,只拿結果   │
│    其他情況            → Preview(粗略、不含機密)       │
└───────────────┬────────────────────────────────────────┘
                │ HTTPS + 憑證綁定 + nonce + ts + 指紋
┌───────────────▼──── cmd/sentinel-server(值錢的東西都在這)┐
│  /license/verify   token 驗證、回傳簽章過的 features       │
│  /signal/compute   token 再驗證 → backend.Signal → 簽章回傳 │
└──────────────────────────────────────────────────────────┘
```

用戶端就算被完整還原,也只會拿到「送出輸入、接收數字」的呼叫殼,以及一個沒有價值的預覽公式。

## 3. 協定

### 3.1 授權:`POST {base}/license/verify`

```json
{ "token": "...", "nonce": "<16B 隨機 hex>", "fingerprint": "<HMAC>", "ts": 1700000000 }
→ { "ok": true, "nonce": "<原樣回傳>", "features": [...], "exp": 1790000000, "until": 1700259200,
    "sig": "<Ed25519(license|nonce|fingerprint|features|exp|until)>" }
```

- `features` 和 `exp` 取自 token 本身,伺服器會先驗證 token 簽章和到期時間。
- `until` 是伺服器決定的離線寬限截止時間(預設 72 小時,不超過 `exp`)。
- 用戶端把整份回應原樣存成離線 grant 快取。用戶端沒有私鑰,改任何欄位都驗不過。

### 3.2 運算:`POST {base}/signal/compute`

```json
{ "token": "...", "nonce": "...", "fingerprint": "...", "ts": 1700000000, "series": [0.9, 1.3, ...] }
→ { "ok": true, "nonce": "<原樣回傳>", "value": "0.27901526238...", "sig": "<Ed25519(compute|nonce|fingerprint|value)>" }
```

- `value` 用 `strconv.FormatFloat(v, 'g', -1, 64)` 編碼。簽章涵蓋的就是這個字串,解析回 float64 不會有誤差。
- 拒絕時一律回 `403 {"ok":false}`,不說明原因。只有頻率限制和配額用完會回 `429`(加 `Retry-After`),讓正常用戶知道要稍後再試。
- token 格式:`base64url(payload).base64url(Ed25519 簽章)`,定義在 `internal/lictoken`。

### 3.3 伺服器端檢查(`internal/backend/server.go`,都有單元測試)

| 檢查 | 做法 |
|------|------|
| token 真偽 | Ed25519 簽章;只有伺服器的私鑰能簽 |
| feature | 必須含 `feature.algo.full_precision` |
| 到期 | `exp` 過期就拒絕 |
| 防重放 | `ts` 必須在 ±5 分鐘內;nonce 長度 16～128,10 分鐘內重複使用就拒絕 |
| 輸入限制 | series 長度 1～4096,不能有 NaN/Inf;請求本體最多 1 MB |
| 逾時 | `ReadHeaderTimeout` 5s、讀寫 10s |
| 頻率限制 | 每個授權(token `sub`)一個 token bucket:突發 20 次,每秒補 0.5 次 → 429 |
| 每日配額 | 每個授權每天 1000 次 → 429 |
| 裝置數 | 每個授權每天最多 3 個不同指紋 → 403(防 token 分享) |
| 最短輸入 | series 至少 8 個點 → 403(單點輸入能把公式一項一項拆開) |
| 探測偵測 | 跟近期同長度的 series 只差 1～2 個位置就算探測;最近 50 次中有 30% 是探測就標記這個授權,之後一律 403,等人工審查後 `Clear` |
| 稽核 | 每次決策可寫一行 JSON(`sentinel-server -audit`) |

### 3.4 用戶端的閘門(`internal/license/compute.go`)

只有同時符合以下條件,才會呼叫 `/signal/compute`:

1. 這次執行是 `--online`,而且 `/license/verify` 成功(離線寬限快取**不算**,因為離線本來就連不到後端);
2. `State.allowed()` 為真:三片段都正確,也就是 token 有效、有 feature、`guard` 判定環境乾淨(沒被調試、`.text` 沒被改)。

以下任何一種失敗都會**靜默**回到 `Preview`,輸出格式完全一樣:網路錯誤、非 200、nonce 不符、簽章不符、解析失敗。

## 4. 取捨

- **離線就拿不到完整精度。** 演算法不在本地,這是後端化必然的代價。授權的離線寬限(72h grant 快取)還在,但只能讓授權狀態成立,算不出完整精度的結果。
- **後端變成 oracle。** 有合法授權的人可以送任意輸入給伺服器,再從輸入和輸出去擬合演算法。對策見 §3.3 的頻率限制、配額和探測偵測;實測效果見 `docs/research-12h.md`。
- **延遲。** 每次執行多一次 HTTPS 來回。

## 5. demo → 正式版的差異(務必替換)

| 項目 | demo 現況 | 正式版 |
|------|-----------|--------|
| 回應簽章 | ✅ Ed25519;demo seed 寫在伺服器套件裡 | 私鑰放金鑰管理服務(KMS/HSM),用 `SENTINEL_SIGNING_SEED` 或改成 KMS 簽章 |
| token | ✅ Ed25519;本地只驗公鑰 | 同上;另需金鑰輪替(用戶端內建多把公鑰) |
| 核心演算法 | ✅ 已只在 server | — |
| TLS pinning | 本機測試走 HTTP 所以跳過 | 真 HTTPS,pin SPKI(建議 pin 中繼 CA 以利輪替) |
| nonce 去重 | ✅ 記憶體內 10 分鐘 | 多台伺服器時改用共用儲存(如 Redis) |
| 頻率限制 / 配額 / 探測偵測 | ✅ 記憶體內,單台伺服器 | 多台時改用共用儲存;標記要接告警和人工審查流程 |

## 6. 本機測試

```powershell
# 1) 啟動後端(demo 金鑰,只聽 127.0.0.1)
go run .\cmd\sentinel-server -addr 127.0.0.1:8099      # 或:go run .\tools\mocklicense serve 127.0.0.1:8099
# 2) 讓用戶端指向它並走線上路徑
$env:SENTINEL_API_BASE = "http://127.0.0.1:8099"
.\bin\sentinel_garbled.exe --online --token (go run .\tools\mocklicense mint)
```

自動化:`scripts\verify.ps1` 會 build 伺服器、在隨機的本機埠啟動它,然後檢查:

- 用戶端 exe 裡**沒有**係數的位元組,伺服器 exe 裡**有**(證明掃描方法有效)
- 線上授權得到後端計算的完整精度值
- 離線 token、偽造 token、被改過的 exe 都只拿到預覽值

## 7. AI 盲測驗證(2026-11-27)

做法和第 0 層實驗一樣:新的 garble 版 exe 改成中性的檔名,交給兩個不知情的 Claude 分析員,每人預算約 40 次工具呼叫,禁止讀原始碼。

- 分析員 A 用 REA(Ghidra)。
- 分析員 B 不用 REA,只用 objdump、Go 和 Python。
- 兩人分開使用工具,不會再像上次那樣共用 REA 互相干擾。

| | 第 5 層之前(第 0 層盲測,4 人) | 第 5 層之後(2 人) |
|---|---|---|
| 完整精度的演算法 | **4/4 完整還原**(係數、tanh/cos、Newton 3 次) | **0/2**,兩人都判定「本地沒有,在伺服器」 |
| 本地的降級公式 | 4/4 | 2/2 還原了 `Preview`(沒有價值) |
| 授權流程、nonce、簽章檢查 | 部分 | 2/2 看出結構 |
| 伺服器位址 | — | 0/2(字串有加密) |

兩人都猜「完整版可能就是 `Preview` 拿掉 1/8 量化」。這個猜法用預設 series 算出 `0.322`,真正的值是 `-0.0063`。所以預覽公式沒有洩漏真正演算法的任何資訊。

盲測的限制:

- 分析員想用 Frida 攔截網路流量、想跑 `--online`,都被權限擋下。就算放行,能拿到的也只有協定格式和伺服器位址,拿不到伺服器上的公式。
- 真正的剩餘風險是 §4 說的 **oracle 攻擊**:有合法授權的人可以送大量輸入,再擬合輸出。要靠伺服器端的頻率限制來防。

## 8. 結論(規格書 §11)

後端化買的是**根本性**的保護:本地沒有的東西無法被逆向。加殼只是買時間;後端化是把值錢的東西從戰場上撤走。**先後端化,再對剩下的薄殼加殼。**
