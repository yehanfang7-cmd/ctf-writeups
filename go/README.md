# sentinel — Go 防逆向 / 防 AI 反編譯 示範專案

依 `go-hardening-spec.md` 實作的**多層疊加**硬化範例。一個帶「授權驗證 + 核心演算法」的 Windows Go 應用,逐層套上規格書所有**可自動化**的防護,並為人工層(VMProtect、簽章)備好前置與指引。

> 原則:本地軟體沒有「不可破解」。目標是把自動化逆向在靜態階段讀不出語意、在動態階段流程卡死,成本從「幾小時自動」拉到「數週人工」。最強的一層是**把值錢的邏輯搬後端**(層 5)。

## 專案是什麼

`sentinel` 計算一個「signal score」(假想的值錢演算法)。**真正的演算法只在後端**(`cmd/sentinel-server`),用戶端 exe 裡根本沒有。只有在**線上授權有效**且**執行環境未被篡改/調試**時,用戶端才會向後端要完整精度的結果;否則**靜默**回傳本地的粗略預覽值——不報錯、不給 AI 語意線索。

以 `--series 0.9,1.3,0.7,1.1,0.6,1.4,0.8,1.2`(`verify.ps1` 用的測試輸入)為例:

```
unlicensed:        signal=0.5000000000   # 本地預覽(不含真正演算法)
offline token:     signal=0.5000000000   # 離線拿不到完整精度
online licensed:   signal=0.2790152624   # 後端計算
tampered + online: signal=0.5000000000   # 完整性失敗 → 不呼叫後端,靜默降級
```

## 快速開始

```powershell
# 需求:Go 1.27+、MinGW gcc(cgo)、garble(go install mvdan.cc/garble@latest)

# 開發用(純 go build,不混淆,快速迭代)
powershell -File scripts\build.ps1 -Dev

# 硬化 build(層 1+2+3)
powershell -File scripts\build.ps1
#   -> bin\sentinel_garbled.exe

# 層 4:加殼後回填完整性基準(無 VMProtect 時直接對 garble 版回填亦可)
powershell -File scripts\backfill-integrity.ps1 -Path bin\sentinel_garbled.exe

# 跑跑看(層 5:完整精度由後端計算)
Start-Process go -ArgumentList "run","./cmd/sentinel-server","-addr","127.0.0.1:8099"
$env:SENTINEL_API_BASE = "http://127.0.0.1:8099"
$tok = go run .\tools\mocklicense mint
.\bin\sentinel_garbled.exe --online --token $tok   # 線上授權 → 後端 full precision
.\bin\sentinel_garbled.exe --token $tok            # 離線 → 本地預覽
.\bin\sentinel_garbled.exe                         # 無授權 → 本地預覽
```

## 層對應表

| 層 | 內容 | 程式碼 / 腳本 |
|----|------|---------------|
| 1 | 編譯瘦身 `-s -w -trimpath` | `scripts/build.ps1` |
| 2 | garble `-literals -tiny` | `scripts/build.ps1` |
| 3 | 自訂 AES-GCM 字串加密 + code-gen | `internal/secure/`、`internal/appsecrets/`、`tools/securegen/`、`build/secrets.src.json` |
| 4 | 反調試 / 完整性 / 擴散延遲靜默 | `internal/guard/`、`internal/license/`、`scripts/backfill-integrity.ps1` |
| 5 | 後端化:演算法只在伺服器,用戶端是薄殼 | `internal/backend/`、`cmd/sentinel-server/`、`internal/core/`(薄殼)、`internal/license/online.go`、`internal/license/compute.go`、`docs/backend-architecture.md` |
| 6 | VMProtect 虛擬化(前置) | `internal/vmp/`、`docs/vmprotect-manual.md` |
| 0 | (實驗,無效)exe 內誘餌文字干擾 AI | `internal/bait/`、`docs/layer0-experiment.md` |
| §9 | 簽章 + 防毒誤報掃描 | `scripts/scan-virustotal.ps1` |

逐層完成狀態與驗收清單:**`docs/hardening-report.md`**。

## 檔案地圖

```
cmd/sentinel/            demo 應用進入點(用戶端)
cmd/sentinel-server/     層5 後端:授權 + 真正的演算法(唯一連結 internal/backend 的程式)
internal/secure/         層3 執行期 AES-GCM 解密 + 金鑰混合(keymix)
internal/appsecrets/     層3 產生的密文(secrets_gen.go,由 securegen 重生)
internal/license/        授權:擴散三片段、延遲靜默反應、線上/離線驗證
internal/guard/          層4 cgo 反調試 + .text 完整性自檢(+ 非 Windows stub)
internal/backend/        ★層5 伺服器端:值錢的演算法、Ed25519 私鑰、token 驗證、防重放、oracle 防護(abuse.go)
internal/lictoken/       層5 Ed25519 token 與回應簽章格式(用戶端與伺服器共用,不含金鑰)
internal/core/           層5 用戶端薄殼:呼叫後端,失敗時回傳不含機密的預覽值
internal/vmp/            層6 VMProtect 標記的原生函式(stub + SDK 兩版)
internal/device/         層5 裝置指紋(HMAC)
tools/securegen/         層3 build 前字串加密 code-gen
tools/mocklicense/       層5 token minter(mint / mint-foreign / serve)
tools/minidbg/           層4 回歸:最小 Win32 debugger,verify.ps1 用來確認被調試時只得預覽值
tools/oracle/            研究:扮演合法授權用戶直接查詢 /signal/compute
tools/abusereplay/       研究:把查詢紀錄重播進 oracle 防護,量測第幾筆會被抓、Sybil 分配
internal/bait/           層0 實驗:誘餌文字(預設不啟用)
scripts/                 build / 完整性回填 / VirusTotal 掃描
docs/                    hardening-report、vmprotect-manual、backend-architecture、research-12h(oracle 攻擊研究)
sensitive-strings.txt    §1 敏感字串盤點
critical-funcs.txt       §1 關鍵函式盤點
```

## 重要前提(規格書 §0、§11)

- 本地任何金鑰都等於已洩露,所以用戶端只放**公鑰**:授權 token 和伺服器回應都是 Ed25519 簽章,私鑰只在 `cmd/sentinel-server`。`DEVICE_HMAC_SECRET` 只用來雜湊裝置指紋,洩露了也簽不出授權。
- 每做完一層都要**回歸測試**(`go test ./...`、跑 exe 比對授權/未授權/篡改三種輸出)。
- garble **不做控制流平坦化**;控制流靠層 6 的 VMProtect 補。
- 真實環境別把含真實密鑰的 build 上傳 VirusTotal。

## 回歸測試

```powershell
go test ./...        # 授權/未授權/篡改 token/缺特徵 四種情境(單元)

# 端對端驗收(自動跑完 §10 可機器驗證項,逐項 PASS/FAIL,有 FAIL 則 exit 1)
powershell -File scripts\verify.ps1          # 驗 garble 版
powershell -File scripts\verify.ps1 -Dev     # 驗 plain 版(字串掃描項轉為資訊性)
```

`verify.ps1` 會:build → 回填完整性 → 鑄 token → 跑未授權/授權/篡改三情境並斷言輸出分歧 →
掃描符號/路徑/敏感明文洩漏。可直接接進 CI。
