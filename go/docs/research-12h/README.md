# research-12h 實驗證據

`docs/research-12h.md` 的盲測實驗留下的可重現資料。

| 檔案 | 內容 |
|---|---|
| `hidden.jsonl` | 300 組隱藏測試 series（seed 20261129，長度 1～257，尺度 0.1～10） |
| `truth.txt` / `truth_mlp.txt` | 由真正的伺服器算出的真值（預設演算法 / `-algo mlp`） |
| `candidates/*.py` | 每位分析員最後交出的 `f(series)`（模型產出，當資料看待） |
| `query-counts.txt` | 每個實驗的查詢筆數（完整查詢紀錄太大，沒有收進來） |
| `judge.py`、`score_all.py` | 評分腳本；`score_all.py` 一次重算總表 |
| `ref.py` | 參考實作（評分 sanity：300/300） |

重算總表：

```powershell
python -I docs\research-12h\score_all.py
```
