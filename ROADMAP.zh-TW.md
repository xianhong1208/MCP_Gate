# 發展路線圖

[English](ROADMAP.md)

MCP Gate 在 1.3 之後的方向。計畫在 2026-11-13 定案;每一項寫的是使用者會得到什麼,而不是怎麼做出來。MCP Gate
專注在**管理 MCP server**,不打算變成通用的身分提供者。每個版本在 GitHub 上都有對應的
[milestone](https://github.com/xianhong1208/MCP_Gate/milestones),每一項各有一個 issue。

## 已發布

**1.0.0(2026-09-01),第一個公開版本。** 完整的 MCP 用 OAuth 2.1 授權伺服器:discovery、動態註冊 client、PKCE、
refresh token 輪替、撤銷、內省、resource indicator 與同意頁。server 拿 JWKS 離線驗證的 RS256 token。Personal access
token。管理台有服務登錄、健康檢查、工具同步、Marketplace 與稽核紀錄。預設 SQLite,也能用 PostgreSQL。

**1.0.1(2026-09-15)。** 服務頁上的 token scope 在任何螢幕寬度都看得到。

**1.1.0(2026-09-18)。** `private_key_jwt` client 驗證;給離線驗證 server 用的第一版撤銷清單與使用回報
(`MCPGateVerifier`);每台 server 可宣告自己的 scope;列出已記住同意的頁面;請求從 issuer 以外的主機名稱進來時會提醒;
「Inspect as」用某張 token 的身分查看 server 的工具;orchestrator 不用 Docker 的行程 runtime。

**1.2.0(2026-11-04)。** Client ID Metadata Documents(用 https 網址當 `client_id`,MCP 2026-07-28 的註冊方式)。
撤銷清單只給每台 server 自己的 token,管理台會顯示 server 有沒有在輪詢。Access token 預設 15 分鐘。在 SQLite 與
PostgreSQL 上跑的 CI,以及一輪針對 OAuth 端點、管理台 session、對外連線與 orchestrator 的安全強化。

**1.3.0(2026-11-09)。** 首次設定需要一次性設定碼,網路上的其他人沒辦法搶先取得擁有者帳號。CI 加入相依套件稽核。

**1.3.1(2026-11-09)。** 從同意頁登入後會回到原本的授權請求;兩個服務不能再共用同一個 audience。

**1.4.0(2026-11-14),安全與維運。** 自動產生的密鑰改放在獨立的 `secrets/` 目錄,不再和資料庫放在一起。簽章金鑰每 90 天自動輪替(啟用前一天先公開;主控台有「立即輪替」與緊急「撤銷」),加密金鑰也能不停機輪替。官方 Docker image(`tonyhuang1101/mcp-gate`)與 compose 檔。設定改為 `config/` 下的五個檔案。密鑰 volume 遺失時會拒絕啟動,而不是啟動一個無法簽發 token 的伺服器。

**1.5.0(2026-11-23),認識你的工具。** server 列出的每個工具都用雜湊值釘住,新出現或有變動的工具要等管理員核准;使用 FastMCP middleware 的 server 在核准前會把它藏起來,規則透過新的工具政策清單送達(從沒拿到清單時預設關閉)。內建的 poisoning 掃描會在核准卡片上標出隱藏字元、注入的指示、冒名其他工具、密鑰與可疑網址。支援 MCP 2026-07-28:`server/discover`、無狀態 server、`application_type`,以及動態註冊 client 的淘汰提醒。每個 server 的頁面都能直接匯出 Claude Code、Cursor、VS Code 與 Codex 的設定。

**1.6.0(2026-11-30),誰能呼叫什麼。** 工具可以放進 scope(工具組合),規則可以對個人存取 token、client、使用者或群組拒絕某些工具,或限定只能用某些工具。規則透過工具政策清單送到每台 server,由 FastMCP middleware 在 server 上執行,請求不經過 MCP Gate。缺少 scope 的呼叫會收到追加授權(step-up)要求(`WWW-Authenticate: … scope=`),同意畫面會列出每個 scope 能用的工具。主控台每台 server 有「存取控制」分頁,另有「工具組合」與「群組」頁;Inspect as 會列出一張 token 能呼叫和不能呼叫的工具,「假設檢查」表單可以在簽發前先檢查某個對象。

**1.7.0(2026-12-24),看見每一次呼叫。** server 透過 FastMCP middleware 回報工具呼叫:哪個工具、誰呼叫、結果與時間,不會記錄參數與回傳內容。管理台可以查詢與匯出,也會顯示每個工具的錯誤率與延遲。配額可限制每分鐘與每天的呼叫次數,由你的 server 執行。OpenTelemetry 匯出會把呼叫紀錄與 MCP Gate 自身的統計數字送到你的監控系統。十條內建規則的警示會列在管理台,也能送到 Discord、Slack、Teams 或附簽章的 webhook。

細節見 [CHANGELOG.md](CHANGELOG.md)。

## 接下來幾版怎麼搭在一起

MCP Gate 會在同一個管理台管兩種 server:

- **你能改的 server** 依舊不經過 MCP Gate。規則透過**政策清單(policy feed)**送出,和現有的撤銷清單並列,由 server
  端的 `MCPGateVerifier` 與 FastMCP middleware 執行,也就是 [README 範例](README.zh-TW.md#快速開始)裡用的那一套。
  server 會把工具呼叫回報給 MCP Gate。
- **改不了的第三方 server** 走選用的 proxy(1.9)。

## 接下來

| 版本 | 你會得到 |
|---|---|
| **1.8:目錄與供應鏈** | Marketplace 與官方 MCP Registry 同步。server 版本會固定,升級要先審查才會套用。檢查 image 簽章。MCP Gate 執行的 server 有沙箱限制。 |
| **1.9:給第三方 server 的 proxy** | 選用的 proxy `/mcp/<bundle>`,**預設關閉**,給你改不了的 server 用。它以 token exchange 或預先存好的上游憑證連到上游 server,絕不把 client 的 token 直接轉送過去。 |

## 之後

- orchestrator 支援**多台主機**:主機登錄與遠端 agent(#2)。
- **GitHub 與 Google 登入在真實 OAuth app 上驗證**(#1)。
- **REST → MCP:** 把現有的 REST API 包成 MCP server(#51)。
- **不給網路的 server:** MCP Gate 啟動的容器可以不連網,或只能連到允許的主機(#118)。
- **以 Docker 映像發布的 server:** 市集的 registry 搜尋也能部署映像;1.8 只列 npm 與 PyPI 套件(#122)。
