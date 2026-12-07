# Seiken-Densetsu-4-60FPS-Patch
60FPS patches for Seiken Densetsu 4 (Dawn of Mana) NTSC-J, Traditional Chinese, and Simplified Chinese versions on PCSX2.

# 聖劍傳說4 (Seiken Densetsu 4 / Dawn of Mana) 全版本 60FPS 補丁

本專案收錄 PS2 遊戲《聖劍傳說4》（聖剣伝説4 / Dawn of Mana）適用於 **PCSX2 模擬器** 的 60FPS 幀率解鎖補丁。
日版與繁體／簡體漢化版補丁由 **kaqhahk (Huai328)** 透過逆向記憶體位址比對移植製作，並已同步提交至 **[PCSX2 官方補丁庫 (PR #822)](https://github.com)**。

## ⚠️ 版權與授權聲明 (License & Terms)
- **原作者 / 移植製作**：**kaqhahk (Huai328)**（日版與漢化版移植邏輯基於美版原作者 Gabominated 之記憶體架構）
- **授權方式**：本補丁以 **CC BY-NC 4.0（姓名標示－非商業性）** 與 **GPL-3.0** 條款免費開源發布。
- **嚴禁商業牟利**：**嚴禁任何人將本補丁打包販售、用於任何商業用途、付費整合包，或抹除原作者署名後冒名發布。** 轉載分享請務必保留完整出處與本 GitHub 專案連結。

## 📦 支援版本與檔案對照表

| 遊戲版本 | CRC 校驗碼 | 對應補丁檔名 | 狀態 |
| :--- | :--- | :--- | :--- |
| **日版原版 (NTSC-J)** | `E48CAA01` | `SLPM-66576_E48CAA01.pnach` | 已實測通過（實機 60FPS / 過場動畫自動鎖 30FPS） |
| **繁體中文漢化版 v1.0** | `18A0BF32` | `SLPM-66576_18A0BF32.pnach` | 已實測通過（實機 60FPS / 過場動畫自動鎖 30FPS） |
| **簡體中文漢化版 v1.0** | `18A0B735` | `SLPM-66576_18A0B735.pnach` | 已實測通過（實機 60FPS / 過場動畫自動鎖 30FPS） |

## 🛠️ PCSX2 安裝與使用教學
1. 下載對應你遊戲版本的 `.pnach` 檔案（或直接下載完整整合包）。
2. 將 `.pnach` 檔案放入 PCSX2 模擬器主目錄下的 **`cheats`** 資料夾中。
3. 開啟 PCSX2，在上方選單確認已勾選 **`系統` -> `啟用金手指/補丁`**。
4. 對《聖劍傳說4》按右鍵選擇 **`屬性` -> `補丁`**，勾選 **`60 FPS`** 即可生效。
5. **效能建議**：《聖劍傳說4》物理運算負載較高，若在部分場景出現動作變慢，建議在模擬器設定中將 **EE 週期率（EE Cycle Rate）** 調高至 `130%` 或 `180%`。
