# 参大助手（szu-assistant）

深圳大学校园助手。登录走深大统一认证（CAS），课程、签到、课件数据来自深大畅课
TronClass（https://lms.szu.edu.cn）。

本目录是从「深海大虾」（原 xmu-assistant，厦大版）裁剪出来的独立应用：只保留深大
登录与深大畅课数据层，已删除厦大认证（TronClass OIDC / c-identity）、厦大接口域名、
翔安校区地点库与学校切换 UI。

## 启动

在 `D:\虾大助手` 下双击：

- `启动参大助手.vbs` — 正常使用，无终端窗口（pythonw）
- `启动参大助手.bat` — 调试用，保留控制台输出

两者都用同目录的 `.venv`，并把 `szu-assistant` 加入 `PYTHONPATH`；源码入口是
`scripts/szu_dashboard_launcher.py`。

命令行直接跑：

```bat
cd /d D:\虾大助手
set PYTHONPATH=D:\虾大助手\szu-assistant
.venv\Scripts\python.exe szu-assistant\scripts\szu_dashboard_launcher.py
```

首次登录用深大账号（统一认证），登录后会自动预热畅课会话再刷新课程/签到。

## 与「深海大虾」的区别

| | 参大助手 | 深海大虾 |
| --- | --- | --- |
| 登录 | 深大 CAS（authserver.szu.edu.cn） | 厦大 TronClass OIDC（xmulogin type=3） |
| 数据层 | lms.szu.edu.cn | lnt.xmu.edu.cn |
| 学校切换 | 无（只有深大） | 厦大 / 深大 可选 |
| 预置地点 | 深大 56 个建筑（沧海/粤海/丽湖） | 翔安校区（GCJ-02） |
| 数据目录 | `%USERPROFILE%\.szu_rollcall\`（可用 `SZU_ROLLCALL_CONFIG_DIR` 覆盖） | `%USERPROFILE%\.xmu_rollcall\` |

两个应用互不干扰：配置、会话、坐标文件分开存放。

## 目录

- `szu_rollcall/` — 桌面应用（PySide6），`desktop_qt/` 是界面层
- `szu_login/` — 深大统一认证 + 畅课登录库（`python -m szu_login check|lms`）
- `szu_rollcall/data/szu_coordinates_gcj02.json` — 深大建筑坐标（雷达签到的预置地点）
- `szu-assistant.spec` — PyInstaller 打包配置（产物名「参大助手」）

## 测试与检查

```bat
cd /d D:\虾大助手\szu-assistant
set PYTHONPATH=D:\虾大助手\szu-assistant
set QT_QPA_PLATFORM=offscreen
D:\虾大助手\.venv\Scripts\python.exe -m pytest -q
D:\虾大助手\.venv\Scripts\python.exe -m ruff check .
```

当前基线：785 passed / 3 skipped / 294 subtests，ruff 全过。

## 打包

```bat
pip install pyinstaller
python -m PyInstaller szu-assistant.spec
```

产物 `dist\参大助手.exe`，单文件、Windows 专用（PySide6 + pywin32/DPAPI + 命名互斥量）。
Android 端不在本目录，仓库另一套 Kotlin 客户端仍在 `xmu_assistant/android`。

## 说明

- 签到仍以「查询」为主，雷达签到的坐标需要自己在「雷达签到坐标」页添加（选课程 → 选片区 →
  选预置建筑 → 添加并设为首选）。
- 畅课接口在冷会话下会 401，应用登录/恢复时会先访问 `https://lms.szu.edu.cn/login` 预热。
- 自动化签到请自行评估学校相关规定与风险。
